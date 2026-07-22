from __future__ import annotations

import html
import json
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from qradar_cti_sync.auth import (
    SESSION_COOKIE_NAME,
    auth_required,
    clear_session,
    create_session,
    session_is_valid,
    session_username,
    ui_password,
    verify_credentials,
)
from qradar_cti_sync.config import load_config, save_config
from qradar_cti_sync.credentials import get_stored_credential, set_stored_credential, verify_stored_credential
from qradar_cti_sync.cre_compare.collector import InstanceCollectionResult, collect_all
from qradar_cti_sync.cre_compare.comparison import RuleComparisonRow, build_comparison_rows, latest_rule_snapshots
from qradar_cti_sync.cre_compare.models import RuleSnapshot
from qradar_cti_sync.cre_compare.usecasemanager_client import UseCaseManagerClient
from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import Instance, resolve_token
from qradar_cti_sync.instance_registry import list_instances as _db_list_instances
from qradar_cti_sync.models import (
    AggregatedIOC,
    AppConfig,
    CustomSourceConfig,
    PublishRule,
    QRadarConfig,
    SourceConfig,
)
from qradar_cti_sync.publisher import FilePublisher, MultiQRadarPublisher
from qradar_cti_sync.qradar import QRadarClient
from qradar_cti_sync.normalizers import normalize_indicator
from qradar_cti_sync.sources import BUILTIN_SOURCES, SourceClient
from qradar_cti_sync.sync import aggregate_records, evaluate_publish_rules, load_state

# Guards every config load-mutate-save cycle. WebHandler runs under
# ThreadingHTTPServer (one thread per request) and auto_sync_loop writes from
# a separate background thread, so two config.json read-modify-write cycles
# can otherwise interleave and silently drop one side's changes.
_CONFIG_LOCK = threading.Lock()

# Guards the CRE "Şimdi Topla" trigger -- a plain non-blocking acquire, not a
# separate flag+lock pair (that shape has a check-then-set race between two
# request threads). Rejects a second concurrent collection run outright
# instead of letting two collect_all() passes stack up against the same
# QRadar Consoles.
_CRE_COLLECT_LOCK = threading.Lock()


def _list_instances() -> list[Instance]:
    """Short-lived session, fetch-and-close. Called from render/action
    functions in place of the old config.qradar_targets read -- SQLite
    reads are fast and the instance count is always small (a handful of
    QRadar consoles), so a session per call is not a meaningful cost, and
    it avoids threading a new parameter through this file's entire
    config-render call chain."""
    with default_session_factory()() as session:
        return _db_list_instances(session)


def _default_target_name() -> str:
    instances = _list_instances()
    return instances[0].name if instances else "primary"


def collect_now_cre() -> str:
    """Synchronous "Şimdi Topla" trigger for the Kural Karşılaştırma tab --
    same *pattern* as CTI-sync's own "Tara" button, but run directly against
    internal QRadar Consoles rather than public CTI feeds, so a rejected
    concurrent submission (see _CRE_COLLECT_LOCK) matters more here."""
    if not _CRE_COLLECT_LOCK.acquire(blocking=False):
        return "Toplama zaten sürüyor, lütfen bekleyin"
    try:
        results = collect_all(default_session_factory())
    finally:
        _CRE_COLLECT_LOCK.release()
    return _summarize_cre_collect_results(results)


def _summarize_cre_collect_results(results: list[InstanceCollectionResult]) -> str:
    if not results:
        return "Etkin QRadar hedefi yok"
    parts = []
    for result in results:
        if result.error:
            parts.append(f"{result.instance_name}: hata ({result.error})")
            continue
        changed = result.rules.changed + result.building_blocks.changed + result.reference_sets.changed
        section_errors = [
            e for e in (result.rules.error, result.building_blocks.error, result.reference_sets.error) if e
        ]
        if section_errors:
            parts.append(f"{result.instance_name}: {changed} değişiklik, {len(section_errors)} bölüm hatası")
        else:
            parts.append(f"{result.instance_name}: {changed} değişiklik")
    return "Toplama tamamlandı — " + "; ".join(parts)


@dataclass(slots=True)
class PreviewResult:
    source_counts: dict[str, int]
    source_errors: dict[str, str]
    unique: dict[str, list[AggregatedIOC]]
    rule_matches: dict[str, list[AggregatedIOC]]


@dataclass(slots=True)
class ReferenceSetRow:
    value: str
    source: str = ""
    first_seen: str = ""
    last_seen: str = ""


@dataclass(slots=True)
class ReferenceSetContent:
    rule: PublishRule
    rows: list[ReferenceSetRow]
    total_count: int
    source: str
    error: str = ""


def default_config() -> AppConfig:
    sources = [
        SourceConfig(
            name=definition.name,
            enabled=True,
            weight=definition.default_weight,
            min_confidence=definition.default_weight,
            interval_seconds=definition.default_interval_seconds,
        )
        for definition in BUILTIN_SOURCES.values()
    ]
    return AppConfig(
        qradar=QRadarConfig(base_url="https://qradar.example.local", api_token="REPLACE_ME"),
        sources=sources,
        publish_rules=[
            PublishRule(
                name="High confidence IP",
                indicator_type="ip",
                reference_set="CTI_IP_IOCS_HIGH",
                target_name="primary",
                min_confidence=80,
                min_source_matches=2,
            ),
            PublishRule(
                name="High confidence Domain",
                indicator_type="domain",
                reference_set="CTI_DOMAIN_IOCS_HIGH",
                target_name="primary",
                min_confidence=80,
                min_source_matches=2,
            ),
        ],
        poll_interval_seconds=600,
        output_dir="state",
        min_confidence=60,
        ip_min_source_matches=1,
        domain_min_source_matches=1,
        publish_mode="file",
        file_output_path="state/published_iocs.txt",
        reference_refresh_interval_seconds=1800,
        scheduler_enabled=False,
    )


def load_or_default_config(config_path: Path) -> AppConfig:
    if config_path.exists():
        return with_builtin_source_catalog(load_config(config_path))
    return default_config()


def with_builtin_source_catalog(config: AppConfig) -> AppConfig:
    existing_sources = {source.name: source for source in config.sources}
    sources: list[SourceConfig] = []
    for name, definition in BUILTIN_SOURCES.items():
        existing = existing_sources.get(name)
        if existing:
            sources.append(existing)
        else:
            sources.append(
                SourceConfig(
                    name=name,
                    enabled=True,
                    weight=definition.default_weight,
                    min_confidence=definition.default_weight,
                    interval_seconds=definition.default_interval_seconds,
                )
            )
    sources.extend(
        source
        for source in config.sources
        if source.name not in BUILTIN_SOURCES
    )
    if sources == config.sources:
        return config
    return replace(config, sources=sources)


def collect_preview(config: AppConfig, source_client: SourceClient) -> PreviewResult:
    records = []
    source_counts: dict[str, int] = {}
    source_errors: dict[str, str] = {}

    for source_config in config.sources:
        if not source_config.enabled:
            continue
        try:
            fetched = source_client.fetch(source_config)
        except Exception as exc:
            source_errors[source_config.name] = str(exc)
            continue
        records.extend(fetched)
        source_counts[source_config.name] = len(fetched)

    for custom_config in config.custom_sources:
        if not custom_config.enabled:
            continue
        try:
            fetched = source_client.fetch_custom(custom_config)
        except Exception as exc:
            source_errors[custom_config.name] = str(exc)
            continue
        records.extend(fetched)
        source_counts[custom_config.name] = len(fetched)

    aggregated = aggregate_records(records, 0)
    rule_matches = evaluate_publish_rules(
        records, config.publish_rules, set(config.global_excluded_values)
    )
    return PreviewResult(
        source_counts=source_counts,
        source_errors=source_errors,
        unique={key: sorted(value.values(), key=lambda item: item.value) for key, value in aggregated.items()},
        rule_matches={
            key: sorted(value.values(), key=lambda item: item.value)
            for key, value in rule_matches.items()
        },
    )


def _scan_snapshot_path(config: AppConfig) -> Path:
    return Path(config.output_dir) / "last_scan.json"


def _build_snapshot_payload(
    ip_items: list[AggregatedIOC], domain_items: list[AggregatedIOC], previous_first_seen: dict | None = None
) -> dict:
    # first_seen carries forward from the previous snapshot for values still
    # present, and is stamped "now" only for values that are genuinely new —
    # this is our own first-observed date, not the feed's (almost none of
    # the catalog exposes one), and it naturally self-prunes: a value that
    # drops out of every feed just isn't in ip_items/domain_items next run,
    # so it's dropped here too rather than accumulating forever.
    previous_first_seen = previous_first_seen or {}
    now = int(time.time())
    first_seen = {
        item.value: previous_first_seen.get(item.value, now) for item in [*ip_items, *domain_items]
    }
    return {
        "scanned_at": now,
        "ip": [{"value": item.value, "sources": sorted(item.sources)} for item in ip_items],
        "domain": [{"value": item.value, "sources": sorted(item.sources)} for item in domain_items],
        "first_seen": first_seen,
    }


def write_scan_snapshot(config: AppConfig, ip_items: list[AggregatedIOC], domain_items: list[AggregatedIOC]) -> None:
    previous = load_scan_snapshot(config) or {}
    path = _scan_snapshot_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = _build_snapshot_payload(ip_items, domain_items, previous.get("first_seen"))
    path.write_text(json.dumps(payload), encoding="utf-8")


def save_scan_snapshot(config: AppConfig, preview: PreviewResult) -> None:
    write_scan_snapshot(config, preview.unique.get("ip", []), preview.unique.get("domain", []))


def load_scan_snapshot(config: AppConfig) -> dict | None:
    path = _scan_snapshot_path(config)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


_AUDIT_LOCK = threading.Lock()


def _audit_log_path(config: AppConfig) -> Path:
    return Path(config.output_dir) / "audit_log.jsonl"


def append_audit_entry(config: AppConfig, actor: str, action: str, detail: str) -> None:
    path = _audit_log_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": int(time.time()), "actor": actor, "action": action, "detail": detail}
    with _AUDIT_LOCK:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")


def load_audit_entries(config: AppConfig, limit: int = 500) -> list[dict]:
    path = _audit_log_path(config)
    if not path.exists():
        return []
    entries: list[dict] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    entries.reverse()
    return entries[:limit]


def _estimate_rule_matches(
    unique_items: list[AggregatedIOC], rule: PublishRule, global_excluded_values: set[str] | None = None
) -> list[AggregatedIOC]:
    required = set(rule.source_names)
    threshold = max(1, rule.min_source_matches)
    excluded = set(rule.excluded_values)
    if global_excluded_values:
        excluded |= global_excluded_values
    return [
        item
        for item in unique_items
        if (not required or required.issubset(item.sources))
        and len(item.sources) >= threshold
        and item.value not in excluded
    ]


def load_scan_snapshot_as_preview(config: AppConfig) -> tuple[PreviewResult, int] | None:
    # Reconstructs a PreviewResult from the cached last_scan.json so Yayınla
    # (and anything else that wants a preview-shaped view) can show the last
    # known state instantly on a plain page load, without a live re-fetch.
    # rule_matches here are an *estimate* (scope + threshold only, no
    # excluded_values) — good enough for display; actual publishing always
    # runs a fresh collect_preview + evaluate_publish_rules first.
    snapshot = load_scan_snapshot(config)
    if snapshot is None:
        return None
    unique = {
        "ip": [
            AggregatedIOC(item["value"], "ip", 0, set(item["sources"]))
            for item in snapshot.get("ip", [])
        ],
        "domain": [
            AggregatedIOC(item["value"], "domain", 0, set(item["sources"]))
            for item in snapshot.get("domain", [])
        ],
    }
    global_excluded = set(config.global_excluded_values)
    rule_matches = {
        rule.name: _estimate_rule_matches(unique.get(rule.indicator_type, []), rule, global_excluded)
        for rule in config.publish_rules
        if rule.enabled
    }
    preview = PreviewResult(source_counts={}, source_errors={}, unique=unique, rule_matches=rule_matches)
    return preview, snapshot.get("scanned_at", 0)


def managed_reference_rules(config: AppConfig) -> list[PublishRule]:
    return [rule for rule in config.publish_rules if rule.enabled]


def filter_managed_rules(
    rules: list[PublishRule],
    target: str,
    ioc_type: str,
    lifecycle_state: str,
    search: str,
) -> list[PublishRule]:
    filtered = rules
    if target:
        filtered = [rule for rule in filtered if rule.target_name == target]
    if ioc_type:
        filtered = [rule for rule in filtered if rule.indicator_type == ioc_type]
    if lifecycle_state:
        locked = lifecycle_state == "locked"
        filtered = [rule for rule in filtered if rule.reference_set_created == locked]
    needle = search.strip().lower()
    if needle:
        filtered = [
            rule
            for rule in filtered
            if needle in rule.reference_set.lower() or needle in rule.name.lower()
        ]
    return filtered


def selected_reference_rule(config: AppConfig, reference_set: str | None) -> PublishRule | None:
    rules = managed_reference_rules(config)
    if reference_set:
        return next((rule for rule in rules if rule.reference_set == reference_set), None)
    return rules[0] if rules else None


def mark_reference_sets_created(config: AppConfig, rule_names: set[str]) -> AppConfig:
    if not rule_names:
        return config
    return replace(
        config,
        publish_rules=[
            replace(rule, reference_set_created=True) if rule.name in rule_names else rule
            for rule in config.publish_rules
        ],
    )


def apply_config_update(config_path: Path, mutator) -> AppConfig:
    """Reload the freshest config from disk, apply mutator, and save — atomically.

    Use this instead of a bare load()...save() pair whenever the save happens
    after a slow network call (QRadar publish, reference set refresh). Reusing
    a config object loaded before that call would silently overwrite whatever
    another request or the background scheduler saved in the meantime.
    """
    with _CONFIG_LOCK:
        fresh = load_or_default_config(config_path)
        updated = mutator(fresh)
        save_config(updated, config_path)
        return updated


def add_excluded_value(config: AppConfig, rule_name: str, value: str) -> AppConfig:
    return replace(
        config,
        publish_rules=[
            replace(rule, excluded_values=sorted(set(rule.excluded_values) | {value}))
            if rule.name == rule_name
            else rule
            for rule in config.publish_rules
        ],
    )


def remove_excluded_value(config: AppConfig, rule_name: str, value: str) -> AppConfig:
    return replace(
        config,
        publish_rules=[
            replace(rule, excluded_values=[v for v in rule.excluded_values if v != value])
            if rule.name == rule_name
            else rule
            for rule in config.publish_rules
        ],
    )


def add_global_excluded_value(config: AppConfig, value: str) -> AppConfig:
    value = value.strip()
    if not value:
        return config
    return replace(
        config, global_excluded_values=sorted(set(config.global_excluded_values) | {value})
    )


def remove_global_excluded_value(config: AppConfig, value: str) -> AppConfig:
    return replace(
        config, global_excluded_values=[v for v in config.global_excluded_values if v != value]
    )


def load_reference_set_content(config: AppConfig, rule: PublishRule | None) -> ReferenceSetContent | None:
    if rule is None:
        return None
    if config.publish_mode == "file":
        sections = read_file_reference_sections(config.file_output_path)
        rows = [ReferenceSetRow(value=value, source="local file") for value in sections.get(rule.reference_set, [])]
        return ReferenceSetContent(rule=rule, rows=rows, total_count=len(rows), source=config.file_output_path)

    instance = next((item for item in _list_instances() if item.name == rule.target_name), None)
    if instance is None:
        return ReferenceSetContent(rule=rule, rows=[], total_count=0, source="qradar", error="QRadar hedefi bulunamadı")
    token = resolve_token(instance)
    if token is None:
        return ReferenceSetContent(
            rule=rule,
            rows=[],
            total_count=0,
            source=instance.name,
            error=f"Token ortam değişkeni ayarlanmadı: {instance.api_token_env_var}",
        )
    try:
        payload = QRadarClient(
            base_url=instance.base_url,
            api_token=token,
            api_version=instance.api_version,
            verify_tls=instance.verify_tls,
        ).get_reference_set(rule.reference_set)
    except Exception as exc:
        return ReferenceSetContent(rule=rule, rows=[], total_count=0, source=instance.name, error=str(exc))
    rows = [
        ReferenceSetRow(
            value=str(item.get("value", "")),
            source=str(item.get("source", "")),
            first_seen=str(item.get("first_seen", "")),
            last_seen=str(item.get("last_seen", "")),
        )
        for item in payload.get("data", [])
        if item.get("value")
    ]
    return ReferenceSetContent(
        rule=rule,
        rows=rows,
        total_count=int(payload.get("number_of_elements", len(rows)) or 0),
        source=instance.name,
        error="Reference set does not exist yet" if payload.get("missing") else "",
    )


def delete_reference_value(config: AppConfig, rule: PublishRule, value: str) -> str:
    if config.publish_mode == "file":
        removed = remove_file_reference_value(config.file_output_path, rule.reference_set, value)
        if removed:
            return f"{value} silindi ({rule.reference_set})"
        return f"{value} bu listede bulunamadı ({rule.reference_set})"

    instance = next((item for item in _list_instances() if item.name == rule.target_name), None)
    if instance is None:
        raise ValueError(f"QRadar hedefi bulunamadı: {rule.target_name}")
    token = resolve_token(instance)
    if token is None:
        raise ValueError(f"Token ortam değişkeni ayarlanmadı: {instance.api_token_env_var}")
    QRadarClient(
        base_url=instance.base_url,
        api_token=token,
        api_version=instance.api_version,
        verify_tls=instance.verify_tls,
    ).delete_value(rule.reference_set, value)
    return f"{value} QRadar'dan silindi ({rule.reference_set})"


def add_reference_values(config: AppConfig, rule: PublishRule, raw_values: str) -> str:
    values, rejected = normalize_manual_reference_values(raw_values, rule.indicator_type)
    if not values:
        return f"Geçerli bir {rule.indicator_type} değeri girilmedi"
    if config.publish_mode == "file":
        added = add_file_reference_values(config.file_output_path, rule, values)
        suffix = f"; {len(rejected)} geçersiz değer atlandı" if rejected else ""
        return f"{added} değer eklendi ({rule.reference_set}){suffix}"

    instance = next((item for item in _list_instances() if item.name == rule.target_name), None)
    if instance is None:
        raise ValueError(f"QRadar hedefi bulunamadı: {rule.target_name}")
    token = resolve_token(instance)
    if token is None:
        raise ValueError(f"Token ortam değişkeni ayarlanmadı: {instance.api_token_env_var}")
    added = QRadarClient(
        base_url=instance.base_url,
        api_token=token,
        api_version=instance.api_version,
        verify_tls=instance.verify_tls,
    ).add_values(rule.reference_set, values, "qradar-cti-sync-manual")
    suffix = f"; {len(rejected)} geçersiz değer atlandı" if rejected else ""
    return f"{added} değer QRadar'a eklendi ({rule.reference_set}){suffix}"


# The four functions below back the "Tüm Referans Setleri" tab -- genuinely
# instance-scoped (any set on the instance, not just ones a PublishRule
# manages), so unlike the three functions above they take an Instance
# directly rather than deriving one from a rule's target_name. Each raises
# on failure (mirrors add/delete_reference_value above) -- the caller in
# handle_post_action catches it, same pattern as everywhere else reference
# sets are mutated.
def _instance_qradar_client(instance: Instance) -> QRadarClient:
    token = resolve_token(instance)
    if token is None:
        raise ValueError(f"Token ortam değişkeni ayarlanmadı: {instance.api_token_env_var}")
    return QRadarClient(
        base_url=instance.base_url,
        api_token=token,
        api_version=instance.api_version,
        verify_tls=instance.verify_tls,
    )


def create_instance_reference_set(instance: Instance, name: str, element_type: str, ttl: str | None) -> str:
    if not name:
        return "Referans seti adı gerekli"
    _instance_qradar_client(instance).ensure_reference_set(name, element_type=element_type, time_to_live=ttl)
    return f"{name} oluşturuldu"


def add_instance_reference_values(instance: Instance, set_name: str, raw_values: str) -> str:
    # Not type-scoped like the rule-driven add_reference_values above (no
    # PublishRule.indicator_type here) -- try IP first, then domain, so a
    # domain-only paste still works rather than being rejected outright.
    values, rejected = normalize_manual_reference_values(raw_values, "ip")
    if not values:
        values, rejected = normalize_manual_reference_values(raw_values, "domain")
    if not values:
        return "Geçerli bir değer girilmedi"
    added = _instance_qradar_client(instance).add_values(set_name, values, "qradar-cti-sync-manual")
    suffix = f"; {len(rejected)} geçersiz değer atlandı" if rejected else ""
    return f"{added} değer eklendi ({set_name}){suffix}"


def delete_instance_reference_value(instance: Instance, set_name: str, value: str) -> str:
    _instance_qradar_client(instance).delete_value(set_name, value)
    return f"{value} silindi ({set_name})"


def delete_instance_reference_set(instance: Instance, set_name: str) -> str:
    _instance_qradar_client(instance).delete_reference_set(set_name)
    return f"{set_name} silindi"


def normalize_manual_reference_values(raw_values: str, indicator_type: str) -> tuple[list[str], list[str]]:
    accepted: list[str] = []
    rejected: list[str] = []
    seen: set[str] = set()
    for raw_value in raw_values.replace(",", "\n").splitlines():
        candidate = raw_value.strip()
        if not candidate:
            continue
        normalized = [
            value
            for value, value_type in normalize_indicator(candidate, preferred_type=indicator_type)
            if value_type == indicator_type
        ]
        if not normalized:
            rejected.append(candidate)
            continue
        for value in normalized:
            if value not in seen:
                seen.add(value)
                accepted.append(value)
    return accepted, rejected


def read_file_reference_sections(file_output_path: str) -> dict[str, list[str]]:
    path = Path(file_output_path)
    if not path.exists():
        return {}
    sections: dict[str, list[str]] = {}
    current_reference_set = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_reference_set = reference_set_from_file_heading(stripped[1:-1])
            sections.setdefault(current_reference_set, [])
            continue
        if current_reference_set:
            sections.setdefault(current_reference_set, []).append(stripped)
    return sections


def reference_set_from_file_heading(heading: str) -> str:
    if "/" in heading:
        return heading.rsplit("/", 1)[-1].strip()
    return heading.strip()


def remove_file_reference_value(file_output_path: str, reference_set: str, value: str) -> bool:
    path = Path(file_output_path)
    if not path.exists():
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    updated_lines: list[str] = []
    current_reference_set = ""
    removed = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current_reference_set = reference_set_from_file_heading(stripped[1:-1])
            updated_lines.append(line)
            continue
        if current_reference_set == reference_set and stripped == value:
            removed = True
            continue
        updated_lines.append(line)
    if removed:
        path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    return removed


def add_file_reference_values(file_output_path: str, rule: PublishRule, values: list[str]) -> int:
    path = Path(file_output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(f"[{rule.name} -> {rule.target_name}/{rule.reference_set}]\n", encoding="utf-8")

    lines = path.read_text(encoding="utf-8").splitlines()
    current_reference_set = ""
    section_found = False
    insert_index = len(lines)
    existing_values: set[str] = set()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if section_found and insert_index == len(lines):
                insert_index = index
                break
            current_reference_set = reference_set_from_file_heading(stripped[1:-1])
            section_found = current_reference_set == rule.reference_set
            if section_found:
                insert_index = len(lines)
            continue
        if section_found and stripped:
            existing_values.add(stripped)

    if not section_found:
        if lines and lines[-1].strip():
            lines.append("")
        lines.append(f"[{rule.name} -> {rule.target_name}/{rule.reference_set}]")
        insert_index = len(lines)

    new_values = [value for value in values if value not in existing_values]
    if not new_values:
        return 0
    updated_lines = lines[:insert_index] + new_values + lines[insert_index:]
    path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
    return len(new_values)


def config_from_form(form: dict[str, list[str]], current: AppConfig) -> AppConfig:
    sources = current.sources
    if "sources_present" in form:
        selected_sources = set(form.get("sources", []))
        sources = []
        for name, definition in BUILTIN_SOURCES.items():
            existing = next((item for item in current.sources if item.name == name), None)
            weight = _int_value(form, f"weight_{name}", existing.weight if existing else definition.default_weight)
            interval = _int_value(
                form,
                f"interval_{name}",
                existing.interval_seconds if existing else definition.default_interval_seconds,
            )
            sources.append(
                SourceConfig(
                    name=name,
                    enabled=name in selected_sources,
                    weight=weight,
                    min_confidence=weight,
                    interval_seconds=interval,
                )
            )

    publish_rules = current.publish_rules

    custom_sources = current.custom_sources

    return AppConfig(
        # base_url/api_token/api_version/verify_tls here are vestigial --
        # QRadar connection info now lives entirely in the shared instance
        # registry (see instance_registry.Instance). Preserved as-is rather
        # than reset, since nothing in the UI edits them anymore.
        qradar=QRadarConfig(
            base_url=current.qradar.base_url,
            api_token=current.qradar.api_token,
            api_version=current.qradar.api_version,
            verify_tls=current.qradar.verify_tls,
            ip_reference_set=_str_value(form, "ip_reference_set", current.qradar.ip_reference_set),
            domain_reference_set=_str_value(form, "domain_reference_set", current.qradar.domain_reference_set),
            time_to_live=_str_value(form, "time_to_live", current.qradar.time_to_live),
            timeout_type=current.qradar.timeout_type,
        ),
        sources=sources,
        publish_rules=publish_rules,
        custom_sources=custom_sources,
        poll_interval_seconds=_int_value(form, "poll_interval_seconds", current.poll_interval_seconds),
        output_dir=_str_value(form, "output_dir", current.output_dir),
        min_confidence=_int_value(form, "min_confidence", current.min_confidence),
        ip_min_source_matches=_int_value(form, "ip_min_source_matches", current.ip_min_source_matches),
        domain_min_source_matches=_int_value(
            form,
            "domain_min_source_matches",
            current.domain_min_source_matches,
        ),
        publish_mode=_str_value(form, "publish_mode", current.publish_mode),
        file_output_path=_str_value(form, "file_output_path", current.file_output_path),
        reference_refresh_interval_seconds=_int_value(
            form,
            "reference_refresh_interval_seconds",
            current.reference_refresh_interval_seconds,
        ),
        scheduler_enabled=_bool_value(form, "scheduler_enabled", current.scheduler_enabled),
        global_excluded_values=current.global_excluded_values,
    )


def save_instances_from_form(form: dict[str, list[str]]) -> None:
    """Writes the Gelişmiş tab's QRadar-instance panel directly to the
    shared instance registry (DB), replacing the old targets_from_form,
    which built a list embedded in AppConfig -- instances aren't part of
    AppConfig anymore. Preserves the exact same UX convention as before:
    blanking a row's name+URL removes that instance on save; "+ Hedef
    ekle" appends one placeholder draft row. target_token_{index} is a
    masked field: submitted blank means "leave whatever's already stored
    alone" (matches this row's already-loaded state, not "clear it") --
    only a genuinely non-empty submission encrypts and overwrites."""
    from qradar_cti_sync.instance_registry import add_or_update_instance, delete_instance, set_instance_token

    with default_session_factory()() as session:
        existing_names = {item.name for item in _db_list_instances(session)}
        submitted_names: set[str] = set()
        count = _int_value(form, "target_count", 0)
        for index in range(count):
            name = _str_value(form, f"target_name_{index}", "").strip()
            base_url = _str_value(form, f"target_base_url_{index}", "").strip().rstrip("/")
            if not name or not base_url:
                continue
            token_env = _str_value(form, f"target_token_env_{index}", "").strip()
            instance = add_or_update_instance(
                session,
                name=name,
                base_url=base_url,
                api_token_env_var=token_env or f"QRADAR_TOKEN_{name.upper()}",
                api_version=_str_value(form, f"target_api_version_{index}", "16.0"),
                verify_tls=_bool_value(form, f"target_verify_tls_{index}", True),
                enabled=_bool_value(form, f"target_enabled_{index}", True),
            )
            new_token = _str_value(form, f"target_token_{index}", "")
            if new_token:
                set_instance_token(session, instance, new_token)
            submitted_names.add(name)

        if form.get("add_target", [""])[0] == "1":
            draft_name = f"qradar-{count + 1}"
            add_or_update_instance(
                session,
                name=draft_name,
                base_url="",
                api_token_env_var=f"QRADAR_TOKEN_{draft_name.upper()}",
            )
            submitted_names.add(draft_name)

        for name in existing_names - submitted_names:
            delete_instance(session, name)
        session.commit()


def update_custom_source(config: AppConfig, form: dict[str, list[str]]) -> AppConfig:
    name = _str_value(form, "custom_source_name", "")
    return replace(
        config,
        custom_sources=[
            replace(
                custom,
                enabled=_bool_value(form, "custom_enabled", False),
                weight=_int_value(form, "custom_weight", custom.weight),
                interval_seconds=_int_value(form, "custom_interval", custom.interval_seconds),
            )
            if custom.name == name
            else custom
            for custom in config.custom_sources
        ],
    )


def add_custom_source(config: AppConfig, form: dict[str, list[str]]) -> tuple[AppConfig, str]:
    name = _str_value(form, "new_custom_name", "").strip()
    url = _str_value(form, "new_custom_url", "").strip()
    if not name or not url:
        return config, "Özel besleme için isim ve URL gerekli."
    if not (url.startswith("http://") or url.startswith("https://")):
        return config, "Besleme URL'i http:// veya https:// ile başlamalı."
    taken_names = set(BUILTIN_SOURCES) | {custom.name for custom in config.custom_sources}
    if name in taken_names:
        return config, f"'{name}' adında bir kaynak zaten var."
    new_custom = CustomSourceConfig(
        name=name,
        url=url,
        format=_choice_value(form, "new_custom_format", {"plain", "csv", "json"}, "plain"),
        indicator_hint=_choice_value(form, "new_custom_hint", {"ip", "domain"}, "ip"),
        weight=_int_value(form, "new_custom_weight", 60),
        interval_seconds=_int_value(form, "new_custom_interval", 3600),
        json_list_path=_str_value(form, "new_custom_json_list_path", "").strip(),
        json_value_path=_str_value(form, "new_custom_json_value_path", "").strip(),
    )
    updated = replace(config, custom_sources=[*config.custom_sources, new_custom])
    return updated, f"'{name}' beslemesi eklendi."


def delete_custom_source(config: AppConfig, name: str) -> AppConfig:
    return replace(config, custom_sources=[custom for custom in config.custom_sources if custom.name != name])


def test_custom_feed_fetch(form: dict[str, list[str]], verify_tls: bool) -> str:
    url = _str_value(form, "new_custom_url", "").strip()
    if not url:
        return "Test etmeden önce bir URL girin."
    probe = CustomSourceConfig(
        name="test-fetch",
        url=url,
        format=_choice_value(form, "new_custom_format", {"plain", "csv", "json"}, "plain"),
        indicator_hint=_choice_value(form, "new_custom_hint", {"ip", "domain"}, "ip"),
        json_list_path=_str_value(form, "new_custom_json_list_path", "").strip(),
        json_value_path=_str_value(form, "new_custom_json_value_path", "").strip(),
    )
    try:
        records = SourceClient(timeout=15, verify_tls=verify_tls).fetch_custom(probe)
    except Exception as exc:
        return f"Test başarısız: {exc}"
    if not records:
        return "Bağlantı kuruldu ama 0 değer bulundu. Format ve (JSON ise) yol alanlarını kontrol edin."
    sample = ", ".join(sorted({record.value for record in records})[:5])
    return f"Test başarılı: {len(records)} değer bulundu. Örnek: {sample}"


def apply_rule_action(form: dict[str, list[str]], config: AppConfig) -> AppConfig:
    action = form.get("action", [""])[0]
    rules = list(config.publish_rules)
    if action == "add_rule":
        reference_set = _str_value(form, "new_reference_set", "").strip()
        if not reference_set:
            return config
        rules.append(
            PublishRule(
                name=_str_value(form, "new_rule_name", reference_set).strip(),
                indicator_type=_choice_value(form, "new_indicator_type", {"ip", "domain"}, "ip"),
                reference_set=reference_set,
                target_name=_str_value(form, "new_target_name", _default_target_name()),
                enabled=True,
                min_confidence=_int_value(form, "new_min_confidence", 80),
                min_source_matches=_int_value(form, "new_min_source_matches", 1),
                time_to_live=_str_value(form, "new_time_to_live", "7 days"),
                timeout_type=_choice_value(
                    form,
                    "new_timeout_type",
                    {"LAST_SEEN", "FIRST_SEEN"},
                    "LAST_SEEN",
                ),
            )
        )
    elif action == "delete_rule":
        index = _zero_based_index(form, "rule_index", len(rules))
        if index is not None:
            rules.pop(index)
    elif action == "save_rule":
        index = _zero_based_index(form, "rule_index", len(rules))
        if index is not None:
            existing_rule = rules[index]
            lifecycle_locked = existing_rule.reference_set_created
            rules[index] = PublishRule(
                name=_str_value(form, "rule_name", existing_rule.name),
                indicator_type=existing_rule.indicator_type
                if lifecycle_locked
                else _choice_value(form, "rule_indicator_type", {"ip", "domain"}, existing_rule.indicator_type),
                reference_set=existing_rule.reference_set
                if lifecycle_locked
                else _str_value(form, "rule_reference_set", existing_rule.reference_set),
                target_name=_str_value(form, "rule_target_name", existing_rule.target_name),
                enabled=_bool_value(form, "rule_enabled", existing_rule.enabled),
                min_confidence=_int_value(form, "rule_min_confidence", existing_rule.min_confidence),
                min_source_matches=_int_value(form, "rule_min_source_matches", existing_rule.min_source_matches),
                source_names=form.get("rule_sources", []),
                time_to_live=existing_rule.time_to_live
                if lifecycle_locked
                else _str_value(form, "rule_time_to_live", existing_rule.time_to_live),
                timeout_type=existing_rule.timeout_type
                if lifecycle_locked
                else _choice_value(
                    form,
                    "rule_timeout_type",
                    {"LAST_SEEN", "FIRST_SEEN"},
                    existing_rule.timeout_type,
                ),
                reference_set_created=existing_rule.reference_set_created,
                excluded_values=existing_rule.excluded_values,
            )
    else:
        return config

    # replace(), not a field-by-field AppConfig(...) reconstruction — the
    # latter silently drops any field not explicitly listed (bit twice now:
    # custom_sources pre-dated this fix, global_excluded_values inherited
    # the same gap the day it was added). replace() carries every field
    # forward automatically, including ones added in the future.
    return replace(config, publish_rules=rules)


def add_rule_from_filter(config: AppConfig, form: dict[str, list[str]]) -> tuple[AppConfig, str]:
    name = _str_value(form, "new_rule_name", "").strip()
    reference_set = _str_value(form, "new_reference_set", "").strip()
    indicator_type = _choice_value(form, "filter_type", {"ip", "domain"}, "ip")
    if not name or not reference_set:
        return config, "Kural adı ve referans seti gerekli."
    rule = PublishRule(
        name=name,
        indicator_type=indicator_type,
        reference_set=reference_set,
        target_name=_str_value(form, "new_target_name", _default_target_name()),
        enabled=True,
        min_source_matches=_int_value(form, "filter_min_count", 1),
        source_names=[s for s in _str_value(form, "filter_sources", "").split(",") if s],
        time_to_live=_str_value(form, "new_time_to_live", "7 days"),
    )
    updated = replace(config, publish_rules=[*config.publish_rules, rule])
    return updated, f"'{name}' kuralı CTI Verisi filtresinden oluşturuldu."


def _zero_based_index(form: dict[str, list[str]], name: str, item_count: int) -> int | None:
    try:
        index = int(form.get(name, [""])[0])
    except ValueError:
        return None
    if 0 <= index < item_count:
        return index
    return None


def _safe_int(value: str, default: int) -> int:
    try:
        return int(value)
    except ValueError:
        return default


def _dom_safe_id(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", value)


def rule_action_message(action: str) -> str:
    return {
        "add_rule": "Kural oluşturuldu",
        "delete_rule": "Kural silindi",
        "save_rule": "Kural kaydedildi",
    }.get(action, "Kural güncellendi")


def refresh_message(config: AppConfig, rule: PublishRule) -> str:
    if config.publish_mode == "qradar":
        return f"{rule.reference_set} QRadar'dan güncellendi"
    return f"{rule.reference_set} yerel dosyadan güncellendi"


def _str_value(form: dict[str, list[str]], name: str, default: str) -> str:
    value = form.get(name, [default])[0].strip()
    return value or default


def _int_value(form: dict[str, list[str]], name: str, default: int) -> int:
    try:
        return max(1, int(form.get(name, [str(default)])[0]))
    except ValueError:
        return default


def _choice_value(form: dict[str, list[str]], name: str, choices: set[str], default: str) -> str:
    value = form.get(name, [default])[0]
    return value if value in choices else default


def _bool_value(form: dict[str, list[str]], name: str, default: bool) -> bool:
    if name not in form and f"{name}_present" not in form:
        return default
    return form.get(name, ["off"])[0] == "on"


def auto_sync_loop(config_path: Path) -> None:
    import time

    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.publisher import FilePublisher, MultiQRadarPublisher
    from qradar_cti_sync.sync import run_sync_cycle

    while True:
        try:
            config = load_or_default_config(config_path)
            if not config.scheduler_enabled:
                time.sleep(60)
                continue
            source_client = SourceClient(verify_tls=config.qradar.verify_tls)

            if config.publish_mode == "qradar":
                with default_session_factory()() as session:
                    publisher = MultiQRadarPublisher.from_registry(session)
            else:
                publisher = FilePublisher()

            def _on_aggregated(aggregated: dict, config=config) -> None:
                write_scan_snapshot(
                    config, list(aggregated.get("ip", {}).values()), list(aggregated.get("domain", {}).values())
                )

            state_payload = run_sync_cycle(
                config, source_client, publisher, dry_run=False, on_aggregated=_on_aggregated
            )
            if config.publish_mode == "qradar":
                published_rule_names = {
                    rule_name
                    for rule_name, count in state_payload.get("publish_rule_counts", {}).items()
                    if count
                }
                if any(
                    rule.name in published_rule_names and not rule.reference_set_created
                    for rule in config.publish_rules
                ):
                    apply_config_update(
                        config_path,
                        lambda fresh: mark_reference_sets_created(fresh, published_rule_names),
                    )
            time.sleep(max(60, config.poll_interval_seconds))
        except Exception as e:
            print(f"Background sync error: {e}")
            time.sleep(60)


_BACKUP_INTERVAL_SECONDS = 24 * 3600
_BACKUP_KEEP_COUNT = 30


def _backups_enabled() -> bool:
    return os.environ.get("QRADAR_CTI_SYNC_BACKUP_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}


def _cre_enabled() -> bool:
    return os.environ.get("QRADAR_CTI_SYNC_CRE_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}


def _backup_dir() -> Path:
    return Path(os.environ.get("QRADAR_CTI_SYNC_BACKUP_DIR", "backups"))


def backup_config_once(config_path: Path) -> Path | None:
    if not config_path.exists():
        return None
    backup_dir = _backup_dir()
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    destination = backup_dir / f"{config_path.stem}-{stamp}{config_path.suffix}"
    with _CONFIG_LOCK:
        shutil.copy2(config_path, destination)
    _prune_old_backups(backup_dir, config_path)
    return destination


def _prune_old_backups(backup_dir: Path, config_path: Path) -> None:
    # Filenames are "{stem}-{UTC timestamp}{suffix}" -- lexicographic sort
    # equals chronological sort, so this needs no timestamp parsing.
    pattern = f"{config_path.stem}-*{config_path.suffix}"
    backups = sorted(backup_dir.glob(pattern), key=lambda p: p.name)
    excess = len(backups) - _BACKUP_KEEP_COUNT
    for stale in backups[: max(0, excess)]:
        stale.unlink(missing_ok=True)


def config_backup_loop(config_path: Path) -> None:
    while True:
        try:
            backup_config_once(config_path)
        except Exception as e:
            print(f"Background backup error: {e}")
        time.sleep(_BACKUP_INTERVAL_SECONDS)


def run_web_server(config_path: Path, host: str, port: int) -> None:
    from qradar_cti_sync.db import default_session_factory
    from qradar_cti_sync.instance_registry import migrate_legacy_targets

    with default_session_factory()() as session:
        created = migrate_legacy_targets(session, config_path)
    for name, env_var in created:
        print(f"Migrated legacy QRadar target '{name}' -> instance registry. Set {env_var} with its API token.")

    sync_thread = threading.Thread(target=auto_sync_loop, args=(config_path,), daemon=True)
    sync_thread.start()
    if _backups_enabled():
        backup_thread = threading.Thread(target=config_backup_loop, args=(config_path,), daemon=True)
        backup_thread.start()
    if _cre_enabled():
        try:
            from qradar_cti_sync.cre_compare.app import run_cre_server

            cre_thread = threading.Thread(target=run_cre_server, daemon=True)
            cre_thread.start()
        except ImportError as exc:
            print(
                f"CRE comparator enabled but dependencies missing ({exc}); "
                f"install with: pip install 'qradar-cti-sync[cre]'"
            )

    class Handler(WebHandler):
        app_config_path = config_path

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"QRadar CTI Sync web UI listening on http://{host}:{port}")
    server.serve_forever()


def enabled_source_count(config: AppConfig) -> int:
    # Excludes sources whose name is no longer in BUILTIN_SOURCES (removed or
    # renamed catalog entries) — those linger in a saved config but the
    # Beslemeler screen never shows them, so counting them would report more
    # "enabled" feeds than an operator can actually see or turn off.
    builtin = sum(1 for source in config.sources if source.enabled and source.name in BUILTIN_SOURCES)
    custom = sum(1 for custom in config.custom_sources if custom.enabled)
    return builtin + custom


def enabled_rule_count(config: AppConfig) -> int:
    return sum(1 for rule in config.publish_rules if rule.enabled)


def locked_rule_count(config: AppConfig) -> int:
    return sum(1 for rule in config.publish_rules if rule.enabled and rule.reference_set_created)


def draft_rule_count(config: AppConfig) -> int:
    return sum(1 for rule in config.publish_rules if rule.enabled and not rule.reference_set_created)


def load_last_run_state(config: AppConfig) -> dict:
    return load_state(Path(config.output_dir) / "last_run.json")


def target_readiness_issue(instance: Instance) -> str:
    """Returns "" when ready to publish, otherwise a short reason code the
    UI turns into a specific badge: "url" (still empty/a placeholder) or
    "token" (a real base_url, but the named environment variable isn't
    set)."""
    if not instance.base_url or "example" in instance.base_url:
        return "url"
    if resolve_token(instance) is None:
        return "token"
    return ""


def target_is_configured(instance: Instance) -> bool:
    return target_readiness_issue(instance) == ""


def ready_target_count(config: AppConfig) -> int:
    return sum(1 for instance in _list_instances() if target_is_configured(instance))


def filter_reference_rows(rows: list[ReferenceSetRow], search: str) -> list[ReferenceSetRow]:
    needle = search.strip().lower()
    if not needle:
        return rows
    return [
        row
        for row in rows
        if needle in row.value.lower() or needle in row.source.lower()
    ]


def publishable_values(preview: PreviewResult, indicator_type: str) -> set[str]:
    return {
        item.value
        for items in preview.rule_matches.values()
        for item in items
        if item.indicator_type == indicator_type
    }


def relative_time_label(epoch: float | int | None) -> str:
    if not epoch:
        return "hiç"
    elapsed = int(time.time()) - int(epoch)
    if elapsed < 60:
        return "az önce"
    if elapsed < 3600:
        return f"{elapsed // 60} dakika önce"
    if elapsed < 86400:
        return f"{elapsed // 3600} saat önce"
    return f"{elapsed // 86400} gün önce"


LARGE_PUBLISH_BATCH_THRESHOLD = 10_000

TAB_TITLES = {
    "panel": "Panel",
    "beslemeler": "Beslemeler",
    "cti-verisi": "CTI Verisi",
    "kurallar": "Kurallar",
    "yayinla": "Gözden Geçir ve Yayınla",
    "referans-setleri": "Referans Setleri",
    "tum-referans-setleri": "Tüm Referans Setleri",
    "kural-karsilastirma": "Kural Karşılaştırma",
    "gelismis": "Gelişmiş",
    "audit": "Audit",
}
TAB_KEYS = list(TAB_TITLES)


def handle_post_action(
    form: dict[str, list[str]], params: dict[str, str], config_path: Path
) -> tuple[AppConfig, str, str, PreviewResult | None]:
    current = load_or_default_config(config_path)
    config = config_from_form(form, current)
    action = params.get("action", "")
    tab = params.get("tab", "panel")
    message = ""
    preview: PreviewResult | None = None

    if action in {"add_rule", "delete_rule", "save_rule"}:
        config = apply_rule_action(form, config)
        with _CONFIG_LOCK:
            save_config(config, config_path)
        message = rule_action_message(action)
        tab = "kurallar"

    elif action == "add_rule_from_filter":
        config, message = add_rule_from_filter(config, form)
        with _CONFIG_LOCK:
            save_config(config, config_path)
        tab = "kurallar"

    elif action in {"add_custom_source", "delete_custom_source", "update_custom_source"}:
        if action == "add_custom_source":
            config, message = add_custom_source(config, form)
        elif action == "update_custom_source":
            name = params.get("custom_source_name", "")
            config = update_custom_source(config, form)
            message = f"'{name}' güncellendi" if name else "Besleme seçilmedi"
        else:
            name = params.get("custom_source_name", "")
            config = delete_custom_source(config, name)
            message = f"'{name}' kaldırıldı" if name else "Besleme seçilmedi"
        with _CONFIG_LOCK:
            save_config(config, config_path)
        tab = "beslemeler"

    elif action == "test_custom_feed":
        message = test_custom_feed_fetch(form, config.qradar.verify_tls)
        tab = "beslemeler"

    elif action == "save_sources":
        with _CONFIG_LOCK:
            save_config(config, config_path)
        message = "Besleme ayarları kaydedildi"
        tab = "beslemeler"

    elif action == "save_targets" or "add_target" in params:
        save_instances_from_form(form)
        message = "QRadar hedefleri kaydedildi"
        tab = "gelismis"

    elif action == "save_scheduler":
        with _CONFIG_LOCK:
            save_config(config, config_path)
        message = "Zamanlayıcı ayarı kaydedildi"
        tab = "gelismis"

    elif action == "add_global_excluded_value":
        value = params.get("global_value", "").strip()
        if value:
            config = apply_config_update(config_path, lambda fresh: add_global_excluded_value(fresh, value))
            message = f"{value} artık hiçbir kuralda yayınlanmayacak"
        else:
            message = "Değer boş olamaz"

    elif action == "remove_global_excluded_value":
        value = params.get("global_value", "")
        config = apply_config_update(config_path, lambda fresh: remove_global_excluded_value(fresh, value))
        message = f"{value} dışlama listesinden çıkarıldı" if value else "Değer bulunamadı"

    elif action in {"tara", "publish_file", "publish_qradar"}:
        with _CONFIG_LOCK:
            save_config(config, config_path)
        preview = collect_preview(config, SourceClient(verify_tls=config.qradar.verify_tls))
        save_scan_snapshot(config, preview)
        message = "Tarama tamamlandı"
        if action in {"publish_file", "publish_qradar"}:
            rule_matches = {
                rule_name: {item.value: item for item in items}
                for rule_name, items in preview.rule_matches.items()
            }
            try:
                if action == "publish_qradar":
                    if not _bool_value(form, "qradar_publish_confirm", False):
                        message = "Gönderim yapılmadı. Önce kapsamı gözden geçirip onaylayın."
                    else:
                        from qradar_cti_sync.db import default_session_factory

                        with default_session_factory()() as session:
                            qradar_publisher = MultiQRadarPublisher.from_registry(session)
                        ip_count, domain_count = qradar_publisher.publish_rules(config, rule_matches)
                        published_rule_names = {
                            rule.name
                            for rule in config.publish_rules
                            if rule.enabled and rule_matches.get(rule.name)
                        }
                        config = apply_config_update(
                            config_path,
                            lambda fresh: mark_reference_sets_created(fresh, published_rule_names),
                        )
                        message = f"{ip_count} IP ve {domain_count} domain QRadar'a gönderildi"
                        if qradar_publisher.skipped_rules:
                            skipped_names = ", ".join(name for name, _target in qradar_publisher.skipped_rules)
                            message += f" — atlanan kurallar (token ayarlanmadı): {skipped_names}"
                else:
                    ip_count, domain_count = FilePublisher().publish_rules(config, rule_matches)
                    message = f"{ip_count} IP ve {domain_count} domain dosyaya yazıldı ({config.file_output_path})"
            except Exception as exc:
                message = str(exc)
        if tab not in {"yayinla", "cti-verisi"}:
            tab = "yayinla"

    elif action in {
        "add_reference_values",
        "delete_reference_value",
        "refresh_reference_set",
        "restore_excluded_value",
    }:
        reference_set = params.get("reference_set", "")
        value = params.get("reference_value", "")
        raw_values = params.get("reference_values", "")
        rule = selected_reference_rule(config, reference_set)
        if action == "add_reference_values" and rule and raw_values:
            try:
                message = add_reference_values(config, rule, raw_values)
            except Exception as exc:
                message = str(exc)
        elif action == "delete_reference_value" and rule and value:
            try:
                message = delete_reference_value(config, rule, value)
                config = apply_config_update(
                    config_path, lambda fresh: add_excluded_value(fresh, rule.name, value)
                )
            except Exception as exc:
                message = str(exc)
        elif action == "restore_excluded_value" and rule and value:
            config = apply_config_update(
                config_path, lambda fresh: remove_excluded_value(fresh, rule.name, value)
            )
            message = f"{value} artık yeniden yayınlanabilir"
        elif action == "refresh_reference_set" and rule:
            message = refresh_message(config, rule)
            if config.publish_mode == "qradar":
                content = load_reference_set_content(config, rule)
                if content and not content.error:
                    config = apply_config_update(
                        config_path, lambda fresh: mark_reference_sets_created(fresh, {rule.name})
                    )
        # "Hariç tutulanlar" (excluded values) is shown on both Kurallar and
        # Referans Setleri, so restoring one should return to wherever the
        # operator submitted the form from; the other reference-set actions
        # (add/delete a value, refresh) only exist on Referans Setleri.
        if action != "restore_excluded_value":
            tab = "referans-setleri"

    elif action in {
        "create_instance_refset",
        "add_instance_refset_values",
        "delete_instance_refset_value",
        "delete_instance_refset",
    }:
        instance_name = params.get("instance", "")
        set_name = params.get("set", "") or params.get("new_set_name", "")
        instance = next((i for i in _list_instances() if i.name == instance_name), None)
        if instance is None:
            message = f"QRadar hedefi bulunamadı: {instance_name}"
        else:
            try:
                if action == "create_instance_refset":
                    new_name = params.get("new_set_name", "").strip()
                    element_type = _choice_value(form, "new_set_element_type", {"IP", "ALN"}, "IP")
                    ttl = params.get("new_set_ttl", "").strip() or None
                    message = create_instance_reference_set(instance, new_name, element_type, ttl)
                    if new_name and message == f"{new_name} oluşturuldu":
                        set_name = new_name
                elif action == "add_instance_refset_values":
                    message = add_instance_reference_values(instance, set_name, params.get("reference_values", ""))
                elif action == "delete_instance_refset_value":
                    value = params.get("reference_value", "")
                    if value:
                        message = delete_instance_reference_value(instance, set_name, value)
                elif action == "delete_instance_refset":
                    message = delete_instance_reference_set(instance, set_name)
                    set_name = ""
            except Exception as exc:
                message = str(exc)
        # Mutates the same dict do_POST re-renders with afterward (not a
        # rebind -- a new dict here wouldn't be visible to the caller).
        # For add/delete-value the submitted set name is already right;
        # only create (lands on the new set's detail view) and
        # delete-whole-set (bounces back to the list) actually change it.
        params["set"] = set_name
        tab = "tum-referans-setleri"

    elif action == "cre_collect_now":
        message = collect_now_cre()
        tab = "kural-karsilastirma"

    elif action == "set_admin_credential":
        message = set_admin_credential_from_form(form)
        tab = "gelismis"

    else:
        with _CONFIG_LOCK:
            save_config(config, config_path)
        if not message:
            message = "Kaydedildi"

    return config, tab, message, preview


def render_tab_panel(
    config: AppConfig, tab: str, params: dict[str, str], preview: PreviewResult | None
) -> str:
    if tab == "beslemeler":
        return render_beslemeler_tab(config, params)
    if tab == "cti-verisi":
        return render_cti_verisi_tab(config, params)
    if tab == "kurallar":
        return render_kurallar_tab(config, params)
    if tab == "yayinla":
        return render_yayinla_tab(config, params, preview)
    if tab == "referans-setleri":
        return render_referans_setleri_tab(config, params)
    if tab == "tum-referans-setleri":
        return render_tum_referans_setleri_tab(config, params)
    if tab == "kural-karsilastirma":
        return render_kural_karsilastirma_tab(config, params)
    if tab == "gelismis":
        return render_gelismis_tab(config, params)
    if tab == "audit":
        return render_audit_tab(config, params)
    return render_panel_tab(config)


class WebHandler(BaseHTTPRequestHandler):
    app_config_path = Path("config/qradar_cti_sync.json")

    def _is_ajax(self) -> bool:
        return self.headers.get("X-SOC-Fetch") == "1"

    def _session_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie", "")
        for part in cookie_header.split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE_NAME:
                return value or None
        return None

    def _is_authenticated(self) -> bool:
        if not auth_required():
            return True
        return session_is_valid(self._session_token())

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/logout":
            actor = session_username(self._session_token()) or "-"
            clear_session(self._session_token())
            append_audit_entry(load_or_default_config(self.app_config_path), actor, "logout", "Çıkış yapıldı")
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header(
                "Set-Cookie", f"{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            )
            self.end_headers()
            return
        if parsed.path == "/cre" or parsed.path.startswith("/cre/"):
            self._proxy_to_cre("GET", parsed)
            return
        if not self._is_authenticated():
            self._send_html(render_login_page())
            return
        if parsed.path != "/":
            self.send_error(404)
            return
        query = parse_qs(parsed.query)
        params = {key: values[0] for key, values in query.items()}
        tab = params.get("tab", "panel")
        if tab not in TAB_KEYS:
            tab = "panel"
        config = load_or_default_config(self.app_config_path)
        panel_html = render_tab_panel(config, tab, params, None)
        self._respond(config, tab, panel_html, "")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/cre" or parsed.path.startswith("/cre/"):
            self._proxy_to_cre("POST", parsed)
            return
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        if parsed.path == "/login":
            submitted_username = _str_value(form, "username", "")
            submitted_password = _str_value(form, "password", "")
            credentials_ok = verify_credentials(submitted_username, submitted_password)
            audit_config = load_or_default_config(self.app_config_path)
            if credentials_ok:
                token = create_session(submitted_username)
                append_audit_entry(audit_config, submitted_username, "login", "Giriş başarılı")
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header(
                    "Set-Cookie", f"{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax"
                )
                self.end_headers()
            else:
                append_audit_entry(
                    audit_config, submitted_username or "-", "login_failed", "Kullanıcı adı veya şifre hatalı"
                )
                self._send_html(render_login_page(error="Kullanıcı adı veya şifre hatalı"))
            return
        if not self._is_authenticated():
            self._send_html(render_login_page())
            return
        params = {key: values[0] for key, values in form.items()}
        config, tab, message, preview = handle_post_action(form, params, self.app_config_path)
        # "+ Hedef ekle" submits add_target=1 with no action= field (a second
        # submit button in the targets form) -- mirror handle_post_action's
        # own dispatch condition so this doesn't silently go unlogged.
        action = params.get("action", "") or ("add_target" if "add_target" in params else "")
        if action:
            actor = session_username(self._session_token()) or "-"
            append_audit_entry(config, actor, action, message)
        if tab not in TAB_KEYS:
            tab = "panel"
        panel_html = render_tab_panel(config, tab, params, preview)
        self._respond(config, tab, panel_html, message)

    def _respond(self, config: AppConfig, tab: str, panel_html: str, message: str) -> None:
        if self._is_ajax():
            self._send_json({"tab": tab, "message": message, "panel_html": panel_html})
        else:
            self._send_html(render_page(config, tab, panel_html, message))

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _send_json(self, payload: dict) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _proxy_to_cre(self, method: str, parsed) -> None:
        # Single address, single session: forward anything under /cre to the
        # internal FastAPI/uvicorn comparator server (a separate process
        # thread, listening on 127.0.0.1 only -- see run_web_server). The
        # browser only ever talks to this port; the qcs_session cookie
        # already on the request works for both halves of the app since
        # it's forwarded as-is, no separate login needed.
        if not self._is_authenticated():
            self._send_html(render_login_page())
            return

        import http.client

        from qradar_cti_sync.cre_compare.config import cre_port

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else None

        upstream_path = parsed.path[len("/cre"):] or "/"
        if parsed.query:
            upstream_path += f"?{parsed.query}"

        skip_request_headers = {"host", "content-length", "connection", "accept-encoding"}
        forward_headers = {k: v for k, v in self.headers.items() if k.lower() not in skip_request_headers}
        if body is not None:
            forward_headers["Content-Length"] = str(len(body))

        try:
            conn = http.client.HTTPConnection("127.0.0.1", cre_port(), timeout=30)
            try:
                conn.request(method, upstream_path, body=body, headers=forward_headers)
                resp = conn.getresponse()
                resp_body = resp.read()
                status = resp.status
                # Content-Length/Transfer-Encoding are recomputed below from
                # the buffered resp_body, not forwarded as-is -- resp.read()
                # already de-chunks a chunked upstream response into one
                # complete buffer, so relaying a stale Transfer-Encoding:
                # chunked header while sending a fixed-length body would
                # break the browser's parsing. Connection is hop-by-hop,
                # left to BaseHTTPRequestHandler's own response machinery.
                skip_response_headers = {"content-length", "transfer-encoding", "connection"}
                resp_headers = [(k, v) for k, v in resp.getheaders() if k.lower() not in skip_response_headers]
            finally:
                conn.close()
        except OSError as exc:
            body_bytes = (
                "<h1>CRE Karşılaştırma bu kurulumda etkin değil</h1>"
                f"<p>{html.escape(str(exc))}</p>"
            ).encode("utf-8")
            self.send_response(503)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
            return

        self.send_response(status)
        for name, value in resp_headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)

    def log_message(self, format: str, *args: Any) -> None:
        return


def render_login_page(error: str = "") -> str:
    error_html = f'<div class="login-error">{html.escape(error)}</div>' if error else ""
    return f"""<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QRadar CTI Sync — Giriş</title>
  <style>{CSS}</style>
</head>
<body class="login-body">
  <div class="login-card">
    <div class="login-logo">
      <span class="login-logo-text">QRadar CTI Sync</span>
    </div>
    <div class="login-title">Operatör girişi</div>
    <div class="login-sub">Bu ekran QRadar referans setlerine yazma erişimini yönetir.</div>
    {error_html}
    <form method="post" action="/login">
      <div class="form-group">
        <label class="form-label">Kullanıcı adı</label>
        <input class="form-input" type="text" name="username" autocomplete="username" autofocus>
      </div>
      <div class="form-group">
        <label class="form-label">Şifre</label>
        <input class="form-input" type="password" name="password" autocomplete="current-password">
      </div>
      <div style="margin-top:14px">
        <button type="submit" class="btn btn-primary" style="width:100%">Giriş yap</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def nav_item(tab: str, active_tab: str) -> str:
    active = " active" if tab == active_tab else ""
    return (
        f'<button class="nav-btn{active}" data-tab="{tab}" type="button">'
        f"<span>{html.escape(TAB_TITLES[tab])}</span></button>"
    )


def render_page(config: AppConfig, active_tab: str, panel_html: str, message: str) -> str:
    daily_flow = [
        "panel",
        "beslemeler",
        "cti-verisi",
        "kurallar",
        "yayinla",
        "referans-setleri",
        "tum-referans-setleri",
        "kural-karsilastirma",
    ]
    nav_html = "".join(nav_item(tab, active_tab) for tab in daily_flow)
    gelismis_html = nav_item("gelismis", active_tab)
    audit_html = nav_item("audit", active_tab)
    sections = "".join(
        f'<section id="tab-{tab}" class="tab-panel{" active" if tab == active_tab else ""}">'
        f'{panel_html if tab == active_tab else ""}'
        "</section>"
        for tab in TAB_KEYS
    )
    logout_html = (
        '<button class="nav-btn" type="button" onclick="location.href=\'/logout\'"><span>Çıkış yap</span></button>'
        if auth_required()
        else ""
    )
    return f"""<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QRadar CTI Sync</title>
  <style>{CSS}</style>
</head>
<body>
  <div class="app">
    <aside class="sidebar">
      <div class="sidebar-logo">
        <svg class="sidebar-logo-icon" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 2.2 4.5 5v6.1c0 5.1 3.3 9.1 7.5 10.7 4.2-1.6 7.5-5.6 7.5-10.7V5L12 2.2z" fill="#5E6AD2"/>
          <path d="M8.7 12.3l2.1 2.1 4.5-4.5" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        QRadar CTI Sync
      </div>
      <div class="sidebar-section">{nav_html}</div>
      <div class="sidebar-bottom">
        <div class="sidebar-divider"></div>
        {gelismis_html}
        {audit_html}
        {logout_html}
      </div>
    </aside>
    <div class="main-content">
      <div class="topbar">
        <span class="topbar-title">{html.escape(TAB_TITLES.get(active_tab, ""))}</span>
        <span class="status-msg">{html.escape(message)}</span>
      </div>
      <div class="page-content">
        {sections}
      </div>
    </div>
  </div>
  <script>{INTERACTIVE_JS}</script>
</body>
</html>"""


def _panel_todo_items(config: AppConfig, state: dict) -> list[dict]:
    items: list[dict] = []
    if enabled_source_count(config) == 0:
        items.append({"badge": "badge-danger", "label": "Besleme", "title": "Henüz aktif besleme yok", "tab": "beslemeler"})
    if enabled_rule_count(config) == 0:
        items.append({"badge": "badge-danger", "label": "Kural", "title": "Henüz kural tanımlanmadı", "tab": "kurallar"})
    draft = draft_rule_count(config)
    if draft:
        items.append(
            {
                "badge": "badge-warning",
                "label": "Kural",
                "title": f"{draft} kural taslak halinde — QRadar'da referans seti henüz oluşturulmadı",
                "tab": "kurallar",
            }
        )
    if not state.get("last_run_epoch") and enabled_rule_count(config):
        items.append({"badge": "badge-info", "label": "Tarama", "title": "Hiç tarama yapılmadı", "tab": "yayinla"})
    stale = state.get("stale_sources", {})
    if stale:
        items.append(
            {
                "badge": "badge-warning",
                "label": "Besleme",
                "title": f"{len(stale)} besleme uzun süredir güncellenmedi",
                "tab": "beslemeler",
            }
        )
    errors = state.get("source_errors", {})
    if errors:
        items.append(
            {
                "badge": "badge-danger",
                "label": "Hata",
                "title": f"{len(errors)} beslemede hata var",
                "tab": "beslemeler",
            }
        )
    if config.publish_mode == "qradar" and ready_target_count(config) < len(_list_instances()):
        items.append(
            {
                "badge": "badge-warning",
                "label": "Hedef",
                "title": "Bazı QRadar hedefleri henüz yapılandırılmadı",
                "tab": "gelismis",
            }
        )
    return items


def _render_todo_item(item: dict) -> str:
    return f"""
    <a class="mywork-item" href="/?tab={html.escape(item['tab'])}" data-nav>
      <span class="badge {item['badge']}">{html.escape(item['label'])}</span>
      <span class="mywork-title">{html.escape(item['title'])}</span>
    </a>"""


def render_panel_tab(config: AppConfig) -> str:
    state = load_last_run_state(config)
    last_run_epoch = state.get("last_run_epoch")

    todo_items = _panel_todo_items(config, state)
    todo_html = "".join(_render_todo_item(item) for item in todo_items)
    if not todo_html:
        todo_html = '<div class="mywork-empty">Her şey yolunda — yapılacak bir şey yok.</div>'

    ready_targets = ready_target_count(config)
    total_targets = len(_list_instances())
    target_dot = "var(--green)" if total_targets and ready_targets == total_targets else "var(--amber)"

    kpi_html = f"""
    <div class="kpi-modules">
      <div class="kpi-module">
        <div class="kpi-module-hdr">
          <div class="kpi-module-name"><span class="kpi-module-dot" style="background:var(--accent)"></span>Beslemeler</div>
        </div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val">{enabled_source_count(config)}</div><div class="kpi-stat-lbl">aktif besleme</div></div>
        </div>
      </div>
      <div class="kpi-module">
        <div class="kpi-module-hdr">
          <div class="kpi-module-name"><span class="kpi-module-dot" style="background:var(--green)"></span>Kurallar</div>
        </div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val">{locked_rule_count(config)}</div><div class="kpi-stat-lbl">QRadar'da hazır</div></div>
          <div class="kpi-stat"><div class="kpi-stat-val" style="color:var(--amber)">{draft_rule_count(config)}</div><div class="kpi-stat-lbl">taslak</div></div>
        </div>
      </div>
      <div class="kpi-module">
        <div class="kpi-module-hdr">
          <div class="kpi-module-name"><span class="kpi-module-dot" style="background:{target_dot}"></span>QRadar Hedefleri</div>
        </div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val">{ready_targets}/{total_targets}</div><div class="kpi-stat-lbl">bağlantı hazır</div></div>
        </div>
      </div>
      <div class="kpi-module">
        <div class="kpi-module-hdr">
          <div class="kpi-module-name"><span class="kpi-module-dot" style="background:var(--blue)"></span>Son Tarama</div>
        </div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val" style="font-size:15px">{html.escape(relative_time_label(last_run_epoch))}</div><div class="kpi-stat-lbl">{html.escape(config.publish_mode)} modu</div></div>
        </div>
      </div>
    </div>"""

    return f"""
    <div class="page-header"><h1 class="page-title">Genel bakış</h1></div>
    {kpi_html}
    <div class="mywork">
      <div class="mywork-col">
        <div class="mywork-hdr">Yapılacaklar <span class="mywork-count">{len(todo_items)}</span></div>
        <div class="mywork-list">{todo_html}</div>
      </div>
      <div class="mywork-col">
        <div class="mywork-hdr">Nasıl çalışır</div>
        <div class="mywork-list">
          <div class="mywork-item" style="cursor:default">
            <span class="mywork-type" style="color:var(--accent)">1</span>
            <span class="mywork-title">Beslemeler'den istihbarat kaynaklarını seç</span>
          </div>
          <div class="mywork-item" style="cursor:default">
            <span class="mywork-type" style="color:var(--accent)">2</span>
            <span class="mywork-title">Kurallar'da hangi IOC'ların hangi listeye gideceğini belirle</span>
          </div>
          <div class="mywork-item" style="cursor:default">
            <span class="mywork-type" style="color:var(--accent)">3</span>
            <span class="mywork-title">Gözden Geçir ve Yayınla'da tara, onayla, gönder</span>
          </div>
        </div>
      </div>
    </div>"""


def render_beslemeler_tab(config: AppConfig, params: dict[str, str]) -> str:
    selected_source = params.get("kaynak", "")
    if selected_source and selected_source in BUILTIN_SOURCES:
        return render_kaynak_detay(config, selected_source)

    state = load_last_run_state(config)
    counts = state.get("source_counts", {})
    errors = state.get("source_errors", {})
    stale = state.get("stale_sources", {})

    ip_names = sorted(name for name, d in BUILTIN_SOURCES.items() if d.indicator_hint == "ip")
    domain_names = sorted(name for name, d in BUILTIN_SOURCES.items() if d.indicator_hint != "ip")
    ip_rows = "".join(render_builtin_source_row(config, name, counts, errors, stale) for name in ip_names)
    domain_rows = "".join(render_builtin_source_row(config, name, counts, errors, stale) for name in domain_names)

    custom_section = ""
    if config.custom_sources:
        custom_rows = "".join(render_custom_source_row(custom) for custom in config.custom_sources)
        custom_section = f"""
        <div class="settings-panel">
          <div class="settings-panel-header"><span class="settings-panel-title">Özel beslemeler</span></div>
          <ul class="settings-list">{custom_rows}</ul>
        </div>"""

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Beslemeler</h1>
        <p class="page-subtitle">Hangi istihbarat kaynaklarını kullanacağını seç. İsme tıklayarak içeriğine göz atabilirsin.</p>
      </div>
    </div>
    <form method="post" class="settings-panel">
      <input type="hidden" name="tab" value="beslemeler">
      <input type="hidden" name="sources_present" value="1">
      <div class="settings-panel-header">
        <span class="settings-panel-title">Hazır beslemeler ({enabled_source_count(config)} aktif)</span>
        <button type="submit" name="action" value="save_sources" class="btn btn-primary">Kaydet</button>
      </div>
      <details class="disclosure">
        <summary>IP beslemeleri ({len(ip_names)})</summary>
        <div class="disclosure-body"><div class="kaynak-grid">{ip_rows}</div></div>
      </details>
      <details class="disclosure">
        <summary>Domain beslemeleri ({len(domain_names)})</summary>
        <div class="disclosure-body"><div class="kaynak-grid">{domain_rows}</div></div>
      </details>
    </form>
    {custom_section}
    {render_yeni_besleme_formu()}
    """


def render_builtin_source_row(
    config: AppConfig, name: str, counts: dict, errors: dict, stale: dict
) -> str:
    definition = BUILTIN_SOURCES[name]
    source_config = next((item for item in config.sources if item.name == name), None)
    enabled = source_config.enabled if source_config else True
    count = counts.get(name, 0)
    err = errors.get(name, "")
    stale_msg = stale.get(name, "")

    if err:
        status = f'<span class="badge badge-danger" title="{html.escape(err)}">Hata</span>'
    elif stale_msg:
        status = f'<span class="badge badge-warning" title="{html.escape(stale_msg)}">Bayat</span>'
    elif count:
        status = f'<span class="badge badge-success">{count:,} değer</span>'
    else:
        status = '<span class="badge badge-neutral">Bekliyor</span>'
    return f"""
    <div class="kaynak-grid-item" title="{html.escape(definition.description)}">
      <label class="check toggle">
        <input type="checkbox" name="sources" value="{html.escape(name)}" {"checked" if enabled else ""}>
        <span class="toggle-track"></span>
      </label>
      <a href="/?tab=beslemeler&amp;kaynak={html.escape(name)}" data-nav class="cell-link kaynak-grid-name">{html.escape(name)}</a>
      {status}
    </div>"""


def render_kaynak_detay(config: AppConfig, name: str) -> str:
    definition = BUILTIN_SOURCES[name]
    source_config = next((item for item in config.sources if item.name == name), None) or SourceConfig(
        name=name,
        weight=definition.default_weight,
        min_confidence=definition.default_weight,
        interval_seconds=definition.default_interval_seconds,
    )
    error_html = ""
    records = []
    try:
        records = SourceClient(timeout=10, verify_tls=config.qradar.verify_tls).fetch(source_config)
    except Exception as exc:
        error_html = f'<div class="form-error">İçerik alınamadı: {html.escape(str(exc))}</div>'
    rows = "".join(
        f"<tr><td>{html.escape(r.value)}</td><td>{html.escape(r.indicator_type)}</td></tr>"
        for r in records[:200]
    )
    if not rows:
        rows = '<tr><td colspan="2" class="text-muted">Bu beslemede hiç değer bulunamadı.</td></tr>'
    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">{html.escape(name)}</h1>
        <p class="page-subtitle">{html.escape(definition.description)}</p>
        <p class="page-subtitle">İlk 200 değerin canlı önizlemesi — <a href="{html.escape(definition.url)}" target="_blank" rel="noopener" style="color:var(--accent)">kaynağı aç</a></p>
      </div>
      <a class="btn btn-secondary" href="/?tab=beslemeler" data-nav>Geri</a>
    </div>
    {error_html}
    <div class="kpi-modules">
      <div class="kpi-module">
        <div class="kpi-module-hdr"><div class="kpi-module-name">Toplam</div></div>
        <div class="kpi-module-stats"><div class="kpi-stat"><div class="kpi-stat-val">{len(records):,}</div><div class="kpi-stat-lbl">değer</div></div></div>
      </div>
      <div class="kpi-module">
        <div class="kpi-module-hdr"><div class="kpi-module-name">Tip</div></div>
        <div class="kpi-module-stats"><div class="kpi-stat"><div class="kpi-stat-val" style="font-size:15px">{html.escape(definition.indicator_hint.upper())}</div><div class="kpi-stat-lbl">birincil</div></div></div>
      </div>
    </div>
    <div class="table-wrapper">
      <table class="table">
        <thead><tr><th>Değer</th><th>Tip</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div>"""


def render_custom_source_row(custom: CustomSourceConfig) -> str:
    return f"""
    <li>
      <form method="post" style="display:flex; align-items:center; gap:10px; flex:1; min-width:0; flex-wrap:wrap">
        <input type="hidden" name="tab" value="beslemeler">
        <input type="hidden" name="custom_source_name" value="{html.escape(custom.name)}">
        <label class="check toggle" style="flex:1; min-width:120px">
          <input type="checkbox" name="custom_enabled" {"checked" if custom.enabled else ""}>
          <span class="toggle-track"></span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{html.escape(custom.name)}</span>
        </label>
        <span class="badge {'badge-info' if custom.indicator_hint == 'ip' else 'badge-accent'}">{html.escape(custom.indicator_hint)}</span>
        <span class="badge badge-neutral">{html.escape(custom.format)}</span>
        <button type="submit" name="action" value="update_custom_source" class="btn-ghost-sm">Kaydet</button>
        <button type="submit" name="action" value="delete_custom_source" class="btn-icon danger"
          data-confirm="&quot;{html.escape(custom.name)}&quot; beslemesini kaldıralım mı?" onclick="return confirmDelete(this)">✕</button>
      </form>
    </li>"""


def render_yeni_besleme_formu() -> str:
    return """
    <div class="settings-panel">
      <div class="settings-panel-header"><span class="settings-panel-title">Özel besleme ekle</span></div>
      <div style="padding:16px">
        <p class="page-subtitle" style="margin-bottom:14px">Herhangi bir URL'den IP/domain listesi çekebilirsin. Eklemeden önce test et.</p>
        <form method="post" class="form-grid">
          <input type="hidden" name="tab" value="beslemeler">
          <div class="form-group">
            <label class="form-label">Besleme adı</label>
            <input class="form-input" name="new_custom_name" placeholder="örn. kendi_listem">
          </div>
          <div class="form-group">
            <label class="form-label">URL</label>
            <input class="form-input" name="new_custom_url" placeholder="https://...">
          </div>
          <div class="form-group">
            <label class="form-label">Format</label>
            <select class="form-input" name="new_custom_format">
              <option value="plain">Düz metin (satır başına bir değer)</option>
              <option value="csv">CSV</option>
              <option value="json">JSON</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Tip</label>
            <select class="form-input" name="new_custom_hint">
              <option value="ip">IP</option>
              <option value="domain">Domain / URL</option>
            </select>
          </div>
          <div class="form-group form-col-2">
            <details class="disclosure">
              <summary>Gelişmiş alanlar (JSON formatı için)</summary>
              <div class="disclosure-body form-grid">
                <div class="form-group">
                  <label class="form-label">JSON liste yolu (opsiyonel)</label>
                  <input class="form-input" name="new_custom_json_list_path" placeholder="örn. data.items">
                </div>
                <div class="form-group">
                  <label class="form-label">JSON değer yolu (opsiyonel)</label>
                  <input class="form-input" name="new_custom_json_value_path" placeholder="örn. indicator">
                </div>
              </div>
            </details>
          </div>
          <div class="form-col-2" style="display:flex; gap:8px; margin-top:6px">
            <button type="submit" name="action" value="test_custom_feed" class="btn btn-secondary">Test et</button>
            <button type="submit" name="action" value="add_custom_source" class="btn btn-primary">Ekle</button>
          </div>
        </form>
      </div>
    </div>"""


def filter_snapshot_items(
    snapshot: dict, indicator_type: str, required_sources: list[str], min_count: int, search: str
) -> list[dict]:
    types = [indicator_type] if indicator_type in ("ip", "domain") else ["ip", "domain"]
    required = {s for s in required_sources if s}
    needle = search.strip().lower()
    threshold = max(1, min_count)
    first_seen = snapshot.get("first_seen", {})
    result = []
    for indicator in types:
        for item in snapshot.get(indicator, []):
            sources = set(item.get("sources", []))
            if len(sources) < threshold:
                continue
            if required and not required.issubset(sources):
                continue
            if needle and needle not in item["value"].lower():
                continue
            result.append({
                "value": item["value"],
                "type": indicator,
                "sources": sorted(sources),
                "first_seen": first_seen.get(item["value"]),
            })
    result.sort(key=lambda i: (-len(i["sources"]), i["value"]))
    return result


def render_cti_deger_satiri(item: dict, is_globally_excluded: bool) -> str:
    if is_globally_excluded:
        action_cell = f"""
        <span class="badge badge-warning">Dışlandı</span>
        <form method="post" style="display:inline; margin-left:6px">
          <input type="hidden" name="tab" value="cti-verisi">
          <input type="hidden" name="global_value" value="{html.escape(item['value'])}">
          <button type="submit" name="action" value="remove_global_excluded_value" class="btn-ghost-sm">Kaldır</button>
        </form>"""
    else:
        action_cell = f"""
        <form method="post" style="margin:0">
          <input type="hidden" name="tab" value="cti-verisi">
          <input type="hidden" name="global_value" value="{html.escape(item['value'])}">
          <button type="submit" name="action" value="add_global_excluded_value" class="btn-ghost-sm"
            data-confirm="{html.escape(item['value'])} kalıcı olarak dışlansın mı? Hangi besleme bildirirse bildirsin bir daha yayınlanmaz."
            onclick="return confirmDelete(this)">Hariç tut</button>
        </form>"""
    return f"""
    <tr>
      <td>{html.escape(item['value'])}</td>
      <td>{"IP" if item['type'] == 'ip' else "Domain"}</td>
      <td class="numeric">{len(item['sources'])}</td>
      <td class="text-muted">{html.escape(', '.join(item['sources']))}</td>
      <td class="text-muted">{relative_time_label(item.get('first_seen'))}</td>
      <td>{action_cell}</td>
    </tr>"""


def render_cti_verisi_tab(config: AppConfig, params: dict[str, str]) -> str:
    snapshot = load_scan_snapshot(config)
    if snapshot is None:
        return f"""
        <div class="page-header">
          <div>
            <h1 class="page-title">CTI Verisi</h1>
            <p class="page-subtitle">Tüm aktif beslemelerden toplanan istihbaratı burada gözden geçir ve filtrele.</p>
          </div>
        </div>
        <div class="empty-state">
          Henüz tarama yapılmadı.
          <form method="post" style="margin-top:12px">
            <input type="hidden" name="tab" value="cti-verisi">
            <button type="submit" name="action" value="tara" class="btn btn-primary">Tara</button>
          </form>
        </div>"""

    list_type = params.get("list_type", "")
    list_sources = [s for s in params.get("list_sources", "").split(",") if s]
    list_min_count = _safe_int(params.get("list_min_count", "1"), 1)
    list_search = params.get("list_search", "")

    matches = filter_snapshot_items(snapshot, list_type, list_sources, list_min_count, list_search)
    scanned_at = relative_time_label(snapshot.get("scanned_at"))
    global_excluded = set(config.global_excluded_values)

    picker = render_kaynak_secici(
        config,
        list_sources,
        list_min_count,
        checkbox_name="list_sources",
        count_field_name="list_min_count",
        element_id_prefix="cti-list",
        use_hidden_join=True,
    )

    rows = "".join(render_cti_deger_satiri(item, item["value"] in global_excluded) for item in matches[:300])
    if not rows:
        rows = '<tr><td colspan="6" class="text-muted">Filtreyle eşleşen değer yok.</td></tr>'
    note = ""
    if len(matches) > 300:
        note = f'<div class="settings-panel-note">İlk 300 değer gösteriliyor, toplam {len(matches)}.</div>'
    if not list_type:
        note += '<div class="settings-panel-note">Kural olarak kaydetmek için Tip alanından IP ya da Domain seç — bir kural her zaman tek bir tip için geçerlidir.</div>'

    target_options = "".join(
        f'<option value="{html.escape(t.name)}">{html.escape(t.name)}</option>' for t in _list_instances()
    )

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">CTI Verisi</h1>
        <p class="page-subtitle">Tüm aktif beslemelerden toplanan istihbaratı gözden geçir, filtrele, beğendiğin filtreyi kural olarak kaydet. Son tarama: {scanned_at}.</p>
      </div>
      <form method="post">
        <input type="hidden" name="tab" value="cti-verisi">
        <button type="submit" name="action" value="tara" class="btn btn-secondary">Yeniden tara</button>
      </form>
    </div>

    <form method="get" class="settings-panel">
      <input type="hidden" name="tab" value="cti-verisi">
      <div style="padding:16px; display:flex; flex-direction:column; gap:14px">
        <div class="form-grid">
          <div class="form-group">
            <label class="form-label">Tip</label>
            <select class="form-input" name="list_type">
              <option value="">Hepsi</option>
              <option value="ip" {"selected" if list_type == "ip" else ""}>IP</option>
              <option value="domain" {"selected" if list_type == "domain" else ""}>Domain</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Değerlerde ara</label>
            <input class="form-input" type="text" name="list_search" value="{html.escape(list_search)}" placeholder="ör. 1.2.3.4">
          </div>
        </div>
        {picker}
        <div>
          <button type="submit" class="btn btn-secondary">Filtrele</button>
        </div>
      </div>
    </form>

    <div class="settings-panel">
      <div class="settings-panel-header">
        <span class="settings-panel-title">Eşleşen değerler ({len(matches):,})</span>
        <button type="button" class="btn btn-primary" onclick="openModal('cti-verisi-kural-modal')" {"disabled" if not matches or not list_type else ""}
          title="{'Kural her zaman tek bir tip için olur — önce Tip alanından IP ya da Domain seç.' if not list_type else ''}">Kural olarak kaydet</button>
      </div>
      <div class="table-wrapper">
        <table class="table">
          <thead><tr><th>Değer</th><th>Tip</th><th class="numeric">Kaynak sayısı</th><th>Kaynaklar</th><th>İlk görülme</th><th></th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>
    {note}

    <div class="modal-overlay" id="cti-verisi-kural-modal" style="display:none">
      <div class="modal modal-sm">
        <div class="modal-header">
          <span class="modal-title">Bu filtreyi kural olarak kaydet</span>
          <button type="button" class="modal-close" onclick="closeModal('cti-verisi-kural-modal')">&times;</button>
        </div>
        <form method="post">
          <input type="hidden" name="tab" value="kurallar">
          <input type="hidden" name="filter_type" value="{html.escape(list_type or 'ip')}">
          <input type="hidden" name="filter_sources" value="{html.escape(','.join(list_sources))}">
          <input type="hidden" name="filter_min_count" value="{list_min_count}">
          <div class="modal-body">
            <p>Şu an ekrandaki filtre ({len(matches):,} değer) yeni bir yayın kuralı olarak kaydedilecek.</p>
            <div class="form-group">
              <label class="form-label">Kural adı</label>
              <input class="form-input" name="new_rule_name" placeholder="örn. Üç beslemede görülen IP'ler" required>
            </div>
            <div class="form-group">
              <label class="form-label">Referans seti adı</label>
              <input class="form-input" name="new_reference_set" placeholder="örn. CTI_IP_UC_BESLEME" required>
            </div>
            <div class="form-group">
              <label class="form-label">Hangi QRadar'a gönderilsin</label>
              <select class="form-input" name="new_target_name">{target_options}</select>
            </div>
            <div class="form-group">
              <label class="form-label">Listede kalma süresi</label>
              <input class="form-input" name="new_time_to_live" value="7 days">
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" onclick="closeModal('cti-verisi-kural-modal')">Vazgeç</button>
            <button type="submit" name="action" value="add_rule_from_filter" class="btn btn-primary">Kural oluştur</button>
          </div>
        </form>
      </div>
    </div>"""


def render_kurallar_tab(config: AppConfig, params: dict[str, str]) -> str:
    accordion_html = "".join(
        render_kural_akordiyon_ogesi(config, index) for index in range(len(config.publish_rules))
    )
    if not accordion_html:
        accordion_html = '<div class="empty-state">Henüz kural yok. Aşağıdan hızlıca bir tane oluştur, ya da CTI Verisi ekranında bir filtre bulup "Kural olarak kaydet" de.</div>'

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Kurallar</h1>
        <p class="page-subtitle">Hangi IOC'ların hangi QRadar listesine gideceğini belirle. Her kural bir referans setini yönetir.</p>
        <p class="page-subtitle">Bir kural, CTI Verisi'nde seçtiğin bir filtreyi (hangi beslemeler, kaç tanesi) kalıcı hale getirir ve sonucun QRadar'da hangi referans setine yazılacağını belirler.</p>
      </div>
    </div>
    <div class="rule-accordion">{accordion_html}</div>
    {render_yeni_kural_formu(config)}
    """


def render_kural_akordiyon_ogesi(config: AppConfig, index: int) -> str:
    rule = config.publish_rules[index]
    lifecycle = "success" if rule.reference_set_created else "warning"
    lifecycle_label = "Hazır" if rule.reference_set_created else "Taslak"
    return f"""
    <details class="rule-accordion-item">
      <summary>
        <span class="rule-accordion-title">{html.escape(rule.reference_set)}</span>
        <span class="rule-accordion-meta">{html.escape(rule.name)} · {"açık" if rule.enabled else "kapalı"} · {rule.min_source_matches}+ kaynak</span>
        <span class="badge badge-{lifecycle}">{lifecycle_label}</span>
      </summary>
      <div class="rule-accordion-body">{render_kural_editoru(config, index)}</div>
    </details>"""




def render_haric_tutulanlar(
    rule: PublishRule,
    current_tab: str,
    extra_fields: dict[str, str] | None = None,
    data_target: str | None = None,
) -> str:
    if not rule.excluded_values:
        return ""
    hidden_extra = "".join(
        f'<input type="hidden" name="{html.escape(name)}" value="{html.escape(value)}">'
        for name, value in (extra_fields or {}).items()
    )
    target_attr = f' data-target="{html.escape(data_target)}"' if data_target else ""
    rows = "".join(
        f"""
        <div class="excluded-row">
          <span>{html.escape(value)}</span>
          <form method="post"{target_attr} style="margin:0">
            <input type="hidden" name="tab" value="{html.escape(current_tab)}">
            <input type="hidden" name="action" value="restore_excluded_value">
            <input type="hidden" name="reference_set" value="{html.escape(rule.reference_set)}">
            <input type="hidden" name="reference_value" value="{html.escape(value)}">
            {hidden_extra}
            <button type="submit" class="btn-ghost-sm">Geri al</button>
          </form>
        </div>"""
        for value in sorted(rule.excluded_values)
    )
    return f"""
    <details class="excluded-panel disclosure">
      <summary>Hariç tutulan değerler ({len(rule.excluded_values)})</summary>
      <div class="disclosure-body">
        <p class="form-hint">Bunlar Referans Setleri ekranından elle silindi — besleme hâlâ bildiriyor olsa bile artık otomatik eklenmiyor.</p>
        {rows}
      </div>
    </details>"""


def render_kaynak_secici(
    config: AppConfig,
    selected_sources: list[str],
    min_count: int,
    *,
    checkbox_name: str,
    count_field_name: str,
    element_id_prefix: str,
    use_hidden_join: bool = False,
) -> str:
    """Shared 'which sources, how many of them' picker.

    Used by both the Kurallar rule editor (POST form — checkboxes carry
    `checkbox_name` directly, repeated, read via `form.get(name, [])`) and
    the CTI Verisi filter (GET form — checkboxes carry no name; a hidden
    input named `checkbox_name` is kept in sync by JS as a comma-joined
    value, since `do_GET` flattens repeated query params to a single value
    and can't receive a real multi-valued field).
    """
    selected = set(selected_sources)
    count_input_id = f"{element_id_prefix}-count"
    join_input_id = f"{element_id_prefix}-join"

    def render_checkbox(name: str) -> str:
        name_attr = f' name="{html.escape(checkbox_name)}"' if not use_hidden_join else ""
        checked = "checked" if name in selected else ""
        return f'<label class="check"><input type="checkbox" value="{html.escape(name)}" {checked}{name_attr}><span>{html.escape(name)}</span></label>'

    def render_group(title: str, names: list[str]) -> str:
        if not names:
            return ""
        boxes = "".join(render_checkbox(name) for name in names)
        return (
            f'<div class="kaynak-secici-group">'
            f'<div class="kaynak-secici-group-title">{html.escape(title)} ({len(names)})</div>'
            f'<div class="kaynak-secici-group-list">{boxes}</div>'
            f"</div>"
        )

    ip_names = sorted(name for name, d in BUILTIN_SOURCES.items() if d.indicator_hint == "ip")
    ip_names += sorted(c.name for c in config.custom_sources if c.enabled and c.indicator_hint == "ip")
    domain_names = sorted(name for name, d in BUILTIN_SOURCES.items() if d.indicator_hint != "ip")
    domain_names += sorted(c.name for c in config.custom_sources if c.enabled and c.indicator_hint != "ip")

    groups_html = render_group("IP beslemeleri", ip_names) + render_group("Domain beslemeleri", domain_names)
    if not groups_html:
        groups_html = '<span class="text-muted" style="font-size:12px">Henüz aktif besleme yok.</span>'

    hidden_join = (
        f'<input type="hidden" id="{join_input_id}" name="{html.escape(checkbox_name)}" value="{html.escape(",".join(sorted(selected)))}">'
        if use_hidden_join
        else ""
    )

    return f"""
    <div class="form-group form-col-2">
      <label class="form-label">Hangi beslemeler dikkate alınsın (boş bırak = tüm aktif beslemeler)</label>
      <div class="kaynak-secici" data-count-target="{count_input_id}" data-join-target="{join_input_id if use_hidden_join else ''}">
        {groups_html}
      </div>
      {hidden_join}
    </div>
    <div class="form-group">
      <label class="form-label">En az kaç tanesinde görülmüş olsun</label>
      <input class="form-input" type="number" id="{count_input_id}" name="{html.escape(count_field_name)}" value="{min_count}" min="1">
      <p class="form-hint">Bir besleme işaretlendiğinde bu sayı otomatik güncellenir (hepsinde birden görülmesi için); istersen elle değiştirebilirsin.</p>
    </div>"""


def render_kural_editoru(config: AppConfig, selected_index: int) -> str:
    rule = config.publish_rules[selected_index]
    locked = rule.reference_set_created

    target_options = "".join(
        f'<option value="{html.escape(t.name)}" {"selected" if t.name == rule.target_name else ""}>{html.escape(t.name)}</option>'
        for t in _list_instances()
    )
    kaynak_secici = render_kaynak_secici(
        config,
        rule.source_names,
        rule.min_source_matches,
        checkbox_name="rule_sources",
        count_field_name="rule_min_source_matches",
        element_id_prefix=f"rule-{selected_index}",
        use_hidden_join=False,
    )

    if locked:
        identity_fields = f"""
        <div class="form-group"><label class="form-label">Kural adı</label><input class="form-input" name="rule_name" value="{html.escape(rule.name)}"></div>
        <div class="form-group"><label class="form-label">Referans seti adı</label><div class="form-input" style="background:var(--bg-tertiary)">{html.escape(rule.reference_set)}</div>
          <input type="hidden" name="rule_reference_set" value="{html.escape(rule.reference_set)}"></div>
        <div class="form-group"><label class="form-label">Tip</label><div class="form-input" style="background:var(--bg-tertiary)">{html.escape(rule.indicator_type.upper())}</div>
          <input type="hidden" name="rule_indicator_type" value="{html.escape(rule.indicator_type)}"></div>
        <input type="hidden" name="rule_time_to_live" value="{html.escape(rule.time_to_live)}">
        <input type="hidden" name="rule_timeout_type" value="{html.escape(rule.timeout_type)}">
        """
        ttl_fields = f"""
        <div class="form-group"><label class="form-label">Listede kalma süresi</label><div class="form-input" style="background:var(--bg-tertiary)">{html.escape(rule.time_to_live)}</div></div>
        <div class="form-group"><label class="form-label">Süre nereden sayılsın</label><div class="form-input" style="background:var(--bg-tertiary)">{"Son görülmeden itibaren" if rule.timeout_type == "LAST_SEEN" else "İlk görülmeden itibaren"}</div></div>
        """
    else:
        identity_fields = f"""
        <div class="form-group"><label class="form-label">Kural adı</label><input class="form-input" name="rule_name" value="{html.escape(rule.name)}"></div>
        <div class="form-group"><label class="form-label">Referans seti adı</label><input class="form-input" name="rule_reference_set" value="{html.escape(rule.reference_set)}"></div>
        <div class="form-group">
          <label class="form-label">Tip</label>
          <select class="form-input" name="rule_indicator_type">
            <option value="ip" {"selected" if rule.indicator_type == "ip" else ""}>IP listesi</option>
            <option value="domain" {"selected" if rule.indicator_type == "domain" else ""}>Domain listesi</option>
          </select>
        </div>"""
        ttl_fields = f"""
        <div class="form-group"><label class="form-label">Listede kalma süresi</label><input class="form-input" name="rule_time_to_live" value="{html.escape(rule.time_to_live)}" placeholder="örn. 7 days"></div>
        <div class="form-group">
          <label class="form-label">Süre nereden sayılsın</label>
          <select class="form-input" name="rule_timeout_type">
            <option value="LAST_SEEN" {"selected" if rule.timeout_type == "LAST_SEEN" else ""}>Son görülmeden itibaren</option>
            <option value="FIRST_SEEN" {"selected" if rule.timeout_type == "FIRST_SEEN" else ""}>İlk görülmeden itibaren</option>
          </select>
        </div>"""

    lifecycle_note = (
        '<p class="form-hint">Bu kural QRadar\'da oluşturuldu — isim, tip ve süre artık değiştirilemez.</p>'
        if locked
        else '<p class="form-hint">Henüz QRadar\'a gönderilmedi, bu yüzden her alanı hâlâ değiştirebilirsin.</p>'
    )

    return f"""
    <form method="post" class="settings-panel">
      <input type="hidden" name="tab" value="kurallar">
      <input type="hidden" name="rule_index" value="{selected_index}">
      <div class="settings-panel-header">
        <span class="settings-panel-title">{html.escape(rule.reference_set)}</span>
        <label class="check toggle">
          <input type="hidden" name="rule_enabled_present" value="1">
          <input type="checkbox" name="rule_enabled" {"checked" if rule.enabled else ""}>
          <span class="toggle-track"></span>
          <span>Aktif</span>
        </label>
      </div>
      <div style="padding:16px">
        {lifecycle_note}
        <p class="form-hint">Kapalıyken bu kural hiçbir zaman yayınlanmaz — "QRadar'a gönder"e bassan bile atlanır. Sonuçlarını riske girmeden görmek için CTI Verisi'nde aynı filtreyi dene, ya da kuralı burada kapalı bırak.</p>
        <div class="form-grid">
          {identity_fields}
          <div class="form-group">
            <label class="form-label">Hangi QRadar'a gönderilsin</label>
            <select class="form-input" name="rule_target_name">{target_options}</select>
          </div>
          {ttl_fields}
          <p class="form-hint form-col-2">QRadar bu süre dolduğunda değeri otomatik siler — bir besleme değeri tekrar bildirmezse (yani "{"son görülme" if rule.timeout_type == "LAST_SEEN" else "ilk görülme"}" tarihi yenilenmezse), o değer kendiliğinden listeden düşer, elle silmen gerekmez.</p>
          {kaynak_secici}
        </div>
        <div style="margin-top:16px; display:flex; gap:8px">
          <button type="submit" name="action" value="save_rule" class="btn btn-primary">Kaydet</button>
          <button type="submit" name="action" value="delete_rule" class="btn btn-danger"
            data-confirm="&quot;{html.escape(rule.name)}&quot; kuralını silelim mi? QRadar'daki referans seti silinmez, sadece bu uygulama onu yönetmeyi bırakır."
            onclick="return confirmDelete(this)">Kuralı sil</button>
        </div>
      </div>
    </form>
    {render_haric_tutulanlar(rule, "kurallar")}"""


def render_yeni_kural_formu(config: AppConfig) -> str:
    target_options = "".join(
        f'<option value="{html.escape(t.name)}">{html.escape(t.name)}</option>' for t in _list_instances()
    )
    return f"""
    <div class="settings-panel" style="margin-top:12px">
      <div class="settings-panel-header"><span class="settings-panel-title">Yeni kural</span></div>
      <p class="settings-panel-note">Hangi beslemelerde görülmesi gerektiğini seçerek kural oluşturmak için <a href="/?tab=cti-verisi" data-nav style="color:var(--accent)">CTI Verisi</a> ekranını dene — burası sadece hızlı, boş bir kural taslağı açar.</p>
      <form method="post" style="padding:14px; display:grid; gap:10px">
        <input type="hidden" name="tab" value="kurallar">
        <div class="form-group">
          <label class="form-label">Referans seti adı</label>
          <input class="form-input" name="new_reference_set" placeholder="örn. CTI_IP_YUKSEK">
        </div>
        <div class="form-group">
          <label class="form-label">Tip</label>
          <select class="form-input" name="new_indicator_type">
            <option value="ip">IP listesi</option>
            <option value="domain">Domain listesi</option>
          </select>
        </div>
        <div class="form-group">
          <label class="form-label">QRadar hedefi</label>
          <select class="form-input" name="new_target_name">{target_options}</select>
        </div>
        <button type="submit" name="action" value="add_rule" class="btn btn-primary">Kural oluştur</button>
      </form>
    </div>"""


def render_yayinla_tab(config: AppConfig, params: dict[str, str], preview: PreviewResult | None) -> str:
    is_fresh = preview is not None
    cached_at: int | None = None
    if not is_fresh:
        cached = load_scan_snapshot_as_preview(config)
        if cached is not None:
            preview, cached_at = cached

    scanned = preview is not None
    scope_html = render_yayin_kapsami_paneli(config, preview)

    if not scanned:
        toplanan_html = '<div class="empty-state">Henüz tarama yapılmadı. Sonuçları görmek için "Tara" butonuna bas.</div>'
        onay_html = ""
        durum_badge = ""
        tara_label = "Tara"
        tara_hint = "Tüm aktif beslemeleri şimdi kontrol et"
    else:
        toplanan_html = render_toplanan_istihbarat(preview)
        onay_html = render_yayin_onay_bolumu(config, preview)
        if is_fresh:
            durum_badge = '<span class="badge badge-success">Tarama tamamlandı</span>'
            tara_label = "Yeniden tara"
            tara_hint = "Tüm aktif beslemeleri şimdi kontrol et"
        else:
            durum_badge = f'<span class="badge badge-neutral">Önbellek — son tarama: {relative_time_label(cached_at)}</span>'
            tara_label = "Şimdi tara"
            tara_hint = "Önbellek yerine güncel veriyi şimdi çek (biraz sürebilir)"

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Gözden Geçir ve Yayınla</h1>
        <p class="page-subtitle">Önce beslemeleri tara, sonra neyin gideceğini gözden geçir, en son onaylayıp gönder. Zamanlayıcı açıksa bu ekran otomatik toplanan en son veriyi gösterir, taze bir çekim için sadece taramaya bas.</p>
        <p class="page-subtitle">Veriyi QRadar'a veya dosyaya gerçekten yazan tek yer burası. CTI Verisi sadece inceleme/filtreleme içindir, bir şey yayınlamaz — kuralların topladığı sonucu onaylayıp göndermek için buraya gelmen gerekir.</p>
      </div>
    </div>

    <div class="step-row{' done' if scanned else ''}">
      <span class="step-badge">1</span>
      <form method="post" style="display:flex; align-items:center; gap:10px; flex-wrap:wrap">
        <input type="hidden" name="tab" value="yayinla">
        <button type="submit" name="action" value="tara" class="btn btn-primary">{tara_label}</button>
        <span style="font-size:12px; color:var(--text-2)">{tara_hint}</span>
        {durum_badge}
      </form>
    </div>

    {scope_html}

    <div class="step-row{' done' if scanned else ''}">
      <span class="step-badge">2</span>
      <span style="font-size:12px; color:var(--text-2)">Toplanan istihbaratı gözden geçir</span>
    </div>
    <div class="settings-panel"><div style="padding:16px">{toplanan_html}</div></div>

    {onay_html}
    """


def render_yayin_kapsami_paneli(config: AppConfig, preview: PreviewResult | None) -> str:
    rows = "".join(render_yayin_kapsami_satiri(rule, preview) for rule in config.publish_rules)
    if not rows:
        rows = '<tr><td colspan="5" class="text-muted">Henüz kural yok. Önce Kurallar sekmesinden bir kural oluştur.</td></tr>'
    return f"""
    <div class="settings-panel">
      <div class="settings-panel-header"><span class="settings-panel-title">Yayın kapsamı</span></div>
      <div class="table-wrapper">
        <table class="table">
          <thead>
            <tr><th>Kural</th><th>Referans seti</th><th>Hedef</th><th>Eşik</th><th class="numeric">Yayınlanacak</th></tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>"""


def render_yayin_kapsami_satiri(rule: PublishRule, preview: PreviewResult | None) -> str:
    if not rule.enabled:
        count_cell = '<span class="badge badge-neutral" title="Bu kural kapalı — QRadar\'a gönder\'e bassan bile atlanır">Pasif — yayınlanmaz</span>'
    elif preview is None:
        count_cell = '<span class="text-muted">tara →</span>'
    else:
        count = len(preview.rule_matches.get(rule.name, []))
        if count > LARGE_PUBLISH_BATCH_THRESHOLD:
            count_cell = f'<span class="badge badge-warning" title="Beklenenden büyük hacim, göndermeden önce gözden geçir">{count:,}</span>'
        else:
            count_cell = f"{count:,}"
    return f"""
    <tr>
      <td>{html.escape(rule.name)}</td>
      <td>{html.escape(rule.reference_set)}</td>
      <td>{html.escape(rule.target_name)}</td>
      <td class="text-muted">{rule.min_source_matches}+ kaynak</td>
      <td class="numeric">{count_cell}</td>
    </tr>"""


def render_toplanan_istihbarat(preview: PreviewResult) -> str:
    ip_total = len(preview.unique.get("ip", []))
    domain_total = len(preview.unique.get("domain", []))
    ip_publishable = len(publishable_values(preview, "ip"))
    domain_publishable = len(publishable_values(preview, "domain"))

    errors_html = ""
    if preview.source_errors:
        error_rows = "".join(
            f"<tr><td>{html.escape(name)}</td><td class=\"text-muted\">{html.escape(err)}</td></tr>"
            for name, err in sorted(preview.source_errors.items())
        )
        errors_html = f"""
        <details class="disclosure">
          <summary>Besleme hataları ({len(preview.source_errors)})</summary>
          <div class="disclosure-body">
            <table class="table"><thead><tr><th>Besleme</th><th>Hata</th></tr></thead><tbody>{error_rows}</tbody></table>
          </div>
        </details>"""

    return f"""
    <div class="kpi-modules" style="margin-bottom:16px">
      <div class="kpi-module">
        <div class="kpi-module-hdr"><span class="kpi-module-name">Benzersiz IP</span></div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val">{ip_total}</div><div class="kpi-stat-lbl">toplam</div></div>
          <div class="kpi-stat"><div class="kpi-stat-val" style="color:var(--green)">{ip_publishable}</div><div class="kpi-stat-lbl">yayınlanabilir</div></div>
        </div>
      </div>
      <div class="kpi-module">
        <div class="kpi-module-hdr"><span class="kpi-module-name">Benzersiz Domain</span></div>
        <div class="kpi-module-stats">
          <div class="kpi-stat"><div class="kpi-stat-val">{domain_total}</div><div class="kpi-stat-lbl">toplam</div></div>
          <div class="kpi-stat"><div class="kpi-stat-val" style="color:var(--green)">{domain_publishable}</div><div class="kpi-stat-lbl">yayınlanabilir</div></div>
        </div>
      </div>
    </div>
    <div class="settings-panel-note">Değerlere tek tek bakmak için CTI Verisi sekmesini kullan — burada filtreleyip arayabilirsin.</div>
    {errors_html}
    """


def render_yayin_onay_bolumu(config: AppConfig, preview: PreviewResult) -> str:
    large_rules = [
        (rule, len(preview.rule_matches.get(rule.name, [])))
        for rule in config.publish_rules
        if rule.enabled and len(preview.rule_matches.get(rule.name, [])) > LARGE_PUBLISH_BATCH_THRESHOLD
    ]
    warning_html = ""
    if large_rules:
        total = sum(count for _, count in large_rules)
        detail = ", ".join(f"{html.escape(rule.reference_set)} ({count:,})" for rule, count in large_rules)
        warning_html = (
            '<div class="form-error">'
            f"Büyük hacim: {total:,} değer, {len(large_rules)} kuralda beklenenden fazla — {detail}. "
            "Göndermeden önce bunun beklenen bir durum olduğundan emin ol."
            "</div>"
        )

    return f"""
    <div class="step-row done">
      <span class="step-badge">3</span>
      <span style="font-size:12px; color:var(--text-2)">Onayla ve gönder</span>
    </div>
    <div class="settings-panel">
      <div style="padding:16px; display:flex; flex-direction:column; gap:12px">
        {warning_html}
        <div style="display:flex; gap:8px; flex-wrap:wrap">
          <form method="post" style="margin:0">
            <input type="hidden" name="tab" value="yayinla">
            <button type="submit" name="action" value="publish_file" class="btn btn-secondary">Dosyaya yaz</button>
          </form>
          <button type="button" class="btn btn-primary" onclick="openModal('qradar-onay-modal')">QRadar'a gönder</button>
        </div>
      </div>
    </div>

    <div class="modal-overlay" id="qradar-onay-modal" style="display:none">
      <div class="modal modal-sm">
        <div class="modal-header">
          <span class="modal-title">QRadar'a göndermeyi onayla</span>
          <button type="button" class="modal-close" onclick="closeModal('qradar-onay-modal')">&times;</button>
        </div>
        <form method="post">
          <input type="hidden" name="tab" value="yayinla">
          <div class="modal-body">
            <p>Yukarıdaki yayın kapsamındaki tüm değerler, ilgili kuralların hedef QRadar'larına şimdi yazılacak.</p>
            {warning_html}
            <label class="check">
              <input type="checkbox" name="qradar_publish_confirm" value="1">
              <span>Kapsamı gözden geçirdim, göndermeyi onaylıyorum</span>
            </label>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" onclick="closeModal('qradar-onay-modal')">Vazgeç</button>
            <button type="submit" name="action" value="publish_qradar" class="btn btn-danger">Onayla ve gönder</button>
          </div>
        </form>
      </div>
    </div>"""


def render_referans_setleri_tab(config: AppConfig, params: dict[str, str]) -> str:
    selected_set = params.get("set", "")
    if selected_set:
        rule = selected_reference_rule(config, selected_set)
        if rule is not None:
            if params.get("fragment") == "1":
                return render_referans_seti_detay_govde(config, rule, params, is_fragment=True)
            return render_referans_seti_detay(config, rule, params)
    return render_referans_setleri_liste(config, params)


def render_referans_setleri_liste(config: AppConfig, params: dict[str, str]) -> str:
    list_target = params.get("list_target", "")
    list_type = params.get("list_type", "")
    list_state = params.get("list_state", "")
    list_search = params.get("list_search", "")

    rules = managed_reference_rules(config)
    filtered = filter_managed_rules(rules, list_target, list_type, list_state, list_search)
    state = load_last_run_state(config)
    rule_counts = state.get("publish_rule_counts", {})

    target_strip = render_hedef_ozet_seridi(config, rules, rule_counts)
    target_options = "".join(
        f'<option value="{html.escape(t.name)}" {"selected" if t.name == list_target else ""}>{html.escape(t.name)}</option>'
        for t in _list_instances()
    )

    rows = "".join(render_referans_seti_satiri(rule, rule_counts) for rule in filtered)
    if not rows:
        rows = '<tr><td colspan="5" class="text-muted">Filtreyle eşleşen referans seti yok.</td></tr>'

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Referans Setleri</h1>
        <p class="page-subtitle">Tüm QRadar hedeflerindeki CTI referans setlerini tek yerden gözden geçir.</p>
      </div>
    </div>

    {target_strip}

    <form method="get" class="filter-row">
      <input type="hidden" name="tab" value="referans-setleri">
      <div class="form-group">
        <label class="form-label">Hedef</label>
        <select class="form-input" name="list_target">
          <option value="">Tümü</option>
          {target_options}
        </select>
      </div>
      <div class="form-group">
        <label class="form-label">Tip</label>
        <select class="form-input" name="list_type">
          <option value="">Tümü</option>
          <option value="ip" {"selected" if list_type == "ip" else ""}>IP</option>
          <option value="domain" {"selected" if list_type == "domain" else ""}>Domain</option>
        </select>
      </div>
      <div class="form-group">
        <label class="form-label">Durum</label>
        <select class="form-input" name="list_state">
          <option value="">Tümü</option>
          <option value="locked" {"selected" if list_state == "locked" else ""}>Hazır</option>
          <option value="draft" {"selected" if list_state == "draft" else ""}>Taslak</option>
        </select>
      </div>
      <div class="form-group" style="flex:1; min-width:160px">
        <label class="form-label">Ara</label>
        <input class="form-input" type="text" name="list_search" value="{html.escape(list_search)}" placeholder="Referans seti veya kural adı">
      </div>
      <button type="submit" class="btn btn-secondary">Filtrele</button>
    </form>

    <div class="table-wrapper">
      <table class="table">
        <thead>
          <tr><th>Referans seti</th><th>Tip</th><th>Hedef</th><th>Durum</th><th class="numeric">Değer sayısı</th></tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>"""


def render_hedef_ozet_seridi(
    config: AppConfig, rules: list[PublishRule], rule_counts: dict[str, int]
) -> str:
    instances = _list_instances()
    if not instances:
        return '<div class="empty-state">Henüz QRadar hedefi eklenmedi. Gelişmiş sekmesinden ekleyebilirsin.</div>'
    cards = "".join(render_hedef_ozet_karti(target, rules, rule_counts) for target in instances)
    return f'<div class="target-summary-strip">{cards}</div>'


def render_hedef_ozet_karti(
    target: Instance, rules: list[PublishRule], rule_counts: dict[str, int]
) -> str:
    target_rules = [rule for rule in rules if rule.target_name == target.name]
    locked = sum(1 for rule in target_rules if rule.reference_set_created)
    draft = len(target_rules) - locked
    total_values = sum(rule_counts.get(rule.name, 0) for rule in target_rules)
    issue = target_readiness_issue(target)
    if not issue:
        status_badge = '<span class="badge badge-success">Hazır</span>'
    elif issue == "token":
        status_badge = '<span class="badge badge-warning">Token ayarlanmadı</span>'
    else:
        status_badge = '<span class="badge badge-warning">Ayarlanmadı</span>'
    return f"""
    <div class="target-summary-card">
      <div class="target-summary-head">
        <strong>{html.escape(target.name)}</strong>
        {status_badge}
      </div>
      <div class="detail-grid">
        <div class="detail-row"><span class="detail-label">Referans seti</span><span class="detail-value">{len(target_rules)}</span></div>
        <div class="detail-row"><span class="detail-label">Değer</span><span class="detail-value">{total_values:,}</span></div>
        <div class="detail-row"><span class="detail-label">Hazır</span><span class="detail-value">{locked}</span></div>
        <div class="detail-row"><span class="detail-label">Taslak</span><span class="detail-value">{draft}</span></div>
      </div>
    </div>"""


def render_referans_seti_satiri(rule: PublishRule, rule_counts: dict[str, int]) -> str:
    lifecycle_badge = (
        '<span class="badge badge-success">Hazır</span>'
        if rule.reference_set_created
        else '<span class="badge badge-warning">Taslak</span>'
    )
    type_badge = (
        '<span class="badge badge-info">IP</span>'
        if rule.indicator_type == "ip"
        else '<span class="badge badge-accent">Domain</span>'
    )
    count = rule_counts.get(rule.name, 0)
    slot_id = f"referans-detay-{_dom_safe_id(rule.reference_set)}"
    return f"""
    <tr class="referans-satiri">
      <td>
        <button type="button" class="referans-ac-kapa" data-set="{html.escape(rule.reference_set)}" data-slot="{slot_id}">
          {html.escape(rule.reference_set)}
        </button>
      </td>
      <td>{type_badge}</td>
      <td>{html.escape(rule.target_name)}</td>
      <td>{lifecycle_badge}</td>
      <td class="numeric">{count:,}</td>
    </tr>
    <tr class="referans-detay-satiri" style="display:none">
      <td colspan="5"><div id="{slot_id}" class="referans-detay-slot"></div></td>
    </tr>"""


def render_referans_seti_detay(config: AppConfig, rule: PublishRule, params: dict[str, str]) -> str:
    lifecycle_label = "Hazır" if rule.reference_set_created else "Taslak"
    body = render_referans_seti_detay_govde(config, rule, params, is_fragment=False)
    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">{html.escape(rule.reference_set)}</h1>
        <p class="page-subtitle">{html.escape(rule.name)} kuralı · {html.escape(rule.target_name)} · {lifecycle_label}</p>
      </div>
      <a class="btn btn-secondary" href="/?tab=referans-setleri" data-nav>Geri</a>
    </div>
    {body}"""


def render_referans_seti_detay_govde(
    config: AppConfig, rule: PublishRule, params: dict[str, str], is_fragment: bool
) -> str:
    # is_fragment=True is the lazy-loaded accordion path (Referans Setleri
    # list stays on screen, this content drops into that row's expand slot)
    # — every embedded form needs both a `fragment=1` marker (so the server
    # keeps returning this same bare fragment, not the full page-header'd
    # view) and a `data-target` pointing at that specific slot (so the
    # generic AJAX machinery updates just this slot instead of swapping the
    # whole Referans Setleri tab, which is what happens with no data-target).
    content = load_reference_set_content(config, rule)
    search = params.get("q", "")
    rows = filter_reference_rows(content.rows, search) if content else []

    error_html = ""
    if content and content.error:
        error_html = f'<div class="form-error">İçerik alınamadı: {html.escape(content.error)}</div>'

    slot_id = f"referans-detay-{_dom_safe_id(rule.reference_set)}"
    target_attr = f' data-target="#{slot_id}"' if is_fragment else ""
    fragment_field = '<input type="hidden" name="fragment" value="1">' if is_fragment else ""

    value_rows = "".join(render_referans_deger_satiri(rule, row, is_fragment) for row in rows[:500])
    if not value_rows:
        value_rows = '<tr><td colspan="4" class="text-muted">Eşleşen değer yok.</td></tr>'
    note = ""
    if len(rows) > 500:
        note = f'<div class="settings-panel-note">İlk 500 değer gösteriliyor, toplam {len(rows)}.</div>'

    total_count = content.total_count if content else 0
    ttl_note = ""
    if config.publish_mode == "qradar":
        timeout_label = "son görülmeden" if rule.timeout_type == "LAST_SEEN" else "ilk görülmeden"
        ttl_note = f'<div class="settings-panel-note">Bu set için: {html.escape(rule.time_to_live)}, {timeout_label} itibaren — QRadar bir değeri bu süre boyunca hiçbir beslemede görmezse otomatik siler. Aşağıdaki "Son görülme" sütunu QRadar\'ın kendi kaydıdır.</div>'

    return f"""
    {error_html}
    <div class="kpi-modules">
      <div class="kpi-module">
        <div class="kpi-module-hdr"><div class="kpi-module-name">Toplam değer</div></div>
        <div class="kpi-module-stats"><div class="kpi-stat"><div class="kpi-stat-val">{total_count:,}</div><div class="kpi-stat-lbl">{"ip" if rule.indicator_type == "ip" else "domain"}</div></div></div>
      </div>
    </div>
    {ttl_note}

    <div class="settings-panel">
      <div style="padding:16px; display:flex; flex-direction:column; gap:12px">
        <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:end">
          <form method="get"{target_attr} style="display:flex; gap:8px; align-items:end; flex:1; min-width:200px">
            <input type="hidden" name="tab" value="referans-setleri">
            <input type="hidden" name="set" value="{html.escape(rule.reference_set)}">
            {fragment_field}
            <div class="form-group" style="flex:1">
              <label class="form-label">Değerlerde ara</label>
              <input class="form-input" type="text" name="q" value="{html.escape(search)}" placeholder="ör. 1.2.3.4">
            </div>
            <button type="submit" class="btn btn-secondary">Ara</button>
          </form>
          <form method="post"{target_attr} style="margin:0">
            <input type="hidden" name="tab" value="referans-setleri">
            <input type="hidden" name="set" value="{html.escape(rule.reference_set)}">
            {fragment_field}
            <input type="hidden" name="reference_set" value="{html.escape(rule.reference_set)}">
            <button type="submit" name="action" value="refresh_reference_set" class="btn btn-secondary">Yenile</button>
          </form>
        </div>
        <form method="post"{target_attr} style="display:flex; gap:8px; align-items:end; flex-wrap:wrap">
          <input type="hidden" name="tab" value="referans-setleri">
          <input type="hidden" name="set" value="{html.escape(rule.reference_set)}">
          {fragment_field}
          <input type="hidden" name="reference_set" value="{html.escape(rule.reference_set)}">
          <div class="form-group" style="flex:1; min-width:220px">
            <label class="form-label">Elle değer ekle (satır satır veya virgülle)</label>
            <textarea class="form-input form-textarea" name="reference_values" rows="2" placeholder="ör. 1.2.3.4, evil.example.com"></textarea>
          </div>
          <button type="submit" name="action" value="add_reference_values" class="btn btn-primary">Ekle</button>
        </form>
      </div>
    </div>

    <div class="table-wrapper">
      <table class="table">
        <thead><tr><th>Değer</th><th>Kaynak</th><th>Son görülme</th><th></th></tr></thead>
        <tbody>{value_rows}</tbody>
      </table>
    </div>
    {note}

    {render_haric_tutulanlar(rule, "referans-setleri", {"set": rule.reference_set, **({"fragment": "1"} if is_fragment else {})}, data_target=(f"#{slot_id}" if is_fragment else None))}
    """


def render_referans_deger_satiri(rule: PublishRule, row: ReferenceSetRow, is_fragment: bool = False) -> str:
    slot_id = f"referans-detay-{_dom_safe_id(rule.reference_set)}"
    target_attr = f' data-target="#{slot_id}"' if is_fragment else ""
    fragment_field = '<input type="hidden" name="fragment" value="1">' if is_fragment else ""
    return f"""
    <tr>
      <td>{html.escape(row.value)}
        <button type="button" class="btn-copy-inline" data-copy="{html.escape(row.value)}" onclick="return copyFromAttr(this)">Kopyala</button>
      </td>
      <td class="text-muted">{html.escape(row.source)}</td>
      <td class="text-muted">{html.escape(row.last_seen or row.first_seen)}</td>
      <td>
        <form method="post"{target_attr} style="margin:0">
          <input type="hidden" name="tab" value="referans-setleri">
          <input type="hidden" name="set" value="{html.escape(rule.reference_set)}">
          {fragment_field}
          <input type="hidden" name="reference_set" value="{html.escape(rule.reference_set)}">
          <input type="hidden" name="reference_value" value="{html.escape(row.value)}">
          <button type="submit" name="action" value="delete_reference_value" class="btn-ghost-sm"
            data-confirm="{html.escape(row.value)} değeri silinsin mi? Besleme hâlâ bildiriyorsa, tekrar eklenmemesi için hariç tutulanlar listesine alınacak."
            onclick="return confirmDelete(this)">Sil</button>
        </form>
      </td>
    </tr>"""


def _fetch_instance_reference_sets(instance: Instance) -> tuple[list[dict], str]:
    """Live "which sets exist on this instance" listing -- reuses
    QRadarAnalyticsClient.list_reference_sets() (already built, CRE Phase
    1) since it already hits /api/reference_data/sets with definitional
    fields only, exactly what this list view needs. Deliberately not the
    cached ReferenceSetRegistry table -- this tab is meant to show
    everything on the instance right now, not just what a prior `cre
    collect` run happened to see."""
    token = resolve_token(instance)
    if token is None:
        return [], f"Token ortam değişkeni ayarlanmadı: {instance.api_token_env_var}"
    from qradar_cti_sync.cre_compare.qradar_analytics_client import QRadarAnalyticsClient

    try:
        client = QRadarAnalyticsClient(
            base_url=instance.base_url,
            api_token=token,
            api_version=instance.api_version,
            verify_tls=instance.verify_tls,
        )
        return client.list_reference_sets(), ""
    except Exception as exc:
        return [], str(exc)


def render_tum_referans_setleri_tab(config: AppConfig, params: dict[str, str]) -> str:
    instance_name = params.get("instance", "")
    set_name = params.get("set", "")
    if instance_name and set_name:
        if params.get("fragment") == "1":
            return render_instance_referans_seti_detay_govde(instance_name, set_name, params, is_fragment=True)
        return render_instance_referans_seti_detay(instance_name, set_name, params)
    return render_tum_referans_setleri_liste(params)


def render_tum_referans_setleri_liste(params: dict[str, str]) -> str:
    instances = _list_instances()
    if not instances:
        return """
    <div class="page-header">
      <div>
        <h1 class="page-title">Tüm Referans Setleri</h1>
        <p class="page-subtitle">Seçtiğin QRadar hedefindeki tüm referans setlerini gör ve yönet — bu uygulamanın kendi kurallarıyla sınırlı değil.</p>
      </div>
    </div>
    <div class="empty-state">Henüz QRadar hedefi eklenmedi. Gelişmiş sekmesinden ekleyebilirsin.</div>"""

    selected_name = params.get("instance", "") or instances[0].name
    selected_instance = next((i for i in instances if i.name == selected_name), None)
    instance_options = "".join(
        f'<option value="{html.escape(i.name)}" {"selected" if i.name == selected_name else ""}>{html.escape(i.name)}</option>'
        for i in instances
    )

    error_html = ""
    rows_html = ""
    if selected_instance is not None:
        sets, error = _fetch_instance_reference_sets(selected_instance)
        if error:
            error_html = f'<div class="form-error">Referans setleri alınamadı: {html.escape(error)}</div>'
        rows_html = "".join(render_instance_referans_seti_satiri(selected_name, raw) for raw in sets)
        if not rows_html and not error:
            rows_html = '<tr><td colspan="4" class="text-muted">Bu hedefte referans seti yok.</td></tr>'

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Tüm Referans Setleri</h1>
        <p class="page-subtitle">Seçtiğin QRadar hedefindeki tüm referans setlerini gör ve yönet — bu uygulamanın kendi kurallarıyla sınırlı değil.</p>
      </div>
    </div>

    <form method="get" class="filter-row">
      <input type="hidden" name="tab" value="tum-referans-setleri">
      <div class="form-group" style="min-width:220px">
        <label class="form-label">QRadar hedefi</label>
        <select class="form-input" name="instance" onchange="this.form.submit()">
          {instance_options}
        </select>
      </div>
    </form>

    {error_html}

    <div class="table-wrapper">
      <table class="table">
        <thead><tr><th>Referans seti</th><th>Tip</th><th class="numeric">Değer sayısı</th><th>TTL</th></tr></thead>
        <tbody>{rows_html}</tbody>
      </table>
    </div>

    {render_yeni_instance_referans_seti_formu(selected_name)}
    """


def render_instance_referans_seti_satiri(instance_name: str, raw_set: dict) -> str:
    name = str(raw_set.get("name", ""))
    element_type = str(raw_set.get("element_type", "") or "-")
    count = int(raw_set.get("number_of_elements", 0) or 0)
    ttl = str(raw_set.get("time_to_live", "") or "-")
    slot_id = f"tum-referans-detay-{_dom_safe_id(instance_name)}-{_dom_safe_id(name)}"
    return f"""
    <tr class="referans-satiri">
      <td>
        <button type="button" class="referans-ac-kapa" data-set="{html.escape(name)}" data-slot="{slot_id}"
          data-tab="tum-referans-setleri" data-instance="{html.escape(instance_name)}">
          {html.escape(name)}
        </button>
      </td>
      <td>{html.escape(element_type)}</td>
      <td class="numeric">{count:,}</td>
      <td>{html.escape(ttl)}</td>
    </tr>
    <tr class="referans-detay-satiri" style="display:none">
      <td colspan="4"><div id="{slot_id}" class="referans-detay-slot"></div></td>
    </tr>"""


def render_yeni_instance_referans_seti_formu(instance_name: str) -> str:
    return f"""
    <div class="settings-panel" style="margin-top:12px">
      <div class="settings-panel-header"><span class="settings-panel-title">Yeni referans seti oluştur</span></div>
      <form method="post" style="padding:14px; display:flex; gap:8px; align-items:end; flex-wrap:wrap">
        <input type="hidden" name="tab" value="tum-referans-setleri">
        <input type="hidden" name="instance" value="{html.escape(instance_name)}">
        <div class="form-group">
          <label class="form-label">Ad</label>
          <input class="form-input" type="text" name="new_set_name" placeholder="ör. MANUAL_BLOCKLIST">
        </div>
        <div class="form-group">
          <label class="form-label">Tip</label>
          <select class="form-input" name="new_set_element_type">
            <option value="IP">IP</option>
            <option value="ALN">Alfanümerik (domain vb.)</option>
          </select>
        </div>
        <div class="form-group">
          <label class="form-label">TTL</label>
          <input class="form-input" type="text" name="new_set_ttl" placeholder="ör. 7 days">
        </div>
        <button type="submit" name="action" value="create_instance_refset" class="btn btn-primary">Oluştur</button>
      </form>
    </div>"""


def render_instance_referans_seti_detay(instance_name: str, set_name: str, params: dict[str, str]) -> str:
    body = render_instance_referans_seti_detay_govde(instance_name, set_name, params, is_fragment=False)
    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">{html.escape(set_name)}</h1>
        <p class="page-subtitle">{html.escape(instance_name)}</p>
      </div>
      <a class="btn btn-secondary" href="/?tab=tum-referans-setleri&instance={html.escape(instance_name)}" data-nav>Geri</a>
    </div>
    {body}"""


def render_instance_referans_seti_detay_govde(
    instance_name: str, set_name: str, params: dict[str, str], is_fragment: bool
) -> str:
    instances = _list_instances()
    instance = next((i for i in instances if i.name == instance_name), None)
    slot_id = f"tum-referans-detay-{_dom_safe_id(instance_name)}-{_dom_safe_id(set_name)}"
    target_attr = f' data-target="#{slot_id}"' if is_fragment else ""
    fragment_field = '<input type="hidden" name="fragment" value="1">' if is_fragment else ""
    hidden_fields = (
        f'<input type="hidden" name="tab" value="tum-referans-setleri">'
        f'<input type="hidden" name="instance" value="{html.escape(instance_name)}">'
        f'<input type="hidden" name="set" value="{html.escape(set_name)}">'
        f"{fragment_field}"
    )

    if instance is None:
        return f'<div class="form-error">QRadar hedefi bulunamadı: {html.escape(instance_name)}</div>'
    try:
        client = _instance_qradar_client(instance)
        payload = client.get_reference_set(set_name)
        error = "Referans seti henüz oluşturulmadı" if payload.get("missing") else ""
    except Exception as exc:
        payload = {"data": [], "number_of_elements": 0}
        error = str(exc)

    error_html = f'<div class="form-error">{html.escape(error)}</div>' if error else ""
    rows = payload.get("data", [])
    value_rows = "".join(
        render_instance_referans_deger_satiri(instance_name, set_name, row, is_fragment) for row in rows[:500]
    )
    if not value_rows:
        value_rows = '<tr><td colspan="3" class="text-muted">Değer yok.</td></tr>'
    note = ""
    if len(rows) > 500:
        note = f'<div class="settings-panel-note">İlk 500 değer gösteriliyor, toplam {len(rows)}.</div>'

    return f"""
    {error_html}
    <div class="kpi-modules">
      <div class="kpi-module">
        <div class="kpi-module-hdr"><div class="kpi-module-name">Toplam değer</div></div>
        <div class="kpi-module-stats"><div class="kpi-stat"><div class="kpi-stat-val">{int(payload.get("number_of_elements", 0) or 0):,}</div></div></div>
      </div>
    </div>

    <div class="settings-panel">
      <div style="padding:16px; display:flex; flex-direction:column; gap:12px">
        <form method="post"{target_attr} style="display:flex; gap:8px; align-items:end; flex-wrap:wrap">
          {hidden_fields}
          <div class="form-group" style="flex:1; min-width:220px">
            <label class="form-label">Elle değer ekle (satır satır veya virgülle)</label>
            <textarea class="form-input form-textarea" name="reference_values" rows="2" placeholder="ör. 1.2.3.4, evil.example.com"></textarea>
          </div>
          <button type="submit" name="action" value="add_instance_refset_values" class="btn btn-primary">Ekle</button>
        </form>
        <form method="post"{target_attr} style="margin:0">
          {hidden_fields}
          <button type="submit" name="action" value="delete_instance_refset" class="btn btn-danger"
            data-confirm="{html.escape(set_name)} referans seti QRadar'dan tamamen silinsin mi? Bu geri alınamaz -- setin tanımı ve içindeki tüm değerler kaybolur."
            onclick="return confirmDelete(this)">Referans setini sil</button>
        </form>
      </div>
    </div>

    <div class="table-wrapper">
      <table class="table">
        <thead><tr><th>Değer</th><th>Kaynak</th><th></th></tr></thead>
        <tbody>{value_rows}</tbody>
      </table>
    </div>
    {note}
    """


def render_instance_referans_deger_satiri(
    instance_name: str, set_name: str, row: dict, is_fragment: bool = False
) -> str:
    value = str(row.get("value", ""))
    source = str(row.get("source", ""))
    slot_id = f"tum-referans-detay-{_dom_safe_id(instance_name)}-{_dom_safe_id(set_name)}"
    target_attr = f' data-target="#{slot_id}"' if is_fragment else ""
    fragment_field = '<input type="hidden" name="fragment" value="1">' if is_fragment else ""
    return f"""
    <tr>
      <td>{html.escape(value)}
        <button type="button" class="btn-copy-inline" data-copy="{html.escape(value)}" onclick="return copyFromAttr(this)">Kopyala</button>
      </td>
      <td class="text-muted">{html.escape(source)}</td>
      <td>
        <form method="post"{target_attr} style="margin:0">
          <input type="hidden" name="tab" value="tum-referans-setleri">
          <input type="hidden" name="instance" value="{html.escape(instance_name)}">
          <input type="hidden" name="set" value="{html.escape(set_name)}">
          {fragment_field}
          <input type="hidden" name="reference_value" value="{html.escape(value)}">
          <button type="submit" name="action" value="delete_instance_refset_value" class="btn-ghost-sm"
            data-confirm="{html.escape(value)} değeri silinsin mi?"
            onclick="return confirmDelete(this)">Sil</button>
        </form>
      </td>
    </tr>"""


# Kural Karşılaştırma -- cross-instance CRE rule comparison. The data layer
# (RuleSnapshot, collect_instance/collect_all) was built in an earlier pass
# and is read-only: nothing here writes back to QRadar. Two known,
# deliberately surfaced-not-hidden limitations (see comparison.py's own
# docstring for the full reasoning): identifier-based grouping is confirmed
# stable only for shipped/SYSTEM content, and there is no rule-deletion
# detection anywhere in the collector, so a rule removed from QRadar keeps
# showing here until the next collection happens to notice it changed --
# which per-instance "last collected" timestamps (below) make visible
# rather than silently assumed-fresh.
def render_kural_karsilastirma_tab(config: AppConfig, params: dict[str, str]) -> str:
    if params.get("fragment") == "1" and params.get("mitre_instance") and params.get("mitre_rule_id"):
        return render_mitre_slot(params["mitre_instance"], params["mitre_rule_id"])
    return render_kural_karsilastirma_liste(params)


def render_kural_karsilastirma_liste(params: dict[str, str]) -> str:
    instances = _list_instances()
    if not instances:
        return """
    <div class="page-header">
      <div>
        <h1 class="page-title">Kural Karşılaştırma</h1>
        <p class="page-subtitle">QRadar hedefleri arasında CRE kurallarını karşılaştır. Kural mantığının kendisi QRadar API'sinde hiçbir yerde yer almaz -- bu görünüm ad, durum, köken ve varsa MITRE eşlemesi gibi meta verilerle sınırlıdır.</p>
      </div>
    </div>
    <div class="empty-state">Henüz QRadar hedefi eklenmedi. Gelişmiş sekmesinden ekleyebilirsin.</div>"""

    search = params.get("q", "").strip()
    with default_session_factory()() as session:
        snapshots = latest_rule_snapshots(session)
    rows = build_comparison_rows(snapshots, instances)
    if search:
        needle = search.lower()
        rows = [row for row in rows if needle in row.display_name.lower()]

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Kural Karşılaştırma</h1>
        <p class="page-subtitle">QRadar hedefleri arasında CRE kurallarını karşılaştır. Kural mantığının kendisi QRadar API'sinde hiçbir yerde yer almaz -- bu görünüm ad, durum, köken ve varsa MITRE eşlemesi gibi meta verilerle sınırlıdır.</p>
        <p class="page-subtitle">Eşleştirme, QRadar'ın kural kimliğine (identifier) göre yapılır -- fabrika/SYSTEM kurallar için güvenilir, elle kopyalanmış kullanıcı kuralları için doğrulanmamış. Silinen bir kural, bir sonraki toplamaya kadar burada görünmeye devam edebilir; bu yüzden her hedefin son toplama zamanı aşağıda ayrıca gösterilir.</p>
      </div>
    </div>

    {render_cre_instance_durum_seridi(instances)}
    {render_cre_simdi_topla_formu()}

    <form method="get" class="filter-row">
      <input type="hidden" name="tab" value="kural-karsilastirma">
      <div class="form-group" style="flex:1; min-width:220px">
        <label class="form-label">Kural adında ara</label>
        <input class="form-input" type="text" name="q" value="{html.escape(search)}" placeholder="ör. Excessive Failed Logins">
      </div>
      <button type="submit" class="btn btn-secondary">Ara</button>
    </form>

    {render_kural_karsilastirma_tablosu(instances, rows)}
    """


def render_cre_instance_durum_seridi(instances: list[Instance]) -> str:
    cards = "".join(render_cre_instance_durum_karti(instance) for instance in instances)
    return f'<div class="kpi-modules">{cards}</div>'


def render_cre_instance_durum_karti(instance: Instance) -> str:
    if not instance.enabled:
        badge = '<span class="badge badge-neutral">Devre dışı</span>'
    elif instance.last_collected_at is None:
        badge = '<span class="badge badge-warning">Hiç toplanmadı</span>'
    elif instance.last_error:
        badge = f'<span class="badge badge-danger" title="{html.escape(instance.last_error)}">Hata</span>'
    else:
        badge = '<span class="badge badge-success">Güncel</span>'
    last_epoch = instance.last_collected_at.timestamp() if instance.last_collected_at else None
    return f"""
    <div class="kpi-module">
      <div class="kpi-module-hdr"><div class="kpi-module-name">{html.escape(instance.name)}</div>{badge}</div>
      <div class="kpi-module-stats">
        <div class="kpi-stat"><div class="kpi-stat-val" style="font-size:14px">{html.escape(relative_time_label(last_epoch))}</div><div class="kpi-stat-lbl">son toplama</div></div>
      </div>
    </div>"""


def render_cre_simdi_topla_formu() -> str:
    return """
    <div class="settings-panel">
      <div style="padding:14px 16px; display:flex; align-items:center; gap:10px; flex-wrap:wrap">
        <form method="post" style="margin:0">
          <input type="hidden" name="tab" value="kural-karsilastirma">
          <button type="submit" name="action" value="cre_collect_now" class="btn btn-primary"
            data-disable-on-submit="1" data-busy-label="Toplanıyor…">Şimdi Topla</button>
        </form>
        <span style="font-size:12px; color:var(--text-2)">Etkin her QRadar hedefinden kuralları, yapı taşlarını ve referans setlerini şimdi çek (hedef sayısına göre sürebilir). Zaten sürüyorsa yeni bir istek reddedilir.</span>
      </div>
    </div>"""


def render_kural_karsilastirma_tablosu(instances: list[Instance], rows: list[RuleComparisonRow]) -> str:
    header_cells = "".join(render_kk_instance_basligi(instance) for instance in instances)
    if not rows:
        body_html = f'<tr><td colspan="{len(instances) + 1}" class="text-muted">Kayıt yok. Henüz toplama yapılmamış olabilir -- yukarıdaki "Şimdi Topla" ile başlat.</td></tr>'
    else:
        body_html = "".join(render_kk_satiri(row, instances) for row in rows)
    return f"""
    <div class="table-wrapper">
      <table class="table">
        <thead><tr><th class="sticky-col">Kural</th>{header_cells}</tr></thead>
        <tbody>{body_html}</tbody>
      </table>
    </div>
    <p class="settings-panel-note">Bu görünüm tek haneli sayıda QRadar hedefi için tasarlandı. Hedef sayısı büyürse yatay kaydırma yerine bir hedef seçici eklenecek (Tüm Referans Setleri sekmesindeki gibi).</p>"""


def render_kk_instance_basligi(instance: Instance) -> str:
    note = ""
    if not instance.enabled:
        note = '<div style="font-size:9px; font-weight:400; text-transform:none; color:var(--text-3)">devre dışı</div>'
    elif instance.last_collected_at is None:
        note = '<div style="font-size:9px; font-weight:400; text-transform:none; color:var(--text-3)">hiç toplanmadı</div>'
    return f"<th>{html.escape(instance.name)}{note}</th>"


def render_kk_satiri(row: RuleComparisonRow, instances: list[Instance]) -> str:
    cells = "".join(render_kk_hucresi(instance.name, row.by_instance.get(instance.name)) for instance in instances)
    identifier_note = ""
    if not row.group_key.startswith("__no_identifier__:"):
        identifier_note = f'<div class="text-muted" style="font-size:10px">{html.escape(row.group_key)}</div>'
    return f"""
    <tr>
      <td class="sticky-col">{html.escape(row.display_name)}{identifier_note}</td>
      {cells}
    </tr>"""


def render_kk_hucresi(instance_name: str, snapshot: RuleSnapshot | None) -> str:
    if snapshot is None:
        return '<td class="text-muted">—</td>'
    enabled_badge = (
        '<span class="badge badge-success">Aktif</span>'
        if snapshot.enabled
        else '<span class="badge badge-neutral">Pasif</span>'
    )
    origin_note = (
        f'<div class="text-muted" style="font-size:10px">{html.escape(snapshot.origin)}</div>'
        if snapshot.origin
        else ""
    )
    slot_id = f"mitre-{_dom_safe_id(instance_name)}-{_dom_safe_id(snapshot.rule_id)}"
    return f"""
    <td>
      <div>{html.escape(snapshot.rule_name or "(adsız)")}</div>
      <div style="display:flex; gap:6px; align-items:center; margin-top:4px">
        {enabled_badge}<span class="text-muted" style="font-size:10px">#{html.escape(snapshot.rule_id)}</span>
      </div>
      {origin_note}
      <button type="button" class="btn-ghost-sm mitre-toggle" style="margin-top:4px"
        data-instance="{html.escape(instance_name)}" data-rule-id="{html.escape(snapshot.rule_id)}" data-slot="{slot_id}">MITRE</button>
      <span id="{slot_id}" class="mitre-slot"></span>
    </td>"""


def render_mitre_slot(instance_name: str, rule_id: str) -> str:
    """Lazy, on-demand MITRE lookup for exactly ONE rule -- never fetched
    during the main table render (see the module note above
    UseCaseManagerClient for why: hundreds of rules times several
    instances would mean hundreds-to-thousands of live synchronous HTTP
    calls to render one page). Mirrors the X-SOC-Fetch/fragment=1 pattern
    already proven for Tüm Referans Setleri's accordion rows."""
    instance = next((i for i in _list_instances() if i.name == instance_name), None)
    if instance is None:
        return '<span class="text-muted">—</span>'
    token = resolve_token(instance)
    if token is None:
        return '<span class="text-muted">—</span>'
    client = UseCaseManagerClient(
        base_url=instance.base_url,
        api_token=token,
        api_version=instance.api_version,
        verify_tls=instance.verify_tls,
    )
    mapping = client.get_rule_mapping(rule_id)
    if mapping is None:
        return '<span class="text-muted">Eşleme yok</span>'
    return '<span class="badge badge-accent">MITRE eşlemesi var</span>'


def render_gelismis_tab(config: AppConfig, params: dict[str, str]) -> str:
    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Gelişmiş</h1>
        <p class="page-subtitle">Günlük akışın dışında kalan ayarlar: QRadar hedefleri, zamanlayıcı ve oturum güvenliği.</p>
      </div>
    </div>

    {render_qradar_hedefleri_paneli(config)}
    {render_zamanlayici_paneli(config)}
    {render_dislama_listesi_paneli(config)}
    {render_admin_giris_paneli()}
    """


def render_admin_giris_paneli() -> str:
    # Env var always wins when set (docker-compose.yml forces it via
    # ${VAR:?...}) -- deliberately not editable from here, so there's never
    # a question of which of two sources is authoritative. Only when it's
    # absent does the DB-stored credential (credentials.py) become both
    # authoritative AND editable from this panel.
    if ui_password():
        return f"""
        <div class="settings-panel">
          <div class="settings-panel-header">
            <span class="settings-panel-title">Yönetici girişi</span>
            <span class="badge badge-success">Aktif (ortam değişkeni)</span>
          </div>
          <p class="settings-panel-note">Kullanıcı adı ve şifre QRADAR_CTI_SYNC_UI_USERNAME / QRADAR_CTI_SYNC_UI_PASSWORD ortam değişkenleriyle ayarlanmış. Ortam değişkeni tanımlıyken bu ekrandan değiştirilemez — güncellemek için sunucunun çalıştığı ortamda değişkeni değiştirip yeniden başlatman gerekir.</p>
        </div>"""

    with default_session_factory()() as session:
        stored = get_stored_credential(session)

    if stored is None:
        badge = '<span class="badge badge-warning">Kapalı — bu ekrana ağdaki herkes erişebilir</span>'
        note = "Henüz bir yönetici hesabı yok. Aşağıdan bir kullanıcı adı ve şifre belirleyerek girişi etkinleştirebilirsin."
        current_password_field = ""
        default_username = "admin"
    else:
        badge = '<span class="badge badge-success">Aktif</span>'
        note = f"Mevcut kullanıcı adı: {html.escape(stored.username)}. Değiştirmek için mevcut şifreni de gireceksin."
        current_password_field = """
        <div class="form-group">
          <label class="form-label">Mevcut şifre</label>
          <input class="form-input" type="password" name="current_admin_password" autocomplete="current-password">
        </div>"""
        default_username = stored.username

    return f"""
    <div class="settings-panel">
      <div class="settings-panel-header">
        <span class="settings-panel-title">Yönetici girişi</span>
        {badge}
      </div>
      <p class="settings-panel-note">{note}</p>
      <form method="post" style="padding:0 16px 16px; display:flex; flex-direction:column; gap:14px; max-width:360px">
        <input type="hidden" name="tab" value="gelismis">
        {current_password_field}
        <div class="form-group">
          <label class="form-label">Kullanıcı adı</label>
          <input class="form-input" type="text" name="new_admin_username" value="{html.escape(default_username)}" autocomplete="username">
        </div>
        <div class="form-group">
          <label class="form-label">Yeni şifre</label>
          <input class="form-input" type="password" name="new_admin_password" autocomplete="new-password">
        </div>
        <div class="form-group">
          <label class="form-label">Yeni şifre (tekrar)</label>
          <input class="form-input" type="password" name="new_admin_password_confirm" autocomplete="new-password">
        </div>
        <button type="submit" name="action" value="set_admin_credential" class="btn btn-primary" style="align-self:start">Kaydet</button>
      </form>
    </div>"""


def set_admin_credential_from_form(form: dict[str, list[str]]) -> str:
    if ui_password():
        return "Yönetici girişi ortam değişkeniyle kontrol ediliyor, buradan değiştirilemez"

    new_username = _str_value(form, "new_admin_username", "").strip()
    new_password = _str_value(form, "new_admin_password", "")
    confirm_password = _str_value(form, "new_admin_password_confirm", "")
    current_password = _str_value(form, "current_admin_password", "")

    if not new_username or not new_password:
        return "Kullanıcı adı ve şifre boş olamaz"
    if new_password != confirm_password:
        return "Yeni şifreler eşleşmiyor"
    if len(new_password) < 8:
        return "Şifre en az 8 karakter olmalı"

    with default_session_factory()() as session:
        existing = get_stored_credential(session)
        if existing is not None and not verify_stored_credential(session, existing.username, current_password):
            return "Mevcut şifre yanlış"
        set_stored_credential(session, new_username, new_password)

    return "Yönetici girişi güncellendi"


def render_dislama_listesi_paneli(config: AppConfig) -> str:
    values = sorted(config.global_excluded_values)
    rows = "".join(render_dislama_satiri(value) for value in values)
    if not rows:
        rows = '<div class="empty-state">Hiçbir değer kalıcı olarak dışlanmadı.</div>'
    return f"""
    <div class="settings-panel">
      <div class="settings-panel-header">
        <span class="settings-panel-title">Kalıcı dışlama listesi ({len(values)})</span>
      </div>
      <p class="settings-panel-note">Buradaki bir IP/domain, hangi besleme veya kural bildirirse bildirsin artık hiçbir zaman yayınlanmaz — CTI Verisi'nde bir değeri FP olarak işaretlemenin en kesin yolu budur. Bu, bir kuralın kendi dışlama listesinden (bir referans-set değerini silince oluşan, sadece o kurala özel liste) farklıdır.</p>
      <form method="post" style="padding:0 16px 16px; display:flex; gap:8px; align-items:end; flex-wrap:wrap">
        <input type="hidden" name="tab" value="gelismis">
        <div class="form-group" style="flex:1; min-width:200px">
          <label class="form-label">IP veya domain ekle</label>
          <input class="form-input" type="text" name="global_value" placeholder="ör. 203.0.113.5 veya kotu.example.com">
        </div>
        <button type="submit" name="action" value="add_global_excluded_value" class="btn btn-primary">Ekle</button>
      </form>
      <ul class="settings-list">{rows}</ul>
    </div>"""


def render_dislama_satiri(value: str) -> str:
    return f"""
    <li>
      <span>{html.escape(value)}</span>
      <form method="post" style="margin:0">
        <input type="hidden" name="tab" value="gelismis">
        <input type="hidden" name="global_value" value="{html.escape(value)}">
        <button type="submit" name="action" value="remove_global_excluded_value" class="btn-ghost-sm"
          data-confirm="{html.escape(value)} dışlama listesinden çıkarılsın mı? Beslemeler bunu bildirirse tekrar yayınlanabilir hale gelir."
          onclick="return confirmDelete(this)">Kaldır</button>
      </form>
    </li>"""


def filter_audit_entries(entries: list[dict], action_filter: str, search: str) -> list[dict]:
    needle = search.strip().lower()
    result = entries
    if action_filter:
        result = [entry for entry in result if entry.get("action") == action_filter]
    if needle:
        result = [
            entry
            for entry in result
            if needle in str(entry.get("detail", "")).lower() or needle in str(entry.get("actor", "")).lower()
        ]
    return result


def render_audit_tab(config: AppConfig, params: dict[str, str]) -> str:
    audit_search = params.get("audit_search", "")
    audit_action = params.get("audit_action", "")

    entries = load_audit_entries(config)
    action_options = sorted({entry.get("action", "") for entry in entries if entry.get("action")})
    matches = filter_audit_entries(entries, audit_action, audit_search)

    rows = "".join(
        f"""
    <tr>
      <td class="text-muted">{html.escape(relative_time_label(entry.get("ts")))}</td>
      <td>{html.escape(str(entry.get("actor", "")))}</td>
      <td>{html.escape(str(entry.get("action", "")))}</td>
      <td class="text-muted">{html.escape(str(entry.get("detail", "")))}</td>
    </tr>"""
        for entry in matches[:300]
    )
    if not rows:
        rows = '<tr><td colspan="4" class="text-muted">Kayıt yok.</td></tr>'
    note = ""
    if len(matches) > 300:
        note = f'<div class="settings-panel-note">İlk 300 kayıt gösteriliyor, toplam {len(matches)}.</div>'

    action_option_html = "".join(
        f'<option value="{html.escape(a)}" {"selected" if a == audit_action else ""}>{html.escape(a)}</option>'
        for a in action_options
    )

    return f"""
    <div class="page-header">
      <div>
        <h1 class="page-title">Audit</h1>
        <p class="page-subtitle">Bu ekrandaki her giriş kalıcı bir kayıttır — silinemez veya düzenlenemez. Giriş/çıkışlar, kural ve besleme değişiklikleri, taramalar ve yayın aksiyonları burada listelenir.</p>
      </div>
    </div>

    <form method="get" class="settings-panel">
      <input type="hidden" name="tab" value="audit">
      <div style="padding:16px; display:flex; gap:12px; flex-wrap:wrap; align-items:end">
        <div class="form-group" style="min-width:200px">
          <label class="form-label">Aksiyon</label>
          <select class="form-input" name="audit_action">
            <option value="">Hepsi</option>
            {action_option_html}
          </select>
        </div>
        <div class="form-group" style="flex:1; min-width:200px">
          <label class="form-label">Ara (kim, ne)</label>
          <input class="form-input" type="text" name="audit_search" value="{html.escape(audit_search)}" placeholder="ör. admin, kural adı">
        </div>
        <button type="submit" class="btn btn-secondary">Filtrele</button>
      </div>
    </form>

    <div class="settings-panel">
      <div class="settings-panel-header"><span class="settings-panel-title">Kayıtlar ({len(matches):,})</span></div>
      <div class="table-wrapper">
        <table class="table">
          <thead><tr><th>Zaman</th><th>Kim</th><th>Aksiyon</th><th>Detay</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
    </div>
    {note}
    """


def render_qradar_hedefleri_paneli(config: AppConfig) -> str:
    instances = _list_instances()
    target_count = len(instances)
    rows = "".join(render_hedef_satiri(target, index) for index, target in enumerate(instances))
    if not rows:
        rows = '<div class="empty-state">Henüz QRadar hedefi eklenmedi.</div>'

    return f"""
    <div class="settings-panel">
      <div class="settings-panel-header">
        <span class="settings-panel-title">QRadar hedefleri ({target_count})</span>
      </div>
      <p class="settings-panel-note">Her hedef bağımsız bir QRadar'a karşılık gelir; kurallar hangi hedefe yayın yapacağını seçer. Token'ı doğrudan aşağıya yapıştırabilirsin — şifrelenmiş olarak saklanır, kaydettikten sonra bir daha ekranda görünmez, sadece üzerine yenisini yazarak değiştirebilirsin. Ortam değişkeni alanı, token alanını boş bırakırsan (ör. Docker'da secret olarak yönetmek istersen) kullanılır. Bir hedefi kaldırmak için adını ve adresini boşaltıp Kaydet'e bas.</p>
      <form method="post" style="padding:16px; display:flex; flex-direction:column; gap:14px">
        <input type="hidden" name="tab" value="gelismis">
        <input type="hidden" name="targets_present" value="1">
        <input type="hidden" name="target_count" value="{target_count}">
        {rows}
        <div style="display:flex; gap:8px">
          <button type="submit" name="action" value="save_targets" class="btn btn-primary">Kaydet</button>
          <button type="submit" name="add_target" value="1" class="btn btn-secondary">+ Hedef ekle</button>
        </div>
      </form>
    </div>"""


def render_hedef_satiri(target: Instance, index: int) -> str:
    issue = target_readiness_issue(target)
    if not issue:
        status_badge = '<span class="badge badge-success">Hazır</span>'
    elif issue == "token":
        status_badge = '<span class="badge badge-warning">Token ayarlanmadı</span>'
    else:
        status_badge = '<span class="badge badge-warning">Ayarlanmadı</span>'
    return f"""
    <div class="settings-panel" style="margin:0; background:var(--bg-1)">
      <div class="settings-panel-header">
        <span class="settings-panel-title">{html.escape(target.name) or f"Hedef {index + 1}"}</span>
        {status_badge}
      </div>
      <div style="padding:14px 16px; display:grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap:12px">
        <div class="form-group">
          <label class="form-label">Ad</label>
          <input class="form-input" type="text" name="target_name_{index}" value="{html.escape(target.name)}">
        </div>
        <div class="form-group">
          <label class="form-label">Taban URL</label>
          <input class="form-input" type="text" name="target_base_url_{index}" value="{html.escape(target.base_url)}" placeholder="https://qradar.ornek.local">
        </div>
        <div class="form-group">
          <label class="form-label">Token{' — ayarlı, üzerine yazmak için gir' if target.encrypted_token else ''}</label>
          <input class="form-input" type="password" name="target_token_{index}" autocomplete="new-password"
            placeholder="{'•••••••• (değiştirmek için yeni token gir)' if target.encrypted_token else 'QRadar API tokenini buraya yapıştır'}">
        </div>
        <div class="form-group">
          <label class="form-label">Token ortam değişkeni <span class="text-muted" style="font-weight:400; text-transform:none">(yukarıdaki boşsa kullanılır)</span></label>
          <input class="form-input" type="text" name="target_token_env_{index}" value="{html.escape(target.api_token_env_var)}" placeholder="ör. QRADAR_TOKEN_LAB1">
        </div>
        <div class="form-group">
          <label class="form-label">API sürümü</label>
          <input class="form-input" type="text" name="target_api_version_{index}" value="{html.escape(target.api_version)}">
        </div>
        <div class="form-group" style="justify-content:center">
          <label class="check toggle">
            <input type="hidden" name="target_verify_tls_{index}_present" value="1">
            <input type="checkbox" name="target_verify_tls_{index}" {"checked" if target.verify_tls else ""}>
            <span class="toggle-track"></span>
            <span>TLS sertifikasını doğrula</span>
          </label>
        </div>
        <div class="form-group" style="justify-content:center">
          <label class="check toggle">
            <input type="hidden" name="target_enabled_{index}_present" value="1">
            <input type="checkbox" name="target_enabled_{index}" {"checked" if target.enabled else ""}>
            <span class="toggle-track"></span>
            <span>Etkin</span>
          </label>
        </div>
      </div>
    </div>"""


def render_zamanlayici_paneli(config: AppConfig) -> str:
    return f"""
    <div class="settings-panel">
      <div class="settings-panel-header">
        <span class="settings-panel-title">Zamanlayıcı</span>
        {'<span class="badge badge-success">Açık</span>' if config.scheduler_enabled else '<span class="badge badge-neutral">Kapalı</span>'}
      </div>
      <p class="settings-panel-note">Açıksa, uygulama arka planda düzenli aralıklarla otomatik tarama yapıp yayınlar. Kapalıyken yayın yalnızca Gözden Geçir ve Yayınla ekranından elle tetiklenir.</p>
      <form method="post" style="padding:16px; display:flex; flex-direction:column; gap:14px">
        <input type="hidden" name="tab" value="gelismis">
        <label class="check toggle">
          <input type="hidden" name="scheduler_enabled_present" value="1">
          <input type="checkbox" name="scheduler_enabled" {"checked" if config.scheduler_enabled else ""}>
          <span class="toggle-track"></span>
          <span>Otomatik tarama ve yayını aç</span>
        </label>
        <div class="form-group" style="max-width:240px">
          <label class="form-label">Tarama aralığı (saniye)</label>
          <input class="form-input" type="number" name="poll_interval_seconds" value="{config.poll_interval_seconds}" min="60">
          <p class="form-hint">Örn. 3600 = 1 saatte bir.</p>
        </div>
        <div>
          <button type="submit" name="action" value="save_scheduler" class="btn btn-primary">Kaydet</button>
        </div>
      </form>
    </div>"""


# design-system/soc-ui.css, CORE sections only (DOMAIN section — MITRE/audit/
# tier/role badges — is SOC Tracker-specific and not used here). Ported
# verbatim rather than aliased this time; extra classes this app needs that
# the kit doesn't define (target summary strip, excluded-values panel, filter
# row, custom-feed row, large-batch warning) are appended at the end under
# "App-specific additions", built from the same tokens.
CSS = """
:root {
  --bg:          #0F0F0F;
  --bg-sidebar:  #111111;
  --bg-secondary:#161616;
  --bg-tertiary: #1C1C1C;
  --bg-hover:    #222222;
  --bg-active:   #2A2A2A;
  --bg-1:        #161616;

  --border:        rgba(255,255,255,0.07);
  --border-md:     rgba(255,255,255,0.11);
  --border-strong: rgba(255,255,255,0.16);

  --text-1: #EBEBEB;
  --text-2: #888888;
  --text-3: #555555;

  --accent:        #5E6AD2;
  --accent-hover:  #6B77DC;
  --accent-subtle: rgba(94,106,210,0.12);

  --green:        #2DB27D;
  --green-subtle: rgba(45,178,125,0.12);
  --amber:        #E8963C;
  --amber-subtle: rgba(232,150,60,0.12);
  --red:          #E5484D;
  --red-subtle:   rgba(229,72,77,0.12);
  --purple:        #A78BFA;
  --purple-subtle: rgba(167,139,250,0.12);
  --blue:         #60A5FA;
  --blue-subtle:  rgba(96,165,250,0.12);
  --teal:         #2DD4BF;
  --teal-subtle:  rgba(45,212,191,0.12);

  --font: Inter, system-ui, -apple-system, sans-serif;
  --r-sm: 5px;
  --r:    7px;
  --r-lg: 10px;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { font-size: 13px; }
body {
  font-family: var(--font);
  background: var(--bg);
  color: var(--text-1);
  -webkit-font-smoothing: antialiased;
  line-height: 1.5;
}
a { color: inherit; text-decoration: none; }
button { font-family: inherit; cursor: pointer; }
input, select, textarea { font-family: inherit; }

.login-body {
  display: flex; align-items: center; justify-content: center;
  min-height: 100vh; background: var(--bg);
}
.login-card {
  width: 100%; max-width: 340px;
  background: var(--bg-secondary);
  border: 0.5px solid var(--border-md);
  border-radius: var(--r-lg);
  padding: 32px 28px;
}
.login-logo { display: flex; align-items: center; gap: 10px; margin-bottom: 28px; }
.login-logo-text { font-size: 15px; font-weight: 500; color: var(--text-1); }
.login-title { font-size: 18px; font-weight: 500; margin-bottom: 6px; }
.login-sub { font-size: 12px; color: var(--text-2); margin-bottom: 24px; }
.login-error {
  background: var(--red-subtle); color: var(--red);
  border: 0.5px solid rgba(229,72,77,0.2);
  border-radius: var(--r-sm); padding: 8px 12px; font-size: 12px; margin-bottom: 12px;
}

.app { display: flex; height: 100vh; overflow: hidden; }
.sidebar {
  width: 220px; flex-shrink: 0;
  background: var(--bg-sidebar);
  border-right: 0.5px solid var(--border);
  display: flex; flex-direction: column;
  padding: 14px 0; overflow-y: auto;
}
.sidebar-logo {
  display: flex; align-items: center; gap: 9px;
  padding: 2px 16px 16px; color: var(--text-1);
  font-size: 14px; font-weight: 500;
}
.sidebar-logo-icon { width: 22px; height: 22px; flex-shrink: 0; }
.sidebar-section { padding: 0 8px; margin-bottom: 2px; display: flex; flex-direction: column; gap: 1px; }
.nav-btn {
  display: flex; align-items: center; gap: 8px; width: 100%;
  padding: 8px 10px; border-radius: var(--r-sm);
  background: none; border: none; color: var(--text-2);
  font-size: 13px; cursor: pointer; text-align: left;
  transition: background 0.15s, color 0.15s;
}
.nav-btn:hover { background: var(--bg-tertiary); color: var(--text-1); }
.nav-btn.active { background: var(--bg-active); color: var(--text-1); font-weight: 500; }
.nav-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.sidebar-divider { height: 0.5px; background: var(--border); margin: 10px 16px; }
.sidebar-bottom { margin-top: auto; padding: 0 8px; display: flex; flex-direction: column; gap: 1px; }

.main-content { flex: 1; display: flex; flex-direction: column; overflow: hidden; background: var(--bg); }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 24px; height: 52px; border-bottom: 0.5px solid var(--border); flex-shrink: 0;
}
.topbar-title { font-size: 14px; font-weight: 500; color: var(--text-1); }
.status-msg { font-size: 12px; color: var(--text-2); }

.page-content { flex: 1; overflow-y: auto; overflow-x: hidden; padding: 24px 32px; }
.page-header { display: flex; align-items: center; justify-content: space-between; margin-bottom: 18px; }
.page-title { font-size: 18px; font-weight: 600; color: var(--text-1); }
.page-subtitle { font-size: 12px; color: var(--text-2); margin-top: 2px; }

.tab-panel { display: none; }
.tab-panel.active { display: block; }

h1, h2, h3 { letter-spacing: 0; }
h2 { font-size: 14px; font-weight: 600; color: var(--text-1); }
h3 { font-size: 13px; font-weight: 600; color: var(--text-1); }

.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 5px;
  padding: 7px 14px; border-radius: var(--r-sm);
  font-size: 12px; font-weight: 500; border: none; cursor: pointer;
  transition: background 0.12s, opacity 0.12s, transform 0.06s; white-space: nowrap;
}
.btn:active { transform: scale(0.97); }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.btn-primary { background: var(--accent); color: #fff; }
.btn-primary:hover { background: var(--accent-hover); }
.btn-secondary { background: var(--bg-active); color: var(--text-1); border: 0.5px solid var(--border-md); }
.btn-secondary:hover { background: var(--bg-hover); }
.btn-ghost-sm {
  background: none; color: var(--text-2); border: 0.5px solid var(--border-md);
  padding: 5px 10px; border-radius: var(--r-sm); font-size: 12px; cursor: pointer;
}
.btn-ghost-sm:hover { background: var(--bg-hover); color: var(--text-1); }
.btn-danger { background: var(--red); color: #fff; }
.btn-danger:hover { background: #cc3d42; }
.btn-icon {
  background: none; border: 0.5px solid var(--border);
  border-radius: var(--r-sm); padding: 4px 7px; font-size: 12px; color: var(--text-2); cursor: pointer;
}
.btn-icon:hover { background: var(--bg-hover); color: var(--text-1); border-color: var(--border-md); }
.btn-icon.danger { color: var(--red); border-color: rgba(229,72,77,0.2); }
.btn-icon.danger:hover { background: var(--red-subtle); }
.btn-copy-inline {
  background: none; color: var(--text-2); border: 0.5px solid var(--border-md);
  padding: 1px 7px; margin-left: 8px; border-radius: var(--r-sm);
  font-size: 11px; cursor: pointer; vertical-align: middle;
}
.btn-copy-inline:hover { background: var(--bg-hover); color: var(--text-1); }

.form-input {
  width: 100%; background: var(--bg-secondary);
  border: 0.5px solid var(--border-md); border-radius: var(--r-sm);
  padding: 8px 11px; color: var(--text-1); font-size: 12px; outline: none;
  transition: border-color 0.15s; appearance: none; -webkit-appearance: none;
}
.form-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(94,106,210,.12); }
.form-input::placeholder { color: var(--text-3); }
.form-input[disabled] { opacity: 0.45; cursor: not-allowed; }
.form-textarea { resize: vertical; min-height: 72px; line-height: 1.5; }
.form-group { display: flex; flex-direction: column; gap: 5px; }
.form-label { font-size: 11px; color: var(--text-2); font-weight: 500; letter-spacing: .02em; }
.form-hint { font-size: 11px; color: var(--text-3); margin-top: 3px; }
.form-error {
  font-size: 12px; color: var(--red); background: var(--red-subtle);
  border: 0.5px solid rgba(229,72,77,0.2); border-radius: var(--r-sm); padding: 8px 12px;
}
.form-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.form-col-2 { grid-column: 1 / -1; }
.filter-row { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; margin-bottom: 16px; }
.check { display: inline-flex; align-items: center; gap: 8px; color: var(--text-1); font-size: 12px; cursor: pointer; }
.check input { width: 15px; height: 15px; }
.check.toggle { position: relative; padding-left: 40px; min-height: 20px; }
.check.toggle input[type="checkbox"] { position: absolute; opacity: 0; width: 0; height: 0; }
.check.toggle .toggle-track {
  display: block; position: absolute; left: 0; top: 50%; transform: translateY(-50%);
  width: 34px; height: 20px; border-radius: 999px; background: var(--bg-tertiary);
  border: 0.5px solid var(--border-md); transition: background .15s;
}
.check.toggle .toggle-track::after {
  content: ""; position: absolute; top: 1px; left: 1px; width: 16px; height: 16px;
  background: var(--text-3); border-radius: 50%; transition: transform .15s, background .15s;
}
.check.toggle input[type="checkbox"]:checked ~ .toggle-track { background: var(--accent-subtle); border-color: rgba(94,106,210,0.3); }
.check.toggle input[type="checkbox"]:checked ~ .toggle-track::after { transform: translateX(14px); background: var(--accent); }

.table-wrapper { overflow-x: auto; min-width: 0; }
.table { width: 100%; border-collapse: collapse; }
.table th {
  text-align: left; font-size: 10px; font-weight: 600; color: var(--text-3);
  padding: 0 10px 8px; border-bottom: 0.5px solid var(--border);
  letter-spacing: .06em; text-transform: uppercase; white-space: nowrap;
}
.table td {
  padding: 10px; border-bottom: 0.5px solid var(--border);
  font-size: 12px; color: var(--text-1); vertical-align: middle;
}
.table tr:hover td { background: var(--bg-secondary); }
.table tr.active td { background: var(--bg-active); }
.cell-link { cursor: pointer; }
.cell-link:hover { color: var(--accent); text-decoration: underline; }
/* Kural Karşılaştırma's comparison table has one column per QRadar
   instance -- an arbitrary, potentially-scrolling width. The row-label
   column stays pinned so you don't lose track of which rule you're looking
   at while scrolling right (the first table in this app where horizontal
   scroll is a routine interaction, not an edge case). */
.table .sticky-col { position: sticky; left: 0; background: var(--bg); z-index: 1; }
.numeric { text-align: right; font-variant-numeric: tabular-nums; }
.text-muted { color: var(--text-2); }

.badge {
  display: inline-flex; align-items: center;
  font-size: 11px; font-weight: 500; padding: 2px 8px; border-radius: 10px; white-space: nowrap;
}
.badge.badge-success { background: var(--green-subtle);  color: var(--green); }
.badge.badge-warning { background: var(--amber-subtle);  color: var(--amber); }
.badge.badge-danger  { background: var(--red-subtle);    color: var(--red); }
.badge.badge-info    { background: var(--blue-subtle);   color: var(--blue); }
.badge.badge-accent  { background: var(--accent-subtle); color: var(--accent); }
.badge.badge-neutral { background: rgba(85,85,85,0.15);  color: var(--text-2); }

.kpi-modules { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 20px; }
.kpi-module {
  background: var(--bg-secondary); border: 0.5px solid var(--border);
  border-radius: var(--r-lg); padding: 14px 16px;
  display: flex; flex-direction: column; gap: 12px;
}
.kpi-module-hdr { display: flex; align-items: center; justify-content: space-between; }
.kpi-module-name {
  display: flex; align-items: center; gap: 7px;
  font-size: 11px; font-weight: 600; color: var(--text-2);
  text-transform: uppercase; letter-spacing: .06em;
}
.kpi-module-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.kpi-module-stats { display: flex; gap: 8px; }
.kpi-stat { flex: 1; background: var(--bg); border-radius: 6px; padding: 10px 12px; min-width: 0; }
.kpi-stat-val { font-size: 22px; font-weight: 500; color: var(--text-1); line-height: 1; margin-bottom: 4px; }
.kpi-stat-lbl { font-size: 10px; color: var(--text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

.mywork { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-bottom: 18px; }
.mywork-col { background: var(--bg-1); border: 0.5px solid var(--border-md); border-radius: var(--r); padding: 14px 16px; }
.mywork-hdr {
  font-size: 12px; font-weight: 600; color: var(--text-2);
  text-transform: uppercase; letter-spacing: .06em;
  margin-bottom: 10px; display: flex; align-items: center; gap: 8px;
}
.mywork-count {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 20px; height: 18px; padding: 0 6px;
  background: var(--bg-active); color: var(--text-1);
  border-radius: 9px; font-size: 11px; font-weight: 600;
}
.mywork-list { display: flex; flex-direction: column; gap: 3px; }
.mywork-empty { color: var(--text-3); font-size: 12px; padding: 8px 2px; }
.mywork-item { display: flex; align-items: center; gap: 10px; padding: 8px; border-radius: var(--r-sm); cursor: pointer; }
.mywork-item:hover { background: var(--bg-hover); }
.mywork-type { font-size: 11px; font-weight: 700; width: 20px; flex-shrink: 0; text-align: center; }
.mywork-title { flex: 1; min-width: 0; font-size: 12px; color: var(--text-1); }
@media (max-width: 900px) { .mywork { grid-template-columns: 1fr; } }

@keyframes overlay-in { from { opacity: 0; } to { opacity: 1; } }
@keyframes modal-in {
  from { opacity: 0; transform: translateY(-10px) scale(0.98); }
  to   { opacity: 1; transform: translateY(0)    scale(1);    }
}
.modal-overlay {
  position: fixed; inset: 0; background: rgba(0,0,0,0.6);
  display: flex; align-items: center; justify-content: center;
  z-index: 1000; padding: 20px; backdrop-filter: blur(2px);
  animation: overlay-in 0.15s ease;
}
.modal {
  background: var(--bg-secondary); border: 0.5px solid var(--border-md);
  border-radius: var(--r-lg); width: 100%; max-width: 640px; max-height: 90vh;
  display: flex; flex-direction: column; overflow: hidden;
  animation: modal-in 0.18s cubic-bezier(0.16, 1, 0.3, 1);
}
.modal-sm { max-width: 420px; }
.modal-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 14px 20px; border-bottom: 0.5px solid var(--border); flex-shrink: 0;
}
.modal-title { font-size: 14px; font-weight: 500; color: var(--text-1); }
.modal-close {
  background: none; border: none; color: var(--text-2); font-size: 16px; cursor: pointer;
  padding: 2px 4px; border-radius: var(--r-sm); line-height: 1;
}
.modal-close:hover { color: var(--text-1); background: var(--bg-hover); }
.modal-body { padding: 16px 20px; overflow-y: auto; flex: 1; display: flex; flex-direction: column; gap: 12px; }
.modal-body p { font-size: 12px; color: var(--text-2); }
.modal-footer {
  padding: 12px 20px; border-top: 0.5px solid var(--border);
  display: flex; justify-content: flex-end; gap: 8px; flex-shrink: 0;
}
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.detail-row { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.detail-label { font-size: 10px; color: var(--text-3); text-transform: uppercase; letter-spacing: .05em; font-weight: 500; }
.detail-value { font-size: 12px; color: var(--text-1); overflow-wrap: break-word; }

.settings-panel { background: var(--bg-secondary); border: 0.5px solid var(--border); border-radius: var(--r-lg); overflow: hidden; margin-bottom: 16px; }
.settings-panel-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 13px 16px; border-bottom: 0.5px solid var(--border);
}
.settings-panel-title { font-size: 13px; font-weight: 600; color: var(--text-1); }
.settings-panel-note { font-size: 11px; color: var(--text-2); padding: 10px 16px 0; }
.settings-list-heading {
  padding: 12px 16px 6px; font-size: 10px; font-weight: 600; color: var(--text-3);
  text-transform: uppercase; letter-spacing: .05em;
}
.settings-list { list-style: none; }
.settings-list li {
  display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
  padding: 11px 16px; border-bottom: 0.5px solid var(--border); font-size: 12px; color: var(--text-1);
}
.settings-list li:last-child { border-bottom: none; }
.settings-list li:hover { background: var(--bg-hover); }
.settings-list .item-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

.kaynak-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 6px; }
.kaynak-grid-item {
  display: flex; align-items: center; gap: 8px; min-width: 0;
  padding: 6px 10px; border-radius: var(--r); border: 0.5px solid var(--border); background: var(--bg-secondary);
}
.kaynak-grid-item:hover { background: var(--bg-hover); }
.kaynak-grid-item .check.toggle { padding-left: 34px; flex-shrink: 0; }
.kaynak-grid-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
.kaynak-grid-item .badge { flex-shrink: 0; }

.empty-state { text-align: center; padding: 48px 20px; color: var(--text-3); font-size: 12px; }

details.disclosure { margin-top: 4px; }
details.disclosure summary {
  cursor: pointer; font-size: 11px; color: var(--text-2); list-style: none; user-select: none;
}
details.disclosure summary::-webkit-details-marker { display: none; }
details.disclosure summary::before { content: "▸ "; }
details.disclosure[open] summary::before { content: "▾ "; }
details.disclosure .disclosure-body { margin-top: 10px; display: grid; gap: 10px; }

/* App-specific additions (not in the kit — built from the same tokens) */
.target-summary-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 18px; }
.target-summary-card { border: 0.5px solid var(--border); border-radius: var(--r-lg); background: var(--bg-secondary); padding: 14px 16px; display: grid; gap: 10px; }
.target-summary-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.excluded-panel { border: 0.5px solid var(--border); border-radius: var(--r); padding: 12px 16px; background: var(--bg-1); margin-top: 16px; }
.excluded-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 0; border-bottom: 0.5px solid var(--border); }
.excluded-row:last-child { border-bottom: none; }
.excluded-row form { margin: 0; }
.rule-accordion { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
.rule-accordion-item {
  border: 0.5px solid var(--border); border-radius: var(--r-lg); background: var(--bg-secondary); overflow: hidden;
}
.rule-accordion-item > summary {
  display: flex; align-items: center; gap: 12px; padding: 12px 16px;
  cursor: pointer; list-style: none; user-select: none;
}
.rule-accordion-item > summary::-webkit-details-marker { display: none; }
.rule-accordion-item > summary::before {
  content: "▸"; color: var(--text-3); font-size: 11px; flex-shrink: 0; transition: transform .15s;
}
.rule-accordion-item[open] > summary::before { transform: rotate(90deg); }
.rule-accordion-item > summary:hover { background: var(--bg-hover); }
.rule-accordion-title { font-size: 13px; color: var(--text-1); font-weight: 500; white-space: nowrap; }
.rule-accordion-meta { font-size: 11px; color: var(--text-3); flex: 1; min-width: 0; }
.rule-accordion-body { padding: 0 16px 16px; }
.rule-accordion-body form.settings-panel { border: none; background: none; }
.referans-ac-kapa {
  background: none; border: none; padding: 0; margin: 0; cursor: pointer;
  color: var(--accent); font: inherit; text-align: left;
}
.referans-ac-kapa:hover { text-decoration: underline; }
.referans-detay-satiri td { padding: 14px 16px; background: var(--bg-1); border-bottom: 0.5px solid var(--border); }
.step-badge {
  display: inline-flex; align-items: center; justify-content: center;
  width: 20px; height: 20px; border-radius: 50%; background: var(--bg-active); color: var(--text-1);
  font-size: 11px; font-weight: 600; flex-shrink: 0;
}
.step-row { display: flex; align-items: center; gap: 10px; margin-bottom: 14px; }
.step-row.done .step-badge { background: var(--green-subtle); color: var(--green); }
.kaynak-secici {
  display: flex; flex-direction: column; gap: 12px;
  max-height: 300px; overflow-y: auto; background: var(--bg-secondary);
  border: 0.5px solid var(--border-md); border-radius: var(--r-sm); padding: 10px 12px;
}
.kaynak-secici-group-title {
  font-size: 10px; color: var(--text-3); text-transform: uppercase; letter-spacing: .05em;
  font-weight: 600; margin-bottom: 6px;
}
.kaynak-secici-group-list { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 6px 12px; }

@media (max-width: 1000px) {
  .app { flex-direction: column; height: auto; min-height: 100vh; }
  .sidebar { width: 100%; flex-direction: row; flex-wrap: wrap; padding: 10px; }
  .sidebar-logo { padding: 4px 8px; width: 100%; }
  .sidebar-section { flex-direction: row; flex-wrap: wrap; padding: 0 4px; }
  .sidebar-bottom { margin-top: 0; flex-direction: row; padding: 0 4px; }
  .sidebar-divider { display: none; }
  .page-content { padding: 16px; }
  .form-grid, .detail-grid, .kpi-modules { grid-template-columns: 1fr; }
  .mywork { grid-template-columns: 1fr; }
  .target-summary-strip { grid-template-columns: 1fr; }
  .kaynak-grid { grid-template-columns: 1fr; }
  .filter-row { flex-direction: column; align-items: stretch; }
}
"""

# Ported from design-system/soc-ui.js. initTabNav/openModal/closeModal/
# copyFromAttr are the kit's real functions (copyFromAttr's feedback text
# translated to Turkish); everything else (fetchUrl/submitFormAjax/
# applySocResponse/confirmDelete) is new — this is what makes tab switches
# and form submits happen without a full-page reload, per the plan. Every
# request sent through here carries X-SOC-Fetch: 1 so the server knows to
# return a small {tab, message, panel_html} JSON envelope instead of a full
# page; a plain browser navigation (no JS, or the very first load) never sets
# that header and always gets the full page, so the app still works with JS
# disabled.
INTERACTIVE_JS = """
function initTabNav(onTabChange) {
  document.querySelectorAll(".nav-btn[data-tab]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn[data-tab]").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      const panel = document.getElementById("tab-" + btn.dataset.tab);
      if (panel) panel.classList.add("active");
      if (typeof onTabChange === "function") onTabChange(btn.dataset.tab);
    });
  });
}

function openModal(id, { closeOnOverlayClick = true } = {}) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.display = "flex";
  if (closeOnOverlayClick && !el.dataset.overlayBound) {
    el.addEventListener("click", e => { if (e.target === el) closeModal(id); });
    el.dataset.overlayBound = "1";
  }
}
function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.style.display = "none";
}

function copyFromAttr(btn) {
  const text = btn.getAttribute("data-copy") || "";
  const done = () => {
    const old = btn.innerHTML;
    btn.innerHTML = "&#10003; Kopyalandı";
    setTimeout(() => { btn.innerHTML = old; }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(() => _fallbackCopy(text, done));
  } else {
    _fallbackCopy(text, done);
  }
}
function _fallbackCopy(text, done) {
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.focus(); ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
    done();
  } catch (e) { console.error("Kopyalama başarısız", e); }
}

function confirmDelete(btn) {
  return confirm(btn.getAttribute("data-confirm") || "Emin misiniz?");
}

function updateKaynakSecici(box) {
  const checked = Array.from(box.querySelectorAll('input[type="checkbox"]:checked'));
  const countTarget = document.getElementById(box.dataset.countTarget);
  if (countTarget) countTarget.value = checked.length || 1;
  const joinTarget = box.dataset.joinTarget ? document.getElementById(box.dataset.joinTarget) : null;
  if (joinTarget) joinTarget.value = checked.map(c => c.value).join(",");
}

function fetchUrl(url, targetSelector) {
  fetch(url, { headers: { "X-SOC-Fetch": "1" } })
    .then(r => r.json())
    .then(data => applySocResponse(data, targetSelector))
    .catch(() => { location.href = url; });
}

function submitFormAjax(form, submitter) {
  const formData = submitter ? new FormData(form, submitter) : new FormData(form);
  const method = (form.getAttribute("method") || "GET").toUpperCase();
  const action = form.getAttribute("action") || location.pathname;
  const targetSelector = form.dataset.target || null;
  if (method === "GET") {
    fetchUrl(action.split("?")[0] + "?" + new URLSearchParams(formData).toString(), targetSelector);
    return;
  }
  // Scoped narrowly to buttons opting in via data-disable-on-submit — this
  // app has no general submit-button-disabling convention, and adding one
  // for every form here would be a much bigger change than one button
  // (CRE "Şimdi Topla") actually needs, given it can sit unresponsive for a
  // while and an impatient re-click would otherwise fire a second
  // collect_all() run before the first response lands.
  const busy = submitter && submitter.dataset.disableOnSubmit === "1" ? submitter : null;
  if (busy) {
    busy.disabled = true;
    busy.dataset.origLabel = busy.textContent;
    busy.textContent = busy.dataset.busyLabel || "Çalışıyor…";
  }
  const reenable = () => {
    if (!busy) return;
    busy.disabled = false;
    if (busy.dataset.origLabel) busy.textContent = busy.dataset.origLabel;
  };
  fetch(action, {
    method: method,
    headers: { "X-SOC-Fetch": "1", "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(formData),
  })
    .then(r => r.json())
    .then(data => { reenable(); applySocResponse(data, targetSelector); })
    .catch(() => { reenable(); form.submit(); });
}

function applySocResponse(data, targetSelector) {
  const statusEl = document.querySelector(".status-msg");
  if (statusEl) statusEl.textContent = data.message || "";
  // targetSelector means "this came from an inline widget (e.g. a
  // Referans Setleri accordion row) — update just that slot, don't touch
  // tab/nav state at all" — it's a different response shape (a bare
  // fragment) than a normal tab's panel_html.
  if (targetSelector) {
    const target = document.querySelector(targetSelector);
    if (target) target.innerHTML = data.panel_html;
    return;
  }
  if (data.tab) {
    document.querySelectorAll(".nav-btn[data-tab]").forEach(b => {
      b.classList.toggle("active", b.dataset.tab === data.tab);
    });
    document.querySelectorAll(".tab-panel").forEach(p => {
      p.classList.toggle("active", p.id === "tab-" + data.tab);
    });
    const titleEl = document.querySelector(".topbar-title");
    const navBtn = document.querySelector('.nav-btn[data-tab="' + data.tab + '"] span');
    if (titleEl && navBtn) titleEl.textContent = navBtn.textContent;
    const panel = document.getElementById("tab-" + data.tab);
    if (panel) panel.innerHTML = data.panel_html;
  }
}

function toggleReferansDetay(btn) {
  const setName = btn.dataset.set;
  const detailRow = btn.closest("tr").nextElementSibling;
  if (!detailRow || !detailRow.classList.contains("referans-detay-satiri")) return;
  const isOpen = detailRow.style.display !== "none";
  if (isOpen) {
    detailRow.style.display = "none";
    return;
  }
  detailRow.style.display = "";
  const slot = document.getElementById(btn.dataset.slot);
  if (!slot || slot.dataset.loaded === "1") return;
  slot.innerHTML = '<div class="empty-state">Yükleniyor…</div>';
  const tab = btn.dataset.tab || "referans-setleri";
  let url = "/?tab=" + encodeURIComponent(tab) + "&set=" + encodeURIComponent(setName) + "&fragment=1";
  if (btn.dataset.instance) {
    url += "&instance=" + encodeURIComponent(btn.dataset.instance);
  }
  fetch(url, { headers: { "X-SOC-Fetch": "1" } })
    .then(r => r.json())
    .then(data => { slot.innerHTML = data.panel_html; slot.dataset.loaded = "1"; })
    .catch(() => { slot.innerHTML = '<div class="form-error">Yüklenemedi, tekrar dene.</div>'; });
}

function toggleMitreSlot(btn) {
  const slot = document.getElementById(btn.dataset.slot);
  if (!slot || slot.dataset.loaded === "1") return;
  slot.textContent = "Yükleniyor…";
  const url = "/?tab=kural-karsilastirma&fragment=1"
    + "&mitre_instance=" + encodeURIComponent(btn.dataset.instance)
    + "&mitre_rule_id=" + encodeURIComponent(btn.dataset.ruleId);
  fetch(url, { headers: { "X-SOC-Fetch": "1" } })
    .then(r => r.json())
    .then(data => { slot.innerHTML = data.panel_html; slot.dataset.loaded = "1"; })
    .catch(() => { slot.innerHTML = '<span class="form-error">Yüklenemedi</span>'; });
  btn.style.display = "none";
}

function initSocApp() {
  initTabNav(tab => fetchUrl("/?tab=" + encodeURIComponent(tab)));
  document.body.addEventListener("submit", e => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    e.preventDefault();
    submitFormAjax(form, e.submitter);
  });
  document.body.addEventListener("click", e => {
    const referansBtn = e.target.closest(".referans-ac-kapa");
    if (referansBtn) { toggleReferansDetay(referansBtn); return; }
    const mitreBtn = e.target.closest(".mitre-toggle");
    if (mitreBtn) { toggleMitreSlot(mitreBtn); return; }
    const link = e.target.closest("a[data-nav]");
    if (!link) return;
    e.preventDefault();
    const url = new URL(link.href, location.href);
    fetchUrl(url.pathname + url.search);
  });
  document.body.addEventListener("change", e => {
    if (e.target.type !== "checkbox") return;
    const box = e.target.closest(".kaynak-secici");
    if (box) updateKaynakSecici(box);
  });
}
document.addEventListener("DOMContentLoaded", initSocApp);
"""
