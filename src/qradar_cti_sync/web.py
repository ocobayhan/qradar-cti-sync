from __future__ import annotations

import html
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from qradar_cti_sync.config import load_config, save_config
from qradar_cti_sync.models import (
    AggregatedIOC,
    AppConfig,
    PublishRule,
    QRadarConfig,
    QRadarTargetConfig,
    SourceConfig,
)
from qradar_cti_sync.publisher import FilePublisher, MultiQRadarPublisher
from qradar_cti_sync.qradar import QRadarClient
from qradar_cti_sync.sources import BUILTIN_SOURCES, SourceClient
from qradar_cti_sync.sync import aggregate_records, evaluate_publish_rules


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
        qradar_targets=[
            QRadarTargetConfig(
                name="primary",
                base_url="https://qradar.example.local",
                api_token="REPLACE_ME",
            )
        ],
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
    )


def load_or_default_config(config_path: Path) -> AppConfig:
    if config_path.exists():
        return load_config(config_path)
    return default_config()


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

    aggregated = aggregate_records(records, config.min_confidence)
    rule_matches = evaluate_publish_rules(records, config.publish_rules)
    return PreviewResult(
        source_counts=source_counts,
        source_errors=source_errors,
        unique={key: sorted(value.values(), key=lambda item: item.value) for key, value in aggregated.items()},
        rule_matches={
            key: sorted(value.values(), key=lambda item: item.value)
            for key, value in rule_matches.items()
        },
    )


def managed_reference_rules(config: AppConfig) -> list[PublishRule]:
    return [rule for rule in config.publish_rules if rule.enabled]


def selected_reference_rule(config: AppConfig, reference_set: str | None) -> PublishRule | None:
    rules = managed_reference_rules(config)
    if reference_set:
        return next((rule for rule in rules if rule.reference_set == reference_set), None)
    return rules[0] if rules else None


def load_reference_set_content(config: AppConfig, rule: PublishRule | None) -> ReferenceSetContent | None:
    if rule is None:
        return None
    if config.publish_mode == "file":
        sections = read_file_reference_sections(config.file_output_path)
        rows = [ReferenceSetRow(value=value, source="local file") for value in sections.get(rule.reference_set, [])]
        return ReferenceSetContent(rule=rule, rows=rows, total_count=len(rows), source=config.file_output_path)

    target = next((item for item in config.qradar_targets if item.name == rule.target_name), None)
    if target is None:
        return ReferenceSetContent(rule=rule, rows=[], total_count=0, source="qradar", error="QRadar target not found")
    try:
        payload = QRadarClient(
            base_url=target.base_url,
            api_token=target.api_token,
            api_version=target.api_version,
            verify_tls=target.verify_tls,
        ).get_reference_set(rule.reference_set)
    except Exception as exc:
        return ReferenceSetContent(rule=rule, rows=[], total_count=0, source=target.name, error=str(exc))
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
        source=target.name,
        error="Reference set does not exist yet" if payload.get("missing") else "",
    )


def delete_reference_value(config: AppConfig, rule: PublishRule, value: str) -> str:
    if config.publish_mode == "file":
        removed = remove_file_reference_value(config.file_output_path, rule.reference_set, value)
        if removed:
            return f"Deleted {value} from local reference set {rule.reference_set}"
        return f"{value} was not found in local reference set {rule.reference_set}"

    target = next((item for item in config.qradar_targets if item.name == rule.target_name), None)
    if target is None:
        raise ValueError(f"QRadar target not found: {rule.target_name}")
    QRadarClient(
        base_url=target.base_url,
        api_token=target.api_token,
        api_version=target.api_version,
        verify_tls=target.verify_tls,
    ).delete_value(rule.reference_set, value)
    return f"Deleted {value} from QRadar reference set {rule.reference_set}"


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

    qradar_targets = current.qradar_targets
    if "targets_present" in form:
        qradar_targets = targets_from_form(form, current)

    publish_rules = current.publish_rules
    if "rules_present" in form:
        publish_rules = rules_from_form(form, current)

    primary_target = qradar_targets[0] if qradar_targets else QRadarTargetConfig(
        name="primary",
        base_url=current.qradar.base_url,
        api_token=current.qradar.api_token,
        api_version=current.qradar.api_version,
        verify_tls=current.qradar.verify_tls,
    )

    return AppConfig(
        qradar=QRadarConfig(
            base_url=primary_target.base_url.rstrip("/"),
            api_token=primary_target.api_token,
            api_version=primary_target.api_version,
            verify_tls=primary_target.verify_tls,
            ip_reference_set=_str_value(form, "ip_reference_set", current.qradar.ip_reference_set),
            domain_reference_set=_str_value(form, "domain_reference_set", current.qradar.domain_reference_set),
            time_to_live=_str_value(form, "time_to_live", current.qradar.time_to_live),
            timeout_type=current.qradar.timeout_type,
        ),
        sources=sources,
        qradar_targets=qradar_targets,
        publish_rules=publish_rules,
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
    )


def targets_from_form(form: dict[str, list[str]], current: AppConfig) -> list[QRadarTargetConfig]:
    targets: list[QRadarTargetConfig] = []
    for index in range(_int_value(form, "target_count", len(current.qradar_targets))):
        name = _str_value(form, f"target_name_{index}", "").strip()
        base_url = _str_value(form, f"target_base_url_{index}", "").strip().rstrip("/")
        api_token = _str_value(form, f"target_api_token_{index}", "").strip()
        if not name or not base_url:
            continue
        targets.append(
            QRadarTargetConfig(
                name=name,
                base_url=base_url,
                api_token=api_token,
                api_version=_str_value(form, f"target_api_version_{index}", "16.0"),
                verify_tls=_bool_value(form, f"target_verify_tls_{index}", True),
            )
        )
    if form.get("add_target", [""])[0] == "1":
        targets.append(
            QRadarTargetConfig(
                name=f"qradar-{len(targets) + 1}",
                base_url="https://qradar.example.local",
                api_token="REPLACE_ME",
            )
        )
    return targets or current.qradar_targets


def rules_from_form(form: dict[str, list[str]], current: AppConfig) -> list[PublishRule]:
    rules: list[PublishRule] = []
    for index in range(_int_value(form, "rule_count", len(current.publish_rules))):
        name = _str_value(form, f"rule_name_{index}", "").strip()
        reference_set = _str_value(form, f"rule_reference_set_{index}", "").strip()
        if not name or not reference_set:
            continue
        indicator_type = _choice_value(form, f"rule_indicator_type_{index}", {"ip", "domain"}, "ip")
        rules.append(
            PublishRule(
                name=name,
                indicator_type=indicator_type,
                reference_set=reference_set,
                target_name=_str_value(form, f"rule_target_name_{index}", "primary"),
                enabled=_bool_value(form, f"rule_enabled_{index}", False),
                min_confidence=_int_value(form, f"rule_min_confidence_{index}", 50),
                min_source_matches=_int_value(form, f"rule_min_source_matches_{index}", 1),
                source_names=form.get(f"rule_sources_{index}", []),
                time_to_live=_str_value(form, f"rule_time_to_live_{index}", "7 days"),
                timeout_type=_choice_value(
                    form,
                    f"rule_timeout_type_{index}",
                    {"LAST_SEEN", "FIRST_SEEN"},
                    "LAST_SEEN",
                ),
            )
        )
    if form.get("add_rule", [""])[0] == "1":
        rules.append(
            PublishRule(
                name=f"New rule {len(rules) + 1}",
                indicator_type="ip",
                reference_set=f"CTI_RULE_{len(rules) + 1}",
                target_name=(current.qradar_targets[0].name if current.qradar_targets else "primary"),
            )
        )
    return rules or current.publish_rules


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
                target_name=_str_value(
                    form,
                    "new_target_name",
                    config.qradar_targets[0].name if config.qradar_targets else "primary",
                ),
                enabled=True,
                min_confidence=_int_value(form, "new_min_confidence", 80),
                min_source_matches=_int_value(form, "new_min_source_matches", 1),
            )
        )
    elif action == "delete_rule":
        index = _zero_based_index(form, "rule_index", len(rules))
        if index is not None:
            rules.pop(index)
    elif action == "save_rule":
        index = _zero_based_index(form, "rule_index", len(rules))
        if index is not None:
            rules[index] = PublishRule(
                name=_str_value(form, "rule_name", rules[index].name),
                indicator_type=_choice_value(form, "rule_indicator_type", {"ip", "domain"}, rules[index].indicator_type),
                reference_set=_str_value(form, "rule_reference_set", rules[index].reference_set),
                target_name=_str_value(form, "rule_target_name", rules[index].target_name),
                enabled=_bool_value(form, "rule_enabled", rules[index].enabled),
                min_confidence=_int_value(form, "rule_min_confidence", rules[index].min_confidence),
                min_source_matches=_int_value(form, "rule_min_source_matches", rules[index].min_source_matches),
                source_names=form.get("rule_sources", []),
                time_to_live=_str_value(form, "rule_time_to_live", rules[index].time_to_live),
                timeout_type=_choice_value(
                    form,
                    "rule_timeout_type",
                    {"LAST_SEEN", "FIRST_SEEN"},
                    rules[index].timeout_type,
                ),
            )
    else:
        return config

    return AppConfig(
        qradar=config.qradar,
        sources=config.sources,
        qradar_targets=config.qradar_targets,
        publish_rules=rules,
        poll_interval_seconds=config.poll_interval_seconds,
        output_dir=config.output_dir,
        min_confidence=config.min_confidence,
        ip_min_source_matches=config.ip_min_source_matches,
        domain_min_source_matches=config.domain_min_source_matches,
        publish_mode=config.publish_mode,
        file_output_path=config.file_output_path,
        reference_refresh_interval_seconds=config.reference_refresh_interval_seconds,
    )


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


def rule_action_message(action: str) -> str:
    return {
        "add_rule": "Reference set rule created",
        "delete_rule": "Reference set rule deleted",
        "save_rule": "Reference set rule saved",
    }.get(action, "Rule configuration updated")


def refresh_message(config: AppConfig, rule: PublishRule) -> str:
    if config.publish_mode == "qradar":
        return f"Refreshed {rule.reference_set} from QRadar"
    return f"Refreshed {rule.reference_set} from local file output"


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


def run_web_server(config_path: Path, host: str, port: int) -> None:
    class Handler(WebHandler):
        app_config_path = config_path

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"QRadar CTI Sync web UI listening on http://{host}:{port}")
    server.serve_forever()


class WebHandler(BaseHTTPRequestHandler):
    app_config_path = Path("config/qradar_cti_sync.json")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/":
            self.send_error(404)
            return
        query = parse_qs(parsed.query)
        tab = query.get("tab", ["overview"])[0]
        selected_set = query.get("set", [""])[0]
        selected_rule = query.get("rule", ["0"])[0]
        search = query.get("q", [""])[0]
        config = load_or_default_config(self.app_config_path)
        reference_content = None
        if tab == "sets":
            reference_content = load_reference_set_content(
                config,
                selected_reference_rule(config, selected_set or None),
            )
        self._send_html(
            render_page(
                config,
                tab=tab,
                reference_content=reference_content,
                selected_rule_index=_safe_int(selected_rule, 0),
                reference_search=search,
            )
        )

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        current = load_or_default_config(self.app_config_path)
        config = config_from_form(form, current)
        action = form.get("action", ["preview"])[0]
        tab = form.get("tab", ["overview"])[0]
        selected_rule_index = _safe_int(form.get("rule_index", ["0"])[0], 0)
        reference_search = _str_value(form, "reference_search", "")

        message = ""
        preview: PreviewResult | None = None
        reference_content: ReferenceSetContent | None = None
        if action in {"add_rule", "delete_rule", "save_rule"}:
            config = apply_rule_action(form, config)
            save_config(config, self.app_config_path)
            message = rule_action_message(action)
            tab = "rules"
            if action == "delete_rule":
                selected_rule_index = max(0, min(selected_rule_index, len(config.publish_rules) - 1))
            elif action == "add_rule":
                selected_rule_index = max(0, len(config.publish_rules) - 1)
        if action in {"save", "preview", "publish_file", "publish_qradar"}:
            save_config(config, self.app_config_path)
            message = f"Configuration saved to {self.app_config_path}"
        if action in {"preview", "publish_file", "publish_qradar"}:
            preview = collect_preview(config, SourceClient(verify_tls=config.qradar.verify_tls))
        if action in {"publish_file", "publish_qradar"} and preview:
            rule_matches = {
                rule_name: {item.value: item for item in items}
                for rule_name, items in preview.rule_matches.items()
            }
            try:
                if action == "publish_qradar":
                    ip_count, domain_count = MultiQRadarPublisher.from_config(config).publish_rules(config, rule_matches)
                    message = f"Published {ip_count} IP and {domain_count} domain indicators to QRadar"
                else:
                    ip_count, domain_count = FilePublisher().publish_rules(config, rule_matches)
                    message = f"Published {ip_count} IP and {domain_count} domain indicators to {config.file_output_path}"
            except Exception as exc:
                message = str(exc)
        if action in {"delete_reference_value", "refresh_reference_set"}:
            reference_set = _str_value(form, "reference_set", "")
            value = _str_value(form, "reference_value", "")
            rule = selected_reference_rule(config, reference_set)
            if action == "delete_reference_value" and rule and value:
                try:
                    message = delete_reference_value(config, rule, value)
                except Exception as exc:
                    message = str(exc)
            elif action == "refresh_reference_set" and rule:
                message = refresh_message(config, rule)
            if rule:
                reference_content = load_reference_set_content(config, rule)
            tab = "sets"

        if action in {"preview", "publish_file", "publish_qradar"}:
            tab = "preview"
        if tab == "sets" and reference_content is None:
            reference_content = load_reference_set_content(
                config,
                selected_reference_rule(config, form.get("reference_set", [""])[0] or None),
            )

        self._send_html(
            render_page(
                config,
                preview=preview,
                message=message,
                tab=tab,
                reference_content=reference_content,
                selected_rule_index=selected_rule_index,
                reference_search=reference_search,
            )
        )

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args: Any) -> None:
        return


def render_page(
    config: AppConfig,
    preview: PreviewResult | None = None,
    reference_content: ReferenceSetContent | None = None,
    message: str = "",
    tab: str = "overview",
    selected_rule_index: int = 0,
    reference_search: str = "",
) -> str:
    tabs = {"overview", "sets", "rules", "sources", "publishing", "preview"}
    active_tab = tab if tab in tabs else "overview"
    active_panel = render_active_panel(
        config,
        preview,
        reference_content,
        active_tab,
        selected_rule_index,
        reference_search,
    )
    auto_refresh = ""
    if active_tab == "sets":
        auto_refresh = f"""
  <meta http-equiv="refresh" content="{config.reference_refresh_interval_seconds}">"""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  {auto_refresh}
  <title>QRadar CTI Sync</title>
  <style>{CSS}</style>
</head>
<body>
  <div class="app">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-mark">CTI</span>
        <div>
          <strong>QRadar Sync</strong>
          <span>Reference set manager</span>
        </div>
      </div>
      <nav>
        {nav_item("overview", "Overview", active_tab)}
        {nav_item("sets", "Reference Sets", active_tab)}
        {nav_item("rules", "Rules", active_tab)}
        {nav_item("sources", "Sources", active_tab)}
        {nav_item("publishing", "Publishing", active_tab)}
        {nav_item("preview", "Preview", active_tab)}
      </nav>
      <div class="sidebar-foot">
        <span>{enabled_source_count(config)} sources enabled</span>
        <span>{html.escape(config.publish_mode)} mode</span>
      </div>
    </aside>

    <main class="workspace">
      <header class="topbar">
        <div>
          <p class="eyebrow">Midnight command center</p>
          <h1>{page_title(active_tab)}</h1>
        </div>
        <div class="status">{html.escape(message or status_text(config))}</div>
      </header>
      {active_panel}
    </main>
  </div>
</body>
</html>"""


def render_active_panel(
    config: AppConfig,
    preview: PreviewResult | None,
    reference_content: ReferenceSetContent | None,
    tab: str,
    selected_rule_index: int,
    reference_search: str,
) -> str:
    if tab == "sets":
        return render_reference_sets_panel(config, reference_content, reference_search)
    if tab == "sources":
        return render_sources_panel(config)
    if tab == "rules":
        return render_rules_panel(config, selected_rule_index)
    if tab == "publishing":
        return render_publishing_panel(config)
    if tab == "preview":
        return render_preview_panel(config, preview)
    return render_overview_panel(config)


def nav_item(tab: str, label: str, active_tab: str) -> str:
    active = "active" if tab == active_tab else ""
    return f"<a class=\"nav-item {active}\" href=\"/?tab={tab}\">{html.escape(label)}</a>"


def page_title(tab: str) -> str:
    return {
        "overview": "Reference set overview",
        "sets": "Managed reference sets",
        "sources": "Source selection",
        "rules": "Reference set rules",
        "publishing": "Publishing target",
        "preview": "IOC preview",
    }[tab]


def status_text(config: AppConfig) -> str:
    return (
        f"{enabled_rule_count(config)} publish rules, "
        f"{len(config.qradar_targets)} QRadar targets, "
        f"{enabled_source_count(config)} feeds selected"
    )


def enabled_source_count(config: AppConfig) -> int:
    return sum(1 for source in config.sources if source.enabled)


def enabled_rule_count(config: AppConfig) -> int:
    return sum(1 for rule in config.publish_rules if rule.enabled)


def render_overview_panel(config: AppConfig) -> str:
    reference_rows = "".join(render_reference_set_summary(rule) for rule in managed_reference_rules(config))
    return f"""
    <section class="panel-stack">
      <div class="metric-grid">
        <div class="metric"><span>Sources</span><strong>{enabled_source_count(config)}</strong></div>
        <div class="metric"><span>Managed sets</span><strong>{enabled_rule_count(config)}</strong></div>
        <div class="metric"><span>QRadar targets</span><strong>{len(config.qradar_targets)}</strong></div>
        <div class="metric"><span>Publish mode</span><strong>{html.escape(config.publish_mode)}</strong></div>
      </div>
      <section class="panel">
        <div class="panel-head">
          <h2>Reference set portfolio</h2>
          <a class="inline-action" href="/?tab=sets">Open managed sets</a>
        </div>
        <div class="reference-summary">{reference_rows or "<p class=\"muted\">No enabled reference set rules.</p>"}</div>
      </section>
    </section>"""


def render_reference_set_summary(rule: PublishRule) -> str:
    confidence_band = confidence_label(rule.min_confidence)
    return f"""
    <a class="reference-tile" href="/?tab=sets&amp;set={html.escape(rule.reference_set)}">
      <div>
        <strong>{html.escape(rule.reference_set)}</strong>
        <span>{html.escape(rule.name)}</span>
      </div>
      <div class="reference-meta">
        <span>{html.escape(rule.indicator_type.upper())}</span>
        <span>{html.escape(confidence_band)}</span>
        <span>{rule.min_source_matches}+ sources</span>
      </div>
    </a>"""


def render_reference_sets_panel(
    config: AppConfig,
    content: ReferenceSetContent | None,
    search: str,
) -> str:
    selected_name = content.rule.reference_set if content else ""
    cards = "".join(
        render_reference_set_card(rule, selected_name)
        for rule in managed_reference_rules(config)
    )
    detail = render_reference_set_detail(config, content, search)
    return f"""
    <section class="set-layout">
      <div class="panel-stack">
        <section class="panel">
          <div class="panel-head">
            <h2>Managed reference sets</h2>
            <a class="inline-action" href="/?tab=rules">Edit rules</a>
          </div>
          <p class="panel-note">QRadar mode reads the live reference set from QRadar. File mode reads the local publish file. This page auto-refreshes every {config.reference_refresh_interval_seconds} seconds.</p>
          <div class="set-list">{cards or "<p class=\"muted\">Create and enable a rule to manage a reference set.</p>"}</div>
        </section>
      </div>
      {detail}
    </section>"""


def render_reference_set_card(rule: PublishRule, selected_name: str) -> str:
    active = "active" if rule.reference_set == selected_name else ""
    source_scope = ", ".join(rule.source_names) if rule.source_names else "all selected feeds"
    return f"""
    <a class="set-card {active}" href="/?tab=sets&amp;set={html.escape(rule.reference_set)}">
      <div class="set-card-main">
        <span class="set-type">{html.escape(rule.indicator_type.upper())}</span>
        <strong>{html.escape(rule.reference_set)}</strong>
      </div>
      <div class="summary-list tight">
        <div><span>Band</span><strong>{html.escape(confidence_label(rule.min_confidence))}</strong></div>
        <div><span>Confidence</span><strong>{rule.min_confidence}+</strong></div>
        <div><span>Source matches</span><strong>{rule.min_source_matches}+</strong></div>
        <div><span>Target</span><strong>{html.escape(rule.target_name)}</strong></div>
        <div><span>Feed scope</span><strong>{html.escape(source_scope)}</strong></div>
      </div>
    </a>"""


def render_reference_set_detail(
    config: AppConfig,
    content: ReferenceSetContent | None,
    search: str,
) -> str:
    if content is None:
        return """
        <section class="panel">
          <div class="panel-head"><h2>Reference set contents</h2></div>
          <p class="muted">Select a managed reference set to inspect its current values.</p>
        </section>"""
    visible_rows = filter_reference_rows(content.rows, search)
    rows = "".join(render_reference_value_row(content.rule.reference_set, row, search) for row in visible_rows[:200])
    if not rows:
        rows = "<tr><td colspan=\"5\" class=\"muted\">No values found in this reference set.</td></tr>"
    error = f"<p class=\"error-text\">{html.escape(content.error)}</p>" if content.error else ""
    visible_note = ""
    if content.total_count > len(visible_rows):
        visible_note = f"<p class=\"muted\">Showing {min(len(visible_rows), 200)} of {content.total_count} values. Search filters the loaded values.</p>"
    mode_label = "QRadar live" if config.publish_mode == "qradar" else "Local file"
    return f"""
    <section class="panel">
      <div class="panel-head">
        <div>
          <h2>{html.escape(content.rule.reference_set)}</h2>
          <p class="panel-subtitle">{html.escape(content.rule.name)} - {html.escape(mode_label)} - {html.escape(content.source)}</p>
        </div>
        <div class="button-row">
          <form method="post" class="inline-form">
            <input type="hidden" name="tab" value="sets">
            <input type="hidden" name="action" value="refresh_reference_set">
            <input type="hidden" name="reference_set" value="{html.escape(content.rule.reference_set)}">
            <button type="submit" class="ghost-button">Refresh now</button>
          </form>
          <a class="inline-action" href="/?tab=preview">Preview publish output</a>
        </div>
      </div>
      <div class="metrics compact-metrics">
        <div><strong>{content.total_count}</strong><span>current values</span></div>
        <div><strong>{html.escape(content.rule.indicator_type.upper())}</strong><span>type</span></div>
        <div><strong>{content.rule.min_confidence}+</strong><span>confidence</span></div>
        <div><strong>{content.rule.min_source_matches}+</strong><span>source matches</span></div>
      </div>
      <form method="get" class="search-row">
        <input type="hidden" name="tab" value="sets">
        <input type="hidden" name="set" value="{html.escape(content.rule.reference_set)}">
        <label class="field">
          <span>Search indicators</span>
          <input type="search" name="q" value="{html.escape(search)}" placeholder="Filter IP, domain, or source">
        </label>
        <button type="submit">Search</button>
      </form>
      {error}
      {visible_note}
      <table>
        <thead><tr><th>Indicator</th><th>Source</th><th>First seen</th><th>Last seen</th><th>Action</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </section>"""


def filter_reference_rows(rows: list[ReferenceSetRow], search: str) -> list[ReferenceSetRow]:
    needle = search.strip().lower()
    if not needle:
        return rows
    return [
        row
        for row in rows
        if needle in row.value.lower() or needle in row.source.lower()
    ]


def render_reference_value_row(reference_set: str, row: ReferenceSetRow, search: str) -> str:
    return f"""
    <tr>
      <td>{html.escape(row.value)}</td>
      <td>{html.escape(row.source)}</td>
      <td>{html.escape(row.first_seen)}</td>
      <td>{html.escape(row.last_seen)}</td>
      <td>
        <form method="post" class="inline-form">
          <input type="hidden" name="tab" value="sets">
          <input type="hidden" name="action" value="delete_reference_value">
          <input type="hidden" name="reference_set" value="{html.escape(reference_set)}">
          <input type="hidden" name="reference_value" value="{html.escape(row.value)}">
          <input type="hidden" name="reference_search" value="{html.escape(search)}">
          <button type="submit" class="danger-button">Delete</button>
        </form>
      </td>
    </tr>"""


def confidence_label(min_confidence: int) -> str:
    if min_confidence >= 80:
        return "high confidence"
    if min_confidence >= 60:
        return "medium confidence"
    return "low confidence"


def render_sources_panel(config: AppConfig) -> str:
    source_rows = "\n".join(render_source_row(config, name) for name in BUILTIN_SOURCES)
    return f"""
    <form method="post" class="panel-stack">
      <input type="hidden" name="tab" value="sources">
      <input type="hidden" name="sources_present" value="1">
      <section class="panel">
        <div class="panel-head">
          <h2>Feeds</h2>
          <button type="submit" name="action" value="save">Save sources</button>
        </div>
        <div class="sources">{source_rows}</div>
      </section>
    </form>"""


def render_rules_panel(config: AppConfig, selected_rule_index: int) -> str:
    if config.publish_rules:
        selected_rule_index = max(0, min(selected_rule_index, len(config.publish_rules) - 1))
    rule_tabs = "\n".join(
        render_rule_tab(rule, index, selected_rule_index)
        for index, rule in enumerate(config.publish_rules)
    )
    editor = render_selected_rule_editor(config, selected_rule_index)
    new_rule = render_new_rule_panel(config)
    return f"""
    <section class="rules-layout">
      <section class="panel compact">
        <div class="panel-head"><h2>Reference set rules</h2></div>
        <p class="panel-note">Each rule owns one reference set. Create the reference set name here before the first push to QRadar.</p>
        <div class="rule-tabs">{rule_tabs or "<p class=\"muted\">No rules yet.</p>"}</div>
        {new_rule}
      </section>
      <div class="panel-stack">
        {editor}
      <form method="post" class="panel compact">
        <input type="hidden" name="tab" value="rules">
        <div class="panel-head"><h2>Scheduler baseline</h2></div>
        <div class="grid two">
          {input_field("Global preview confidence floor", "min_confidence", config.min_confidence, "number")}
          {input_field("Feed update interval seconds", "poll_interval_seconds", config.poll_interval_seconds, "number")}
          {input_field("QRadar reference refresh seconds", "reference_refresh_interval_seconds", config.reference_refresh_interval_seconds, "number")}
        </div>
        <div class="button-row form-actions">
          <button type="submit" name="action" value="save">Save scheduler</button>
        </div>
      </form>
      </div>
    </section>"""


def render_rule_tab(rule: PublishRule, index: int, selected_rule_index: int) -> str:
    active = "active" if index == selected_rule_index else ""
    enabled = "On" if rule.enabled else "Off"
    return f"""
    <a class="rule-tab {active}" href="/?tab=rules&amp;rule={index}">
      <span class="set-type">{html.escape(rule.indicator_type.upper())}</span>
      <div>
        <strong>{html.escape(rule.reference_set)}</strong>
        <span>{html.escape(confidence_label(rule.min_confidence))} - {enabled}</span>
      </div>
    </a>"""


def render_selected_rule_editor(config: AppConfig, selected_rule_index: int) -> str:
    if not config.publish_rules:
        return """
        <section class="panel">
          <div class="panel-head"><h2>No rule selected</h2></div>
          <p class="muted">Create a reference set rule to start managing QRadar reference sets.</p>
        </section>"""
    selected_rule_index = max(0, min(selected_rule_index, len(config.publish_rules) - 1))
    rule = config.publish_rules[selected_rule_index]
    target_options = "".join(
        f"<option value=\"{html.escape(target.name)}\" {'selected' if target.name == rule.target_name else ''}>"
        f"{html.escape(target.name)}</option>"
        for target in config.qradar_targets
    )
    source_options = "".join(
        f"<option value=\"{html.escape(name)}\" {'selected' if name in rule.source_names else ''}>"
        f"{html.escape(name)}</option>"
        for name in BUILTIN_SOURCES
    )
    return f"""
    <form method="post" class="panel">
      <input type="hidden" name="tab" value="rules">
      <input type="hidden" name="rule_index" value="{selected_rule_index}">
      <div class="panel-head">
        <div>
          <h2>{html.escape(rule.reference_set)}</h2>
          <p class="panel-subtitle">{html.escape(rule.name)} - {html.escape(confidence_label(rule.min_confidence))}</p>
        </div>
        <label class="check">
          <input type="hidden" name="rule_enabled_present" value="1">
          <input type="checkbox" name="rule_enabled" {"checked" if rule.enabled else ""}>
          <span>Manage this set</span>
        </label>
      </div>
      <div class="rule-section-label">Reference set identity</div>
      <div class="grid rule-grid identity-grid">
        {text_field("Rule display name", "rule_name", rule.name)}
        {text_field("Reference set name", "rule_reference_set", rule.reference_set)}
        <label class="field">
          <span>Target QRadar</span>
          <select name="rule_target_name">{target_options}</select>
        </label>
        <label class="field">
          <span>IOC type</span>
          <select name="rule_indicator_type">
            <option value="ip" {"selected" if rule.indicator_type == "ip" else ""}>IP reference set</option>
            <option value="domain" {"selected" if rule.indicator_type == "domain" else ""}>Domain reference set</option>
          </select>
        </label>
      </div>
      <div class="rule-section-label">Publish conditions</div>
      <div class="grid rule-grid">
        {input_field("Minimum confidence", "rule_min_confidence", rule.min_confidence, "number")}
        {input_field("Minimum source matches", "rule_min_source_matches", rule.min_source_matches, "number")}
        {text_field("Reference set TTL", "rule_time_to_live", rule.time_to_live)}
        <label class="field">
          <span>Timeout type</span>
          <select name="rule_timeout_type">
            <option value="LAST_SEEN" {"selected" if rule.timeout_type == "LAST_SEEN" else ""}>LAST_SEEN</option>
            <option value="FIRST_SEEN" {"selected" if rule.timeout_type == "FIRST_SEEN" else ""}>FIRST_SEEN</option>
          </select>
        </label>
      </div>
      <label class="field">
        <span>Feed scope for this reference set</span>
        <select name="rule_sources" multiple size="5">{source_options}</select>
      </label>
      <div class="button-row form-actions">
        <button type="submit" name="action" value="save_rule">Save rule</button>
        <button type="submit" name="action" value="delete_rule" class="danger-button">Delete rule</button>
      </div>
    </form>"""


def render_new_rule_panel(config: AppConfig) -> str:
    target_options = "".join(
        f"<option value=\"{html.escape(target.name)}\">{html.escape(target.name)}</option>"
        for target in config.qradar_targets
    )
    return f"""
    <form method="post" class="new-rule-box">
      <input type="hidden" name="tab" value="rules">
      <div class="rule-section-label">New reference set</div>
      {text_field("Reference set name before first push", "new_reference_set", "")}
      {text_field("Rule display name", "new_rule_name", "")}
      <div class="grid two">
        <label class="field">
          <span>IOC type</span>
          <select name="new_indicator_type">
            <option value="ip">IP reference set</option>
            <option value="domain">Domain reference set</option>
          </select>
        </label>
        <label class="field">
          <span>Target QRadar</span>
          <select name="new_target_name">{target_options}</select>
        </label>
        {input_field("Minimum confidence", "new_min_confidence", 80, "number")}
        {input_field("Minimum source matches", "new_min_source_matches", 1, "number")}
      </div>
      <button type="submit" name="action" value="add_rule">Create rule</button>
    </form>"""


def render_publishing_panel(config: AppConfig) -> str:
    target_rows = "\n".join(
        render_target_row(target, index)
        for index, target in enumerate(config.qradar_targets)
    )
    return f"""
    <form method="post" class="panel-stack">
      <input type="hidden" name="tab" value="publishing">
      <input type="hidden" name="targets_present" value="1">
      <input type="hidden" name="target_count" value="{len(config.qradar_targets)}">
      <section class="panel">
        <div class="panel-head">
          <h2>QRadar targets</h2>
          <div class="button-row">
            <button type="submit" name="action" value="save">Save targets</button>
            <button type="submit" name="add_target" value="1" class="ghost-button">Add target</button>
          </div>
        </div>
        <div class="target-list">{target_rows}</div>
      </section>
      <section class="panel compact">
        <div class="panel-head"><h2>Local output</h2></div>
        <div class="grid two">
          {text_field("Output directory", "output_dir", config.output_dir)}
          {text_field("File output path", "file_output_path", config.file_output_path)}
        </div>
        <div class="settings-row">
          <label class="field mode-field">
            <span>Publish mode</span>
            <select name="publish_mode">
              <option value="file" {"selected" if config.publish_mode == "file" else ""}>file</option>
              <option value="qradar" {"selected" if config.publish_mode == "qradar" else ""}>qradar</option>
            </select>
          </label>
        </div>
      </section>
    </form>"""


def render_preview_panel(config: AppConfig, preview: PreviewResult | None) -> str:
    preview_html = render_preview(preview) if preview else render_empty_preview()
    return f"""
    <form method="post" class="panel-stack">
      <input type="hidden" name="tab" value="preview">
      <section class="panel">
        <div class="panel-head">
          <h2>Collected intelligence</h2>
          <div class="button-row">
            <button type="submit" name="action" value="preview">Preview feeds</button>
            <button type="submit" name="action" value="publish_file" class="ghost-button">Publish to file</button>
            <button type="submit" name="action" value="publish_qradar" class="ghost-button">Publish to QRadar</button>
          </div>
        </div>
        {preview_html}
      </section>
    </form>"""


def render_rule_row(config: AppConfig, rule: PublishRule, index: int) -> str:
    target_options = "".join(
        f"<option value=\"{html.escape(target.name)}\" {'selected' if target.name == rule.target_name else ''}>"
        f"{html.escape(target.name)}</option>"
        for target in config.qradar_targets
    )
    source_options = "".join(
        f"<option value=\"{html.escape(name)}\" {'selected' if name in rule.source_names else ''}>"
        f"{html.escape(name)}</option>"
        for name in BUILTIN_SOURCES
    )
    return f"""
    <section class="rule-card">
      <div class="rule-card-head">
        <div class="rule-title">
          <span class="set-type">{html.escape(rule.indicator_type.upper())}</span>
          <div>
            <h3>{html.escape(rule.reference_set)}</h3>
            <p>{html.escape(confidence_label(rule.min_confidence))} - {rule.min_confidence}+ confidence - {rule.min_source_matches}+ source match</p>
          </div>
        </div>
        <label class="check">
          <input type="hidden" name="rule_enabled_{index}_present" value="1">
          <input type="checkbox" name="rule_enabled_{index}" {"checked" if rule.enabled else ""}>
          <span>Manage this set</span>
        </label>
      </div>
      <div class="rule-section-label">Reference set identity</div>
      <div class="grid rule-grid identity-grid">
        {text_field("Rule name", f"rule_name_{index}", rule.name)}
        {text_field("Reference set", f"rule_reference_set_{index}", rule.reference_set)}
        <label class="field">
          <span>Target QRadar</span>
          <select name="rule_target_name_{index}">{target_options}</select>
        </label>
        <label class="field">
          <span>IOC type</span>
          <select name="rule_indicator_type_{index}">
            <option value="ip" {"selected" if rule.indicator_type == "ip" else ""}>IP reference set</option>
            <option value="domain" {"selected" if rule.indicator_type == "domain" else ""}>Domain reference set</option>
          </select>
        </label>
      </div>
      <div class="rule-section-label">Publish conditions</div>
      <div class="grid rule-grid">
        {input_field("Minimum confidence", f"rule_min_confidence_{index}", rule.min_confidence, "number")}
        {input_field("Minimum source matches", f"rule_min_source_matches_{index}", rule.min_source_matches, "number")}
        {text_field("Reference set TTL", f"rule_time_to_live_{index}", rule.time_to_live)}
        <label class="field">
          <span>Timeout type</span>
          <select name="rule_timeout_type_{index}">
            <option value="LAST_SEEN" {"selected" if rule.timeout_type == "LAST_SEEN" else ""}>LAST_SEEN</option>
            <option value="FIRST_SEEN" {"selected" if rule.timeout_type == "FIRST_SEEN" else ""}>FIRST_SEEN</option>
          </select>
        </label>
      </div>
      <label class="field">
        <span>Feed scope for this reference set</span>
        <select name="rule_sources_{index}" multiple size="4">{source_options}</select>
      </label>
    </section>"""


def render_target_row(target: QRadarTargetConfig, index: int) -> str:
    return f"""
    <section class="rule-card">
      <div class="rule-card-head">
        <h3>{html.escape(target.name)}</h3>
        <label class="check">
          <input type="hidden" name="target_verify_tls_{index}_present" value="1">
          <input type="checkbox" name="target_verify_tls_{index}" {"checked" if target.verify_tls else ""}>
          <span>Verify TLS</span>
        </label>
      </div>
      <div class="grid two">
        {text_field("Target name", f"target_name_{index}", target.name)}
        {text_field("QRadar base URL", f"target_base_url_{index}", target.base_url)}
        {text_field("QRadar API version", f"target_api_version_{index}", target.api_version)}
        {password_field("QRadar SEC token", f"target_api_token_{index}", target.api_token)}
      </div>
    </section>"""


def render_source_row(config: AppConfig, name: str) -> str:
    definition = BUILTIN_SOURCES[name]
    source_config = next((item for item in config.sources if item.name == name), None)
    enabled = source_config.enabled if source_config else True
    weight = source_config.weight if source_config else definition.default_weight
    interval = source_config.interval_seconds if source_config else definition.default_interval_seconds
    return f"""
    <div class="source-row">
      <label class="check source-name">
        <input type="checkbox" name="sources" value="{html.escape(name)}" {"checked" if enabled else ""}>
        <span>{html.escape(name)}</span>
      </label>
      <span class="badge">{html.escape(definition.indicator_hint)}</span>
      <label>Weight <input type="number" name="weight_{html.escape(name)}" value="{weight}" min="1" max="100"></label>
      <label>Interval <input type="number" name="interval_{html.escape(name)}" value="{interval}" min="1"></label>
    </div>"""


def render_preview(preview: PreviewResult) -> str:
    publishable_ip = {
        item.value
        for items in preview.rule_matches.values()
        for item in items
        if item.indicator_type == "ip"
    }
    publishable_domain = {
        item.value
        for items in preview.rule_matches.values()
        for item in items
        if item.indicator_type == "domain"
    }
    rule_tables = "".join(
        render_ioc_table(f"Rule: {rule_name}", items)
        for rule_name, items in preview.rule_matches.items()
    )
    return f"""
    <div class="metrics">
      <div><strong>{len(preview.unique["ip"])}</strong><span>unique IP</span></div>
      <div><strong>{len(publishable_ip)}</strong><span>publishable IP</span></div>
      <div><strong>{len(preview.unique["domain"])}</strong><span>unique domain</span></div>
      <div><strong>{len(publishable_domain)}</strong><span>publishable domain</span></div>
    </div>
    {render_source_counts(preview)}
    <div class="tables">
      {rule_tables}
    </div>
    {render_errors(preview.source_errors)}
    """


def render_empty_preview() -> str:
    return "<p class=\"muted\">Run a preview to collect enabled feeds and see publishable indicators.</p>"


def render_source_counts(preview: PreviewResult) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td>{count}</td></tr>"
        for name, count in sorted(preview.source_counts.items())
    )
    return f"<table><thead><tr><th>Source</th><th>Records</th></tr></thead><tbody>{rows}</tbody></table>"


def render_ioc_table(title: str, items: list[AggregatedIOC]) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item.value)}</td>"
        f"<td>{item.confidence}</td>"
        f"<td>{len(item.sources)}</td>"
        f"<td>{html.escape(', '.join(sorted(item.sources)))}</td>"
        "</tr>"
        for item in items[:200]
    )
    if not rows:
        rows = "<tr><td colspan=\"4\" class=\"muted\">No matching indicators</td></tr>"
    return (
        f"<div><h3>{html.escape(title)}</h3>"
        "<table><thead><tr><th>Indicator</th><th>Confidence</th><th>Sources</th><th>Source names</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></div>"
    )


def render_errors(errors: dict[str, str]) -> str:
    if not errors:
        return ""
    rows = "".join(
        f"<tr><td>{html.escape(name)}</td><td>{html.escape(error)}</td></tr>"
        for name, error in sorted(errors.items())
    )
    return f"<h3>Source errors</h3><table><tbody>{rows}</tbody></table>"


def input_field(label: str, name: str, value: int, field_type: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"{field_type}\" name=\"{html.escape(name)}\" value=\"{value}\" min=\"1\"></label>"
    )


def text_field(label: str, name: str, value: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"text\" name=\"{html.escape(name)}\" value=\"{html.escape(value)}\"></label>"
    )


def password_field(label: str, name: str, value: str) -> str:
    return (
        f"<label class=\"field\"><span>{html.escape(label)}</span>"
        f"<input type=\"password\" name=\"{html.escape(name)}\" value=\"{html.escape(value)}\"></label>"
    )


CSS = """
:root {
  --color-pitch-black: #141414;
  --color-ghost-white: #f7f7f7;
  --color-muted-ash: #aaaaaa;
  --color-deep-grey: #0d0d0d;
  --color-soft-stone: #737373;
  --color-panel-background: #212121;
  --color-skeleton-glow: #303030;
  --color-error-red: #cb0f00;
  --color-selected-blue: #001040;
  --color-selected-hover-blue: #001959;
  --color-light-button-fill: #f5f5f5;
  --font-lausanne: 'Lausanne', ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --text-caption: 13px;
  --leading-caption: 1.43;
  --text-body-sm: 14px;
  --leading-body-sm: 1.43;
  --text-body: 40px;
  --leading-body: 1.3;
  --font-weight-light: 300;
  --font-weight-w450: 450;
  --font-weight-semibold: 600;
  --spacing-8: 8px;
  --spacing-12: 12px;
  --spacing-24: 24px;
  --spacing-32: 32px;
  --radius-lg: 8px;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  color: var(--color-ghost-white);
  background: var(--color-pitch-black);
  font-family: var(--font-lausanne);
  font-size: var(--text-body-sm);
  line-height: var(--leading-body-sm);
  letter-spacing: 0.022em;
}
a { color: inherit; text-decoration: none; }
.app {
  min-height: 100vh;
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
}
.sidebar {
  min-height: 100vh;
  border-right: 1px solid rgba(247, 247, 247, .08);
  padding: var(--spacing-24) var(--spacing-12);
  display: flex;
  flex-direction: column;
  gap: var(--spacing-24);
  background: var(--color-pitch-black);
}
.brand {
  display: grid;
  grid-template-columns: 42px 1fr;
  gap: var(--spacing-12);
  align-items: center;
  min-height: 48px;
}
.brand-mark {
  width: 38px;
  height: 38px;
  display: grid;
  place-items: center;
  border: 1px solid rgba(247, 247, 247, .12);
  border-radius: var(--radius-lg);
  color: var(--color-ghost-white);
  font-size: 13px;
  font-weight: var(--font-weight-semibold);
}
.brand strong {
  display: block;
  font-weight: var(--font-weight-semibold);
  color: var(--color-ghost-white);
}
.brand span:last-child,
.sidebar-foot span,
.muted {
  color: var(--color-muted-ash);
}
nav { display: grid; }
.nav-item {
  color: var(--color-muted-ash);
  padding: var(--spacing-8);
  border-top: 1px solid rgba(247, 247, 247, .04);
  font-weight: var(--font-weight-w450);
}
.nav-item:hover {
  color: var(--color-ghost-white);
  background: rgba(255, 255, 255, .025);
}
.nav-item.active {
  color: var(--color-ghost-white);
  background: linear-gradient(90deg, var(--color-selected-blue), transparent 72%);
}
.sidebar-foot {
  margin-top: auto;
  display: grid;
  gap: var(--spacing-8);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
.workspace {
  min-width: 0;
  padding: var(--spacing-24);
}
.topbar {
  min-height: 112px;
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--spacing-24);
  margin-bottom: var(--spacing-24);
}
.eyebrow {
  margin: 0 0 var(--spacing-8);
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
  font-weight: var(--font-weight-w450);
}
h1, h2, h3 { margin: 0; letter-spacing: 0; }
h1 {
  font-size: var(--text-body);
  line-height: var(--leading-body);
  font-weight: var(--font-weight-semibold);
  letter-spacing: 0.02em;
}
h2 {
  font-size: 14px;
  line-height: var(--leading-body-sm);
  color: var(--color-ghost-white);
  font-weight: var(--font-weight-semibold);
}
h3 {
  font-size: 13px;
  line-height: var(--leading-caption);
  color: var(--color-muted-ash);
  font-weight: var(--font-weight-w450);
  margin: var(--spacing-24) 0 var(--spacing-8);
}
.status {
  max-width: 460px;
  color: var(--color-muted-ash);
  border: 1px solid rgba(247, 247, 247, .08);
  border-radius: var(--radius-lg);
  background: var(--color-panel-background);
  padding: var(--spacing-12);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
.panel-stack {
  display: grid;
  gap: var(--spacing-24);
}
.panel {
  background: var(--color-panel-background);
  border: 1px solid rgba(247, 247, 247, .08);
  border-radius: var(--radius-lg);
  padding: var(--spacing-12);
}
.panel.compact { max-width: 760px; }
.panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--spacing-12);
  margin-bottom: var(--spacing-12);
}
.panel-subtitle {
  margin: 4px 0 0;
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
.panel-note {
  margin: 0 0 var(--spacing-12);
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
.grid { display: grid; gap: var(--spacing-12); }
.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.field {
  display: grid;
  gap: var(--spacing-8);
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
  font-weight: var(--font-weight-w450);
}
input, select {
  width: 100%;
  border: 1px solid rgba(247, 247, 247, .10);
  border-radius: var(--radius-lg);
  background: var(--color-pitch-black);
  color: var(--color-ghost-white);
  min-height: 38px;
  padding: var(--spacing-8) var(--spacing-12);
  font: inherit;
}
.check {
  display: inline-flex;
  align-items: center;
  gap: var(--spacing-8);
  color: var(--color-ghost-white);
  font-weight: var(--font-weight-w450);
}
.check input { width: 16px; min-height: 16px; }
.sources { display: grid; gap: var(--spacing-8); }
.rule-list,
.target-list {
  display: grid;
  gap: var(--spacing-12);
}
.rule-card {
  border: 1px solid rgba(247, 247, 247, .08);
  border-radius: var(--radius-lg);
  padding: var(--spacing-12);
  background: rgba(0, 0, 0, .12);
  display: grid;
  gap: var(--spacing-12);
}
.rule-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--spacing-12);
}
.rule-grid {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.identity-grid {
  grid-template-columns: 1.2fr 1.2fr 1fr 1fr;
}
.rule-title {
  min-width: 0;
  display: flex;
  align-items: center;
  gap: var(--spacing-12);
}
.rule-title h3 {
  margin: 0;
  color: var(--color-ghost-white);
  font-size: 15px;
  line-height: 1.35;
  word-break: break-word;
}
.rule-title p {
  margin: 2px 0 0;
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
.rules-layout {
  display: grid;
  grid-template-columns: minmax(280px, 380px) minmax(0, 1fr);
  gap: var(--spacing-24);
  align-items: start;
}
.rule-tabs {
  display: grid;
  gap: var(--spacing-8);
}
.rule-tab {
  display: flex;
  align-items: center;
  gap: var(--spacing-12);
  border: 1px solid rgba(247, 247, 247, .08);
  border-radius: var(--radius-lg);
  padding: var(--spacing-12);
  background: rgba(0, 0, 0, .12);
}
.rule-tab:hover,
.rule-tab.active {
  border-color: rgba(216, 255, 242, .36);
  background: rgba(23, 63, 56, .22);
}
.rule-tab strong,
.rule-tab span {
  display: block;
}
.rule-tab strong {
  color: var(--color-ghost-white);
  word-break: break-word;
}
.rule-tab span:not(.set-type) {
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
}
.new-rule-box {
  display: grid;
  gap: var(--spacing-12);
  margin-top: var(--spacing-24);
  border-top: 1px solid rgba(247, 247, 247, .08);
  padding-top: var(--spacing-12);
}
.rule-section-label {
  color: var(--color-soft-stone);
  font-size: 12px;
  line-height: 1.4;
  font-weight: var(--font-weight-semibold);
  text-transform: uppercase;
}
.set-type {
  flex: 0 0 auto;
  width: 42px;
  height: 30px;
  display: grid;
  place-items: center;
  border-radius: var(--radius-lg);
  background: #173f38;
  color: #d8fff2;
  font-size: 12px;
  font-weight: var(--font-weight-semibold);
}
.source-row {
  display: grid;
  grid-template-columns: minmax(260px, 1fr) 72px 120px 140px;
  align-items: center;
  gap: var(--spacing-12);
  border-top: 1px solid rgba(247, 247, 247, .06);
  padding: var(--spacing-8) 0;
}
.source-row label:not(.check) {
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
}
.source-name span { word-break: break-word; }
.badge {
  justify-self: start;
  border-radius: var(--radius-lg);
  border: 1px solid rgba(247, 247, 247, .10);
  color: var(--color-muted-ash);
  padding: 4px var(--spacing-8);
  font-size: var(--text-caption);
}
.button-row,
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--spacing-8);
}
button {
  border: 0;
  border-radius: var(--radius-lg);
  background: var(--color-light-button-fill);
  color: var(--color-deep-grey);
  padding: var(--spacing-8) var(--spacing-12);
  font-weight: var(--font-weight-semibold);
  cursor: pointer;
}
button:hover { background: var(--color-ghost-white); }
.ghost-button {
  background: transparent;
  color: var(--color-muted-ash);
}
.ghost-button:hover {
  background: var(--color-skeleton-glow);
  color: var(--color-ghost-white);
}
.inline-action {
  color: var(--color-ghost-white);
  font-size: var(--text-caption);
}
.metric-grid,
.metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: var(--spacing-8);
}
.metric,
.metrics div {
  border-radius: var(--radius-lg);
  border: 1px solid rgba(247, 247, 247, .08);
  background: var(--color-panel-background);
  padding: var(--spacing-12);
}
.metric strong,
.metrics strong {
  display: block;
  color: var(--color-ghost-white);
  font-size: 28px;
  line-height: 1.2;
  font-weight: var(--font-weight-semibold);
}
.metric span,
.metrics span {
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
}
.summary-list {
  display: grid;
  border-top: 1px solid rgba(247, 247, 247, .06);
}
.summary-list div {
  display: flex;
  justify-content: space-between;
  gap: var(--spacing-12);
  padding: var(--spacing-8) 0;
  border-bottom: 1px solid rgba(247, 247, 247, .06);
}
.summary-list span { color: var(--color-muted-ash); }
.summary-list strong { color: var(--color-ghost-white); font-weight: var(--font-weight-w450); }
.settings-row {
  display: flex;
  align-items: end;
  justify-content: space-between;
  gap: var(--spacing-24);
  margin-top: var(--spacing-12);
}
.mode-field { width: min(240px, 100%); }
.reference-summary,
.set-list {
  display: grid;
  gap: var(--spacing-8);
}
.reference-tile,
.set-card {
  display: grid;
  gap: var(--spacing-12);
  border: 1px solid rgba(247, 247, 247, .08);
  border-radius: var(--radius-lg);
  padding: var(--spacing-12);
  background: rgba(0, 0, 0, .12);
}
.reference-tile {
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
}
.reference-tile:hover,
.set-card:hover,
.set-card.active {
  border-color: rgba(216, 255, 242, .36);
  background: rgba(23, 63, 56, .22);
}
.reference-tile strong,
.set-card strong {
  display: block;
  color: var(--color-ghost-white);
  font-weight: var(--font-weight-semibold);
  word-break: break-word;
}
.reference-tile span,
.reference-meta span {
  color: var(--color-muted-ash);
  font-size: var(--text-caption);
}
.reference-meta {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: var(--spacing-8);
}
.set-layout {
  display: grid;
  grid-template-columns: minmax(280px, 420px) minmax(0, 1fr);
  gap: var(--spacing-24);
  align-items: start;
}
.set-card-main {
  display: flex;
  align-items: center;
  gap: var(--spacing-12);
}
.summary-list.tight div {
  padding: 5px 0;
}
.compact-metrics {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-bottom: var(--spacing-12);
}
.inline-form {
  margin: 0;
}
.danger-button {
  background: rgba(203, 15, 0, .16);
  color: #ffb6ad;
  border: 1px solid rgba(203, 15, 0, .35);
}
.danger-button:hover {
  background: rgba(203, 15, 0, .28);
  color: #fff;
}
.error-text {
  color: #ffb6ad;
  margin: var(--spacing-8) 0;
}
.search-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: var(--spacing-8);
  align-items: end;
  margin-bottom: var(--spacing-12);
}
.form-actions {
  margin-top: var(--spacing-12);
}
.tables {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--spacing-24);
  margin-top: var(--spacing-12);
}
table {
  width: 100%;
  border-collapse: collapse;
  background: transparent;
}
th, td {
  border-top: 1px solid rgba(247, 247, 247, .06);
  padding: var(--spacing-8);
  text-align: left;
  vertical-align: top;
  font-size: var(--text-caption);
  line-height: var(--leading-caption);
}
th {
  color: var(--color-muted-ash);
  font-weight: var(--font-weight-w450);
}
td { color: var(--color-ghost-white); }
@media (max-width: 980px) {
  .app { grid-template-columns: 1fr; }
  .sidebar {
    min-height: auto;
    border-right: 0;
    border-bottom: 1px solid rgba(247, 247, 247, .08);
  }
  nav { grid-template-columns: repeat(6, minmax(120px, 1fr)); overflow-x: auto; }
  .workspace { padding: var(--spacing-12); }
  .topbar { align-items: start; flex-direction: column; }
  .tables, .two, .rule-grid, .identity-grid, .metric-grid, .metrics, .set-layout, .rules-layout, .compact-metrics, .search-row { grid-template-columns: 1fr; }
  .source-row { grid-template-columns: 1fr 72px; }
  .settings-row { align-items: stretch; flex-direction: column; }
  .reference-tile { grid-template-columns: 1fr; }
  .reference-meta { justify-content: flex-start; }
}
"""
