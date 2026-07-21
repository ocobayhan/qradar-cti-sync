from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable

from qradar_cti_sync.models import AggregatedIOC, AppConfig, IOCRecord, PublishRule
from qradar_cti_sync.publisher import Publisher
from qradar_cti_sync.sources import SourceClient


def aggregate_records(records: list[IOCRecord], min_confidence: int) -> dict[str, dict[str, AggregatedIOC]]:
    grouped: dict[str, dict[str, AggregatedIOC]] = {"ip": {}, "domain": {}}
    for record in records:
        if record.confidence < min_confidence:
            continue
        bucket = grouped[record.indicator_type]
        aggregated = bucket.get(record.value)
        if not aggregated:
            aggregated = AggregatedIOC(
                value=record.value,
                indicator_type=record.indicator_type,
                confidence=record.confidence,
            )
            bucket[record.value] = aggregated
        aggregated.add(record)
    return grouped


def filter_by_source_matches(
    aggregated: dict[str, dict[str, AggregatedIOC]],
    ip_min_source_matches: int,
    domain_min_source_matches: int,
) -> dict[str, dict[str, AggregatedIOC]]:
    thresholds = {
        "ip": max(1, ip_min_source_matches),
        "domain": max(1, domain_min_source_matches),
    }
    return {
        indicator_type: {
            value: item
            for value, item in bucket.items()
            if len(item.sources) >= thresholds[indicator_type]
        }
        for indicator_type, bucket in aggregated.items()
    }


def evaluate_publish_rule(
    records: list[IOCRecord],
    rule: PublishRule,
    global_excluded_values: set[str] | None = None,
) -> dict[str, AggregatedIOC]:
    if not rule.enabled:
        return {}
    selected_sources = set(rule.source_names)
    excluded_values = set(rule.excluded_values)
    if global_excluded_values:
        excluded_values |= global_excluded_values
    scoped_records = [
        record
        for record in records
        if record.indicator_type == rule.indicator_type
        and (not selected_sources or record.source in selected_sources)
        and record.value not in excluded_values
    ]
    aggregated = aggregate_records(scoped_records, 0)
    return {
        value: item
        for value, item in aggregated[rule.indicator_type].items()
        if len(item.sources) >= max(1, rule.min_source_matches)
    }


def evaluate_publish_rules(
    records: list[IOCRecord],
    rules: list[PublishRule],
    global_excluded_values: set[str] | None = None,
) -> dict[str, dict[str, AggregatedIOC]]:
    return {
        rule.name: evaluate_publish_rule(records, rule, global_excluded_values)
        for rule in rules
        if rule.enabled
    }


def write_state(state_path: Path, payload: dict) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_state(state_path: Path) -> dict:
    if not state_path.exists():
        return {}
    return json.loads(state_path.read_text(encoding="utf-8"))


def _sync_one_source(
    name: str,
    enabled: bool,
    interval_seconds: int,
    fetch: Callable[[], list[IOCRecord]],
    now: int,
    previous_source_runs: dict,
    all_records: list[IOCRecord],
    source_errors: dict[str, str],
    source_counts: dict[str, int],
    stale_sources: dict[str, str],
    skipped_sources: dict[str, str],
    source_last_success_epoch: dict,
) -> None:
    if not enabled:
        return
    last_success_epoch = previous_source_runs.get(name)

    if last_success_epoch:
        elapsed = now - int(last_success_epoch)
        if elapsed > interval_seconds * 2:
            stale_sources[name] = f"Stale: {elapsed}s elapsed, expected {interval_seconds}s"

    if last_success_epoch and now - int(last_success_epoch) < interval_seconds:
        skipped_sources[name] = "interval_not_elapsed"
        return
    try:
        records = fetch()
    except Exception as exc:
        source_errors[name] = str(exc)
        return
    all_records.extend(records)
    source_counts[name] = len(records)
    source_last_success_epoch[name] = now


def run_sync_cycle(
    config: AppConfig,
    source_client: SourceClient,
    publisher: Publisher | None,
    dry_run: bool = False,
    on_aggregated: Callable[[dict[str, dict[str, AggregatedIOC]]], None] | None = None,
) -> dict[str, int]:
    state_path = config.output_path / "last_run.json"
    previous_state = load_state(state_path)
    previous_source_runs = previous_state.get("source_last_success_epoch", {})
    now = int(time.time())

    all_records: list[IOCRecord] = []
    source_errors: dict[str, str] = {}
    source_counts: dict[str, int] = defaultdict(int)
    skipped_sources: dict[str, str] = {}
    stale_sources: dict[str, str] = {}
    source_last_success_epoch = dict(previous_source_runs)

    for source_config in config.sources:
        _sync_one_source(
            source_config.name,
            source_config.enabled,
            source_config.interval_seconds,
            lambda sc=source_config: source_client.fetch(sc),
            now,
            previous_source_runs,
            all_records,
            source_errors,
            source_counts,
            stale_sources,
            skipped_sources,
            source_last_success_epoch,
        )
    for custom_config in config.custom_sources:
        _sync_one_source(
            custom_config.name,
            custom_config.enabled,
            custom_config.interval_seconds,
            lambda cc=custom_config: source_client.fetch_custom(cc),
            now,
            previous_source_runs,
            all_records,
            source_errors,
            source_counts,
            stale_sources,
            skipped_sources,
            source_last_success_epoch,
        )

    aggregated = aggregate_records(all_records, 0)
    if on_aggregated is not None:
        on_aggregated(aggregated)
    rule_matches = evaluate_publish_rules(
        all_records, config.publish_rules, set(config.global_excluded_values)
    )
    ip_values = sorted(aggregated["ip"])
    domain_values = sorted(aggregated["domain"])
    publishable_ip_values = sorted(
        {
            value
            for rule in config.publish_rules
            if rule.enabled and rule.indicator_type == "ip"
            for value in rule_matches.get(rule.name, {})
        }
    )
    publishable_domain_values = sorted(
        {
            value
            for rule in config.publish_rules
            if rule.enabled and rule.indicator_type == "domain"
            for value in rule_matches.get(rule.name, {})
        }
    )

    published_ip_count = 0
    published_domain_count = 0
    if publisher and not dry_run:
        if hasattr(publisher, "publish_rules"):
            published_ip_count, published_domain_count = publisher.publish_rules(config, rule_matches)
        else:
            published_ip_count, published_domain_count = publisher.publish(
                config,
                publishable_ip_values,
                publishable_domain_values,
            )

    state_payload = {
        "last_run_epoch": now,
        "source_counts": dict(source_counts),
        "source_errors": source_errors,
        "skipped_sources": skipped_sources,
        "stale_sources": stale_sources,
        "source_last_success_epoch": source_last_success_epoch,
        "published_ip_count": published_ip_count,
        "published_domain_count": published_domain_count,
        "unique_ip_count": len(ip_values),
        "unique_domain_count": len(domain_values),
        "publishable_ip_count": len(publishable_ip_values),
        "publishable_domain_count": len(publishable_domain_values),
        "publish_rule_counts": {
            rule.name: len(rule_matches.get(rule.name, {}))
            for rule in config.publish_rules
            if rule.enabled
        },
        "ip_min_source_matches": config.ip_min_source_matches,
        "domain_min_source_matches": config.domain_min_source_matches,
        "dry_run": dry_run,
    }
    write_state(state_path, state_payload)
    return state_payload


def run_scheduler(config: AppConfig, source_client: SourceClient, publisher: Publisher, dry_run: bool) -> None:
    while True:
        result = run_sync_cycle(config, source_client, publisher, dry_run=dry_run)
        print(json.dumps(result, indent=2))
        time.sleep(config.poll_interval_seconds)
