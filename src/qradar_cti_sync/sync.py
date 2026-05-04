from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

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


def evaluate_publish_rule(records: list[IOCRecord], rule: PublishRule) -> dict[str, AggregatedIOC]:
    if not rule.enabled:
        return {}
    selected_sources = set(rule.source_names)
    scoped_records = [
        record
        for record in records
        if record.indicator_type == rule.indicator_type
        and record.confidence >= rule.min_confidence
        and (not selected_sources or record.source in selected_sources)
    ]
    aggregated = aggregate_records(scoped_records, rule.min_confidence)
    return {
        value: item
        for value, item in aggregated[rule.indicator_type].items()
        if len(item.sources) >= max(1, rule.min_source_matches)
    }


def evaluate_publish_rules(
    records: list[IOCRecord],
    rules: list[PublishRule],
) -> dict[str, dict[str, AggregatedIOC]]:
    return {rule.name: evaluate_publish_rule(records, rule) for rule in rules if rule.enabled}


def write_state(state_path: Path, payload: dict) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_state(state_path: Path) -> dict:
    if not state_path.exists():
        return {}
    return json.loads(state_path.read_text(encoding="utf-8"))


def run_sync_cycle(
    config: AppConfig,
    source_client: SourceClient,
    publisher: Publisher | None,
    dry_run: bool = False,
) -> dict[str, int]:
    state_path = config.output_path / "last_run.json"
    previous_state = load_state(state_path)
    previous_source_runs = previous_state.get("source_last_success_epoch", {})
    now = int(time.time())

    all_records: list[IOCRecord] = []
    source_errors: dict[str, str] = {}
    source_counts: dict[str, int] = defaultdict(int)
    skipped_sources: dict[str, str] = {}
    source_last_success_epoch = dict(previous_source_runs)

    for source_config in config.sources:
        if not source_config.enabled:
            continue
        last_success_epoch = previous_source_runs.get(source_config.name)
        if last_success_epoch and now - int(last_success_epoch) < source_config.interval_seconds:
            skipped_sources[source_config.name] = "interval_not_elapsed"
            continue
        try:
            records = source_client.fetch(source_config)
        except Exception as exc:
            source_errors[source_config.name] = str(exc)
            continue
        all_records.extend(records)
        source_counts[source_config.name] = len(records)
        source_last_success_epoch[source_config.name] = now

    aggregated = aggregate_records(all_records, config.min_confidence)
    rule_matches = evaluate_publish_rules(all_records, config.publish_rules)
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
