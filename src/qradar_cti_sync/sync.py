from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path

from qradar_cti_sync.models import AggregatedIOC, AppConfig, IOCRecord
from qradar_cti_sync.qradar import QRadarClient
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
    qradar_client: QRadarClient | None,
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
    ip_values = sorted(aggregated["ip"])
    domain_values = sorted(aggregated["domain"])

    published_ip_count = 0
    published_domain_count = 0
    if qradar_client and not dry_run:
        qradar_client.ensure_reference_set(
            config.qradar.ip_reference_set,
            element_type="IP",
            time_to_live=config.qradar.time_to_live,
            timeout_type=config.qradar.timeout_type,
        )
        qradar_client.ensure_reference_set(
            config.qradar.domain_reference_set,
            element_type="ALN",
            time_to_live=config.qradar.time_to_live,
            timeout_type=config.qradar.timeout_type,
        )
        published_ip_count = qradar_client.add_values(config.qradar.ip_reference_set, ip_values, "qradar-cti-sync")
        published_domain_count = qradar_client.add_values(
            config.qradar.domain_reference_set,
            domain_values,
            "qradar-cti-sync",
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
        "dry_run": dry_run,
    }
    write_state(state_path, state_payload)
    return state_payload


def run_scheduler(config: AppConfig, source_client: SourceClient, qradar_client: QRadarClient, dry_run: bool) -> None:
    while True:
        result = run_sync_cycle(config, source_client, qradar_client, dry_run=dry_run)
        print(json.dumps(result, indent=2))
        time.sleep(config.poll_interval_seconds)
