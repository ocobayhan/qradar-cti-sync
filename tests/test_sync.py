from __future__ import annotations

import sys
import unittest
from pathlib import Path
import shutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.models import (
    AppConfig,
    CustomSourceConfig,
    IOCRecord,
    PublishRule,
    QRadarConfig,
    SourceConfig,
)
from qradar_cti_sync.publisher import FilePublisher
from qradar_cti_sync.sync import aggregate_records, evaluate_publish_rule, filter_by_source_matches, run_sync_cycle


class FakeSourceClient:
    def __init__(self) -> None:
        self.records = {
            "source-a": [
                IOCRecord("8.8.8.8", "ip", "source-a", 80, "8.8.8.8"),
                IOCRecord("example.com", "domain", "source-a", 70, "example.com"),
            ],
            "source-b": [
                IOCRecord("8.8.8.8", "ip", "source-b", 85, "8.8.8.8"),
            ],
        }

    def fetch(self, source_config: SourceConfig) -> list[IOCRecord]:
        return self.records[source_config.name]

    def fetch_custom(self, custom_config: CustomSourceConfig) -> list[IOCRecord]:
        return self.records[custom_config.name]


class FakeQRadarClient:
    def __init__(self) -> None:
        self.created: list[tuple[str, str]] = []
        self.added: list[tuple[str, list[str]]] = []

    def ensure_reference_set(self, name: str, element_type: str, time_to_live: str, timeout_type: str) -> None:
        self.created.append((name, element_type))

    def add_values(self, reference_set_name: str, values: list[str], source: str) -> int:
        self.added.append((reference_set_name, list(values)))
        return len(values)


class FakePublisher:
    def publish(self, config: AppConfig, ip_values: list[str], domain_values: list[str]) -> tuple[int, int]:
        return len(ip_values), len(domain_values)


class SyncTests(unittest.TestCase):
    def test_aggregate_records_deduplicates_and_keeps_best_confidence(self) -> None:
        records = [
            IOCRecord("8.8.8.8", "ip", "a", 70, "8.8.8.8"),
            IOCRecord("8.8.8.8", "ip", "b", 90, "8.8.8.8"),
        ]
        aggregated = aggregate_records(records, min_confidence=50)
        self.assertEqual(aggregated["ip"]["8.8.8.8"].confidence, 90)
        self.assertEqual(aggregated["ip"]["8.8.8.8"].sources, {"a", "b"})

    def test_filter_by_source_matches_applies_type_specific_thresholds(self) -> None:
        records = [
            IOCRecord("8.8.8.8", "ip", "a", 70, "8.8.8.8"),
            IOCRecord("8.8.8.8", "ip", "b", 90, "8.8.8.8"),
            IOCRecord("1.1.1.1", "ip", "a", 80, "1.1.1.1"),
            IOCRecord("example.com", "domain", "a", 70, "example.com"),
        ]
        aggregated = aggregate_records(records, min_confidence=50)
        filtered = filter_by_source_matches(aggregated, ip_min_source_matches=2, domain_min_source_matches=1)
        self.assertEqual(list(filtered["ip"]), ["8.8.8.8"])
        self.assertEqual(list(filtered["domain"]), ["example.com"])

    def test_evaluate_publish_rule_can_scope_to_specific_source(self) -> None:
        records = [
            IOCRecord("8.8.8.8", "ip", "trusted", 80, "8.8.8.8"),
            IOCRecord("1.1.1.1", "ip", "noisy", 90, "1.1.1.1"),
        ]
        matches = evaluate_publish_rule(
            records,
            PublishRule(
                name="trusted-only",
                indicator_type="ip",
                reference_set="TRUSTED_IPS",
                min_confidence=70,
                min_source_matches=1,
                source_names=["trusted"],
            ),
        )
        self.assertEqual(list(matches), ["8.8.8.8"])

    def test_evaluate_publish_rule_ignores_confidence_and_gates_on_source_count(self) -> None:
        # Confidence is no longer a publish gate — source-count/overlap is
        # the trust signal now. A record with confidence=0 from a source
        # that isn't even in the rule's scope still counts as long as the
        # in-scope sources clear min_source_matches.
        records = [
            IOCRecord("8.8.8.8", "ip", "a", 0, "8.8.8.8"),
            IOCRecord("8.8.8.8", "ip", "b", 0, "8.8.8.8"),
        ]
        matches = evaluate_publish_rule(
            records,
            PublishRule(
                name="low-confidence-still-publishes",
                indicator_type="ip",
                reference_set="ANY_IPS",
                min_confidence=100,
                min_source_matches=2,
                source_names=["a", "b"],
            ),
        )
        self.assertEqual(list(matches), ["8.8.8.8"])

    def test_evaluate_publish_rule_drops_globally_excluded_values(self) -> None:
        records = [
            IOCRecord("8.8.8.8", "ip", "trusted", 80, "8.8.8.8"),
            IOCRecord("1.1.1.1", "ip", "trusted", 90, "1.1.1.1"),
        ]
        rule = PublishRule(
            name="trusted-only",
            indicator_type="ip",
            reference_set="TRUSTED_IPS",
            min_confidence=70,
            min_source_matches=1,
        )
        # 8.8.8.8 is not in this rule's own excluded_values, only in the
        # config-wide global list — it must still be dropped, unlike a
        # per-rule exclusion which would only affect one rule.
        matches = evaluate_publish_rule(records, rule, global_excluded_values={"8.8.8.8"})
        self.assertEqual(list(matches), ["1.1.1.1"])

    def test_evaluate_publish_rule_drops_excluded_values(self) -> None:
        records = [
            IOCRecord("8.8.8.8", "ip", "trusted", 80, "8.8.8.8"),
            IOCRecord("1.1.1.1", "ip", "trusted", 90, "1.1.1.1"),
        ]
        matches = evaluate_publish_rule(
            records,
            PublishRule(
                name="trusted-only",
                indicator_type="ip",
                reference_set="TRUSTED_IPS",
                min_confidence=70,
                min_source_matches=1,
                excluded_values=["8.8.8.8"],
            ),
        )
        self.assertEqual(list(matches), ["1.1.1.1"])

    def test_run_sync_cycle_writes_to_expected_reference_sets(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
                output_dir=str(temp_dir),
                min_confidence=60,
                ip_min_source_matches=2,
                domain_min_source_matches=1,
            )
            result = run_sync_cycle(config, FakeSourceClient(), FakePublisher(), dry_run=False)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertEqual(result["unique_ip_count"], 1)
        self.assertEqual(result["unique_domain_count"], 1)
        self.assertEqual(result["publishable_ip_count"], 1)
        self.assertEqual(result["publishable_domain_count"], 1)
        self.assertEqual(result["published_ip_count"], 1)
        self.assertEqual(result["published_domain_count"], 1)

    def test_run_sync_cycle_invokes_on_aggregated_callback(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
                output_dir=str(temp_dir),
            )
            seen = []
            run_sync_cycle(
                config, FakeSourceClient(), FakePublisher(), dry_run=False, on_aggregated=seen.append
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertEqual(len(seen), 1)
        self.assertEqual(set(seen[0]["ip"]), {"8.8.8.8"})
        self.assertEqual(seen[0]["ip"]["8.8.8.8"].sources, {"source-a", "source-b"})

    def test_run_sync_cycle_includes_custom_sources(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            client = FakeSourceClient()
            client.records["custom-a"] = [IOCRecord("9.9.9.9", "ip", "custom-a", 90, "9.9.9.9")]
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[],
                custom_sources=[
                    CustomSourceConfig(name="custom-a", url="https://example.test/feed.txt", format="plain", indicator_hint="ip")
                ],
                output_dir=str(temp_dir),
                min_confidence=60,
            )
            result = run_sync_cycle(config, client, FakePublisher(), dry_run=True)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertEqual(result["source_counts"]["custom-a"], 1)
        self.assertEqual(result["unique_ip_count"], 1)

    def test_run_sync_cycle_skips_source_until_interval_elapses(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[SourceConfig(name="source-a", interval_seconds=3600)],
                output_dir=str(temp_dir),
                min_confidence=60,
            )
            first_run = run_sync_cycle(config, FakeSourceClient(), FakePublisher(), dry_run=True)
            second_run = run_sync_cycle(config, FakeSourceClient(), FakePublisher(), dry_run=True)
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertEqual(first_run["source_counts"]["source-a"], 2)
        self.assertEqual(second_run["source_counts"], {})
        self.assertEqual(second_run["skipped_sources"]["source-a"], "interval_not_elapsed")

    def test_file_publisher_writes_expected_output(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[SourceConfig(name="source-a")],
                output_dir=str(temp_dir),
                file_output_path=str(temp_dir / "published_iocs.txt"),
                publish_mode="file",
                min_confidence=60,
            )
            result = run_sync_cycle(config, FakeSourceClient(), FilePublisher(), dry_run=False)
            content = (temp_dir / "published_iocs.txt").read_text(encoding="utf-8")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
        self.assertEqual(result["published_ip_count"], 1)
        self.assertEqual(result["published_domain_count"], 1)
        self.assertIn("[Default IP -> primary/CTI_IP_IOCS]", content)
        self.assertIn("8.8.8.8", content)
        self.assertIn("[Default Domain -> primary/CTI_DOMAIN_IOCS]", content)
        self.assertIn("example.com", content)


if __name__ == "__main__":
    unittest.main()
