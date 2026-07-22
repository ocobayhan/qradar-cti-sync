from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import add_or_update_instance
from qradar_cti_sync.models import AggregatedIOC, AppConfig, PublishRule, QRadarConfig, SourceConfig
from qradar_cti_sync.publisher import MultiQRadarPublisher


class FakeQRadarClient:
    def __init__(self) -> None:
        self.created: list[tuple[str, str]] = []
        self.added: list[tuple[str, list[str]]] = []

    def ensure_reference_set(self, name: str, element_type: str, time_to_live: str, timeout_type: str) -> None:
        self.created.append((name, element_type))

    def add_values(self, reference_set_name: str, values: list[str], source: str) -> int:
        self.added.append((reference_set_name, list(values)))
        return len(values)


def _config_with_rules(*rules: PublishRule) -> AppConfig:
    return AppConfig(
        qradar=QRadarConfig(base_url="https://legacy.local", api_token="unused"),
        sources=[SourceConfig(name="source-a")],
        publish_rules=list(rules),
    )


def _rule_matches(name: str, *values: str) -> dict[str, dict[str, AggregatedIOC]]:
    return {name: {v: AggregatedIOC(v, "ip", 80, {"source-a"}) for v in values}}


class FromRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_publisher_test_"))
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_builds_a_client_for_an_instance_with_a_resolvable_token(self) -> None:
        os.environ["QCS_PUB_TEST_TOKEN"] = "s3cr3t"
        try:
            with self.factory() as session:
                add_or_update_instance(
                    session, name="lab1", base_url="https://a.local", api_token_env_var="QCS_PUB_TEST_TOKEN"
                )
                session.commit()
                publisher = MultiQRadarPublisher.from_registry(session)
            self.assertIn("lab1", publisher.clients)
            self.assertEqual(publisher.missing_token_instances, {})
        finally:
            os.environ.pop("QCS_PUB_TEST_TOKEN", None)

    def test_instance_with_unset_token_env_var_is_recorded_as_missing_not_a_client(self) -> None:
        os.environ.pop("QCS_PUB_TEST_TOKEN_UNSET", None)
        with self.factory() as session:
            add_or_update_instance(
                session, name="lab1", base_url="https://a.local", api_token_env_var="QCS_PUB_TEST_TOKEN_UNSET"
            )
            session.commit()
            publisher = MultiQRadarPublisher.from_registry(session)
        self.assertNotIn("lab1", publisher.clients)
        self.assertEqual(publisher.missing_token_instances, {"lab1": "QCS_PUB_TEST_TOKEN_UNSET"})

    def test_disabled_instances_are_excluded_entirely(self) -> None:
        with self.factory() as session:
            add_or_update_instance(
                session, name="off", base_url="https://a.local", api_token_env_var="X", enabled=False
            )
            session.commit()
            publisher = MultiQRadarPublisher.from_registry(session)
        self.assertNotIn("off", publisher.clients)
        self.assertNotIn("off", publisher.missing_token_instances)


class PublishRulesTests(unittest.TestCase):
    """Exercises publish_rules()'s loop logic directly against injected fake
    clients -- from_registry()'s DB-to-client wiring is covered separately
    above, this is purely about the skip/raise decision the loop makes."""

    def test_publishes_values_for_a_rule_with_a_working_client(self) -> None:
        client = FakeQRadarClient()
        publisher = MultiQRadarPublisher(clients={"lab1": client})
        rule = PublishRule(name="r1", indicator_type="ip", reference_set="SET_A", target_name="lab1")
        ip_count, domain_count = publisher.publish_rules(
            _config_with_rules(rule), _rule_matches("r1", "1.1.1.1", "2.2.2.2")
        )
        self.assertEqual((ip_count, domain_count), (2, 0))
        self.assertEqual(client.added, [("SET_A", ["1.1.1.1", "2.2.2.2"])])
        self.assertEqual(publisher.skipped_rules, [])

    def test_rule_targeting_a_missing_token_instance_is_skipped_not_raised(self) -> None:
        publisher = MultiQRadarPublisher(clients={}, missing_token_instances={"lab1": "TOKEN_ENV_VAR"})
        rule = PublishRule(name="r1", indicator_type="ip", reference_set="SET_A", target_name="lab1")
        ip_count, domain_count = publisher.publish_rules(_config_with_rules(rule), _rule_matches("r1", "1.1.1.1"))
        self.assertEqual((ip_count, domain_count), (0, 0))
        self.assertEqual(publisher.skipped_rules, [("r1", "lab1")])

    def test_rule_targeting_an_unknown_instance_name_still_raises(self) -> None:
        # Config drift (a rule references a target that was never registered
        # or was deleted) is a different failure mode than an operational
        # missing-token gap -- still surfaces loudly rather than silently
        # dropping the rule.
        publisher = MultiQRadarPublisher(clients={}, missing_token_instances={})
        rule = PublishRule(name="r1", indicator_type="ip", reference_set="SET_A", target_name="does-not-exist")
        with self.assertRaises(ValueError):
            publisher.publish_rules(_config_with_rules(rule), _rule_matches("r1", "1.1.1.1"))

    def test_skipped_rules_resets_between_calls(self) -> None:
        publisher = MultiQRadarPublisher(clients={}, missing_token_instances={"lab1": "T"})
        rule = PublishRule(name="r1", indicator_type="ip", reference_set="SET_A", target_name="lab1")
        publisher.publish_rules(_config_with_rules(rule), _rule_matches("r1", "1.1.1.1"))
        self.assertEqual(len(publisher.skipped_rules), 1)

        publisher.clients["lab1"] = FakeQRadarClient()
        publisher.publish_rules(_config_with_rules(rule), _rule_matches("r1", "1.1.1.1"))
        self.assertEqual(publisher.skipped_rules, [])

    def test_disabled_rule_is_never_evaluated_against_missing_or_unknown_targets(self) -> None:
        publisher = MultiQRadarPublisher(clients={}, missing_token_instances={})
        rule = PublishRule(
            name="r1", indicator_type="ip", reference_set="SET_A", target_name="does-not-exist", enabled=False
        )
        ip_count, domain_count = publisher.publish_rules(_config_with_rules(rule), _rule_matches("r1", "1.1.1.1"))
        self.assertEqual((ip_count, domain_count), (0, 0))

    def test_publish_with_no_clients_raises_a_clear_error(self) -> None:
        publisher = MultiQRadarPublisher(clients={})
        with self.assertRaises(ValueError):
            publisher.publish(_config_with_rules(), ["1.1.1.1"], [])


if __name__ == "__main__":
    unittest.main()
