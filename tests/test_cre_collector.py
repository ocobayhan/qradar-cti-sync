from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.collector import collect_all, collect_instance
from qradar_cti_sync.cre_compare.models import BuildingBlockSnapshot, Instance, ReferenceSetRegistry, RuleSnapshot
from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import set_instance_token


class FakeAnalyticsClient:
    def __init__(self, rules=None, building_blocks=None, reference_sets=None, fail_section=None):
        self._rules = rules if rules is not None else []
        self._building_blocks = building_blocks if building_blocks is not None else []
        self._reference_sets = reference_sets if reference_sets is not None else []
        self._fail_section = fail_section

    def list_rules(self):
        if self._fail_section == "rules":
            raise RuntimeError("simulated rules failure")
        return self._rules

    def list_building_blocks(self):
        if self._fail_section == "building_blocks":
            raise RuntimeError("simulated building blocks failure")
        return self._building_blocks

    def list_reference_sets(self):
        if self._fail_section == "reference_sets":
            raise RuntimeError("simulated reference sets failure")
        return self._reference_sets


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        # A unique tempfile.mkdtemp() dir per test, not a fixed reused path
        # -- on Windows, a just-closed SQLite engine can hold its file lock
        # briefly past session close, so reusing one path across test
        # methods risks the next test silently inheriting the previous
        # test's data (rmtree(ignore_errors=True) swallows the failure).
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_cre_collector_test_"))
        self.factory = default_session_factory(self.temp_dir / "cre.db")
        # secrets.py's key file is derived from QRADAR_CTI_SYNC_DB_PATH, not
        # from whatever path was passed to default_session_factory directly
        # -- must match self.temp_dir here or set_instance_token's key file
        # would land next to the ambient default DB instead.
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "cre.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _add_instance(self, name="lab1", with_token=True, enabled=True) -> int:
        with self.factory() as session:
            instance = Instance(name=name, base_url="https://qradar-lab.local", api_token_env_var="UNUSED", enabled=enabled)
            session.add(instance)
            session.flush()
            if with_token:
                set_instance_token(session, instance, "fake-token")
            session.commit()
            session.refresh(instance)
            return instance.id

    def test_collect_instance_inserts_rules_building_blocks_and_reference_sets(self) -> None:
        instance_id = self._add_instance()
        client = FakeAnalyticsClient(
            rules=[{"id": 1, "name": "Rule A", "enabled": True, "owner": "admin", "origin": "SYSTEM"}],
            building_blocks=[{"id": 10, "name": "BB A", "enabled": True, "owner": "admin", "origin": "SYSTEM"}],
            reference_sets=[{"name": "SET_A", "element_type": "IP", "number_of_elements": 5}],
        )

        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)

        self.assertIsNone(result.error)
        self.assertEqual(result.rules.fetched, 1)
        self.assertEqual(result.rules.changed, 1)
        self.assertEqual(result.building_blocks.changed, 1)
        self.assertEqual(result.reference_sets.changed, 1)

        with self.factory() as session:
            self.assertEqual(session.query(RuleSnapshot).count(), 1)
            self.assertEqual(session.query(BuildingBlockSnapshot).count(), 1)
            self.assertEqual(session.query(ReferenceSetRegistry).count(), 1)
            instance = session.get(Instance, instance_id)
            self.assertIsNotNone(instance.last_collected_at)
            self.assertIsNone(instance.last_error)

    def test_second_identical_collection_is_hash_gated_no_new_rows(self) -> None:
        instance_id = self._add_instance()
        client = FakeAnalyticsClient(rules=[{"id": 1, "name": "Rule A", "enabled": True, "owner": "admin"}])

        collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)
        second = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)

        self.assertEqual(second.rules.fetched, 1)
        self.assertEqual(second.rules.changed, 0)
        with self.factory() as session:
            self.assertEqual(session.query(RuleSnapshot).count(), 1)

    def test_changed_rule_inserts_a_new_snapshot_row_not_an_update(self) -> None:
        instance_id = self._add_instance()
        v1 = FakeAnalyticsClient(rules=[{"id": 1, "name": "Rule A", "enabled": True, "owner": "admin"}])
        v2 = FakeAnalyticsClient(rules=[{"id": 1, "name": "Rule A", "enabled": False, "owner": "admin"}])

        collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v1)
        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v2)

        self.assertEqual(result.rules.changed, 1)
        with self.factory() as session:
            # Both the old and new snapshot rows persist -- append-only history.
            self.assertEqual(session.query(RuleSnapshot).count(), 2)

    def test_capacity_metrics_changing_alone_does_not_create_a_new_snapshot(self) -> None:
        # average_capacity/capacity_timestamp are volatile performance
        # metrics QRadar likely recomputes on close to every cycle --
        # deliberately excluded from content_hash so they're never mistaken
        # for a real definition change. This is the exact spurious-change
        # trap the Phase 1 correction (after confirming the API has no
        # rule-logic field) is designed to avoid.
        instance_id = self._add_instance()
        v1 = FakeAnalyticsClient(
            rules=[
                {
                    "id": 1,
                    "name": "Rule A",
                    "enabled": True,
                    "owner": "admin",
                    "average_capacity": 100,
                    "capacity_timestamp": 1700000000000,
                }
            ]
        )
        v2 = FakeAnalyticsClient(
            rules=[
                {
                    "id": 1,
                    "name": "Rule A",
                    "enabled": True,
                    "owner": "admin",
                    "average_capacity": 250,
                    "capacity_timestamp": 1700009999000,
                }
            ]
        )

        collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v1)
        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v2)

        self.assertEqual(result.rules.changed, 0)
        with self.factory() as session:
            self.assertEqual(session.query(RuleSnapshot).count(), 1)

    def test_rule_metadata_fields_are_persisted(self) -> None:
        instance_id = self._add_instance()
        client = FakeAnalyticsClient(
            rules=[
                {
                    "id": 1,
                    "name": "Rule A",
                    "type": "EVENT",
                    "enabled": True,
                    "owner": "admin",
                    "origin": "SYSTEM",
                    "identifier": "rule-uuid-1",
                    "linked_rule_identifier": None,
                    "creation_date": 1700000000000,
                    "modification_date": 1750000000000,
                }
            ]
        )

        collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)

        with self.factory() as session:
            row = session.query(RuleSnapshot).one()
            self.assertEqual(row.owner, "admin")
            self.assertEqual(row.origin, "SYSTEM")
            self.assertEqual(row.identifier, "rule-uuid-1")
            self.assertIsNotNone(row.creation_date)
            self.assertIsNotNone(row.modification_date)

    def test_malformed_date_fields_do_not_crash_collection(self) -> None:
        instance_id = self._add_instance()
        client = FakeAnalyticsClient(
            rules=[{"id": 1, "name": "Rule A", "enabled": True, "creation_date": "not-a-number"}]
        )

        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)

        self.assertIsNone(result.rules.error)
        with self.factory() as session:
            row = session.query(RuleSnapshot).one()
            self.assertIsNone(row.creation_date)

    def test_reference_set_upserts_in_place_not_append_only(self) -> None:
        instance_id = self._add_instance()
        v1 = FakeAnalyticsClient(reference_sets=[{"name": "SET_A", "element_type": "IP", "number_of_elements": 5}])
        v2 = FakeAnalyticsClient(reference_sets=[{"name": "SET_A", "element_type": "IP", "number_of_elements": 999}])

        collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v1)
        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: v2)

        # number_of_elements changing alone must NOT count as a definition
        # change (it's excluded from the hash) -- only element_type/ttl/timeout_type do.
        self.assertEqual(result.reference_sets.changed, 0)
        with self.factory() as session:
            self.assertEqual(session.query(ReferenceSetRegistry).count(), 1)
            row = session.query(ReferenceSetRegistry).one()
            self.assertEqual(row.number_of_elements, 999)

    def test_missing_token_is_isolated_not_a_crash(self) -> None:
        instance_id = self._add_instance(with_token=False)

        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: FakeAnalyticsClient())

        self.assertIsNotNone(result.error)
        self.assertIn("No token configured", result.error)
        with self.factory() as session:
            instance = session.get(Instance, instance_id)
            self.assertIsNotNone(instance.last_error)

    def test_one_failing_section_does_not_block_the_others(self) -> None:
        instance_id = self._add_instance()
        client = FakeAnalyticsClient(
            rules=[{"id": 1, "name": "Rule A", "enabled": True}],
            fail_section="building_blocks",
        )

        result = collect_instance(self.factory, instance_id, client_factory=lambda inst, token: client)

        self.assertEqual(result.rules.changed, 1)  # rules succeeded
        self.assertIsNotNone(result.building_blocks.error)  # building blocks failed, isolated
        self.assertIsNone(result.reference_sets.error)  # reference sets still ran fine
        with self.factory() as session:
            self.assertEqual(session.query(RuleSnapshot).count(), 1)

    def test_collect_all_isolates_one_bad_instance_from_the_rest(self) -> None:
        good_id = self._add_instance(name="good-instance", with_token=True)
        bad_id = self._add_instance(name="bad-instance", with_token=False)

        good_client = FakeAnalyticsClient(rules=[{"id": 1, "name": "Rule A", "enabled": True}])

        def factory(instance, token):
            return good_client

        results = collect_all(self.factory, client_factory=factory)

        self.assertEqual(len(results), 2)
        by_name = {r.instance_name: r for r in results}
        self.assertIsNone(by_name["good-instance"].error)
        self.assertEqual(by_name["good-instance"].rules.changed, 1)
        self.assertIsNotNone(by_name["bad-instance"].error)

    def test_collect_all_skips_disabled_instances(self) -> None:
        self._add_instance(name="enabled-one", enabled=True)
        self._add_instance(name="disabled-one", enabled=False)

        results = collect_all(self.factory, client_factory=lambda inst, token: FakeAnalyticsClient())

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].instance_name, "enabled-one")

    def test_collect_all_with_no_instances_returns_empty_list(self) -> None:
        results = collect_all(self.factory, client_factory=lambda inst, token: FakeAnalyticsClient())
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
