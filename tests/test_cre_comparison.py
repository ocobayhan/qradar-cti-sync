from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.comparison import build_comparison_rows, latest_rule_snapshots
from qradar_cti_sync.cre_compare.models import RuleSnapshot
from qradar_cti_sync.instance_registry import Instance
from qradar_cti_sync.db import default_session_factory


def _snapshot(instance_id: int, rule_id: str, name: str, identifier: str | None, content_hash: str = "h") -> RuleSnapshot:
    return RuleSnapshot(
        instance_id=instance_id,
        rule_id=rule_id,
        rule_name=name,
        rule_type="EVENT",
        enabled=True,
        owner="admin",
        origin="SYSTEM",
        identifier=identifier,
        linked_rule_identifier=None,
        content_hash=content_hash,
        raw_response={},
    )


class BuildComparisonRowsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lab1 = Instance(id=1, name="lab1", base_url="https://lab1", api_token_env_var="T1")
        self.lab2 = Instance(id=2, name="lab2", base_url="https://lab2", api_token_env_var="T2")
        self.lab3 = Instance(id=3, name="lab3", base_url="https://lab3", api_token_env_var="T3")
        self.instances = [self.lab1, self.lab2, self.lab3]

    def test_same_non_null_identifier_across_two_instances_merges_into_one_row(self) -> None:
        snapshots = [
            _snapshot(1, "10", "Excessive Failed Logins", "com.example.rule.failedlogins"),
            _snapshot(2, "55", "Excessive Failed Logins", "com.example.rule.failedlogins"),
        ]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.display_name, "Excessive Failed Logins")
        self.assertIsNotNone(row.by_instance["lab1"])
        self.assertIsNotNone(row.by_instance["lab2"])
        self.assertEqual(row.by_instance["lab1"].rule_id, "10")
        self.assertEqual(row.by_instance["lab2"].rule_id, "55")

    def test_two_instances_each_with_one_null_identifier_rule_stay_separate(self) -> None:
        snapshots = [
            _snapshot(1, "10", "Custom Rule A", None),
            _snapshot(2, "10", "Custom Rule B", ""),
        ]

        rows = build_comparison_rows(snapshots, self.instances)

        # Same rule_id (10) on both instances, but neither has an identifier
        # -- a naive dict keyed directly on `identifier` would collapse both
        # into one group_key of "" or None. Must stay two separate rows.
        self.assertEqual(len(rows), 2)
        names = sorted(row.display_name for row in rows)
        self.assertEqual(names, ["Custom Rule A", "Custom Rule B"])
        for row in rows:
            # Each row should have exactly one instance populated.
            populated = [v for v in row.by_instance.values() if v is not None]
            self.assertEqual(len(populated), 1)

    def test_one_instance_with_two_null_identifier_rules_stays_separate_not_dropped(self) -> None:
        snapshots = [
            _snapshot(1, "10", "Custom Rule A", None),
            _snapshot(1, "11", "Custom Rule B", None),
        ]

        rows = build_comparison_rows(snapshots, self.instances)

        # This is the case a naive implementation gets wrong silently: same
        # instance, both null-identifier -- a bare `dict()[identifier]` fold
        # would let the second overwrite the first in a shared by_instance
        # slot, silently dropping "Custom Rule A" from the results.
        self.assertEqual(len(rows), 2)
        names = sorted(row.display_name for row in rows)
        self.assertEqual(names, ["Custom Rule A", "Custom Rule B"])

    def test_rule_present_on_only_one_of_three_instances_shows_none_for_others(self) -> None:
        snapshots = [_snapshot(2, "7", "Only On Lab2", "com.example.rule.only")]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertIsNone(row.by_instance.get("lab1"))
        self.assertIsNotNone(row.by_instance.get("lab2"))
        self.assertIsNone(row.by_instance.get("lab3"))

    def test_snapshot_for_instance_no_longer_in_registry_is_excluded(self) -> None:
        snapshots = [_snapshot(999, "1", "Orphaned", "com.example.orphan")]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual(rows, [])

    def test_first_non_empty_name_wins_when_a_later_snapshot_has_an_empty_name(self) -> None:
        snapshots = [
            _snapshot(1, "10", "", "com.example.rule.shared"),
            _snapshot(2, "20", "Real Name", "com.example.rule.shared"),
        ]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].display_name, "Real Name")

    def test_blank_display_name_falls_back_to_placeholder(self) -> None:
        snapshots = [_snapshot(1, "10", "", "com.example.rule.blank")]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual(rows[0].display_name, "(adsız)")

    def test_row_order_matches_first_appearance_order(self) -> None:
        snapshots = [
            _snapshot(1, "1", "First", "id-1"),
            _snapshot(1, "2", "Second", "id-2"),
            _snapshot(1, "3", "Third", "id-3"),
        ]

        rows = build_comparison_rows(snapshots, self.instances)

        self.assertEqual([row.display_name for row in rows], ["First", "Second", "Third"])


class LatestRuleSnapshotsTests(unittest.TestCase):
    """DB-backed: exercises the real query path, not just the in-memory
    grouping -- specifically the (instance_id, rule_id) tuple-keying fix
    (a scalar-keyed fold would clobber instance A's rule 10 with instance
    B's rule 10)."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_cre_comparison_test_"))
        self.factory = default_session_factory(self.temp_dir / "cre.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _add_instance(self, name: str) -> int:
        with self.factory() as session:
            instance = Instance(name=name, base_url=f"https://{name}", api_token_env_var=f"T_{name.upper()}")
            session.add(instance)
            session.commit()
            session.refresh(instance)
            return instance.id

    def test_same_rule_id_on_two_instances_both_survive(self) -> None:
        instance_a = self._add_instance("lab-a")
        instance_b = self._add_instance("lab-b")
        with self.factory() as session:
            session.add(_snapshot(instance_a, "10", "Rule On A", "id-a"))
            session.add(_snapshot(instance_b, "10", "Rule On B", "id-b"))
            session.commit()

        with self.factory() as session:
            snapshots = latest_rule_snapshots(session)

        self.assertEqual(len(snapshots), 2)
        by_instance = {s.instance_id: s.rule_name for s in snapshots}
        self.assertEqual(by_instance[instance_a], "Rule On A")
        self.assertEqual(by_instance[instance_b], "Rule On B")

    def test_only_the_latest_snapshot_per_instance_and_rule_is_returned(self) -> None:
        instance_a = self._add_instance("lab-a")
        with self.factory() as session:
            session.add(_snapshot(instance_a, "10", "Old Name", "id-a", content_hash="h1"))
            session.commit()
        with self.factory() as session:
            session.add(_snapshot(instance_a, "10", "New Name", "id-a", content_hash="h2"))
            session.commit()

        with self.factory() as session:
            snapshots = latest_rule_snapshots(session)

        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].rule_name, "New Name")

    def test_instance_ids_filter_restricts_results(self) -> None:
        instance_a = self._add_instance("lab-a")
        instance_b = self._add_instance("lab-b")
        with self.factory() as session:
            session.add(_snapshot(instance_a, "10", "On A", "id-a"))
            session.add(_snapshot(instance_b, "10", "On B", "id-b"))
            session.commit()

        with self.factory() as session:
            snapshots = latest_rule_snapshots(session, instance_ids=[instance_a])

        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0].instance_id, instance_a)


if __name__ == "__main__":
    unittest.main()
