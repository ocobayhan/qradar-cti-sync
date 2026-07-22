from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.hashing import (
    _canonical_json,
    compute_reference_set_definition_hash,
    compute_rule_content_hash,
)


class CanonicalJsonTests(unittest.TestCase):
    def test_key_reordering_does_not_change_the_output(self) -> None:
        # This is the specific property sort_keys=True exists to guarantee
        # -- both hash functions below rely on it internally.
        a = _canonical_json({"x": 1, "y": 2})
        b = _canonical_json({"y": 2, "x": 1})
        self.assertEqual(a, b)


class RuleContentHashTests(unittest.TestCase):
    """compute_rule_content_hash's field set was corrected after confirming
    (IBM QRadar API docs v17.0) that /analytics/rules and
    /analytics/building_blocks expose only metadata -- no rule logic field
    exists to hash. These tests cover the fields that ARE real and that
    together represent detectable drift without logic visibility: identity
    (name, type, identifier), lifecycle (enabled, owner, origin,
    linked_rule_identifier)."""

    def _hash(self, **overrides: object) -> str:
        fields: dict[str, object] = dict(
            name="Rule A",
            rule_type="EVENT",
            enabled=True,
            owner="admin",
            origin="SYSTEM",
            identifier="id-1",
            linked_rule_identifier=None,
        )
        fields.update(overrides)
        return compute_rule_content_hash(**fields)  # type: ignore[arg-type]

    def test_same_inputs_produce_same_hash(self) -> None:
        self.assertEqual(self._hash(), self._hash())

    def test_changed_name_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(name="Rule B"))

    def test_changed_type_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(rule_type="FLOW"))

    def test_changed_enabled_flag_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(enabled=False))

    def test_changed_owner_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(owner="someone-else"))

    def test_changed_origin_changes_the_hash(self) -> None:
        # SYSTEM -> OVERRIDE means someone customized a shipped rule --
        # exactly the kind of drift this hash exists to catch now that
        # there's no rule logic to compare instead.
        self.assertNotEqual(self._hash(), self._hash(origin="OVERRIDE"))

    def test_changed_identifier_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(identifier="id-2"))

    def test_changed_linked_rule_identifier_changes_the_hash(self) -> None:
        self.assertNotEqual(self._hash(), self._hash(linked_rule_identifier="id-0"))

    def test_none_fields_do_not_crash(self) -> None:
        result = compute_rule_content_hash("Rule A", None, True, None, None, None, None)
        self.assertEqual(len(result), 64)

    def test_returns_a_64_char_hex_digest(self) -> None:
        result = self._hash()
        self.assertEqual(len(result), 64)
        int(result, 16)  # raises ValueError if not valid hex


class ReferenceSetDefinitionHashTests(unittest.TestCase):
    def test_same_definition_produces_same_hash(self) -> None:
        a = compute_reference_set_definition_hash("SET_A", "IP", "7 days", "LAST_SEEN")
        b = compute_reference_set_definition_hash("SET_A", "IP", "7 days", "LAST_SEEN")
        self.assertEqual(a, b)

    def test_element_type_change_changes_the_hash(self) -> None:
        a = compute_reference_set_definition_hash("SET_A", "IP", "7 days", "LAST_SEEN")
        b = compute_reference_set_definition_hash("SET_A", "ALNIC", "7 days", "LAST_SEEN")
        self.assertNotEqual(a, b)

    def test_none_fields_are_handled(self) -> None:
        result = compute_reference_set_definition_hash("SET_A", None, None, None)
        self.assertEqual(len(result), 64)


if __name__ == "__main__":
    unittest.main()
