from __future__ import annotations

import hashlib
import json
from typing import Any


def _canonical_json(payload: dict[str, Any]) -> str:
    # sort_keys is load-bearing: it's what makes JSON key reordering not
    # cause a false hash change.
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def compute_rule_content_hash(
    name: str,
    rule_type: str | None,
    enabled: bool,
    owner: str | None,
    origin: str | None,
    identifier: str | None,
    linked_rule_identifier: str | None,
) -> str:
    """Used for both rules and building blocks -- confirmed (IBM QRadar API
    docs v17.0, GET/POST /analytics/rules and /analytics/building_blocks) to
    expose only administrative metadata, never the rule's actual test/logic
    definitions in any form -- not on the list endpoint, not on the detail
    endpoint, and it isn't writable either. There is no "logic" to fingerprint,
    so this hashes the full set of fields that together identify *what the
    rule is* rather than *what it does*: a rename, an enable/disable toggle,
    an owner change, or a SYSTEM->OVERRIDE origin change (someone customized
    a shipped rule) are all real, detectable drift signals even without
    logic visibility.

    Deliberately excluded: base_capacity/base_host_id/average_capacity/
    capacity_timestamp (volatile performance metrics that would make the
    hash change almost every collection cycle -- same reasoning as excluding
    number_of_elements from the reference-set hash below) and creation_date/
    modification_date (stored as columns for sorting/inspection, but
    redundant with this hash for change-*detection* and not guaranteed to
    only move on semantically-meaningful edits)."""
    canonical = _canonical_json(
        {
            "name": name,
            "type": rule_type,
            "enabled": bool(enabled),
            "owner": owner,
            "origin": origin,
            "identifier": identifier,
            "linked_rule_identifier": linked_rule_identifier,
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_reference_set_definition_hash(
    name: str,
    element_type: str | None,
    time_to_live: str | None,
    timeout_type: str | None,
) -> str:
    # Deliberately excludes number_of_elements -- that field changes almost
    # every collection cycle and isn't part of the set's *definition*.
    canonical = _canonical_json(
        {
            "name": name,
            "element_type": element_type,
            "time_to_live": time_to_live,
            "timeout_type": timeout_type,
        }
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
