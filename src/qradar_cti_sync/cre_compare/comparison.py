from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from qradar_cti_sync.cre_compare.models import RuleSnapshot
from qradar_cti_sync.instance_registry import Instance


def latest_rule_snapshots(session: Session, instance_ids: list[int] | None = None) -> list[RuleSnapshot]:
    """Latest row per (instance_id, rule_id) -- keyed by that TUPLE, not bare
    rule_id. rule_id is a per-Console auto-increment integer (instance A's
    rule 12 and instance B's rule 12 are unrelated rules), so folding by a
    scalar rule_id here -- the way collector.py's _latest_hash_by_id gets
    away with it, since that helper is always called pre-filtered to one
    instance_id -- would silently clobber rows across instances.

    Ordered oldest-first (collected_at, then id as a tiebreaker -- SQLite's
    stored resolution doesn't guarantee collected_at is strictly increasing
    row-to-row) and folded into a dict, so later rows naturally overwrite
    earlier ones for the same key. An in-Python reduction, not a SQL window
    function, matching collector.py's existing convention at this scale
    (hundreds of rules per instance, not millions).

    instance_ids=None (the default) returns the latest snapshot across every
    instance ever collected from, including ones since disabled -- callers
    that want only enabled/specific instances pass an explicit list."""
    stmt = select(RuleSnapshot).order_by(RuleSnapshot.collected_at.asc(), RuleSnapshot.id.asc())
    if instance_ids is not None:
        stmt = stmt.where(RuleSnapshot.instance_id.in_(instance_ids))
    latest: dict[tuple[int, str], RuleSnapshot] = {}
    for snapshot in session.execute(stmt).scalars():
        latest[(snapshot.instance_id, snapshot.rule_id)] = snapshot
    return list(latest.values())


@dataclass
class RuleComparisonRow:
    group_key: str
    display_name: str
    by_instance: dict[str, RuleSnapshot | None] = field(default_factory=dict)


def build_comparison_rows(snapshots: list[RuleSnapshot], instances: list[Instance]) -> list[RuleComparisonRow]:
    """Groups latest-per-(instance,rule) snapshots into one row per rule
    `identifier`, across every instance.

    A falsy (None/empty-string) identifier must NEVER become a shared group
    key: unlike rule_id (.strip()-ed at collection time), the collector does
    not normalize identifier, and at least USER-origin rules are plausible
    candidates for a missing/blank one. Keying a plain dict directly by
    snapshot.identifier would silently collapse EVERY null-identifier rule,
    from EVERY instance, into a single row -- and since by_instance has one
    slot per instance name, if a single instance contributes more than one
    null-identifier rule, only the last one processed would survive; the
    rest vanish with no error. Synthesizing a key unique to
    (instance_id, rule_id) for the null case guarantees every such rule
    gets its own single-instance row instead of being merged or dropped.

    Known limitations (surfaced in the tab's own help text in web.py, not
    just here): identifier is confirmed stable for shipped/SYSTEM content,
    not confirmed for USER-authored rules hand-replicated across consoles
    -- those show as separate single-instance rows even with identical
    names. There is also no rule-deletion detection anywhere in the
    collector (Pass 9) -- a rule deleted from QRadar keeps showing here
    indefinitely, sourced from an arbitrarily stale snapshot."""
    instance_name_by_id = {instance.id: instance.name for instance in instances}

    rows_by_key: dict[str, RuleComparisonRow] = {}
    order: list[str] = []
    for snapshot in snapshots:
        instance_name = instance_name_by_id.get(snapshot.instance_id)
        if instance_name is None:
            # Snapshot references an instance no longer in the registry
            # (deleted after being collected from) -- excluded rather than
            # shown under a synthetic/unlabeled column.
            continue
        identifier = (snapshot.identifier or "").strip()
        group_key = identifier or f"__no_identifier__:{snapshot.instance_id}:{snapshot.rule_id}"

        row = rows_by_key.get(group_key)
        if row is None:
            row = RuleComparisonRow(group_key=group_key, display_name=snapshot.rule_name or "")
            rows_by_key[group_key] = row
            order.append(group_key)
        elif not row.display_name and snapshot.rule_name:
            row.display_name = snapshot.rule_name
        row.by_instance[instance_name] = snapshot

    result = []
    for key in order:
        row = rows_by_key[key]
        if not row.display_name:
            row.display_name = "(adsız)"
        result.append(row)
    return result
