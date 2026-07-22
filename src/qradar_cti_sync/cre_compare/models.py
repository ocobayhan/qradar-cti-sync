from __future__ import annotations

import datetime as dt

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from qradar_cti_sync.db import Base
from qradar_cti_sync.instance_registry import Instance

# Base and Instance now live in the base package (qradar_cti_sync.db /
# qradar_cti_sync.instance_registry) -- the instance registry is shared
# between the CTI-sync publish path and this subsystem, not CRE-specific
# anymore. Re-exported here (the `Instance` import above) so existing code
# that does `from qradar_cti_sync.cre_compare.models import Instance`
# keeps working unchanged; new code should prefer importing it from
# qradar_cti_sync.instance_registry directly.

__all__ = ["Base", "Instance", "RuleSnapshot", "BuildingBlockSnapshot", "ReferenceSetRegistry"]


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class RuleSnapshot(Base):
    """Append-only history: a new row per *detected* change (content_hash
    differs from the latest existing row for this instance+rule), not one
    row per fetch. rule_id is stored as text -- QRadar's JSON id is a
    number, but storing as text never fails to persist it regardless of
    the exact numeric type.

    Field set confirmed against IBM's official QRadar REST API docs
    (v17.0, GET/POST /analytics/rules): id, name, type, enabled, owner,
    origin, base_capacity, base_host_id, average_capacity,
    capacity_timestamp, identifier, linked_rule_identifier, creation_date,
    modification_date -- and confirmed to contain NO rule logic/test/
    condition field anywhere. identifier is the best available candidate
    for cross-instance rule identity in a later phase (unlike the
    auto-incrementing numeric id, which is local to each Console);
    linked_rule_identifier ties an OVERRIDE/USER rule back to the SYSTEM
    rule it customizes."""

    __tablename__ = "rules_snapshot"
    __table_args__ = (
        Index("ix_rules_snapshot_instance_rule_collected", "instance_id", "rule_id", "collected_at"),
        Index("ix_rules_snapshot_identifier", "identifier"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    rule_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin: Mapped[str | None] = mapped_column(String(64), nullable=True)
    identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    linked_rule_identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Epoch-millis timestamps from QRadar, converted to real datetimes --
    # stored for sorting/inspection but deliberately NOT part of
    # content_hash (see hashing.py).
    creation_date: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modification_date: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # Full, unmodified API response -- always preserved regardless of which
    # fields the hash function selected, so a wrong field-name guess in
    # hashing.py is correctable later without re-hitting QRadar.
    raw_response: Mapped[dict] = mapped_column(JSON, nullable=False)
    collected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class BuildingBlockSnapshot(Base):
    """Same field set as RuleSnapshot, own table -- building blocks come
    from a different endpoint (/analytics/building_blocks) and later-phase
    cross-instance mapping will likely want to treat them as
    referenced-by-rules rather than a row-type sharing one table with
    rules. Confirmed against IBM's official docs (v17.0) to expose the
    identical metadata shape as rules, with one rename:
    building_block_type instead of type."""

    __tablename__ = "building_blocks_snapshot"
    __table_args__ = (
        Index("ix_bb_snapshot_instance_bb_collected", "instance_id", "bb_id", "collected_at"),
        Index("ix_bb_snapshot_identifier", "identifier"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    bb_id: Mapped[str] = mapped_column(String(64), nullable=False)
    bb_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    bb_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin: Mapped[str | None] = mapped_column(String(64), nullable=True)
    identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    linked_rule_identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    creation_date: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modification_date: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_response: Mapped[dict] = mapped_column(JSON, nullable=False)
    collected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ReferenceSetRegistry(Base):
    """Upsert / current-state, unlike the two snapshot tables above --
    number_of_elements changes almost every collection cycle, so an
    append-only table hash-gated on it would insert a near-constant stream
    of rows and defeat incremental-change-detection's purpose. content_hash
    here deliberately excludes number_of_elements (see hashing.py)."""

    __tablename__ = "reference_sets_registry"
    __table_args__ = (UniqueConstraint("instance_id", "name", name="uq_refset_instance_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(1024), nullable=False)
    element_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    number_of_elements: Mapped[int | None] = mapped_column(Integer, nullable=True)
    time_to_live: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timeout_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
