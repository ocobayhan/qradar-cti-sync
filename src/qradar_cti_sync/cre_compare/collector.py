from __future__ import annotations

import datetime as dt
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from qradar_cti_sync.cre_compare.config import cre_max_collector_workers
from qradar_cti_sync.cre_compare.hashing import (
    compute_reference_set_definition_hash,
    compute_rule_content_hash,
)
from qradar_cti_sync.cre_compare.models import (
    BuildingBlockSnapshot,
    Instance,
    ReferenceSetRegistry,
    RuleSnapshot,
)
from qradar_cti_sync.cre_compare.qradar_analytics_client import QRadarAnalyticsClient
from qradar_cti_sync.instance_registry import resolve_token

ClientFactory = Callable[[Instance, str], QRadarAnalyticsClient]


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _epoch_millis_to_datetime(value: object) -> dt.datetime | None:
    """QRadar's creation_date/modification_date are epoch milliseconds
    (confirmed via IBM's official API docs). Defensive against missing or
    malformed values -- a bad timestamp should never abort a whole
    collection pass."""
    if value is None:
        return None
    try:
        return dt.datetime.fromtimestamp(int(value) / 1000, tz=dt.timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def _default_client_factory(instance: Instance, token: str) -> QRadarAnalyticsClient:
    return QRadarAnalyticsClient(
        base_url=instance.base_url,
        api_token=token,
        api_version=instance.api_version,
        verify_tls=instance.verify_tls,
    )


@dataclass
class SectionResult:
    fetched: int = 0
    changed: int = 0
    error: str | None = None


@dataclass
class InstanceCollectionResult:
    instance_name: str
    rules: SectionResult = field(default_factory=SectionResult)
    building_blocks: SectionResult = field(default_factory=SectionResult)
    reference_sets: SectionResult = field(default_factory=SectionResult)
    # Instance-level error (e.g. missing token) -- collection didn't even
    # start. Distinct from the per-section errors above, which mean
    # collection started but one section failed while others may have
    # succeeded.
    error: str | None = None


def _latest_hash_by_id(session: Session, model: type, id_attr: str, instance_id: int) -> dict[str, str]:
    """One query, not N+1: returns {entity_id: latest_content_hash} for
    every entity ever seen for this instance. Rows are ordered oldest-first
    and folded into a dict, so later (more recent) rows naturally overwrite
    earlier ones -- avoids a SQL window-function query for what is, at
    Phase 1 scale (hundreds of rules per instance, not millions), a cheap
    in-Python reduction."""
    id_column = getattr(model, id_attr)
    rows = session.execute(
        select(id_column, model.content_hash, model.collected_at)
        .where(model.instance_id == instance_id)
        .order_by(model.collected_at.asc())
    ).all()
    latest: dict[str, str] = {}
    for entity_id, content_hash, _collected_at in rows:
        latest[entity_id] = content_hash
    return latest


def _collect_rules(session: Session, instance: Instance, client: QRadarAnalyticsClient, result: InstanceCollectionResult) -> None:
    try:
        rules = client.list_rules()
    except Exception as exc:
        result.rules.error = str(exc)
        return

    result.rules.fetched = len(rules)
    latest = _latest_hash_by_id(session, RuleSnapshot, "rule_id", instance.id)
    now = _utcnow()
    for raw in rules:
        rule_id = str(raw.get("id", "")).strip()
        if not rule_id:
            continue
        name = str(raw.get("name", ""))
        rule_type = raw.get("type")
        enabled = bool(raw.get("enabled", False))
        owner = raw.get("owner")
        origin = raw.get("origin")
        identifier = raw.get("identifier")
        linked_rule_identifier = raw.get("linked_rule_identifier")
        content_hash = compute_rule_content_hash(
            name, rule_type, enabled, owner, origin, identifier, linked_rule_identifier
        )
        if latest.get(rule_id) == content_hash:
            continue
        session.add(
            RuleSnapshot(
                instance_id=instance.id,
                rule_id=rule_id,
                rule_name=name,
                rule_type=rule_type,
                enabled=enabled,
                owner=owner,
                origin=origin,
                identifier=identifier,
                linked_rule_identifier=linked_rule_identifier,
                creation_date=_epoch_millis_to_datetime(raw.get("creation_date")),
                modification_date=_epoch_millis_to_datetime(raw.get("modification_date")),
                content_hash=content_hash,
                raw_response=raw,
                collected_at=now,
            )
        )
        result.rules.changed += 1

    try:
        session.commit()
    except Exception as exc:
        session.rollback()
        result.rules.error = str(exc)


def _collect_building_blocks(
    session: Session, instance: Instance, client: QRadarAnalyticsClient, result: InstanceCollectionResult
) -> None:
    try:
        blocks = client.list_building_blocks()
    except Exception as exc:
        result.building_blocks.error = str(exc)
        return

    result.building_blocks.fetched = len(blocks)
    latest = _latest_hash_by_id(session, BuildingBlockSnapshot, "bb_id", instance.id)
    now = _utcnow()
    for raw in blocks:
        bb_id = str(raw.get("id", "")).strip()
        if not bb_id:
            continue
        name = str(raw.get("name", ""))
        # Building blocks use building_block_type, not type -- confirmed
        # via IBM's official docs; otherwise an identical field set to rules.
        bb_type = raw.get("building_block_type")
        enabled = bool(raw.get("enabled", False))
        owner = raw.get("owner")
        origin = raw.get("origin")
        identifier = raw.get("identifier")
        linked_rule_identifier = raw.get("linked_rule_identifier")
        content_hash = compute_rule_content_hash(
            name, bb_type, enabled, owner, origin, identifier, linked_rule_identifier
        )
        if latest.get(bb_id) == content_hash:
            continue
        session.add(
            BuildingBlockSnapshot(
                instance_id=instance.id,
                bb_id=bb_id,
                bb_name=name,
                bb_type=bb_type,
                enabled=enabled,
                owner=owner,
                origin=origin,
                identifier=identifier,
                linked_rule_identifier=linked_rule_identifier,
                creation_date=_epoch_millis_to_datetime(raw.get("creation_date")),
                modification_date=_epoch_millis_to_datetime(raw.get("modification_date")),
                content_hash=content_hash,
                raw_response=raw,
                collected_at=now,
            )
        )
        result.building_blocks.changed += 1

    try:
        session.commit()
    except Exception as exc:
        session.rollback()
        result.building_blocks.error = str(exc)


def _collect_reference_sets(
    session: Session, instance: Instance, client: QRadarAnalyticsClient, result: InstanceCollectionResult
) -> None:
    try:
        refsets = client.list_reference_sets()
    except Exception as exc:
        result.reference_sets.error = str(exc)
        return

    result.reference_sets.fetched = len(refsets)
    now = _utcnow()
    existing = {
        row.name: row
        for row in session.execute(
            select(ReferenceSetRegistry).where(ReferenceSetRegistry.instance_id == instance.id)
        ).scalars()
    }
    for raw in refsets:
        name = str(raw.get("name", "")).strip()
        if not name:
            continue
        element_type = raw.get("element_type")
        ttl = raw.get("time_to_live")
        timeout_type = raw.get("timeout_type")
        number_of_elements = raw.get("number_of_elements")
        content_hash = compute_reference_set_definition_hash(name, element_type, ttl, timeout_type)

        row = existing.get(name)
        if row is None:
            session.add(
                ReferenceSetRegistry(
                    instance_id=instance.id,
                    name=name,
                    element_type=element_type,
                    number_of_elements=number_of_elements,
                    time_to_live=ttl,
                    timeout_type=timeout_type,
                    content_hash=content_hash,
                    first_seen_at=now,
                    last_seen_at=now,
                    updated_at=now,
                )
            )
            result.reference_sets.changed += 1
        else:
            row.last_seen_at = now
            row.number_of_elements = number_of_elements
            if row.content_hash != content_hash:
                row.element_type = element_type
                row.time_to_live = ttl
                row.timeout_type = timeout_type
                row.content_hash = content_hash
                row.updated_at = now
                result.reference_sets.changed += 1

    try:
        session.commit()
    except Exception as exc:
        session.rollback()
        result.reference_sets.error = str(exc)


def collect_instance(
    session_factory: sessionmaker[Session],
    instance_id: int,
    client_factory: ClientFactory | None = None,
) -> InstanceCollectionResult:
    """Collects rules, building blocks, and reference sets for ONE
    instance. Never raises for network/auth/parsing failures against that
    instance -- always returns a result carrying .error instead, so
    collect_all() can't have one bad instance kill the run. Within one
    instance, the three sections are independent try/except blocks (not one
    wrapping all three), each committed separately, so e.g. an unlicensed
    building-blocks endpoint doesn't roll back an already-successful rules
    collection."""
    factory = client_factory or _default_client_factory

    with session_factory() as session:
        instance = session.get(Instance, instance_id)
        if instance is None:
            return InstanceCollectionResult(instance_name=f"<unknown instance id {instance_id}>", error="Instance not found")

        result = InstanceCollectionResult(instance_name=instance.name)

        token = resolve_token(instance)
        if not token:
            result.error = f"No token configured for instance {instance.name!r}"
            instance.last_error = result.error
            session.commit()
            return result

        try:
            client = factory(instance, token)
        except Exception as exc:
            result.error = f"Failed to build QRadar Analytics client: {exc}"
            instance.last_error = result.error
            session.commit()
            return result

        _collect_rules(session, instance, client, result)
        _collect_building_blocks(session, instance, client, result)
        _collect_reference_sets(session, instance, client, result)

        section_errors = [
            e for e in (result.rules.error, result.building_blocks.error, result.reference_sets.error) if e
        ]
        instance.last_error = "; ".join(section_errors) if section_errors else None
        instance.last_collected_at = _utcnow()
        session.commit()

        return result


def collect_all(
    session_factory: sessionmaker[Session],
    client_factory: ClientFactory | None = None,
    max_workers: int | None = None,
) -> list[InstanceCollectionResult]:
    """Collects from every enabled instance concurrently (instances are
    independent QRadar Consoles, so this cuts wall-clock time roughly by N)
    -- each worker thread opens its own session via session_factory, since
    SQLAlchemy sessions aren't safe to share across threads."""
    with session_factory() as session:
        instance_ids = [
            row[0] for row in session.execute(select(Instance.id).where(Instance.enabled == True)).all()  # noqa: E712
        ]

    if not instance_ids:
        return []

    workers = max(1, min(max_workers or cre_max_collector_workers(), len(instance_ids)))
    results: list[InstanceCollectionResult] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(collect_instance, session_factory, iid, client_factory) for iid in instance_ids]
        for future in as_completed(futures):
            results.append(future.result())
    return results
