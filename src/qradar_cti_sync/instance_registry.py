from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from sqlalchemy import Boolean, DateTime, Integer, String, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from qradar_cti_sync.db import Base


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Instance(Base):
    """A registered QRadar Console -- the single, shared source of truth
    for "which QRadar instances exist and how do we talk to them" across
    both the CTI-sync publish path and the CRE comparator.

    The API token is supplied by pasting it into the Gelişmiş web form
    (encrypted at rest -- qradar_cti_sync.secrets, Fernet -- via
    set_instance_token(); resolve_token() decrypts it on demand). The
    form never displays a stored token back once saved.

    api_token_env_var is legacy: this app used to resolve tokens by name
    from an environment variable instead, one per instance. Kept as a
    NOT NULL column only because retrofitting a live SQLite database to
    actually drop it is real migration work this app's additive-only
    auto-migration (db.py) deliberately doesn't attempt (see its
    docstring) -- the column is auto-populated on creation and never read,
    written to, or shown anywhere else. resolve_token() does not consult
    it; an instance with no encrypted_token simply has no token."""

    __tablename__ = "instances"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    base_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    api_version: Mapped[str] = mapped_column(String(32), nullable=False, default="16.0")
    verify_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    api_token_env_var: Mapped[str] = mapped_column(String(255), nullable=False)
    encrypted_token: Mapped[str | None] = mapped_column(String, nullable=True)
    sync_interval_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
    # Bookkeeping for the collector's interval-elapsed check -- not a
    # substitute for the later-phase sync_operations_log/change_log.
    last_collected_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String, nullable=True)


def add_or_update_instance(
    session: Session,
    name: str,
    base_url: str,
    api_version: str = "16.0",
    verify_tls: bool = True,
    sync_interval_minutes: int = 60,
    enabled: bool = True,
) -> Instance:
    """Upsert by unique name -- mirrors the existing `cre add-instance` CLI
    semantics exactly (add or update, never a duplicate row). Never touches
    the token -- use set_instance_token()/clear_instance_token() for that,
    so a plain "save this instance's name/URL/settings" call can never
    accidentally clobber a previously-set token."""
    existing = session.execute(select(Instance).where(Instance.name == name)).scalar_one_or_none()
    if existing is not None:
        existing.base_url = base_url
        existing.api_version = api_version
        existing.verify_tls = verify_tls
        existing.sync_interval_minutes = sync_interval_minutes
        existing.enabled = enabled
        return existing
    instance = Instance(
        name=name,
        base_url=base_url,
        api_token_env_var=_suggest_token_env_var(name),  # legacy/inert -- see Instance's docstring
        api_version=api_version,
        verify_tls=verify_tls,
        sync_interval_minutes=sync_interval_minutes,
        enabled=enabled,
    )
    session.add(instance)
    return instance


def list_instances(session: Session, enabled_only: bool = False) -> list[Instance]:
    stmt = select(Instance).order_by(Instance.name)
    if enabled_only:
        stmt = stmt.where(Instance.enabled == True)  # noqa: E712
    return list(session.execute(stmt).scalars())


def get_instance_by_name(session: Session, name: str) -> Instance | None:
    return session.execute(select(Instance).where(Instance.name == name)).scalar_one_or_none()


def get_instance_by_base_url(session: Session, base_url: str) -> Instance | None:
    return session.execute(select(Instance).where(Instance.base_url == base_url)).scalar_one_or_none()


def delete_instance(session: Session, name: str) -> bool:
    instance = get_instance_by_name(session, name)
    if instance is None:
        return False
    session.delete(instance)
    return True


def resolve_token(instance: Instance) -> str | None:
    """None means "no token configured" -- there is no other source to
    fall back to (see Instance's docstring: api_token_env_var is legacy
    and never consulted here)."""
    if not instance.encrypted_token:
        return None
    from qradar_cti_sync.secrets import decrypt_token

    return decrypt_token(instance.encrypted_token)


def set_instance_token(session: Session, instance: Instance, plaintext_token: str) -> None:
    """The only place a plaintext QRadar token exists outside an HTTP
    request to QRadar itself -- encrypted immediately, never passed to
    session.add/commit in cleartext form. Caller commits."""
    from qradar_cti_sync.secrets import encrypt_token

    instance.encrypted_token = encrypt_token(plaintext_token)


def clear_instance_token(instance: Instance) -> None:
    """The counterpart to set_instance_token() -- after this, the instance
    has no token configured at all (resolve_token() returns None) until
    set_instance_token() is called again."""
    instance.encrypted_token = None


def _suggest_token_env_var(instance_name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "_", instance_name).strip("_").upper() or "INSTANCE"
    return f"QRADAR_TOKEN_{slug}"


def migrate_legacy_targets(session: Session, config_path: Path) -> list[str]:
    """One-time move off AppConfig.qradar_targets (the plaintext-token JSON
    field, removed from the dataclass entirely) onto this shared, DB-backed
    registry. Safe to call on every startup:

    - Reads the config file's raw JSON directly, not through AppConfig
      (which no longer has a qradar_targets field to read) -- this is what
      lets it still see legacy data on a not-yet-migrated file.
    - For each legacy target, skips it (logged, not silently) if an
      instance already exists with the same name OR the same base_url --
      the latter catches an operator who separately registered the same
      QRadar console via `cre add-instance` under a different name, so this
      never creates a confusing duplicate.
    - The plaintext token is encrypted immediately via set_instance_token()
      and stored on the new instance -- unlike the old env-var-only model
      this superseded, there's now a legitimate at-rest storage path, so
      the migration can finish the job completely instead of leaving the
      operator an env var to go set by hand.
    - Only after every new row is committed does this re-save the config
      file (an ordinary load+save round trip through AppConfig, which no
      longer emits qradar_targets at all) -- so a DB write failure leaves
      the legacy JSON untouched and safely retryable, and a successful run
      makes the *next* call a fast no-op (nothing left in the JSON to read).
    """
    from qradar_cti_sync.config import load_config, save_config

    if not config_path.exists():
        return []
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    legacy_targets = payload.get("qradar_targets", [])
    if not legacy_targets:
        return []

    created: list[str] = []
    for target in legacy_targets:
        name = str(target.get("name", "")).strip()
        base_url = str(target.get("base_url", "")).strip()
        if not name or not base_url:
            continue
        existing = get_instance_by_name(session, name) or get_instance_by_base_url(session, base_url)
        if existing is not None:
            print(f"migrate-targets: '{name}' already registered as instance '{existing.name}', skipping")
            continue
        instance = add_or_update_instance(
            session,
            name=name,
            base_url=base_url,
            api_version=str(target.get("api_version", "16.0")),
            verify_tls=bool(target.get("verify_tls", True)),
        )
        token = str(target.get("api_token", "")).strip()
        if token:
            set_instance_token(session, instance, token)
        created.append(name)
    session.commit()

    config = load_config(config_path)
    save_config(config, config_path)
    return created
