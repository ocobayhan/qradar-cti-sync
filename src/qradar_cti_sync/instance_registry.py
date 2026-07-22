from __future__ import annotations

import datetime as dt
import json
import os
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

    Two ways to supply the API token, resolve_token() below picks between
    them: api_token_env_var names an environment variable (never stores
    the value itself -- the original model, still the only option for
    Docker/env-var-managed secrets), or encrypted_token holds the token
    encrypted at rest (qradar_cti_sync.secrets, Fernet) so it can be typed
    directly into the web form -- the form only ever writes to this
    column, never displays it back once saved. encrypted_token wins
    when both are present (set_instance_token() is always a deliberate,
    most-recent action)."""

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
    api_token_env_var: str,
    api_version: str = "16.0",
    verify_tls: bool = True,
    sync_interval_minutes: int = 60,
    enabled: bool = True,
) -> Instance:
    """Upsert by unique name -- mirrors the existing `cre add-instance` CLI
    semantics exactly (add or update, never a duplicate row)."""
    existing = session.execute(select(Instance).where(Instance.name == name)).scalar_one_or_none()
    if existing is not None:
        existing.base_url = base_url
        existing.api_token_env_var = api_token_env_var
        existing.api_version = api_version
        existing.verify_tls = verify_tls
        existing.sync_interval_minutes = sync_interval_minutes
        existing.enabled = enabled
        return existing
    instance = Instance(
        name=name,
        base_url=base_url,
        api_token_env_var=api_token_env_var,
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
    if instance.encrypted_token:
        from qradar_cti_sync.secrets import decrypt_token

        return decrypt_token(instance.encrypted_token)
    return os.environ.get(instance.api_token_env_var) or None


def set_instance_token(session: Session, instance: Instance, plaintext_token: str) -> None:
    """The only place a plaintext QRadar token exists outside an HTTP
    request to QRadar itself or an operator's own environment variable --
    encrypted immediately, never passed to session.add/commit in cleartext
    form. Caller commits."""
    from qradar_cti_sync.secrets import encrypt_token

    instance.encrypted_token = encrypt_token(plaintext_token)


def clear_instance_token(instance: Instance) -> None:
    """Reverts an instance to resolving its token via api_token_env_var --
    the counterpart to set_instance_token(), for switching back to
    env-var-managed secrets."""
    instance.encrypted_token = None


def _suggest_token_env_var(instance_name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "_", instance_name).strip("_").upper() or "INSTANCE"
    return f"QRADAR_TOKEN_{slug}"


def migrate_legacy_targets(session: Session, config_path: Path) -> list[tuple[str, str]]:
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
    - The plaintext token value itself is never copied anywhere -- can't
      durably create an environment variable from inside a running
      process, and copying the secret into the DB would defeat the whole
      point of the env-var model. Instead, a suggested env var name is
      generated and returned so the caller can tell the operator exactly
      what to set.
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

    created: list[tuple[str, str]] = []
    for target in legacy_targets:
        name = str(target.get("name", "")).strip()
        base_url = str(target.get("base_url", "")).strip()
        if not name or not base_url:
            continue
        existing = get_instance_by_name(session, name) or get_instance_by_base_url(session, base_url)
        if existing is not None:
            print(f"migrate-targets: '{name}' already registered as instance '{existing.name}', skipping")
            continue
        env_var = _suggest_token_env_var(name)
        add_or_update_instance(
            session,
            name=name,
            base_url=base_url,
            api_token_env_var=env_var,
            api_version=str(target.get("api_version", "16.0")),
            verify_tls=bool(target.get("verify_tls", True)),
        )
        created.append((name, env_var))
    session.commit()

    config = load_config(config_path)
    save_config(config, config_path)
    return created
