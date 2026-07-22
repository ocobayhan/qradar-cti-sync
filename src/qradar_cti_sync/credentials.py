from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os

from sqlalchemy import DateTime, Integer, String, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from qradar_cti_sync.db import Base

# Only ever consulted when QRADAR_CTI_SYNC_UI_PASSWORD is unset -- an
# env-var password, when present, always wins (see auth.py) so the existing
# Docker-forced-credential flow (docker-compose.yml's ${VAR:?...} syntax)
# keeps working completely unchanged. This table exists for the local/
# non-Docker case: instead of requiring an env var + process restart to
# turn auth on, an operator can set or change the admin login from the
# Gelişmiş tab itself. Single-row table (id is always 1) -- this app has
# exactly one admin operator, not a user-management system.
_PBKDF2_ITERATIONS = 260_000


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS).hex()


class AdminCredential(Base):
    """Password is never stored in plaintext -- PBKDF2-HMAC-SHA256 with a
    random per-credential salt, matching the login form's own use of
    hmac.compare_digest for the env-var path (constant-time comparison,
    here applied to the computed hash rather than the raw password)."""

    __tablename__ = "admin_credential"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    password_salt: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


def get_stored_credential(session: Session) -> AdminCredential | None:
    return session.execute(select(AdminCredential).where(AdminCredential.id == 1)).scalar_one_or_none()


def set_stored_credential(session: Session, username: str, password: str) -> AdminCredential:
    salt = os.urandom(16)
    password_hash = _hash_password(password, salt)
    existing = get_stored_credential(session)
    if existing is None:
        existing = AdminCredential(id=1, username=username, password_hash=password_hash, password_salt=salt.hex())
        session.add(existing)
    else:
        existing.username = username
        existing.password_hash = password_hash
        existing.password_salt = salt.hex()
    session.commit()
    return existing


def verify_stored_credential(session: Session, username: str, password: str) -> bool:
    stored = get_stored_credential(session)
    if stored is None:
        return False
    computed_hash = _hash_password(password, bytes.fromhex(stored.password_salt))
    return hmac.compare_digest(username, stored.username) and hmac.compare_digest(computed_hash, stored.password_hash)
