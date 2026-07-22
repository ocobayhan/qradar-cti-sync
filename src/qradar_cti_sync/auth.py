from __future__ import annotations

import hmac
import os
import secrets
import threading
import time

from qradar_cti_sync.credentials import get_stored_credential, verify_stored_credential
from qradar_cti_sync.db import default_session_factory

# Optional single-operator login gate, shared by the stdlib CTI-sync UI
# (web.py) and the CRE comparator (cre_compare/app.py) so one login covers
# both halves of the app behind the reverse proxy. Disabled (no prompt)
# unless a credential is configured -- either QRADAR_CTI_SYNC_UI_PASSWORD
# (env var, always wins when set -- this is what docker-compose.yml forces)
# or an admin credential set from the Gelişmiş tab (credentials.py, DB-
# stored, only consulted when the env var is absent). Once more than one
# QRadar target is in play it's worth turning one of these on.
# Sessions are an in-memory token set: simplest correct option for a single
# local process, and a server restart naturally invalidates every open
# session. Pure stdlib except for the DB-stored-credential fallback, which
# needs sqlalchemy -- a base dependency since Pass 10, not a new one.
SESSION_COOKIE_NAME = "qcs_session"
SESSION_TTL_SECONDS = 12 * 3600
_SESSION_LOCK = threading.Lock()
# token -> (username, expiry_epoch)
_ACTIVE_SESSIONS: dict[str, tuple[str, float]] = {}


def ui_password() -> str:
    return os.environ.get("QRADAR_CTI_SYNC_UI_PASSWORD", "")


def ui_username() -> str:
    return os.environ.get("QRADAR_CTI_SYNC_UI_USERNAME", "admin")


def auth_required() -> bool:
    """Whether the login gate is active at all -- True if either an env-var
    password or a DB-stored admin credential is configured."""
    if ui_password():
        return True
    with default_session_factory()() as session:
        return get_stored_credential(session) is not None


def verify_credentials(username: str, password: str) -> bool:
    """The one place login submissions get checked, for either credential
    source. The env var wins whenever it's set -- it never falls through to
    the DB, even if a stored credential also exists -- so an operator can't
    be locked out of the env-var-forced Docker flow by a stale/forgotten
    DB-set credential from an earlier local run against the same volume."""
    env_password = ui_password()
    if env_password:
        return hmac.compare_digest(username, ui_username()) and hmac.compare_digest(password, env_password)
    with default_session_factory()() as session:
        return verify_stored_credential(session, username, password)


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    with _SESSION_LOCK:
        _ACTIVE_SESSIONS[token] = (username, time.time() + SESSION_TTL_SECONDS)
    return token


def session_is_valid(token: str | None) -> bool:
    if not token:
        return False
    with _SESSION_LOCK:
        entry = _ACTIVE_SESSIONS.get(token)
        if entry is None:
            return False
        if entry[1] < time.time():
            del _ACTIVE_SESSIONS[token]
            return False
        return True


def session_username(token: str | None) -> str | None:
    if not token:
        return None
    with _SESSION_LOCK:
        entry = _ACTIVE_SESSIONS.get(token)
        return entry[0] if entry else None


def clear_session(token: str | None) -> None:
    if not token:
        return
    with _SESSION_LOCK:
        _ACTIVE_SESSIONS.pop(token, None)
