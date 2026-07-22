from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

# Encrypts QRadar API tokens at rest (Instance.encrypted_token) so a token
# can be typed directly into the web form instead of requiring an operator
# to hand-manage one environment variable per QRadar instance -- the form
# never displays it back afterward, only a masked placeholder.
#
# Honest about what this does and doesn't protect against: by default the
# key file lives right next to the database it protects (same state/
# directory, same Docker volume) -- anyone with full filesystem/backup
# access to that volume has both the ciphertext and the key, so this is not
# secrets-manager-grade protection against that threat. What it DOES
# protect against: the token never being re-displayed in the UI once saved,
# a raw SQLite dump alone not being enough to recover it, and accidental
# exposure in logs/audit entries/error messages. QRADAR_CTI_SYNC_SECRET_KEY
# is an optional escape hatch for operators who want the key to live
# somewhere else entirely (a secrets manager, a K8s secret) instead of the
# auto-generated local file.
_KEY_ENV_VAR = "QRADAR_CTI_SYNC_SECRET_KEY"


def _key_path() -> Path:
    # Deliberately keyed off QRADAR_CTI_SYNC_DB_PATH / the same default as
    # db.py's default_db_path(), NOT off whatever specific path a caller
    # happened to pass to default_session_factory(<path>) -- every real
    # call site in this app always calls default_session_factory() with no
    # explicit path (verified: only test code ever passes one, for
    # isolation), so this never diverges from the DB actually in use in
    # production. Tests that exercise the encrypted-token path against an
    # explicit, isolated DB path MUST also set QRADAR_CTI_SYNC_DB_PATH to
    # the same directory, or the key file lands next to the wrong (likely
    # real, ambient) database.
    from qradar_cti_sync.db import default_db_path

    return default_db_path().parent / ".secret_key"


def _load_or_create_key() -> bytes:
    env_key = os.environ.get(_KEY_ENV_VAR)
    if env_key:
        return env_key.encode("utf-8")
    path = _key_path()
    if path.exists():
        return path.read_bytes().strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    path.write_bytes(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # best-effort -- Windows doesn't have real POSIX permission bits
    return key


def encrypt_token(plaintext: str) -> str:
    return Fernet(_load_or_create_key()).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_token(ciphertext: str) -> str | None:
    """None on any failure (wrong/rotated key, corrupted value) -- callers
    treat that the same as "no token configured," never raise up into a
    QRadar request."""
    try:
        return Fernet(_load_or_create_key()).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None
