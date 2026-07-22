from __future__ import annotations

import os
import threading
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Shared declarative base for the whole app -- not CRE-specific.

    A base install (no [cre] extras) never imports cre_compare.models, so
    Base.metadata only ever has Instance registered for such a process;
    create_all() below correctly creates just that table. The moment any
    [cre]-extras code path runs, it necessarily imports cre_compare.models
    first (you can't reference RuleSnapshot etc. without importing it),
    which registers those tables on this same Base.metadata -- so the next
    make_engine() call additively creates them too (create_all() is
    idempotent/IF NOT EXISTS). This is why create_all() is called on every
    make_engine() invocation below rather than memoized to "run once": a
    process that starts CRE-agnostic and only touches cre_compare.models
    later (web.py's run_web_server() conditional thread-start is exactly
    this shape) would otherwise silently never create the CRE tables.
    """


def default_db_path() -> Path:
    return Path(os.environ.get("QRADAR_CTI_SYNC_DB_PATH", "state/qradar_cti_sync.db"))


# One Engine (and its connection pool) per resolved DB path, reused across
# calls -- web.py's request handlers call default_session_factory() freely
# (see web._list_instances()), so a fresh create_engine() per call would
# open and discard a new sqlite3 connection on almost every request.
# create_all() below still runs on every call (see the Base docstring for
# why that specific part must not be cached), only engine construction is.
_ENGINE_CACHE: dict[str, Engine] = {}
_ENGINE_CACHE_LOCK = threading.Lock()


def make_engine(db_path: Path) -> Engine:
    key = str(db_path.resolve())
    with _ENGINE_CACHE_LOCK:
        engine = _ENGINE_CACHE.get(key)
        if engine is None:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            # timeout=30: SQLite's default busy behavior is to fail
            # immediately with "database is locked" the instant a writer
            # holds the file, rather than waiting -- fine for a mostly
            # single-operator CLI, increasingly not fine once a write-heavy
            # trigger (CRE "Şimdi Topla") sits next to concurrent reads from
            # multiple browser sessions, with no catch-all exception
            # handling anywhere in web.py's do_GET/do_POST to turn that into
            # a clean error page. This makes SQLite retry internally for up
            # to 30s before raising, instead of failing on first contention.
            engine = create_engine(f"sqlite:///{db_path.as_posix()}", future=True, connect_args={"timeout": 30})
            _ENGINE_CACHE[key] = engine
        Base.metadata.create_all(engine, checkfirst=True)
        return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def default_session_factory(db_path: Path | None = None) -> sessionmaker[Session]:
    engine = make_engine(db_path or default_db_path())
    return make_session_factory(engine)
