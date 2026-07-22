from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import sqlite3

from sqlalchemy import Boolean, Column, Integer, MetaData, String, Table
from sqlalchemy.exc import IntegrityError

from qradar_cti_sync.cre_compare.models import ReferenceSetRegistry
from qradar_cti_sync.db import _add_missing_columns, default_session_factory, make_engine, make_session_factory
from qradar_cti_sync.instance_registry import Instance


class DbTests(unittest.TestCase):
    def setUp(self) -> None:
        # A unique tempfile.mkdtemp() dir per test, not a fixed reused path
        # -- on Windows, a just-closed SQLite engine can hold its file lock
        # briefly past session close, so reusing one path across test
        # methods risks the next test silently inheriting the previous
        # test's data.
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_db_test_"))
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_create_all_bootstraps_every_table(self) -> None:
        # If any model failed to register with Base.metadata, this would
        # raise on the first query against it. Importing cre_compare.models
        # (done at module level above) is what registers the CRE tables on
        # the shared Base -- this is exactly the invariant db.py's
        # create-all-on-every-call design depends on.
        with self.factory() as session:
            self.assertEqual(session.query(Instance).count(), 0)
            self.assertEqual(session.query(ReferenceSetRegistry).count(), 0)

    def test_instance_name_unique_constraint_is_enforced(self) -> None:
        with self.factory() as session:
            session.add(Instance(name="lab1", base_url="https://a.local", api_token_env_var="TOKEN_A"))
            session.commit()

        with self.factory() as session:
            session.add(Instance(name="lab1", base_url="https://b.local", api_token_env_var="TOKEN_B"))
            with self.assertRaises(IntegrityError):
                session.commit()

    def test_reference_set_registry_unique_per_instance_and_name(self) -> None:
        with self.factory() as session:
            instance = Instance(name="lab1", base_url="https://a.local", api_token_env_var="TOKEN_A")
            session.add(instance)
            session.commit()
            session.refresh(instance)
            instance_id = instance.id

        with self.factory() as session:
            session.add(ReferenceSetRegistry(instance_id=instance_id, name="SET_A"))
            session.commit()

        # Same name, same instance -> violates the unique constraint.
        with self.factory() as session:
            session.add(ReferenceSetRegistry(instance_id=instance_id, name="SET_A"))
            with self.assertRaises(IntegrityError):
                session.commit()

    def test_default_session_factory_defaults_to_env_db_path(self) -> None:
        original = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        try:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "from_env.db")
            factory = default_session_factory()  # no explicit path -> reads the env var
            with factory() as session:
                session.add(Instance(name="env-instance", base_url="https://a.local", api_token_env_var="T"))
                session.commit()
            self.assertTrue((self.temp_dir / "from_env.db").exists())
        finally:
            if original is None:
                os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
            else:
                os.environ["QRADAR_CTI_SYNC_DB_PATH"] = original

    def test_make_engine_adds_a_column_missing_from_a_pre_existing_table(self) -> None:
        # Simulates upgrading against a real DB file created before
        # Instance.encrypted_token existed -- create_all(checkfirst=True)
        # alone would silently leave this table exactly as it was (it only
        # creates tables that don't exist yet), which is the actual bug
        # this project hit once encrypted_token was added while a real
        # local instances table already existed.
        db_path = self.temp_dir / "stale.db"
        conn = sqlite3.connect(db_path)
        conn.execute(
            """
            CREATE TABLE instances (
                id INTEGER PRIMARY KEY,
                name VARCHAR(255) UNIQUE NOT NULL,
                base_url VARCHAR(1024) NOT NULL,
                api_version VARCHAR(32) NOT NULL DEFAULT '16.0',
                verify_tls BOOLEAN NOT NULL DEFAULT 1,
                api_token_env_var VARCHAR(255) NOT NULL,
                sync_interval_minutes INTEGER NOT NULL DEFAULT 60,
                enabled BOOLEAN NOT NULL DEFAULT 1,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL,
                last_collected_at DATETIME,
                last_error VARCHAR
            )
            """
        )
        conn.execute(
            "INSERT INTO instances (name, base_url, api_token_env_var, created_at, updated_at) "
            "VALUES ('pre-existing', 'https://old.local', 'TOKEN', '2026-01-01', '2026-01-01')"
        )
        conn.commit()
        conn.close()

        engine = make_engine(db_path)

        with sqlite3.connect(db_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(instances)").fetchall()}
        self.assertIn("encrypted_token", columns)

        # The pre-existing row survives, and the new column is genuinely
        # queryable through the real ORM path, not just present in the
        # raw schema.
        factory = make_session_factory(engine)
        with factory() as session:
            instance = session.query(Instance).filter_by(name="pre-existing").one()
            self.assertIsNone(instance.encrypted_token)
            self.assertEqual(instance.base_url, "https://old.local")

    def test_add_missing_columns_is_a_no_op_for_a_table_already_current(self) -> None:
        db_path = self.temp_dir / "current.db"
        engine = make_engine(db_path)  # creates instances with the full current schema

        _add_missing_columns(engine)  # must not raise/error on a table with nothing missing

        with sqlite3.connect(db_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(instances)").fetchall()}
        self.assertIn("encrypted_token", columns)

    def test_add_missing_columns_refuses_a_not_null_column_without_a_default(self) -> None:
        # Isolated metadata/table, NOT the real Base -- proves the refusal
        # logic itself without permanently registering a throwaway model
        # on the shared Base.metadata for the rest of the test process.
        db_path = self.temp_dir / "not_null.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE widgets (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()

        metadata = MetaData()
        Table(
            "widgets",
            metadata,
            Column("id", Integer, primary_key=True),
            Column("required_flag", Boolean, nullable=False),
        )

        engine = make_engine(db_path)  # instances/etc. via the real Base -- irrelevant to this table
        with self.assertRaises(RuntimeError):
            _add_missing_columns(engine, metadata=metadata)

        with sqlite3.connect(db_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(widgets)").fetchall()}
        self.assertNotIn("required_flag", columns)  # refused, not partially applied

    def test_add_missing_columns_adds_a_nullable_string_column_on_an_isolated_table(self) -> None:
        db_path = self.temp_dir / "isolated.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE widgets (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()

        metadata = MetaData()
        Table(
            "widgets",
            metadata,
            Column("id", Integer, primary_key=True),
            Column("label", String, nullable=True),
        )

        engine = make_engine(db_path)
        _add_missing_columns(engine, metadata=metadata)

        with sqlite3.connect(db_path) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(widgets)").fetchall()}
        self.assertIn("label", columns)


if __name__ == "__main__":
    unittest.main()
