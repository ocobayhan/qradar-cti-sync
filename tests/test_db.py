from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy.exc import IntegrityError

from qradar_cti_sync.cre_compare.models import ReferenceSetRegistry
from qradar_cti_sync.db import default_session_factory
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


if __name__ == "__main__":
    unittest.main()
