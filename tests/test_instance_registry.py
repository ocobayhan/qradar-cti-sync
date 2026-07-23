from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import json

from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import (
    add_or_update_instance,
    clear_instance_token,
    delete_instance,
    get_instance_by_base_url,
    get_instance_by_name,
    list_instances,
    migrate_legacy_targets,
    resolve_token,
    set_instance_token,
)


class InstanceRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_instance_registry_test_"))
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_add_or_update_instance_inserts_new_by_default(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()

        with self.factory() as session:
            instances = list_instances(session)
            self.assertEqual(len(instances), 1)
            self.assertEqual(instances[0].name, "lab1")
            self.assertEqual(instances[0].base_url, "https://a.local")

    def test_add_or_update_instance_upserts_by_name(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://b.local")
            session.commit()

        with self.factory() as session:
            instances = list_instances(session)
            self.assertEqual(len(instances), 1)
            self.assertEqual(instances[0].base_url, "https://b.local")

    def test_list_instances_enabled_only_filters_disabled(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="on", base_url="https://a.local", enabled=True)
            add_or_update_instance(session, name="off", base_url="https://b.local", enabled=False)
            session.commit()

        with self.factory() as session:
            self.assertEqual(len(list_instances(session)), 2)
            enabled = list_instances(session, enabled_only=True)
            self.assertEqual([i.name for i in enabled], ["on"])

    def test_get_instance_by_name_missing_returns_none(self) -> None:
        with self.factory() as session:
            self.assertIsNone(get_instance_by_name(session, "does-not-exist"))

    def test_get_instance_by_base_url_finds_a_match(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()

        with self.factory() as session:
            found = get_instance_by_base_url(session, "https://a.local")
            self.assertIsNotNone(found)
            self.assertEqual(found.name, "lab1")
            self.assertIsNone(get_instance_by_base_url(session, "https://nowhere.local"))

    def test_delete_instance_removes_it_and_returns_true(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()

        with self.factory() as session:
            self.assertTrue(delete_instance(session, "lab1"))
            session.commit()

        with self.factory() as session:
            self.assertEqual(list_instances(session), [])

    def test_delete_instance_missing_returns_false(self) -> None:
        with self.factory() as session:
            self.assertFalse(delete_instance(session, "does-not-exist"))


class InstanceTokenEncryptionTests(unittest.TestCase):
    """set_instance_token/clear_instance_token/resolve_token -- the only
    token-resolution path (api_token_env_var is legacy/inert, never
    consulted, see Instance's docstring). QRADAR_CTI_SYNC_DB_PATH is set
    here (matching the temp dir also passed explicitly to
    default_session_factory) because secrets.py's key file location is
    derived from that env var, not from whatever path a caller happens to
    pass to default_session_factory -- every real call site in this app
    relies on that env var alone (see secrets._key_path's docstring), so
    these tests must too or the encryption key would land next to the
    wrong database."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_instance_token_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_resolve_token_returns_the_token_that_was_set(self) -> None:
        with self.factory() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://a.local")
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertEqual(resolve_token(instance), "s3cr3t-qradar-token")

    def test_encrypted_token_never_stored_as_plaintext(self) -> None:
        with self.factory() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://a.local")
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertNotEqual(instance.encrypted_token, "s3cr3t-qradar-token")
            self.assertNotIn("s3cr3t-qradar-token", instance.encrypted_token)

    def test_clear_instance_token_results_in_no_token_configured(self) -> None:
        with self.factory() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://a.local")
            set_instance_token(session, instance, "s3cr3t-qradar-token")
            session.commit()

        with self.factory() as session:
            instance = get_instance_by_name(session, "lab1")
            clear_instance_token(instance)
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertIsNone(resolve_token(instance))

    def test_resolve_token_with_no_token_ever_set_returns_none(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertIsNone(resolve_token(instance))

    def test_setting_a_new_token_overwrites_the_old_one(self) -> None:
        with self.factory() as session:
            instance = add_or_update_instance(session, name="lab1", base_url="https://a.local")
            set_instance_token(session, instance, "old-token")
            session.commit()

        with self.factory() as session:
            instance = get_instance_by_name(session, "lab1")
            set_instance_token(session, instance, "new-token")
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertEqual(resolve_token(instance), "new-token")


def _write_legacy_config(path: Path, qradar_targets: list[dict]) -> None:
    # Hand-written raw JSON, deliberately not built through AppConfig/
    # save_config -- AppConfig no longer has a qradar_targets field at all,
    # so this simulates exactly what an old version of this app actually
    # wrote to disk, which is what migrate_legacy_targets() must cope with.
    payload = {
        "qradar": {"base_url": "https://legacy.local", "api_token": "legacy-token"},
        "sources": [],
        "qradar_targets": qradar_targets,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


class MigrateLegacyTargetsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_migrate_targets_test_"))
        # migrate_legacy_targets() now encrypts each legacy token via
        # set_instance_token() -- needs QRADAR_CTI_SYNC_DB_PATH to match
        # (see InstanceTokenEncryptionTests' docstring for why).
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")
        self.factory = default_session_factory(self.temp_dir / "app.db")
        self.config_path = self.temp_dir / "config.json"

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_migrates_legacy_targets_into_instance_rows_and_clears_the_json_key(self) -> None:
        _write_legacy_config(
            self.config_path,
            [
                {"name": "primary", "base_url": "https://a.local", "api_token": "t1"},
                {"name": "secondary", "base_url": "https://b.local", "api_token": "t2"},
            ],
        )

        with self.factory() as session:
            created = migrate_legacy_targets(session, self.config_path)

        self.assertEqual(set(created), {"primary", "secondary"})
        with self.factory() as session:
            instances = {i.name: i for i in list_instances(session)}
            self.assertEqual(instances["primary"].base_url, "https://a.local")
            self.assertEqual(instances["secondary"].base_url, "https://b.local")
            # The legacy plaintext token is carried over, but encrypted at
            # rest -- never stored as the literal plaintext value itself.
            self.assertNotEqual(instances["primary"].encrypted_token, "t1")
            self.assertNotEqual(instances["secondary"].encrypted_token, "t2")
            self.assertEqual(resolve_token(instances["primary"]), "t1")
            self.assertEqual(resolve_token(instances["secondary"]), "t2")

        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertNotIn("qradar_targets", saved)

    def test_second_run_is_a_clean_no_op(self) -> None:
        _write_legacy_config(
            self.config_path, [{"name": "primary", "base_url": "https://a.local", "api_token": "t1"}]
        )
        with self.factory() as session:
            migrate_legacy_targets(session, self.config_path)

        with self.factory() as session:
            second_run = migrate_legacy_targets(session, self.config_path)
            self.assertEqual(second_run, [])
            self.assertEqual(len(list_instances(session)), 1)

    def test_skips_a_target_already_registered_under_a_different_name_by_base_url(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local")
            session.commit()

        _write_legacy_config(
            self.config_path, [{"name": "primary", "base_url": "https://a.local", "api_token": "t1"}]
        )
        with self.factory() as session:
            created = migrate_legacy_targets(session, self.config_path)
            self.assertEqual(created, [])
            # No duplicate "primary" instance was created for the same URL.
            self.assertEqual(len(list_instances(session)), 1)
            self.assertIsNone(get_instance_by_name(session, "primary"))

    def test_missing_config_file_returns_empty_list(self) -> None:
        with self.factory() as session:
            self.assertEqual(migrate_legacy_targets(session, self.temp_dir / "does_not_exist.json"), [])

    def test_config_without_legacy_targets_key_returns_empty_list(self) -> None:
        self.config_path.write_text(
            json.dumps({"qradar": {"base_url": "https://a.local", "api_token": "t"}, "sources": []}),
            encoding="utf-8",
        )
        with self.factory() as session:
            self.assertEqual(migrate_legacy_targets(session, self.config_path), [])

    def test_target_with_no_token_migrates_without_one(self) -> None:
        _write_legacy_config(self.config_path, [{"name": "primary", "base_url": "https://a.local"}])

        with self.factory() as session:
            created = migrate_legacy_targets(session, self.config_path)
            self.assertEqual(created, ["primary"])
            instance = get_instance_by_name(session, "primary")
            self.assertIsNone(resolve_token(instance))


if __name__ == "__main__":
    unittest.main()
