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
    delete_instance,
    get_instance_by_base_url,
    get_instance_by_name,
    list_instances,
    migrate_legacy_targets,
    resolve_token,
)


class InstanceRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_instance_registry_test_"))
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_add_or_update_instance_inserts_new_by_default(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local", api_token_env_var="T_A")
            session.commit()

        with self.factory() as session:
            instances = list_instances(session)
            self.assertEqual(len(instances), 1)
            self.assertEqual(instances[0].name, "lab1")
            self.assertEqual(instances[0].base_url, "https://a.local")

    def test_add_or_update_instance_upserts_by_name(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local", api_token_env_var="T_A")
            session.commit()
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://b.local", api_token_env_var="T_B")
            session.commit()

        with self.factory() as session:
            instances = list_instances(session)
            self.assertEqual(len(instances), 1)
            self.assertEqual(instances[0].base_url, "https://b.local")
            self.assertEqual(instances[0].api_token_env_var, "T_B")

    def test_list_instances_enabled_only_filters_disabled(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="on", base_url="https://a.local", api_token_env_var="T", enabled=True)
            add_or_update_instance(session, name="off", base_url="https://b.local", api_token_env_var="T", enabled=False)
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
            add_or_update_instance(session, name="lab1", base_url="https://a.local", api_token_env_var="T")
            session.commit()

        with self.factory() as session:
            found = get_instance_by_base_url(session, "https://a.local")
            self.assertIsNotNone(found)
            self.assertEqual(found.name, "lab1")
            self.assertIsNone(get_instance_by_base_url(session, "https://nowhere.local"))

    def test_delete_instance_removes_it_and_returns_true(self) -> None:
        with self.factory() as session:
            add_or_update_instance(session, name="lab1", base_url="https://a.local", api_token_env_var="T")
            session.commit()

        with self.factory() as session:
            self.assertTrue(delete_instance(session, "lab1"))
            session.commit()

        with self.factory() as session:
            self.assertEqual(list_instances(session), [])

    def test_delete_instance_missing_returns_false(self) -> None:
        with self.factory() as session:
            self.assertFalse(delete_instance(session, "does-not-exist"))

    def test_resolve_token_reads_the_named_env_var(self) -> None:
        os.environ["QCS_TEST_TOKEN_VAR"] = "s3cr3t"
        try:
            with self.factory() as session:
                add_or_update_instance(
                    session, name="lab1", base_url="https://a.local", api_token_env_var="QCS_TEST_TOKEN_VAR"
                )
                session.commit()
                instance = get_instance_by_name(session, "lab1")
                self.assertEqual(resolve_token(instance), "s3cr3t")
        finally:
            os.environ.pop("QCS_TEST_TOKEN_VAR", None)

    def test_resolve_token_missing_env_var_returns_none(self) -> None:
        os.environ.pop("QCS_TEST_TOKEN_VAR_UNSET", None)
        with self.factory() as session:
            add_or_update_instance(
                session, name="lab1", base_url="https://a.local", api_token_env_var="QCS_TEST_TOKEN_VAR_UNSET"
            )
            session.commit()
            instance = get_instance_by_name(session, "lab1")
            self.assertIsNone(resolve_token(instance))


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
        self.factory = default_session_factory(self.temp_dir / "app.db")
        self.config_path = self.temp_dir / "config.json"

    def tearDown(self) -> None:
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

        self.assertEqual({name for name, _env in created}, {"primary", "secondary"})
        with self.factory() as session:
            instances = {i.name: i for i in list_instances(session)}
            self.assertEqual(instances["primary"].base_url, "https://a.local")
            self.assertEqual(instances["secondary"].base_url, "https://b.local")
            # The plaintext token from the legacy file must never land in the DB.
            for env_var in (instances["primary"].api_token_env_var, instances["secondary"].api_token_env_var):
                self.assertNotIn("t1", env_var)
                self.assertNotIn("t2", env_var)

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
            add_or_update_instance(session, name="lab1", base_url="https://a.local", api_token_env_var="EXISTING")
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


if __name__ == "__main__":
    unittest.main()
