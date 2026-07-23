from __future__ import annotations

import argparse
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.cli import add_cre_subcommands, dispatch_cre_command
from qradar_cti_sync.db import default_session_factory
from qradar_cti_sync.instance_registry import Instance, resolve_token


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cre_command", required=True)
    add_cre_subcommands(subparsers)
    return parser.parse_args(argv)


class CreCliParsingTests(unittest.TestCase):
    def test_add_instance_requires_name_and_base_url(self) -> None:
        with self.assertRaises(SystemExit):
            _parse(["add-instance", "--name", "lab1"])  # missing --base-url

    def test_add_instance_parses_with_defaults(self) -> None:
        args = _parse(["add-instance", "--name", "lab1", "--base-url", "https://x.local"])
        self.assertEqual(args.name, "lab1")
        self.assertIsNone(args.token)  # --token is optional -- can be set later from the Gelişmiş tab
        self.assertEqual(args.api_version, "16.0")
        self.assertFalse(args.no_verify_tls)
        self.assertEqual(args.sync_interval_minutes, 60)

    def test_collect_instance_flag_is_optional(self) -> None:
        args = _parse(["collect"])
        self.assertIsNone(args.instance)
        args = _parse(["collect", "--instance", "lab1"])
        self.assertEqual(args.instance, "lab1")

    def test_serve_defaults_port_to_none_so_config_resolves_it(self) -> None:
        args = _parse(["serve"])
        self.assertIsNone(args.port)
        self.assertEqual(args.host, "0.0.0.0")


class CreCliDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_cre_cli_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "cre.db")

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_add_instance_then_list_instances_round_trip(self) -> None:
        add_args = _parse(["add-instance", "--name", "lab1", "--base-url", "https://x.local"])
        exit_code = dispatch_cre_command(add_args)
        self.assertEqual(exit_code, 0)

        factory = default_session_factory(self.temp_dir / "cre.db")
        with factory() as session:
            instance = session.query(Instance).filter_by(name="lab1").one()
            self.assertEqual(instance.base_url, "https://x.local")
            self.assertTrue(instance.verify_tls)

        list_args = _parse(["list-instances"])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = dispatch_cre_command(list_args)
        self.assertEqual(exit_code, 0)
        self.assertIn("lab1", buffer.getvalue())
        self.assertIn("token=not set", buffer.getvalue())

    def test_add_instance_with_token_encrypts_it(self) -> None:
        add_args = _parse(["add-instance", "--name", "lab1", "--base-url", "https://x.local", "--token", "s3cr3t"])
        exit_code = dispatch_cre_command(add_args)
        self.assertEqual(exit_code, 0)

        factory = default_session_factory(self.temp_dir / "cre.db")
        with factory() as session:
            instance = session.query(Instance).filter_by(name="lab1").one()
            self.assertIsNotNone(instance.encrypted_token)
            self.assertEqual(resolve_token(instance), "s3cr3t")

        list_args = _parse(["list-instances"])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            dispatch_cre_command(list_args)
        self.assertIn("token=set", buffer.getvalue())

    def test_add_instance_twice_upserts_by_name(self) -> None:
        first = _parse(["add-instance", "--name", "lab1", "--base-url", "https://a.local"])
        second = _parse(["add-instance", "--name", "lab1", "--base-url", "https://b.local"])
        dispatch_cre_command(first)
        dispatch_cre_command(second)

        factory = default_session_factory(self.temp_dir / "cre.db")
        with factory() as session:
            self.assertEqual(session.query(Instance).count(), 1)
            self.assertEqual(session.query(Instance).one().base_url, "https://b.local")

    def test_list_instances_with_none_registered(self) -> None:
        args = _parse(["list-instances"])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = dispatch_cre_command(args)
        self.assertEqual(exit_code, 0)
        self.assertIn("No instances registered", buffer.getvalue())

    def test_collect_unknown_instance_name_returns_error_exit_code(self) -> None:
        args = _parse(["collect", "--instance", "does-not-exist"])
        exit_code = dispatch_cre_command(args)
        self.assertEqual(exit_code, 1)

    def test_collect_with_no_instances_registered_returns_zero(self) -> None:
        args = _parse(["collect"])
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = dispatch_cre_command(args)
        self.assertEqual(exit_code, 0)
        self.assertIn("No enabled instances", buffer.getvalue())

    @patch("qradar_cti_sync.cre_compare.app.run_cre_server")
    def test_serve_calls_run_cre_server_with_parsed_args(self, mock_run) -> None:
        args = _parse(["serve", "--host", "127.0.0.1", "--port", "9999"])
        exit_code = dispatch_cre_command(args)
        self.assertEqual(exit_code, 0)
        mock_run.assert_called_once_with(host="127.0.0.1", port=9999)


if __name__ == "__main__":
    unittest.main()
