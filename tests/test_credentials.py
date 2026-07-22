from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.credentials import (
    AdminCredential,
    get_stored_credential,
    set_stored_credential,
    verify_stored_credential,
)
from qradar_cti_sync.db import default_session_factory


class CredentialsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_credentials_test_"))
        self.factory = default_session_factory(self.temp_dir / "app.db")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_get_stored_credential_returns_none_when_never_set(self) -> None:
        with self.factory() as session:
            self.assertIsNone(get_stored_credential(session))

    def test_set_then_verify_round_trips_correctly(self) -> None:
        with self.factory() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        with self.factory() as session:
            self.assertTrue(verify_stored_credential(session, "admin", "s3cr3t-passw0rd"))

    def test_wrong_password_is_rejected(self) -> None:
        with self.factory() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        with self.factory() as session:
            self.assertFalse(verify_stored_credential(session, "admin", "wrong-password"))

    def test_wrong_username_is_rejected(self) -> None:
        with self.factory() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        with self.factory() as session:
            self.assertFalse(verify_stored_credential(session, "someone-else", "s3cr3t-passw0rd"))

    def test_verify_with_no_stored_credential_returns_false_not_raises(self) -> None:
        with self.factory() as session:
            self.assertFalse(verify_stored_credential(session, "admin", "anything"))

    def test_password_is_never_stored_in_plaintext(self) -> None:
        with self.factory() as session:
            set_stored_credential(session, "admin", "s3cr3t-passw0rd")

        with self.factory() as session:
            stored = get_stored_credential(session)
            self.assertNotEqual(stored.password_hash, "s3cr3t-passw0rd")
            self.assertNotIn("s3cr3t-passw0rd", stored.password_hash)

    def test_setting_again_overwrites_the_single_row_not_duplicates(self) -> None:
        with self.factory() as session:
            set_stored_credential(session, "admin", "first-password")
            set_stored_credential(session, "admin2", "second-password")

        with self.factory() as session:
            self.assertEqual(session.query(AdminCredential).count(), 1)
            stored = get_stored_credential(session)
            self.assertEqual(stored.username, "admin2")
            self.assertTrue(verify_stored_credential(session, "admin2", "second-password"))
            self.assertFalse(verify_stored_credential(session, "admin", "first-password"))

    def test_two_credentials_with_the_same_password_get_different_hashes(self) -> None:
        # Different random salts per set_stored_credential call -- confirms
        # the salt isn't accidentally fixed/reused, which would make
        # identical passwords produce identical hashes (a real weakness).
        with self.factory() as session:
            set_stored_credential(session, "admin", "same-password")
            first_hash = get_stored_credential(session).password_hash

        with self.factory() as session:
            set_stored_credential(session, "admin", "same-password")
            second_hash = get_stored_credential(session).password_hash

        self.assertNotEqual(first_hash, second_hash)


if __name__ == "__main__":
    unittest.main()
