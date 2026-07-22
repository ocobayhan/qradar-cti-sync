from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.secrets import _KEY_ENV_VAR, decrypt_token, encrypt_token


class SecretsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_secrets_test_"))
        self._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        self._original_key = os.environ.get(_KEY_ENV_VAR)
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(self.temp_dir / "app.db")
        os.environ.pop(_KEY_ENV_VAR, None)

    def tearDown(self) -> None:
        if self._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = self._original_db_path
        if self._original_key is None:
            os.environ.pop(_KEY_ENV_VAR, None)
        else:
            os.environ[_KEY_ENV_VAR] = self._original_key
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_encrypt_then_decrypt_round_trips(self) -> None:
        ciphertext = encrypt_token("s3cr3t-qradar-token")
        self.assertEqual(decrypt_token(ciphertext), "s3cr3t-qradar-token")

    def test_ciphertext_does_not_contain_the_plaintext(self) -> None:
        ciphertext = encrypt_token("s3cr3t-qradar-token")
        self.assertNotIn("s3cr3t-qradar-token", ciphertext)

    def test_key_file_is_created_and_reused_across_calls(self) -> None:
        first = encrypt_token("token-a")
        key_path = self.temp_dir / ".secret_key"
        self.assertTrue(key_path.exists())
        key_bytes_after_first_call = key_path.read_bytes()

        second = encrypt_token("token-b")

        # Same key file, not regenerated -- otherwise the first ciphertext
        # would become undecryptable the moment a second token is encrypted.
        self.assertEqual(key_path.read_bytes(), key_bytes_after_first_call)
        self.assertEqual(decrypt_token(first), "token-a")
        self.assertEqual(decrypt_token(second), "token-b")

    def test_decrypt_with_wrong_key_returns_none_not_raises(self) -> None:
        ciphertext = encrypt_token("s3cr3t-qradar-token")
        key_path = self.temp_dir / ".secret_key"
        key_path.unlink()
        # A fresh call regenerates a brand new (different) key.
        encrypt_token("unrelated-token-to-force-key-creation")

        self.assertIsNone(decrypt_token(ciphertext))

    def test_decrypt_garbage_returns_none_not_raises(self) -> None:
        encrypt_token("force-key-creation")

        self.assertIsNone(decrypt_token("not-a-real-fernet-token"))

    def test_env_var_key_is_used_instead_of_the_local_key_file(self) -> None:
        from cryptography.fernet import Fernet

        os.environ[_KEY_ENV_VAR] = Fernet.generate_key().decode("utf-8")

        ciphertext = encrypt_token("token-under-env-key")

        # No key file created -- the env var took over key derivation
        # entirely rather than being layered on top of the file fallback.
        self.assertFalse((self.temp_dir / ".secret_key").exists())
        self.assertEqual(decrypt_token(ciphertext), "token-under-env-key")


if __name__ == "__main__":
    unittest.main()
