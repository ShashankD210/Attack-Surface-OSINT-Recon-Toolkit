"""Tests for immutable encrypted offsite backup transfer."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import postgres_offsite_backup as offsite


class OffsiteBackupTests(unittest.TestCase):
    def test_rejects_local_or_traversing_destination(self):
        for value in ("/tmp/backups", "../bucket/path", "remote:bucket/../escape", "https://host/path"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                offsite._destination(value)

    def test_rejects_plaintext_backup(self):
        with self.assertRaises(ValueError):
            offsite.upload("backup.dump", "remote:bucket", identity_file="/not-used")

    def test_uploads_only_encrypted_archive_and_sidecar_then_verifies_remote(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "staging.dump.age"
            sidecar = Path(str(archive) + ".sha256")
            archive.write_bytes(b"ciphertext")
            sidecar.write_text("0" * 64 + "  staging.dump.age\n", encoding="ascii")
            with patch.object(offsite, "verify") as verify, \
                 patch.object(offsite, "_run_rclone") as rclone, \
                 patch.object(offsite, "verify_remote",
                              return_value={"status": "verified"}) as remote_verify:
                result = offsite.upload(archive, "vault:ast/backups", identity_file="/identity")
            verify.assert_called_once_with(archive, identity_file="/identity")
            self.assertEqual(rclone.call_count, 2)
            self.assertEqual(rclone.call_args_list[0].args[0:2], ("copyto", "--immutable"))
            self.assertEqual(rclone.call_args_list[1].args[0:2], ("copyto", "--immutable"))
            remote_verify.assert_called_once_with("staging.dump.age", "vault:ast/backups",
                                                  identity_file="/identity")
            self.assertEqual(result["status"], "verified")


if __name__ == "__main__":
    unittest.main()
