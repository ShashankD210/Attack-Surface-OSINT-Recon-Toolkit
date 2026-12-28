import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import postgres_encrypted_backup as encrypted


class EncryptedBackupTests(unittest.TestCase):
    def _identity(self, root):
        identity = root / "identity.txt"
        identity.write_text("AGE-SECRET-KEY-1TEST")
        identity.chmod(0o600)
        return identity

    def test_backup_encrypts_and_removes_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            output = root / "db.dump.age"

            def fake_run(command, **kwargs):
                if command[0] == "pg_dump":
                    Path(command[command.index("--file") + 1]).write_bytes(b"plain-db-dump")
                elif command[0] == "age" and "--encrypt" in command:
                    Path(command[command.index("--output") + 1]).write_bytes(b"ciphertext")
                return None

            with patch.object(encrypted.subprocess, "run", side_effect=fake_run):
                encrypted.backup("postgresql://u:p@localhost/ast", output, recipient="age1test")
            self.assertEqual(output.read_bytes(), b"ciphertext")
            sidecar = output.with_name(output.name + ".sha256")
            self.assertEqual(sidecar.read_text(), hashlib.sha256(b"ciphertext").hexdigest() + "  db.dump.age\n")
            self.assertEqual(sorted(root.iterdir()), sorted([output, sidecar]))

    def test_backup_does_not_overwrite_existing_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            output = root / "db.dump.age"
            output.write_bytes(b"existing")
            with patch.object(encrypted.subprocess, "run") as run:
                with self.assertRaises(FileExistsError):
                    encrypted.backup("postgresql://u:p@localhost/ast", output, recipient="age1test")
            run.assert_not_called()
            self.assertEqual(output.read_bytes(), b"existing")

    def test_failed_sidecar_publication_removes_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            output = root / "db.dump.age"

            def fake_run(command, **kwargs):
                if command[0] == "pg_dump":
                    Path(command[command.index("--file") + 1]).write_bytes(b"plain")
                elif command[0] == "age":
                    Path(command[command.index("--output") + 1]).write_bytes(b"cipher")
                return None

            real_link = os.link
            calls = 0

            def fail_second_link(source, destination):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("simulated sidecar publication failure")
                return real_link(source, destination)

            with patch.object(encrypted.subprocess, "run", side_effect=fake_run):
                with patch.object(encrypted.os, "link", side_effect=fail_second_link):
                    with self.assertRaisesRegex(OSError, "sidecar"):
                        encrypted.backup("postgresql://u:p@localhost/ast", output, recipient="age1test")
            self.assertFalse(output.exists())
            self.assertFalse(output.with_name(output.name + ".sha256").exists())

    def test_verify_checks_ciphertext_checksum_before_decryption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            archive = root / "db.dump.age"
            archive.write_bytes(b"changed")
            archive.with_name(archive.name + ".sha256").write_text("0" * 64 + "  db.dump.age\n")
            identity = self._identity(root)
            with patch.object(encrypted.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    encrypted.verify(archive, identity_file=identity)
            run.assert_not_called()

    def test_verify_rejects_malformed_or_mismatched_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            archive = root / "db.dump.age"
            archive.write_bytes(b"ciphertext")
            identity = self._identity(root)
            sidecar = archive.with_name(archive.name + ".sha256")
            sidecar.write_text("not-a-digest  another.dump.age\n")
            with patch.object(encrypted.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "sidecar"):
                    encrypted.verify(archive, identity_file=identity)
            run.assert_not_called()

    def test_identity_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_identity = self._identity(root)
            link = root / "identity-link"
            link.symlink_to(real_identity)
            with self.assertRaisesRegex(PermissionError, "symbolic link"):
                encrypted._identity_file(link)

    def test_verify_decrypts_and_checks_postgres_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o700)
            archive = root / "db.dump.age"
            archive.write_bytes(b"ciphertext")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.with_name(archive.name + ".sha256").write_text(digest + "  db.dump.age\n")
            identity = self._identity(root)

            def fake_run(command, **kwargs):
                if command[0] == "age":
                    Path(command[command.index("--output") + 1]).write_bytes(b"plain-db-dump")
                return None

            with patch.object(encrypted.subprocess, "run", side_effect=fake_run) as run:
                self.assertEqual(encrypted.verify(archive, identity_file=identity), archive.resolve())
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[1].args[0][:2], ["pg_restore", "--list"])

    def test_restore_requires_explicit_confirmation(self):
        with self.assertRaises(PermissionError):
            encrypted.restore("postgresql://u:p@localhost/ast", "/not-used",
                              identity_file="/not-used", confirm_target="ast")


if __name__ == "__main__":
    unittest.main()
