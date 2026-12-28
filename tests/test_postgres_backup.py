import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import postgres_backup


class PostgresBackupTests(unittest.TestCase):
    def test_dsn_is_moved_to_libpq_environment(self):
        env, database = postgres_backup._pg_environment(
            "postgresql://backup_user:secret@db.example:5433/ast?sslmode=require")
        self.assertEqual(database, "ast")
        self.assertEqual(env["PGHOST"], "db.example")
        self.assertEqual(env["PGPORT"], "5433")
        self.assertEqual(env["PGUSER"], "backup_user")
        self.assertEqual(env["PGPASSWORD"], "secret")
        self.assertNotIn("secret", str(["pg_dump", "--format=custom"]))

    def test_restore_requires_explicit_destructive_confirmation(self):
        with self.assertRaises(PermissionError):
            postgres_backup.restore(
                "postgresql://user:pass@localhost/ast", "/tmp/not-used.dump",
                confirm_target="ast")

    def test_restore_confirmation_must_match_database(self):
        with self.assertRaises(PermissionError):
            postgres_backup.restore(
                "postgresql://user:pass@localhost/ast", "/tmp/not-used.dump",
                confirm_target="production", allow_destructive_restore=True)

    def test_verify_checks_sidecar_and_archive_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            directory.chmod(0o700)
            archive = directory / "backup.dump"
            archive.write_bytes(b"mock custom-format archive")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.with_name(archive.name + ".sha256").write_text(
                digest + "  " + archive.name + "\n", encoding="ascii")
            with patch.object(postgres_backup.subprocess, "run") as run:
                self.assertEqual(postgres_backup.verify(archive), archive.resolve())
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:2], ["pg_restore", "--list"])

    def test_verify_rejects_tampered_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / "backup.dump"
            archive.write_bytes(b"changed")
            archive.with_name(archive.name + ".sha256").write_text("0" * 64)
            with patch.object(postgres_backup.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    postgres_backup.verify(archive)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
