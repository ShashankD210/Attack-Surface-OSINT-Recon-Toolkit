import os
import tempfile
import unittest
from pathlib import Path

from scripts.check_runtime_secrets import ROLE_SECRETS, validate_credentials


class RuntimeSecretPreflightTests(unittest.TestCase):
    def make_directory(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        for name in ROLE_SECRETS["scheduler"]:
            path = root / name
            path.write_text("placeholder\n", encoding="utf-8")
            path.chmod(0o600)
        return root

    def test_accepts_private_scheduler_credentials(self):
        root = self.make_directory()
        self.assertEqual(validate_credentials(root, "scheduler"), [])

    def test_rejects_relative_directory(self):
        self.assertIn("AST_CREDENTIALS_DIR must be an absolute path",
                      validate_credentials("relative/path", "scheduler"))

    def test_rejects_group_or_world_readable_secret(self):
        root = self.make_directory()
        (root / "AST_SCHEDULER_TOKEN").chmod(0o640)
        self.assertTrue(any("group/world permissions" in item
                            for item in validate_credentials(root, "scheduler")))

    def test_rejects_symlinked_secret(self):
        root = self.make_directory()
        target = root / "target"
        target.write_text("not-a-secret", encoding="utf-8")
        target.chmod(0o600)
        secret = root / "AST_SCHEDULER_TOKEN"
        secret.unlink()
        secret.symlink_to(target)
        self.assertTrue(any("non-symlink" in item
                            for item in validate_credentials(root, "scheduler")))

    def test_reports_missing_names_without_secret_values(self):
        root = self.make_directory()
        (root / "AST_DATABASE_URL").unlink()
        errors = validate_credentials(root, "scheduler")
        self.assertEqual(errors, ["missing credential file: AST_DATABASE_URL"])
        self.assertNotIn("placeholder", " ".join(errors))

    def test_rejects_group_writable_directory(self):
        root = self.make_directory()
        root.chmod(0o770)
        self.assertIn("credential directory must not be group/world writable",
                      validate_credentials(root, "scheduler"))

    def test_rejects_nul_byte(self):
        root = self.make_directory()
        (root / "AST_DATABASE_URL").write_bytes(b"postgres://bad\x00value")
        (root / "AST_DATABASE_URL").chmod(0o600)
        self.assertTrue(any("NUL bytes" in item
                            for item in validate_credentials(root, "scheduler")))

    def test_rejects_unknown_role(self):
        with self.assertRaises(ValueError):
            validate_credentials(self.make_directory(), "unknown")


if __name__ == "__main__":
    unittest.main()
