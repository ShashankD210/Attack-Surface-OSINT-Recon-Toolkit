"""Safety tests for tenant worker artifact retention and legal-hold markers."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "deploy/scripts/prune_tenant_worker_artifacts.sh"


class TenantArtifactRetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name) / "tenant-queue"
        self.root = self.base / "tenant-a"
        self.root.mkdir(parents=True)
        self.env = {
            **os.environ,
            "AST_ARTIFACT_BASE": str(self.base),
            "AST_ARTIFACT_ROOT": str(self.root),
            "AST_ARTIFACT_RETENTION_DAYS": "7",
        }

    def _old_attempt(self, name):
        path = self.root / name
        path.mkdir()
        old = 20 * 24 * 60 * 60
        os.utime(path, (old, old))
        return path

    def _run(self, mode="--dry-run"):
        return subprocess.run(
            ["bash", str(SCRIPT), mode], env=self.env,
            text=True, capture_output=True, check=False,
        )

    def test_dry_run_reports_without_deleting(self):
        attempt = self._old_attempt("scan-1-attempt-1")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("would prune", result.stdout)
        self.assertTrue(attempt.exists())

    def test_tenant_legal_hold_protects_all_attempts(self):
        attempt = self._old_attempt("scan-2-attempt-1")
        (self.root / ".legal-hold").touch()
        result = self._run("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("tenant legal-hold marker present", result.stdout)
        self.assertTrue(attempt.exists())

    def test_attempt_legal_hold_protects_only_marked_attempt(self):
        held = self._old_attempt("scan-3-attempt-1")
        unheld = self._old_attempt("scan-4-attempt-1")
        (held / ".legal-hold").touch()
        old = 20 * 24 * 60 * 60
        os.utime(held, (old, old))
        result = self._run("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("attempt legal-hold marker present", result.stdout)
        self.assertTrue(held.exists())
        self.assertFalse(unheld.exists())

    def test_apply_removes_expired_unheld_attempt(self):
        attempt = self._old_attempt("scan-5-attempt-1")
        result = self._run("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(attempt.exists())

    def test_rejects_tenant_root_outside_configured_base(self):
        elsewhere = Path(self.temp.name) / "elsewhere"
        elsewhere.mkdir()
        self.env["AST_ARTIFACT_ROOT"] = str(elsewhere)
        result = self._run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tenant directory under the artifact base", result.stderr)


if __name__ == "__main__":
    unittest.main()
