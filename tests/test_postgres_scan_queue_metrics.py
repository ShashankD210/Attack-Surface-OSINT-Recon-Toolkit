"""Tests for tenant-scoped Prometheus scan queue metrics."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from scripts.postgres_scan_queue_metrics import main, render_metrics


class QueueMetricsTests(unittest.TestCase):
    @patch("scripts.postgres_scan_queue_metrics.authenticated_tenant_connection")
    @patch("scripts.postgres_scan_queue_metrics.authenticate_service_principal")
    def test_metrics_are_aggregated_and_do_not_expose_tenant_identifiers(self, identity, connection):
        identity.return_value = {
            "user_id": 7, "session_epoch": 3, "organization_id": "private-tenant-id",
        }
        db = Mock()
        db.execute.side_effect = [
            Mock(fetchall=lambda: [
                {"status": "queued", "jobs": 4},
                {"status": "leased", "jobs": 2},
                {"status": "dead", "jobs": 1},
            ]),
            Mock(fetchone=lambda: {"age": 83.5}),
            Mock(fetchone=lambda: {"jobs": 1}),
            Mock(fetchone=lambda: {"jobs": 1}),
        ]
        context = MagicMock()
        context.__enter__.return_value = (db, None, {"role": "analyst"})
        context.__exit__.return_value = False
        connection.return_value = context

        output = render_metrics("tenant-token", dsn="postgresql://test")
        self.assertIn('ast_scan_queue_jobs{status="queued"} 4', output)
        self.assertIn('ast_scan_queue_jobs{status="leased"} 2', output)
        self.assertIn("ast_scan_queue_oldest_queued_seconds 83.500", output)
        self.assertIn("ast_scan_queue_expired_leases 1", output)
        self.assertIn("ast_scan_queue_dead_jobs 1", output)
        self.assertNotIn("private-tenant-id", output)
        self.assertNotIn("tenant-token", output)

    @patch("scripts.postgres_scan_queue_metrics.render_metrics", side_effect=RuntimeError("database unavailable"))
    @patch("scripts.postgres_scan_queue_metrics.get_secret")
    def test_failed_collection_invalidates_previous_metrics_file(self, secret, render):
        secret.side_effect = lambda name, required=False: {
            "AST_SCAN_WORKER_TOKEN": "tenant-token",
            "AST_DATABASE_URL": "postgresql://test",
        }[name]
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "queue.prom"
            output.write_text('ast_scan_queue_jobs{status="queued"} 12\\n', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                result = main(["--output", str(output)])
            self.assertEqual(result, 1)
            snapshot = output.read_text(encoding="utf-8")
            self.assertIn("ast_scan_queue_metrics_exporter_success 0", snapshot)
            self.assertNotIn("ast_scan_queue_jobs", snapshot)

    @patch("scripts.postgres_scan_queue_metrics.render_metrics", return_value="ast_scan_queue_jobs 2\\n")
    @patch("scripts.postgres_scan_queue_metrics.get_secret")
    def test_successful_collection_marks_snapshot_fresh(self, secret, render):
        secret.side_effect = lambda name, required=False: {
            "AST_SCAN_WORKER_TOKEN": "tenant-token",
            "AST_DATABASE_URL": "postgresql://test",
        }[name]
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "queue.prom"
            result = main(["--output", str(output)])
            snapshot = output.read_text(encoding="utf-8")
            self.assertEqual(result, 0)
            self.assertIn("ast_scan_queue_metrics_exporter_success 1", snapshot)
            self.assertIn("ast_scan_queue_metrics_last_success_timestamp_seconds", snapshot)
            self.assertIn("ast_scan_queue_jobs 2", snapshot)

    @patch("scripts.postgres_scan_queue_metrics.authenticate_service_principal", return_value=None)
    def test_inactive_or_invalid_service_identity_is_rejected(self, identity):
        with self.assertRaises(PermissionError):
            render_metrics("invalid-token", dsn="postgresql://test")


if __name__ == "__main__":
    unittest.main()
