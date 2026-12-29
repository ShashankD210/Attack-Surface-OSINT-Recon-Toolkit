"""Unit tests for the PostgreSQL scan queue executor."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.postgres_scan_queue_worker import execute_claimed_job


class QueueExecutorTests(unittest.TestCase):
    def setUp(self):
        self.job = {
            "id": "job-123", "lease_token": "lease-abc", "attempts": 1,
            "target": "allowed.example", "mode": "passive",
        }

    @patch("scripts.postgres_scan_queue_worker.finish_scan_job")
    @patch("scripts.postgres_scan_queue_worker.finish_service_scan")
    @patch("scripts.postgres_scan_queue_worker.sync_service_scan_work_items")
    @patch("scripts.postgres_scan_queue_worker.save_service_scan_inventory")
    @patch("scripts.postgres_scan_queue_worker.start_service_scan", return_value="scan-123")
    @patch("scripts.postgres_scan_queue_worker.heartbeat_scan_job")
    def test_success_persists_results_and_finishes_job(
        self, heartbeat, start_scan, save_inventory, sync_items, finish_scan, finish_job
    ):
        with tempfile.TemporaryDirectory() as root, patch.dict(
            os.environ,
            {
                "AST_DATABASE_URL": "postgresql://secret",
                "AST_SCAN_WORKER_TOKEN": "worker-secret",
                "AST_CREDENTIALS_DIR": "/run/secrets",
            },
            clear=False,
        ):
            def fake_popen(command, **kwargs):
                self.assertNotIn("AST_DATABASE_URL", kwargs["env"])
                self.assertNotIn("AST_SCAN_WORKER_TOKEN", kwargs["env"])
                self.assertNotIn("AST_CREDENTIALS_DIR", kwargs["env"])
                out = Path(command[command.index("--out") + 1])
                generated = out / "generated-scan" / "reports"
                generated.mkdir(parents=True)
                (generated / "inventory.json").write_text(
                    '{"target":"allowed.example","assets":[],"asset_count":0,"risk_summary":{}}',
                    encoding="utf-8",
                )
                process = Mock()
                process.poll.return_value = 0
                process.returncode = 0
                process.communicate.return_value = ("Pipeline completed", None)
                return process
            save_inventory.return_value = {"id": "snapshot-1", "asset_count": 0}
            sync_items.return_value = {"created": 0, "refreshed": 0}
            finish_job.return_value = "completed"
            result = execute_claimed_job(
                "token", self.job, output_root=root, popen=fake_popen,
                clock=Mock(side_effect=[10, 10, 10]), sleeper=lambda _: None,
            )
        self.assertEqual(result, "completed")
        start_scan.assert_called_once()
        save_inventory.assert_called_once()
        sync_items.assert_called_once()
        finish_scan.assert_called_once()
        finish_job.assert_called_once()

    @patch("scripts.postgres_scan_queue_worker.finish_scan_job", return_value="queued")
    @patch("scripts.postgres_scan_queue_worker.finish_service_scan")
    @patch("scripts.postgres_scan_queue_worker.start_service_scan", return_value="scan-123")
    def test_pipeline_failure_marks_scan_failed_and_retries_job(
        self, start_scan, finish_scan, finish_job
    ):
        with tempfile.TemporaryDirectory() as root:
            def failing_popen(command, **kwargs):
                kwargs["stdout"].write("scanner failed\\n")
                process = Mock()
                process.poll.return_value = 1
                process.returncode = 1
                return process
            status = execute_claimed_job(
                "token", self.job, output_root=root,
                popen=failing_popen, sleeper=lambda _: None,
            )
        self.assertEqual(status, "queued")
        finish_scan.assert_called_once()
        self.assertEqual(finish_scan.call_args.kwargs["status"], "failed")
        finish_job.assert_called_once()
        self.assertIn("scanner failed", finish_job.call_args.kwargs["error"])

    def test_active_mode_is_explicitly_forwarded(self):
        with tempfile.TemporaryDirectory() as root, \
             patch("scripts.postgres_scan_queue_worker.start_service_scan", return_value="scan-1"), \
             patch("scripts.postgres_scan_queue_worker.finish_service_scan"), \
             patch("scripts.postgres_scan_queue_worker.save_service_scan_inventory",
                   return_value={"id": "s", "asset_count": 0}), \
             patch("scripts.postgres_scan_queue_worker.sync_service_scan_work_items",
                   return_value={}), \
             patch("scripts.postgres_scan_queue_worker.finish_scan_job", return_value="completed"), \
             patch("scripts.postgres_scan_queue_worker.heartbeat_scan_job"):
            def fake_popen(command, **kwargs):
                self.assertIn("--include-active", command)
                out = Path(command[command.index("--out") + 1])
                path = out / "run" / "reports"
                path.mkdir(parents=True)
                (path / "inventory.json").write_text('{"assets":[]}', encoding="utf-8")
                process = Mock()
                process.poll.return_value = 0
                process.returncode = 0
                process.communicate.return_value = ("ok", None)
                return process
            execute_claimed_job(
                "token", {**self.job, "mode": "active"}, output_root=root,
                popen=fake_popen, sleeper=lambda _: None,
            )


    @patch("scripts.postgres_scan_queue_worker._terminate")
    @patch("scripts.postgres_scan_queue_worker.finish_scan_job", side_effect=PermissionError("lease cancelled"))
    @patch("scripts.postgres_scan_queue_worker.finish_service_scan")
    @patch("scripts.postgres_scan_queue_worker.start_service_scan", return_value="scan-cancelled")
    @patch("scripts.postgres_scan_queue_worker.heartbeat_scan_job", side_effect=PermissionError("lease cancelled"))
    def test_lost_or_cancelled_lease_terminates_running_scanner(
        self, heartbeat, start_scan, finish_scan, finish_job, terminate
    ):
        process = Mock()
        process.poll.return_value = None
        with tempfile.TemporaryDirectory() as root, \\
             self.assertRaises(PermissionError):
            execute_claimed_job(
                "token", self.job, output_root=root,
                popen=lambda *args, **kwargs: process,
                lease_seconds=15, clock=Mock(side_effect=[0, 10]),
                sleeper=lambda _: None,
            )
        heartbeat.assert_called_once()
        terminate.assert_called_once_with(process)
        finish_scan.assert_called_once()
        finish_job.assert_called_once()


if __name__ == "__main__":
    unittest.main()
