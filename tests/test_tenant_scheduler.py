"""Unit tests for tenant-aware scheduled scan orchestration."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import tenant_scheduler


class Completed:
    returncode = 0


class TenantSchedulerTests(unittest.TestCase):
    def test_authorized_scan_persists_inventory_and_finishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "out"
            inventory_dir = output / "org-1" / "example.com" / "reports"
            inventory_dir.mkdir(parents=True)
            (inventory_dir / "inventory.json").write_text(json.dumps({
                "assets": [{"type": "hostname", "value": "example.com"}],
                "asset_count": 1, "risk_summary": {"informational": 1},
            }))
            with patch.object(tenant_scheduler, "start_scan", return_value="scan-1") as start, \
                 patch.object(tenant_scheduler, "save_inventory_snapshot",
                              return_value={"id": 42, "asset_count": 1}) as save, \
                 patch.object(tenant_scheduler, "finish_scan") as finish:
                result = tenant_scheduler.run_scheduled_target(
                    "example.com", user_id=7, organization_id="org-1",
                    output_root=output, config_path=root / "config.toml",
                    dsn="postgresql://test", session_epoch=12,
                    runner=lambda *a, **k: Completed(),
                )
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["snapshot_id"], 42)
            start.assert_called_once()
            save.assert_called_once()
            self.assertEqual(save.call_args.kwargs["session_epoch"], 12)
            finish.assert_called_once()
            self.assertEqual(finish.call_args.kwargs["status"], "completed")

    def test_pipeline_failure_records_failed_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(tenant_scheduler, "start_scan", return_value="scan-2"), \
                 patch.object(tenant_scheduler, "finish_scan") as finish:
                with self.assertRaises(RuntimeError):
                    tenant_scheduler.run_scheduled_target(
                        "example.com", user_id=7, organization_id="org-1",
                        output_root=Path(tmp), config_path=Path(tmp) / "config.toml",
                        session_epoch=12, runner=lambda *a, **k: type("Failed", (), {"returncode": 3})(),
                    )
            self.assertEqual(finish.call_args.kwargs["status"], "failed")


if __name__ == "__main__":
    unittest.main()
