import json
import tempfile
import unittest
from pathlib import Path

from scripts.platform_core import ScanHistory, assess_asset, enrich_inventory, export_defectdojo


class InventoryQualityTests(unittest.TestCase):
    def test_deduplicates_and_preserves_provenance(self):
        inventory = {"assets": [
            {"type": "hostname", "value": "WWW.Example.com.", "source": "crtsh", "detail": {}},
            {"type": "hostname", "value": "www.example.com", "source": "dns", "detail": {}},
        ]}
        result = enrich_inventory(inventory)
        self.assertEqual(result["asset_count"], 1)
        self.assertEqual(result["assets"][0]["sources"], ["crtsh", "dns"])

    def test_candidate_is_not_confirmed(self):
        result = assess_asset({"type": "takeover_candidate", "source": "subdomain_takeover", "detail": {}})
        self.assertFalse(result["confirmed_vulnerability"])
        self.assertLess(result["confidence"], 0.6)

    def test_empty_inventory_is_supported(self):
        result = enrich_inventory({"assets": []})
        self.assertEqual(result["asset_count"], 0)
        self.assertEqual(result["risk_summary"]["confirmed_vulnerabilities"], 0)


class HistoryTests(unittest.TestCase):
    def test_scan_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            history = ScanHistory(Path(directory) / "history.sqlite3")
            history.start("scan-1", "example.com", "passive", directory)
            history.finish("scan-1", "completed", 3, {"informational": 3})
            rows = history.list_scans()
            self.assertEqual(rows[0]["status"], "completed")
            self.assertEqual(rows[0]["asset_count"], 3)

    def test_defectdojo_export_is_local_and_stable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.json"
            count = export_defectdojo({"assets": [{
                "type": "cloud_bucket", "value": "https://storage.example/bucket",
                "risk_score": 75, "risk_reasons": ["verify access"],
                "sources": ["cloud_bucket_enum"]
            }]}, path)
            self.assertEqual(count, 1)
            payload = json.loads(path.read_text())
            self.assertFalse(payload[0]["verified"])


if __name__ == "__main__":
    unittest.main()
