import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import skipUnless

from werkzeug.security import generate_password_hash
from scripts.platform_services import init_db, create_user, sync_work_items, audit
from scripts.auth_security import init_auth_schema
from scripts.platform_core import ScanHistory
from scripts.ticket_integrations import _ensure_links
from scripts.sqlite_migration import export_snapshot, import_snapshot, load_verified_snapshot
from scripts.postgres_store import connect, migrate

DSN = os.environ.get("AST_DATABASE_URL", "")


class SQLiteSnapshotTests(unittest.TestCase):
    def _source(self, directory):
        platform = Path(directory) / "platform.sqlite3"
        scans = Path(directory) / "scan-history.sqlite3"
        init_db(platform)
        init_auth_schema(platform)
        create_user("migrate-user", "very-long-migration-password-123", generate_password_hash,
                    "analyst", platform, email="migrate@example.invalid")
        sync_work_items({"target": "example.com", "assets": [{
            "type": "hostname", "value": "api.example.com", "risk_score": 80,
            "confidence": .9, "assessment": "high_review"
        }]}, platform)
        audit("migrate-user", "fixture", "test", "1", {"fixture": True}, platform)
        _ensure_links(platform)
        history = ScanHistory(scans)
        history.start("scan-fixture", "example.com", "passive", directory)
        history.finish("scan-fixture", "completed", 1, {"high": 1})
        return platform, scans

    def test_export_checksums_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            platform, scans = self._source(directory)
            snapshot = Path(directory) / "snapshot.json"
            result = export_snapshot(platform, scans, snapshot)
            self.assertEqual(result["tables"]["users"]["rows"], 1)
            self.assertEqual(result["tables"]["work_items"]["rows"], 1)
            self.assertEqual(import_snapshot(snapshot)["mode"], "dry-run")
            payload = json.loads(snapshot.read_text())
            payload["tables"]["users"][0]["username"] = "tampered"
            snapshot.write_text(json.dumps(payload))
            with self.assertRaises(ValueError):
                load_verified_snapshot(snapshot)

    @skipUnless(DSN.startswith(("postgresql://", "postgres://")),
                "PostgreSQL migration target not configured")
    def test_apply_snapshot_to_fresh_postgres(self):
        with tempfile.TemporaryDirectory() as directory:
            platform, scans = self._source(directory)
            snapshot = Path(directory) / "snapshot.json"
            export_snapshot(platform, scans, snapshot)
            migrate(DSN)
            result = import_snapshot(snapshot, DSN, apply=True)
            self.assertEqual(result["mode"], "applied")
            with connect(DSN) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"], 1)
                self.assertEqual(db.execute("SELECT COUNT(*) AS n FROM work_items").fetchone()["n"], 1)
                self.assertEqual(db.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"], 1)
                self.assertEqual(db.execute("SELECT COUNT(*) AS n FROM organization_memberships").fetchone()["n"], 1)


if __name__ == "__main__":
    unittest.main()
