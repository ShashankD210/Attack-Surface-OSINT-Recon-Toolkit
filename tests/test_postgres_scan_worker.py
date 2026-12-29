"""PostgreSQL service-principal scan worker integration tests."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_scan_worker import (
    finish_service_scan, list_service_scans, start_service_scan, sync_service_scan_work_items, save_service_scan_inventory,
)
from scripts.postgres_service_identity import create_service_principal, revoke_service_principal, authenticate_service_principal
from scripts.postgres_services import list_work_items, update_work_item
from scripts.postgres_store import add_member, connect, migrate
from scripts.postgres_inventory import list_inventory_snapshots

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresScanWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            owner = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("scan-worker-owner-" + suffix,),
            ).fetchone()["id"]
            self.org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Worker tenant') RETURNING id",
                ("scan-worker-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org, owner, "admin")
            db.execute(
                """INSERT INTO authorized_targets
                   (organization_id,target,normalized_target,approved_by)
                   VALUES(%s,'worker-allowed.example','worker-allowed.example',%s)""",
                (self.org, owner),
            )
        self.principal = create_service_principal(
            "scan-worker-" + suffix, str(self.org), MIGRATOR_DSN
        )

    def tearDown(self):
        if getattr(self, "principal", None):
            revoke_service_principal(self.principal["id"], MIGRATOR_DSN)

    def test_worker_derives_tenant_and_enforces_authorized_target(self):
        with self.assertRaises(PermissionError):
            start_service_scan(
                self.principal["token"], "not-approved.example", dsn=APP_DSN
            )
        scan_id = start_service_scan(
            self.principal["token"], "worker-allowed.example", dsn=APP_DSN
        )
        rows = list_service_scans(self.principal["token"], dsn=APP_DSN)
        self.assertIn(scan_id, [row["scan_id"] for row in rows])
        self.assertEqual(
            finish_service_scan(
                self.principal["token"], scan_id, status="completed",
                asset_count=2, risk_summary={"low": 2}, dsn=APP_DSN,
            ),
            scan_id,
        )



    def test_worker_persists_inventory_snapshot_for_its_running_scan(self):
        token = self.principal["token"]
        scan_id = start_service_scan(
            token, "worker-allowed.example", dsn=APP_DSN
        )
        inventory = {
            "target": "worker-allowed.example",
            "assets": [{"type": "hostname", "value": "www.worker-allowed.example"}],
        }
        saved = save_service_scan_inventory(
            token, scan_id, inventory, dsn=APP_DSN
        )
        self.assertEqual(saved["asset_count"], 1)
        snapshots = list_inventory_snapshots(
            self.principal["user_id"], self.org, target="worker-allowed.example",
            dsn=APP_DSN,
        )
        self.assertIn(scan_id, [row["scan_id"] for row in snapshots])

    def test_worker_cannot_persist_snapshot_for_non_running_scan(self):
        with self.assertRaises(LookupError):
            save_service_scan_inventory(
                self.principal["token"], "missing-scan-id",
                {"assets": []}, dsn=APP_DSN,
            )

    def test_worker_syncs_risk_items_idempotently_with_tenant_scope(self):
        token = self.principal["token"]
        scan_id = start_service_scan(
            token, "worker-allowed.example", dsn=APP_DSN
        )
        inventory = {
            "target": "untrusted-target.example",
            "assets": [
                {"type": "hostname", "value": "admin.worker-allowed.example",
                 "risk_score": 75, "confidence": 0.9, "assessment": "high_review"},
                {"type": "hostname", "value": "low.worker-allowed.example",
                 "risk_score": 20, "confidence": 0.9},
            ],
        }
        self.assertEqual(
            sync_service_scan_work_items(token, scan_id, inventory, dsn=APP_DSN),
            {"created": 1, "refreshed": 0},
        )
        identity = authenticate_service_principal(token, APP_DSN)
        items = list_work_items(
            identity["user_id"], self.org,
            session_epoch=identity["session_epoch"], dsn=APP_DSN,
        )
        update_work_item(
            identity["user_id"], self.org, items[0]["id"],
            session_epoch=identity["session_epoch"], status="in_progress",
            dsn=APP_DSN,
        )
        self.assertEqual(
            sync_service_scan_work_items(token, scan_id, inventory, dsn=APP_DSN),
            {"created": 0, "refreshed": 1},
        )
        refreshed = list_work_items(
            identity["user_id"], self.org,
            session_epoch=identity["session_epoch"], dsn=APP_DSN,
        )
        self.assertEqual(refreshed[0]["status"], "in_progress")

    def test_worker_rejects_invalid_work_item_values(self):
        scan_id = start_service_scan(
            self.principal["token"], "worker-allowed.example", dsn=APP_DSN
        )
        with self.assertRaises(ValueError):
            sync_service_scan_work_items(
                self.principal["token"], scan_id,
                {"assets": [{"type": "hostname", "value": "bad.example",
                             "risk_score": 75, "confidence": float("nan")}]},
                dsn=APP_DSN,
            )

    def test_invalid_and_revoked_tokens_cannot_start_or_finish(self):
        with self.assertRaises(PermissionError):
            start_service_scan("x" * 48, "worker-allowed.example", dsn=APP_DSN)
        token = self.principal["token"]
        scan_id = start_service_scan(
            token, "worker-allowed.example", dsn=APP_DSN
        )
        revoke_service_principal(self.principal["id"], MIGRATOR_DSN)
        self.principal = None
        with self.assertRaises(PermissionError):
            finish_service_scan(token, scan_id, status="completed", dsn=APP_DSN)

    def test_cross_tenant_scan_id_cannot_be_finished(self):
        scan_id = start_service_scan(
            self.principal["token"], "worker-allowed.example", dsn=APP_DSN
        )
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            other_owner = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("other-worker-owner-" + suffix,),
            ).fetchone()["id"]
            other_org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Other worker tenant') RETURNING id",
                ("other-worker-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, other_org, other_owner, "admin")
        other = create_service_principal("other-" + suffix, str(other_org), MIGRATOR_DSN)
        try:
            with self.assertRaises(LookupError):
                finish_service_scan(
                    other["token"], scan_id, status="completed", dsn=APP_DSN
                )
            with self.assertRaises(LookupError):
                save_service_scan_inventory(
                    other["token"], scan_id, {"assets": []}, dsn=APP_DSN
                )
            with self.assertRaises(LookupError):
                sync_service_scan_work_items(
                    other["token"], scan_id, {"assets": []}, dsn=APP_DSN
                )
        finally:
            revoke_service_principal(other["id"], MIGRATOR_DSN)


if __name__ == "__main__":
    unittest.main()
