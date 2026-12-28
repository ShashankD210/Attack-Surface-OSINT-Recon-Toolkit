"""PostgreSQL tenant-aware retention integration tests."""
import os
import unittest
import uuid
from datetime import datetime, timedelta, timezone

from scripts.postgres_store import connect, migrate, add_member
from scripts.postgres_retention import run_retention, set_policy

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@unittest.skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
                     MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
                     "PostgreSQL integration DSNs not configured")
class PostgresRetentionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            self.user = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','analyst') RETURNING id",
                ("retention-" + suffix,),
            ).fetchone()["id"]
            self.org_a = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Retention A') RETURNING id",
                ("retention-a-" + suffix,),
            ).fetchone()["id"]
            self.org_b = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Retention B') RETURNING id",
                ("retention-b-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org_a, self.user, "admin")
            add_member(db, self.org_b, self.user, "admin")
            self.old_scan_a = "old-a-" + suffix
            self.old_scan_b = "old-b-" + suffix
            db.execute(
                """INSERT INTO scans(scan_id,organization_id,target,started_at,status,mode)
                   VALUES(%s,%s,'a.example',now()-interval '400 days','completed','passive'),
                         (%s,%s,'b.example',now()-interval '400 days','completed','passive')""",
                (self.old_scan_a, self.org_a, self.old_scan_b, self.org_b),
            )
            self.snapshot_a = db.execute(
                """INSERT INTO inventory_snapshots
                   (organization_id,target,created_at,asset_count,content_sha256,inventory,created_by)
                   VALUES(%s,'a.example',now()-interval '120 days',0,%s,'[]'::jsonb,%s)
                   RETURNING id""",
                (self.org_a, "0" * 64, self.user),
            ).fetchone()["id"]

    def test_dry_run_and_apply_are_tenant_scoped_and_audited(self):
        preview = run_retention(self.user, self.org_a, session_epoch=0, dsn=APP_DSN)
        self.assertEqual(preview["candidate_scans"], 1)
        self.assertEqual(preview["candidate_snapshots"], 1)
        self.assertEqual(preview["deleted_scans"], 0)
        applied = run_retention(self.user, self.org_a, session_epoch=0, apply=True, dsn=APP_DSN)
        self.assertEqual(applied["deleted_scans"], 1)
        self.assertEqual(applied["deleted_snapshots"], 1)
        with connect(MIGRATOR_DSN) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM scans WHERE scan_id=%s", (self.old_scan_a,)).fetchone())
            self.assertIsNotNone(db.execute("SELECT 1 FROM scans WHERE scan_id=%s", (self.old_scan_b,)).fetchone())
            self.assertIsNotNone(db.execute(
                "SELECT 1 FROM audit_events WHERE organization_id=%s AND action='retention_applied'",
                (self.org_a,),
            ).fetchone())

    def test_legal_hold_prevents_all_deletion(self):
        set_policy(self.user, self.org_a, session_epoch=0, legal_hold=True, dsn=APP_DSN)
        result = run_retention(self.user, self.org_a, session_epoch=0, apply=True, dsn=APP_DSN)
        self.assertEqual(result["status"], "legal_hold")
        with connect(MIGRATOR_DSN) as db:
            self.assertIsNotNone(db.execute("SELECT 1 FROM scans WHERE scan_id=%s", (self.old_scan_a,)).fetchone())

    def test_viewer_cannot_change_policy_or_run_retention(self):
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                "UPDATE organization_memberships SET role='viewer' WHERE organization_id=%s AND user_id=%s",
                (self.org_a, self.user),
            )
        with self.assertRaises(PermissionError):
            set_policy(self.user, self.org_a, session_epoch=0, legal_hold=True, dsn=APP_DSN)
        with self.assertRaises(PermissionError):
            run_retention(self.user, self.org_a, session_epoch=0, dsn=APP_DSN)

    def test_cross_tenant_without_membership_is_denied(self):
        with self.assertRaises(PermissionError):
            run_retention(self.user, str(uuid.uuid4()), session_epoch=0, dsn=APP_DSN)

    def test_deletion_bounds_are_validated(self):
        with self.assertRaises(ValueError):
            run_retention(self.user, self.org_a, session_epoch=0,
                          apply=True, batch_size=5000, dsn=APP_DSN)


if __name__ == "__main__":
    unittest.main()
