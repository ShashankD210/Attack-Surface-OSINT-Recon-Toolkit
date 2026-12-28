"""PostgreSQL runtime service tests; executed with a restricted RLS app role."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_store import connect, migrate, add_member
from scripts.postgres_services import (list_work_items, update_work_item, start_scan, list_scans, finish_scan)

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresRuntimeServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        self.user = None
        with connect(MIGRATOR_DSN) as db:
            self.user = db.execute(
                """INSERT INTO users(username,password_hash,role)
                   VALUES(%s,'hash','analyst') RETURNING id""",
                ("runtime-" + suffix,),
            ).fetchone()["id"]
            self.org_a = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Runtime A') RETURNING id",
                ("runtime-a-" + suffix,),
            ).fetchone()["id"]
            self.org_b = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Runtime B') RETURNING id",
                ("runtime-b-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org_a, self.user, "analyst")
            db.execute(
                """INSERT INTO authorized_targets
                   (organization_id,target,normalized_target,approved_by)
                   VALUES(%s,'allowed.example','allowed.example',%s)""",
                (self.org_a, self.user),
            )
            self.item_a = db.execute(
                """INSERT INTO work_items
                   (organization_id,asset_key,target,asset_type,asset_value,risk_score,
                    confidence,assessment,first_seen,last_seen,updated_at)
                   VALUES(%s,%s,'allowed.example','hostname','allowed.example',70,
                          .9,'review',now(),now(),now()) RETURNING id""",
                (self.org_a, "asset-a-" + suffix),
            ).fetchone()["id"]
            self.item_b = db.execute(
                """INSERT INTO work_items
                   (organization_id,asset_key,target,asset_type,asset_value,risk_score,
                    confidence,assessment,first_seen,last_seen,updated_at)
                   VALUES(%s,%s,'other.example','hostname','other.example',80,
                          .9,'review',now(),now(),now()) RETURNING id""",
                (self.org_b, "asset-b-" + suffix),
            ).fetchone()["id"]

    def test_work_items_are_scoped_and_mutations_audited(self):
        rows = list_work_items(self.user, self.org_a, session_epoch=0, session_epoch=0, dsn=APP_DSN)
        self.assertEqual([row["target"] for row in rows], ["allowed.example"])
        changed = update_work_item(
            self.user, self.org_a, self.item_a, status="in_progress",
            note="triaged", session_epoch=0, dsn=APP_DSN,
        )
        self.assertEqual(changed["status"], "in_progress")
        with connect(MIGRATOR_DSN) as db:
            event = db.execute(
                """SELECT action,details FROM audit_events
                   WHERE organization_id=%s AND object_id=%s ORDER BY id DESC LIMIT 1""",
                (self.org_a, str(self.item_a)),
            ).fetchone()
            self.assertEqual(event["action"], "update")
            self.assertIn("triaged", changed["notes"])

    def test_work_item_assignment_can_be_explicitly_cleared(self):
        assigned = update_work_item(
            self.user, self.org_a, self.item_a,
            assigned_to="  analyst@example.com  ", session_epoch=0, dsn=APP_DSN,
        )
        self.assertEqual(assigned["assigned_to"], "analyst@example.com")
        cleared = update_work_item(
            self.user, self.org_a, self.item_a, assigned_to="   ", session_epoch=0, dsn=APP_DSN,
        )
        self.assertIsNone(cleared["assigned_to"])
        unchanged = update_work_item(
            self.user, self.org_a, self.item_a, status="in_progress", session_epoch=0, dsn=APP_DSN,
        )
        self.assertIsNone(unchanged["assigned_to"])

    def test_foreign_tenant_item_is_not_visible_or_mutable(self):
        with self.assertRaises(LookupError):
            update_work_item(self.user, self.org_a, self.item_b,
                             status="resolved", session_epoch=0, dsn=APP_DSN)
        with self.assertRaises(PermissionError):
            list_work_items(self.user, self.org_b, session_epoch=0, dsn=APP_DSN)

    def test_scan_lifecycle_is_terminal_once_and_tenant_scoped(self):
        scan_id = start_scan(self.user, self.org_a, "allowed.example",
                             "passive", session_epoch=0, dsn=APP_DSN)
        finished = finish_scan(
            self.user, self.org_a, scan_id, status="completed",
            asset_count=3, risk_summary={"high": 1}, session_epoch=0, dsn=APP_DSN,
        )
        self.assertEqual(finished, scan_id)
        rows = list_scans(self.user, self.org_a, session_epoch=0, dsn=APP_DSN)
        scan = next(row for row in rows if row["scan_id"] == scan_id)
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["asset_count"], 3)
        with self.assertRaises(LookupError):
            finish_scan(self.user, self.org_a, scan_id, status="failed", session_epoch=0, dsn=APP_DSN)
        with self.assertRaises(PermissionError):
            finish_scan(self.user, self.org_b, scan_id, status="failed", session_epoch=0, dsn=APP_DSN)

    def test_viewer_can_read_but_cannot_mutate_or_start_scans(self):
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                """UPDATE organization_memberships SET role='viewer'
                   WHERE organization_id=%s AND user_id=%s""",
                (self.org_a, self.user),
            )
        rows = list_work_items(self.user, self.org_a, session_epoch=0, dsn=APP_DSN)
        self.assertTrue(any(row["id"] == self.item_a for row in rows))
        with self.assertRaises(PermissionError):
            update_work_item(
                self.user, self.org_a, self.item_a, status="resolved", session_epoch=0, dsn=APP_DSN,
            )
        with self.assertRaises(PermissionError):
            start_scan(
                self.user, self.org_a, "allowed.example", "passive", session_epoch=0, dsn=APP_DSN,
            )

    def test_admin_can_mutate_tenant_work_items(self):
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                """UPDATE organization_memberships SET role='admin'
                   WHERE organization_id=%s AND user_id=%s""",
                (self.org_a, self.user),
            )
        changed = update_work_item(
            self.user, self.org_a, self.item_a, status="in_progress", session_epoch=0, dsn=APP_DSN,
        )
        self.assertEqual(changed["status"], "in_progress")

    def test_scan_requires_tenant_target_grant(self):
        with self.assertRaises(PermissionError):
            start_scan(self.user, self.org_a, "not-approved.example",
                       "passive", session_epoch=0, dsn=APP_DSN)
        scan_id = start_scan(self.user, self.org_a, "allowed.example",
                             "passive", session_epoch=0, dsn=APP_DSN)
        scans = list_scans(self.user, self.org_a, session_epoch=0, dsn=APP_DSN)
        self.assertIn(scan_id, [row["scan_id"] for row in scans])


if __name__ == "__main__":
    unittest.main()
