import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_store import connect, migrate, tenant_connection, authorize_target, add_member

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")

@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresTenantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def test_membership_rls_and_authorized_targets(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            user = db.execute("""INSERT INTO users(username,password_hash,role)
                VALUES(%s,%s,'analyst') RETURNING id""", ("tenant-user-" + suffix, "hash")).fetchone()["id"]
            a = db.execute("INSERT INTO organizations(slug,display_name) VALUES(%s,'Tenant A') RETURNING id",
                           ("tenant-a-" + suffix,)).fetchone()["id"]
            b = db.execute("INSERT INTO organizations(slug,display_name) VALUES(%s,'Tenant B') RETURNING id",
                           ("tenant-b-" + suffix,)).fetchone()["id"]
            add_member(db, a, user, "analyst")
            db.execute("""INSERT INTO authorized_targets(organization_id,target,normalized_target,approved_by)
                VALUES(%s,'a.example','a.example',%s)""", (a, user))
            for org, key, target in ((a, "a-" + suffix, "a.example"),
                                     (b, "b-" + suffix, "b.example")):
                db.execute("""INSERT INTO work_items(organization_id,asset_key,target,asset_type,asset_value,
                    risk_score,confidence,assessment,first_seen,last_seen,updated_at)
                    VALUES(%s,%s,%s,'hostname',%s,50,.9,'review',now(),now(),now())""",
                    (org, key, target, target))

        with tenant_connection(user, a, APP_DSN) as (db, _):
            rows = db.execute("SELECT target FROM work_items ORDER BY target").fetchall()
            self.assertEqual([r["target"] for r in rows], ["a.example"])
            self.assertIsNotNone(authorize_target(db, a, "a.example"))
            with self.assertRaises(PermissionError):
                authorize_target(db, a, "b.example")
            with self.assertRaises(PermissionError):
                from scripts.postgres_store import require_membership
                require_membership(db, user, b)
            with self.assertRaises(Exception):
                db.execute("""INSERT INTO work_items(organization_id,asset_key,target,asset_type,asset_value,
                    risk_score,confidence,assessment,first_seen,last_seen,updated_at)
                    VALUES(%s,%s,'b.example','hostname','b.example',50,.9,'review',now(),now(),now())""",
                    (b, "blocked-" + suffix))


    def test_org_admin_can_manage_only_own_tenant_memberships(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            admin = db.execute("""INSERT INTO users(username,password_hash,role)
                VALUES(%s,%s,'admin') RETURNING id""", ("tenant-admin-" + suffix, "hash")).fetchone()["id"]
            member = db.execute("""INSERT INTO users(username,password_hash,role)
                VALUES(%s,%s,'viewer') RETURNING id""", ("tenant-member-" + suffix, "hash")).fetchone()["id"]
            org_a = db.execute("INSERT INTO organizations(slug,display_name) VALUES(%s,'Admin A') RETURNING id",
                               ("admin-a-" + suffix,)).fetchone()["id"]
            org_b = db.execute("INSERT INTO organizations(slug,display_name) VALUES(%s,'Admin B') RETURNING id",
                               ("admin-b-" + suffix,)).fetchone()["id"]
            add_member(db, org_a, admin, "admin")
            add_member(db, org_a, member, "viewer")
            add_member(db, org_b, member, "analyst")

        with tenant_connection(admin, org_a, APP_DSN) as (db, _):
            rows = db.execute(
                "SELECT user_id,role FROM organization_memberships WHERE organization_id=%s",
                (str(org_a),)).fetchall()
            self.assertEqual({int(row["user_id"]) for row in rows}, {int(admin), int(member)})
            db.execute(
                "UPDATE organization_memberships SET role='analyst' WHERE organization_id=%s AND user_id=%s",
                (str(org_a), int(member)))
            self.assertEqual(db.execute(
                "SELECT role FROM organization_memberships WHERE organization_id=%s AND user_id=%s",
                (str(org_a), int(member))).fetchone()["role"], "analyst")
            # RLS must not reveal the same user's membership in another tenant.
            self.assertEqual(db.execute(
                "SELECT count(*) AS n FROM organization_memberships WHERE organization_id=%s",
                (str(org_b),)).fetchone()["n"], 0)

if __name__ == "__main__":
    unittest.main()
