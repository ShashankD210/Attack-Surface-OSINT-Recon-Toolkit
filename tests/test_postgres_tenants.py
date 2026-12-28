import os
import unittest
from unittest import skipUnless
from scripts.postgres_store import connect, migrate, tenant_connection, authorize_target, add_member

DSN = os.environ.get("AST_TEST_DATABASE_URL", "")

@skipUnless(DSN.startswith(("postgresql://", "postgres://")), "PostgreSQL integration DSN not configured")
class PostgresTenantTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = DSN
        migrate(cls.dsn)

    def test_membership_and_rls_block_cross_tenant_reads(self):
        with connect(self.dsn) as db:
            user = db.execute("""INSERT INTO users(username,password_hash,role)
                VALUES('tenant-test-user','hash','analyst') RETURNING id""").fetchone()["id"]
            a = db.execute("INSERT INTO organizations(slug,display_name) VALUES('tenant-a-test','Tenant A') RETURNING id").fetchone()["id"]
            b = db.execute("INSERT INTO organizations(slug,display_name) VALUES('tenant-b-test','Tenant B') RETURNING id").fetchone()["id"]
            add_member(db, a, user, "analyst")
            db.execute("""INSERT INTO work_items(organization_id,asset_key,target,asset_type,asset_value,
                risk_score,confidence,assessment,first_seen,last_seen,updated_at)
                VALUES(%s,'same-key','a.example','hostname','a.example',50,.9,'review',now(),now(),now())""", (a,))
            db.execute("""INSERT INTO work_items(organization_id,asset_key,target,asset_type,asset_value,
                risk_score,confidence,assessment,first_seen,last_seen,updated_at)
                VALUES(%s,'same-key','b.example','hostname','b.example',50,.9,'review',now(),now(),now())""", (b,))
        with tenant_connection(user, a, self.dsn) as (db, _):
            rows = db.execute("SELECT target FROM work_items").fetchall()
            self.assertEqual([r["target"] for r in rows], ["a.example"])
            with self.assertRaises(PermissionError):
                authorize_target(db, a, "b.example")
            with self.assertRaises(PermissionError):
                from scripts.postgres_store import require_membership
                require_membership(db, user, b)

if __name__ == "__main__":
    unittest.main()
