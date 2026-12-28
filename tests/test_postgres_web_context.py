"""Session-bound tenant transaction tests for the staged PostgreSQL web adapter."""
import os
import unittest
import uuid
from unittest import skipUnless, TestCase
from unittest.mock import patch

from scripts.postgres_store import (
    add_member, authenticated_tenant_connection, connect, migrate,
)

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")



class AuthenticatedTenantInputValidationTests(TestCase):
    def test_malformed_or_out_of_range_claims_fail_before_database_access(self):
        invalid = [
            (True, 0), (0, 0), (-1, 0), ("not-an-id", 0), (1.5, 0),
            (1, True), (1, -1), (1, "not-an-epoch"), (1, 0.5),
        ]
        for user_id, epoch in invalid:
            with self.subTest(user_id=user_id, epoch=epoch):
                with patch("scripts.postgres_store.connect") as connect_db:
                    with self.assertRaises(PermissionError):
                        with authenticated_tenant_connection(
                            user_id, epoch, "00000000-0000-0000-0000-000000000001",
                            "postgresql://unused",
                        ):
                            self.fail("invalid claims must not enter the transaction")
                    connect_db.assert_not_called()


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class AuthenticatedTenantContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            self.user_id = db.execute(
                """INSERT INTO users(username,password_hash,role)
                   VALUES(%s,'test-hash','analyst') RETURNING id""",
                ("web-context-" + suffix,),
            ).fetchone()["id"]
            self.org_id = db.execute(
                """INSERT INTO organizations(slug,display_name)
                   VALUES(%s,'Web Context Test') RETURNING id""",
                ("web-context-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org_id, self.user_id, "analyst")

    def test_valid_session_and_membership_share_one_transaction(self):
        with authenticated_tenant_connection(
            self.user_id, 0, self.org_id, APP_DSN
        ) as (db, user, membership):
            self.assertEqual(user["id"], self.user_id)
            self.assertTrue(user["active"])
            self.assertEqual(user["session_epoch"], 0)
            self.assertEqual(membership["organization_id"], str(self.org_id))
            self.assertEqual(
                db.execute("SELECT current_setting('app.current_user_id') AS v").fetchone()["v"],
                str(self.user_id),
            )
            self.assertEqual(
                db.execute("SELECT current_setting('app.current_org_id') AS v").fetchone()["v"],
                str(self.org_id),
            )

    def test_stale_session_epoch_is_rejected(self):
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                "UPDATE users SET session_epoch=session_epoch+1 WHERE id=%s",
                (self.user_id,),
            )
        with self.assertRaisesRegex(PermissionError, "session is no longer valid"):
            with authenticated_tenant_connection(
                self.user_id, 0, self.org_id, APP_DSN
            ):
                self.fail("stale session must not enter tenant transaction")

    def test_inactive_user_is_rejected(self):
        with connect(MIGRATOR_DSN) as db:
            db.execute("UPDATE users SET active=FALSE WHERE id=%s", (self.user_id,))
        with self.assertRaises(PermissionError):
            with authenticated_tenant_connection(
                self.user_id, 0, self.org_id, APP_DSN
            ):
                self.fail("inactive user must not enter tenant transaction")

    def test_non_member_cannot_establish_tenant_context(self):
        other = str(uuid.uuid4())
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                "INSERT INTO organizations(id,slug,display_name) VALUES(%s,%s,'Other')",
                (other, "web-context-other-" + uuid.uuid4().hex[:8]),
            )
        with self.assertRaisesRegex(PermissionError, "membership required"):
            with authenticated_tenant_connection(
                self.user_id, 0, other, APP_DSN
            ):
                self.fail("non-member must not enter tenant transaction")

    def test_malformed_session_identity_fails_closed(self):
        with self.assertRaises(PermissionError):
            with authenticated_tenant_connection(
                "not-an-id", 0, self.org_id, APP_DSN
            ):
                self.fail("malformed identity must not enter tenant transaction")


if __name__ == "__main__":
    unittest.main()
