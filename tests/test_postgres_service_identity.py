import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_service_identity import (
    authenticate_service_principal, create_service_principal,
    revoke_service_principal,
)
from scripts.postgres_store import connect, migrate

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresServiceIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def test_service_principal_is_tenant_bound_and_revocable(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            user = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("principal-owner-" + suffix,)).fetchone()["id"]
            org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Principal tenant') RETURNING id",
                ("principal-org-" + suffix,)).fetchone()["id"]
            db.execute(
                "INSERT INTO organization_memberships(organization_id,user_id,role) VALUES(%s,%s,'admin')",
                (org, user))
        created = create_service_principal("scheduler-" + suffix, str(org), MIGRATOR_DSN)
        try:
            identity = authenticate_service_principal(created["token"], APP_DSN)
            self.assertIsNotNone(identity)
            self.assertEqual(int(identity["user_id"]), created["user_id"])
            self.assertEqual(str(identity["organization_id"]), str(org))
            self.assertIsNone(authenticate_service_principal("x" * 43, APP_DSN))
            with connect(MIGRATOR_DSN) as db:
                db.execute(
                    "UPDATE organization_memberships SET active=FALSE WHERE organization_id=%s AND user_id=%s",
                    (org, created["user_id"]))
            self.assertIsNone(authenticate_service_principal(created["token"], APP_DSN))
            with connect(MIGRATOR_DSN) as db:
                db.execute(
                    "UPDATE organization_memberships SET active=TRUE WHERE organization_id=%s AND user_id=%s",
                    (org, created["user_id"]))
        finally:
            revoke_service_principal(created["id"], MIGRATOR_DSN)
        self.assertIsNone(authenticate_service_principal(created["token"], APP_DSN))


if __name__ == "__main__":
    unittest.main()
