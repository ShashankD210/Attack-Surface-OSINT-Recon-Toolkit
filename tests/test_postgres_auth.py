"""Integration tests for PostgreSQL auth/session and membership primitives."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_store import connect, migrate, add_member
from scripts import postgres_auth as auth

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            self.user_id = db.execute(
                """INSERT INTO users(username,password_hash,role,email)
                   VALUES(%s,'initial-hash','analyst',%s) RETURNING id""",
                ("auth-" + suffix, "auth-" + suffix + "@example.invalid"),
            ).fetchone()["id"]
            self.org_id = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Auth Test') RETURNING id",
                ("auth-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org_id, self.user_id, "analyst")
        self.suffix = suffix

    def test_login_throttle_lockout_and_clear(self):
        identity = "auth-test-" + self.suffix
        self.assertFalse(auth.login_is_locked(identity, dsn=APP_DSN))
        for _ in range(4):
            failures, _ = auth.record_login_failure(identity, dsn=APP_DSN)
        self.assertEqual(failures, 4)
        self.assertFalse(auth.login_is_locked(identity, dsn=APP_DSN))
        auth.record_login_failure(identity, dsn=APP_DSN)
        self.assertTrue(auth.login_is_locked(identity, dsn=APP_DSN))
        auth.clear_login_failures(identity, dsn=APP_DSN)
        self.assertFalse(auth.login_is_locked(identity, dsn=APP_DSN))

    def test_password_reset_is_single_use_and_invalidates_sessions(self):
        token = auth.issue_password_reset(self.user_id, dsn=MIGRATOR_DSN)
        self.assertTrue(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        auth.consume_password_reset(token, "new-long-password-12345",
                                    lambda value: "hashed:" + value, dsn=MIGRATOR_DSN)
        self.assertFalse(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        self.assertTrue(auth.session_is_valid(self.user_id, 1, dsn=APP_DSN))
        with self.assertRaises(ValueError):
            auth.consume_password_reset(token, "another-long-password-12345",
                                        lambda value: "hashed:" + value, dsn=MIGRATOR_DSN)

    def test_recovery_codes_are_single_use_and_mfa_secret_roundtrips(self):
        self.assertTrue(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        auth.set_mfa_secret(self.user_id, "encrypted-secret", dsn=MIGRATOR_DSN)
        self.assertFalse(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        self.assertTrue(auth.session_is_valid(self.user_id, 1, dsn=APP_DSN))
        self.assertEqual(auth.get_mfa_secret(self.user_id, dsn=APP_DSN),
                         ("encrypted-secret", True))
        auth.replace_recovery_codes(self.user_id, ["one-time-a", "one-time-b"],
                                    dsn=MIGRATOR_DSN)
        self.assertFalse(auth.session_is_valid(self.user_id, 1, dsn=APP_DSN))
        self.assertTrue(auth.session_is_valid(self.user_id, 2, dsn=APP_DSN))
        self.assertTrue(auth.consume_recovery_code(self.user_id, "one-time-a", dsn=APP_DSN))
        self.assertFalse(auth.consume_recovery_code(self.user_id, "one-time-a", dsn=APP_DSN))
        self.assertTrue(auth.consume_recovery_code(self.user_id, "one-time-b", dsn=APP_DSN))


    def test_mfa_enrollment_is_atomic_and_invalidates_sessions_once(self):
        self.assertTrue(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        auth.enroll_mfa(self.user_id, "encrypted-secret",
                        ["recovery-a", "recovery-b"], dsn=MIGRATOR_DSN)
        self.assertFalse(auth.session_is_valid(self.user_id, 0, dsn=APP_DSN))
        self.assertTrue(auth.session_is_valid(self.user_id, 1, dsn=APP_DSN))
        self.assertEqual(auth.get_mfa_secret(self.user_id, dsn=APP_DSN),
                         ("encrypted-secret", True))
        self.assertTrue(auth.consume_recovery_code(self.user_id, "recovery-a", dsn=APP_DSN))
        self.assertFalse(auth.consume_recovery_code(self.user_id, "recovery-a", dsn=APP_DSN))

    def test_mfa_enrollment_rejects_duplicate_recovery_codes(self):
        with self.assertRaises(ValueError):
            auth.enroll_mfa(self.user_id, "encrypted-secret",
                            ["same-code", "same-code"], dsn=MIGRATOR_DSN)
        self.assertEqual(auth.get_mfa_secret(self.user_id, dsn=APP_DSN), (None, False))

    def test_only_active_user_memberships_are_returned(self):
        orgs = auth.list_user_organizations(self.user_id, dsn=APP_DSN)
        self.assertEqual([item["id"] for item in orgs], [self.org_id])
        with connect(MIGRATOR_DSN) as db:
            db.execute(
                "UPDATE organization_memberships SET active=FALSE WHERE organization_id=%s AND user_id=%s",
                (self.org_id, self.user_id),
            )
        self.assertEqual(auth.list_user_organizations(self.user_id, dsn=APP_DSN), [])


if __name__ == "__main__":
    unittest.main()
