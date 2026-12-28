"""PostgreSQL integration outbox tests; run with restricted RLS app role."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_store import add_member, connect, migrate
from scripts.postgres_outbox import enqueue, enqueue_in_transaction, claim, mark_delivered, reschedule, _redact_error
from scripts.postgres_store import tenant_connection

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


class OutboxErrorRedactionTests(unittest.TestCase):
    def test_provider_error_redacts_credentials_and_normalizes_controls(self):
        raw = "POST https://user:pass123@jira.example/api failed; Authorization: Bearer abc.def-123\napi_key=secret-value password: hunter2"
        safe = _redact_error(raw)
        for secret in ("pass123", "abc.def-123", "secret-value", "hunter2"):
            self.assertNotIn(secret, safe)
        self.assertIn("[REDACTED]", safe)
        self.assertNotIn("\n", safe)
        self.assertLessEqual(len(safe), 500)


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class TenantOutboxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            self.user = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','analyst') RETURNING id",
                ("outbox-" + suffix,),
            ).fetchone()["id"]
            self.org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Outbox test') RETURNING id",
                ("outbox-" + suffix,),
            ).fetchone()["id"]
            self.other_org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Other outbox') RETURNING id",
                ("outbox-other-" + suffix,),
            ).fetchone()["id"]
            add_member(db, self.org, self.user, "analyst")

    def test_enqueue_is_idempotent_and_claim_is_leased(self):
        first = enqueue(self.user, self.org, "jira", "42", "work-item-42",
                        {"summary": "Review finding"}, session_epoch=0, session_epoch=0, dsn=APP_DSN)
        second = enqueue(self.user, self.org, "jira", "42", "work-item-42",
                         {"summary": "Review finding"}, session_epoch=0, dsn=APP_DSN)
        self.assertEqual(first["id"], second["id"])
        rows = claim(self.user, self.org, session_epoch=0, dsn=APP_DSN)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["attempts"], 1)
        with self.assertRaises(LookupError):
            mark_delivered(self.user, self.org, rows[0]["id"], uuid.uuid4(), session_epoch=0, dsn=APP_DSN)
        mark_delivered(self.user, self.org, rows[0]["id"], rows[0]["lease_token"],
                       "AST-42", "https://jira.example/browse/AST-42", session_epoch=0, dsn=APP_DSN)
        self.assertEqual(claim(self.user, self.org, session_epoch=0, dsn=APP_DSN), [])

    def test_enqueue_can_share_the_domain_transaction(self):
        with tenant_connection(self.user, self.org, APP_DSN) as (db, _):
            row = enqueue_in_transaction(
                db, self.org, "jira", "atomic-1", "atomic-work-item-1",
                {"summary": "Atomic event"},
            )
            visible = db.execute(
                "SELECT status FROM integration_outbox WHERE id=%s", (row["id"],)
            ).fetchone()
            self.assertEqual(visible["status"], "pending")

    def test_expired_lease_cannot_acknowledge_or_reschedule(self):
        enqueue(self.user, self.org, "jira", "expired-1", "expired-work-item-1",
                {"summary": "Expired lease"}, session_epoch=0, dsn=APP_DSN)
        row = claim(self.user, self.org, session_epoch=0, dsn=APP_DSN)[0]
        with tenant_connection(self.user, self.org, APP_DSN) as (db, _):
            db.execute(
                "UPDATE integration_outbox SET leased_until=now()-interval '1 second' WHERE id=%s",
                (row["id"],),
            )
        with self.assertRaises(LookupError):
            mark_delivered(self.user, self.org, row["id"], row["lease_token"], session_epoch=0, dsn=APP_DSN)
        with self.assertRaises(LookupError):
            reschedule(self.user, self.org, row["id"], row["lease_token"], "late failure", session_epoch=0, dsn=APP_DSN)

    def test_retry_and_dead_letter_transition(self):
        enqueue(self.user, self.org, "servicenow", "7", "work-item-7",
                {"short_description": "Review"}, session_epoch=0, dsn=APP_DSN)
        row = claim(self.user, self.org, session_epoch=0, dsn=APP_DSN)[0]
        result = reschedule(self.user, self.org, row["id"], row["lease_token"],
                            "temporary provider failure", delay_seconds=60,
                            max_attempts=1, session_epoch=0, dsn=APP_DSN)
        self.assertEqual(result["status"], "dead")

    def test_non_member_cannot_read_or_claim_another_tenant_queue(self):
        with self.assertRaises(PermissionError):
            claim(self.user, self.other_org, session_epoch=0, dsn=APP_DSN)

    def test_invalid_payload_and_provider_are_rejected(self):
        with self.assertRaises(ValueError):
            enqueue(self.user, self.org, "unknown", "1", "k", {}, session_epoch=0, dsn=APP_DSN)
        with self.assertRaises(ValueError):
            enqueue(self.user, self.org, "jira", "1", "k", {"bad": float("nan")}, session_epoch=0, dsn=APP_DSN)


if __name__ == "__main__":
    unittest.main()
