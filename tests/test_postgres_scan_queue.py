"""Integration tests for the tenant-scoped durable scan queue."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_scan_queue import (
    claim_scan_job, enqueue_scan_job, finish_scan_job, heartbeat_scan_job,
    list_scan_jobs, cancel_scan_job,
)
from scripts.postgres_service_identity import create_service_principal, revoke_service_principal
from scripts.postgres_store import add_member, connect, migrate

APP_DSN = os.environ.get("AST_TEST_DATABASE_URL", "")
MIGRATOR_DSN = os.environ.get("AST_DATABASE_URL", "")


@skipUnless(APP_DSN.startswith(("postgresql://", "postgres://")) and
            MIGRATOR_DSN.startswith(("postgresql://", "postgres://")),
            "PostgreSQL integration DSNs not configured")
class PostgresScanQueueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            owner = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("queue-owner-" + suffix,),
            ).fetchone()["id"]
            org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Queue tenant') RETURNING id",
                ("queue-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, org, owner, "admin")
            db.execute(
                """INSERT INTO authorized_targets(organization_id,target,normalized_target,approved_by)
                   VALUES(%s,'queue-allowed.example','queue-allowed.example',%s)""",
                (org, owner),
            )
        self.principal = create_service_principal("queue-" + suffix, str(org), MIGRATOR_DSN)

    def tearDown(self):
        if getattr(self, "principal", None):
            revoke_service_principal(self.principal["id"], MIGRATOR_DSN)

    def test_payload_and_result_must_be_json_objects(self):
        token = self.principal["token"]
        for invalid in ([], "not-an-object", 0):
            with self.subTest(payload=invalid), self.assertRaises(ValueError):
                enqueue_scan_job(token, "queue-allowed.example", idempotency_key="invalid-payload", payload=invalid, dsn=APP_DSN)
        enqueue_scan_job(token, "queue-allowed.example", idempotency_key="valid-result", dsn=APP_DSN)
        job = claim_scan_job(token, worker_id="validation-worker", dsn=APP_DSN)
        with self.assertRaises(ValueError):
            finish_scan_job(token, job["id"], job["lease_token"], error="failure", result=["not", "an", "object"], dsn=APP_DSN)

    def test_idempotent_enqueue_claim_heartbeat_and_fenced_completion(self):
        token = self.principal["token"]
        first = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="request-1", dsn=APP_DSN)
        duplicate = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="request-1", dsn=APP_DSN)
        self.assertEqual(first["job_id"], duplicate["job_id"])
        job = claim_scan_job(token, worker_id="ci-worker", lease_seconds=30, dsn=APP_DSN)
        self.assertEqual(job["id"], first["job_id"])
        heartbeat_scan_job(token, job["id"], job["lease_token"], lease_seconds=30, dsn=APP_DSN)
        self.assertEqual(finish_scan_job(token, job["id"], job["lease_token"], result={"assets": 0}, dsn=APP_DSN), "completed")
        with self.assertRaises(PermissionError):
            heartbeat_scan_job(token, job["id"], job["lease_token"], dsn=APP_DSN)
        self.assertEqual(list_scan_jobs(token, dsn=APP_DSN)[0]["status"], "completed")

    def test_target_authorization_and_retry_budget(self):
        token = self.principal["token"]
        with self.assertRaises(PermissionError):
            enqueue_scan_job(token, "not-approved.example", idempotency_key="bad", dsn=APP_DSN)
        queued = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="retry", max_attempts=1, dsn=APP_DSN)
        job = claim_scan_job(token, worker_id="ci-worker", dsn=APP_DSN)
        self.assertEqual(job["id"], queued["job_id"])
        self.assertEqual(finish_scan_job(token, job["id"], job["lease_token"], error="scanner failed", dsn=APP_DSN), "dead")

    def test_idempotency_key_cannot_be_reused_for_different_request(self):
        token = self.principal["token"]
        enqueue_scan_job(token, "queue-allowed.example", idempotency_key="same-key", mode="passive", dsn=APP_DSN)
        with self.assertRaises(ValueError):
            enqueue_scan_job(token, "queue-allowed.example", idempotency_key="same-key", mode="active", dsn=APP_DSN)

    def test_cancel_invalidates_worker_lease(self):
        token = self.principal["token"]
        queued = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="cancel-me", dsn=APP_DSN)
        job = claim_scan_job(token, worker_id="cancel-test", dsn=APP_DSN)
        self.assertEqual(job["id"], queued["job_id"])
        cancel_scan_job(token, job["id"], dsn=APP_DSN)
        with self.assertRaises(PermissionError):
            heartbeat_scan_job(token, job["id"], job["lease_token"], dsn=APP_DSN)

    def test_expired_lease_is_reclaimed_and_old_token_is_fenced(self):
        token = self.principal["token"]
        queued = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="lease-expiry", dsn=APP_DSN)
        first = claim_scan_job(token, worker_id="worker-one", dsn=APP_DSN)
        self.assertEqual(first["id"], queued["job_id"])
        with connect(MIGRATOR_DSN) as db:
            db.execute("UPDATE scan_jobs SET lease_until=now()-interval '1 second' WHERE id=%s", (first["id"],))
        second = claim_scan_job(token, worker_id="worker-two", dsn=APP_DSN)
        self.assertEqual(second["id"], first["id"])
        self.assertNotEqual(second["lease_token"], first["lease_token"])
        with self.assertRaises(PermissionError):
            finish_scan_job(token, first["id"], first["lease_token"], result={}, dsn=APP_DSN)
        self.assertEqual(finish_scan_job(token, second["id"], second["lease_token"], result={}, dsn=APP_DSN), "completed")

    def test_other_tenant_cannot_list_claim_or_finish_job(self):
        token = self.principal["token"]
        queued = enqueue_scan_job(token, "queue-allowed.example", idempotency_key="tenant-bound", dsn=APP_DSN)
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            owner = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("other-queue-owner-" + suffix,),
            ).fetchone()["id"]
            org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Other queue tenant') RETURNING id",
                ("other-queue-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, org, owner, "admin")
        other = create_service_principal("other-queue-" + suffix, str(org), MIGRATOR_DSN)
        try:
            self.assertEqual(list_scan_jobs(other["token"], dsn=APP_DSN), [])
            self.assertIsNone(claim_scan_job(other["token"], worker_id="other-worker", dsn=APP_DSN))
            with self.assertRaises(PermissionError):
                finish_scan_job(other["token"], queued["job_id"], "00000000-0000-0000-0000-000000000001", result={}, dsn=APP_DSN)
        finally:
            revoke_service_principal(other["id"], MIGRATOR_DSN)


    def test_other_tenant_cannot_cancel_another_organizations_job(self):
        token = self.principal["token"]
        queued = enqueue_scan_job(
            token, "queue-allowed.example", idempotency_key="cross-tenant-cancel",
            dsn=APP_DSN,
        )
        suffix = uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            owner = db.execute(
                "INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",
                ("cancel-other-owner-" + suffix,),
            ).fetchone()["id"]
            org = db.execute(
                "INSERT INTO organizations(slug,display_name) VALUES(%s,'Cancel isolation tenant') RETURNING id",
                ("cancel-other-org-" + suffix,),
            ).fetchone()["id"]
            add_member(db, org, owner, "admin")
        other = create_service_principal("cancel-other-" + suffix, str(org), MIGRATOR_DSN)
        try:
            with self.assertRaises(LookupError):
                cancel_scan_job(other["token"], queued["job_id"], dsn=APP_DSN)
            self.assertEqual(list_scan_jobs(token, dsn=APP_DSN)[0]["status"], "queued")
        finally:
            revoke_service_principal(other["id"], MIGRATOR_DSN)

    def test_concurrent_workers_claim_distinct_jobs(self):
        from concurrent.futures import ThreadPoolExecutor

        token = self.principal["token"]
        first = enqueue_scan_job(
            token, "queue-allowed.example", idempotency_key="concurrent-one",
            dsn=APP_DSN,
        )
        second = enqueue_scan_job(
            token, "queue-allowed.example", idempotency_key="concurrent-two",
            dsn=APP_DSN,
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(claim_scan_job, token, worker_id="parallel-worker-a", dsn=APP_DSN),
                pool.submit(claim_scan_job, token, worker_id="parallel-worker-b", dsn=APP_DSN),
            ]
            claims = [future.result(timeout=20) for future in futures]
        claimed_ids = {claim["id"] for claim in claims if claim is not None}
        self.assertEqual(claimed_ids, {first["job_id"], second["job_id"]})
        self.assertEqual(len(claimed_ids), 2)
        self.assertEqual(len({claim["lease_token"] for claim in claims}), 2)


if __name__ == "__main__":
    unittest.main()
