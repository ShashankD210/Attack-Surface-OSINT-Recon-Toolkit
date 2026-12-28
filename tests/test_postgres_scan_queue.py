"""Integration tests for the tenant-scoped durable scan queue."""
import os
import unittest
import uuid
from unittest import skipUnless

from scripts.postgres_scan_queue import (
    claim_scan_job, enqueue_scan_job, finish_scan_job, heartbeat_scan_job,
    list_scan_jobs,
)
from scripts.postgres_service_identity import create_service_principal, revoke_service_principal
from scripts.postgres_store import add_member, connect, migrate

APP_DSN=os.environ.get("AST_TEST_DATABASE_URL","")
MIGRATOR_DSN=os.environ.get("AST_DATABASE_URL","")


@skipUnless(APP_DSN.startswith(("postgresql://","postgres://")) and MIGRATOR_DSN.startswith(("postgresql://","postgres://")), "PostgreSQL integration DSNs not configured")
class PostgresScanQueueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        migrate(MIGRATOR_DSN)

    def setUp(self):
        suffix=uuid.uuid4().hex[:12]
        with connect(MIGRATOR_DSN) as db:
            owner=db.execute("INSERT INTO users(username,password_hash,role) VALUES(%s,'hash','admin') RETURNING id",("queue-owner-"+suffix,)).fetchone()["id"]
            org=db.execute("INSERT INTO organizations(slug,display_name) VALUES(%s,'Queue tenant') RETURNING id",("queue-org-"+suffix,)).fetchone()["id"]
            add_member(db,org,owner,"admin")
            db.execute("""INSERT INTO authorized_targets(organization_id,target,normalized_target,approved_by)
                          VALUES(%s,'queue-allowed.example','queue-allowed.example',%s)""",(org,owner))
        self.principal=create_service_principal("queue-"+suffix,str(org),MIGRATOR_DSN)

    def tearDown(self):
        if self.principal:
            revoke_service_principal(self.principal["id"],MIGRATOR_DSN)

    def test_idempotent_enqueue_claim_heartbeat_and_fenced_completion(self):
        token=self.principal["token"]
        first=enqueue_scan_job(token,"queue-allowed.example",idempotency_key="request-1",dsn=APP_DSN)
        duplicate=enqueue_scan_job(token,"queue-allowed.example",idempotency_key="request-1",dsn=APP_DSN)
        self.assertEqual(first["job_id"],duplicate["job_id"])
        job=claim_scan_job(token,worker_id="ci-worker",lease_seconds=30,dsn=APP_DSN)
        self.assertEqual(job["id"],first["job_id"])
        heartbeat_scan_job(token,job["id"],job["lease_token"],lease_seconds=30,dsn=APP_DSN)
        self.assertEqual(finish_scan_job(token,job["id"],job["lease_token"],result={"assets":0},dsn=APP_DSN),"completed")
        with self.assertRaises(PermissionError):
            heartbeat_scan_job(token,job["id"],job["lease_token"],dsn=APP_DSN)
        self.assertEqual(list_scan_jobs(token,dsn=APP_DSN)[0]["status"],"completed")

    def test_target_authorization_and_retry_budget(self):
        token=self.principal["token"]
        with self.assertRaises(PermissionError):
            enqueue_scan_job(token,"not-approved.example",idempotency_key="bad",dsn=APP_DSN)
        queued=enqueue_scan_job(token,"queue-allowed.example",idempotency_key="retry",max_attempts=1,dsn=APP_DSN)
        job=claim_scan_job(token,worker_id="ci-worker",dsn=APP_DSN)
        self.assertEqual(job["id"],queued["job_id"])
        self.assertEqual(finish_scan_job(token,job["id"],job["lease_token"],error="scanner failed",dsn=APP_DSN),"dead")


if __name__=="__main__":
    unittest.main()
