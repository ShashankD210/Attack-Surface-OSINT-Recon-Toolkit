"""Durable tenant-bound PostgreSQL scan job queue.

This module manages queue state only. It deliberately does not launch scanner
subprocesses; consumers must provide isolated work directories and persist
inventory/remediation through tenant-aware services before pipeline cutover.
"""
from __future__ import annotations

import json
from uuid import uuid4

from .postgres_service_identity import authenticate_service_principal
from .postgres_store import authenticated_tenant_connection, normalize_target, authorize_target


def _identity(token, dsn=None):
    identity = authenticate_service_principal(token, dsn)
    if identity is None:
        raise PermissionError("active tenant-bound service identity required")
    return identity


def enqueue_scan_job(token, target, *, mode="passive", idempotency_key,
                     payload=None, max_attempts=5, dsn=None):
    if mode not in {"passive", "active"}:
        raise ValueError("mode must be passive or active")
    target = normalize_target(target)
    if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 200:
        raise ValueError("idempotency_key must contain 1 to 200 characters")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    payload = {} if payload is None else payload
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    try:
        payload_json = json.dumps(payload, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("payload must contain only finite JSON values") from exc
    if len(payload_json.encode("utf-8")) > 16384:
        raise ValueError("payload must be no larger than 16384 bytes")
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        authorize_target(db, identity["organization_id"], target)
        row = db.execute(
            """INSERT INTO scan_jobs(organization_id,requested_by,target,mode,payload,
                   idempotency_key,max_attempts)
               VALUES(%s,%s,%s,%s,%s::jsonb,%s,%s)
               ON CONFLICT(organization_id,idempotency_key) DO NOTHING
               RETURNING id,status""",
            (str(identity["organization_id"]), int(identity["user_id"]), target, mode,
             payload_json, idempotency_key.strip(), max_attempts),
        ).fetchone()
        if row is None:
            row = db.execute(
                """SELECT id,status,target,mode,payload FROM scan_jobs
                   WHERE organization_id=%s AND idempotency_key=%s FOR SHARE""",
                (str(identity["organization_id"]), idempotency_key.strip()),
            ).fetchone()
            if (row is None or row["target"] != target or row["mode"] != mode
                    or row["payload"] != payload):
                raise ValueError("idempotency key was already used for a different scan request")
        return {"job_id": str(row["id"]), "status": row["status"]}


def claim_scan_job(token, *, worker_id, lease_seconds=120, dsn=None):
    if not isinstance(worker_id, str) or not worker_id.strip() or len(worker_id) > 100:
        raise ValueError("worker_id must contain 1 to 100 characters")
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 15 <= lease_seconds <= 900:
        raise ValueError("lease_seconds must be between 15 and 900")
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        db.execute(
            """UPDATE scan_jobs SET status='dead',lease_owner=NULL,lease_token=NULL,
                 lease_until=NULL,updated_at=now(),last_error=COALESCE(last_error,'lease expired; retry budget exhausted')
               WHERE status='leased' AND lease_until<=now() AND attempts>=max_attempts"""
        )
        row = db.execute(
            """SELECT id FROM scan_jobs
               WHERE attempts<max_attempts AND available_at<=now()
                 AND (status='queued' OR (status='leased' AND lease_until<=now()))
               ORDER BY available_at,created_at
               LIMIT 1 FOR UPDATE SKIP LOCKED"""
        ).fetchone()
        if row is None:
            return None
        lease_token = str(uuid4())
        claimed = db.execute(
            """UPDATE scan_jobs SET status='leased',attempts=attempts+1,
                 lease_owner=%s,lease_token=%s,lease_until=now()+(%s * interval '1 second'),
                 updated_at=now()
               WHERE id=%s RETURNING id,organization_id,target,mode,payload,attempts,max_attempts,lease_until""",
            (worker_id.strip(), lease_token, lease_seconds, row["id"]),
        ).fetchone()
        return {**dict(claimed), "id": str(claimed["id"]),
                "organization_id": str(claimed["organization_id"]),
                "lease_token": lease_token, "payload": claimed["payload"]}


def heartbeat_scan_job(token, job_id, lease_token, *, lease_seconds=120, dsn=None):
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 15 <= lease_seconds <= 900:
        raise ValueError("lease_seconds must be between 15 and 900")
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, _):
        row = db.execute(
            """UPDATE scan_jobs SET lease_until=now()+(%s * interval '1 second'),updated_at=now()
               WHERE id=%s AND status='leased' AND lease_token=%s AND lease_until>now()
               RETURNING id""",
            (lease_seconds, str(job_id), str(lease_token)),
        ).fetchone()
        if row is None:
            raise PermissionError("job lease is expired, stale or belongs to another tenant")
        return str(row["id"])


def finish_scan_job(token, job_id, lease_token, *, result=None, error=None,
                    retry_delay_seconds=30, dsn=None):
    result_json = None
    if result is not None:
        if not isinstance(result, dict):
            raise ValueError("result must be a JSON object")
        try:
            result_json = json.dumps(result, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("result must contain only finite JSON values") from exc
        if len(result_json.encode("utf-8")) > 65536:
            raise ValueError("result must be no larger than 65536 bytes")
    if error is not None and (not isinstance(error, str) or len(error) > 2000):
        raise ValueError("error must be a string no longer than 2000 characters")
    if isinstance(retry_delay_seconds, bool) or not isinstance(retry_delay_seconds, int) or not 1 <= retry_delay_seconds <= 3600:
        raise ValueError("retry_delay_seconds must be between 1 and 3600")
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, _):
        row = db.execute(
            """SELECT attempts,max_attempts FROM scan_jobs
               WHERE id=%s AND status='leased' AND lease_token=%s AND lease_until>now()
               FOR UPDATE""",
            (str(job_id), str(lease_token)),
        ).fetchone()
        if row is None:
            raise PermissionError("job lease is expired, stale or belongs to another tenant")
        if error is None:
            status = "completed"
            db.execute(
                """UPDATE scan_jobs SET status='completed',result=%s::jsonb,
                     completed_at=now(),updated_at=now(),lease_owner=NULL,lease_token=NULL,
                     lease_until=NULL WHERE id=%s""",
                (result_json or "{}", str(job_id)),
            )
        else:
            status = "queued" if row["attempts"] < row["max_attempts"] else "dead"
            db.execute(
                """UPDATE scan_jobs SET status=%s,last_error=%s,
                     available_at=CASE WHEN %s='queued' THEN now()+(%s * interval '1 second') ELSE available_at END,
                     completed_at=CASE WHEN %s='dead' THEN now() ELSE NULL END,
                     updated_at=now(),lease_owner=NULL,lease_token=NULL,lease_until=NULL
                   WHERE id=%s""",
                (status, error, status, retry_delay_seconds, status, str(job_id)),
            )
        return status


def cancel_scan_job(token, job_id, *, dsn=None):
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE scan_jobs SET status='cancelled',completed_at=now(),updated_at=now(),
                 lease_owner=NULL,lease_token=NULL,lease_until=NULL
               WHERE id=%s AND status IN ('queued','leased') RETURNING id""",
            (str(job_id),),
        ).fetchone()
        if row is None:
            raise LookupError("queued or leased job not found")
        return str(row["id"])


def list_scan_jobs(token, *, limit=50, dsn=None):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(identity["user_id"], identity["session_epoch"],
                                          identity["organization_id"], dsn) as (db, _, _):
        rows = db.execute(
            "SELECT id,target,mode,status,attempts,max_attempts,available_at,created_at,updated_at,last_error FROM scan_jobs ORDER BY created_at DESC LIMIT %s",
            (min(limit, 200),),
        ).fetchall()
        return [dict(row) for row in rows]
