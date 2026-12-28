"""Durable tenant-scoped outbox for Jira and ServiceNow delivery.

Enqueue inside the same PostgreSQL transaction as the domain change where possible.
Workers claim rows with SKIP LOCKED and a lease token; stale leases can be reclaimed.
"""
from __future__ import annotations

import json
from uuid import UUID, uuid4

from .postgres_store import tenant_connection


def enqueue(user_id, organization_id, provider, aggregate_id, dedupe_key,
            payload, *, aggregate_type="work_item", dsn=None):
    if provider not in {"jira", "servicenow"}:
        raise ValueError("unsupported integration provider")
    if not isinstance(dedupe_key, str) or not dedupe_key.strip() or len(dedupe_key) > 200:
        raise ValueError("dedupe_key must contain 1 to 200 characters")
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    try:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("payload must contain finite JSON-compatible values") from exc
    with tenant_connection(user_id, organization_id, dsn) as (db, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """INSERT INTO integration_outbox
               (organization_id,provider,aggregate_type,aggregate_id,dedupe_key,payload)
               VALUES(%s,%s,%s,%s,%s,%s::jsonb)
               ON CONFLICT(organization_id,provider,dedupe_key) DO NOTHING
               RETURNING id,status,attempts,created_at""",
            (str(UUID(str(organization_id))), provider, str(aggregate_type),
             str(aggregate_id), dedupe_key.strip(), encoded),
        ).fetchone()
        if row:
            return dict(row)
        existing = db.execute(
            """SELECT id,status,attempts,created_at FROM integration_outbox
               WHERE organization_id=%s AND provider=%s AND dedupe_key=%s""",
            (str(UUID(str(organization_id))), provider, dedupe_key.strip()),
        ).fetchone()
        return dict(existing)


def claim(user_id, organization_id, *, limit=10, lease_seconds=60, dsn=None):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    token = uuid4()
    with tenant_connection(user_id, organization_id, dsn) as (db, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        rows = db.execute(
            """WITH candidates AS (
                 SELECT id FROM integration_outbox
                 WHERE organization_id=%s AND available_at<=now()
                   AND (status='pending' OR
                        (status='processing' AND leased_until<now()))
                 ORDER BY available_at,id
                 FOR UPDATE SKIP LOCKED LIMIT %s
               )
               UPDATE integration_outbox q
               SET status='processing',attempts=q.attempts+1,
                   lease_token=%s,leased_until=now()+(%s * interval '1 second'),
                   updated_at=now()
               FROM candidates c WHERE q.id=c.id
               RETURNING q.id,q.provider,q.aggregate_type,q.aggregate_id,
                         q.dedupe_key,q.payload,q.attempts,q.lease_token,q.leased_until""",
            (str(UUID(str(organization_id))), limit, str(token), lease_seconds),
        ).fetchall()
        return [dict(row) for row in rows]


def mark_delivered(user_id, organization_id, outbox_id, lease_token,
                   external_id=None, external_url=None, *, dsn=None):
    with tenant_connection(user_id, organization_id, dsn) as (db, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE integration_outbox
               SET status='delivered',external_id=%s,external_url=%s,
                   delivered_at=now(),updated_at=now(),lease_token=NULL,leased_until=NULL
               WHERE id=%s AND status='processing' AND lease_token=%s
               RETURNING id""",
            (external_id, external_url, int(outbox_id), str(UUID(str(lease_token)))),
        ).fetchone()
        if row is None:
            raise LookupError("outbox lease is missing, expired or no longer owned")


def reschedule(user_id, organization_id, outbox_id, lease_token, error,
               *, delay_seconds=60, max_attempts=8, dsn=None):
    if isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int) or not 1 <= delay_seconds <= 86400:
        raise ValueError("delay_seconds must be between 1 and 86400")
    with tenant_connection(user_id, organization_id, dsn) as (db, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE integration_outbox
               SET status=CASE WHEN attempts >= %s THEN 'dead' ELSE 'pending' END,
                   available_at=now()+(%s * interval '1 second'),
                   last_error=%s,updated_at=now(),lease_token=NULL,leased_until=NULL
               WHERE id=%s AND status='processing' AND lease_token=%s
               RETURNING id,status""",
            (int(max_attempts), delay_seconds, str(error)[:2000],
             int(outbox_id), str(UUID(str(lease_token)))),
        ).fetchone()
        if row is None:
            raise LookupError("outbox lease is missing, expired or no longer owned")
        return dict(row)
