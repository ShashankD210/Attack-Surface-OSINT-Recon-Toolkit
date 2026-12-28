"""Durable tenant-scoped outbox for Jira and ServiceNow delivery.

Enqueue inside the same PostgreSQL transaction as the domain change where possible.
Workers claim rows with SKIP LOCKED and a lease token; stale leases can be reclaimed.
"""
from __future__ import annotations

import json
import re
from uuid import UUID

from .postgres_store import authenticated_tenant_connection


_SECRET_PATTERNS = (
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic)\s+[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(://[^:/\s@]+:)[^@/\s]+(@)"), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key|client[_-]?secret)(\s*[:=]\s*)[^\s,;]+"), r"\1\2[REDACTED]"),
)


def _redact_error(error):
    """Return a bounded, single-line provider error without common credentials."""
    value = str(error or "provider operation failed")
    value = "".join(ch if ch.isprintable() else " " for ch in value)
    value = re.sub(r"\s+", " ", value).strip()
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return value[:500]


def _validate_enqueue(provider, dedupe_key, payload, aggregate_type):
    if provider not in {"jira", "servicenow"}:
        raise ValueError("unsupported integration provider")
    if not isinstance(dedupe_key, str) or not dedupe_key.strip() or len(dedupe_key) > 200:
        raise ValueError("dedupe_key must contain 1 to 200 characters")
    if not isinstance(aggregate_type, str) or not aggregate_type.strip() or len(aggregate_type) > 80:
        raise ValueError("aggregate_type must contain 1 to 80 characters")
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    try:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("payload must contain finite JSON-compatible values") from exc
    return encoded, dedupe_key.strip(), aggregate_type.strip()


def enqueue_in_transaction(db, organization_id, provider, aggregate_id, dedupe_key,
                           payload, *, aggregate_type="work_item"):
    """Insert using a caller's already-authorized tenant transaction.

    This is the preferred API when the domain write and outbox event must commit
    atomically. The caller must have established and verified app.current_org_id.
    """
    encoded, key, kind = _validate_enqueue(provider, dedupe_key, payload, aggregate_type)
    org = str(UUID(str(organization_id)))
    row = db.execute(
        """INSERT INTO integration_outbox
           (organization_id,provider,aggregate_type,aggregate_id,dedupe_key,payload)
           VALUES(%s,%s,%s,%s,%s,%s::jsonb)
           ON CONFLICT(organization_id,provider,dedupe_key) DO NOTHING
           RETURNING id,status,attempts,created_at""",
        (org, provider, kind, str(aggregate_id), key, encoded),
    ).fetchone()
    if row:
        return dict(row)
    existing = db.execute(
        """SELECT id,status,attempts,created_at FROM integration_outbox
           WHERE organization_id=%s AND provider=%s AND dedupe_key=%s""",
        (org, provider, key),
    ).fetchone()
    if existing is None:
        raise RuntimeError("outbox idempotency record disappeared during enqueue")
    return dict(existing)


def enqueue(user_id, organization_id, provider, aggregate_id, dedupe_key,
            payload, *, session_epoch, aggregate_type="work_item", dsn=None):
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        return enqueue_in_transaction(
            db, organization_id, provider, aggregate_id, dedupe_key,
            payload, aggregate_type=aggregate_type,
        )


def claim(user_id, organization_id, *, session_epoch, limit=10, lease_seconds=60, dsn=None):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or not 10 <= lease_seconds <= 3600:
        raise ValueError("lease_seconds must be between 10 and 3600")
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        rows = db.execute(
            """WITH candidates AS (
                 SELECT id FROM integration_outbox
                 WHERE organization_id=%s AND available_at<=now()
                   AND (status='pending' OR
                        (status='processing' AND leased_until<now()))
                 ORDER BY available_at,id
                 LIMIT %s FOR UPDATE SKIP LOCKED
               )
               UPDATE integration_outbox q
               SET status='processing',attempts=q.attempts+1,
                   lease_token=gen_random_uuid(),leased_until=now()+(%s * interval '1 second'),
                   updated_at=now()
               FROM candidates c WHERE q.id=c.id
               RETURNING q.id,q.provider,q.aggregate_type,q.aggregate_id,
                         q.dedupe_key,q.payload,q.attempts,q.lease_token,q.leased_until""",
            (str(UUID(str(organization_id))), limit, lease_seconds),
        ).fetchall()
        return [dict(row) for row in rows]


def mark_delivered(user_id, organization_id, outbox_id, lease_token,
                   external_id=None, external_url=None, *, session_epoch, dsn=None):
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE integration_outbox
               SET status='delivered',external_id=%s,external_url=%s,
                   delivered_at=now(),updated_at=now(),lease_token=NULL,leased_until=NULL
               WHERE id=%s AND status='processing' AND lease_token=%s AND leased_until>now()
               RETURNING id""",
            (external_id, external_url, int(outbox_id), str(UUID(str(lease_token)))),
        ).fetchone()
        if row is None:
            raise LookupError("outbox lease is missing, expired or no longer owned")


def reschedule(user_id, organization_id, outbox_id, lease_token, error,
               *, session_epoch, delay_seconds=60, max_attempts=8, dsn=None):
    if isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int) or not 1 <= delay_seconds <= 86400:
        raise ValueError("delay_seconds must be between 1 and 86400")
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")
    safe_error = _redact_error(error)
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE integration_outbox
               SET status=CASE WHEN attempts >= %s THEN 'dead' ELSE 'pending' END,
                   available_at=now()+(%s * interval '1 second'),
                   last_error=%s,updated_at=now(),lease_token=NULL,leased_until=NULL
               WHERE id=%s AND status='processing' AND lease_token=%s AND leased_until>now()
               RETURNING id,status""",
            (int(max_attempts), delay_seconds, safe_error,
             int(outbox_id), str(UUID(str(lease_token)))),
        ).fetchone()
        if row is None:
            raise LookupError("outbox lease is missing, expired or no longer owned")
        return dict(row)
