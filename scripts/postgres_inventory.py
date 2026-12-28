"""Tenant-scoped PostgreSQL inventory snapshot persistence.

Snapshots are immutable JSONB documents. Callers must provide an authenticated user
and selected organization; membership, role, target grant and RLS are all checked.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

try:
    from .postgres_store import tenant_connection, authenticated_tenant_connection, normalize_target, authorize_target
except ImportError:
    from postgres_store import tenant_connection, authenticated_tenant_connection, normalize_target, authorize_target


def _canonical_inventory(inventory):
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    assets = inventory.get("assets", [])
    if not isinstance(assets, list):
        raise ValueError("inventory.assets must be a list")
    try:
        encoded = json.dumps(inventory, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("inventory must contain finite JSON-compatible values") from exc
    return encoded, len(assets)


def save_inventory_snapshot(user_id, organization_id, target, inventory, *,
                            scan_id=None, dsn=None, session_epoch=None):
    normalized = normalize_target(target)
    encoded, asset_count = _canonical_inventory(inventory)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    context = (authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn)
               if session_epoch is not None else tenant_connection(user_id, organization_id, dsn))
    with context as context_result:
        db, membership = (context_result[0], context_result[2]) if session_epoch is not None else context_result
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        authorize_target(db, organization_id, normalized)
        if scan_id is not None:
            scan = db.execute(
                "SELECT scan_id FROM scans WHERE scan_id=%s", (str(scan_id),)
            ).fetchone()
            if scan is None:
                raise LookupError("scan not found in this organization")
        row = db.execute(
            """INSERT INTO inventory_snapshots
               (organization_id,scan_id,target,asset_count,content_sha256,inventory,created_by)
               VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s) RETURNING id,generated_at,created_at""",
            (str(organization_id), str(scan_id) if scan_id is not None else None,
             normalized, asset_count, digest, encoded, int(user_id)),
        ).fetchone()
        return {"id": row["id"], "target": normalized,
                "asset_count": asset_count, "content_sha256": digest,
                "generated_at": row["generated_at"], "created_at": row["created_at"]}


def get_inventory_snapshot(user_id, organization_id, snapshot_id, *, dsn=None):
    with tenant_connection(user_id, organization_id, dsn) as (db, _):
        row = db.execute(
            """SELECT id,scan_id,target,generated_at,asset_count,content_sha256,
                      inventory,created_at
               FROM inventory_snapshots WHERE id=%s""",
            (int(snapshot_id),),
        ).fetchone()
        if row is None:
            raise LookupError("inventory snapshot not found")
        result = dict(row)
        encoded, count = _canonical_inventory(result["inventory"])
        if count != result["asset_count"] or hashlib.sha256(encoded.encode("utf-8")).hexdigest() != result["content_sha256"].strip():
            raise RuntimeError("inventory snapshot integrity check failed")
        return result


def list_inventory_snapshots(user_id, organization_id, *, target=None,
                             limit=50, dsn=None):
    limit = max(1, min(int(limit), 500))
    normalized = normalize_target(target) if target is not None else None
    with tenant_connection(user_id, organization_id, dsn) as (db, _):
        if normalized is None:
            rows = db.execute(
                """SELECT id,scan_id,target,generated_at,asset_count,content_sha256,created_at
                   FROM inventory_snapshots ORDER BY created_at DESC LIMIT %s""",
                (limit,),
            ).fetchall()
        else:
            rows = db.execute(
                """SELECT id,scan_id,target,generated_at,asset_count,content_sha256,created_at
                   FROM inventory_snapshots WHERE target=%s
                   ORDER BY created_at DESC LIMIT %s""",
                (normalized, limit),
            ).fetchall()
        return [dict(row) for row in rows]
