"""Tenant-scoped PostgreSQL runtime services.

These functions are deliberately explicit about the authenticated user and selected
organization. Every operation verifies membership and runs inside a transaction-local
RLS context. They are a safe service layer for incremental runtime adoption; the
legacy Flask/SQLite call sites are not switched automatically by this module.
"""
from __future__ import annotations

import json
import hashlib
import math
from datetime import date
from uuid import uuid4

try:
    from .postgres_store import authenticated_tenant_connection, authorize_target, normalize_target
    from .platform_services import STATUSES
except ImportError:
    from postgres_store import authenticated_tenant_connection, authorize_target, normalize_target
    from platform_services import STATUSES


def _audit(db, actor, action, object_type, object_id=None, details=None):
    db.execute(
        """INSERT INTO audit_events
           (organization_id,actor,action,object_type,object_id,details)
           VALUES(current_setting('app.current_org_id')::uuid,%s,%s,%s,%s,%s::jsonb)""",
        (str(actor), action, object_type,
         str(object_id) if object_id is not None else None,
         json.dumps(details or {}, ensure_ascii=False)),
    )


def _validate_list_limit(limit, maximum):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    return min(limit, maximum)


def _validate_status_filter(status):
    if status is not None and (not isinstance(status, str) or status not in STATUSES):
        raise ValueError("invalid status")
    return status



def sync_inventory_work_items(user_id, organization_id, inventory, *, session_epoch, dsn=None):
    """Idempotently create/refresh tenant-owned remediation items from a scan inventory."""
    if not isinstance(inventory, dict) or not isinstance(inventory.get("assets", []), list):
        raise ValueError("inventory must be an object containing an assets list")
    target = normalize_target(inventory.get("target"))
    created = refreshed = 0
    with authenticated_tenant_connection(
        user_id, session_epoch, organization_id, dsn
    ) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        authorize_target(db, organization_id, target)
        for asset in inventory.get("assets", []):
            if not isinstance(asset, dict):
                raise ValueError("each inventory asset must be an object")
            asset_type = str(asset.get("type", "unknown")).strip()
            asset_value = str(asset.get("value", "")).strip()
            if not asset_type or len(asset_type) > 100 or not asset_value or len(asset_value) > 2048:
                raise ValueError("inventory asset type and value must be nonblank and bounded")
            try:
                score = int(asset.get("risk_score", 0))
                confidence = float(asset.get("confidence", 0))
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError("asset risk_score and confidence must be numeric") from exc
            if isinstance(asset.get("risk_score", 0), bool) or not 0 <= score <= 100:
                raise ValueError("asset risk_score must be between 0 and 100")
            if not math.isfinite(confidence) or not 0 <= confidence <= 1:
                raise ValueError("asset confidence must be between 0 and 1")
            if score < 40:
                continue
            assessment = str(asset.get("assessment", "needs_review"))[:120]
            asset_key = hashlib.sha256(
                f"{target}|{asset_type}|{asset_value.lower()}".encode("utf-8")
            ).hexdigest()
            inserted = db.execute(
                """INSERT INTO work_items
                   (organization_id,asset_key,target,asset_type,asset_value,risk_score,
                    confidence,assessment,status,first_seen,last_seen,updated_at)
                   VALUES(%s,%s,%s,%s,%s,%s,%s,%s,'new',now(),now(),now())
                   ON CONFLICT(organization_id,asset_key) DO NOTHING
                   RETURNING id""",
                (str(organization_id), asset_key, target, asset_type, asset_value,
                 score, confidence, assessment),
            ).fetchone()
            if inserted:
                created += 1
            else:
                db.execute(
                    """UPDATE work_items SET risk_score=%s,confidence=%s,assessment=%s,
                         last_seen=now(),updated_at=now()
                       WHERE organization_id=%s AND asset_key=%s""",
                    (score, confidence, assessment, str(organization_id), asset_key),
                )
                refreshed += 1
        _audit(db, user_id, "inventory_synced", "scan", inventory.get("scan_id"),
               {"target": target, "created": created, "refreshed": refreshed})
    return {"created": created, "refreshed": refreshed}


def list_work_items(user_id, organization_id, *, session_epoch, limit=200, status=None, dsn=None):
    status = _validate_status_filter(status)
    limit = _validate_list_limit(limit, 1000)
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        query = "SELECT * FROM work_items"
        params = []
        if status:
            query += " WHERE status=%s"
            params.append(status)
        query += " ORDER BY risk_score DESC,updated_at DESC LIMIT %s"
        params.append(limit)
        return [dict(row) for row in db.execute(query, params).fetchall()]


def _validate_work_item_update(item_id, status, assigned_to, due_date, note):
    """Validate and normalize all caller-controlled values before DB access."""
    if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id < 1:
        raise ValueError("item_id must be a positive integer")
    if status is not None and status not in STATUSES:
        raise ValueError("invalid status")
    if assigned_to is not None:
        if not isinstance(assigned_to, str):
            raise ValueError("assigned_to must be a string")
        assigned_to = assigned_to.strip()
        if len(assigned_to) > 80:
            raise ValueError("assigned_to must be at most 80 characters")
        assigned_to = assigned_to or None
    if due_date is not None:
        if not isinstance(due_date, str):
            raise ValueError("due date must use YYYY-MM-DD")
        try:
            if date.fromisoformat(due_date).isoformat() != due_date:
                raise ValueError()
        except ValueError as exc:
            raise ValueError("due date must use YYYY-MM-DD") from exc
    if note is not None:
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        if len(note) > 2000:
            raise ValueError("note must be at most 2000 characters")
    return assigned_to


def update_work_item(user_id, organization_id, item_id, *, session_epoch, status=None,
                     assigned_to=None, due_date=None, note=None, dsn=None):
    # None means "not supplied"; an explicitly supplied blank string clears the
    # assignment after validation normalizes it to None.
    assignment_supplied = assigned_to is not None
    assigned_to = _validate_work_item_update(
        item_id, status, assigned_to, due_date, note
    )
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            "SELECT * FROM work_items WHERE id=%s FOR UPDATE", (int(item_id),)
        ).fetchone()
        if row is None:
            raise LookupError("work item not found")
        notes = row["notes"]
        if note:
            notes = (notes + "\n" if notes else "") + str(note)[:2000]
        updated = db.execute(
            """UPDATE work_items SET status=%s,assigned_to=%s,due_date=%s,
               notes=%s,updated_at=now() WHERE id=%s RETURNING *""",
            (status if status is not None else row["status"],
             assigned_to if assignment_supplied else row["assigned_to"],
             due_date if due_date is not None else row["due_date"],
             notes, int(item_id)),
        ).fetchone()
        _audit(db, user_id, "update", "work_item", item_id,
               {"status": status, "assigned_to": assigned_to,
                "due_date": due_date, "note_added": bool(note)})
        return dict(updated)


def list_scans(user_id, organization_id, *, session_epoch, limit=50, target=None, dsn=None):
    limit = _validate_list_limit(limit, 500)
    if target is not None:
        if not isinstance(target, str) or not target.strip() or len(target) > 253:
            raise ValueError("target must be a nonblank string of at most 253 characters")
        target = target.strip().lower()
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, _):
        if target is None:
            rows = db.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT %s", (limit,)
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM scans WHERE target=%s ORDER BY started_at DESC LIMIT %s",
                (target, limit),
            ).fetchall()
        return [dict(row) for row in rows]


def start_scan(user_id, organization_id, target, mode, output_dir=None, dsn=None, *, session_epoch):
    if mode not in {"passive", "active"}:
        raise ValueError("mode must be passive or active")
    normalized = normalize_target(target)
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        authorize_target(db, organization_id, normalized)
        scan_id = str(uuid4())
        db.execute(
            """INSERT INTO scans(scan_id,organization_id,target,started_at,status,mode,output_dir)
               VALUES(%s,%s,%s,now(),'running',%s,%s)""",
            (scan_id, str(organization_id), normalized, mode, output_dir),
        )
        _audit(db, user_id, "scan_started", "scan", scan_id,
               {"target": normalized, "mode": mode})
        return scan_id


def finish_scan(user_id, organization_id, scan_id, *, session_epoch, status, asset_count=0,
                risk_summary=None, error=None, dsn=None):
    if status not in {"completed", "failed", "cancelled"}:
        raise ValueError("invalid terminal scan status")
    if int(asset_count) < 0:
        raise ValueError("asset_count cannot be negative")
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        row = db.execute(
            """UPDATE scans SET finished_at=now(),status=%s,asset_count=%s,
               risk_summary=%s::jsonb,error=%s
               WHERE scan_id=%s AND status='running' RETURNING scan_id""",
            (status, int(asset_count), json.dumps(risk_summary or {}),
             str(error)[:2000] if error else None, str(scan_id)),
        ).fetchone()
        if row is None:
            raise LookupError("scan not found")
        _audit(db, user_id, "scan_finished", "scan", scan_id,
               {"status": status, "asset_count": int(asset_count)})
        return row["scan_id"]
