"""Tenant-scoped PostgreSQL retention with dry-run defaults and bounded deletion."""
from __future__ import annotations

import argparse
import json

from .postgres_store import authenticated_tenant_connection


def _policy(db, organization_id):
    db.execute(
        """INSERT INTO organization_retention_policies(organization_id)
           VALUES(%s) ON CONFLICT(organization_id) DO NOTHING""",
        (str(organization_id),),
    )
    return db.execute(
        """SELECT scan_history_days,inventory_snapshot_days,legal_hold
           FROM organization_retention_policies WHERE organization_id=%s""",
        (str(organization_id),),
    ).fetchone()


def _audit(db, actor, action, details):
    db.execute(
        """INSERT INTO audit_events
           (organization_id,actor,action,object_type,object_id,details)
           VALUES(current_setting('app.current_org_id')::uuid,%s,%s,
                  'retention',%s,%s::jsonb)""",
        (str(actor), action, str(details.get("run_id", "")),
         json.dumps(details, sort_keys=True)),
    )


def _validate_bounds(batch_size, max_batches):
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 1000:
        raise ValueError("batch_size must be between 1 and 1000")
    if isinstance(max_batches, bool) or not isinstance(max_batches, int) or not 1 <= max_batches <= 100:
        raise ValueError("max_batches must be between 1 and 100")


def set_policy(user_id, organization_id, *, session_epoch, scan_history_days=None,
               inventory_snapshot_days=None, legal_hold=None, dsn=None):
    """Update retention policy; only an organization admin may change it."""
    for name, value in (("scan_history_days", scan_history_days),
                        ("inventory_snapshot_days", inventory_snapshot_days)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)
                                  or not 1 <= value <= 3650):
            raise ValueError(f"{name} must be between 1 and 3650")
    if legal_hold is not None and not isinstance(legal_hold, bool):
        raise ValueError("legal_hold must be a boolean")
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] != "admin":
            raise PermissionError("organization admin role required to change retention policy")
        current = _policy(db, organization_id)
        scans = scan_history_days if scan_history_days is not None else current["scan_history_days"]
        snapshots = inventory_snapshot_days if inventory_snapshot_days is not None else current["inventory_snapshot_days"]
        hold = legal_hold if legal_hold is not None else current["legal_hold"]
        db.execute(
            """UPDATE organization_retention_policies
               SET scan_history_days=%s,inventory_snapshot_days=%s,legal_hold=%s,
                   updated_by=%s,updated_at=now() WHERE organization_id=%s""",
            (scans, snapshots, hold, int(user_id), str(organization_id)),
        )
        _audit(db, user_id, "retention_policy_updated",
               {"scan_history_days": scans, "inventory_snapshot_days": snapshots,
                "legal_hold": hold})
        return {"scan_history_days": scans, "inventory_snapshot_days": snapshots,
                "legal_hold": hold}


def run_retention(user_id, organization_id, *, session_epoch, apply=False,
                  batch_size=250, max_batches=20, dsn=None):
    """Preview or delete aged tenant scans/snapshots; audit and deletes share a transaction."""
    _validate_bounds(batch_size, max_batches)
    with authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        policy = _policy(db, organization_id)
        if policy["legal_hold"]:
            result = {"mode": "apply" if apply else "dry_run", "status": "legal_hold",
                      "deleted_scans": 0, "deleted_snapshots": 0,
                      "candidate_scans": 0, "candidate_snapshots": 0}
            _audit(db, user_id, "retention_skipped_legal_hold", result)
            return result

        db.execute("SELECT set_config('statement_timeout','15000',true)")
        scan_count = db.execute(
            """SELECT count(*) AS n FROM scans
               WHERE organization_id=%s AND started_at < now() - (%s * interval '1 day')""",
            (str(organization_id), policy["scan_history_days"]),
        ).fetchone()["n"]
        snapshot_count = db.execute(
            """SELECT count(*) AS n FROM inventory_snapshots
               WHERE organization_id=%s AND created_at < now() - (%s * interval '1 day')""",
            (str(organization_id), policy["inventory_snapshot_days"]),
        ).fetchone()["n"]
        deleted_scans = deleted_snapshots = 0
        if apply:
            for _ in range(max_batches):
                rows = db.execute(
                    """WITH candidates AS (
                         SELECT scan_id FROM scans
                         WHERE organization_id=%s
                           AND started_at < now() - (%s * interval '1 day')
                         ORDER BY started_at LIMIT %s FOR UPDATE SKIP LOCKED
                       )
                       DELETE FROM scans s USING candidates c
                       WHERE s.scan_id=c.scan_id RETURNING s.scan_id""",
                    (str(organization_id), policy["scan_history_days"], batch_size),
                ).fetchall()
                deleted_scans += len(rows)
                if len(rows) < batch_size:
                    break
            for _ in range(max_batches):
                rows = db.execute(
                    """WITH candidates AS (
                         SELECT id FROM inventory_snapshots
                         WHERE organization_id=%s
                           AND created_at < now() - (%s * interval '1 day')
                         ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED
                       )
                       DELETE FROM inventory_snapshots s USING candidates c
                       WHERE s.id=c.id RETURNING s.id""",
                    (str(organization_id), policy["inventory_snapshot_days"], batch_size),
                ).fetchall()
                deleted_snapshots += len(rows)
                if len(rows) < batch_size:
                    break
        result = {
            "mode": "apply" if apply else "dry_run", "status": "completed",
            "candidate_scans": int(scan_count), "candidate_snapshots": int(snapshot_count),
            "deleted_scans": deleted_scans, "deleted_snapshots": deleted_snapshots,
            "batch_size": batch_size, "max_batches": max_batches,
            "truncated": bool(apply and (
                deleted_scans < scan_count or deleted_snapshots < snapshot_count)),
        }
        _audit(db, user_id, "retention_applied" if apply else "retention_previewed", result)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization-id", required=True)
    parser.add_argument("--user-id", required=True, type=int)
    parser.add_argument("--session-epoch", required=True, type=int)
    parser.add_argument("--apply", action="store_true", help="delete eligible rows; default is dry-run")
    parser.add_argument("--batch-size", type=int, default=250)
    parser.add_argument("--max-batches", type=int, default=20)
    parser.add_argument("--scan-history-days", type=int)
    parser.add_argument("--inventory-snapshot-days", type=int)
    parser.add_argument("--legal-hold", choices=("on", "off"))
    args = parser.parse_args(argv)
    if any(value is not None for value in
           (args.scan_history_days, args.inventory_snapshot_days, args.legal_hold)):
        result = set_policy(
            args.user_id, args.organization_id, session_epoch=args.session_epoch,
            scan_history_days=args.scan_history_days,
            inventory_snapshot_days=args.inventory_snapshot_days,
            legal_hold=(args.legal_hold == "on") if args.legal_hold is not None else None,
        )
        print(json.dumps({"policy_updated": result}, indent=2))
    result = run_retention(
        args.user_id, args.organization_id, session_epoch=args.session_epoch,
        apply=args.apply, batch_size=args.batch_size, max_batches=args.max_batches,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    if not args.apply:
        print("Dry-run only. Review candidates; pass --apply to perform bounded deletion.")


if __name__ == "__main__":
    main()
