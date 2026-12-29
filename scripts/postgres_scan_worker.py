"""Tenant-bound PostgreSQL scan lifecycle for non-human workers.

The worker authenticates with a service-principal token, derives its user and
organization from the database record, and then uses the same session-epoch,
membership, RLS and authorized-target checks as interactive scan operations.
Callers must never supply a user_id or organization_id.
"""
from __future__ import annotations

from .postgres_service_identity import authenticate_service_principal
from .postgres_services import start_scan, finish_scan, list_scans, sync_inventory_work_items
from .postgres_store import authenticated_tenant_connection
from .postgres_inventory import save_inventory_snapshot


def _identity(token: str, dsn=None):
    identity = authenticate_service_principal(token, dsn)
    if identity is None:
        raise PermissionError("active tenant-bound service identity required")
    return identity


def start_service_scan(token: str, target: str, mode: str = "passive",
                       output_dir=None, dsn=None) -> str:
    """Start a scan only for a target actively authorized to the principal's org."""
    identity = _identity(token, dsn)
    return start_scan(
        identity["user_id"],
        identity["organization_id"],
        target,
        mode,
        output_dir,
        dsn,
        session_epoch=identity["session_epoch"],
    )




def save_service_scan_inventory(token: str, scan_id: str, inventory: dict, *, dsn=None):
    """Persist an immutable inventory snapshot for a running scan in the principal's tenant."""
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(
        identity["user_id"], identity["session_epoch"],
        identity["organization_id"], dsn
    ) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        scan = db.execute(
            "SELECT target FROM scans WHERE scan_id=%s AND status='running'",
            (str(scan_id),),
        ).fetchone()
        if scan is None:
            raise LookupError("running scan not found")
        target = scan["target"]
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    normalized_inventory = dict(inventory)
    normalized_inventory["target"] = target
    normalized_inventory["scan_id"] = str(scan_id)
    return save_inventory_snapshot(
        identity["user_id"], identity["organization_id"], target, normalized_inventory,
        scan_id=str(scan_id), dsn=dsn, session_epoch=identity["session_epoch"],
    )


def sync_service_scan_work_items(token: str, scan_id: str, inventory: dict, *, dsn=None):
    """Sync remediation items for a running scan without accepting caller tenant IDs."""
    identity = _identity(token, dsn)
    with authenticated_tenant_connection(
        identity["user_id"], identity["session_epoch"],
        identity["organization_id"], dsn
    ) as (db, _, _):
        scan = db.execute(
            "SELECT target FROM scans WHERE scan_id=%s AND status='running'",
            (str(scan_id),),
        ).fetchone()
        if scan is None:
            raise LookupError("running scan not found")
    if not isinstance(inventory, dict):
        raise ValueError("inventory must be a JSON object")
    normalized_inventory = dict(inventory)
    normalized_inventory["target"] = scan["target"]
    normalized_inventory["scan_id"] = str(scan_id)
    return sync_inventory_work_items(
        identity["user_id"], identity["organization_id"], normalized_inventory,
        session_epoch=identity["session_epoch"], dsn=dsn,
    )


def finish_service_scan(token: str, scan_id: str, *, status: str,
                        asset_count: int = 0, risk_summary=None,
                        error=None, dsn=None) -> str:
    """Finish only a running scan visible in the principal's own organization."""
    identity = _identity(token, dsn)
    return finish_scan(
        identity["user_id"],
        identity["organization_id"],
        scan_id,
        session_epoch=identity["session_epoch"],
        status=status,
        asset_count=asset_count,
        risk_summary=risk_summary,
        error=error,
        dsn=dsn,
    )


def list_service_scans(token: str, *, limit: int = 50, target=None, dsn=None):
    """List scans in the principal's tenant; never accepts a caller-selected org."""
    identity = _identity(token, dsn)
    return list_scans(
        identity["user_id"],
        identity["organization_id"],
        session_epoch=identity["session_epoch"],
        limit=limit,
        target=target,
        dsn=dsn,
    )
