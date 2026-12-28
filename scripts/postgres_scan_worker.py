"""Tenant-bound PostgreSQL scan lifecycle for non-human workers.

The worker authenticates with a service-principal token, derives its user and
organization from the database record, and then uses the same session-epoch,
membership, RLS and authorized-target checks as interactive scan operations.
Callers must never supply a user_id or organization_id.
"""
from __future__ import annotations

from .postgres_service_identity import authenticate_service_principal
from .postgres_services import start_scan, finish_scan, list_scans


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
