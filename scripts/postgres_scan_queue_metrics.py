"""Emit tenant-scoped scan queue metrics in Prometheus text exposition format.

Run as a dedicated service principal for one organization. Metrics deliberately
omit tenant IDs, targets, usernames, job IDs and other customer identifiers.
"""
from __future__ import annotations

import argparse
import sys

from .postgres_service_identity import authenticate_service_principal
from .postgres_store import authenticated_tenant_connection
from .runtime_secrets import get_secret

_ALLOWED_STATUSES = {"queued", "leased", "completed", "failed", "dead", "cancelled"}


def render_metrics(token: str, *, dsn: str) -> str:
    identity = authenticate_service_principal(token, dsn)
    if identity is None:
        raise PermissionError("active tenant-bound service identity required")
    with authenticated_tenant_connection(
        identity["user_id"], identity["session_epoch"],
        identity["organization_id"], dsn,
    ) as (db, _, membership):
        if membership["role"] not in {"admin", "analyst"}:
            raise PermissionError("organization analyst or admin role required")
        rows = db.execute(
            "SELECT status,count(*) AS jobs FROM scan_jobs GROUP BY status"
        ).fetchall()
        oldest = db.execute(
            """SELECT COALESCE(EXTRACT(EPOCH FROM (now()-MIN(created_at))),0) AS age
               FROM scan_jobs WHERE status='queued'"""
        ).fetchone()["age"]
        expired = db.execute(
            """SELECT count(*) AS jobs FROM scan_jobs
               WHERE status='leased' AND lease_until<=now()"""
        ).fetchone()["jobs"]
        dead = db.execute(
            "SELECT count(*) AS jobs FROM scan_jobs WHERE status='dead'"
        ).fetchone()["jobs"]

    values = {status: 0 for status in _ALLOWED_STATUSES}
    for row in rows:
        status = str(row["status"])
        if status in values:
            values[status] = int(row["jobs"])
    lines = [
        "# HELP ast_scan_queue_jobs Current tenant queue jobs by lifecycle status.",
        "# TYPE ast_scan_queue_jobs gauge",
    ]
    lines.extend(
        f'ast_scan_queue_jobs{{status="{status}"}} {values[status]}'
        for status in sorted(values)
    )
    lines.extend([
        "# HELP ast_scan_queue_oldest_queued_seconds Age of the oldest queued job.",
        "# TYPE ast_scan_queue_oldest_queued_seconds gauge",
        f"ast_scan_queue_oldest_queued_seconds {max(0, float(oldest or 0)):.3f}",
        "# HELP ast_scan_queue_expired_leases Number of expired leases not yet reclaimed.",
        "# TYPE ast_scan_queue_expired_leases gauge",
        f"ast_scan_queue_expired_leases {int(expired)}",
        "# HELP ast_scan_queue_dead_jobs Number of dead-lettered jobs.",
        "# TYPE ast_scan_queue_dead_jobs gauge",
        f"ast_scan_queue_dead_jobs {int(dead)}",
        "",
    ])
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", help="write atomically to a Prometheus textfile collector path")
    args = parser.parse_args(argv)
    token = get_secret("AST_SCAN_WORKER_TOKEN", required=False) or ""
    dsn = get_secret("AST_DATABASE_URL", required=False) or ""
    if not token or not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_SCAN_WORKER_TOKEN and AST_DATABASE_URL are required")
    content = render_metrics(token, dsn=dsn)
    if not args.output:
        sys.stdout.write(content)
        return 0

    from pathlib import Path
    import os
    import tempfile

    target = Path(args.output).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    fd, temporary = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp", dir=target.parent)
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
