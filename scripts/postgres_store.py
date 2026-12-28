"""PostgreSQL connection, checksum migrations and tenant authorization primitives.

The legacy SQLite runtime remains the default until all callers are migrated. Set
AST_DATABASE_URL to a PostgreSQL DSN only for the new store APIs and migration CLI.
Use a non-owner application role; RLS is not a security boundary for table owners.
"""
from __future__ import annotations
import argparse
import hashlib
import os
import re
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations" / "postgres"


def _dsn(dsn=None):
    value = dsn or os.environ.get("AST_DATABASE_URL", "")
    if not value.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("AST_DATABASE_URL must be a PostgreSQL connection URL")
    return value


def connect(dsn=None):
    """Open a PostgreSQL connection with mapping rows and explicit transactions."""
    return psycopg.connect(_dsn(dsn), row_factory=dict_row, connect_timeout=10)


def migrate(dsn=None):
    """Apply immutable, checksum-verified SQL migrations in lexical version order."""
    with connect(dsn) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS schema_migrations(
            version TEXT PRIMARY KEY, checksum TEXT NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )""")
        for path in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql")):
            sql = path.read_text(encoding="utf-8")
            checksum = hashlib.sha256(sql.encode()).hexdigest()
            applied = db.execute("SELECT checksum FROM schema_migrations WHERE version=%s",
                                 (path.name,)).fetchone()
            if applied:
                if applied["checksum"] != checksum:
                    raise RuntimeError(f"Migration checksum mismatch: {path.name}")
                continue
            with db.transaction():
                db.execute(sql)
                db.execute("INSERT INTO schema_migrations(version,checksum) VALUES(%s,%s)",
                           (path.name, checksum))
    return [p.name for p in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.sql"))]


def require_membership(db, user_id, organization_id):
    """Verify active membership before setting tenant context; never trust a client org id alone."""
    org = str(UUID(str(organization_id)))
    db.execute("SELECT set_config('app.current_user_id',%s,true)", (str(int(user_id)),))
    row = db.execute("""SELECT m.organization_id,m.role FROM organization_memberships m
        JOIN organizations o ON o.id=m.organization_id
        WHERE m.user_id=%s AND m.organization_id=%s AND m.active=TRUE AND o.active=TRUE""",
        (int(user_id), org)).fetchone()
    if not row:
        raise PermissionError("active organization membership required")
    db.execute("SELECT set_config('app.current_org_id',%s,true)", (org,))
    return {"organization_id": org, "role": row["role"]}


@contextmanager
def tenant_connection(user_id, organization_id, dsn=None):
    """Transaction-local tenant context; reset automatically when transaction ends."""
    with connect(dsn) as db:
        with db.transaction():
            membership = require_membership(db, user_id, organization_id)
            yield db, membership


@contextmanager
def authenticated_tenant_connection(user_id, session_epoch, organization_id, dsn=None):
    """Bind a live web session and active tenant membership to one transaction.

    The user row is locked FOR SHARE until the operation commits, preventing a
    concurrent account disablement or session-epoch change from racing a
    protected tenant read/write. The caller must pass the epoch captured when
    the browser session was authenticated; no fallback to an unchecked session
    is permitted.
    """
    try:
        if (isinstance(user_id, bool) or isinstance(session_epoch, bool)
                or not isinstance(user_id, (int, str))
                or not isinstance(session_epoch, (int, str))
                or (isinstance(user_id, str) and not user_id.isdecimal())
                or (isinstance(session_epoch, str) and not session_epoch.isdecimal())):
            raise ValueError("session claims must be integer IDs and epochs")
        uid = int(user_id)
        epoch = int(session_epoch)
        if uid < 1 or epoch < 0:
            raise ValueError("session claims are out of range")
    except (TypeError, ValueError, OverflowError) as exc:
        raise PermissionError("valid authenticated session required") from exc
    with connect(dsn) as db:
        with db.transaction():
            db.execute("SELECT set_config('app.current_user_id',%s,true)", (str(uid),))
            user = db.execute(
                """SELECT id,username,role,active,session_epoch
                   FROM users WHERE id=%s FOR SHARE""",
                (uid,),
            ).fetchone()
            if (not user or not user["active"]
                    or int(user["session_epoch"]) != epoch):
                raise PermissionError("authenticated session is no longer valid")
            membership = require_membership(db, uid, organization_id)
            yield db, dict(user), membership


def normalize_target(target):
    value = str(target or "").strip().lower().rstrip(".")
    if not value or len(value) > 253 or any(c.isspace() for c in value):
        raise ValueError("invalid target")
    if "/" in value or "@" in value:
        raise ValueError("target must be a hostname, IP address or explicitly approved URL")
    return value


def authorize_target(db, organization_id, target):
    """Require a live, tenant-owned target grant before a scan or asset operation."""
    normalized = normalize_target(target)
    row = db.execute("""SELECT id FROM authorized_targets
        WHERE organization_id=%s AND normalized_target=%s AND active=TRUE
          AND (expires_at IS NULL OR expires_at>now())""",
        (str(UUID(str(organization_id))), normalized)).fetchone()
    if not row:
        raise PermissionError("target is not authorized for this organization")
    return row["id"]


def add_member(db, organization_id, user_id, role):
    if role not in {"admin", "analyst", "viewer"}:
        raise ValueError("invalid organization role")
    org = str(UUID(str(organization_id)))
    db.execute("""INSERT INTO organization_memberships(organization_id,user_id,role)
        VALUES(%s,%s,%s) ON CONFLICT(organization_id,user_id)
        DO UPDATE SET role=EXCLUDED.role,active=TRUE""", (org, int(user_id), role))


def main():
    parser = argparse.ArgumentParser(description="Apply PostgreSQL schema migrations.")
    parser.add_argument("command", choices=("migrate",))
    args = parser.parse_args()
    if args.command == "migrate":
        for version in migrate():
            print(version)


if __name__ == "__main__":
    main()
