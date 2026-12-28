"""Verified, opt-in SQLite snapshot export and PostgreSQL import.

Snapshots contain credential hashes and encrypted MFA secrets. They are written
with owner-only permissions and must be transferred/stored as sensitive backups.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from psycopg.types.json import Jsonb

try:
    from .postgres_store import connect
except ImportError:
    from postgres_store import connect

PLATFORM_TABLES = (
    "users", "work_items", "audit_events", "login_attempts",
    "password_reset_tokens", "mfa_recovery_codes",
    "integration_links", "integration_attempts",
)


def _sqlite_rows(path, table):
    if not path:
        return []
    p = Path(path)
    if not p.exists():
        return []
    with sqlite3.connect(p) as db:
        db.row_factory = sqlite3.Row
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        if not exists:
            return []
        return [dict(row) for row in db.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()]


def _digest(rows):
    raw = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def export_snapshot(platform_db, scan_db, output_path):
    """Export source tables with per-table row counts and SHA-256 checksums."""
    tables = {name: _sqlite_rows(platform_db, name) for name in PLATFORM_TABLES}
    tables["scans"] = _sqlite_rows(scan_db, "scans")
    checksums = {name: _digest(rows) for name, rows in tables.items()}
    payload = {"format_version": 1, "tables": tables, "checksums": checksums}
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")
    try:
        output.chmod(0o600)
    except OSError:
        pass
    return {"path": str(output), "tables": {name: {"rows": len(rows), "sha256": checksums[name]}
                                             for name, rows in tables.items()}}


def load_verified_snapshot(snapshot_path):
    payload = json.loads(Path(snapshot_path).read_text(encoding="utf-8"))
    if payload.get("format_version") != 1 or not isinstance(payload.get("tables"), dict):
        raise ValueError("unsupported SQLite snapshot format")
    for name, rows in payload["tables"].items():
        if not isinstance(rows, list) or payload.get("checksums", {}).get(name) != _digest(rows):
            raise ValueError(f"snapshot checksum mismatch: {name}")
    return payload


def import_snapshot(snapshot_path, dsn=None, apply=False):
    """Dry-run by default. Apply only to a fresh, migrated PostgreSQL database."""
    payload = load_verified_snapshot(snapshot_path)
    counts = {name: len(rows) for name, rows in payload["tables"].items()}
    if not apply:
        return {"mode": "dry-run", "rows": counts}
    with connect(dsn) as db:
        legacy = db.execute("SELECT id FROM organizations WHERE slug='legacy-workspace'").fetchone()
        if not legacy:
            raise RuntimeError("PostgreSQL tenant migrations must be applied before import")
        org_id = legacy["id"]
        org_count = db.execute("SELECT COUNT(*) AS n FROM organizations").fetchone()["n"]
        if org_count != 1:
            raise RuntimeError("refusing import: destination must contain only the seeded legacy organization")
        targets = ("users", "work_items", "audit_events", "scans", "login_attempts",
                   "password_reset_tokens", "mfa_recovery_codes", "integration_links", "integration_attempts")
        for table in (*targets, "organization_memberships", "authorized_targets"):
            count = db.execute(f'SELECT COUNT(*) AS n FROM "{table}"').fetchone()["n"]
            if count:
                raise RuntimeError(f"refusing import: target table {table} is not empty")
        with db.transaction():
            # Preserve account IDs and referential order.
            for source_table in ("users", "work_items", "audit_events", "scans", "login_attempts",
                                 "password_reset_tokens", "mfa_recovery_codes",
                                 "integration_links", "integration_attempts"):
                for source in payload["tables"].get(source_table, []):
                    row = dict(source)
                    if source_table in {"work_items", "audit_events", "scans", "integration_links", "integration_attempts"}:
                        row["organization_id"] = org_id
                    if source_table == "users":
                        row.setdefault("email", None)
                        row.setdefault("mfa_secret", None)
                        row.setdefault("mfa_enabled", 0)
                        row.setdefault("session_epoch", 0)
                        row["active"] = bool(row.get("active", 1))
                        row["mfa_enabled"] = bool(row["mfa_enabled"])
                    if source_table == "audit_events":
                        row["details"] = Jsonb(json.loads(row.get("details") or "{}"))
                    if source_table == "scans":
                        row["risk_summary"] = Jsonb(json.loads(row.get("risk_summary") or "{}"))
                    if source_table in {"integration_links", "integration_attempts"}:
                        if source_table == "integration_attempts":
                            row.setdefault("status", "unknown")
                            row.setdefault("created_at", row.get("updated_at"))
                            row.setdefault("updated_at", row.get("created_at"))
                    columns = list(row)
                    placeholders = ",".join(["%s"] * len(columns))
                    column_sql = ",".join(f'"{column}"' for column in columns)
                    db.execute(f'INSERT INTO "{source_table}" ({column_sql}) VALUES ({placeholders})',
                               tuple(row[column] for column in columns))
            db.execute("""INSERT INTO organization_memberships(organization_id,user_id,role)
                SELECT %s,id,role FROM users ON CONFLICT(organization_id,user_id) DO NOTHING""", (org_id,))
            for table in targets:
                imported = db.execute(f'SELECT COUNT(*) AS n FROM "{table}"').fetchone()["n"]
                if imported != counts.get(table, 0):
                    raise RuntimeError(f"post-import row-count mismatch for {table}: {imported}")
            for table in ("users", "work_items", "audit_events"):
                db.execute(f"""SELECT setval(pg_get_serial_sequence('{table}','id'),
                    GREATEST(COALESCE((SELECT MAX(id) FROM "{table}"),1),1),
                    EXISTS(SELECT 1 FROM "{table}"))""")
    return {"mode": "applied", "rows": counts}


def main():
    parser = argparse.ArgumentParser(description="Export SQLite platform data and import to PostgreSQL.")
    parser.add_argument("--platform-db", default="reports/platform.sqlite3")
    parser.add_argument("--scan-db", default="reports/scan-history.sqlite3")
    parser.add_argument("--snapshot", default="reports/sqlite-migration-snapshot.json")
    parser.add_argument("--apply", action="store_true", help="import into a fresh migrated PostgreSQL database")
    args = parser.parse_args()
    if not args.apply:
        print(json.dumps(export_snapshot(args.platform_db, args.scan_db, args.snapshot), indent=2))
        print("Export only. Verify the snapshot and take a PostgreSQL backup before a separate --apply import.")
        return
    print(json.dumps(import_snapshot(args.snapshot, os.environ.get("AST_DATABASE_URL"), apply=True), indent=2))


if __name__ == "__main__":
    main()
