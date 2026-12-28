"""Safe PostgreSQL custom-format backup, verification and guarded restore CLI."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import stat
import subprocess
from pathlib import Path

from psycopg.conninfo import conninfo_to_dict


def _pg_environment(dsn: str) -> tuple[dict[str, str], str]:
    if not isinstance(dsn, str) or not dsn.startswith(("postgresql://", "postgres://")):
        raise ValueError("a PostgreSQL DSN is required")
    params = conninfo_to_dict(dsn)
    if not params.get("dbname"):
        raise ValueError("DSN must identify a database")
    env = os.environ.copy()
    for key, env_key in (("host", "PGHOST"), ("port", "PGPORT"),
                         ("user", "PGUSER"), ("password", "PGPASSWORD"),
                         ("dbname", "PGDATABASE"), ("sslmode", "PGSSLMODE"),
                         ("sslrootcert", "PGSSLROOTCERT")):
        if params.get(key):
            env[env_key] = str(params[key])
    env.pop("PGSERVICE", None)
    env.pop("PGSERVICEFILE", None)
    return env, str(params["dbname"])


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def backup(dsn: str, output: str | Path) -> Path:
    env, _ = _pg_environment(dsn)
    target = Path(output).expanduser().resolve()
    if not target.parent.exists():
        target.parent.mkdir(mode=0o700, parents=True)
    if target.parent.stat().st_mode & 0o077:
        raise PermissionError("backup directory must not be accessible by group or others")
    sidecar = target.with_name(target.name + ".sha256")
    if target.exists() or sidecar.exists():
        raise FileExistsError("refusing to overwrite an existing backup or checksum")
    partial = target.with_name(target.name + ".partial")
    try:
        subprocess.run(
            ["pg_dump", "--format=custom", "--no-owner", "--no-acl",
             "--compress=6", "--file", str(partial)],
            env=env, check=True, stdin=subprocess.DEVNULL,
        )
        partial.chmod(stat.S_IRUSR | stat.S_IWUSR)
        digest = _digest(partial)
        partial.replace(target)
        side_tmp = sidecar.with_name(sidecar.name + ".partial")
        side_tmp.write_text(digest + "  " + target.name + "\n", encoding="ascii")
        side_tmp.chmod(stat.S_IRUSR | stat.S_IWUSR)
        side_tmp.replace(sidecar)
        return target
    finally:
        if partial.exists():
            partial.unlink()


def verify(backup_path: str | Path) -> Path:
    target = Path(backup_path).expanduser().resolve()
    sidecar = target.with_name(target.name + ".sha256")
    if not target.is_file() or not sidecar.is_file():
        raise FileNotFoundError("backup or SHA-256 sidecar is missing")
    fields = sidecar.read_text(encoding="ascii").split()
    if not fields:
        raise ValueError("backup SHA-256 sidecar is empty")
    expected = fields[0]
    if not hmac.compare_digest(_digest(target), expected):
        raise ValueError("backup SHA-256 verification failed")
    subprocess.run(["pg_restore", "--list", str(target)],
                   check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL)
    return target


def restore(dsn: str, backup_path: str | Path, *, confirm_target: str,
            allow_destructive_restore: bool = False) -> str:
    env, database = _pg_environment(dsn)
    if not allow_destructive_restore:
        raise PermissionError("restore requires --allow-destructive-restore")
    if confirm_target != database:
        raise PermissionError("confirmation must exactly match the destination database name")
    target = verify(backup_path)
    subprocess.run(
        ["pg_restore", "--clean", "--if-exists", "--no-owner", "--no-acl",
         "--exit-on-error", "--single-transaction", "--dbname", database, str(target)],
        env=env, check=True, stdin=subprocess.DEVNULL,
    )
    return database


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--output", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--backup", required=True)
    r = sub.add_parser("restore")
    r.add_argument("--backup", required=True)
    r.add_argument("--confirm-target", required=True)
    r.add_argument("--allow-destructive-restore", action="store_true")
    args = parser.parse_args()
    dsn = os.environ.get("AST_DATABASE_URL", "")
    if args.command == "backup":
        print(backup(dsn, args.output))
    elif args.command == "verify":
        print(verify(args.backup))
    else:
        print(restore(dsn, args.backup, confirm_target=args.confirm_target,
                      allow_destructive_restore=args.allow_destructive_restore))


if __name__ == "__main__":
    main()
