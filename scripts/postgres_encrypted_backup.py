"""Age-encrypted PostgreSQL backup, verification and guarded restore.

The age recipient is public configuration; the identity file is supplied by the
runtime secret manager and is never copied into the repository or backup.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from .postgres_backup import _pg_environment


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_mode & 0o077:
        raise PermissionError("backup directory must not be accessible by group or others")


def _identity_file(value: str | Path) -> Path:
    supplied = Path(value).expanduser()
    if supplied.is_symlink():
        raise PermissionError("age identity file must not be a symbolic link")
    identity = supplied.resolve()
    if not identity.is_file() or not stat.S_ISREG(identity.stat().st_mode):
        raise FileNotFoundError("age identity file is missing or is not a regular file")
    if identity.stat().st_mode & 0o077:
        raise PermissionError("age identity file must not be accessible by group or others")
    return identity


def backup(dsn: str, output: str | Path, *, recipient: str) -> Path:
    if not isinstance(recipient, str) or not recipient.strip():
        raise ValueError("an age recipient is required")
    env, _ = _pg_environment(dsn)
    target = Path(output).expanduser().resolve()
    _private_directory(target.parent)
    sidecar = target.with_name(target.name + ".sha256")
    if target.exists() or sidecar.exists():
        raise FileExistsError("refusing to overwrite an existing encrypted backup or checksum")

    published_archive = False
    with tempfile.TemporaryDirectory(prefix=".ast-age-", dir=target.parent) as work:
        work_dir = Path(work)
        plain = work_dir / "database.dump"
        encrypted = work_dir / "database.dump.age"
        side_tmp = work_dir / "database.dump.age.sha256"
        subprocess.run(
            ["pg_dump", "--format=custom", "--no-owner", "--no-acl",
             "--compress=6", "--file", str(plain)],
            env=env, check=True, stdin=subprocess.DEVNULL,
        )
        subprocess.run(
            ["age", "--encrypt", "--recipient", recipient.strip(),
             "--output", str(encrypted), str(plain)],
            check=True, stdin=subprocess.DEVNULL,
        )
        if not encrypted.is_file() or encrypted.stat().st_size == 0:
            raise RuntimeError("age did not produce a non-empty encrypted archive")
        encrypted.chmod(stat.S_IRUSR | stat.S_IWUSR)
        digest = _digest(encrypted)
        side_tmp.write_text(digest + "  " + target.name + "\n", encoding="ascii")
        side_tmp.chmod(stat.S_IRUSR | stat.S_IWUSR)
        try:
            # Hard-link publication is atomic and fails rather than replacing an
            # existing path, including when two backup jobs race.
            os.link(encrypted, target)
            published_archive = True
            os.link(side_tmp, sidecar)
        except FileExistsError:
            if published_archive:
                target.unlink(missing_ok=True)
            raise FileExistsError("refusing to overwrite an existing encrypted backup or checksum")
        except Exception:
            if published_archive:
                target.unlink(missing_ok=True)
            raise
    return target


def verify(backup_path: str | Path, *, identity_file: str | Path) -> Path:
    target = Path(backup_path).expanduser().resolve()
    sidecar = target.with_name(target.name + ".sha256")
    if not target.is_file() or not sidecar.is_file():
        raise FileNotFoundError("encrypted backup or SHA-256 sidecar is missing")
    fields = sidecar.read_text(encoding="ascii").split()
    if (len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{64}", fields[0])
            or fields[1] != target.name):
        raise ValueError("encrypted backup SHA-256 sidecar is malformed or names a different archive")
    if not hmac.compare_digest(_digest(target), fields[0]):
        raise ValueError("encrypted backup SHA-256 verification failed")
    identity = _identity_file(identity_file)
    with tempfile.TemporaryDirectory(prefix=".ast-verify-", dir=target.parent) as work:
        plain = Path(work) / "verified.dump"
        subprocess.run(
            ["age", "--decrypt", "--identity", str(identity),
             "--output", str(plain), str(target)],
            check=True, stdin=subprocess.DEVNULL,
        )
        subprocess.run(
            ["pg_restore", "--list", str(plain)],
            check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        )
    return target


def restore(dsn: str, backup_path: str | Path, *, identity_file: str | Path,
            confirm_target: str, allow_destructive_restore: bool = False) -> str:
    env, database = _pg_environment(dsn)
    if not allow_destructive_restore:
        raise PermissionError("restore requires explicit destructive confirmation")
    if confirm_target != database:
        raise PermissionError("confirmation must exactly match the destination database name")
    target = verify(backup_path, identity_file=identity_file)
    identity = _identity_file(identity_file)
    with tempfile.TemporaryDirectory(prefix=".ast-restore-", dir=target.parent) as work:
        plain = Path(work) / "restore.dump"
        subprocess.run(
            ["age", "--decrypt", "--identity", str(identity),
             "--output", str(plain), str(target)],
            check=True, stdin=subprocess.DEVNULL,
        )
        subprocess.run(
            ["pg_restore", "--clean", "--if-exists", "--no-owner", "--no-acl",
             "--exit-on-error", "--single-transaction", "--dbname", database, str(plain)],
            env=env, check=True, stdin=subprocess.DEVNULL,
        )
    return database


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--output", required=True)
    b.add_argument("--recipient", default=os.environ.get("AST_BACKUP_AGE_RECIPIENT", ""))
    v = sub.add_parser("verify")
    v.add_argument("--backup", required=True)
    v.add_argument("--identity-file", default=os.environ.get("AST_BACKUP_AGE_IDENTITY_FILE", ""))
    r = sub.add_parser("restore")
    r.add_argument("--backup", required=True)
    r.add_argument("--identity-file", default=os.environ.get("AST_BACKUP_AGE_IDENTITY_FILE", ""))
    r.add_argument("--confirm-target", required=True)
    r.add_argument("--allow-destructive-restore", action="store_true")
    args = parser.parse_args()
    dsn = os.environ.get("AST_DATABASE_URL", "")
    if args.command == "backup":
        print(backup(dsn, args.output, recipient=args.recipient))
    elif args.command == "verify":
        print(verify(args.backup, identity_file=args.identity_file))
    else:
        print(restore(dsn, args.backup, identity_file=args.identity_file,
                      confirm_target=args.confirm_target,
                      allow_destructive_restore=args.allow_destructive_restore))


if __name__ == "__main__":
    main()
