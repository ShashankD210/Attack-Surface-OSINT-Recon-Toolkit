"""Copy and verify age-encrypted PostgreSQL backups through an external rclone remote.

The remote's credentials/configuration and immutable-retention policy remain
owned by deployment operations. This module never uploads plaintext dumps.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path

from .postgres_encrypted_backup import verify


_REMOTE = re.compile(r"^[A-Za-z0-9_.-]+:")


def _destination(value: str) -> str:
    value = str(value or "").strip()
    if (not _REMOTE.match(value) or "://" in value or any(ch in value for ch in "\r\n\x00")
            or any(part == ".." for part in value.split("/"))):
        raise ValueError("destination must be a configured rclone remote path without traversal")
    return value.rstrip("/")


def _run_rclone(*args: str) -> None:
    try:
        subprocess.run(["rclone", *args], check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError as exc:
        raise RuntimeError("rclone is required for offsite backup operations") from exc
    except subprocess.CalledProcessError as exc:
        raise RuntimeError("rclone offsite operation failed; inspect the remote configuration securely") from exc


def upload(backup_path: str | Path, destination: str, *, identity_file: str) -> dict:
    archive = Path(backup_path)
    if archive.suffix != ".age" or not archive.is_file() or archive.is_symlink():
        raise ValueError("only an existing .age encrypted archive may be uploaded")
    sidecar = archive.with_suffix(archive.suffix + ".sha256")
    if not sidecar.is_file() or sidecar.is_symlink():
        raise ValueError("encrypted archive checksum sidecar is required")
    verify(archive, identity_file=identity_file)
    remote = _destination(destination)
    remote_archive = remote + "/" + archive.name
    remote_sidecar = remote_archive + ".sha256"
    # Immutable prevents an operator mistake or concurrent run from replacing
    # an existing remote object with different ciphertext.
    _run_rclone("copyto", "--immutable", str(archive), remote_archive)
    _run_rclone("copyto", "--immutable", str(sidecar), remote_sidecar)
    return verify_remote(archive.name, remote, identity_file=identity_file)


def verify_remote(filename: str, destination: str, *, identity_file: str) -> dict:
    if not filename.endswith(".age") or Path(filename).name != filename:
        raise ValueError("remote backup filename must be a simple .age basename")
    remote = _destination(destination)
    with tempfile.TemporaryDirectory(prefix="ast-offsite-") as work:
        local_archive = Path(work) / filename
        local_sidecar = Path(work) / (filename + ".sha256")
        _run_rclone("copyto", remote + "/" + filename, str(local_archive))
        _run_rclone("copyto", remote + "/" + filename + ".sha256", str(local_sidecar))
        verify(local_archive, identity_file=identity_file)
    return {"status": "verified", "filename": filename, "destination": remote,
            "ciphertext_and_archive_validation": "passed"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    up = sub.add_parser("upload")
    up.add_argument("--backup", required=True)
    up.add_argument("--destination", default=os.environ.get("AST_BACKUP_OFFSITE_DESTINATION", ""))
    up.add_argument("--identity-file", default=os.environ.get("AST_BACKUP_AGE_IDENTITY_FILE", ""))
    check = sub.add_parser("verify-remote")
    check.add_argument("--filename", required=True)
    check.add_argument("--destination", default=os.environ.get("AST_BACKUP_OFFSITE_DESTINATION", ""))
    check.add_argument("--identity-file", default=os.environ.get("AST_BACKUP_AGE_IDENTITY_FILE", ""))
    args = parser.parse_args(argv)
    if not args.identity_file:
        parser.error("AST_BACKUP_AGE_IDENTITY_FILE or --identity-file is required")
    if args.command == "upload":
        result = upload(args.backup, args.destination, identity_file=args.identity_file)
    else:
        result = verify_remote(args.filename, args.destination, identity_file=args.identity_file)
    print(result)


if __name__ == "__main__":
    main()
