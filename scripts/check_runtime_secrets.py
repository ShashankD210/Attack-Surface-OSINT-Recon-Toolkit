"""Fail-closed preflight for systemd-mounted runtime credentials.

Only credential names and validation failures are printed. Secret values are
never read into logs or included in diagnostics.
"""
from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path

ROLE_SECRETS = {
    "web": (
        "AST_DATABASE_URL",
        "AST_WEB_SECRET_KEY",
        "AST_MFA_FERNET_KEY",
        "AST_SMTP_HOST",
        "AST_SMTP_FROM",
        "AST_SMTP_USERNAME",
        "AST_SMTP_PASSWORD",
        "AST_PUBLIC_BASE_URL",
    ),
    "outbox": (
        "AST_DATABASE_URL",
        "AST_WORKER_TOKEN",
        "AST_JIRA_BASE_URL",
        "AST_JIRA_EMAIL",
        "AST_JIRA_API_TOKEN",
        "AST_JIRA_PROJECT_KEY",
        "AST_SERVICENOW_BASE_URL",
        "AST_SERVICENOW_USERNAME",
        "AST_SERVICENOW_PASSWORD",
    ),
    "scheduler": ("AST_DATABASE_URL", "AST_SCHEDULER_TOKEN"),
}


def validate_credentials(directory: str | Path, role: str) -> list[str]:
    """Return safe diagnostic strings for missing or unsafe credential files."""
    if role not in ROLE_SECRETS:
        raise ValueError("unsupported service role")
    root = Path(directory)
    if not root.is_absolute():
        return ["AST_CREDENTIALS_DIR must be an absolute path"]
    try:
        root_stat = root.lstat()
    except OSError:
        return ["credential directory is unavailable"]
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        return ["credential path must be a real directory, not a symlink"]
    if root_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return ["credential directory must not be group/world writable"]

    errors: list[str] = []
    for name in ROLE_SECRETS[role]:
        path = root / name
        try:
            info = path.lstat()
        except OSError:
            errors.append(f"missing credential file: {name}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            errors.append(f"credential must be a regular non-symlink file: {name}")
            continue
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            errors.append(f"credential file has group/world permissions: {name}")
            continue
        if info.st_size > 65536:
            errors.append(f"credential file is unexpectedly large: {name}")
            continue
        try:
            data = path.read_bytes()
        except OSError:
            errors.append(f"credential file is not readable: {name}")
            continue
        if b"\x00" in data:
            errors.append(f"credential file contains invalid NUL bytes: {name}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=sorted(ROLE_SECRETS), required=True)
    args = parser.parse_args(argv)
    directory = os.environ.get("AST_CREDENTIALS_DIR", "").strip()
    if not directory:
        print("AST_CREDENTIALS_DIR is not configured", file=sys.stderr)
        return 2
    errors = validate_credentials(directory, args.role)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"Runtime credential preflight passed for {args.role}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
