"""One-time operator workflow for enrolling PostgreSQL-backed user MFA.

Run with a privileged migration/administration DSN. The TOTP secret is printed
only as an enrollment URI; recovery codes are printed once after the database
transaction commits. Store them in the user's approved password manager.
"""
from __future__ import annotations

import argparse
import getpass
import secrets
import sys

import pyotp
from cryptography.fernet import Fernet

from . import postgres_auth as auth
from .runtime_secrets import get_secret


def enroll(username: str, *, dsn: str, issuer: str = "Attack Surface Operations") -> None:
    user = auth.get_user(username, dsn)
    if not user or not user["active"]:
        raise LookupError("active user not found")
    key = get_secret("AST_MFA_FERNET_KEY")
    try:
        cipher = Fernet(key.encode("utf-8"))
    except (AttributeError, ValueError) as exc:
        raise RuntimeError("AST_MFA_FERNET_KEY must be a valid Fernet key") from exc

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    print("Add this account to the user's authenticator app:")
    print(totp.provisioning_uri(name=user["username"], issuer_name=issuer))
    supplied = getpass.getpass("Enter the current 6-digit authenticator code to confirm enrollment: ").strip()
    if not totp.verify(supplied, valid_window=1):
        raise ValueError("TOTP confirmation failed; no MFA changes were stored")

    recovery_codes = [secrets.token_urlsafe(12) for _ in range(10)]
    auth.enroll_mfa(
        user["id"], cipher.encrypt(secret.encode("utf-8")).decode("ascii"),
        recovery_codes, dsn,
    )
    print("\nMFA enabled. Save each recovery code now; they will not be shown again:")
    for code in recovery_codes:
        print(code)
    print("\nAll existing sessions for this user have been invalidated.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True)
    parser.add_argument("--issuer", default="Attack Surface Operations")
    args = parser.parse_args(argv)
    dsn = get_secret("AST_DATABASE_MIGRATOR_URL", required=False) or ""
    if not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_DATABASE_MIGRATOR_URL must be a PostgreSQL URL")
    try:
        enroll(args.username, dsn=dsn, issuer=args.issuer)
    except (LookupError, RuntimeError, ValueError) as exc:
        print(f"MFA enrollment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
