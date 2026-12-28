"""PostgreSQL-backed authentication primitives for the staged web cutover.

All operations are transaction-safe and use the same PostgreSQL user records,
session_epoch, and tenant membership tables as the tenant service layer.
The Flask console remains on SQLite until its complete request lifecycle is
migrated; do not mix these APIs with the SQLite session store.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

try:
    from .postgres_store import connect
except ImportError:
    from postgres_store import connect


def get_user(username, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """SELECT id,username,email,password_hash,role,active,mfa_secret,
                      mfa_enabled,session_epoch
               FROM users WHERE username=%s""",
            (str(username).strip(),),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """SELECT id,username,email,role,active,mfa_secret,mfa_enabled,
                      session_epoch FROM users WHERE id=%s""",
            (int(user_id),),
        ).fetchone()
        return dict(row) if row else None


def session_is_valid(user_id, session_epoch, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            "SELECT active,session_epoch FROM users WHERE id=%s",
            (int(user_id),),
        ).fetchone()
        return bool(row and row["active"] and
                    int(row["session_epoch"]) == int(session_epoch))


def record_successful_login(user_id, dsn=None):
    with connect(dsn) as db:
        db.execute(
            "UPDATE users SET last_login=now() WHERE id=%s AND active=TRUE",
            (int(user_id),),
        )


def login_is_locked(identity, *, limit=5, window_minutes=15, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """SELECT failures,window_started,locked_until
               FROM login_attempts WHERE identity=%s""",
            (str(identity),),
        ).fetchone()
        if not row:
            return False
        if row["locked_until"] and row["locked_until"] > datetime.now(timezone.utc):
            return True
        if row["window_started"] < datetime.now(timezone.utc) - timedelta(minutes=window_minutes):
            db.execute("DELETE FROM login_attempts WHERE identity=%s", (str(identity),))
            return False
        return int(row["failures"]) >= int(limit)


def record_login_failure(identity, *, limit=5, window_minutes=15,
                         lock_minutes=15, dsn=None):
    with connect(dsn) as db:
        db.execute(
            """INSERT INTO login_attempts(identity,failures,window_started)
               VALUES(%s,0,now()) ON CONFLICT(identity) DO NOTHING""",
            (str(identity),),
        )
        row = db.execute(
            """SELECT failures,window_started FROM login_attempts
               WHERE identity=%s FOR UPDATE""",
            (str(identity),),
        ).fetchone()
        expired = row["window_started"] < datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        failures = 1 if expired else int(row["failures"]) + 1
        locked_until = (datetime.now(timezone.utc) + timedelta(minutes=lock_minutes)
                        if failures >= int(limit) else None)
        db.execute(
            """UPDATE login_attempts SET failures=%s,window_started=%s,locked_until=%s
               WHERE identity=%s""",
            (failures, datetime.now(timezone.utc) if expired else row["window_started"],
             locked_until, str(identity)),
        )
        return failures, locked_until


def clear_login_failures(identity, dsn=None):
    with connect(dsn) as db:
        db.execute("DELETE FROM login_attempts WHERE identity=%s", (str(identity),))


def issue_password_reset(user_id, *, ttl_minutes=30, dsn=None):
    if (not isinstance(ttl_minutes, int) or isinstance(ttl_minutes, bool)
            or not 1 <= ttl_minutes <= 1440):
        raise ValueError("password-reset lifetime must be between 1 and 1440 minutes")
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect(dsn) as db:
        db.execute(
            """UPDATE password_reset_tokens SET used_at=now()
               WHERE user_id=%s AND used_at IS NULL""",
            (int(user_id),),
        )
        db.execute(
            """INSERT INTO password_reset_tokens(token_hash,user_id,expires_at)
               SELECT %s,id,now()+(%s * interval '1 minute')
               FROM users WHERE id=%s AND active=TRUE""",
            (digest, int(ttl_minutes), int(user_id)),
        )
        if db.execute("SELECT 1 FROM password_reset_tokens WHERE token_hash=%s",
                      (digest,)).fetchone() is None:
            raise LookupError("active user not found")
    return token


def consume_password_reset(token, new_password, hash_password, dsn=None):
    if len(new_password) < 14:
        raise ValueError("password must be at least 14 characters")
    digest = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
    password_hash = hash_password(new_password)
    with connect(dsn) as db:
        row = db.execute(
            """SELECT user_id,expires_at,used_at FROM password_reset_tokens
               WHERE token_hash=%s FOR UPDATE""",
            (digest,),
        ).fetchone()
        if (not row or row["used_at"] is not None or
                row["expires_at"] <= datetime.now(timezone.utc)):
            raise ValueError("invalid or expired reset token")
        changed = db.execute(
            """UPDATE users SET password_hash=%s,session_epoch=session_epoch+1
               WHERE id=%s AND active=TRUE RETURNING id""",
            (password_hash, row["user_id"]),
        ).fetchone()
        if not changed:
            raise ValueError("account is inactive")
        db.execute(
            "UPDATE password_reset_tokens SET used_at=now() WHERE token_hash=%s",
            (digest,),
        )
        db.execute("DELETE FROM login_attempts")


def set_mfa_secret(user_id, encrypted_secret, *, enabled=True, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """UPDATE users SET mfa_secret=%s,mfa_enabled=%s,
               session_epoch=session_epoch+1
               WHERE id=%s AND active=TRUE RETURNING id""",
            (encrypted_secret, bool(enabled), int(user_id)),
        ).fetchone()
        if not row:
            raise LookupError("active user not found")


def get_mfa_secret(user_id, dsn=None):
    with connect(dsn) as db:
        row = db.execute(
            """SELECT mfa_secret,mfa_enabled FROM users
               WHERE id=%s AND active=TRUE""",
            (int(user_id),),
        ).fetchone()
        return (row["mfa_secret"], bool(row["mfa_enabled"])) if row else (None, False)


def replace_recovery_codes(user_id, codes, dsn=None):
    if codes is None or isinstance(codes, (str, bytes)):
        raise ValueError("recovery codes must be a collection of 1 to 10 strings")
    try:
        values = list(codes)
    except TypeError as exc:
        raise ValueError("recovery codes must be an iterable of strings") from exc
    if not 1 <= len(values) <= 10:
        raise ValueError("provide between 1 and 10 recovery codes")
    if any(not isinstance(code, str) or not code.strip() for code in values):
        raise ValueError("recovery codes must be non-empty strings")
    normalized = [code.strip() for code in values]
    hashes = [hashlib.sha256(code.encode("utf-8")).hexdigest()
              for code in normalized]
    if len(hashes) != len(set(hashes)):
        raise ValueError("recovery codes must be unique")
    with connect(dsn) as db:
        user = db.execute(
            """UPDATE users SET session_epoch=session_epoch+1
               WHERE id=%s AND active=TRUE RETURNING id""",
            (int(user_id),),
        ).fetchone()
        if not user:
            raise LookupError("active user not found")
        db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=%s", (int(user_id),))
        for digest in hashes:
            db.execute(
                "INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES(%s,%s)",
                (int(user_id), digest),
            )


def consume_recovery_code(user_id, code, dsn=None):
    digest = hashlib.sha256(str(code or "").strip().encode("utf-8")).hexdigest()
    with connect(dsn) as db:
        row = db.execute(
            """UPDATE mfa_recovery_codes SET used_at=now()
               WHERE user_id=%s AND code_hash=%s AND used_at IS NULL
               RETURNING user_id""",
            (int(user_id), digest),
        ).fetchone()
        return bool(row)


def list_user_organizations(user_id, dsn=None):
    """Return only active memberships; organization RLS uses this verified user context."""
    with connect(dsn) as db:
        with db.transaction():
            db.execute("SELECT set_config('app.current_user_id',%s,true)",
                       (str(int(user_id)),))
            rows = db.execute(
                """SELECT o.id,o.slug,o.display_name,m.role
                   FROM organization_memberships m
                   JOIN organizations o ON o.id=m.organization_id
                   WHERE m.user_id=%s AND m.active=TRUE AND o.active=TRUE
                   ORDER BY o.display_name,o.slug""",
                (int(user_id),),
            ).fetchall()
            return [dict(row) for row in rows]


def enroll_mfa(user_id, encrypted_secret, recovery_codes, dsn=None):
    """Atomically enable MFA, rotate recovery codes, and invalidate sessions."""
    if not isinstance(encrypted_secret, str) or not encrypted_secret.strip():
        raise ValueError("encrypted MFA secret is required")
    if recovery_codes is None or isinstance(recovery_codes, (str, bytes)):
        raise ValueError("recovery codes must be a collection of 1 to 10 strings")
    try:
        values = [code.strip() if isinstance(code, str) else "" for code in recovery_codes]
    except TypeError as exc:
        raise ValueError("recovery codes must be an iterable of strings") from exc
    if not 1 <= len(values) <= 10 or any(not code for code in values):
        raise ValueError("provide 1 to 10 non-empty recovery codes")
    hashes = [hashlib.sha256(code.encode("utf-8")).hexdigest() for code in values]
    if len(hashes) != len(set(hashes)):
        raise ValueError("recovery codes must be unique")
    with connect(dsn) as db:
        row = db.execute(
            """UPDATE users SET mfa_secret=%s,mfa_enabled=TRUE,
               session_epoch=session_epoch+1
               WHERE id=%s AND active=TRUE RETURNING id""",
            (encrypted_secret, int(user_id)),
        ).fetchone()
        if not row:
            raise LookupError("active user not found")
        db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=%s", (int(user_id),))
        for digest in hashes:
            db.execute(
                "INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES(%s,%s)",
                (int(user_id), digest),
            )
