"""Authentication hardening helpers: throttling, reset tokens and TOTP MFA."""
import hashlib
import secrets
import os
from cryptography.fernet import Fernet
import pyotp
from datetime import datetime, timedelta, timezone

from .platform_services import connect, init_db, now


def _utc():
    return datetime.now(timezone.utc)


def init_auth_schema(path=None):
    init_db(path)
    with connect(path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS login_attempts(
          identity TEXT PRIMARY KEY, failures INTEGER NOT NULL,
          window_started TEXT NOT NULL, locked_until TEXT
        );
        CREATE TABLE IF NOT EXISTS password_reset_attempts(
          identity TEXT PRIMARY KEY, failures INTEGER NOT NULL,
          window_started TEXT NOT NULL, locked_until TEXT
        );
        CREATE TABLE IF NOT EXISTS password_reset_tokens(
          token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
          expires_at TEXT NOT NULL, used_at TEXT,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS mfa_recovery_codes(
          user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used_at TEXT,
          PRIMARY KEY(user_id,code_hash),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        columns = {row[1] for row in db.execute("PRAGMA table_info(users)")}
        if "mfa_secret" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN mfa_secret TEXT")
        if "mfa_enabled" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0")


def login_is_locked(identity, path=None, limit=5, window_minutes=15):
    init_auth_schema(path)
    with connect(path) as db:
        row = db.execute("SELECT failures,window_started,locked_until FROM login_attempts WHERE identity=?", (identity,)).fetchone()
        if not row:
            return False
        current = _utc()
        if row["locked_until"]:
            try:
                if datetime.fromisoformat(row["locked_until"]) > current:
                    return True
            except ValueError:
                pass
        try:
            started = datetime.fromisoformat(row["window_started"])
        except ValueError:
            started = current
        if current - started > timedelta(minutes=window_minutes):
            db.execute("DELETE FROM login_attempts WHERE identity=?", (identity,))
            return False
        return int(row["failures"]) >= limit


def record_login_failure(identity, path=None, limit=5, window_minutes=15, lock_minutes=15):
    init_auth_schema(path)
    current = _utc()
    with connect(path) as db:
        row = db.execute("SELECT failures,window_started FROM login_attempts WHERE identity=?", (identity,)).fetchone()
        try:
            started = datetime.fromisoformat(row["window_started"]) if row else current
        except ValueError:
            started = current
        failures = (int(row["failures"]) + 1) if row and current - started <= timedelta(minutes=window_minutes) else 1
        if failures == 1:
            started = current
        locked_until = (current + timedelta(minutes=lock_minutes)).isoformat() if failures >= limit else None
        db.execute("""INSERT INTO login_attempts(identity,failures,window_started,locked_until)
          VALUES(?,?,?,?) ON CONFLICT(identity) DO UPDATE SET failures=excluded.failures,
          window_started=excluded.window_started,locked_until=excluded.locked_until""",
          (identity, failures, started.isoformat(), locked_until))


def clear_login_failures(identity, path=None):
    init_auth_schema(path)
    with connect(path) as db:
        db.execute("DELETE FROM login_attempts WHERE identity=?", (identity,))


def issue_password_reset(user_id, path=None, ttl_minutes=30):
    init_auth_schema(path)
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    expires = (_utc() + timedelta(minutes=ttl_minutes)).isoformat()
    with connect(path) as db:
        db.execute("UPDATE password_reset_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL", (now(), int(user_id)))
        db.execute("INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES(?,?,?)",
                   (digest, int(user_id), expires))
    return token


def consume_password_reset(token, new_password, hash_password, path=None):
    if len(new_password) < 14:
        raise ValueError("password must be at least 14 characters")
    init_auth_schema(path)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with connect(path) as db:
        row = db.execute("SELECT user_id,expires_at,used_at FROM password_reset_tokens WHERE token_hash=?", (digest,)).fetchone()
        if not row or row["used_at"] or datetime.fromisoformat(row["expires_at"]) <= _utc():
            raise ValueError("invalid or expired reset token")
        db.execute("UPDATE users SET password_hash=?,session_epoch=session_epoch+1 WHERE id=?", (hash_password(new_password), row["user_id"]))
        db.execute("UPDATE password_reset_tokens SET used_at=? WHERE token_hash=?", (now(), digest))
        db.execute("DELETE FROM login_attempts")


def set_totp_secret(username, encrypted_secret, path=None):
    init_auth_schema(path)
    with connect(path) as db:
        cur = db.execute("UPDATE users SET mfa_secret=?,mfa_enabled=1 WHERE username=? AND active=1",
                         (encrypted_secret, username))
        if not cur.rowcount:
            raise LookupError("active user not found")


def _fernet():
    key = os.environ.get("AST_MFA_FERNET_KEY", "")
    if not key:
        raise RuntimeError("AST_MFA_FERNET_KEY is required for MFA secret encryption.")
    try:
        return Fernet(key.encode())
    except Exception as exc:
        raise RuntimeError("AST_MFA_FERNET_KEY must be a valid Fernet key.") from exc


def enroll_totp(username, path=None):
    secret = pyotp.random_base32()
    encrypted = _fernet().encrypt(secret.encode()).decode()
    set_totp_secret(username, encrypted, path)
    with connect(path) as db:
        user = db.execute("SELECT id FROM users WHERE username=? AND active=1", (username,)).fetchone()
    codes = create_recovery_codes(user["id"], path)
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="Attack Surface Toolkit")
    return uri, codes


def create_recovery_codes(user_id, path=None, count=10):
    init_auth_schema(path)
    codes = [secrets.token_hex(5) for _ in range(count)]
    with connect(path) as db:
        db.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?", (int(user_id),))
        for code in codes:
            db.execute("INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES(?,?)",
                       (int(user_id), hashlib.sha256(code.encode()).hexdigest()))
    return codes


def verify_recovery_code(user_id, code, path=None):
    if not code:
        return False
    init_auth_schema(path)
    digest = hashlib.sha256(str(code).strip().encode()).hexdigest()
    with connect(path) as db:
        row = db.execute("SELECT used_at FROM mfa_recovery_codes WHERE user_id=? AND code_hash=?",
                         (int(user_id), digest)).fetchone()
        if not row or row["used_at"]:
            return False
        db.execute("UPDATE mfa_recovery_codes SET used_at=? WHERE user_id=? AND code_hash=?",
                   (now(), int(user_id), digest))
        return True


def get_totp_secret(user_id, path=None):
    init_auth_schema(path)
    with connect(path) as db:
        row = db.execute("SELECT mfa_secret,mfa_enabled,role FROM users WHERE id=? AND active=1", (user_id,)).fetchone()
        return (row["mfa_secret"], bool(row["mfa_enabled"]), row["role"]) if row else (None, False, None)


def verify_totp(user_id, code, path=None):
    encrypted, enabled, role = get_totp_secret(user_id, path)
    if not enabled or not encrypted:
        return role != "admin" and os.environ.get("AST_MFA_REQUIRED", "0") != "1"
    try:
        secret = _fernet().decrypt(encrypted.encode()).decode()
        return pyotp.TOTP(secret).verify(str(code or "").strip(), valid_window=1)
    except Exception:
        return False


def password_reset_is_locked(identity, path=None, limit=5, window_minutes=15):
    """Check the independent password-reset request throttle."""
    init_auth_schema(path)
    with connect(path) as db:
        row = db.execute(
            "SELECT failures,window_started,locked_until FROM password_reset_attempts WHERE identity=?",
            (identity,),
        ).fetchone()
        if not row:
            return False
        current = _utc()
        if row["locked_until"]:
            try:
                if datetime.fromisoformat(row["locked_until"]) > current:
                    return True
            except ValueError:
                pass
        try:
            started = datetime.fromisoformat(row["window_started"])
        except ValueError:
            started = current
        if current - started > timedelta(minutes=window_minutes):
            db.execute("DELETE FROM password_reset_attempts WHERE identity=?", (identity,))
            return False
        return int(row["failures"]) >= limit


def record_password_reset_attempt(identity, path=None, limit=5, window_minutes=15, lock_minutes=15):
    """Record a password-reset request without affecting sign-in throttling."""
    init_auth_schema(path)
    current = _utc()
    with connect(path) as db:
        row = db.execute(
            "SELECT failures,window_started FROM password_reset_attempts WHERE identity=?",
            (identity,),
        ).fetchone()
        try:
            started = datetime.fromisoformat(row["window_started"]) if row else current
        except ValueError:
            started = current
        failures = (
            int(row["failures"]) + 1
            if row and current - started <= timedelta(minutes=window_minutes)
            else 1
        )
        if failures == 1:
            started = current
        locked_until = (
            (current + timedelta(minutes=lock_minutes)).isoformat()
            if failures >= limit else None
        )
        db.execute(
            """INSERT INTO password_reset_attempts(identity,failures,window_started,locked_until)
               VALUES(?,?,?,?) ON CONFLICT(identity) DO UPDATE SET
               failures=excluded.failures,window_started=excluded.window_started,
               locked_until=excluded.locked_until""",
            (identity, failures, started.isoformat(), locked_until),
        )
