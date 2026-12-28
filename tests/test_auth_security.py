import os
import tempfile
import unittest
from pathlib import Path

import pyotp
from cryptography.fernet import Fernet
from werkzeug.security import check_password_hash, generate_password_hash

from scripts.platform_services import create_user, connect
from scripts.auth_security import (
    clear_login_failures, consume_password_reset, enroll_totp,
    issue_password_reset, login_is_locked, record_login_failure, password_reset_is_locked, record_password_reset_attempt, verify_totp, verify_recovery_code,
)


class AuthenticationHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "auth.sqlite3"
        create_user("admin", "very-long-test-password-123", generate_password_hash, "admin", self.db)

    def tearDown(self):
        self.temp.cleanup()
        os.environ.pop("AST_MFA_FERNET_KEY", None)
        os.environ.pop("AST_MFA_REQUIRED", None)

    def test_login_throttling_locks_and_clears(self):
        identity = "test-identity-hash"
        self.assertFalse(login_is_locked(identity, self.db))
        for _ in range(5):
            record_login_failure(identity, self.db)
        self.assertTrue(login_is_locked(identity, self.db))
        clear_login_failures(identity, self.db)
        self.assertFalse(login_is_locked(identity, self.db))

    def test_password_reset_throttle_is_independent_from_login_throttle(self):
        identity = "reset-identity-hash"
        self.assertFalse(password_reset_is_locked(identity, self.db))
        for _ in range(5):
            record_password_reset_attempt(identity, self.db)
        self.assertTrue(password_reset_is_locked(identity, self.db))
        self.assertFalse(login_is_locked(identity, self.db),
                         "password-reset requests must not lock sign-in")
        with connect(self.db) as db:
            login_rows = db.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
            reset_rows = db.execute("SELECT COUNT(*) FROM password_reset_attempts").fetchone()[0]
        self.assertEqual(login_rows, 0)
        self.assertEqual(reset_rows, 1)

    def test_password_reset_token_is_single_use(self):
        with connect(self.db) as db:
            user_id = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()["id"]
        token = issue_password_reset(user_id, self.db)
        consume_password_reset(token, "a-different-long-password-456", generate_password_hash, self.db)
        with connect(self.db) as db:
            stored = db.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()["password_hash"]
        self.assertTrue(check_password_hash(stored, "a-different-long-password-456"))
        with self.assertRaises(ValueError):
            consume_password_reset(token, "another-long-password-789", generate_password_hash, self.db)

    def test_totp_secret_is_encrypted_and_verified(self):
        os.environ["AST_MFA_FERNET_KEY"] = Fernet.generate_key().decode()
        self.assertFalse(verify_totp(1, "", self.db), "administrator MFA must be enrolled")
        uri, recovery_codes = enroll_totp("admin", self.db)
        parsed = pyotp.parse_uri(uri)
        self.assertTrue(verify_totp(1, parsed.now(), self.db))
        self.assertTrue(verify_recovery_code(1, recovery_codes[0], self.db))
        self.assertFalse(verify_recovery_code(1, recovery_codes[0], self.db), "recovery code must be single-use")
        with connect(self.db) as db:
            stored = db.execute("SELECT mfa_secret FROM users WHERE username='admin'").fetchone()["mfa_secret"]
        self.assertNotIn(parsed.secret, stored)


if __name__ == "__main__":
    unittest.main()
