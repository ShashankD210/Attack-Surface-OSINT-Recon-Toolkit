"""Route-level regression tests for Flask session and security boundaries."""
import os
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from scripts.platform_services import connect, create_user
from scripts.platform_core import ScanHistory
from scripts.web_platform import _validate_cookie_security, create_app


class FlaskSessionSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db = Path(self.tempdir.name) / "platform.sqlite3"
        self.env = patch.dict(os.environ, {
            "AST_PLATFORM_DB": str(self.db),
            "AST_WEB_SECRET_KEY": "test-secret-key-long-enough-for-route-security-tests",
            "AST_COOKIE_SECURE": "0",
            "AST_WEB_BACKEND": "sqlite",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        create_user(
            "session_viewer",
            "very-long-test-password-123",
            generate_password_hash,
            "viewer",
            self.db,
        )
        self.app = create_app()
        self.client = self.app.test_client()

    def login(self):
        return self.client.post(
            "/login",
            data={"username": "session_viewer", "password": "very-long-test-password-123"},
        )

    def test_secure_cookie_setting_is_strictly_validated(self):
        with patch.dict(os.environ, {"AST_COOKIE_SECURE": "true"}):
            with self.assertRaisesRegex(RuntimeError, "exactly 0 or 1"):
                _validate_cookie_security()

    def test_non_loopback_bind_requires_secure_session_cookie(self):
        with patch.dict(os.environ, {"AST_WEB_HOST": "0.0.0.0", "AST_COOKIE_SECURE": "0"}):
            with self.assertRaisesRegex(RuntimeError, "required when AST_WEB_HOST is not loopback"):
                _validate_cookie_security()

    def test_non_loopback_bind_allows_secure_session_cookie(self):
        with patch.dict(os.environ, {"AST_WEB_HOST": "0.0.0.0", "AST_COOKIE_SECURE": "1"}):
            self.assertTrue(_validate_cookie_security())

    def test_session_epoch_change_invalidates_existing_session(self):
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.assertEqual(self.login().status_code, 302)
        with self.client.session_transaction() as session:
            self.assertIn("user_id", session)
        with connect(self.db) as db:
            db.execute("UPDATE users SET session_epoch=session_epoch+1 WHERE username=?",
                       ("session_viewer",))
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_logout_is_post_only_and_clears_session(self):
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.assertEqual(self.login().status_code, 302)
        self.assertEqual(self.client.get("/logout").status_code, 405)
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])
        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_csrf_is_enabled_by_default_for_logout(self):
        with connect(self.db) as db:
            user = db.execute("SELECT id,session_epoch FROM users WHERE username=?",
                              ("session_viewer",)).fetchone()
        with self.client.session_transaction() as session:
            session["user_id"] = user["id"]
            session["session_epoch"] = user["session_epoch"]
        response = self.client.post("/logout")
        self.assertEqual(response.status_code, 400)

    def test_security_headers_are_set_on_login_response(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "same-origin")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_metrics_endpoint_requires_bearer_token(self):
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.assertEqual(self.client.get("/metrics").status_code, 401)
        with patch.dict(os.environ, {"AST_METRICS_TOKEN": "test-metrics-secret"}):
            response = self.client.get(
                "/metrics", headers={"Authorization": "Bearer test-metrics-secret"}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("asm_scans_total", response.get_data(as_text=True))


    def test_metrics_escapes_newlines_quotes_and_backslashes_in_status_labels(self):
        history = ScanHistory(Path(self.tempdir.name) / "scan-history.sqlite3")
        history.start("metric-injection", "example.com", "passive", "/tmp")
        history.finish("metric-injection", 'bad"\\nasm_injected 1', asset_count=0)
        self.app.config["WTF_CSRF_ENABLED"] = False
        with patch("scripts.web_platform.ScanHistory", return_value=history), \\
             patch.dict(os.environ, {"AST_METRICS_TOKEN": "test-metrics-secret"}):
            response = self.client.get(
                "/metrics", headers={"Authorization": "Bearer test-metrics-secret"}
            )
        self.assertEqual(response.status_code, 200)
        exposition = response.get_data(as_text=True)
        self.assertNotIn('\\nasm_injected 1', exposition)
        self.assertIn('bad\\\"\\\\nasm_injected 1', exposition)

    def test_password_reset_requests_do_not_increment_login_throttle(self):
        self.app.config["WTF_CSRF_ENABLED"] = False
        username = "unknown-reset-user"
        source = "127.0.0.1"
        identities = [
            hashlib.sha256(("reset-account:" + username.casefold()).encode()).hexdigest(),
            hashlib.sha256(("reset-source:" + source).encode()).hexdigest(),
        ]
        for _ in range(5):
            response = self.client.post("/password-reset/request", data={"username": username})
            self.assertEqual(response.status_code, 302)
        with connect(self.db) as db:
            login_attempts = db.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0]
            reset_attempts = db.execute("SELECT COUNT(*) FROM password_reset_attempts").fetchone()[0]
        self.assertEqual(login_attempts, 0)
        self.assertEqual(reset_attempts, 2)
        from scripts.auth_security import login_is_locked, password_reset_is_locked
        self.assertFalse(any(login_is_locked(identity, self.db) for identity in identities))
        self.assertTrue(all(password_reset_is_locked(identity, self.db) for identity in identities))

    def test_postgres_web_backend_is_rejected_until_atomic_adapter_exists(self):
        with patch.dict(os.environ, {"AST_WEB_BACKEND": "postgresql"}):
            with self.assertRaisesRegex(RuntimeError, "still SQLite-backed"):
                create_app()

    def test_postgres_dsn_is_rejected_for_flask_platform_database(self):
        with patch.dict(os.environ, {"AST_PLATFORM_DB": "postgresql://user:pass@localhost/platform"}):
            with self.assertRaisesRegex(RuntimeError, "SQLite file path"):
                create_app()


if __name__ == "__main__":
    unittest.main()
