import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from werkzeug.security import check_password_hash, generate_password_hash
from scripts.platform_services import create_user, connect
from scripts.web_platform import create_app


class PasswordResetWebTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "web.db"
        self.old = {k: os.environ.get(k) for k in
                    ("AST_PLATFORM_DB", "AST_WEB_SECRET_KEY", "AST_PUBLIC_BASE_URL")}
        os.environ["AST_PLATFORM_DB"] = str(self.db)
        os.environ["AST_WEB_SECRET_KEY"] = "test-secret-key-long-enough-for-reset-flow"
        os.environ["AST_PUBLIC_BASE_URL"] = "https://asm.example.invalid"
        create_user("reset-user", "very-long-initial-password-123", generate_password_hash,
                    "viewer", self.db, email="user@example.invalid")
        self.app = create_app()
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.client = self.app.test_client()

    def tearDown(self):
        for key, value in self.old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.temp.cleanup()

    def test_generic_request_and_single_use_reset_link(self):
        existing_session = self.app.test_client()
        self.assertEqual(existing_session.post("/login", data={
            "username": "reset-user", "password": "very-long-initial-password-123"
        }).status_code, 302)
        reset_page = self.client.get("/password-reset/not-a-real-token")
        self.assertEqual(reset_page.headers["Cache-Control"], "no-store")
        self.assertEqual(reset_page.headers["Referrer-Policy"], "no-referrer")
        delivered = {}
        with patch("scripts.web_platform.send_password_reset_email",
                   side_effect=lambda email, token: delivered.update(email=email, token=token)):
            response = self.client.post("/password-reset/request", data={"username": "reset-user"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(delivered["email"], "user@example.invalid")
        response = self.client.post("/password-reset/" + delivered["token"], data={
            "password": "a-new-very-long-password-456",
            "confirm_password": "a-new-very-long-password-456",
        })
        self.assertEqual(response.status_code, 302)
        with connect(self.db) as db:
            row = db.execute("SELECT password_hash FROM users WHERE username='reset-user'").fetchone()
        self.assertTrue(check_password_hash(row["password_hash"], "a-new-very-long-password-456"))
        self.assertEqual(existing_session.get("/").status_code, 302,
                         "password reset must invalidate other active sessions")
        again = self.client.post("/password-reset/" + delivered["token"], data={
            "password": "another-very-long-password-789",
            "confirm_password": "another-very-long-password-789",
        })
        self.assertEqual(again.status_code, 400)


if __name__ == "__main__":
    unittest.main()
