"""PostgreSQL Flask adapter tests: session validation and tenant isolation."""
import os
import unittest
from cryptography.fernet import Fernet
from contextlib import nullcontext
from unittest.mock import patch

from scripts import postgres_web_platform as web


class _Result:
    def fetchone(self):
        return None


class _DB:
    def execute(self, *args, **kwargs):
        return _Result()


class PostgresWebAdapterTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "AST_DATABASE_URL": "postgresql://unused",
            "AST_WEB_SECRET_KEY": "test-secret-key-that-is-long-enough-123456",
            "AST_COOKIE_SECURE": "1",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = web.create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()

    def _session(self, organization_id="org-a"):
        with self.client.session_transaction() as state:
            state["user_id"] = 11
            state["session_epoch"] = 4
            if organization_id is not None:
                state["organization_id"] = organization_id

    def _user(self):
        return {"id": 11, "username": "analyst", "email": "a@example.test",
                "role": "analyst", "active": True, "session_epoch": 4}

    def _orgs(self, org_id="org-a"):
        return [{"id": org_id, "slug": "workspace", "display_name": "Workspace",
                 "role": "analyst"}]

    def test_login_page_is_served_without_sqlite_initialization(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)

    def test_protected_dashboard_redirects_when_not_authenticated(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_stale_session_epoch_is_cleared(self):
        self._session()
        with (
            patch.object(web.auth, "get_user_by_id", return_value=self._user()),
            patch.object(web.auth, "list_user_organizations", return_value=self._orgs()),
            patch.object(web, "authenticated_tenant_connection", return_value=tenant),
            patch.object(web, "_canonical_inventory", return_value=("{}", 1)),
            patch.dict(sys.modules, {"weasyprint": fake_weasy}),
        ):
            response = self.client.get("/reports/inventory.pdf")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertEqual(response.data, b"%PDF-test")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("attachment;", response.headers["Content-Disposition"])

    def test_mfa_recovery_code_is_single_use_store_api(self):
        key = Fernet.generate_key()
        encrypted = Fernet(key).encrypt(b"totp-secret").decode()
        user = {"id": 11, "role": "analyst", "mfa_enabled": True, "mfa_secret": encrypted}
        with patch.dict(os.environ, {"AST_MFA_FERNET_KEY": key.decode()}), \
             patch.object(web.auth, "consume_recovery_code", return_value=True) as consume:
            self.assertTrue(web._mfa_valid(user, "recovery-code", "postgresql://unused"))
        consume.assert_called_once_with(11, "recovery-code", "postgresql://unused")


if __name__ == "__main__":
    unittest.main()
