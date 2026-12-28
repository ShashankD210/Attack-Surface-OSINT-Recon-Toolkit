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
        with patch.object(web.auth, "get_user_by_id", return_value={**self._user(), "session_epoch": 5}), \
             patch.object(web.auth, "list_user_organizations", return_value=self._orgs()):
            response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_membership_mismatch_never_reaches_dashboard_data(self):
        self._session("org-a")
        with patch.object(web.auth, "get_user_by_id", return_value=self._user()), \
             patch.object(web.auth, "list_user_organizations", return_value=self._orgs("org-b")), \
             patch.object(web, "list_work_items") as items:
            response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        items.assert_not_called()

    def test_dashboard_uses_epoch_bound_tenant_services(self):
        self._session()
        tenant = nullcontext((_DB(), self._user(), {"organization_id": "org-a", "role": "analyst"}))
        with patch.object(web.auth, "get_user_by_id", return_value=self._user()), \
             patch.object(web.auth, "list_user_organizations", return_value=self._orgs()), \
             patch.object(web, "authenticated_tenant_connection", return_value=tenant) as tenant_context, \
             patch.object(web, "list_scans", return_value=[] ) as scans, \
             patch.object(web, "list_work_items", return_value=[]) as items:
            response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(tenant_context.call_count, 2)
        scans.assert_called_once_with(11, "org-a", session_epoch=4, limit=20, dsn="postgresql://unused")
        items.assert_called_once_with(11, "org-a", session_epoch=4, limit=200, dsn="postgresql://unused")

    def test_work_item_update_passes_verified_tenant_and_epoch(self):
        self._session()
        tenant = nullcontext((_DB(), self._user(), {"organization_id": "org-a", "role": "analyst"}))
        with patch.object(web.auth, "get_user_by_id", return_value=self._user()), \
             patch.object(web.auth, "list_user_organizations", return_value=self._orgs()), \
             patch.object(web, "authenticated_tenant_connection", return_value=tenant), \
             patch.object(web, "update_work_item") as update:
            response = self.client.post("/work-items/31", data={"status": "resolved"})
        self.assertEqual(response.status_code, 302)
        update.assert_called_once_with(11, "org-a", 31, session_epoch=4,
            status="resolved", assigned_to=None, due_date=None, dsn="postgresql://unused")

    def test_pdf_export_uses_only_verified_tenant_snapshot(self):
        import hashlib
        import sys
        from types import SimpleNamespace

        self._session()
        inventory = {
            "target": "tenant.example",
            "generated_at": "2026-12-28T00:00:00Z",
            "assets": [{"type": "host", "value": "<script>alert(1)</script>",
                        "risk_score": 90, "confidence": "high",
                        "assessment": "review"}],
        }
        snapshot = {"inventory": inventory, "asset_count": 1,
                    "content_sha256": hashlib.sha256(b"{}").hexdigest()}

        class SnapshotResult:
            def fetchone(self):
                return snapshot

        class SnapshotDB:
            def execute(self, *args, **kwargs):
                return SnapshotResult()

        tenant = nullcontext((SnapshotDB(), self._user(),
                              {"organization_id": "org-a", "role": "analyst"}))
        fake_html = SimpleNamespace(write_pdf=lambda output: output.write(b"%PDF-test"))
        fake_weasy = SimpleNamespace(HTML=lambda **kwargs: fake_html)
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
