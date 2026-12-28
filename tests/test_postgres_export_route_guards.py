"""Ensure PostgreSQL export endpoints never serve unauthenticated requests."""
import os
import unittest
from unittest.mock import patch

from scripts import postgres_web_platform


class PostgresExportRouteGuardTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "AST_DATABASE_URL": "postgresql://unused",
            "AST_WEB_SECRET_KEY": "test-secret-key-that-is-long-enough-123456",
            "AST_COOKIE_SECURE": "1",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = postgres_web_platform.create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()

    def test_all_export_routes_require_authentication(self):
        for path in (
            "/reports/inventory.json",
            "/reports/inventory.csv",
            "/reports/scans.csv",
            "/reports/inventory.pdf",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.headers["Location"])


if __name__ == "__main__":
    unittest.main()
