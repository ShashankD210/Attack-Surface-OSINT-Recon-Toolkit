"""Guard the Flask console against accidental partial PostgreSQL cutover."""
import os
import unittest
from unittest.mock import patch

from scripts.web_platform import _validate_web_backend, create_app


class WebBackendGuardTests(unittest.TestCase):
    def test_sqlite_backend_remains_explicit_supported_default(self):
        with patch.dict(os.environ, {"AST_WEB_BACKEND": "sqlite", "AST_PLATFORM_DB": "/tmp/platform.sqlite3"}):
            _validate_web_backend()

    def test_postgres_backend_is_dispatched_to_complete_adapter(self):
        with patch.dict(os.environ, {"AST_WEB_BACKEND": "postgres", "AST_DATABASE_URL": "postgresql://unused"}), \
             patch("scripts.postgres_web_platform.create_app", return_value="postgres-app") as adapter:
            self.assertEqual(create_app(), "postgres-app")
        adapter.assert_called_once_with(None)

    def test_postgres_dsn_is_not_accepted_as_sqlite_database_path(self):
        with patch.dict(os.environ, {"AST_WEB_BACKEND": "sqlite", "AST_PLATFORM_DB": "postgresql://user:pass@localhost/db"}):
            with self.assertRaisesRegex(RuntimeError, "must be a SQLite file path"):
                _validate_web_backend()

    def test_unknown_backend_fails_closed(self):
        with patch.dict(os.environ, {"AST_WEB_BACKEND": "mysql", "AST_PLATFORM_DB": "/tmp/platform.sqlite3"}):
            with self.assertRaisesRegex(RuntimeError, "PostgreSQL web cutover is not available"):
                _validate_web_backend()


if __name__ == "__main__":
    unittest.main()
