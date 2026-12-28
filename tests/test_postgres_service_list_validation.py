"""Database-independent validation tests for PostgreSQL list services."""
import unittest
from unittest.mock import MagicMock, patch

from scripts.postgres_services import (
    _validate_list_limit,
    _validate_status_filter,
    list_scans,
    list_work_items,
)


class PostgresServiceListValidationTests(unittest.TestCase):
    def test_limits_require_positive_integers(self):
        for value in (0, -1, True, 1.5, "10", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _validate_list_limit(value, 1000)

    def test_limits_are_capped(self):
        self.assertEqual(_validate_list_limit(1001, 1000), 1000)
        self.assertEqual(_validate_list_limit(50, 500), 50)

    def test_status_filter_requires_known_string(self):
        for value in ([], {}, 1, True, "unknown"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _validate_status_filter(value)

    def test_invalid_work_item_filters_do_not_connect(self):
        for kwargs in ({"limit": "20"}, {"limit": True}, {"status": []}):
            with self.subTest(kwargs=kwargs):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        list_work_items(1, "org", session_epoch=0, **kwargs)
                    connect.assert_not_called()

    def test_invalid_scan_filters_do_not_connect(self):
        for kwargs in (
            {"limit": 0}, {"limit": 1.2}, {"target": ""},
            {"target": "x" * 254}, {"target": 123},
        ):
            with self.subTest(kwargs=kwargs):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        list_scans(1, "org", session_epoch=0, **kwargs)
                    connect.assert_not_called()

    def test_scan_target_is_normalized_before_query(self):
        with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
            db = MagicMock()
            db.execute.return_value.fetchall.return_value = []
            connect.return_value.__enter__.return_value = (db, {"id": 1}, {"role": "viewer"})
            self.assertEqual(list_scans(1, "org", session_epoch=0, target="  EXAMPLE.COM  "), [])
            args = db.execute.call_args[0][1]
            self.assertEqual(args[0], "example.com")


if __name__ == "__main__":
    unittest.main()
