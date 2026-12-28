"""Database-independent validation tests for PostgreSQL work-item updates."""
import unittest
from unittest.mock import MagicMock, patch

from scripts.postgres_services import _validate_work_item_update, update_work_item


class PostgresWorkItemValidationTests(unittest.TestCase):
    def test_invalid_item_ids_are_rejected(self):
        for item_id in (0, -1, True, 1.5, "1", None):
            with self.subTest(item_id=item_id):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        update_work_item(1, "org", item_id, session_epoch=0, status="resolved")
                    connect.assert_not_called()

    def test_invalid_assignment_values_are_rejected_before_connection(self):
        for assigned_to in (42, [], "x" * 81):
            with self.subTest(assigned_to=assigned_to):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        update_work_item(1, "org", 1, session_epoch=0, assigned_to=assigned_to)
                    connect.assert_not_called()

    def test_assignment_is_trimmed_and_blank_assignment_clears_owner(self):
        self.assertEqual(_validate_work_item_update(1, None, "  analyst  ", None, None),
                         "analyst")
        self.assertIsNone(_validate_work_item_update(1, None, "   ", None, None))

    def test_invalid_due_dates_are_rejected_before_connection(self):
        for due_date in ("tomorrow", "", "2026-2-01", 20261228, None):
            if due_date is None:
                continue
            with self.subTest(due_date=due_date):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        update_work_item(1, "org", 1, session_epoch=0, due_date=due_date)
                    connect.assert_not_called()

    def test_invalid_notes_are_rejected_before_connection(self):
        for note in (42, [], "n" * 2001):
            with self.subTest(note_type=type(note).__name__):
                with patch("scripts.postgres_services.authenticated_tenant_connection") as connect:
                    with self.assertRaises(ValueError):
                        update_work_item(1, "org", 1, session_epoch=0, note=note)
                    connect.assert_not_called()

    def test_blank_assignment_is_written_as_clear(self):
        existing = {
            "id": 1, "status": "open", "assigned_to": "analyst@example.com",
            "due_date": None, "notes": "",
        }
        updated = dict(existing, assigned_to=None)
        with patch("scripts.postgres_services.authenticated_tenant_connection") as connect, \
             patch("scripts.postgres_services._audit"):
            db = MagicMock()
            connect.return_value.__enter__.return_value = (db, {"id": 1}, {"role": "admin"})
            db.execute.return_value.fetchone.side_effect = [existing, updated]
            result = update_work_item(1, "org", 1, session_epoch=0, assigned_to="   ")
            self.assertIsNone(result["assigned_to"])
            update_params = db.execute.call_args_list[1][0][1]
            self.assertIsNone(update_params[1])

    def test_omitted_assignment_preserves_existing_owner(self):
        existing = {
            "id": 1, "status": "open", "assigned_to": "analyst@example.com",
            "due_date": None, "notes": "",
        }
        updated = dict(existing)
        with patch("scripts.postgres_services.authenticated_tenant_connection") as connect, \
             patch("scripts.postgres_services._audit"):
            db = MagicMock()
            connect.return_value.__enter__.return_value = (db, {"id": 1}, {"role": "admin"})
            db.execute.return_value.fetchone.side_effect = [existing, updated]
            update_work_item(1, "org", 1, session_epoch=0, status="in_progress")
            update_params = db.execute.call_args_list[1][0][1]
            self.assertEqual(update_params[1], "analyst@example.com")

    def test_note_length_boundary_is_accepted(self):
        self.assertIsNone(_validate_work_item_update(1, None, None, None, "n" * 2000))


if __name__ == "__main__":
    unittest.main()
