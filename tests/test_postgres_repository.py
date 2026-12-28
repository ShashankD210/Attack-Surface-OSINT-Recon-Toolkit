"""Contract tests for the unified PostgreSQL runtime repository facade."""
import unittest
from unittest.mock import MagicMock, patch

from scripts.postgres_repository import PostgresRepository


class PostgresRepositoryTests(unittest.TestCase):
    def test_rejects_non_postgresql_dsn(self):
        with self.assertRaises(ValueError):
            PostgresRepository("sqlite:///local.db")

    def test_authentication_calls_are_routed_through_postgres_auth(self):
        repository = PostgresRepository("postgresql://db/test")
        with patch("scripts.postgres_repository.postgres_auth.get_user", return_value={"id": 7}) as get_user:
            self.assertEqual(repository.get_user("alice"), {"id": 7})
        get_user.assert_called_once_with("alice", "postgresql://db/test")

    def test_tenant_service_calls_always_receive_repository_dsn(self):
        repository = PostgresRepository("postgresql://db/test")
        with patch("scripts.postgres_repository.postgres_services.list_work_items", return_value=[]) as listing:
            self.assertEqual(repository.list_work_items(7, 0, "org-id", limit=12), [])
        listing.assert_called_once_with(7, "org-id", session_epoch=0, dsn="postgresql://db/test", limit=12)

    def test_outbox_calls_always_receive_repository_dsn(self):
        repository = PostgresRepository("postgresql://db/test")
        with patch("scripts.postgres_repository.postgres_outbox.claim", return_value=[]) as claim:
            repository.claim_integration_events(7, 0, "org-id", limit=3)
        claim.assert_called_once_with(7, "org-id", session_epoch=0, dsn="postgresql://db/test", limit=3)

    def test_user_listing_requires_authenticated_session_and_admin_membership(self):
        repository = PostgresRepository("postgresql://db/test")
        db = MagicMock()
        context = MagicMock()
        context.__enter__.return_value = (db, {"id": 7}, {"organization_id": "org-id", "role": "viewer"})
        context.__exit__.return_value = False
        with patch.object(repository, "authenticated_transaction", return_value=context):
            with self.assertRaises(PermissionError):
                repository.list_users(7, 0, "org-id")
        db.execute.assert_not_called()

    def test_user_listing_is_scoped_to_the_verified_organization(self):
        repository = PostgresRepository("postgresql://db/test")
        db = MagicMock()
        db.execute.return_value.fetchall.return_value = [{"id": 9, "username": "bob"}]
        context = MagicMock()
        context.__enter__.return_value = (db, {"id": 7}, {"organization_id": "verified-org", "role": "admin"})
        context.__exit__.return_value = False
        with patch.object(repository, "authenticated_transaction", return_value=context):
            result = repository.list_users(7, 0, "client-org")
        self.assertEqual(result, [{"id": 9, "username": "bob"}])
        args = db.execute.call_args.args
        self.assertIn("m.organization_id=%s", args[0])
        self.assertEqual(args[1], ("verified-org", 500))


    def test_reactivates_inactive_membership_without_hiding_target_user(self):
        repository = PostgresRepository("postgresql://db/test")
        db = MagicMock()
        db.execute.return_value.fetchone.side_effect = [
            {"role": "viewer", "active": False},
            {"id": 9, "username": "bob", "email": None, "role": "viewer",
             "active": True, "session_epoch": 0},
        ]
        context = MagicMock()
        context.__enter__.return_value = (
            db, {"id": 7}, {"organization_id": "verified-org", "role": "admin"})
        context.__exit__.return_value = False
        with patch.object(repository, "authenticated_transaction", return_value=context):
            repository.update_user(7, 0, "client-org", 9, active=True)
        update_call = next(call for call in db.execute.call_args_list
                           if "UPDATE organization_memberships SET role=%s,active=%s" in call.args[0])
        self.assertEqual(update_call.args[1], ("viewer", True, "verified-org", 9))

    def test_cannot_remove_last_active_organization_admin(self):
        repository = PostgresRepository("postgresql://db/test")
        db = MagicMock()
        db.execute.return_value.fetchone.side_effect = [
            {"role": "admin", "active": True},
            {"id": 7, "username": "alice", "email": None, "role": "admin",
             "active": True, "session_epoch": 0},
            {"n": 0},
        ]
        context = MagicMock()
        context.__enter__.return_value = (
            db, {"id": 7}, {"organization_id": "verified-org", "role": "admin"})
        context.__exit__.return_value = False
        with patch.object(repository, "authenticated_transaction", return_value=context):
            with self.assertRaisesRegex(ValueError, "last organization admin"):
                repository.update_user(7, 0, "verified-org", 7, role="viewer")

if __name__ == "__main__":
    unittest.main()
