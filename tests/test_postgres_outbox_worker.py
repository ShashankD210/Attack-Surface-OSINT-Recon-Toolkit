"""Unit tests for PostgreSQL outbox worker orchestration."""
import unittest
from unittest.mock import patch
from scripts.postgres_outbox_worker import AmbiguousProviderResult, run_once

class OutboxWorkerTests(unittest.TestCase):
    def setUp(self):
        self.row = {"id": 7, "provider": "jira", "aggregate_id": "42",
                    "dedupe_key": "work-item-42", "payload": {"summary": "Review"},
                    "attempts": 1, "lease_token": "lease-7"}

    def test_success_acknowledges_claimed_lease(self):
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.mark_delivered") as ack, patch("scripts.postgres_outbox_worker.reschedule") as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": lambda row: {"external_id": "AST-42"}})
        self.assertEqual(result["delivered"], 1)
        ack.assert_called_once_with(3, "org", 7, "lease-7", "AST-42", None, session_epoch=9, dsn=None)
        retry.assert_not_called()

    def test_ambiguous_result_reconciles_before_ack(self):
        def deliver(_): raise AmbiguousProviderResult("response lost")
        reconcile = lambda row: {"external_id": "AST-42", "external_url": "https://jira.invalid/AST-42"}
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.mark_delivered") as ack, patch("scripts.postgres_outbox_worker.reschedule") as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": deliver}, reconcilers={"jira": reconcile})
        self.assertEqual(result["delivered"], 1)
        ack.assert_called_once()
        retry.assert_not_called()

    def test_unresolved_ambiguity_dead_letters_without_replay(self):
        def deliver(_): raise AmbiguousProviderResult("response lost")
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.mark_delivered") as ack, patch("scripts.postgres_outbox_worker.reschedule", return_value={"status": "dead"}) as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": deliver})
        self.assertEqual(result["dead_lettered"], 1)
        ack.assert_not_called()
        self.assertEqual(retry.call_args.kwargs["max_attempts"], 1)

    def test_reconciliation_failure_is_dead_lettered_not_replayed(self):
        def deliver(_):
            raise AmbiguousProviderResult("response lost")
        def reconcile(_):
            raise RuntimeError("provider search unavailable")
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), \
             patch("scripts.postgres_outbox_worker.mark_delivered") as ack, \
             patch("scripts.postgres_outbox_worker.reschedule",
                   return_value={"status": "dead"}) as retry:
            result = run_once(3, "org", session_epoch=9,
                              handlers={"jira": deliver}, reconcilers={"jira": reconcile})
        self.assertEqual(result["dead_lettered"], 1)
        ack.assert_not_called()
        self.assertEqual(retry.call_args.kwargs["max_attempts"], 1)

    def test_transient_failure_is_rescheduled(self):
        def deliver(_): raise RuntimeError("temporary failure")
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.mark_delivered") as ack, patch("scripts.postgres_outbox_worker.reschedule", return_value={"status": "pending"}) as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": deliver})
        self.assertEqual(result["rescheduled"], 1)
        ack.assert_not_called()
        retry.assert_called_once()

    def test_stale_lease_is_not_retried(self):
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.mark_delivered", side_effect=LookupError), patch("scripts.postgres_outbox_worker.reschedule") as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": lambda row: {"external_id": "AST-42"}})
        self.assertEqual(result["lease_lost"], 1)
        retry.assert_not_called()

    def test_missing_handler_is_dead_lettered(self):
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.reschedule", return_value={"status": "dead"}) as retry:
            result = run_once(3, "org", session_epoch=9, handlers={})
        self.assertEqual(result["dead_lettered"], 1)
        self.assertEqual(retry.call_args.kwargs["max_attempts"], 1)

    def test_invalid_provider_result_is_rescheduled(self):
        with patch("scripts.postgres_outbox_worker.claim", return_value=[self.row]), patch("scripts.postgres_outbox_worker.reschedule", return_value={"status": "pending"}) as retry:
            result = run_once(3, "org", session_epoch=9, handlers={"jira": lambda row: {"external_url": "missing-id"}})
        self.assertEqual(result["rescheduled"], 1)
        retry.assert_called_once()

if __name__ == "__main__":
    unittest.main()
