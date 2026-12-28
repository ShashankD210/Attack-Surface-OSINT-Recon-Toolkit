import unittest
from unittest.mock import Mock, patch
import requests
from scripts import postgres_ticket_providers as providers
from scripts.postgres_outbox_worker import AmbiguousProviderResult


class ProviderHandlerTests(unittest.TestCase):
    def setUp(self):
        self.row = {"provider": "jira", "aggregate_id": "12", "dedupe_key": "work-item-12",
                    "payload": {"asset_type": "hostname", "asset_value": "api.example.com",
                                "target": "example.com", "risk_score": 85, "assessment": "high"}}
        self.secrets = {
            "AST_JIRA_BASE_URL": "https://example.atlassian.net",
            "AST_JIRA_EMAIL": "bot@example.invalid", "AST_JIRA_API_TOKEN": "token",
            "AST_JIRA_PROJECT_KEY": "SEC",
            "AST_SERVICENOW_BASE_URL": "https://example.service-now.com",
            "AST_SERVICENOW_USERNAME": "bot", "AST_SERVICENOW_PASSWORD": "password",
        }

    def test_jira_create_and_reconcile_use_same_correlation_marker(self):
        session = Mock()
        created = Mock(status_code=201)
        created.json.return_value = {"key": "SEC-42"}
        found = Mock(status_code=200)
        found.json.return_value = {"issues": [{"key": "SEC-42"}]}
        session.request.side_effect = [created, found]
        with patch.object(providers, "get_secret", side_effect=lambda k: self.secrets[k]):
            result = providers.jira_handler(self.row, session=session)
            reconciled = providers.jira_reconcile(self.row, session=session)
        self.assertEqual(result, reconciled)
        self.assertIn(providers._marker(self.row), session.request.call_args_list[0].kwargs["json"]["fields"]["labels"])

    def test_servicenow_create_and_reconcile(self):
        session = Mock()
        created = Mock(status_code=201)
        created.json.return_value = {"result": {"number": "INC001", "sys_id": "abc123"}}
        found = Mock(status_code=200)
        found.json.return_value = {"result": [{"number": "INC001", "sys_id": "abc123"}]}
        session.request.side_effect = [created, found]
        with patch.object(providers, "get_secret", side_effect=lambda k: self.secrets[k]):
            result = providers.servicenow_handler(self.row, session=session)
            reconciled = providers.servicenow_reconcile(self.row, session=session)
        self.assertEqual(result, reconciled)
        self.assertIn(providers._marker(self.row), session.request.call_args_list[0].kwargs["json"]["correlation_id"])

    def test_ambiguous_post_is_not_hidden(self):
        session = Mock()
        session.request.side_effect = requests.Timeout("lost response")
        with patch.object(providers, "get_secret", side_effect=lambda k: self.secrets[k]):
            with self.assertRaises(AmbiguousProviderResult):
                providers.jira_handler(self.row, session=session)

    def test_multiple_reconciliation_matches_fail_closed(self):
        session = Mock()
        response = Mock(status_code=200)
        response.json.return_value = {"issues": [{"key": "SEC-1"}, {"key": "SEC-2"}]}
        session.request.return_value = response
        with patch.object(providers, "get_secret", side_effect=lambda k: self.secrets[k]):
            with self.assertRaises(RuntimeError):
                providers.jira_reconcile(self.row, session=session)


if __name__ == "__main__":
    unittest.main()
