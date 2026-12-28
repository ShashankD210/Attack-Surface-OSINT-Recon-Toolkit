import os
import tempfile
import unittest
import requests
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.platform_services import sync_work_items
from scripts.ticket_integrations import run


class TicketIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "platform.sqlite3"
        sync_work_items({"target": "example.com", "assets": [{
            "type": "hostname", "value": "api.example.com", "risk_score": 80,
            "confidence": 0.9, "assessment": "high_review"
        }]}, self.db)
        self.item_id = 1

    def tearDown(self):
        self.temp.cleanup()

    def test_jira_preview_does_not_call_provider(self):
        session = Mock()
        config = {"integrations": {"jira": {"enabled": True, "base_url": "https://example.atlassian.net",
                  "email_env": "JIRA_EMAIL", "api_token_env": "JIRA_TOKEN", "project_key": "SEC"}}}
        result = run("jira", config, path=self.db, session=session)
        self.assertEqual(result[0]["status"], "preview")
        session.post.assert_not_called()

    def test_ambiguous_timeout_requires_manual_reconciliation(self):
        session = Mock()
        session.post.side_effect = requests.Timeout("simulated lost response")
        config = {"integrations": {"jira": {"enabled": True, "base_url": "https://example.atlassian.net",
                  "email_env": "JIRA_EMAIL", "api_token_env": "JIRA_TOKEN", "project_key": "SEC"}}}
        with patch.dict(os.environ, {"JIRA_EMAIL": "test@example.invalid", "JIRA_TOKEN": "test-token"}):
            result = run("jira", config, apply=True, path=self.db, session=session)
            again = run("jira", config, apply=True, path=self.db, session=session)
        self.assertEqual(result[0]["status"], "reconciliation_required")
        self.assertEqual(again[0]["status"], "reconciliation_required")
        self.assertEqual(session.post.call_count, 1)

    def test_explicit_rate_limit_is_retried_with_backoff(self):
        session = Mock()
        limited = Mock(status_code=429, headers={"Retry-After": "0"})
        success = Mock(status_code=201)
        success.json.return_value = {"key": "SEC-429"}
        session.post.side_effect = [limited, success]
        config = {"integrations": {"jira": {"enabled": True, "base_url": "https://example.atlassian.net",
                  "email_env": "JIRA_EMAIL", "api_token_env": "JIRA_TOKEN", "project_key": "SEC"}}}
        with patch.dict(os.environ, {"JIRA_EMAIL": "test@example.invalid", "JIRA_TOKEN": "test-token"}):
            with patch("scripts.ticket_integrations.time.sleep"):
                result = run("jira", config, apply=True, path=self.db, session=session)
        self.assertEqual(result[0]["external_id"], "SEC-429")
        self.assertEqual(session.post.call_count, 2)

    def test_jira_apply_persists_idempotency_mapping(self):
        session = Mock()
        response = Mock()
        response.json.return_value = {"key": "SEC-123"}
        session.post.return_value = response
        config = {"integrations": {"jira": {"enabled": True, "base_url": "https://example.atlassian.net",
                  "email_env": "JIRA_EMAIL", "api_token_env": "JIRA_TOKEN", "project_key": "SEC"}}}
        with patch.dict(os.environ, {"JIRA_EMAIL": "test@example.invalid", "JIRA_TOKEN": "test-token"}):
            result = run("jira", config, apply=True, path=self.db, session=session)
            self.assertEqual(result[0]["external_id"], "SEC-123")
            again = run("jira", config, apply=True, path=self.db, session=session)
            self.assertEqual(again[0]["status"], "exists")
            self.assertEqual(session.post.call_count, 1)


if __name__ == "__main__":
    unittest.main()
