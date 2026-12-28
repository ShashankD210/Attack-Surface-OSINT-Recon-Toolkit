"""Mocked non-production external credential preflight tests."""
import unittest
from unittest.mock import Mock, patch

from scripts import external_service_preflight as preflight


class ExternalPreflightTests(unittest.TestCase):
    def test_rejects_non_https_or_credentialed_provider_urls(self):
        for value in ("http://jira.example.test", "https://user:pass@jira.example.test"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preflight._base_url(value)

    def test_jira_uses_read_only_identity_endpoint(self):
        response = Mock()
        response.json.return_value = {"accountId": "account"}
        session = Mock()
        session.get.return_value = response
        with patch.object(preflight, "get_secret", side_effect=[
            "https://jira.sandbox.example", "test@example.test", "token"
        ]):
            result = preflight.check_jira(session=session)
        session.get.assert_called_once()
        self.assertIn("/rest/api/3/myself", session.get.call_args.args[0])
        self.assertEqual(result["status"], "authenticated")

    def test_servicenow_uses_read_only_table_query(self):
        response = Mock()
        response.json.return_value = {"result": []}
        session = Mock()
        session.get.return_value = response
        with patch.object(preflight, "get_secret", side_effect=[
            "https://snow.sandbox.example", "user", "password"
        ]):
            result = preflight.check_servicenow(session=session)
        self.assertIn("/api/now/table/sys_user", session.get.call_args.args[0])
        self.assertEqual(result["read_access"], "confirmed")

    def test_smtp_sends_only_when_explicitly_requested(self):
        smtp = Mock()
        smtp.__enter__ = Mock(return_value=smtp)
        smtp.__exit__ = Mock(return_value=False)
        with patch.object(preflight, "get_secret", side_effect=[
            "smtp.sandbox.example", "ast-test@example.test", "user", "password"
        ]), patch.object(preflight.smtplib, "SMTP", return_value=smtp):
            result = preflight.check_smtp()
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with("user", "password")
        smtp.send_message.assert_not_called()
        self.assertFalse(result["delivery_attempted"])

    def test_smtp_delivery_requires_recipient(self):
        with patch.object(preflight, "get_secret", side_effect=[
            "smtp.sandbox.example", "ast-test@example.test", "user", "password"
        ]), patch.object(preflight.smtplib, "SMTP"):
            with self.assertRaises(ValueError):
                preflight.check_smtp(send_test_email=True)


if __name__ == "__main__":
    unittest.main()
