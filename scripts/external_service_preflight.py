"""Explicitly confirmed, non-production credential preflight for Jira, ServiceNow and SMTP.

Provider checks are read-only. SMTP sends mail only when --send-test-email,
--confirm-sandbox and an explicit recipient are all supplied.
"""
from __future__ import annotations

import argparse
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit

import requests

from .runtime_secrets import get_secret


def _base_url(value: str) -> str:
    parsed = urlsplit(str(value or "").strip())
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("provider base URL must be HTTPS without embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("provider base URL must not contain query or fragment")
    return str(value).rstrip("/")


def check_jira(*, session=requests):
    base = _base_url(get_secret("AST_JIRA_BASE_URL"))
    auth = (get_secret("AST_JIRA_EMAIL"), get_secret("AST_JIRA_API_TOKEN"))
    response = session.get(base + "/rest/api/3/myself", auth=auth,
                           headers={"Accept": "application/json"}, timeout=15)
    response.raise_for_status()
    data = response.json()
    return {"provider": "jira", "status": "authenticated",
            "account_id_present": bool(data.get("accountId") or data.get("key"))}


def check_servicenow(*, session=requests):
    base = _base_url(get_secret("AST_SERVICENOW_BASE_URL"))
    auth = (get_secret("AST_SERVICENOW_USERNAME"), get_secret("AST_SERVICENOW_PASSWORD"))
    response = session.get(base + "/api/now/table/sys_user",
                           params={"sysparm_limit": "1", "sysparm_fields": "sys_id"},
                           auth=auth, headers={"Accept": "application/json"}, timeout=15)
    response.raise_for_status()
    data = response.json()
    if not isinstance(data.get("result"), list):
        raise RuntimeError("ServiceNow returned an unexpected preflight response")
    return {"provider": "servicenow", "status": "authenticated",
            "read_access": "confirmed"}


def check_smtp(*, send_test_email=False, recipient=None, smtp_factory=None):
    smtp_factory = smtp_factory or smtplib.SMTP
    host = get_secret("AST_SMTP_HOST")
    sender = get_secret("AST_SMTP_FROM")
    username = get_secret("AST_SMTP_USERNAME")
    password = get_secret("AST_SMTP_PASSWORD")
    port = int(os.environ.get("AST_SMTP_PORT", "587"))
    if not 1 <= port <= 65535:
        raise ValueError("AST_SMTP_PORT is out of range")
    if send_test_email and not recipient:
        raise ValueError("an explicit test recipient is required")
    with smtp_factory(host, port, timeout=15) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ssl.create_default_context())
        smtp.ehlo()
        smtp.login(username, password)
        result = {"provider": "smtp", "status": "authenticated_tls",
                  "delivery_attempted": False}
        if send_test_email:
            message = EmailMessage()
            message["Subject"] = "Attack Surface Toolkit staging mail check"
            message["From"] = sender
            message["To"] = recipient
            message.set_content("This is an explicitly requested staging SMTP delivery test.")
            refused = smtp.send_message(message)
            if refused:
                raise RuntimeError("SMTP server refused one or more test recipients")
            result["delivery_attempted"] = True
            result["delivery_status"] = "accepted_by_smtp_server"
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=("jira", "servicenow", "smtp", "all"),
                        default="all")
    parser.add_argument("--confirm-sandbox", action="store_true",
                        help="confirm all configured endpoints are non-production sandboxes")
    parser.add_argument("--send-test-email", action="store_true",
                        help="send one test email; requires --confirm-sandbox and --recipient")
    parser.add_argument("--recipient", help="explicit staging mailbox for the SMTP test")
    args = parser.parse_args(argv)
    if not args.confirm_sandbox:
        parser.error("refusing external checks without --confirm-sandbox")
    if args.send_test_email and args.provider not in {"smtp", "all"}:
        parser.error("--send-test-email requires --provider smtp or all")
    if args.send_test_email and not args.recipient:
        parser.error("--send-test-email requires --recipient")
    checks = {"jira": check_jira, "servicenow": check_servicenow, "smtp": check_smtp}
    selected = ("jira", "servicenow", "smtp") if args.provider == "all" else (args.provider,)
    results = []
    failures = 0
    for name in selected:
        try:
            if name == "smtp":
                results.append(check_smtp(send_test_email=args.send_test_email,
                                          recipient=args.recipient))
            else:
                results.append(checks[name]())
        except Exception as exc:
            failures += 1
            results.append({"provider": name, "status": "failed",
                            "error_type": type(exc).__name__})
    import json
    print(json.dumps({"results": results, "pass": failures == 0}, indent=2))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
