"""Minimal SMTP delivery for single-use password-reset links; never logs tokens or credentials."""
import os
import smtplib

try:
    from .runtime_secrets import get_secret
except ImportError:
    from runtime_secrets import get_secret
from email.message import EmailMessage
from urllib.parse import quote


def send_password_reset_email(recipient, token):
    host = (get_secret("AST_SMTP_HOST", required=False) or "").strip()
    sender = (get_secret("AST_SMTP_FROM", required=False) or "").strip()
    base = (get_secret("AST_PUBLIC_BASE_URL", required=False) or "").rstrip("/")
    if not host or not sender or not base.startswith("https://"):
        raise RuntimeError("Configure AST_SMTP_HOST, AST_SMTP_FROM and HTTPS AST_PUBLIC_BASE_URL")
    port = int(os.environ.get("AST_SMTP_PORT", "587"))
    username = get_secret("AST_SMTP_USERNAME", required=False) or ""
    password = get_secret("AST_SMTP_PASSWORD", required=False) or ""
    starttls = os.environ.get("AST_SMTP_STARTTLS", "1") == "1"
    if not starttls:
        raise RuntimeError("SMTP STARTTLS is required for password-reset delivery")
    link = base + "/password-reset/" + quote(token, safe="")
    message = EmailMessage()
    message["Subject"] = "Attack Surface Toolkit password reset"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "A password reset was requested for your account.\n\n"
        f"Use this link within 30 minutes: {link}\n\n"
        "If you did not request this, ignore this message."
    )
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.ehlo()
        if starttls:
            smtp.starttls()
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.send_message(message)
