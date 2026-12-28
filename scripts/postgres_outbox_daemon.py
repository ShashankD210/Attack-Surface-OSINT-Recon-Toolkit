"""Continuously process one tenant's PostgreSQL integration outbox."""
from __future__ import annotations
import argparse
import logging
import os
import signal
import time
from .postgres_service_identity import authenticate_service_principal
from .postgres_outbox_worker import run_once
from .postgres_ticket_providers import HANDLERS, RECONCILERS
from .runtime_secrets import get_secret

LOG = logging.getLogger("ast.postgres_outbox_daemon")
_STOP = False


def _stop(_signum, _frame):
    global _STOP
    _STOP = True


def provider_writes_enabled(value=None):
    """Require an explicit operator opt-in before creating external tickets."""
    if value is None:
        value = os.environ.get("AST_ENABLE_TICKET_WRITES", "")
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def run(*, token, dsn, poll_seconds=5.0, enable_ticket_writes=None):
    while not _STOP:
        try:
            if not provider_writes_enabled(enable_ticket_writes):
                LOG.info("ticket provider writes are disabled; pending outbox events retained (set AST_ENABLE_TICKET_WRITES=1 to opt in)")
                if not _STOP:
                    time.sleep(poll_seconds)
                continue
            principal = authenticate_service_principal(token, dsn)
            if not principal:
                raise RuntimeError("worker service principal is revoked, inactive or not authorized")
            counts = run_once(principal["user_id"], principal["organization_id"],
                session_epoch=principal["session_epoch"],
                handlers=HANDLERS, reconcilers=RECONCILERS, dsn=dsn,
                limit=20, lease_seconds=90, max_attempts=8)
            if counts["claimed"]:
                LOG.info("outbox batch: %s", counts)
        except Exception:
            LOG.exception("outbox polling failed; will retry")
        if not _STOP:
            time.sleep(poll_seconds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    dsn = get_secret("AST_DATABASE_URL", required=False) or ""
    token = get_secret("AST_WORKER_TOKEN", required=False) or ""
    if not token or not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_WORKER_TOKEN and AST_DATABASE_URL are required")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    run(token=token, dsn=dsn)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    main()
