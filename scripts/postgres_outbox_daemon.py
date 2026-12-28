"""Continuously process one tenant's PostgreSQL integration outbox."""
from __future__ import annotations
import argparse
import logging
import os
import signal
import time
from .postgres_auth import get_user_by_id, list_user_organizations
from .postgres_outbox_worker import run_once
from .postgres_ticket_providers import HANDLERS, RECONCILERS
from .runtime_secrets import get_secret

LOG = logging.getLogger("ast.postgres_outbox_daemon")
_STOP = False


def _stop(_signum, _frame):
    global _STOP
    _STOP = True


def run(*, user_id, organization_id, dsn, poll_seconds=5.0):
    user = get_user_by_id(user_id, dsn)
    if not user or not user.get("active"):
        raise RuntimeError("worker identity must be an active PostgreSQL user")
    orgs = list_user_organizations(user_id, dsn)
    if not any(str(org["id"]) == str(organization_id) for org in orgs):
        raise RuntimeError("worker identity is not an active member of configured organization")
    epoch = int(user["session_epoch"])
    while not _STOP:
        try:
            counts = run_once(user_id, organization_id, session_epoch=epoch,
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
    parser.add_argument("--user-id", type=int, default=int(os.environ.get("AST_WORKER_USER_ID", "0")))
    parser.add_argument("--organization-id", default=os.environ.get("AST_WORKER_ORGANIZATION_ID", ""))
    args = parser.parse_args()
    dsn = get_secret("AST_DATABASE_URL", required=False) or ""
    if not args.user_id or not args.organization_id or not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_WORKER_USER_ID, AST_WORKER_ORGANIZATION_ID and AST_DATABASE_URL are required")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    run(user_id=args.user_id, organization_id=args.organization_id, dsn=dsn)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    main()
