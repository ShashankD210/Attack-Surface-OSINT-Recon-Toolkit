"""Tenant-scoped PostgreSQL scan queue executor.

One worker token is bound to one organization. Each claimed job runs in a unique
artifact directory and a separate process group. Lease renewal fences stale or
cancelled work; all durable scan results are written through tenant-bound APIs.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

from .postgres_scan_queue import (
    claim_scan_job, finish_scan_job, heartbeat_scan_job,
)
from .postgres_scan_worker import (
    finish_service_scan, save_service_scan_inventory,
    start_service_scan, sync_service_scan_work_items,
)
from .runtime_secrets import get_secret

ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("ast.postgres_scan_queue_worker")


def _terminate(process):
    if process.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=10)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        process.wait(timeout=10)


def execute_claimed_job(token, job, *, output_root, config_path=None,
                        dsn=None, lease_seconds=120, max_job_seconds=21600,
                        popen=subprocess.Popen, clock=time.monotonic,
                        sleeper=time.sleep):
    """Execute one already-leased job; return its terminal queue status."""
    job_id = str(job["id"])
    lease_token = str(job["lease_token"])
    output_root = Path(output_root).expanduser().resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    attempt_dir = output_root / f"{job_id}-attempt-{job['attempts']}-{uuid.uuid4().hex[:8]}"
    attempt_dir.mkdir(mode=0o700)
    scan_id = None
    process = None
    log_stream = None
    started = clock()
    next_heartbeat = started + max(5, lease_seconds // 3)
    env = os.environ.copy()
    # Scanner subprocesses do not need the worker's database/service credentials.
    for secret_name in (
        "AST_DATABASE_URL", "AST_DATABASE_MIGRATOR_URL",
        "AST_SCAN_WORKER_TOKEN", "AST_SCHEDULER_TOKEN", "AST_CREDENTIALS_DIR",
    ):
        env.pop(secret_name, None)
    env["AST_SCAN_QUEUE_WORKER"] = "1"
    env["AST_WEB_BACKEND"] = "sqlite"
    # The pipeline's legacy backend guard sees only this private local path.
    # Tenant data is never written here: tenant-worker mode skips local writes.
    env["AST_PLATFORM_DB"] = str(attempt_dir / "isolated-local.sqlite3")
    command = [
        sys.executable, str(ROOT / "scripts" / "run_pipeline.py"), str(job["target"]),
        "--out", str(attempt_dir), "--no-pdf", "--isolate-output",
        "--tenant-worker", "--venv", str(Path(sys.executable).resolve().parent.parent),
        "--stage-timeout-seconds", "900",
    ]
    if config_path:
        command.extend(["--config", str(config_path)])
    if job.get("mode") == "active":
        command.append("--include-active")
    try:
        scan_id = start_service_scan(
            token, job["target"], mode=job.get("mode", "passive"),
            output_dir=str(attempt_dir), dsn=dsn,
        )
        log_stream = (attempt_dir / "pipeline.log").open("w", encoding="utf-8")
        process = popen(
            command, cwd=str(ROOT), env=env, stdout=log_stream,
            stderr=subprocess.STDOUT, text=True, start_new_session=(os.name == "posix"),
        )
        output_lines = []
        while process.poll() is None:
            now = clock()
            if now - started > max_job_seconds:
                _terminate(process)
                raise TimeoutError(f"scan job exceeded {max_job_seconds} seconds")
            if now >= next_heartbeat:
                heartbeat_scan_job(
                    token, job_id, lease_token, lease_seconds=lease_seconds, dsn=dsn,
                )
                next_heartbeat = now + max(5, lease_seconds // 3)
            sleeper(1)
        if clock() - started > max_job_seconds:
            _terminate(process)
            raise TimeoutError(f"scan job exceeded {max_job_seconds} seconds")
        process.wait(timeout=10)
        log_stream.flush()
        log_stream.close()
        log_stream = None
        output_lines = (attempt_dir / "pipeline.log").read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()[-80:]
        if process.returncode != 0:
            raise RuntimeError(
                f"pipeline exited with status {process.returncode}: " +
                "\n".join(output_lines)[-1500:]
            )
        inventory_path = attempt_dir / "reports" / "inventory.json"
        # --isolate-output creates one generated scan-ID directory under attempt_dir.
        if not inventory_path.is_file():
            candidates = list(attempt_dir.glob("*/reports/inventory.json"))
            if len(candidates) != 1:
                raise RuntimeError("pipeline did not produce exactly one inventory.json")
            inventory_path = candidates[0]
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        # Fence the result-persistence phase too; a cancelled or expired lease
        # must not continue writing after the scanner subprocess has exited.
        heartbeat_scan_job(
            token, job_id, lease_token, lease_seconds=lease_seconds, dsn=dsn,
        )
        snapshot = save_service_scan_inventory(token, scan_id, inventory, dsn=dsn)
        heartbeat_scan_job(
            token, job_id, lease_token, lease_seconds=lease_seconds, dsn=dsn,
        )
        remediation = sync_service_scan_work_items(token, scan_id, inventory, dsn=dsn)
        heartbeat_scan_job(
            token, job_id, lease_token, lease_seconds=lease_seconds, dsn=dsn,
        )
        finish_service_scan(
            token, scan_id, status="completed", asset_count=snapshot["asset_count"],
            risk_summary=inventory.get("risk_summary", {}), dsn=dsn,
        )
        result = {
            "scan_id": scan_id, "snapshot_id": snapshot["id"],
            "asset_count": snapshot["asset_count"], "remediation": remediation,
            "artifact_dir": str(attempt_dir),
        }
        return finish_scan_job(token, job_id, lease_token, result=result, dsn=dsn)
    except Exception as exc:
        if process is not None:
            _terminate(process)
        if log_stream is not None:
            log_stream.close()
        if scan_id:
            try:
                finish_service_scan(
                    token, scan_id, status="failed", error=str(exc)[:2000], dsn=dsn,
                )
            except Exception:
                LOG.exception("could not mark tenant scan %s failed", scan_id)
        # A lost/cancelled lease is fenced by finish_scan_job and must not be
        # converted into a second worker's state transition.
        try:
            return finish_scan_job(
                token, job_id, lease_token, error=str(exc)[:2000], dsn=dsn,
            )
        except PermissionError:
            LOG.warning("job %s lease was lost or cancelled while executing", job_id)
            raise


def run_worker(token, *, worker_id, output_root, config_path=None, dsn=None,
               lease_seconds=120, poll_seconds=5, once=False):
    """Claim and execute jobs for the organization bound to this service token."""
    while True:
        job = claim_scan_job(
            token, worker_id=worker_id, lease_seconds=lease_seconds, dsn=dsn,
        )
        if job is None:
            if once:
                return None
            time.sleep(poll_seconds)
            continue
        LOG.info("claimed tenant scan job %s (attempt %s)", job["id"], job["attempts"])
        try:
            status = execute_claimed_job(
                token, job, output_root=output_root, config_path=config_path,
                dsn=dsn, lease_seconds=lease_seconds,
            )
            LOG.info("tenant scan job %s finished with status %s", job["id"], status)
        except Exception:
            LOG.exception("tenant scan job %s failed or lost its lease", job["id"])
        if once:
            return job["id"]


def main():
    parser = argparse.ArgumentParser(
        description="Execute durable PostgreSQL scan jobs for one tenant service principal"
    )
    parser.add_argument("--once", action="store_true", help="claim at most one job and exit")
    parser.add_argument("--worker-id", default=f"worker-{uuid.uuid4().hex[:12]}")
    parser.add_argument("--output-root", default="reports/tenant-queue")
    parser.add_argument("--config")
    parser.add_argument("--lease-seconds", type=int, default=120)
    parser.add_argument("--poll-seconds", type=int, default=5)
    args = parser.parse_args()
    if not 15 <= args.lease_seconds <= 900:
        parser.error("--lease-seconds must be between 15 and 900")
    if not 1 <= args.poll_seconds <= 300:
        parser.error("--poll-seconds must be between 1 and 300")
    token = get_secret("AST_SCAN_WORKER_TOKEN", required=False) or ""
    dsn = get_secret("AST_DATABASE_URL", required=False) or ""
    if not token or not dsn.startswith(("postgresql://", "postgres://")):
        parser.error("AST_SCAN_WORKER_TOKEN and AST_DATABASE_URL are required")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    run_worker(
        token, worker_id=args.worker_id, output_root=args.output_root,
        config_path=args.config, dsn=dsn, lease_seconds=args.lease_seconds,
        poll_seconds=args.poll_seconds, once=args.once,
    )


if __name__ == "__main__":
    main()
