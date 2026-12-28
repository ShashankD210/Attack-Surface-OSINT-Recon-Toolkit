"""Tenant-aware passive scheduler entry point.

Unlike the legacy scheduler, this runner requires a PostgreSQL-authenticated user
and organization context. Every scheduled target is checked against that tenant's
active authorized-target grant before the pipeline is launched. Results are stored
as tenant-scoped scan records and immutable inventory snapshots.
"""
from __future__ import annotations

import argparse
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger

from .platform_core import load_config
from .postgres_inventory import save_inventory_snapshot
from .postgres_services import start_scan, finish_scan
from .postgres_auth import get_user_by_id

ROOT = Path(__file__).resolve().parents[1]
LOG = logging.getLogger("ast.tenant_scheduler")


def _safe_component(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9._-]+", "_", str(value)).strip("._-")
    if not value:
        raise ValueError("target cannot be converted to a safe output path")
    return value[:180]


def run_scheduled_target(target, *, user_id, organization_id, output_root,
                         config_path, dsn=None, session_epoch=0, runner=subprocess.run):
    """Run one passive scan with tenant authorization and durable PostgreSQL status."""
    target = str(target).strip().lower().rstrip(".")
    scan_id = start_scan(
        user_id, organization_id, target, "passive",
        output_dir=str(output_root), dsn=dsn, session_epoch=session_epoch,
    )
    output_dir = Path(output_root) / str(organization_id) / _safe_component(target)
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable, str(ROOT / "scripts" / "run_pipeline.py"), target,
        "--config", str(config_path), "--out", str(output_dir), "--no-pdf",
    ]
    try:
        completed = runner(command, cwd=ROOT, check=False)
        if completed.returncode != 0:
            raise RuntimeError(f"pipeline exited with status {completed.returncode}")
        inventory_path = output_dir / "reports" / "inventory.json"
        if not inventory_path.is_file():
            raise RuntimeError("pipeline completed without producing reports/inventory.json")
        import json
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        snapshot = save_inventory_snapshot(
            user_id, organization_id, target, inventory,
            scan_id=scan_id, dsn=dsn, session_epoch=session_epoch,
        )
        finish_scan(
            user_id, organization_id, scan_id, status="completed",
            asset_count=snapshot["asset_count"],
            risk_summary=inventory.get("risk_summary", {}), dsn=dsn, session_epoch=session_epoch,
        )
        return {"scan_id": scan_id, "target": target, "snapshot_id": snapshot["id"],
                "asset_count": snapshot["asset_count"], "status": "completed"}
    except Exception as exc:
        try:
            finish_scan(
                user_id, organization_id, scan_id, status="failed",
                error=str(exc)[:2000], dsn=dsn, session_epoch=session_epoch,
            )
        except Exception:
            LOG.exception("failed to persist terminal failure for scan %s", scan_id)
        raise


def main():
    parser = argparse.ArgumentParser(
        description="Run passive scheduled scans with PostgreSQL tenant authorization"
    )
    parser.add_argument("--enable", action="store_true",
                        help="Explicitly enable scheduled execution")
    parser.add_argument("--config")
    parser.add_argument("--user-id", type=int,
                        default=os.environ.get("AST_SCHEDULER_USER_ID"))
    parser.add_argument("--organization-id",
                        default=os.environ.get("AST_SCHEDULER_ORGANIZATION_ID"))
    args = parser.parse_args()
    if not args.enable:
        parser.error("scheduler is disabled by default; pass --enable after review")
    if not args.user_id or not args.organization_id:
        parser.error("AST_SCHEDULER_USER_ID and AST_SCHEDULER_ORGANIZATION_ID are required")
    if not os.environ.get("AST_DATABASE_URL"):
        parser.error("AST_DATABASE_URL is required for tenant-aware scheduling")

    config = load_config(args.config)
    settings = config.get("scheduler", {})
    if not settings.get("enabled", False):
        parser.error("set [scheduler].enabled = true in the selected TOML config")
    targets = settings.get("targets", [])
    if not targets:
        parser.error("add authorized DNS hostnames to scheduler.targets")
    cron = settings.get("cron", "0 2 * * *")
    zone = settings.get("timezone", "UTC")
    output_root = Path(settings.get("tenant_output_directory", "reports/tenant-scheduled"))
    if not output_root.is_absolute():
        output_root = ROOT / output_root
    dsn = os.environ["AST_DATABASE_URL"]
    worker_user = get_user_by_id(int(args.user_id), dsn)
    if not worker_user or not worker_user.get("active"):
        parser.error("scheduler identity must be an active PostgreSQL user")
    session_epoch = int(worker_user["session_epoch"])

    def scan_all():
        for target in targets:
            try:
                result = run_scheduled_target(
                    target, user_id=args.user_id,
                    organization_id=args.organization_id,
                    output_root=output_root, config_path=config["_config_path"],
                    dsn=dsn, session_epoch=session_epoch,
                )
                LOG.info("scheduled scan completed: %s", result)
            except Exception:
                LOG.exception("scheduled scan failed for %s", target)

    scheduler = BlockingScheduler(timezone=zone)
    scheduler.add_job(
        scan_all, CronTrigger.from_crontab(cron, timezone=zone),
        id="tenant-passive-attack-surface-scans", max_instances=1,
        coalesce=True, misfire_grace_time=3600,
    )
    LOG.info("tenant-aware scheduler enabled; cron=%s timezone=%s targets=%s",
             cron, zone, len(targets))
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        LOG.info("scheduler stopped")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    main()
