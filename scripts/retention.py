#!/usr/bin/env python3
"""Age-based retention for generated snapshots, JSONL logs and SQLite history.

Dry-run is the default. Deletion requires --apply and configured retention windows.
"""
import argparse
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from .platform_core import load_config
except ImportError:
    from platform_core import load_config

ROOT = Path(__file__).resolve().parents[1]


def cutoff(days):
    return datetime.now(timezone.utc) - timedelta(days=int(days))


def file_timestamp(path):
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
    except OSError:
        return datetime.now(timezone.utc)


def prune_files(directory, pattern, days, apply=False):
    root = Path(directory)
    if not root.is_absolute():
        root = ROOT / root
    threshold = cutoff(days)
    candidates = []
    if root.exists():
        for path in root.glob(pattern):
            if path.is_file() and file_timestamp(path) < threshold:
                candidates.append(path)
    if apply:
        for path in candidates:
            path.unlink(missing_ok=True)
    return {"kind": "files", "directory": str(root), "days": int(days),
            "count": len(candidates), "paths": [str(p) for p in candidates]}


def prune_jsonl(path, days, apply=False):
    target = Path(path)
    if not target.is_absolute():
        target = ROOT / target
    threshold = cutoff(days)
    if not target.is_file():
        return {"kind": "jsonl", "path": str(target), "removed": 0, "kept": 0}
    kept, removed = [], 0
    for line in target.read_text(encoding="utf-8").splitlines():
        try:
            record = json.loads(line)
            stamp = datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if stamp < threshold:
                removed += 1
            else:
                kept.append(line)
        except (ValueError, KeyError, TypeError):
            # Preserve malformed/unrecognized records; never delete data we cannot date.
            kept.append(line)
    if apply and removed:
        temp = target.with_suffix(target.suffix + ".retention.tmp")
        temp.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
        temp.replace(target)
    return {"kind": "jsonl", "path": str(target), "removed": removed,
            "kept": len(kept)}


def prune_scan_history(path, days, apply=False):
    target = Path(path)
    if not target.is_absolute():
        target = ROOT / target
    if not target.exists():
        return {"kind": "scan_history", "path": str(target), "count": 0}
    threshold = cutoff(days).isoformat()
    with sqlite3.connect(target) as db:
        row = db.execute("SELECT COUNT(*) FROM scans WHERE started_at < ?", (threshold,)).fetchone()
        count = int(row[0])
        if apply:
            db.execute("DELETE FROM scans WHERE started_at < ?", (threshold,))
            db.commit()
    return {"kind": "scan_history", "path": str(target), "count": count,
            "days": int(days)}


def run(config, apply=False):
    settings = config.get("retention", {})
    if not settings.get("enabled", False):
        return [{"kind": "retention", "status": "disabled"}]
    output = config.get("output", {})
    results = [
        prune_files(settings.get("snapshot_directory", "reports/snapshots"),
                    "*.json", settings.get("snapshots_days", 90), apply),
        prune_jsonl(output.get("log_file", "reports/toolkit.jsonl"),
                    settings.get("logs_days", 30), apply),
        prune_scan_history(output.get("history_database", "reports/scan-history.sqlite3"),
                           settings.get("scan_history_days", 365), apply),
    ]
    return results


def main():
    parser = argparse.ArgumentParser(description="Review or apply configured data-retention policies.")
    parser.add_argument("--config")
    parser.add_argument("--apply", action="store_true",
                        help="perform deletions; without this flag only report candidates")
    args = parser.parse_args()
    if os.environ.get("AST_WEB_BACKEND", "sqlite").strip().lower() == "postgres":
        parser.error("this CLI is SQLite/offline-only; use python -m scripts.postgres_retention with an authenticated tenant session")
    results = run(load_config(args.config), args.apply)
    print(json.dumps({"mode": "apply" if args.apply else "dry_run",
                      "results": results}, indent=2))
    if not args.apply:
        print("Dry-run only. Re-run with --apply after reviewing the candidate list.")


if __name__ == "__main__":
    main()
