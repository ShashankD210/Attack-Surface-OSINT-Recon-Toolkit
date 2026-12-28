#!/usr/bin/env python3
"""Shared platform services: configuration, structured logs, scan history and inventory quality."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import re
import sqlite3
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = ROOT / "config" / "toolkit.toml"
SOURCE_CONFIDENCE = {
    "crtsh": 0.90, "dns": 0.95, "whois": 0.95, "wayback": 0.80,
    "shodan": 0.90, "asn": 0.95, "tech_fingerprint": 0.85,
    "cloud_bucket_enum": 0.65, "subdomain_takeover": 0.45,
    "ssl_cert": 0.95, "security_headers": 0.95, "robots_sitemap": 0.90,
    "username_presence": 0.60, "email_pattern": 0.25,
}
logger = logging.getLogger("ast")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def load_dotenv(path=None):
    """Load simple KEY=VALUE entries without overriding the process environment."""
    path = Path(path or ROOT / ".env")
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            os.environ.setdefault(key, value)


def get_api_key(config, service):
    """Resolve a configured API-key environment-variable name without storing secrets."""
    env_name = config.get("api_keys", {}).get(service)
    return os.environ.get(env_name, "") if env_name else ""


def load_config(path=None):
    load_dotenv()
    config_path = Path(path or os.environ.get("AST_CONFIG", DEFAULT_CONFIG))
    if not config_path.is_absolute():
        config_path = ROOT / config_path
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open("rb") as stream:
        config = tomllib.load(stream)
    config["_config_path"] = str(config_path)
    return config


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("scan_id", "target", "stage", "duration_ms", "status", "error"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(config, output_dir=None):
    out = Path(output_dir or config.get("output", {}).get("directory", "reports"))
    if not out.is_absolute():
        out = ROOT / out
    out.mkdir(parents=True, exist_ok=True)
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    formatter = JsonFormatter()
    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(formatter)
    logger.addHandler(console)
    log_name = config.get("output", {}).get("log_file", "reports/toolkit.jsonl")
    log_path = Path(log_name)
    if not log_path.is_absolute():
        log_path = ROOT / log_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    return logger


class ScanHistory:
    """SQLite-backed scan history. One row per pipeline invocation."""
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute():
            self.path = ROOT / self.path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY, target TEXT NOT NULL, started_at TEXT NOT NULL,
                finished_at TEXT, status TEXT NOT NULL, mode TEXT NOT NULL,
                asset_count INTEGER DEFAULT 0, risk_summary TEXT DEFAULT '{}',
                output_dir TEXT, error TEXT
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS scans_target_started ON scans(target, started_at)")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def start(self, scan_id, target, mode, output_dir):
        with self.connect() as db:
            db.execute("INSERT INTO scans(scan_id,target,started_at,status,mode,output_dir) VALUES(?,?,?,?,?,?)",
                       (scan_id, target, utc_now(), "running", mode, str(output_dir)))

    def finish(self, scan_id, status, asset_count=0, risk_summary=None, error=None):
        with self.connect() as db:
            db.execute("""UPDATE scans SET finished_at=?,status=?,asset_count=?,risk_summary=?,error=?
                          WHERE scan_id=?""",
                       (utc_now(), status, int(asset_count), json.dumps(risk_summary or {}),
                        str(error)[:2000] if error else None, scan_id))

    def list_scans(self, limit=50, target=None):
        query = "SELECT * FROM scans"
        params = []
        if target:
            query += " WHERE target=?"
            params.append(target)
        query += " ORDER BY started_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self.connect() as db:
            return [dict(row) for row in db.execute(query, params).fetchall()]


def canonical_value(value):
    value = str(value or "").strip()
    if not value:
        return ""
    if "://" in value:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        port = f":{parsed.port}" if parsed.port else ""
        path = re.sub(r"/+", "/", parsed.path or "/").rstrip("/") or "/"
        return urlunsplit((parsed.scheme.lower(), host + port, path, parsed.query, ""))
    if re.fullmatch(r"[A-Fa-f0-9:.]+", value) and ":" in value:
        return value.lower()
    return value.rstrip(".").lower()


def assess_asset(asset, thresholds=None):
    """Return a transparent heuristic score and evidence confidence; never assert exploitability."""
    kind = str(asset.get("type", "")).lower()
    detail = asset.get("detail") if isinstance(asset.get("detail"), dict) else {}
    thresholds = thresholds or {}
    high_threshold = int(thresholds.get("high_threshold", 70))
    medium_threshold = int(thresholds.get("medium_threshold", 40))
    score, reasons = 10, ["discovered asset; review business relevance"]
    source_aliases = {"crtsh_subdomains":"crtsh","crt.sh":"crtsh","whois_dns_recon":"whois","ipinfo_asn_lookup":"asn","wayback_urls":"wayback","cloud_bucket_enum":"cloud_bucket_enum","subdomain_takeover_check":"subdomain_takeover","ssl_cert_inspector":"ssl_cert","security_headers_check":"security_headers","robots_sitemap_recon":"robots_sitemap"}
    provenance = asset.get("sources") or [asset.get("source", "")]
    confidence = max((SOURCE_CONFIDENCE.get(source_aliases.get(str(s).lower(), str(s).lower()), 0.50) for s in provenance), default=0.50)
    status = "needs_review"

    if kind == "takeover_candidate":
        score, confidence = 65, min(confidence, 0.45)
        reasons = ["dangling-DNS pattern reported; provider-specific validation required"]
    elif kind == "cloud_bucket":
        score, confidence = 55, min(confidence, 0.65)
        reasons = ["cloud storage candidate; verify ownership and access controls"]
        evidence = str(detail.get("status", "")).lower()
        if "public" in evidence or detail.get("public") is True:
            score, confidence = 85, 0.85
            reasons.append("source explicitly reports public access; independently verify")
    elif kind == "security_headers":
        missing = detail.get("missing_headers") or detail.get("missing") or []
        if isinstance(missing, list) and missing:
            score = min(70, 20 + 8 * len(missing))
            reasons = [f"{len(missing)} security header(s) absent"]
        else:
            score, reasons = 15, ["header result has no explicit missing-header evidence"]
    elif kind == "ssl_certificate":
        days = detail.get("days_until_expiry")
        if isinstance(days, (int, float)):
            score = 80 if days < 0 else 60 if days <= 7 else 35 if days <= 30 else 10
            reasons = [f"certificate expiry reported in {int(days)} day(s)"]
        else:
            score, reasons = 15, ["certificate metadata collected; expiry not normalized"]
    elif kind in ("email_candidate", "username_handle"):
        score, confidence = 5, min(confidence, 0.30)
        reasons = ["identity candidate only; not an attack-surface vulnerability"]
    elif kind in ("hostname", "ip_address", "shodan_host"):
        score, reasons = 25, ["externally observable host or address; exposure context required"]
    elif kind == "archived_url":
        score, reasons = 15, ["historical URL; may be stale or no longer reachable"]

    score = max(0, min(100, int(score)))
    status = "high_review" if score >= high_threshold else "medium_review" if score >= medium_threshold else "informational"
    if confidence < 0.60:
        status = "low_confidence_review"
    return {"risk_score": score, "confidence": round(float(confidence), 2),
            "assessment": status, "risk_reasons": reasons,
            "confirmed_vulnerability": False}


def enrich_inventory(inventory, config=None):
    """Deduplicate by type + normalized value while retaining source provenance."""
    merged = {}
    for raw in inventory.get("assets", []):
        asset = dict(raw)
        asset_type = str(asset.get("type", "unknown")).lower()
        value = canonical_value(asset.get("value"))
        if not value:
            continue
        key = (asset_type, value)
        if key not in merged:
            asset["type"], asset["value"] = asset_type, value
            asset["sources"] = sorted({str(asset.get("source", "unknown"))})
            asset["evidence"] = [asset.get("detail", {})]
            merged[key] = asset
        else:
            current = merged[key]
            current["sources"] = sorted(set(current["sources"]) | {str(asset.get("source", "unknown"))})
            current["evidence"].append(asset.get("detail", {}))
            if len(json.dumps(current["detail"], default=str)) < len(json.dumps(asset.get("detail", {}), default=str)):
                current["detail"] = asset.get("detail", {})
    assets = list(merged.values())
    for asset in assets:
        # Use strongest provenance confidence but retain candidate penalties in assess_asset.
        result = assess_asset(asset, (config or {}).get("scoring", {}))
        asset.update(result)
    assets.sort(key=lambda a: (-a["risk_score"], a["type"], a["value"]))
    inventory["assets"] = assets
    inventory["asset_count"] = len(assets)
    inventory["deduplicated"] = True
    inventory["risk_summary"] = {
        "high_review": sum(a["assessment"] == "high_review" for a in assets),
        "medium_review": sum(a["assessment"] == "medium_review" for a in assets),
        "low_confidence_review": sum(a["assessment"] == "low_confidence_review" for a in assets),
        "informational": sum(a["assessment"] == "informational" for a in assets),
        "confirmed_vulnerabilities": 0,
    }
    return inventory


def export_defectdojo(inventory, output_path):
    """Create a DefectDojo Generic Findings Import JSON payload (no network request)."""
    findings = []
    for asset in inventory.get("assets", []):
        if asset.get("risk_score", 0) < 40:
            continue
        findings.append({
            "title": f"Attack-surface review: {asset.get('type')} — {asset.get('value')}",
            "description": "; ".join(asset.get("risk_reasons", [])),
            "severity": "High" if asset["risk_score"] >= 70 else "Medium",
            "unique_id_from_tool": hashlib.sha256(
                f"{asset.get('type')}|{asset.get('value')}".encode()).hexdigest(),
            "active": True, "verified": False, "false_p": False,
            "impact": "Heuristic prioritization only; validate manually before remediation.",
            "references": ", ".join(asset.get("sources", [])),
        })
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    return len(findings)


def main():
    parser = argparse.ArgumentParser(description="Inspect scan history or export a vulnerability-platform payload.")
    sub = parser.add_subparsers(dest="command", required=True)
    history = sub.add_parser("history")
    history.add_argument("--config")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--target")
    export = sub.add_parser("export-defectdojo")
    export.add_argument("inventory")
    export.add_argument("--out", default="reports/defectdojo-findings.json")
    args = parser.parse_args()
    config = load_config(getattr(args, "config", None))
    if args.command == "history":
        db_path = config.get("output", {}).get("history_database", "reports/scan-history.sqlite3")
        for row in ScanHistory(db_path).list_scans(args.limit, args.target):
            print(json.dumps(row, ensure_ascii=False))
    else:
        data = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
        count = export_defectdojo(data, args.out)
        print(f"Exported {count} review finding(s) to {args.out}; no API request was made.")


if __name__ == "__main__":
    main()
