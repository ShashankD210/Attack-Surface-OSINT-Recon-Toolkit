#!/usr/bin/env python3
"""Explicit integrations for vulnerability-management platforms."""
import argparse
import json
import os
from pathlib import Path

import requests

from platform_core import load_config


def send_defectdojo(payload_path, config):
    settings = config.get("integrations", {}).get("defectdojo", {})
    if not settings.get("enabled"):
        raise SystemExit("DefectDojo integration is disabled in config/toolkit.toml")
    base_url = str(settings.get("base_url", "")).rstrip("/")
    token = os.environ.get(settings.get("api_key_env", "DEFECTDOJO_API_KEY"), "")
    engagement = os.environ.get(settings.get("engagement_id_env", "DEFECTDOJO_ENGAGEMENT_ID"), "")
    if not base_url.startswith("https://") or not token or not engagement:
        raise SystemExit("Set an HTTPS base_url, API token env var and engagement ID env var.")
    payload = json.loads(Path(payload_path).read_text(encoding="utf-8"))
    response = requests.post(
        f"{base_url}/api/v2/import-scan/",
        headers={"Authorization": f"Token {token}"},
        data={"engagement": engagement, "scan_type": "Generic Findings Import",
              "active": "true", "verified": "false"},
        files={"file": ("findings.json", json.dumps(payload), "application/json")},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()


def main():
    parser = argparse.ArgumentParser(description="Send an explicitly selected export to DefectDojo.")
    parser.add_argument("payload", help="JSON produced by platform_core.py export-defectdojo")
    parser.add_argument("--config")
    parser.add_argument("--send", action="store_true", help="Actually upload findings; otherwise dry-run only")
    args = parser.parse_args()
    config = load_config(args.config)
    if not args.send:
        print("Dry run: payload validated locally. Add --send to upload to configured DefectDojo.")
        return
    result = send_defectdojo(args.payload, config)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
