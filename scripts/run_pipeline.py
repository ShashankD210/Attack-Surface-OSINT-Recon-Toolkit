#!/usr/bin/env python3
"""Run the authorized OSINT pipeline with active checks explicitly opt-in.

Passive sources are the default. Network checks against target infrastructure
require --include-active and must only be used within written authorization.
"""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PASSIVE_TOOLS = [
    ("crtsh_subdomains.py", ["{domain}", "--json", "{out}/data/subdomains.json", "--txt", "{out}/data/subdomains.txt"]),
    ("whois_dns_recon.py", ["{domain}", "--json", "{out}/data/whois_dns.json"]),
    ("wayback_urls.py", ["{domain}", "--json", "{out}/data/wayback.json"]),
    ("ipinfo_asn_lookup.py", ["{domain}", "--json", "{out}/data/asn.json"]),
]

ACTIVE_TOOLS = [
    ("dns_zone_transfer_check.py", ["{domain}"]),
    ("tech_fingerprint.py", ["https://{domain}", "--json", "{out}/data/tech.json"]),
    ("cloud_bucket_enum.py", ["{domain}", "--json", "{out}/data/buckets.json"]),
    ("ssl_cert_inspector.py", ["{domain}", "--json", "{out}/data/certs.json"]),
    ("security_headers_check.py", ["https://{domain}", "--json", "{out}/data/headers.json"]),
    ("robots_sitemap_recon.py", ["https://{domain}", "--json", "{out}/data/robots_sitemap.json"]),
    ("subdomain_takeover_check.py", ["{out}/data/subdomains.txt", "--json", "{out}/data/takeover.json"]),
]


def validate_domain(value):
    """Accept a DNS hostname only; reject URLs, paths, credentials and options."""
    value = value.strip().rstrip(".").lower()
    if not value or len(value) > 253 or value.startswith("-"):
        raise argparse.ArgumentTypeError("provide a valid DNS hostname, e.g. example.com")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise argparse.ArgumentTypeError("target is not a valid IDNA hostname")
    labels = value.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise argparse.ArgumentTypeError("provide a valid DNS hostname, e.g. example.com")
    return value


def run(cmd):
    print("[*] $ " + " ".join(str(part) for part in cmd), flush=True)
    subprocess.run(cmd, cwd=str(ROOT), check=True)


def main():
    parser = argparse.ArgumentParser(description="Run passive OSINT; active checks require explicit opt-in.")
    parser.add_argument("domain", type=validate_domain, help="Target DNS hostname, e.g. example.com")
    parser.add_argument("--out", default="reports", help="Output directory (default: reports)")
    parser.add_argument("--skip", nargs="*", default=[], help="Tool filenames to skip")
    parser.add_argument("--venv", default="scripts/venv", help="Virtual environment path, relative to repository root")
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF report generation")
    parser.add_argument(
        "--include-active", action="store_true",
        help="Run low-impact checks against target infrastructure; requires written authorization",
    )
    args = parser.parse_args()

    if args.include_active:
        print("[!] Active checks enabled. Confirm the target is in your written scope.", flush=True)
    else:
        print("[i] Passive-only mode. Use --include-active only for explicitly authorized targets.", flush=True)

    venv = Path(args.venv)
    if not venv.is_absolute():
        venv = ROOT / venv
    py = venv / "bin" / "python"
    if not py.is_file():
        parser.error(f"virtual environment not found at {py}; run 'make setup' first")

    out = Path(args.out).expanduser().resolve()
    data_dir = out / "data"
    reports_dir = out / "reports"
    data_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    tools = PASSIVE_TOOLS + (ACTIVE_TOOLS if args.include_active else [])
    skipped = set(args.skip)
    failures = []
    for filename, template in tools:
        if filename in skipped:
            print(f"[i] Skipping {filename}")
            continue
        command = [str(py), str(ROOT / "scripts" / filename)]
        command.extend(arg.format(domain=args.domain, out=str(out)) for arg in template)
        try:
            run(command)
        except subprocess.CalledProcessError as exc:
            print(f"[!] {filename} failed with exit code {exc.returncode}", flush=True)
            failures.append(filename)

    inventory_prefix = reports_dir / "inventory"
    try:
        run([str(py), str(ROOT / "scripts/merge_inventory.py"), str(out) + os.sep, "--out", str(inventory_prefix)])
        run([str(py), str(ROOT / "scripts/generate_dashboard.py"), str(inventory_prefix) + ".json", "--out", str(reports_dir / "report.html")])
    except subprocess.CalledProcessError as exc:
        print(f"[!] Report generation failed with exit code {exc.returncode}", file=sys.stderr)
        return exc.returncode

    if not args.no_pdf:
        try:
            run([str(py), str(ROOT / "scripts/generate_single_pdf.py"), str(out), "--out", str(reports_dir / "report.pdf")])
        except subprocess.CalledProcessError as exc:
            print(f"[!] PDF generation failed with exit code {exc.returncode}", flush=True)
            failures.append("generate_single_pdf.py")

    print(f"\n[+] Pipeline finished. Data: {data_dir} | Reports: {reports_dir}")
    if failures:
        print("[!] Partial results: " + ", ".join(failures), file=sys.stderr)
        return 1
    print("[+] All selected stages completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
