"""Bounded, read-only staging smoke/load probe for the Flask console.

This tool sends GET requests only. It is intentionally not a general-purpose
load generator and must never be pointed at production or third-party targets.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from urllib.parse import urlsplit

SAFE_PATHS = ("/healthz", "/login", "/dashboard", "/metrics", "/reports/inventory.pdf")
SECURITY_HEADERS = (
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Content-Security-Policy",
)


def validate_base_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("staging URL must use HTTPS (HTTP is allowed only on loopback)")
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("provide an absolute HTTP(S) base URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("base URL must not contain credentials, query, or fragment")
    return value.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def probe(url: str, timeout: float) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "AST-Staging-Acceptance-Probe/1.0", "Accept": "*/*"},
        method="GET",
    )
    started = time.perf_counter()
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            headers = {key.lower(): value for key, value in response.headers.items()}
            response.read(65536)
    except urllib.error.HTTPError as exc:
        status = exc.code
        headers = {key.lower(): value for key, value in exc.headers.items()}
        exc.close()
    elapsed_ms = (time.perf_counter() - started) * 1000
    missing = [name for name in SECURITY_HEADERS if name.lower() not in headers]
    return {"url": url, "status": status, "latency_ms": round(elapsed_ms, 2),
            "missing_security_headers": missing}


def run(base_url: str, requests_count: int, concurrency: int, timeout: float) -> dict:
    targets = [base_url + path for path in SAFE_PATHS]
    tasks = [targets[index % len(targets)] for index in range(requests_count)]
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(probe, url, timeout) for url in tasks]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    latencies = [item["latency_ms"] for item in results]
    statuses = Counter(str(item["status"]) for item in results)
    missing = sorted({header for item in results for header in item["missing_security_headers"]})
    health = [item for item in results if item["url"].endswith("/healthz")]
    health_failures = [item["status"] for item in health if item["status"] != 200]
    protected = [item for item in results if item["url"].endswith(("/dashboard", "/metrics", "/reports/inventory.pdf"))]
    unexpected_protected = [item["status"] for item in protected
                            if item["status"] not in {301, 302, 303, 401, 403}]
    return {
        "requests": len(results),
        "concurrency": concurrency,
        "status_counts": dict(statuses),
        "latency_ms": {
            "min": round(min(latencies), 2),
            "mean": round(statistics.mean(latencies), 2),
            "p95": round(sorted(latencies)[min(len(latencies) - 1, int(len(latencies) * .95))], 2),
            "max": round(max(latencies), 2),
        },
        "healthz_non_200": health_failures,
        "protected_route_unexpected_status": unexpected_protected,
        "missing_security_headers": missing,
        "pass": not health_failures and not unexpected_protected and not missing,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="staging Flask base URL")
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--confirm-staging", action="store_true",
                        help="explicitly confirm this is an isolated staging target")
    args = parser.parse_args()
    if not args.confirm_staging:
        parser.error("refusing to run without --confirm-staging")
    if not 1 <= args.requests <= 200 or not 1 <= args.concurrency <= 20:
        parser.error("--requests must be 1..200 and --concurrency must be 1..20")
    if not 0.5 <= args.timeout <= 30:
        parser.error("--timeout must be 0.5..30 seconds")
    try:
        base_url = validate_base_url(args.base_url)
        report = run(base_url, args.requests, args.concurrency, args.timeout)
    except (ValueError, OSError, TimeoutError) as exc:
        print(json.dumps({"pass": False, "error": str(exc)}))
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
