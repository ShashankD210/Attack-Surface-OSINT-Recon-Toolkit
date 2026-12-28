"""Unit tests for the bounded staging acceptance probe."""
import unittest

from scripts import staging_acceptance_probe as probe


class StagingProbeTests(unittest.TestCase):
    def test_requires_https_for_non_loopback_hosts(self):
        with self.assertRaises(ValueError):
            probe.validate_base_url("http://staging.example.test")

    def test_allows_http_only_for_loopback(self):
        self.assertEqual(probe.validate_base_url("http://127.0.0.1:5000/"), "http://127.0.0.1:5000")

    def test_rejects_embedded_credentials_and_query(self):
        for value in ("https://user:pass@example.test", "https://example.test/?token=x"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                probe.validate_base_url(value)

    def test_pdf_export_is_in_the_protected_route_probe(self):
        self.assertIn("/reports/inventory.pdf", probe.SAFE_PATHS)

    def test_run_reports_missing_security_headers_and_protected_route_bypass(self):
        def fake_probe(url, timeout):
            status = 200 if url.endswith(("/healthz", "/dashboard", "/metrics", "/reports/inventory.pdf")) else 200
            return {"url": url, "status": status, "latency_ms": 2.0,
                    "missing_security_headers": []}
        original = probe.probe
        try:
            probe.probe = fake_probe
            report = probe.run("https://staging.example.test", 5, 2, 1.0)
        finally:
            probe.probe = original
        self.assertFalse(report["pass"])
        self.assertEqual(report["protected_route_unexpected_status"], [200, 200, 200])

    def test_run_passes_for_healthy_and_protected_responses(self):
        def fake_probe(url, timeout):
            status = 302 if url.endswith("/dashboard") else 401 if url.endswith(("/metrics", "/reports/inventory.pdf")) else 200
            return {"url": url, "status": status, "latency_ms": 3.0,
                    "missing_security_headers": []}
        original = probe.probe
        try:
            probe.probe = fake_probe
            report = probe.run("https://staging.example.test", 5, 2, 1.0)
        finally:
            probe.probe = original
        self.assertTrue(report["pass"])
        self.assertEqual(report["requests"], 5)


if __name__ == "__main__":
    unittest.main()
