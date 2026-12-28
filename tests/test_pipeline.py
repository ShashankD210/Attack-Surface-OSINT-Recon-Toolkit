import argparse
import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "run_pipeline.py"
SPEC = importlib.util.spec_from_file_location("run_pipeline", MODULE_PATH)
pipeline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pipeline)


class ValidateDomainTests(unittest.TestCase):
    def test_accepts_normal_hostname(self):
        self.assertEqual(pipeline.validate_domain("Example.COM"), "example.com")

    def test_accepts_idna_hostname(self):
        self.assertEqual(pipeline.validate_domain("bücher.de"), "xn--bcher-kva.de")

    def test_rejects_url_and_path(self):
        for value in ("https://example.com", "example.com/path", "example.com:443"):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    pipeline.validate_domain(value)

    def test_rejects_option_like_and_malformed_values(self):
        for value in ("--help", "-example.com", "bad..example.com", "localhost", ""):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    pipeline.validate_domain(value)


class PipelineSafetyTests(unittest.TestCase):
    def test_active_checks_are_separate_from_default_stages(self):
        passive_names = {name for name, _ in pipeline.PASSIVE_TOOLS}
        active_names = {name for name, _ in pipeline.ACTIVE_TOOLS}
        self.assertTrue(passive_names)
        self.assertTrue(active_names)
        self.assertTrue(passive_names.isdisjoint(active_names))
        self.assertIn("dns_zone_transfer_check.py", active_names)
        self.assertNotIn("email_pattern_generator.py", passive_names)


if __name__ == "__main__":
    unittest.main()
