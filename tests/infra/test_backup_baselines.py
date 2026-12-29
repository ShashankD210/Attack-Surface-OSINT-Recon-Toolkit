"""Regression tests for security-critical Terraform backup baseline settings.

These checks intentionally use only the Python standard library so they can run
in CI without cloud credentials or provider access. They are guardrails, not a
replacement for provider policy evaluation or a live restore rehearsal.
"""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


def source(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


class BackupBaselinePolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.aws = source("infra/aws-backup/main.tf")
        cls.azure = source("infra/azure-backup/main.tf")
        cls.gcp = source("infra/gcp-backup/main.tf")

    def test_aws_bucket_is_private_encrypted_versioned_and_protected(self) -> None:
        for setting in (
            "block_public_acls       = true",
            "ignore_public_acls      = true",
            "block_public_policy     = true",
            "restrict_public_buckets = true",
            'sse_algorithm = "AES256"',
            'status = "Enabled"',
            "prevent_destroy = true",
            'variable = "aws:SecureTransport"',
            'values   = ["false"]',
        ):
            with self.subTest(setting=setting):
                self.assertIn(setting, self.aws)

    def test_azure_storage_enforces_transport_privacy_and_recovery_controls(self) -> None:
        for setting in (
            'min_tls_version                   = "TLS1_2"',
            "https_traffic_only_enabled        = true",
            "allow_nested_items_to_be_public   = false",
            "public_network_access_enabled     = false",
            "shared_access_key_enabled         = false",
            "infrastructure_encryption_enabled = true",
            "versioning_enabled = true",
            "delete_retention_policy",
            "container_delete_retention_policy",
            "prevent_destroy = true",
            'container_access_type = "private"',
        ):
            with self.subTest(setting=setting):
                self.assertIn(setting, self.azure)

    def test_gcp_bucket_enforces_private_access_versioning_and_retention(self) -> None:
        for setting in (
            "uniform_bucket_level_access = true",
            'public_access_prevention    = "enforced"',
            "force_destroy               = false",
            "enabled = true",
            "soft_delete_policy",
            "prevent_destroy = true",
        ):
            with self.subTest(setting=setting):
                self.assertIn(setting, self.gcp)

    def test_no_provider_baseline_allows_public_or_force_destroy(self) -> None:
        for provider, content in (
            ("AWS", self.aws),
            ("Azure", self.azure),
            ("GCP", self.gcp),
        ):
            with self.subTest(provider=provider):
                self.assertNotIn("force_destroy               = true", content)
                self.assertNotIn("public_network_access_enabled     = true", content)
                self.assertNotIn("container_access_type = \"blob\"", content)


if __name__ == "__main__":
    unittest.main()
