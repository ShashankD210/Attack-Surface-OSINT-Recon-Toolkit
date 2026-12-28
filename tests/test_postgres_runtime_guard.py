import unittest

from scripts.postgres_runtime_guard import require_legacy_pipeline_backend


class LegacyPipelineBackendGuardTests(unittest.TestCase):
    def test_defaults_to_local_sqlite(self):
        self.assertEqual(require_legacy_pipeline_backend({}), "sqlite")

    def test_allows_explicit_sqlite_mode(self):
        self.assertEqual(
            require_legacy_pipeline_backend({"AST_WEB_BACKEND": "sqlite"}),
            "sqlite",
        )

    def test_rejects_postgres_backend_aliases(self):
        for backend in ("postgres", "postgresql", " POSTGRES "):
            with self.subTest(backend=backend):
                with self.assertRaisesRegex(RuntimeError, "tenant-bound service identity"):
                    require_legacy_pipeline_backend({"AST_WEB_BACKEND": backend})

    def test_rejects_postgres_dsn_from_toml_configuration(self):
        with self.assertRaisesRegex(RuntimeError, "authorized-target grant"):
            require_legacy_pipeline_backend({}, platform_database="postgresql://db/app")

    def test_rejects_postgres_platform_database_dsn(self):
        for dsn in ("postgres://user@db/app", "postgresql://user@db/app"):
            with self.subTest(dsn=dsn):
                with self.assertRaisesRegex(RuntimeError, "authorized-target grant"):
                    require_legacy_pipeline_backend({"AST_PLATFORM_DB": dsn})


if __name__ == "__main__":
    unittest.main()
