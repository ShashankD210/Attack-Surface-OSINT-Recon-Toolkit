"""Database-independent validation tests for PostgreSQL auth inputs."""
import unittest
from unittest.mock import patch

from scripts import postgres_auth as auth


class PostgresAuthInputValidationTests(unittest.TestCase):
    def test_password_reset_lifetime_must_be_between_one_minute_and_one_day(self):
        for ttl in (0, -1, 1441, True, 1.5, "30"):
            with self.subTest(ttl=ttl):
                with patch.object(auth, "connect") as connect:
                    with self.assertRaises(ValueError):
                        auth.issue_password_reset(1, ttl_minutes=ttl)
                    connect.assert_not_called()

    def test_recovery_code_set_must_contain_between_one_and_ten_codes(self):
        for codes in ([], ["a"] * 11):
            with self.subTest(codes=len(codes)):
                with patch.object(auth, "connect") as connect:
                    with self.assertRaises(ValueError):
                        auth.replace_recovery_codes(1, codes)
                    connect.assert_not_called()

    def test_recovery_code_input_must_be_a_collection(self):
        for codes in (None, "single-code", b"single-code", 42):
            with self.subTest(codes=codes):
                with patch.object(auth, "connect") as connect:
                    with self.assertRaises(ValueError):
                        auth.replace_recovery_codes(1, codes)
                    connect.assert_not_called()

    def test_recovery_codes_must_be_nonblank_strings(self):
        for codes in ([""], ["   "], [None], ["valid", "  "]):
            with self.subTest(codes=codes):
                with patch.object(auth, "connect") as connect:
                    with self.assertRaises(ValueError):
                        auth.replace_recovery_codes(1, codes)
                    connect.assert_not_called()

    def test_recovery_codes_must_be_unique_after_trimming(self):
        with patch.object(auth, "connect") as connect:
            with self.assertRaises(ValueError):
                auth.replace_recovery_codes(1, ["code-a", " code-a "])
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
