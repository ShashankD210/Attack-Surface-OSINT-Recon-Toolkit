import unittest
from unittest.mock import patch

from scripts import postgres_outbox_daemon as daemon


class ProviderWriteGateTests(unittest.TestCase):
    def test_write_gate_is_disabled_by_default(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertFalse(daemon.provider_writes_enabled())

    def test_write_gate_requires_explicit_truthy_opt_in(self):
        for value in ("1", "true", "YES", "on"):
            self.assertTrue(daemon.provider_writes_enabled(value))
        for value in ("", "0", "false", "no", "enabled", "typo"):
            self.assertFalse(daemon.provider_writes_enabled(value))

    def test_disabled_worker_does_not_authenticate_or_claim_outbox(self):
        previous = daemon._STOP
        daemon._STOP = False
        try:
            def stop(_seconds):
                daemon._STOP = True
            with patch.object(daemon, "authenticate_service_principal") as authenticate, \
                 patch.object(daemon, "run_once") as run_once, \
                 patch.object(daemon.time, "sleep", side_effect=stop):
                daemon.run(token="unused", dsn="unused", poll_seconds=0,
                           enable_ticket_writes=False)
            authenticate.assert_not_called()
            run_once.assert_not_called()
        finally:
            daemon._STOP = previous


if __name__ == "__main__":
    unittest.main()
