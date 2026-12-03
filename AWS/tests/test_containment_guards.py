"""Preserve authorization limits without calling networking or firewall executors."""
import argparse
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix", "Linux policy module.")
class AuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("containment_policy", ROOT / "linux/defender-vpn-containment.py")
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        self.policy = {"station": "synthetic", "interface": "df-test", "peer_ip": "192.0.2.10",
                       "peer_key": "synthetic-public-key", "digest": "abc", "approvers": {"reviewer": "synthetic"}}

    def test_duration_limits(self):
        for value in (0, -1, 7201, True, "60"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.module.check_seconds(value)
        self.assertEqual(self.module.check_seconds(7200), 7200)

    def test_standing_authorization_limits(self):
        args = {"approver": "reviewer", "days": 1, "max_blocks_per_day": 1, "max_seconds": 60}
        for changes in ({"days": 91}, {"max_blocks_per_day": 49}, {"max_seconds": 7201}, {"approver": "unknown"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.module.prepare_auto(argparse.Namespace(**(args | changes)), self.policy)

    def test_expired_or_wrong_target_authorization(self):
        args = argparse.Namespace(approver="reviewer", days=1, max_blocks_per_day=1, max_seconds=60)
        approved = self.module.prepare_auto(args, self.policy)
        changes = [{"not_after": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()},
                   {"peer_ip": "192.0.2.99"}, {"max_blocks_per_day": 49}, {"max_seconds": 7201}]
        with patch.object(self.module, "verify_signature"), patch.object(self.module, "command", side_effect=AssertionError("No executors")):
            for change in changes:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.module.validate_authorization(json.dumps(approved | change).encode(), b"synthetic", self.policy)

    def test_daily_quota_persists(self):
        with tempfile.TemporaryDirectory() as directory:
            self.module.auto_allowance(Path(directory), self.policy, 1)
            with self.assertRaises(ValueError):
                self.module.auto_allowance(Path(directory), self.policy, 1)

    def test_real_signature_and_tamper_rejection_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            key = path / "ephemeral-key"
            data = path / "request"
            data.write_bytes(b'{"synthetic":true}')
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, timeout=15)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", self.module.NAMESPACE, str(data)],
                           capture_output=True, check=True, timeout=15)
            signature = data.with_suffix(".sig").read_bytes()
            public = key.with_suffix(".pub").read_text().strip()
            self.module.verify_signature(data.read_bytes(), signature, "reviewer", public)
            with self.assertRaises(ValueError):
                self.module.verify_signature(b'{"synthetic":false}', signature, "reviewer", public)


if __name__ == "__main__":
    unittest.main()
