import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parents[2]/"scripts"))
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import deployment_policy as policy


class DeploymentPolicyTests(unittest.TestCase):
    def test_preserved_server_blocked_for_any_ssh_user(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"protected_hosts": ["203.0.113.9"]}))
            with mock.patch.object(policy, "POLICY_PATH", path), mock.patch.object(policy.subprocess, "run") as run:
                for user in ("root", "operator"):
                    with self.assertRaisesRegex(RuntimeError, "preserved"):
                        policy.assert_update_allowed(user + "@203.0.113.9")
                run.assert_not_called()

    def test_ssh_alias_cannot_bypass_preserved_server_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"protected_hosts": ["203.0.113.9"]}))
            resolved = subprocess.CompletedProcess([], 0, stdout="hostname 203.0.113.9\n", stderr="")
            with mock.patch.object(policy, "POLICY_PATH", path), mock.patch.object(policy.subprocess, "run", return_value=resolved):
                with self.assertRaisesRegex(RuntimeError, "preserved"):
                    policy.assert_update_allowed("preserved-alias", "private-config")
                with self.assertRaisesRegex(RuntimeError, "preserved"):
                    policy.assert_update_allowed("root@198.51.100.8", "private-config")

    def test_new_server_allowed_and_inventory_checked_before_deployment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({"protected_hosts": ["203.0.113.9"]}))
            resolved = subprocess.CompletedProcess([], 0, stdout="hostname 198.51.100.8\n", stderr="")
            with mock.patch.object(policy, "POLICY_PATH", path), mock.patch.object(policy.subprocess, "run", return_value=resolved):
                policy.assert_update_allowed("root@198.51.100.8")
                with self.assertRaisesRegex(RuntimeError, "preserved"):
                    policy.assert_inventory_allowed({"gateway": {"ssh": "root@198.51.100.8"}, "agents": [{"ssh": "root@203.0.113.9"}]})


if __name__ == "__main__":
    unittest.main()
