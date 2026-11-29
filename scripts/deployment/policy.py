"""Prevent updates to explicitly preserved servers; policy stays developer-local."""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import json
from pathlib import Path
import subprocess

from lib.workspace import ROOT
POLICY_PATH = ROOT / ".local/deployment-policy.json"
DEFAULT_INVENTORY = ".local/current-inventory.json"


def assert_update_allowed(host, ssh_config=None):
    if not POLICY_PATH.exists():
        return
    policy = json.loads(POLICY_PATH.read_text())
    protected = {str(item).lower() for item in policy.get("protected_hosts", [])}
    literal = host.rsplit("@", 1)[-1].strip("[]").lower()
    if literal in protected:
        raise RuntimeError("Deployment blocked: target is a preserved server; explicit user reauthorization is required")
    command = ["ssh"]
    if ssh_config:
        command.extend(["-F", str(ssh_config)])
    result = subprocess.run(command + ["-G", host], capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError("Cannot resolve SSH target for deployment policy check")
    resolved = next((line.split(None, 1)[1].lower() for line in result.stdout.splitlines()
                     if line.startswith("hostname ")), literal)
    if resolved in protected:
        raise RuntimeError("Deployment blocked: SSH alias resolves to a preserved server")


def assert_inventory_allowed(inventory, gateway_only=False):
    hosts = [inventory["gateway"]["ssh"]]
    if not gateway_only:
        hosts.extend(agent["ssh"] for agent in inventory.get("agents", []))
    for host in hosts:
        assert_update_allowed(host, inventory.get("ssh_config"))
