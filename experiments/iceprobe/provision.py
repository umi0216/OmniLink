#!/usr/bin/env python3
"""Install an isolated, authenticated coturn lab and upload both probe binaries.

Requires coturn on the gateway and noninteractive sudo (or root) on both peers.
All deployment addresses and secrets belong in ignored .local/ files.
"""
import argparse
import io
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = ROOT / ".local/ice-lab"
sys.path.insert(0, str(ROOT / "scripts"))
from deployment_policy import assert_update_allowed


def private_directory(inventory):
    path = (ROOT / inventory.get("private_directory", ".local/ice-lab")).resolve()
    if not path.is_relative_to((ROOT / ".local").resolve()):
        raise RuntimeError("Experiment private_directory must stay under .local/")
    return path


def ssh(host, command, data=None, timeout=60, ssh_config=None):
    options = ["-F", str(ssh_config)] if ssh_config else []
    result = subprocess.run(["ssh", *options, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, command],
                            input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # Do not accidentally echo a remote config/secret in a failed operation.
        raise RuntimeError(f"SSH operation failed for {host}, exit={result.returncode}")
    return result.stdout


def put(host, path, data, mode=0o644):
    code = """import os,pathlib,sys,tempfile
p=pathlib.Path(sys.argv[1]);mode=int(sys.argv[2]);fd,name=tempfile.mkstemp(dir=p.parent)
with os.fdopen(fd,'wb') as f:f.write(sys.stdin.buffer.read());os.fchmod(f.fileno(),mode)
os.replace(name,p)
"""
    ssh(host, "sudo python3 -c " + shlex.quote(code) + " " + shlex.quote(path) + " " + str(mode), data)


def turn_limits(inventory):
    user=int(inventory.get("turn_user_quota",8))
    total=int(inventory.get("turn_total_quota",32))
    per_allocation=int(inventory.get("turn_max_bps",2097152))
    capacity=int(inventory.get("turn_bps_capacity",per_allocation*total))
    if not 1<=user<=total<=4096 or not 1<=per_allocation<=1073741824 or not per_allocation<=capacity<=1099511627776:
        raise ValueError("Invalid bounded TURN quotas")
    return user,total,per_allocation,capacity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--gateway-only", action="store_true", help="update only the selected public server")
    args = parser.parse_args()
    inv = json.loads(Path(args.inventory).read_text())
    user_quota,total_quota,max_bps,bps_capacity=turn_limits(inv)
    hosts = [inv["gateway_ssh"]] if args.gateway_only else [inv["gateway_ssh"], inv["agent_ssh"]]
    for host in hosts:
        assert_update_allowed(host, inv.get("ssh_config"))
    private = private_directory(inv)
    public_ip = str(ipaddress.IPv4Address(inv["gateway_public_ip"]))
    bind_ip = str(ipaddress.IPv4Address(inv["gateway_bind_ip"]))
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    private.chmod(0o700)
    secret_path = private / "turn-secret"
    if not secret_path.exists():
        fd = os.open(secret_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(secrets.token_urlsafe(48))
    secret = secret_path.read_text().strip()
    assert len(secret) >= 32
    binary = (private / "iceprobe").read_bytes()
    source = io.BytesIO()
    with tarfile.open(fileobj=source, mode="w:gz") as archive:
        for path in sorted(Path(__file__).parent.iterdir()):
            if path.is_file():
                archive.add(path, arcname=path.name)
    for host in dict.fromkeys(hosts):
        ssh(host, "sudo install -d -m 755 /opt/stun-turn-ice-lab /opt/stun-turn-ice-lab/src")
        ssh(host, "sudo tar xzf - --no-same-owner -C /opt/stun-turn-ice-lab/src", source.getvalue())
        put(host, "/opt/stun-turn-ice-lab/iceprobe.new", binary, 0o755)
        ssh(host, "sudo mv /opt/stun-turn-ice-lab/iceprobe.new /opt/stun-turn-ice-lab/iceprobe")
    gateway = inv["gateway_ssh"]
    ssh(gateway, "sudo install -d -m 750 -o root -g turnserver /etc/stun-turn-ice-lab")
    certificate = (
        "if ! sudo test -s /etc/stun-turn-ice-lab/turn.key; then sudo openssl req -x509 "
        "-newkey rsa:2048 -noenc -days 30 -subj " + shlex.quote("/CN=" + public_ip) +
        " -addext " + shlex.quote("subjectAltName=IP:" + public_ip) +
        " -keyout /etc/stun-turn-ice-lab/turn.key -out /etc/stun-turn-ice-lab/turn.crt >/dev/null 2>&1; fi; "
        "sudo chown root:turnserver /etc/stun-turn-ice-lab/turn.key; sudo chmod 640 /etc/stun-turn-ice-lab/turn.key"
    )
    ssh(gateway, certificate)
    cert = ssh(gateway, "sudo cat /etc/stun-turn-ice-lab/turn.crt")
    (private / "turn.crt").write_bytes(cert)
    for host in dict.fromkeys(hosts):
        put(host, "/opt/stun-turn-ice-lab/turn.crt", cert)
    config = f"""listening-port=3478
tls-listening-port=5349
listening-ip={bind_ip}
relay-ip={bind_ip}
external-ip={public_ip}/{bind_ip}
min-port=49180
max-port=49200
realm=ice-lab
server-name=ice-lab
fingerprint
use-auth-secret
static-auth-secret={secret}
stale-nonce=600
user-quota={user_quota}
total-quota={total_quota}
max-bps={max_bps}
bps-capacity={bps_capacity}
max-allocate-lifetime=600
no-cli
no-multicast-peers
no-tcp-relay
no-dtls
no-tlsv1
no-tlsv1_1
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::/0
cert=/etc/stun-turn-ice-lab/turn.crt
pkey=/etc/stun-turn-ice-lab/turn.key
log-file=stdout
simple-log
"""
    put(gateway, "/etc/stun-turn-ice-lab/turnserver.conf", config.encode(), 0o640)
    ssh(gateway, "sudo chown root:turnserver /etc/stun-turn-ice-lab/turnserver.conf")
    unit = """[Unit]
Description=Isolated authenticated ICE TURN experiment
After=network-online.target
Wants=network-online.target
[Service]
User=turnserver
Group=turnserver
RuntimeDirectory=stun-turn-ice-lab
ExecStart=/usr/bin/turnserver -c /etc/stun-turn-ice-lab/turnserver.conf --pidfile=/run/stun-turn-ice-lab/turnserver.pid
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
LimitNOFILE=4096
[Install]
WantedBy=multi-user.target
"""
    put(gateway, "/etc/systemd/system/stun-turn-ice-lab.service", unit.encode())
    ssh(gateway, "sudo systemctl daemon-reload && sudo systemctl enable --now stun-turn-ice-lab && sudo systemctl restart stun-turn-ice-lab && sudo systemctl is-active stun-turn-ice-lab")
    print("Selected probes uploaded; authenticated lab TURN service is active. No firewall rules were changed.")


if __name__ == "__main__":
    main()
