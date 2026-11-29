#!/usr/bin/env python3
"""Prepare a pinned, restricted reverse SSH control path before client roaming.

The internal device initiates SSH to the public gateway. The reverse listener
binds gateway loopback only; no system SSH configuration or firewall is changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

from provision import PRIVATE, assert_update_allowed, put, ssh

CONTROL = "/etc/stun-turn-ice-control"
PORT = 22222


def private_file(path, data):
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as file:
        file.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    args = parser.parse_args()
    inv = json.loads(Path(args.inventory).read_text())
    gateway, agent = inv["gateway_ssh"], inv["agent_ssh"]
    assert_update_allowed(gateway, inv.get("ssh_config"))
    assert_update_allowed(agent, inv.get("ssh_config"))
    public_key = ssh(gateway, "sudo cat /etc/ssh/ssh_host_ed25519_key.pub").decode().split()
    agent_host_key = ssh(agent, "sudo cat /etc/ssh/ssh_host_ed25519_key.pub").decode().split()
    user = ssh(gateway, "id -un").decode().strip()
    agent_user = ssh(agent, "id -un").decode().strip()
    ssh(agent, "sudo install -d -m 700 " + CONTROL + "; if ! sudo test -s " + CONTROL +
        "/id_ed25519; then sudo ssh-keygen -q -t ed25519 -N '' -C stun-turn-ice-control -f " + CONTROL + "/id_ed25519; fi")
    tunnel_key = ssh(agent, "sudo cat " + CONTROL + "/id_ed25519.pub").decode().split()
    assert tunnel_key[0] == "ssh-ed25519" and len(tunnel_key) >= 2
    marker = "stun-turn-ice-control-" + hashlib.sha256(tunnel_key[1].encode()).hexdigest()[:12]
    authorize = """import datetime,json,os,pathlib,pwd,sys,tempfile
j=json.load(sys.stdin);u=pwd.getpwnam(j['user']);directory=pathlib.Path(u.pw_dir)/'.ssh'
directory.mkdir(mode=0o700,exist_ok=True);os.chown(directory,u.pw_uid,u.pw_gid)
p=directory/'authorized_keys';lines=p.read_text().splitlines() if p.exists() else []
expiry=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=2)).strftime('%Y%m%d%H%M%SZ')
options='restrict,port-forwarding,permitlisten="127.0.0.1:22222",permitopen="127.0.0.1:1",command="/usr/bin/false",expiry-time="'+expiry+'"'
lines=[line for line in lines if not line.endswith(' '+j['marker'])]
lines.append(options+' '+j['key']+' '+j['marker'])
fd,name=tempfile.mkstemp(dir=directory)
with os.fdopen(fd,'w') as f:f.write('\\n'.join(lines)+'\\n');os.fchmod(f.fileno(),0o600);os.fchown(f.fileno(),u.pw_uid,u.pw_gid)
os.replace(name,p)
"""
    ssh(gateway, "sudo python3 -c " + shlex.quote(authorize), json.dumps({"user": user, "key": " ".join(tunnel_key[:2]), "marker": marker}).encode())
    endpoint = inv["gateway_public_ip"]
    put(agent, CONTROL + "/known_hosts", f"{endpoint} {' '.join(public_key[:2])}\n".encode(), 0o600)
    unit = f"""[Unit]
Description=Temporary ICE experiment reverse SSH control channel
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/bin/ssh -F /dev/null -NT -i {CONTROL}/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={CONTROL}/known_hosts -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes -R 127.0.0.1:{PORT}:127.0.0.1:22 {user}@{endpoint}
Restart=always
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
[Install]
WantedBy=multi-user.target
"""
    put(agent, "/etc/systemd/system/stun-turn-ice-control.service", unit.encode())
    ssh(agent, "sudo systemctl daemon-reload && sudo systemctl enable --now stun-turn-ice-control && sudo systemctl restart stun-turn-ice-control")
    PRIVATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    known_hosts = (PRIVATE / "roaming-known-hosts").resolve()
    private_file(known_hosts, "ice-lab-public " + " ".join(public_key[:2]) + "\n" +
                 "ice-lab-internal-roaming,[ice-lab-internal-roaming]:22222 " + " ".join(agent_host_key[:2]) + "\n")
    config = (PRIVATE / "roaming-ssh-config").resolve()
    private_file(config, f"""Host ice-lab-public
    HostName {endpoint}
    User {user}
    HostKeyAlias ice-lab-public
    UserKnownHostsFile "{known_hosts}"
    StrictHostKeyChecking yes
Host ice-lab-internal-roaming
    HostName localhost
    AddressFamily inet
    Port {PORT}
    User {agent_user}
    ProxyJump ice-lab-public
    HostKeyAlias ice-lab-internal-roaming
    UserKnownHostsFile "{known_hosts}"
    StrictHostKeyChecking yes
""")
    roaming = {**inv, "gateway_ssh": "ice-lab-public", "agent_ssh": "ice-lab-internal-roaming", "ssh_config": str(config)}
    private_file(PRIVATE / "roaming-inventory.json", json.dumps(roaming, indent=2) + "\n")
    private_file(PRIVATE / "roaming-control-state.json", json.dumps({"key_marker": marker, "gateway_user": user, "port": PORT}, indent=2) + "\n")
    for attempt in range(5):
        result = subprocess.run(["ssh", "-F", str(config), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                                 "ice-lab-internal-roaming", "test -x /opt/stun-turn-ice-lab/iceprobe && echo reverse-control-ready"],
                                capture_output=True, timeout=15)
        if not result.returncode:
            break
        if attempt < 4:
            time.sleep(1)
    if result.returncode:
        raise RuntimeError("Reverse control check failed: " + result.stderr.decode(errors="replace")[-1500:])
    print(result.stdout.decode().strip())
    print("Pinned SSH config and roaming inventory saved under .local/ice-lab/. Tunnel key authorization expires in two days.")


if __name__ == "__main__":
    main()
