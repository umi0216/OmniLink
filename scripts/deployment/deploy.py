#!/usr/bin/env python3
"""Build locally and deploy source, binary and systemd units over SSH.

Private WireGuard keys are generated on their respective servers and never downloaded.
Local deployment credentials are kept in ignored .local/ files with mode 0600.
"""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess

from deployment_policy import DEFAULT_INVENTORY, assert_inventory_allowed, assert_update_allowed

from lib.source_install import source_install_command
from lib.workspace import ROOT, source_archive

def remote(host, command, data=None, timeout=180):
    result = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, command], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{host}: remote operation failed:\n{result.stderr.decode(errors='replace')[-6000:]}\n{result.stdout.decode(errors='replace')[-2000:]}")
    return result.stdout

def put(host, path, data, mode=0o644, owner="root", group="root", wireguard_key=False):
    assert_update_allowed(host)
    if isinstance(data, str):
        data = data.encode()
    code = """import os,pathlib,pwd,grp,sys,tempfile
p=pathlib.Path(sys.argv[1]); data=sys.stdin.buffer.read(); mode=int(sys.argv[2]); uid=pwd.getpwnam(sys.argv[3]).pw_uid; gid=grp.getgrnam(sys.argv[4]).gr_gid
if sys.argv[5]=='key': data=data.replace(b'__PRIVATE_KEY__',pathlib.Path('/etc/wireguard/st0.key').read_bytes().strip())
if p.exists() and p.read_bytes()==data:
 os.chmod(p,mode);os.chown(p,uid,gid);print('same');sys.exit(0)
fd,name=tempfile.mkstemp(prefix='.st-upload-',dir=p.parent)
with os.fdopen(fd,'wb') as f: f.write(data);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),mode);os.fchown(f.fileno(),uid,gid)
os.replace(name,p);print('changed')
"""
    command = "sudo python3 -c " + shlex.quote(code) + " " + " ".join(shlex.quote(str(v)) for v in (path, mode, owner, group, "key" if wireguard_key else "plain"))
    return remote(host, command, data).strip() == b"changed"

def private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)

def deployment_secrets(agents):
    directory = ROOT / ".local"
    directory.mkdir(exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    path = directory / "deploy-secrets.json"
    if path.exists():
        values = json.loads(path.read_text())
    else:
        password, salt = secrets.token_urlsafe(24), secrets.token_hex(16)
        values = {"admin_password":password,"password_salt":salt,"password_hash":hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),210000).hex(),"admin_token":secrets.token_urlsafe(32),"node_tokens":{}}
    for agent in agents:
        values["node_tokens"].setdefault(agent["node_id"], secrets.token_urlsafe(32))
    private_json(path, values)
    return values


def prepare(host, gateway, bootstrap):
    assert_update_allowed(host)
    if bootstrap:
        packages = "wireguard-tools nginx certbot openssl dnsutils" if gateway else "wireguard-tools"
        print(f"Installing prerequisites on {host}", flush=True)
        remote(host, "sudo apt-get update -qq && sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends " + packages, timeout=600)
    remote(host, """set -eu
if ! id stunturn >/dev/null 2>&1; then sudo useradd --system --home-dir /var/lib/stun-turn --shell /usr/sbin/nologin stunturn; fi
sudo install -d -m 755 /opt/stun-turn/bin /opt/stun-turn/src /usr/local/libexec
sudo install -d -m 750 -o root -g stunturn /etc/stun-turn
sudo install -d -m 700 -o stunturn -g stunturn /var/lib/stun-turn
sudo install -d -m 700 /etc/wireguard
if ! sudo test -s /etc/wireguard/st0.key; then sudo sh -c 'umask 077; wg genkey > /etc/wireguard/st0.key'; fi
sudo sh -c 'wg pubkey < /etc/wireguard/st0.key'
""")
    return remote(host, "sudo sh -c 'wg pubkey < /etc/wireguard/st0.key'").decode().strip()

def artifacts(host, source):
    assert_update_allowed(host)
    print(f"Uploading workspace source and binary to {host}", flush=True)
    remote(host, source_install_command("/opt/stun-turn/src"), source)
    put(host, "/opt/stun-turn/bin/stun-turn", (ROOT / "bin/stun-turn").read_bytes(), 0o755)

def start_wireguard(host, changed):
    assert_update_allowed(host)
    remote(host, "sudo systemctl enable wg-quick@st0.service >/dev/null && sudo systemctl " + ("restart" if changed else "start") + " wg-quick@st0.service")

def deploy(inventory, bootstrap):
    assert_inventory_allowed(inventory)
    if inventory.get("mode") == "standalone-lab":
        from deploy_lab import deploy_lab
        return deploy_lab(inventory, bootstrap)
    gateway, agents = inventory["gateway"], inventory["agents"]
    if not agents:
        raise RuntimeError("at least one agent is required")
    values = deployment_secrets(agents)
    subprocess.run(["bash", "scripts/build.sh"], cwd=ROOT, check=True)
    source = source_archive()
    gw_host, gw_ip = gateway["ssh"], gateway["wireguard_ip"]
    gw_public_key = prepare(gw_host, True, bootstrap)
    agent_keys = {}
    for a in agents:
        agent_keys[a["node_id"]] = prepare(a["ssh"], False, bootstrap)
    gw_wg = f"[Interface]\nAddress = {gw_ip}/32\nListenPort = {gateway['wireguard_port']}\nPrivateKey = __PRIVATE_KEY__\nMTU = 1380\n"
    for a in agents:
        gw_wg += f"\n[Peer]\nPublicKey = {agent_keys[a['node_id']]}\nAllowedIPs = {a['wireguard_ip']}/32\n"
    changed = put(gw_host, "/etc/wireguard/st0.conf", gw_wg, 0o600, wireguard_key=True)
    start_wireguard(gw_host, changed)
    artifacts(gw_host, source)
    config = {
        "public_listen":"127.0.0.1:8080", "ip_listen":"127.0.0.1:8081", "console_listen":"127.0.0.1:9090", "control_listen":gw_ip+":9080",
        "lease_seconds":30, "admin_token":values["admin_token"], "state_path":"/var/lib/stun-turn/state.json",
        "password_salt":values["password_salt"], "password_hash":values["password_hash"], "public_ip":gateway["public_ip"],
        "certificate_helper":"/usr/local/libexec/stun-turn-cert",
        "nodes":{a["node_id"]:{"token":values["node_tokens"][a["node_id"]],"agent_url":"http://"+a["wireguard_ip"]+":9081"} for a in agents}
    }
    put(gw_host, "/etc/stun-turn/gateway.json", json.dumps(config), 0o640, group="stunturn")
    put(gw_host, "/etc/systemd/system/stun-turn-gateway.service", (ROOT / "deploy/systemd/stun-turn-gateway.service").read_bytes())
    put(gw_host, "/usr/local/libexec/stun-turn-cert", (ROOT / "deploy/certificates/certificate-helper.py").read_bytes(), 0o755)
    put(gw_host, "/usr/local/libexec/stun_turn_dns.py", (ROOT / "deploy/certificates/stun_turn_dns.py").read_bytes(), 0o755)
    remote(gw_host,"sudo install -d -m 700 /etc/stun-turn/dns-credentials /var/lib/letsencrypt/stun-turn-dns-records && sudo install -d -m 750 -o root -g stunturn /var/lib/stun-turn-dns-jobs")
    put(gw_host, "/etc/sudoers.d/stun-turn-cert", "stunturn ALL=(root) NOPASSWD: /usr/local/libexec/stun-turn-cert\n", 0o440)
    remote(gw_host, "sudo visudo -cf /etc/sudoers.d/stun-turn-cert")
    remote(gw_host, "sudo bash /opt/stun-turn/src/deploy/certificates/install-runtime.sh", timeout=900)
    remote(gw_host, "sudo install -d -m 755 /var/lib/stun-turn/acme /var/lib/stun-turn/acme/.well-known /var/lib/stun-turn/acme/.well-known/acme-challenge /etc/letsencrypt/renewal-hooks/deploy && sudo chmod 711 /var/lib/stun-turn")
    remote(gw_host, "if ! sudo test -s /etc/stun-turn/console.key; then sudo openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj " + shlex.quote("/CN="+gateway["public_ip"]) + " -addext " + shlex.quote("subjectAltName=IP:"+gateway["public_ip"]) + " -keyout /etc/stun-turn/console.key -out /etc/stun-turn/console.crt >/dev/null 2>&1; fi; sudo chmod 600 /etc/stun-turn/console.key; sudo chmod 644 /etc/stun-turn/console.crt; sudo chmod 755 /etc/stun-turn")
    # Preserve the fresh Nginx default symlink outside sites-enabled.
    remote(gw_host, "if [ -L /etc/nginx/sites-enabled/default ]; then sudo mv /etc/nginx/sites-enabled/default /etc/nginx/sites-available/stun-turn-original-default-link; fi")
    put(gw_host, "/etc/nginx/conf.d/stun-turn.conf", (ROOT / "deploy/nginx/nginx.conf").read_bytes())
    put(gw_host, "/etc/letsencrypt/renewal-hooks/deploy/stun-turn-nginx", "#!/bin/sh\n/usr/sbin/nginx -t && /usr/bin/systemctl reload nginx\n", 0o755)
    remote(gw_host, "sudo nginx -t && sudo systemctl daemon-reload && sudo systemctl enable --now nginx certbot.timer && sudo systemctl enable stun-turn-gateway.service && sudo systemctl restart stun-turn-gateway.service && sudo systemctl reload nginx")
    for a in agents:
        host, node_ip = a["ssh"], a["wireguard_ip"]
        conf = f"[Interface]\nAddress = {node_ip}/32\nPrivateKey = __PRIVATE_KEY__\nMTU = 1380\n\n[Peer]\nPublicKey = {gw_public_key}\nEndpoint = {gateway['public_ip']}:{gateway['wireguard_port']}\nAllowedIPs = {gw_ip}/32\nPersistentKeepalive = 25\n"
        changed = put(host, "/etc/wireguard/st0.conf", conf, 0o600, wireguard_key=True)
        start_wireguard(host, changed)
        artifacts(host, source)
        config = {"node_id":a["node_id"],"node_name":a.get("name",a["node_id"]),"listen":node_ip+":9081","token":values["node_tokens"][a["node_id"]],"heartbeat_seconds":10,"gateways":[{"url":"http://"+gw_ip+":9080"}]}
        put(host, "/etc/stun-turn/agent.json", json.dumps(config), 0o640, group="stunturn")
        put(host, "/etc/systemd/system/stun-turn-agent.service", (ROOT / "deploy/systemd/stun-turn-agent.service").read_bytes())
        remote(host, "sudo systemctl daemon-reload && sudo systemctl enable stun-turn-agent.service && sudo systemctl restart stun-turn-agent.service")
    credentials = ROOT / ".local/console-login.txt"
    fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"控制台：https://{gateway['public_ip']}:8443\n用户名：admin\n密码：{values['admin_password']}\n\n初次使用 IP 自签名证书。证书指纹请通过 SSH 核对。\n")
    print(f"Deployment complete. Console: https://{gateway['public_ip']}:8443", flush=True)
    print("Credentials saved to .local/console-login.txt (0600); no credentials printed.", flush=True)
    for host in [gw_host] + [a["ssh"] for a in agents]:
        print(remote(host, "sudo systemctl is-active wg-quick@st0; /opt/stun-turn/bin/stun-turn -version").decode().strip(), flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", default=DEFAULT_INVENTORY)
    parser.add_argument("--bootstrap", action="store_true", help="install OS prerequisites (no firewall changes)")
    args = parser.parse_args()
    deploy(json.loads((ROOT / args.inventory).read_text()), args.bootstrap)
