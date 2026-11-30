"""Deploy the current gateway alone without updating any other machine."""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess

from lib.source_install import source_install_command
from deploy import ROOT, put, remote, source_archive
from deployment_policy import assert_inventory_allowed


def deploy_lab(inventory, bootstrap):
    if inventory.get("agents"):
        raise RuntimeError("Standalone lab deployment does not update agents")
    assert_inventory_allowed(inventory, gateway_only=True)
    gateway = inventory["gateway"]
    host, public_ip = gateway["ssh"], gateway["public_ip"]
    ice_path = ROOT / inventory["ice_inventory"] if inventory.get("ice_inventory") else None
    if ice_path:
        ice_inventory = json.loads(ice_path.read_text())
        if ice_inventory["gateway_public_ip"] != public_ip or ice_inventory["gateway_ssh"] != host:
            raise RuntimeError("Gateway and ICE experiment must use the same current public target")
    private = (ROOT / inventory.get("private_directory", ".local/current-lab")).resolve()
    if not private.is_relative_to((ROOT / ".local").resolve()):
        raise RuntimeError("Deployment credentials must remain under .local/")
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    private.chmod(0o700)
    if bootstrap:
        print("Installing standalone lab dependencies on the current target", flush=True)
        # Mask the unconfigured distribution TURN instance before installation.
        # The authenticated experiment runs under its own service name.
        remote(host, "systemctl mask coturn.service && apt-get update -qq && env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo python3 python3-venv nginx certbot openssl dnsutils ca-certificates coturn", timeout=600)
    remote(host, """set -eu
if ! id stunturn >/dev/null 2>&1; then sudo useradd --system --home-dir /var/lib/stun-turn --shell /usr/sbin/nologin stunturn; fi
sudo install -d -m 755 /opt/stun-turn/bin /opt/stun-turn/src /usr/local/libexec
sudo install -d -m 755 /etc/stun-turn
sudo install -d -m 711 -o stunturn -g stunturn /var/lib/stun-turn
sudo install -d -m 700 /etc/stun-turn/dns-credentials /var/lib/letsencrypt/stun-turn-dns-records
sudo install -d -m 750 -o root -g stunturn /var/lib/stun-turn-dns-jobs
sudo install -d -m 755 /var/lib/stun-turn/acme/.well-known/acme-challenge /etc/letsencrypt/renewal-hooks/deploy
""")
    credentials = private / "deploy-secrets.json"
    if credentials.exists():
        values = json.loads(credentials.read_text())
        if values.get("public_ip") != public_ip:
            raise RuntimeError("Credential profile belongs to a different server; use a separate private_directory")
    else:
        password, salt = secrets.token_urlsafe(24), secrets.token_hex(16)
        values = {"public_ip": public_ip, "admin_password": password, "password_salt": salt,
                  "password_hash": hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 210000).hex(),
                  "admin_token": secrets.token_urlsafe(32)}
        fd = os.open(credentials, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w") as file:
            json.dump(values, file, indent=2)
    config = {"public_listen": "127.0.0.1:8080", "ip_listen": "127.0.0.1:8081",
              "console_listen": "127.0.0.1:9090", "control_listen": "127.0.0.1:9080",
              "lease_seconds": 30, "admin_token": values["admin_token"],
              "state_path": "/var/lib/stun-turn/state.json", "nodes": {}, "public_ip": public_ip,
              "password_salt": values["password_salt"], "password_hash": values["password_hash"],
              "certificate_helper": "/usr/local/libexec/stun-turn-cert", "dns_jobs_path": "/var/lib/stun-turn-dns-jobs"}
    # Daily updates retain server-local enrollment/config edits and all state.
    exists = remote(host, "if sudo test -s /etc/stun-turn/gateway.json; then echo present; fi").strip()
    if not exists:
        put(host, "/etc/stun-turn/gateway.json", json.dumps(config), 0o640, group="stunturn")
    unit = (ROOT / "deploy/systemd/stun-turn-gateway.service").read_text()
    unit = unit.replace("After=network-online.target wg-quick@st0.service", "After=network-online.target")
    unit = unit.replace("Requires=wg-quick@st0.service\n", "")
    put(host, "/etc/systemd/system/stun-turn-gateway.service", unit)
    for source, destination in [("certificate-helper.py", "stun-turn-cert"), ("stun_turn_dns.py", "stun_turn_dns.py"), ("dns_drivers.py", "dns_drivers.py")]:
        put(host, "/usr/local/libexec/" + destination, (ROOT / "deploy/certificates" / source).read_bytes(), 0o755)
    put(host, "/etc/sudoers.d/stun-turn-cert", "stunturn ALL=(root) NOPASSWD: /usr/local/libexec/stun-turn-cert\n", 0o440)
    remote(host, "sudo visudo -cf /etc/sudoers.d/stun-turn-cert")
    certificate = "if ! sudo test -s /etc/stun-turn/console.key; then sudo openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj "
    certificate += shlex.quote("/CN=" + public_ip) + " -addext " + shlex.quote("subjectAltName=IP:" + public_ip)
    certificate += " -keyout /etc/stun-turn/console.key -out /etc/stun-turn/console.crt >/dev/null 2>&1; fi; sudo chmod 600 /etc/stun-turn/console.key; sudo chmod 644 /etc/stun-turn/console.crt"
    remote(host, certificate)
    remote(host, "if [ -L /etc/nginx/sites-enabled/default ] && [ ! -e /etc/nginx/sites-available/stun-turn-lab-original-default-link ]; then sudo mv /etc/nginx/sites-enabled/default /etc/nginx/sites-available/stun-turn-lab-original-default-link; fi")
    put(host, "/etc/nginx/conf.d/stun-turn-lab.conf", (ROOT / "deploy/nginx/nginx-lab.conf").read_bytes())
    put(host, "/etc/letsencrypt/renewal-hooks/deploy/stun-turn-nginx", "#!/bin/sh\n/usr/sbin/nginx -t && /usr/bin/systemctl reload nginx\n", 0o755)
    subprocess.run(["bash", "scripts/build.sh"], cwd=ROOT, check=True)
    remote(host, source_install_command("/opt/stun-turn/src"), source_archive())
    remote(host, "sudo bash /opt/stun-turn/src/deploy/certificates/install-runtime.sh", timeout=900)
    put(host, "/opt/stun-turn/bin/stun-turn.new", (ROOT / "bin/stun-turn").read_bytes(), 0o755)
    remote(host, "sudo nginx -t && sudo mv /opt/stun-turn/bin/stun-turn.new /opt/stun-turn/bin/stun-turn && sudo systemctl daemon-reload && sudo systemctl enable --now nginx certbot.timer && sudo systemctl enable stun-turn-gateway && sudo systemctl restart stun-turn-gateway && sudo systemctl reload nginx")
    version = subprocess.check_output([str(ROOT / "bin/stun-turn"), "-version"], text=True).strip()
    manifest = {"version": version, "profile": "standalone-lab", "sha256": hashlib.sha256((ROOT / "bin/stun-turn").read_bytes()).hexdigest()}
    if ice_path:
        ice_private = (ROOT / ice_inventory["private_directory"]).resolve()
        if not ice_private.is_relative_to((ROOT / ".local").resolve()):
            raise RuntimeError("ICE credentials must remain under .local/")
        subprocess.run(["bash", "experiments/iceprobe/build.sh", str(ice_private / "iceprobe")], cwd=ROOT, check=True)
        subprocess.run(["python3", "experiments/iceprobe/provision.py", "--inventory", str(ice_path), "--gateway-only"], cwd=ROOT, check=True)
        manifest["iceprobe_sha256"] = hashlib.sha256((ice_private / "iceprobe").read_bytes()).hexdigest()
    put(host, "/opt/stun-turn/release.json", json.dumps(manifest, indent=2))
    fd = os.open(private / "console-login.txt", os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as file:
        file.write(f"控制台：https://{public_ip}:8443\n用户名：admin\n密码：{values['admin_password']}\n")
    cert = remote(host, "sudo cat /etc/stun-turn/console.crt")
    (private / "console.crt").write_bytes(cert)
    print("Standalone gateway deployed. Credentials saved in the current private profile; other servers were not updated.", flush=True)
    print(remote(host, "systemctl is-active stun-turn-gateway nginx; /opt/stun-turn/bin/stun-turn -version").decode().strip(), flush=True)
