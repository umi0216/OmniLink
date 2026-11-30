#!/usr/bin/python3
"""Narrow root helper. Installed root-owned; only issue/inspect a validated domain."""
import datetime
import configparser
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)

def run(args, timeout=480, extra_env=None):
    environment={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LANG":"C.UTF-8", **(extra_env or {})}
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=environment)
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])
    return result.stdout

def certificate_name(domain):
    return "st-" + hashlib.sha256(domain.encode()).hexdigest()[:24]

def install_nginx(domain, cert_name):
    path = Path("/etc/nginx/conf.d/stun-turn-tls-" + hashlib.sha256(domain.encode()).hexdigest()[:24] + ".conf")
    contents = """# Managed by stun-turn certificate helper
server {
    listen 443 ssl;
    server_name DOMAIN;
    ssl_certificate /etc/letsencrypt/live/CERT/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/CERT/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    client_max_body_size 0;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $st_connection_upgrade;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_buffering off;
    }
}
""".replace("DOMAIN", domain).replace("CERT", cert_name)
    original = path.read_bytes() if path.exists() else None
    temporary = path.with_suffix(".pending")
    temporary.write_text(contents)
    temporary.chmod(0o644)
    temporary.replace(path)
    try:
        run(["/usr/sbin/nginx", "-t"], 15)
        run(["/usr/bin/systemctl", "reload", "nginx"], 20)
    except Exception:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(original)
        raise

def inspect(domain):
    cert_name = certificate_name(domain)
    cert = Path("/etc/letsencrypt/live") / cert_name / "fullchain.pem"
    expiry = run(["/usr/bin/openssl", "x509", "-in", str(cert), "-enddate", "-noout"], 10).strip().split("=", 1)[1]
    dt = datetime.datetime.strptime(expiry, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    return {"domain":domain, "expires_at":dt.isoformat().replace("+00:00", "Z")}

def dns_module():
    spec=importlib.util.spec_from_file_location('stun_turn_dns',Path(__file__).with_name('stun_turn_dns.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def authentication_changed(cert_name,authenticator,hook=''):
    path=Path('/etc/letsencrypt/renewal')/(cert_name+'.conf')
    if not path.exists(): return False
    config=configparser.ConfigParser(interpolation=None);config.read(path)
    return config.get('renewalparams','authenticator',fallback='')!=authenticator or config.get('renewalparams','manual_auth_hook',fallback='')!=hook

def main():
    if os.geteuid() != 0:
        raise RuntimeError("root helper must run through sudo")
    if len(sys.argv)<2: raise RuntimeError('缺少证书操作')
    if sys.argv[1]=='dns-drivers' and len(sys.argv)==2:
        print(json.dumps(dns_module().driver_call('catalog')));return
    if sys.argv[1]=='dns-recover' and len(sys.argv)==2:
        print(json.dumps(dns_module().recover_records()));return
    if sys.argv[1]=='configure-dns' and len(sys.argv)==2:
        data=json.loads(sys.stdin.buffer.read(65537))
        print(json.dumps(dns_module().configure(data)));return
    if sys.argv[1]=='dns-confirm' and len(sys.argv)==4:
        print(json.dumps(dns_module().confirm(sys.argv[2],sys.argv[3])));return
    if sys.argv[1]=='dns-cancel' and len(sys.argv)==3:
        print(json.dumps(dns_module().cancel(sys.argv[2])));return
    if len(sys.argv) not in (3,4,5,6) or sys.argv[1] not in ('issue','inspect','issue-dns-manual','issue-dns-api'):
        raise RuntimeError('证书操作参数无效')
    mode, domain = sys.argv[1:3]
    base_domain=domain.removeprefix('*.')
    if not DOMAIN.fullmatch(base_domain) or len(base_domain)>253 or (domain.startswith('*.') and mode=='issue'):
        raise RuntimeError("invalid domain")
    if mode == "inspect":
        if len(sys.argv) != 3:
            raise RuntimeError("invalid arguments")
        print(json.dumps(inspect(domain)))
        return
    required={'issue':4,'issue-dns-manual':5,'issue-dns-api':6}
    if len(sys.argv)!=required[mode] or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", sys.argv[3]) or len(sys.argv[3])>254:
        raise RuntimeError("invalid email")
    with open("/run/lock/stun-turn-cert.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cert_name = certificate_name(domain)
        args=['/usr/bin/certbot','certonly','--non-interactive','--agree-tos','--keep-until-expiring','--cert-name='+cert_name,'--domain='+domain,'--email='+sys.argv[3]]
        extra_env={};timeout=480
        desired_auth='webroot';desired_hook=''
        if mode=='issue': args+=['--webroot','--webroot-path=/var/lib/stun-turn/acme']
        else:
            dns=dns_module()
            if mode=='issue-dns-manual':
                reference=sys.argv[4];dns.prepare_job(reference,domain,'dns_manual');provider='manual';extra_env={'ST_DNS_INTERACTIVE':'1'};timeout=2100
            else:
                reference=sys.argv[4];provider='api';timeout=600
                if not dns.valid_domain(reference) or not dns.belongs(base_domain,reference): raise RuntimeError('证书域名不属于 DNS 区域')
                if not dns.credential_path(reference).exists(): raise RuntimeError('请先在控制台配置该 DNS 区域的DNS API 凭据')
                dns.job_path(sys.argv[5])
            hook='/usr/local/libexec/stun_turn_dns.py'
            desired_auth='manual';desired_hook=hook+' auth '+provider+' '+reference
            args+=['--manual','--preferred-challenges=dns','--manual-auth-hook='+desired_hook,'--manual-cleanup-hook='+hook+' cleanup '+provider+' '+reference]
        if authentication_changed(cert_name,desired_auth,desired_hook):
            args.remove('--keep-until-expiring');args.append('--force-renewal')
        run(args,timeout=timeout,extra_env=extra_env)
        install_nginx(domain, cert_name)
        print(json.dumps(inspect(domain)))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
