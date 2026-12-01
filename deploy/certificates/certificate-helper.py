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
import tempfile
import socket
import ssl
import time

DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)

def run(args, timeout=480, extra_env=None):
    environment={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LANG":"C.UTF-8", **(extra_env or {})}
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=environment)
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])
    return result.stdout

def certificate_name(domain):
    return "st-" + hashlib.sha256(domain.encode()).hexdigest()[:24]

def foreign_https_listener():
    listeners=run(['/usr/bin/ss','-H','-ltnp','sport = :443'],10)
    for line in listeners.splitlines():
        processes=re.findall(r'\("([^"]+)",pid=',line)
        if not processes or any(name!='nginx' for name in processes):return True
    return False

def probe_tls(bindings):
    # A successful reload command only acknowledges the signal. Verify that
    # new workers actually present the selected certificate before reporting success.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    expected={}
    for item in bindings:
        raw=item.get('certificate') or Path(item['certificate_file']).read_text()
        leaf=x509.load_pem_x509_certificate(raw.encode()).public_bytes(serialization.Encoding.DER)
        expected[item['domain']]=hashlib.sha256(leaf).digest()
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
    # Loopback target is fixed; exact certificate fingerprints replace CA lookup.
    deadline=time.monotonic()+8
    while expected and time.monotonic()<deadline:
        for domain,digest in list(expected.items()):
            try:
                with socket.create_connection(('127.0.0.1',443),timeout=1) as raw:
                    with context.wrap_socket(raw,server_hostname=domain) as conn:
                        if hashlib.sha256(conn.getpeercert(binary_form=True)).digest()==digest:del expected[domain]
            except (OSError,ssl.SSLError):pass
        if expected:time.sleep(.1)
    if expected:raise RuntimeError('TLS reload did not activate the selected certificate')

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
    if path.exists() and path.read_text().startswith("# Managed by OmniLink TLS "):
        return {'installed':False,'ingress_error':'证书已保存；入口由证书资源选择管理'}
    if foreign_https_listener():
        return {'installed':False,'ingress_error':'证书已保存；443 被其他服务占用，请选择当前面板端口'}
    original = path.read_bytes() if path.exists() else None
    temporary = path.with_suffix(".pending")
    temporary.write_text(contents)
    temporary.chmod(0o644)
    temporary.replace(path)
    try:
        run(["/usr/sbin/nginx", "-t"], 15)
        run(["/usr/bin/systemctl", "reload", "nginx"], 20)
        probe_tls([{'domain':domain,'certificate_file':str(Path('/etc/letsencrypt/live')/cert_name/'fullchain.pem')}])
    except Exception:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(original)
        run(["/usr/sbin/nginx", "-t"], 15)
        run(["/usr/bin/systemctl", "reload", "nginx"], 20)
        raise
    return {"installed":True}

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

def export_certificate(domain):
    if not DOMAIN.fullmatch(domain.removeprefix('*.')) or len(domain)>255:
        raise RuntimeError('invalid domain')
    root=Path('/etc/letsencrypt/live')/certificate_name(domain)
    return {'certificate':(root/'fullchain.pem').read_text(), 'private_key':(root/'privkey.pem').read_text()}

def issue_csr(data):
    # CSR input is revalidated in this privilege boundary. No arbitrary paths,
    # shell commands, DNS credentials or private keys cross this interface.
    from cryptography import x509
    domain,zone,email=data.get('domain',''),data.get('zone',''),data.get('email','')
    if not DOMAIN.fullmatch(domain.removeprefix('*.')) or not DOMAIN.fullmatch(zone) or len(domain)>255 or len(zone)>253:
        raise RuntimeError('invalid domain')
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or len(email)>254:
        raise RuntimeError('invalid email')
    raw=data.get('csr','')
    if len(raw)>32768: raise RuntimeError('CSR too large')
    csr=x509.load_pem_x509_csr(raw.encode())
    names=csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if not csr.is_signature_valid or len(names)!=1 or names.get_values_for_type(x509.DNSName)!=[domain]:
        raise RuntimeError('CSR names or signature invalid')
    dns=dns_module()
    if not dns.belongs(domain.removeprefix('*.'),zone) or not dns.credential_path(zone).exists():
        raise RuntimeError('DNS zone not configured')
    with open('/run/lock/stun-turn-cert.lock','w') as lock, tempfile.TemporaryDirectory(prefix='omnilink-csr-',dir='/run') as tmp:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        tmp=Path(tmp);request=tmp/'request.pem';request.write_text(raw);request.chmod(0o600)
        hook='/usr/local/libexec/stun_turn_dns.py'
        args=['/usr/bin/certbot','certonly','--non-interactive','--agree-tos','--email='+email,'--csr='+str(request),
              '--cert-path='+str(tmp/'cert.pem'),'--chain-path='+str(tmp/'chain.pem'),'--fullchain-path='+str(tmp/'fullchain.pem'),
              '--manual','--preferred-challenges=dns','--manual-auth-hook='+hook+' auth api '+zone,
              '--manual-cleanup-hook='+hook+' cleanup api '+zone]
        run(args,timeout=600)
        return {'certificate':(tmp/'fullchain.pem').read_text()}

def sync_tls(data, check=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    scope=data.get('scope','');items=data.get('bindings',[])
    if not re.fullmatch('[a-f0-9]{48}',scope) or not isinstance(items,list) or len(items)>128:
        raise RuntimeError('invalid TLS sync scope')
    root=Path('/var/lib/omnilink-tls')/scope
    configs=Path('/etc/nginx/conf.d')
    desired={};materials={}
    if items and foreign_https_listener():
        raise RuntimeError('443 已被其他服务占用，请使用当前面板端口')
    for item in items:
        domain=item.get('domain','');port=item.get('port');secure=item.get('secure',False)
        if not DOMAIN.fullmatch(domain) or len(domain)>253 or type(port)!=int or not 1024<=port<=65535 or type(secure)!=bool or domain in desired:
            raise RuntimeError('invalid TLS binding')
        material=item.get('material',{});cert=material.get('certificate','');key=material.get('private_key','')
        if len(cert)>131072 or len(key)>32768: raise RuntimeError('certificate too large')
        leaf=x509.load_pem_x509_certificate(cert.encode());private=serialization.load_pem_private_key(key.encode(),password=None)
        pub=lambda k:k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        if pub(leaf.public_key())!=pub(private.public_key()): raise RuntimeError('certificate key mismatch')
        names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        covers=lambda n:n==domain or n.startswith('*.') and domain.endswith(n[1:]) and '.' not in domain[:-len(n[1:])]
        if not any(covers(n) for n in names): raise RuntimeError('certificate domain mismatch')
        now=datetime.datetime.now(datetime.timezone.utc)
        if not leaf.not_valid_before.replace(tzinfo=datetime.timezone.utc)<=now<leaf.not_valid_after.replace(tzinfo=datetime.timezone.utc):raise RuntimeError('certificate expired')
        name=hashlib.sha256(domain.encode()).hexdigest()[:24]
        path=configs/('stun-turn-tls-'+name+'.conf')
        marker='# Managed by OmniLink TLS '+scope
        if path.exists() and not path.read_text().startswith((marker,'# Managed by stun-turn certificate helper')):
            raise RuntimeError('TLS site owned by another manager')
        # Check all active server blocks, including sites-enabled includes.
        dump=run(['/usr/sbin/nginx','-T'],15)
        current=None
        for line in dump.splitlines():
            if line.startswith('# configuration file '):current=line[len('# configuration file '):].rstrip(':')
            if current==str(path):continue
            for declaration in re.findall(r'\bserver_name\s+([^;]+);',line):
                if domain in declaration.split():raise RuntimeError('domain already used by another site')
        version=hashlib.sha256((cert+key).encode()).hexdigest()
        directory=root/name/version
        config=f'''{marker}
server {{
 listen 443 ssl;
 server_name {domain};
 ssl_certificate {directory}/fullchain.pem;
 ssl_certificate_key {directory}/privkey.pem;
 ssl_protocols TLSv1.2 TLSv1.3;
 client_max_body_size 0;
 location / {{
  proxy_pass {'https' if secure else 'http'}://127.0.0.1:{port};
  proxy_ssl_server_name on;
  proxy_ssl_name {domain};
  proxy_http_version 1.1;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection "upgrade";
  proxy_read_timeout 300s;
  proxy_buffering off;
 }}
}}
'''
        desired[str(path)]=config;materials[directory]=(cert,key)
    if check:return {'ok':True}
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    state=root/'state.json'
    previous=json.loads(state.read_text()) if state.exists() else {}
    if previous==desired:return {'ok':True}
    originals={};legacy={}
    for path in set(previous)|set(desired):
        p=Path(path);old=p.read_bytes() if p.exists() else None;originals[path]=old
        backup=root/(p.name+'.original')
        if path in desired and old is not None and old.startswith(b'# Managed by stun-turn certificate helper') and not backup.exists():backup.write_bytes(old);backup.chmod(0o600)
        if path not in desired and backup.exists():legacy[path]=backup.read_bytes()
    for directory,(cert,key) in materials.items():
        directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        for name,contents in [('fullchain.pem',cert),('privkey.pem',key)]:
            p=directory/name;p.write_text(contents);p.chmod(0o600)
    try:
        for path in originals:
            p=Path(path)
            if path in desired:p.write_text(desired[path]);p.chmod(0o644)
            elif path in legacy:p.write_bytes(legacy[path])
            elif p.exists() and p.read_text().startswith('# Managed by OmniLink TLS '+scope):p.unlink()
        run(['/usr/sbin/nginx','-t'],15);run(['/usr/bin/systemctl','reload','nginx'],20)
        probe_tls([{'domain':item['domain'],'certificate':item['material']['certificate']} for item in items])
        tmp=root/'state.pending';tmp.write_text(json.dumps(desired));tmp.chmod(0o600);tmp.replace(state)
    except Exception:
        for path,old in originals.items():
            p=Path(path)
            if old is None:p.unlink(missing_ok=True)
            else:p.write_bytes(old)
        # Restore active workers too if reload succeeded but persistence failed.
        run(['/usr/sbin/nginx','-t'],15);run(['/usr/bin/systemctl','reload','nginx'],20)
        raise
    return {'ok':True}

def main():
    if os.geteuid() != 0:
        raise RuntimeError("root helper must run through sudo")
    if len(sys.argv)==2 and sys.argv[1] in ('sync-tls','check-tls'):
        with open('/run/lock/omnilink-tls.lock','w') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(json.dumps(sync_tls(json.loads(sys.stdin.buffer.read(32*1024*1024+1)),sys.argv[1]=='check-tls')));return
    if len(sys.argv)==2 and sys.argv[1]=='issue-csr':
        print(json.dumps(issue_csr(json.loads(sys.stdin.buffer.read(65537)))));return
    if len(sys.argv)==3 and sys.argv[1]=='export':
        print(json.dumps(export_certificate(sys.argv[2])));return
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
        installation=install_nginx(domain, cert_name)
        result=inspect(domain)
        if isinstance(installation,dict):result.update(installation)
        print(json.dumps(result))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
