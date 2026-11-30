#!/usr/bin/python3
"""Certbot DNS hooks and credential operations. Installed root-owned beside helper."""
import datetime
import grp
import fcntl
import pwd
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

CREDENTIALS = Path('/etc/stun-turn/dns-credentials')
JOBS = Path('/var/lib/stun-turn-dns-jobs')
RECORDS = Path('/var/lib/letsencrypt/stun-turn-dns-records')
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',re.ASCII)
JOB_ID = re.compile(r'[a-f0-9]{48}')

def valid_domain(domain):
    return isinstance(domain,str) and len(domain)<=253 and bool(DOMAIN.fullmatch(domain))

def belongs(domain,zone):
    return domain==zone or domain.endswith('.'+zone)

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00','Z')

def atomic_json(path,data,shared=False):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,name=tempfile.mkstemp(prefix='.dns-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(data,f,ensure_ascii=False);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),0o640 if shared else 0o600)
            if shared: os.fchown(f.fileno(),0,grp.getgrnam('stunturn').gr_gid)
        os.replace(name,path)
    finally:
        if os.path.exists(name): os.unlink(name)

def credential_path(zone):
    if not valid_domain(zone): raise RuntimeError('DNS zone 格式无效')
    return CREDENTIALS/(hashlib.sha256(zone.encode()).hexdigest()+'.json')

DRIVER_PYTHON = Path('/opt/omnilink-dns/bin/python')
DRIVER_SCRIPT = Path('/usr/local/libexec/dns_drivers.py')


def driver_call(operation, config=None, **fields):
    interpreter = DRIVER_PYTHON.parent.parent.resolve() / 'bin/python' if DRIVER_PYTHON.is_file() else Path('/usr/bin/python3')
    account = pwd.getpwnam('omnilink-dns')
    payload = {'version': 1, 'operation': operation, **fields}
    if config is not None: payload['config'] = config
    result = subprocess.run([str(interpreter), '-I', str(DRIVER_SCRIPT)],
                            input=json.dumps(payload).encode(), capture_output=True, timeout=90,
                            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                            cwd='/', env={'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LANG': 'C.UTF-8'})
    if len(result.stdout) > 65536:
        raise RuntimeError('DNS 驱动执行失败，请检查驱动、凭据和 DNS 区域权限')
    try: response = json.loads(result.stdout)
    except (ValueError, TypeError): raise RuntimeError('DNS 驱动返回无效响应') from None
    if result.returncode:
        code = response.get('error', '')
        messages = {'dns_timeout': 'DNS API 请求超时', 'dns_auth_denied': 'DNS API 拒绝凭据或权限', 'dns_driver_unavailable': 'DNS 驱动未安装', 'dns_driver_capability_mismatch': 'DNS API 缺少幂等或精确 TXT 清理能力', 'dns_missing_credentials': 'DNS 驱动缺少凭据', 'dns_unknown_credentials': 'DNS 驱动不接受这些配置字段'}
        raise RuntimeError(messages.get(code, 'DNS 驱动执行失败，请检查驱动、凭据和 DNS 区域权限'))
    if response.get('version') != 1 or operation != 'catalog' and response.get('ok') is not True:
        raise RuntimeError('DNS 驱动协议不兼容')
    return response


def configure(data):
    zone = data.get('zone', '').lower().strip()
    if not valid_domain(zone): raise RuntimeError('DNS 区域格式无效')
    if not credential_path(zone).exists() and len(list(CREDENTIALS.glob('*.json'))) >= 128:
        raise RuntimeError('最多管理 128 个 DNS 区域')
    credentials = {'provider': data.get('provider'), 'zone': zone, 'credentials': data.get('credentials')}
    driver_call('check', credentials)
    atomic_json(credential_path(zone), credentials)
    return {'provider': credentials['provider'], 'zone': zone, 'key_hint': '已保存', 'updated_at': utc_now()}


def job_path(job_id):
    if not JOB_ID.fullmatch(job_id): raise RuntimeError('DNS 验证任务 ID 无效')
    return JOBS/job_id

def prepare_job(job_id,domain,method):
    path=job_path(job_id)
    path.mkdir(parents=True,exist_ok=False,mode=0o750)
    os.chown(path,0,grp.getgrnam('stunturn').gr_gid)
    # The Gateway's UMask=0077 is inherited through sudo. mkdir(mode=0750)
    # alone creates 0700, hiding the challenge from the unprivileged Gateway.
    path.chmod(0o750)
    atomic_json(path/'job.json',{'domain':domain,'method':method,'created_at':utc_now()},True)
    return path

def txt_values(name):
    # Inspect the authoritative servers as well as the system resolver.
    labels=name.split('.');servers=['']
    for i in range(1,len(labels)-1):
        try:
            result=subprocess.run(['/usr/bin/dig','+time=2','+tries=1','+short','NS','.'.join(labels[i:])],capture_output=True,text=True,timeout=3)
            candidates=[s.strip() for s in result.stdout.splitlines() if valid_domain(s.strip().rstrip('.'))]
            if candidates: servers+=candidates[:3];break
        except (subprocess.TimeoutExpired,OSError): pass
    values=[]
    for server in servers:
        args=['/usr/bin/dig','+time=2','+tries=1','+short','TXT',name]
        if server: args.append('@'+server)
        try:
            result=subprocess.run(args,capture_output=True,text=True,timeout=3)
            for line in result.stdout.splitlines():
                chunks=re.findall(r'"([^"\\]*)"',line)
                if chunks: values.append(''.join(chunks))
        except (subprocess.TimeoutExpired,OSError): pass
    return values

def confirm(job_id,challenge_id):
    path=job_path(job_id);challenge=json.loads((path/'challenge.json').read_text())
    if challenge.get('id')!=challenge_id or challenge.get('status')!='waiting_dns' or time.time()>challenge['deadline_epoch']:
        raise RuntimeError('验证记录已过期或已更新，请刷新后重试')
    if challenge['record_value'] not in txt_values(challenge['record_name']):
        raise RuntimeError('尚未查询到匹配的 TXT 记录，请检查主机记录和值，等待 DNS 生效后重试')
    atomic_json(path/'confirmed.json',{'id':challenge_id})
    return {'ok':True,'message':'已查询到匹配 TXT，正在提交 CA 验证'}

def cancel(job_id):
    path=job_path(job_id)
    if not (path/'job.json').is_file(): raise RuntimeError('DNS 任务不存在')
    atomic_json(path/'cancelled.json',{'at':utc_now()})
    return {'ok':True}

def auth_manual(domain,value,job_id):
    if os.environ.get('ST_DNS_INTERACTIVE')!='1': raise RuntimeError('手动 TXT 证书需要在控制台重新发起验证，不能自动续期')
    path=job_path(job_id);job=json.loads((path/'job.json').read_text())
    if job['domain'].removeprefix('*.')!=domain: raise RuntimeError('DNS 验证域名与任务不一致')
    challenge={'id':secrets.token_hex(16),'record_name':'_acme-challenge.'+domain,'record_type':'TXT','record_value':value,'status':'waiting_dns','deadline_epoch':int(time.time()+1800),'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=30)).isoformat().replace('+00:00','Z')}
    atomic_json(path/'challenge.json',challenge,True)
    while time.time()<challenge['deadline_epoch']:
        if (path/'cancelled.json').exists(): raise RuntimeError('DNS 验证任务已取消')
        try:
            confirmed=json.loads((path/'confirmed.json').read_text())
            if confirmed.get('id')==challenge['id']:
                challenge['status']='validating';atomic_json(path/'challenge.json',challenge,True);return
        except FileNotFoundError: pass
        time.sleep(1)
    raise RuntimeError('等待 TXT 验证超时，请重新申请并使用新的记录值')

def record_path(domain,value):
    return RECORDS/(hashlib.sha256((domain+'\0'+value).encode()).hexdigest()+'.json')

def auth_api(domain, value, zone):
    if not valid_domain(zone) or not belongs(domain, zone): raise RuntimeError('证书域名不属于所选 DNS 区域')
    path = record_path(domain, value)
    RECORDS.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Serialize retries of this token; other records at the same owner name stay independent.
    with open(path.with_suffix('.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.exists():
            record = json.loads(path.read_text())
            if record['zone'] != zone: raise RuntimeError('DNS 任务区域冲突')
        else:
            if len(list(RECORDS.glob('*.json'))) >= 512:
                raise RuntimeError('DNS 任务过多，请先恢复未完成的清理任务')
            record = {'zone': zone, 'domain': domain, 'value': value, 'created_at': time.time(),
                      'config': json.loads(credential_path(zone).read_text()), 'receipt': ''}
            # A crash after API success still leaves enough intent for exact cleanup.
            atomic_json(path, record)
        name = '_acme-challenge.' + domain
        try:
            result = driver_call('present', record['config'], name=name, value=value)
            record['receipt'] = result.get('receipt', '')
            atomic_json(path, record)
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                if value in txt_values(name): return
                time.sleep(10)
            raise RuntimeError('TXT 记录已创建，但传播检查超时，请检查 DNS 委派和解析线路')
        except Exception:
            _cleanup_record(path, record)
            raise


def _cleanup_record(path, record):
    driver_call('cleanup', record['config'], name='_acme-challenge.' + record['domain'],
                value=record['value'], receipt=record.get('receipt', ''))
    path.unlink(missing_ok=True)


def cleanup_api(domain, value, zone):
    path = record_path(domain, value)
    if not path.exists(): return
    with open(path.with_suffix('.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not path.exists(): return
        record = json.loads(path.read_text())
        if record['domain'] != domain or record['value'] != value or record['zone'] != zone:
            raise RuntimeError('DNS 清理记录与任务不匹配')
        # Credential rotation does not change ownership of an outstanding record.
        _cleanup_record(path, record)


def recover_records():
    failures = 0
    for path in RECORDS.glob('*.json'):
        try:
            record = json.loads(path.read_text())
            if time.time() - record['created_at'] > 3600:
                cleanup_api(record['domain'], record['value'], record['zone'])
        except Exception:
            failures += 1
    if failures: raise RuntimeError('存在未清理 DNS 任务；稍后重试，原始凭据与记录已保留')
    return {'ok': True}


def main():
    if os.geteuid()!=0: raise RuntimeError('DNS hook 必须由证书组件执行')
    if len(sys.argv)!=4 or sys.argv[1] not in ('auth','cleanup') or sys.argv[2] not in ('manual','api'): raise RuntimeError('DNS hook 参数无效')
    operation,mode,reference=sys.argv[1:]
    domain=os.environ.get('CERTBOT_DOMAIN','').removeprefix('*.');value=os.environ.get('CERTBOT_VALIDATION','')
    if not valid_domain(domain) or not re.fullmatch(r'[A-Za-z0-9_-]{20,256}',value): raise RuntimeError('DNS challenge 参数无效')
    if mode=='manual':
        if operation=='auth': auth_manual(domain,value,reference)
    elif operation=='auth': auth_api(domain,value,reference)
    else: cleanup_api(domain,value,reference)

if __name__=='__main__':
    try: main()
    except Exception as error:
        print(str(error),file=sys.stderr);sys.exit(1)
