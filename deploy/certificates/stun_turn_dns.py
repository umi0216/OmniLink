#!/usr/bin/python3
"""Certbot DNS hooks and credential operations. Installed root-owned beside helper."""
import base64
import datetime
import grp
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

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

def quote(value):
    return urllib.parse.quote(str(value),safe='-_.~')

class AliDNS:
    def __init__(self,credentials): self.credentials=credentials
    def call(self,action,**parameters):
        args={'Format':'JSON','Version':'2015-01-09','AccessKeyId':self.credentials['access_key_id'],'SignatureMethod':'HMAC-SHA1','Timestamp':datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'SignatureVersion':'1.0','SignatureNonce':secrets.token_hex(16),'Action':action,**parameters}
        canonical='&'.join(quote(k)+'='+quote(v) for k,v in sorted(args.items()))
        to_sign='POST&%2F&'+quote(canonical)
        args['Signature']=base64.b64encode(hmac.new((self.credentials['access_key_secret']+'&').encode(),to_sign.encode(),hashlib.sha1).digest()).decode()
        request=urllib.request.Request('https://alidns.aliyuncs.com/',data=urllib.parse.urlencode(args).encode(),headers={'Content-Type':'application/x-www-form-urlencoded'})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request,timeout=20) as response: body=response.read(1<<20)
        except urllib.error.HTTPError as error:
            body=error.read(1<<20)
        except Exception:
            raise RuntimeError('无法连接阿里云 DNS API，请检查公网出口') from None
        try: result=json.loads(body)
        except Exception: raise RuntimeError('阿里云 DNS API 返回无效响应') from None
        if 'Code' in result: raise RuntimeError('阿里云 DNS API 错误：'+str(result['Code']))
        return result

def configure(data):
    zone=data.get('zone','').lower().strip();key=data.get('access_key_id','').strip();secret=data.get('access_key_secret','').strip()
    if data.get('provider')!='alidns' or not valid_domain(zone) or not re.fullmatch(r'[A-Za-z0-9]{8,128}',key) or not re.fullmatch(r'[A-Za-z0-9+/=_-]{8,256}',secret):
        raise RuntimeError('请填写有效的阿里云 DNS 区域、AccessKey ID 和 AccessKey Secret')
    credentials={'provider':'alidns','zone':zone,'access_key_id':key,'access_key_secret':secret}
    result=AliDNS(credentials).call('DescribeDomainInfo',DomainName=zone)
    if result.get('DomainName','').lower()!=zone: raise RuntimeError('阿里云账户未返回所选 DNS 区域，请检查域名和权限')
    atomic_json(credential_path(zone),credentials)
    return {'provider':'alidns','zone':zone,'key_hint':key[:4]+'…'+key[-4:],'updated_at':utc_now()}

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

def auth_alidns(domain,value,zone):
    if not valid_domain(zone) or not belongs(domain,zone): raise RuntimeError('证书域名不属于所选 DNS 区域')
    credentials=json.loads(credential_path(zone).read_text());client=AliDNS(credentials)
    name='_acme-challenge.'+domain
    rr=name[:-(len(zone)+1)]
    result=client.call('AddDomainRecord',DomainName=zone,RR=rr,Type='TXT',Value=value,TTL=600)
    record_id=result.get('RecordId')
    if not record_id: raise RuntimeError('阿里云未返回 TXT 记录 ID')
    atomic_json(record_path(domain,value),{'record_id':str(record_id),'zone':zone,'domain':domain,'value':value})
    # Let DNS caches age and verify the exact token before notifying the CA.
    try:
        time.sleep(60)
        deadline=time.monotonic()+300
        while time.monotonic()<deadline:
            if value in txt_values(name): return
            time.sleep(10)
        raise RuntimeError('TXT 记录已创建，但传播检查超时，请检查 DNS 委派和解析线路')
    except Exception:
        # A failed authentication hook may not be followed by Certbot cleanup.
        cleanup_alidns(domain,value,zone)
        raise

def cleanup_alidns(domain,value,zone):
    path=record_path(domain,value)
    if not path.exists(): return
    record=json.loads(path.read_text())
    if record['domain']!=domain or record['value']!=value or record['zone']!=zone: raise RuntimeError('DNS 清理记录与任务不匹配')
    credentials=json.loads(credential_path(zone).read_text())
    AliDNS(credentials).call('DeleteDomainRecord',RecordId=record['record_id'])
    path.unlink()

def main():
    if os.geteuid()!=0: raise RuntimeError('DNS hook 必须由证书组件执行')
    if len(sys.argv)!=4 or sys.argv[1] not in ('auth','cleanup') or sys.argv[2] not in ('manual','alidns'): raise RuntimeError('DNS hook 参数无效')
    operation,mode,reference=sys.argv[1:]
    domain=os.environ.get('CERTBOT_DOMAIN','').removeprefix('*.');value=os.environ.get('CERTBOT_VALIDATION','')
    if not valid_domain(domain) or not re.fullmatch(r'[A-Za-z0-9_-]{20,256}',value): raise RuntimeError('DNS challenge 参数无效')
    if mode=='manual':
        if operation=='auth': auth_manual(domain,value,reference)
    elif operation=='auth': auth_alidns(domain,value,reference)
    else: cleanup_alidns(domain,value,reference)

if __name__=='__main__':
    try: main()
    except Exception as error:
        print(str(error),file=sys.stderr);sys.exit(1)
