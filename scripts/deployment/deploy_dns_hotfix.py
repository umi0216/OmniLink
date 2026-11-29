#!/usr/bin/env python3
"""Update DNS hooks/source without restarting an in-flight certificate task.

Refuses to proceed if the Go application or embedded assets differ from deployment.
"""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import hashlib
import json
import shlex
import subprocess
from lib.source_install import source_install_command
from deploy import ROOT, remote, put, source_archive
from deployment_policy import DEFAULT_INVENTORY, assert_inventory_allowed

CORE_DIGEST = """import hashlib,pathlib
root=pathlib.Path('/opt/stun-turn/src');digest=hashlib.sha256()
paths=[root/'go.mod',root/'go.sum']
for directory in ('cmd','internal'):
 paths.extend(p for p in sorted((root/directory).rglob('*')) if p.is_file() and not p.name.endswith('_test.go'))
for p in paths:digest.update(str(p.relative_to(root)).encode()+b'\\0'+p.read_bytes())
print(digest.hexdigest())
"""

def local_core_digest():
    digest=hashlib.sha256();paths=[ROOT/'go.mod',ROOT/'go.sum']
    for name in ('cmd','internal'):
        paths.extend(p for p in sorted((ROOT/name).rglob('*')) if p.is_file() and not p.name.endswith('_test.go'))
    for p in paths:digest.update(str(p.relative_to(ROOT)).encode()+b'\0'+p.read_bytes())
    return digest.hexdigest()

def main():
    inventory=json.loads((ROOT/DEFAULT_INVENTORY).read_text());assert_inventory_allowed(inventory);gateway=inventory['gateway']['ssh']
    hosts=[gateway]+[a['ssh'] for a in inventory['agents']]
    expected=local_core_digest()
    for host in hosts:
        actual=remote(host,'python3 -c '+shlex.quote(CORE_DIGEST)).decode().strip()
        if actual!=expected:raise RuntimeError(f'{host}: Go or embedded UI changed; use full deployment after certificate tasks finish')
    before=remote(gateway,'systemctl show stun-turn-gateway -p MainPID --value').strip()
    subprocess.run(['bash','scripts/build.sh'],cwd=ROOT,check=True)
    source=source_archive()
    for host in hosts:
        remote(host,source_install_command("/opt/stun-turn/src"),source)
        put(host,'/opt/stun-turn/bin/stun-turn',(ROOT/'bin/stun-turn').read_bytes(),0o755)
    put(gateway,'/usr/local/libexec/stun_turn_dns.py',(ROOT/'deploy/certificates/stun_turn_dns.py').read_bytes(),0o755)
    code="""import pathlib,re,grp,os
base=pathlib.Path('/var/lib/stun-turn-dns-jobs');gid=grp.getgrnam('stunturn').gr_gid
for p in base.iterdir():
 if re.fullmatch(r'[a-f0-9]{48}',p.name) and not p.is_symlink() and p.is_dir() and p.stat().st_uid==0:
  os.chown(p,0,gid);p.chmod(0o750)
print('DNS task directory permissions repaired')
"""
    print(remote(gateway,'sudo python3 -c '+shlex.quote(code)).decode().strip())
    after=remote(gateway,'systemctl show stun-turn-gateway -p MainPID --value').strip()
    if before!=after:raise RuntimeError('Gateway PID changed unexpectedly')
    print('DNS hotfix deployed; Gateway and existing certificate task were not restarted.')

if __name__=='__main__':main()
