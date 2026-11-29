#!/usr/bin/env python3
"""Combine an existing coordinator with a local node, preserving its config/state.
Run after deploying the current binary. No firewall, route or unrelated service
is changed. New local panel credentials match the existing coordinator login.
"""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import argparse
import ipaddress
import json
import shlex
import subprocess
from deploy import ROOT
from deploy_connectivity import remote, put
from deployment_policy import assert_update_allowed


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inventory',default='.local/current-inventory.json')
    p.add_argument('--panel-port',type=int,default=18443)
    args=p.parse_args()
    if not 1024<=args.panel_port<=65535:raise RuntimeError('Invalid panel port')
    inv=json.loads((ROOT/args.inventory).read_text());host=inv['gateway']['ssh'];config=inv['gateway'].get('ssh_config',inv.get('ssh_config'))
    assert_update_allowed(host,config)
    version=subprocess.check_output([str(ROOT/'bin/stun-turn'),'-version'],text=True).strip()
    if remote(host,config,'/opt/stun-turn/bin/stun-turn -version').decode().strip()!=version:raise RuntimeError('Deploy the current binary first')
    gateway=json.loads(remote(host,config,'sudo cat /etc/stun-turn/gateway.json'))
    if not remote(host,config,'if test -s /etc/stun-turn/node-local.json; then echo existing; fi').strip():
        check="import socket; s=socket.socket();s.bind(('0.0.0.0',"+str(args.panel_port)+"));s.close()"
        remote(host,config,'python3 -c '+shlex.quote(check))
        remote(host,config,'sudo install -d -m 700 -o stunturn -g stunturn /var/lib/stun-turn/local-node /var/lib/stun-turn/local-node/files')
        san='subjectAltName=DNS:localhost,IP:127.0.0.1,IP:'+str(ipaddress.ip_address(inv['gateway']['public_ip']))
        remote(host,config,'sudo openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj /CN=localhost -addext '+shlex.quote(san)+' -keyout /etc/stun-turn/node.key -out /etc/stun-turn/node.crt >/dev/null 2>&1 && sudo chown root:stunturn /etc/stun-turn/node.key && sudo chmod 640 /etc/stun-turn/node.key')
        local={'listen':'0.0.0.0:'+str(args.panel_port),'state_path':'/var/lib/stun-turn/local-node/state.json','certificate':'/etc/stun-turn/node.crt','private_key':'/etc/stun-turn/node.key','password_salt':gateway['password_salt'],'password_hash':gateway['password_hash'],'operations':{'enabled':True,'directory':'/var/lib/stun-turn/local-node/files'}}
        put(host,config,'/etc/stun-turn/node-local.json',json.dumps(local).encode())
    put(host,config,'/etc/stun-turn/node.json',json.dumps({'schema_version':1,'local_config':'/etc/stun-turn/node-local.json','coordinator_config':'/etc/stun-turn/gateway.json'}).encode())
    drop='/etc/systemd/system/stun-turn-gateway.service.d/unified-node.conf'
    before=remote(host,config,'if test -f '+drop+'; then cat '+drop+'; fi')
    remote(host,config,'sudo install -d -m 755 /etc/systemd/system/stun-turn-gateway.service.d')
    try:
        put(host,config,drop,b'[Service]\nExecStart=\nExecStart=/opt/stun-turn/bin/stun-turn -role node -config /etc/stun-turn/node.json\n',0o644,'root')
        remote(host,config,'sudo systemctl daemon-reload && sudo systemctl restart stun-turn-gateway && systemctl is-active stun-turn-gateway')
    except Exception:
        if before:put(host,config,drop,before,0o644,'root')
        else:remote(host,config,'sudo unlink '+drop)
        remote(host,config,'sudo systemctl daemon-reload && sudo systemctl restart stun-turn-gateway')
        raise
    print('Unified coordinator/node started; existing coordination state retained. Join the local node using its panel and an invitation.')


if __name__=='__main__':main()
