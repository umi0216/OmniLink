#!/usr/bin/env python3
"""Explicit, reversible Linux TUN routing. Never changes firewall or sysctl rules."""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import fcntl
import argparse, ipaddress, json, os, pathlib, pwd, signal, subprocess, sys, time

TABLE='51888'; PRIORITY=range(18000,18005); JOURNAL=pathlib.Path('/run/omnilink-whole-exit.json')
def command(args,check=True):
    return subprocess.run(args,check=check,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['plan','run','recover'])
    p.add_argument('--user',default='stunturn');p.add_argument('--binary',default='/opt/stun-turn-client/bin/stun-turn')
    p.add_argument('--endpoint',default='127.0.0.1:18090')
    p.add_argument('--default',action='store_true',help='route IPv4 default; block IPv6 default')
    p.add_argument('--cidr',action='append',default=[])
    p.add_argument('--bypass',action='append',default=[],help='management/control IP or subnet kept on the original route')
    p.add_argument('--ssh-port',action='append',type=int,default=[])
    a=p.parse_args()
    if a.action=='recover':
        if os.geteuid()!=0: p.error('recover requires root')
        if JOURNAL.exists():
            data=json.loads(JOURNAL.read_text())
            if data.get('pid') and pathlib.Path('/proc',str(data['pid'])).exists():p.error('supervisor is still running; stop it normally')
            child_pid=data.get('child_pid')
            if child_pid:
                try:
                    current=pathlib.Path('/proc',str(child_pid),'stat').read_text().split()[21]
                    if current==data.get('child_start'):os.kill(child_pid,signal.SIGTERM)
                except (FileNotFoundError,ProcessLookupError):pass
            cleanup(data['undo']);pathlib.Path('/run/omnilink-tun.json').unlink(missing_ok=True);JOURNAL.unlink(missing_ok=True)
        return
    account=pwd.getpwnam(a.user)
    if account.pw_uid==0:p.error('the packet process must run as a non-root service account')
    if a.default and a.cidr:p.error('choose --default or --cidr')
    scopes=['0.0.0.0/0'] if a.default else a.cidr
    if not scopes:p.error('specify --default or at least one --cidr')
    scopes=[str(ipaddress.IPv4Network(v,strict=True)) for v in scopes]
    bypass=[str(ipaddress.IPv4Network(v,strict=False)) for v in a.bypass]
    if a.default and (not bypass or not a.ssh_port):p.error('--default requires explicit management --bypass and --ssh-port')
    if any(v<1 or v>65535 for v in a.ssh_port):p.error('invalid SSH port')
    operations=[]
    def add(forward,undo):operations.append((forward,undo))
    add(['ip','tuntap','add','dev','ol-exit','mode','tun','user',a.user],['ip','tuntap','del','dev','ol-exit','mode','tun'])
    add(['ip','addr','add','198.18.88.2/32','dev','ol-exit'],['ip','addr','del','198.18.88.2/32','dev','ol-exit'])
    add(['ip','link','set','dev','ol-exit','mtu','1200','up'],['ip','link','set','dev','ol-exit','down'])
    families=['-4','-6'] if a.default else ['-4']
    for family in families:
        # The transport process must always use the original network.
        rule=['ip',family,'rule','add','pref','18000','uidrange',f'{account.pw_uid}-{account.pw_uid}','lookup','main']
        add(rule,rule[:3]+['del']+rule[4:])
    for cidr in bypass:
        rule=['ip','-4','rule','add','pref','18001','to',cidr,'lookup','main'];add(rule,rule[:3]+['del']+rule[4:])
    for port in a.ssh_port:
        rule=['ip','-4','rule','add','pref','18001','ipproto','tcp','sport',str(port),'lookup','main'];add(rule,rule[:3]+['del']+rule[4:])
    # Connected LAN routes and existing specific routes retain their original path.
    for family in families:
        rule=['ip',family,'rule','add','pref','18002','lookup','main','suppress_prefixlength','0'];add(rule,rule[:3]+['del']+rule[4:])
    for cidr in scopes:
        route=['ip','-4','route','add','blackhole',cidr,'table',TABLE,'metric','32760'];add(route,route[:3]+['del']+route[4:])
        route=['ip','-4','route','add',cidr,'dev','ol-exit','table',TABLE,'metric','10'];add(route,route[:3]+['del']+route[4:])
    if a.default:
        route=['ip','-6','route','add','blackhole','default','table',TABLE];add(route,route[:3]+['del']+route[4:])
    for family in families:
        rule=['ip',family,'rule','add','pref','18004','lookup',TABLE];add(rule,rule[:3]+['del']+rule[4:])
    if a.action=='plan':
        print(json.dumps({'interface':'ol-exit','scope':scopes,'bypass':bypass,'ipv6':'blocked default' if a.default else 'unchanged','process_user':a.user,'commands':[v[0] for v in operations]},indent=2));return
    if os.geteuid()!=0:p.error('run requires root for route setup; the packet process runs as the ordinary account')
    lock=open('/run/omnilink-whole-exit.lock','a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if JOURNAL.exists():p.error('existing journal; stop the existing supervisor or recover it first')
    if pathlib.Path('/run/omnilink-tun.json').exists():p.error('existing TUN config; inspect and remove the stale configuration before starting')
    if command(['ip','link','show','ol-exit'],False).returncode==0:p.error('ol-exit already exists; refusing to take ownership')
    for family in families:
        routes=command(['ip',family,'route','show','table',TABLE],False).stdout
        rules=json.loads(command(['ip','-j',family,'rule','show']).stdout)
        if routes.strip() or any(int(v.get('priority',0)) in PRIORITY for v in rules):p.error('reserved route table/priority is in use')
    undo=[];child=None;stopping=False
    def save():
        value={'pid':os.getpid(),'undo':undo}
        if child is not None:
            try:value.update(child_pid=child.pid,child_start=pathlib.Path('/proc',str(child.pid),'stat').read_text().split()[21])
            except FileNotFoundError:pass
        data=json.dumps(value);fd=os.open(str(JOURNAL)+'.tmp',os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as f:f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(str(JOURNAL)+'.tmp',JOURNAL)
    def stop(*_):
        nonlocal stopping
        stopping=True
        if child is not None:child.terminate()
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    config=pathlib.Path('/run/omnilink-tun.json')
    try:
        # Journal before each mutation, so a killed supervisor is recoverable.
        for forward,inverse in operations:
            undo.append(inverse);save();command(forward)
        fd=os.open(config,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:json.dump({'interface':'ol-exit','endpoint':a.endpoint},f)
        os.chown(config,account.pw_uid,account.pw_gid)
        print('OmniLink routes active; stopping this supervisor restores them.',flush=True)
        while not stopping:
            child=subprocess.Popen([a.binary,'-role','tun','-config',str(config)],user=account.pw_uid,group=account.pw_gid,extra_groups=[])
            save();child.wait();child=None;save()
            if not stopping:time.sleep(1)
    finally:
        if child is not None:child.terminate();child.wait(timeout=10)
        cleanup(undo);config.unlink(missing_ok=True);JOURNAL.unlink(missing_ok=True)
def cleanup(undo):
    for args in reversed(undo):command(args,False)
if __name__=='__main__':
    try:main()
    except subprocess.CalledProcessError as e:sys.exit(e.stderr.strip() or str(e))
