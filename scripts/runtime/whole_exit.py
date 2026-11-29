#!/usr/bin/env python3
"""Recover a retired whole-exit journal. New plans use Network Manager and address grants."""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import argparse, json, os, pathlib, signal, subprocess, sys

JOURNAL=pathlib.Path('/run/omnilink-whole-exit.json')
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
    if a.action!='recover':p.error('Legacy fixed-source routing is retired; use address-authorized access and Network Manager (docs/guides/address-authorization.md)')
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

def cleanup(undo):
    for args in reversed(undo):command(args,False)
if __name__=='__main__':
    try:main()
    except subprocess.CalledProcessError as e:sys.exit(e.stderr.strip() or str(e))
