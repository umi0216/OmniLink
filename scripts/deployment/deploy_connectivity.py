#!/usr/bin/env python3
"""Opt in the current gateway and one existing enrolled client to WG/ICE paths.

Uses the existing authenticated TURN service, preserves other services, and does
not change routes, host firewall rules or security groups. Build/source stays in
the workspace. Actual device and secret material remains in the private profile.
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
import shlex
import subprocess

from lib.source_install import source_install_command
from deploy import ROOT, source_archive
from deployment_policy import assert_update_allowed


def remote(host, config, command, data=None, timeout=180):
    options=["-F",str(config)] if config else []
    sockets=ROOT/".local/cm"
    sockets.mkdir(mode=0o700,parents=True,exist_ok=True)
    result=subprocess.run(["ssh",*options,"-o","BatchMode=yes","-o","ConnectTimeout=20","-o","ControlMaster=auto","-o","ControlPersist=60","-o","ControlPath="+str(sockets/"%C"),host,command],input=data,capture_output=True,timeout=timeout)
    if result.returncode:
        raise RuntimeError("Connectivity deployment failed: "+result.stderr.decode(errors="replace")[-1000:])
    return result.stdout


def put(host,config,path,data,mode=0o640,group="stunturn"):
    assert_update_allowed(host,config)
    script="""import grp,os,pathlib,sys,tempfile
p=pathlib.Path(sys.argv[1]); fd,name=tempfile.mkstemp(dir=p.parent)
with os.fdopen(fd,'wb') as f:
 f.write(sys.stdin.buffer.read());f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),int(sys.argv[2]));os.fchown(f.fileno(),0,grp.getgrnam(sys.argv[3]).gr_gid)
os.replace(name,p)
"""
    remote(host,config,"sudo python3 -c "+shlex.quote(script)+" "+shlex.quote(path)+" "+str(mode)+" "+shlex.quote(group),data)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory",default=".local/current-inventory.json")
    parser.add_argument("--client-inventory",required=True)
    args=parser.parse_args()
    inv=json.loads((ROOT/args.inventory).read_text()); node=json.loads((ROOT/args.client_inventory).read_text())
    gateway=inv["gateway"]["ssh"]; public=inv["gateway"]["public_ip"]
    client=node["ssh"]; client_ssh=node.get("ssh_config")
    assert_update_allowed(gateway);assert_update_allowed(client,client_ssh)
    private=(ROOT/inv["private_directory"]).resolve()
    if not private.is_relative_to((ROOT/".local").resolve()):raise RuntimeError("Private profile must stay in .local")
    ice=json.loads((ROOT/inv["ice_inventory"]).read_text())
    if ice["gateway_ssh"]!=gateway or ice["gateway_public_ip"]!=public:raise RuntimeError("TURN profile belongs to another gateway")
    ice_private=(ROOT/ice["private_directory"]).resolve()
    if not ice_private.is_relative_to((ROOT/".local").resolve()):raise RuntimeError("TURN secrets must stay in .local")
    turn_secret=(ice_private/"turn-secret").read_bytes();turn_cert=(ice_private/"turn.crt").read_bytes()
    subprocess.run(["bash","scripts/build.sh"],cwd=ROOT,check=True)
    binary=(ROOT/"bin/stun-turn").read_bytes();source=source_archive()
    version=subprocess.check_output([str(ROOT/"bin/stun-turn"),"-version"],text=True).strip()
    backup=private/"connectivity-backup";backup.mkdir(mode=0o700,parents=True,exist_ok=True)
    targets=[(gateway,None,"stun-turn","gateway","/etc/stun-turn/gateway.json"),(client,client_ssh,"stun-turn-client","client","/etc/stun-turn-client/client.json")]
    for host,ssh_config,prefix,role,configpath in targets:
        service="stun-turn-gateway" if role=="gateway" else "stun-turn-client"
        # Read-only preflight before either update. This script requires an
        # already provisioned service, rather than guessing a fresh host layout.
        remote(host,ssh_config,"systemctl is-active "+service+" && test -x /opt/"+prefix+"/bin/stun-turn")
    for host,ssh_config,prefix,role,configpath in targets:
        service="stun-turn-gateway" if role=="gateway" else "stun-turn-client"
        raw=remote(host,ssh_config,"sudo cat "+shlex.quote(configpath))
        record=backup/(role+".json")
        if not record.exists():
            fd=os.open(record,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"wb") as f:f.write(raw)
        remote(host,ssh_config,"sudo cp -n /opt/"+prefix+"/bin/stun-turn /opt/"+prefix+"/bin/stun-turn.before-connectivity")
        roots=remote(host,ssh_config,"cat /etc/ssl/certs/ca-certificates.crt")
        put(host,ssh_config,"/etc/"+prefix+"/connectivity-ca.pem",roots+b"\n"+turn_cert,0o644)
        remote(host,ssh_config,"sudo install -d -m 755 /etc/systemd/system/"+service+".service.d")
        put(host,ssh_config,"/etc/systemd/system/"+service+".service.d/connectivity.conf",("[Service]\nEnvironment=SSL_CERT_FILE=/etc/"+prefix+"/connectivity-ca.pem\n").encode(),0o644,"root")
        if role=="gateway":
            config=json.loads(raw)
            config["connectivity"]={"enabled":True,"urls":["stun:"+public+":3478","turn:"+public+":3478?transport=udp","turn:"+public+":3478?transport=tcp","turns:"+public+":5349?transport=tcp"],"turn_secret_file":"/etc/stun-turn/connectivity-turn-secret","interface":ice.get("gateway_interface",""),"port_min":49210,"port_max":49249}
            put(host,ssh_config,"/etc/stun-turn/connectivity-turn-secret",turn_secret)
            put(host,ssh_config,configpath,json.dumps(config,indent=2).encode())
        remote(host,ssh_config,source_install_command("/opt/"+prefix+"/src"),source)
        put(host,ssh_config,"/opt/"+prefix+"/bin/stun-turn.new",binary,0o755,"root")
        remote(host,ssh_config,"sudo mv /opt/"+prefix+"/bin/stun-turn.new /opt/"+prefix+"/bin/stun-turn && sudo systemctl daemon-reload && sudo systemctl restart "+service)
        actual=remote(host,ssh_config,"sha256sum /opt/"+prefix+"/bin/stun-turn").decode().split()[0]
        if actual!=hashlib.sha256(binary).hexdigest():raise RuntimeError("Uploaded binary checksum mismatch")
        put(host,ssh_config,"/opt/"+prefix+"/release.json",json.dumps({"version":version,"sha256":actual,"connectivity":True},indent=2).encode(),0o644,"root")
        print(role+" deployed, source and binary match "+version,flush=True)
    print("WG/ICE enabled. Existing enrollment and business rules retained. No firewall or host routes changed.")


if __name__=="__main__":main()
