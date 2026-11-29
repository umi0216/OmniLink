#!/usr/bin/env python3
"""Deploy the internal web panel without configuring a node or publishing services."""
# Support both direct execution and import through the compatibility entry point.
import sys as _sys
from pathlib import Path as _Path
_sys.path.append(str(_Path(__file__).resolve().parents[1]))

import argparse
import hashlib
import json
import ipaddress
import os
from pathlib import Path
import secrets
import shlex
import subprocess

from lib.source_install import source_install_command
from deploy import ROOT, source_archive
from deployment_policy import assert_update_allowed


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory",required=True)
    parser.add_argument("--unified-node",action="store_true",help="Run the schema-v1 unified node runtime with the existing local identity")
    parser.add_argument("--enable-operations",action="store_true",help="Enable ordinary-account Shell and a dedicated transfer directory")
    args=parser.parse_args()
    inv=json.loads(Path(args.inventory).read_text())
    host=inv["ssh"];config=inv.get("ssh_config")
    assert_update_allowed(host,config)
    private=(ROOT/inv.get("private_directory",".local/current-lab/client")).resolve()
    if not private.is_relative_to((ROOT/".local").resolve()):raise RuntimeError("private_directory must remain under .local/")
    private.mkdir(mode=0o700,parents=True,exist_ok=True);private.chmod(0o700)
    def remote(command,data=None):
        options=["-F",config] if config else []
        result=subprocess.run(["ssh",*options,"-o","BatchMode=yes","-o","ConnectTimeout=8",host,command],input=data,capture_output=True,timeout=90)
        if result.returncode:raise RuntimeError("Internal deployment operation failed: "+result.stderr.decode(errors="replace")[-1500:])
        return result.stdout
    def put(path,data,mode=0o644,group="root"):
        if isinstance(data,str):data=data.encode()
        code="""import grp,os,pathlib,sys,tempfile
p=pathlib.Path(sys.argv[1]);fd,name=tempfile.mkstemp(dir=p.parent)
with os.fdopen(fd,'wb') as f:f.write(sys.stdin.buffer.read());os.fchmod(f.fileno(),int(sys.argv[2]));os.fchown(f.fileno(),0,grp.getgrnam(sys.argv[3]).gr_gid)
os.replace(name,p)
"""
        remote("sudo python3 -c "+shlex.quote(code)+" "+shlex.quote(path)+" "+str(mode)+" "+shlex.quote(group),data)
    port=int(inv.get("port",18443))
    if not 1024<=port<=65535:raise RuntimeError("invalid node panel port")
    bind=str(ipaddress.ip_address(inv.get("listen_host","0.0.0.0")))
    # Refuse to take over an unrelated listener on fresh installation.
    if not remote("if test -f /etc/stun-turn-client/client.json; then echo existing; fi").strip():
        check="import socket; s=socket.socket(socket.AF_INET6 if ':' in "+repr(bind)+" else socket.AF_INET); s.bind(("+repr(bind)+","+str(port)+")); s.close()"
        remote("python3 -c "+shlex.quote(check))
    remote("""set -eu
if ! id stunturn >/dev/null 2>&1; then sudo useradd --system --home-dir /var/lib/stun-turn-client --shell /usr/sbin/nologin stunturn; fi
sudo install -d -m 755 /opt/stun-turn-client/bin /opt/stun-turn-client/src
sudo install -d -m 750 -o root -g stunturn /etc/stun-turn-client
sudo install -d -m 700 -o stunturn -g stunturn /var/lib/stun-turn-client
""")
    creds=private/"credentials.json"
    if creds.exists():values=json.loads(creds.read_text())
    else:
        password,salt=secrets.token_urlsafe(24),secrets.token_hex(16)
        values={"admin_password":password,"password_salt":salt,"password_hash":hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),210000).hex()}
        fd=os.open(creds,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"w") as file:json.dump(values,file,indent=2)
    port=int(inv.get("port",18443))
    if not 1024<=port<=65535:raise RuntimeError("invalid node panel port")
    cert_code="""import ipaddress,json,subprocess
items=json.loads(subprocess.check_output(['ip','-j','-4','address']))
ips={'127.0.0.1'}
for interface in items:
 for entry in interface.get('addr_info',[]):
  ip=ipaddress.ip_address(entry['local'])
  if ip.is_private and not ip.is_link_local:ips.add(str(ip))
print('DNS:localhost,'+','.join('IP:'+ip for ip in sorted(ips)))
"""
    san=remote("python3 -c "+shlex.quote(cert_code)).decode().strip()
    if inv.get("panel_host"):san+=",IP:"+str(ipaddress.ip_address(inv["panel_host"]))
    remote("if ! sudo test -s /etc/stun-turn-client/panel.key; then sudo openssl req -x509 -newkey rsa:2048 -noenc -days 365 -subj /CN=localhost -addext "+shlex.quote("subjectAltName="+san)+" -keyout /etc/stun-turn-client/panel.key -out /etc/stun-turn-client/panel.crt >/dev/null 2>&1; fi; sudo chown root:stunturn /etc/stun-turn-client/panel.key; sudo chmod 640 /etc/stun-turn-client/panel.key; sudo chmod 644 /etc/stun-turn-client/panel.crt")
    runtime={"listen":("["+bind+"]" if ":" in bind else bind)+":"+str(port),"state_path":"/var/lib/stun-turn-client/client-state.json","certificate":"/etc/stun-turn-client/panel.crt","private_key":"/etc/stun-turn-client/panel.key","password_salt":values["password_salt"],"password_hash":values["password_hash"]}
    if not remote("if sudo test -s /etc/stun-turn-client/client.json; then echo present; fi").strip():
        put("/etc/stun-turn-client/client.json",json.dumps(runtime),0o640,"stunturn")
    if args.enable_operations:
        runtime=json.loads(remote("sudo cat /etc/stun-turn-client/client.json"))
        runtime["operations"]={"enabled":True,"directory":"/var/lib/stun-turn-client/files"}
        remote("sudo install -d -m 700 -o stunturn -g stunturn /var/lib/stun-turn-client/files")
        put("/etc/stun-turn-client/client.json",json.dumps(runtime),0o640,"stunturn")
    subprocess.run(["bash","scripts/build.sh"],cwd=ROOT,check=True)
    remote(source_install_command("/opt/stun-turn-client/src"),source_archive())
    put("/opt/stun-turn-client/bin/stun-turn.new",(ROOT/"bin/stun-turn").read_bytes(),0o755)
    unit=(ROOT/"deploy/systemd/stun-turn-client.service").read_text()
    if args.unified_node:
        put("/etc/stun-turn-client/node.json",json.dumps({"schema_version":1,"local_config":"/etc/stun-turn-client/client.json"}),0o640,"stunturn")
        unit=unit.replace("-role client -config /etc/stun-turn-client/client.json","-role node -config /etc/stun-turn-client/node.json").replace("internal node web panel and outbound tunnel","unified node")
    put("/etc/systemd/system/stun-turn-client.service",unit)
    remote("sudo mv /opt/stun-turn-client/bin/stun-turn.new /opt/stun-turn-client/bin/stun-turn && sudo systemctl daemon-reload && sudo systemctl enable stun-turn-client && sudo systemctl restart stun-turn-client")
    (private/"panel.crt").write_bytes(remote("sudo cat /etc/stun-turn-client/panel.crt"))
    fd=os.open(private/"panel-login.txt",os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as file:file.write(f"内网面板：https://内网服务器:{port}\n用户名：admin\n密码：{values['admin_password']}\n")
    print(remote("systemctl is-active stun-turn-client; /opt/stun-turn-client/bin/stun-turn -version").decode().strip())
    print("Internal panel deployed. Credentials saved privately; no gateway joined or business published automatically.")


if __name__=="__main__":main()
