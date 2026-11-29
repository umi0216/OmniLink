#!/usr/bin/env python3
"""Verify that unauthenticated TURN allocations are rejected on the public port."""
import argparse
import json
import os
from pathlib import Path
import shlex

from provision import private_directory, ssh

CHECK = """import json,secrets,socket,struct,sys
host=sys.stdin.read().strip();transaction=secrets.token_bytes(12)
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.settimeout(5)
attribute=struct.pack('!HHBBBB',0x19,4,17,0,0,0)
sock.sendto(struct.pack('!HHI',3,len(attribute),0x2112A442)+transaction+attribute,(host,3478))
data,_=sock.recvfrom(2048)
assert data[8:20]==transaction
kind,length,cookie=struct.unpack('!HHI',data[:8])
assert kind==0x113 and cookie==0x2112A442
position=20;error=None
while position+4<=len(data):
 kind,size=struct.unpack('!HH',data[position:position+4]);value=data[position+4:position+4+size]
 if kind==9:error=(value[2]&7)*100+value[3]
 position+=4+((size+3)//4)*4
assert error==401,error
print(json.dumps({'passed':True,'unauthenticated_turn_allocation_rejected':True,'error_code':error}))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    args = parser.parse_args()
    inv = json.loads(Path(args.inventory).read_text())
    result = json.loads(ssh(inv["agent_ssh"], "python3 -c " + shlex.quote(CHECK), inv["gateway_public_ip"].encode(), ssh_config=inv.get("ssh_config")))
    fd = os.open(private_directory(inv) / "auth-results.json", os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump(result, file, indent=2)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
