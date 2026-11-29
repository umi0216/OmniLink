#!/usr/bin/env python3
"""Compare STUN-observed client/internal egress without printing their addresses."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

from provision import private_directory

PRIVATE = Path(__file__).resolve().parents[2] / ".local/ice-lab"

# The same small standard-library-only probe runs locally and over pinned SSH.
PROBE = """import json,secrets,socket,struct,sys
host=sys.stdin.read().strip();transaction=secrets.token_bytes(12);cookie=0x2112A442
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
 sock.settimeout(5)
 sock.sendto(struct.pack('!HHI',1,0,cookie)+transaction,(host,3478))
 data,_=sock.recvfrom(2048)
kind,length,received_cookie=struct.unpack('!HHI',data[:8])
assert kind==0x101 and received_cookie==cookie and data[8:20]==transaction
position=20;address=None
while position+4<=len(data):
 kind,size=struct.unpack('!HH',data[position:position+4]);value=data[position+4:position+4+size]
 if kind==0x20 and size>=8 and value[1]==1:
  port=struct.unpack('!H',value[2:4])[0]^(cookie>>16)
  address=socket.inet_ntoa(struct.pack('!I',struct.unpack('!I',value[4:8])[0]^cookie))
  break
 position+=4+((size+3)//4)*4
assert address is not None
print(json.dumps({'public_ipv4':address,'mapped_port':port}))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    args = parser.parse_args()
    inv = json.loads(Path(args.inventory).read_text())
    import shlex
    commands = {"client": [sys.executable, "-c", PROBE]}
    remote = ["ssh"]
    if inv.get("ssh_config"):
        remote.extend(["-F", inv["ssh_config"]])
    remote.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", inv["agent_ssh"], "python3 -c " + shlex.quote(PROBE)])
    commands["internal"] = remote
    mappings = {}
    for name, command in commands.items():
        try:
            process = subprocess.run(command, input=inv["gateway_public_ip"].encode(), capture_output=True, timeout=20)
            mappings[name] = json.loads(process.stdout) if process.returncode == 0 else {"error": "STUN or control connection failed"}
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            mappings[name] = {"error": "STUN or control connection timed out"}
    different = None
    if all("public_ipv4" in mappings[name] for name in commands):
        different = mappings["client"]["public_ipv4"] != mappings["internal"]["public_ipv4"]
    mappings["different_public_ipv4"] = different
    fd = os.open(private_directory(inv) / "roaming-network.json", os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as file:
        json.dump(mappings, file, indent=2)
    print(json.dumps({"client_stun": "public_ipv4" in mappings["client"],
                      "internal_stun": "public_ipv4" in mappings["internal"],
                      "different_public_ipv4": different}))


if __name__ == "__main__":
    main()
