#!/usr/bin/env python3
"""Pair local/remote probes over SSH signaling; retain address-free measurements."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
import time

from provision import private_directory

PRIVATE = Path(__file__).resolve().parents[2] / ".local/ice-lab"
SCENARIOS = ("direct", "auto", "relay-udp", "relay-tcp", "relay-tls", "reconnect-tls")


def measurement_event(event):
    """Descriptions are forwarded separately; redact addresses in error strings."""
    return json.loads(re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[address]", json.dumps(event)))


def configuration(inv, scenario, offer, messages, interval, topology="gateway-agent"):
    username = str(int(time.time()) + 600) + ":iceprobe"
    credential = base64.b64encode(hmac.new((private_directory(inv) / "turn-secret").read_bytes().strip(),
                                          username.encode(), hashlib.sha1).digest()).decode()
    host = inv["gateway_public_ip"]
    urls = {"udp": f"turn:{host}:3478?transport=udp", "tcp": f"turn:{host}:3478?transport=tcp",
            "tls": f"turns:{host}:5349?transport=tcp"}
    servers = []
    if scenario in ("direct", "auto"):
        servers.append({"urls": [f"stun:{host}:3478"]})
    if scenario == "auto":
        servers.append({"urls": list(urls.values()), "username": username, "credential": credential})
    if scenario.startswith("relay-"):
        servers.append({"urls": [urls[scenario.removeprefix("relay-")]], "username": username, "credential": credential})
    interface = inv["agent_interface"] if offer else inv["gateway_interface"]
    if topology == "client-agent":
        # The roaming client may get a different NIC after switching Wi-Fi.
        interface = inv.get("client_interface", "") if offer else inv["agent_interface"]
    if topology == "client-gateway":
        interface = inv.get("client_interface", "") if offer else inv["gateway_interface"]
    config = {"offer": offer, "servers": servers, "policy": "relay" if scenario.startswith("relay-") else "all",
              "interface": interface,
              "messages": messages, "payload_size": 16384, "interval_ms": interval}
    if not offer and topology in ("gateway-agent", "client-gateway"):
        config.update(public_ip=host, port_min=49160, port_max=49179)
    return config


def run_case(inv, scenario, messages, interval, timeout, inject_disconnect=False, topology="gateway-agent"):
    events, processes, workers = [], [], []
    inbox = queue.Queue()
    started = time.monotonic()
    fault_injected = False
    peer_names = {"client-agent": ("client", "internal"), "client-gateway": ("client", "public"),
                  "gateway-agent": ("internal", "public")}[topology]

    def reader(index, process):
        for line in process.stdout:
            try:
                inbox.put((index, json.loads(line)))
            except json.JSONDecodeError:
                inbox.put((index, {"kind": "error", "data": "non-JSON peer output"}))
        inbox.put((index, {"kind": "exited", "data": process.wait()}))

    try:
        for index in range(2):
            environment = None
            if topology in ("client-agent", "client-gateway") and index == 0:
                command = [str((private_directory(inv) / "iceprobe").resolve())]
                environment = {**os.environ, "SSL_CERT_FILE": str((private_directory(inv) / "turn.crt").resolve())}
            else:
                key = "agent_ssh" if topology == "client-agent" or (topology == "gateway-agent" and index == 0) else "gateway_ssh"
                command = ["ssh"]
                if inv.get("ssh_config"):
                    command.extend(["-F", inv["ssh_config"]])
                command.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", inv[key],
                                "env SSL_CERT_FILE=/opt/stun-turn-ice-lab/turn.crt /opt/stun-turn-ice-lab/iceprobe"])
            process = subprocess.Popen(command,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       text=True, bufsize=1, env=environment)
            processes.append(process)
            process.stdin.write(json.dumps({"kind": "start", "config": configuration(inv, scenario, index == 0, messages, interval, topology)}) + "\n")
            process.stdin.flush()
            worker = threading.Thread(target=reader, args=(index, process), daemon=True)
            worker.start()
            workers.append(worker)
        while time.monotonic() - started < timeout:
            try:
                index, event = inbox.get(timeout=1)
            except queue.Empty:
                continue
            if event["kind"] == "description":
                target = processes[1-index]
                target.stdin.write(json.dumps({"kind": "remote", "description": event["data"]}) + "\n")
                target.stdin.flush()
                continue
            event = measurement_event(event)
            events.append({"peer": peer_names[index], **event})
            if inject_disconnect and not fault_injected and index == 0 and event["kind"] == "datachannel_open":
                # Closing the answerer's authenticated signaling stdin terminates
                # that real peer process, without changing any firewall rules.
                processes[1].stdin.close()
                fault_injected = True
                continue
            if event["kind"] == "result" and index == 0:
                result = event["data"]
                selected = result["selected"]
                if scenario == "direct":
                    assert selected["local_type"] != "relay" and selected["remote_type"] != "relay", "direct case used relay"
                if scenario.startswith("relay-"):
                    assert selected["local_type"] == selected["remote_type"] == "relay", "both peers must use relay"
                    expected = scenario.removeprefix("relay-")
                    assert selected.get("relay_protocol") == expected, "unexpected client-to-TURN transport"
                return {"scenario": scenario, "passed": True, "fault_injected": fault_injected, "setup_and_probe_ms": round((time.monotonic()-started)*1000), **result, "events": events}
            if event["kind"] in ("error", "exited"):
                return {"scenario": scenario, "passed": False, "fault_injected": fault_injected, "failure": event, "events": events}
        return {"scenario": scenario, "passed": False, "fault_injected": fault_injected, "failure": "controller timeout", "events": events}
    finally:
        for process in processes:
            try:
                process.stdin.write('{"kind":"stop"}\n')
                process.stdin.flush()
                process.stdin.close()
            except (OSError, ValueError):
                pass
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for worker in workers:
            worker.join(timeout=1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--topology", choices=("gateway-agent", "client-agent", "client-gateway"), default="gateway-agent")
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=list(SCENARIOS))
    parser.add_argument("--messages", type=int, default=32)
    parser.add_argument("--interval-ms", type=int, default=100)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--output")
    args = parser.parse_args()
    assert 1 <= args.messages <= 1000 and 0 <= args.interval_ms <= 10000 and 1 <= args.repeat <= 10
    inv = json.loads(Path(args.inventory).read_text())
    results = []
    for repeat in range(args.repeat):
        for scenario in args.scenarios:
            timeout = 85 + args.messages * (args.interval_ms/1000 + 1)
            if scenario == "reconnect-tls":
                initial = run_case(inv, "direct", args.messages, args.interval_ms, timeout, inject_disconnect=True, topology=args.topology)
                recovery_started = time.monotonic()
                recovered = run_case(inv, "relay-tls", args.messages, args.interval_ms, timeout, topology=args.topology)
                result = {"scenario": scenario, "passed": bool(initial.get("fault_injected") and not initial["passed"] and recovered["passed"]),
                          "recovery_and_probe_ms": round((time.monotonic()-recovery_started)*1000),
                          "new_connection": True, "attempts": [initial, recovered]}
            else:
                result = run_case(inv, scenario, args.messages, args.interval_ms, timeout, topology=args.topology)
            result["topology"] = args.topology
            result["round"] = repeat+1
            results.append(result)
            output = Path(args.output) if args.output else private_directory(inv) / "results.json"
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(output, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as file:
                json.dump(results, file, indent=2)
            print(json.dumps({k: v for k, v in result.items() if k not in ("events", "attempts")}), flush=True)
    raise SystemExit(0 if all(result["passed"] for result in results) else 1)


if __name__ == "__main__":
    main()
