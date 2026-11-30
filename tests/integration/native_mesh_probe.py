#!/usr/bin/env python3
"""Short-lived native socket probe. Supply virtual addresses explicitly.

No route, firewall, DNS, or interface changes. Servers bind only supplied IPs.
Responses include the peer address observed by the real operating-system socket.
"""
import argparse
import concurrent.futures
import ipaddress
import json
import socket
import threading
import time


def family(address):
    return socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET


def serve(address, port, protocol):
    sock = socket.socket(family(address), socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family(address) == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.bind((address, port))
    if protocol == "tcp":
        sock.listen(16)
    with sock:
        while True:
            if protocol == "udp":
                data, peer = sock.recvfrom(1024)
                sock.sendto(json.dumps({"peer": peer[0], "payload": data.decode()}).encode(), peer)
            else:
                client, peer = sock.accept()
                with client:
                    client.settimeout(3)
                    try:
                        while True:
                            data = client.recv(1024)
                            if not data:
                                break
                            client.sendall(json.dumps({"peer": peer[0], "payload": data.decode()}).encode())
                    except (TimeoutError, ConnectionError):
                        # Fault injection may abandon a client. Keep listening
                        # so the next probe measures recovery, not a dead fixture.
                        pass


def client(target, port, expected):
    results = []
    for protocol in ("tcp", "udp"):
        with socket.socket(family(target), socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.connect((target, port))
            payload = "native-" + str(time.time_ns())
            sock.sendall(payload.encode())
            reply = json.loads(sock.recv(4096))
            if reply != {"peer": expected, "payload": payload}:
                raise RuntimeError("source preservation or payload mismatch: " + repr(reply))
            results.append({"protocol": protocol, "target": target, "observed_source": reply["peer"]})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["serve", "client"])
    parser.add_argument("--addresses", nargs="+", required=True)
    parser.add_argument("--port", type=int, default=19930)
    parser.add_argument("--expected-source")
    args = parser.parse_args()
    if args.mode == "client":
        print(json.dumps([client(target, args.port, args.expected_source) for target in args.addresses]))
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=2 * len(args.addresses)) as executor:
        futures = [executor.submit(serve, address, args.port, protocol) for address in args.addresses for protocol in ("tcp", "udp")]
        for future in concurrent.futures.as_completed(futures):
            future.result()


if __name__ == "__main__":
    main()
