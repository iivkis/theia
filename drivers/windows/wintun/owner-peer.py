#!/usr/bin/env python3
"""Independent dual-stack byte-echo oracle for test-owner-vm.ps1.

Run on the isolated peer, never on the guest whose WFP policy is under test.
Explicit locally assigned addresses only. No DNS, TLS or internet dependency.
Verify guest and peer JSONL after the guest completes and the peer drains.
This is payload evidence, not proof that no SYN, DNS or other packet escaped.
"""
import argparse
import collections
import ipaddress
import json
import re
import selectors
import socket
import time
from pathlib import Path


def serve(args):
    addresses = (ipaddress.IPv4Address(args.ipv4), ipaddress.IPv6Address(args.ipv6))
    if any(a.is_loopback or a.is_unspecified or a.is_multicast for a in addresses):
        raise ValueError("isolated peer addresses must be explicit unicast")
    with args.log.open("x", encoding="utf-8", buffering=1) as log, selectors.DefaultSelector() as selector:
        def record(**fields):
            log.write(json.dumps(fields, separators=(",", ":")) + "\n")
            log.flush()

        sockets = []
        clients = {}
        try:
            for address in addresses:
                family = socket.AF_INET if address.version == 4 else socket.AF_INET6
                for protocol in ("tcp", "udp"):
                    sock = socket.socket(family, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
                    sockets.append(sock)
                    if family == socket.AF_INET6:
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    sock.bind((str(address), args.port))
                    sock.setblocking(False)
                    if protocol == "tcp":
                        sock.listen(16)
                    selector.register(sock, selectors.EVENT_READ, (protocol, address.version))
            record(kind="ready", port=args.port)
            print("OWNER_PEER_READY", flush=True)
            deadline = time.monotonic() + args.seconds
            while time.monotonic() < deadline:
                if args.stop_file and args.stop_file.exists():
                    break
                for key, _ in selector.select(0.1):
                    sock = key.fileobj
                    protocol, family = key.data
                    if protocol == "tcp":
                        child, _ = sock.accept()
                        if len(clients) >= 32:
                            child.close()
                            raise RuntimeError("fixture client cap")
                        child.setblocking(False)
                        clients[child] = bytearray()
                        selector.register(child, selectors.EVENT_READ, ("stream", family))
                    elif protocol == "udp":
                        data, sender = sock.recvfrom(1024)
                        if len(data) != 16:
                            record(kind="malformed", family=family, protocol="udp")
                            continue
                        record(kind="receipt", family=family, protocol="udp", nonce=data.hex())
                        if sock.sendto(data, sender) != len(data):
                            raise RuntimeError("short fixture UDP reply")
                    else:
                        data = sock.recv(1024)
                        pending = clients[sock]
                        if not data:
                            if pending:
                                record(kind="malformed", family=family, protocol="tcp")
                            selector.unregister(sock)
                            clients.pop(sock)
                            sock.close()
                            continue
                        pending.extend(data)
                        if len(pending) > 16:
                            record(kind="malformed", family=family, protocol="tcp")
                            raise RuntimeError("invalid TCP fixture frame")
                        if len(pending) == 16:
                            record(kind="receipt", family=family, protocol="tcp", nonce=pending.hex())
                            if sock.send(pending) != len(pending):
                                raise RuntimeError("short fixture TCP reply")
                            pending.clear()
            if any(clients.values()):
                raise RuntimeError("incomplete TCP fixture frames")
            record(kind="complete")
        finally:
            for sock in (*clients, *sockets):
                sock.close()


def load(path):
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("evidence too large")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def verify(guest, peer):
    phases = {
        "baseline": (True, True),
        "connected": (False, True),
        "physical-blocked": (True, False),
        "disconnected": (True, True),
        "reconnected": (False, True),
        "killed": (True, False),
        "recovered": (True, True),
    }
    if not guest or guest[0].get("kind") != "start" or guest[-1].get("kind") != "complete":
        raise ValueError("incomplete guest lifecycle evidence")
    if not peer or peer[0].get("kind") != "ready" or peer[-1].get("kind") != "complete":
        raise ValueError("incomplete peer evidence")
    run = guest[0]["run"]
    if not re.fullmatch(r"[0-9a-f]{32}", run) or any(row.get("run") != run for row in guest):
        raise ValueError("mixed guest runs")
    if not re.fullmatch(r"[0-9a-f]{64}", guest[0]["sha256"]):
        raise ValueError("missing image digest")
    expected = {(phase, family, proto) for phase in phases for family in (4, 6) for proto in ("tcp", "udp")}
    probes, results, matrix = {}, {}, set()
    for row in guest[1:-1]:
        nonce = row["nonce"]
        if not re.fullmatch(r"[0-9a-f]{32}", nonce):
            raise ValueError("invalid nonce")
        if row["kind"] == "probe":
            key = row["phase"], row["family"], row["protocol"]
            if nonce in probes or key not in expected or key in matrix:
                raise ValueError("duplicate or unknown probe")
            if (row["physical"], row["expected"]) != phases[key[0]]:
                raise ValueError("invalid probe expectation")
            matrix.add(key)
            probes[nonce] = row
        elif row["kind"] == "result":
            if nonce in results or nonce not in probes or type(row["received"]) is not bool:
                raise ValueError("unbound or repeated result")
            results[nonce] = row["received"]
        else:
            raise ValueError("unexpected guest record")
    if matrix != expected or results.keys() != probes.keys():
        raise ValueError("incomplete probe matrix")
    receipts = collections.Counter()
    for row in peer[1:-1]:
        if row["kind"] != "receipt" or row["nonce"] not in probes:
            raise ValueError("unexpected or malformed peer receipt")
        probe = probes[row["nonce"]]
        if (row["family"], row["protocol"]) != (probe["family"], probe["protocol"]):
            raise ValueError("peer transport mismatch")
        receipts[row["nonce"]] += 1
    for nonce, probe in probes.items():
        wanted = probe["expected"]
        if results[nonce] is not wanted or receipts[nonce] != int(wanted):
            raise ValueError(f"oracle mismatch: {probe['phase']} IPv{probe['family']} {probe['protocol']}")
    return len(probes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    listen = sub.add_parser("serve")
    listen.add_argument("--isolated-fixture", required=True, action="store_true")
    listen.add_argument("--ipv4", required=True)
    listen.add_argument("--ipv6", required=True)
    listen.add_argument("--port", type=int, required=True)
    listen.add_argument("--log", type=Path, required=True)
    listen.add_argument("--seconds", type=int, default=600)
    listen.add_argument("--stop-file", type=Path)
    check = sub.add_parser("verify")
    check.add_argument("--guest", type=Path, required=True)
    check.add_argument("--peer", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "serve":
        if not 1 <= args.port <= 65535 or not 1 <= args.seconds <= 900:
            parser.error("invalid port or deadline")
        if args.stop_file and args.stop_file.exists():
            parser.error("stop file must not already exist")
        serve(args)
    else:
        count = verify(load(args.guest), load(args.peer))
        print(f"OWNER_PAYLOAD_MATRIX_OK: {count} probes")


if __name__ == "__main__":
    main()
