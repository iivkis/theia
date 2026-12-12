#!/usr/bin/env python3
"""Independent dual-stack byte-echo oracle for test-owner-vm.ps1.

Run on the isolated peer, never on the guest whose WFP policy is under test.
Explicit locally assigned addresses only. Port 53 runs a synthetic DNS peer,
not a recursive resolver; all other ports run the byte-echo peer.
Verify guest and peer JSONL after the guest completes and the peer drains.
Without an independent packet capture this proves payload only. Optional
Linux AF_PACKET capture observes TCP/UDP traffic to the exact peer addresses
and selected test port (including 53), including SYN without a successful
application exchange. It does not observe other destinations or arbitrary egress.
"""
import argparse
import collections
import contextlib
import ipaddress
import json
import re
import secrets
import selectors
import socket
import struct
import time
from pathlib import Path


def packet_tuple(frame, destinations, port):
    """Parse only the fixture's inbound Ethernet/IP/TCP/UDP envelope.

    No packet payload is retained. The test uses tiny, unfragmented frames;
    unexpected fragmentation directed to the peer is a test failure, not a
    reason to silently miss possible egress.
    """
    if len(frame) < 14:
        raise ValueError("truncated Ethernet capture")
    ethertype = int.from_bytes(frame[12:14], "big")
    offset = 14
    for _ in range(2):
        if ethertype not in (0x8100, 0x88A8):
            break
        if len(frame) < offset + 4:
            raise ValueError("truncated VLAN capture")
        ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
        offset += 4
    if ethertype in (0x8100, 0x88A8):
        raise ValueError("unsupported nested VLAN capture")
    data = frame[offset:]
    if ethertype == 0x0800:
        family = 4
        if len(data) < 20 or data[0] >> 4 != 4:
            raise ValueError("truncated IPv4 capture")
        if data[16:20] != destinations[4]:
            return None
        offset = (data[0] & 15) * 4
        end = int.from_bytes(data[2:4], "big")
        protocol = data[9]
        if not 20 <= offset <= end <= len(data):
            raise ValueError("invalid IPv4 capture length")
        if protocol not in (6, 17):
            return None
        if int.from_bytes(data[6:8], "big") & 0x3FFF:
            raise ValueError("unexpected fragmented IPv4 fixture packet")
    elif ethertype == 0x86DD:
        family = 6
        if len(data) < 40 or data[0] >> 4 != 6:
            raise ValueError("truncated IPv6 capture")
        if data[24:40] != destinations[6]:
            return None
        end = 40 + int.from_bytes(data[4:6], "big")
        offset, protocol = 40, data[6]
        if not offset <= end <= len(data):
            raise ValueError("invalid IPv6 capture length")
        for _ in range(8):
            if protocol == 44:
                raise ValueError("unexpected fragmented IPv6 fixture packet")
            if protocol not in (0, 43, 51, 60):
                break
            if offset + 2 > end:
                raise ValueError("truncated IPv6 extension header")
            next_header, length = data[offset:offset + 2]
            length = (length + 2) * 4 if protocol == 51 else (length + 1) * 8
            offset += length
            protocol = next_header
            if offset > end:
                raise ValueError("invalid IPv6 extension length")
        if protocol in (0, 43, 44, 51, 60):
            raise ValueError("unsupported IPv6 extension chain")
    else:
        return None
    if protocol not in (6, 17):
        return None
    if end - offset < 4:
        raise ValueError("truncated transport ports")
    source, destination = struct.unpack_from("!HH", data, offset)
    if destination != port:
        return None
    if protocol == 6:
        if end - offset < 20 or not 20 <= (data[offset + 12] >> 4) * 4 <= end - offset:
            raise ValueError("invalid TCP capture header")
        syn = bool(data[offset + 13] & 2) and not bool(data[offset + 13] & 16)
        return family, "tcp", source, syn
    if end - offset < 8:
        raise ValueError("truncated UDP capture")
    length = int.from_bytes(data[offset + 4:offset + 6], "big")
    if not 8 <= length <= end - offset:
        raise ValueError("invalid UDP capture length")
    return family, "udp", source, False


class PacketCapture:
    """Linux peer-side packet capture; never opens a socket on the test guest."""

    def __init__(self, stack, interface, log_path, addresses, port):
        if not hasattr(socket, "AF_PACKET"):
            raise ValueError("packet capture requires an isolated Linux peer")
        self.socket = stack.enter_context(socket.socket(
            socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
        self.socket.bind((interface, 3))
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        self.socket.setblocking(False)
        self.log = stack.enter_context(log_path.open("x", encoding="utf-8", buffering=1))
        self.destinations = {address.version: address.packed for address in addresses}
        self.port = port
        self.id = secrets.token_hex(16)
        self.records = 0
        self.seen = 0
        self.record(kind="ready", capture=self.id, port=port)

    def record(self, **fields):
        self.log.write(json.dumps(fields, separators=(",", ":")) + "\n")
        self.log.flush()

    def drain(self):
        count = 0
        for _ in range(512):
            try:
                frame, address = self.socket.recvfrom(65575)
            except BlockingIOError:
                break
            count += 1
            self.seen += 1
            if address[2] == 4:  # Linux PACKET_OUTGOING
                continue
            observed = packet_tuple(frame, self.destinations, self.port)
            if observed is None:
                continue
            self.records += 1
            if self.records > 4096:
                raise RuntimeError("packet evidence cap exceeded")
            family, protocol, source_port, syn = observed
            self.record(kind="packet", family=family, protocol=protocol,
                        source_port=source_port, syn=syn)
        return count

    def finish(self):
        deadline = time.monotonic() + 2
        quiet_until = time.monotonic() + .25
        while time.monotonic() < quiet_until:
            if time.monotonic() >= deadline:
                raise RuntimeError("packet capture did not drain")
            if self.drain():
                quiet_until = time.monotonic() + .25
            time.sleep(.02)
        # SOL_PACKET / PACKET_STATISTICS, Linux tpacket_stats. Any kernel
        # capture loss invalidates negative evidence.
        packets, drops = struct.unpack("=II", self.socket.getsockopt(263, 6, 8))
        if drops or packets != self.seen or packets < self.records:
            raise RuntimeError("packet capture incomplete")
        self.record(kind="complete", capture=self.id, packets=packets,
                    received=self.seen, drops=drops)


def dns_reply(query, family):
    """Independent, non-forwarding DNS fixture for fresh physical probes."""
    if len(query) != 66 or query[2:12] != bytes.fromhex("01000001000000000000"):
        raise ValueError("invalid DNS fixture header")
    nonce = query[13:45].decode("ascii")
    qtype = 1 if family == 4 else 28
    if (query[12] != 32 or not re.fullmatch(r"[0-9a-f]{32}", nonce)
            or query[45:] != b"\x07fixture\x07invalid\x00" + struct.pack("!HH", qtype, 1)):
        raise ValueError("invalid DNS fixture question")
    return nonce, query[:2] + bytes.fromhex("81830001000000000000") + query[12:]


def serve(args):
    addresses = (ipaddress.IPv4Address(args.ipv4), ipaddress.IPv6Address(args.ipv6))
    if any(a.is_loopback or a.is_unspecified or a.is_multicast for a in addresses):
        raise ValueError("isolated peer addresses must be explicit unicast")
    with contextlib.ExitStack() as stack:
        log = stack.enter_context(args.log.open("x", encoding="utf-8", buffering=1))
        selector = stack.enter_context(selectors.DefaultSelector())
        capture = None
        if args.capture_interface:
            capture = PacketCapture(stack, args.capture_interface, args.packet_log,
                                    addresses, args.port)
            selector.register(capture.socket, selectors.EVENT_READ, ("capture", 0))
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
            if capture:
                record(kind="ready", port=args.port, capture=capture.id)
            else:
                record(kind="ready", port=args.port)
            print("OWNER_PEER_READY", flush=True)
            deadline = time.monotonic() + args.seconds
            while time.monotonic() < deadline:
                if args.stop_file and args.stop_file.exists():
                    break
                for key, _ in selector.select(0.1):
                    sock = key.fileobj
                    protocol, family = key.data
                    if protocol == "capture":
                        capture.drain()
                    elif protocol == "tcp":
                        child, sender = sock.accept()
                        if len(clients) >= 32:
                            child.close()
                            raise RuntimeError("fixture client cap")
                        child.setblocking(False)
                        clients[child] = (bytearray(), sender[1])
                        selector.register(child, selectors.EVENT_READ, ("stream", family))
                    elif protocol == "udp":
                        data, sender = sock.recvfrom(1024)
                        if args.port == 53:
                            nonce, reply = dns_reply(data, family)
                        else:
                            if len(data) != 16:
                                record(kind="malformed", family=family, protocol="udp")
                                continue
                            nonce, reply = data.hex(), data
                        record(kind="receipt", family=family, protocol="udp",
                               nonce=nonce, source_port=sender[1])
                        if sock.sendto(reply, sender) != len(reply):
                            raise RuntimeError("short fixture UDP reply")
                    else:
                        data = sock.recv(1024)
                        pending, source_port = clients[sock]
                        if not data:
                            if pending:
                                record(kind="malformed", family=family, protocol="tcp")
                            selector.unregister(sock)
                            clients.pop(sock)
                            sock.close()
                            continue
                        pending.extend(data)
                        size = 68 if args.port == 53 else 16
                        if len(pending) > size:
                            raise RuntimeError("invalid TCP fixture frame")
                        if len(pending) == size:
                            if args.port == 53:
                                if pending[:2] != b"\x00\x42":
                                    raise ValueError("invalid DNS/TCP frame length")
                                nonce, answer = dns_reply(bytes(pending[2:]), family)
                                reply = len(answer).to_bytes(2, "big") + answer
                            else:
                                nonce, reply = pending.hex(), bytes(pending)
                            record(kind="receipt", family=family, protocol="tcp",
                                   nonce=nonce, source_port=source_port)
                            if sock.send(reply) != len(reply):
                                raise RuntimeError("short fixture TCP reply")
                            pending.clear()
            if any(pending for pending, _ in clients.values()):
                raise RuntimeError("incomplete TCP fixture frames")
            if capture:
                capture.finish()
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
    dns = peer[0].get("port") == 53
    aliases = {}
    result_rows = {row["nonce"]: row for row in guest if row["kind"] == "result"}
    for row in peer[1:-1]:
        if row["kind"] != "receipt" or row["nonce"] not in probes:
            raise ValueError("unexpected or malformed peer receipt")
        probe = probes[row["nonce"]]
        if (row["family"], row["protocol"]) != (probe["family"], probe["protocol"]):
            raise ValueError("peer transport mismatch")
        receipts[row["nonce"]] += 1
    for nonce, probe in probes.items():
        wanted = probe["expected"]
        virtual = dns and not probe["physical"]
        if results[nonce] is not wanted or receipts[nonce] != int(wanted and not virtual):
            raise ValueError(f"oracle mismatch: {probe['phase']} IPv{probe['family']} {probe['protocol']}")
        if virtual:
            address = ipaddress.ip_address(result_rows[nonce].get("alias", ""))
            pool = ipaddress.ip_network("198.18.0.0/17" if probe["family"] == 4 else "fd54:6865:6961::/64")
            slot = int(address) - int(pool.network_address) if address in pool else 0
            if not 1 <= slot <= 4096:
                raise ValueError("invalid virtual DNS alias")
            if aliases.setdefault(probe["family"], address) != address:
                raise ValueError("virtual DNS identity changed across transport or reconnect")
    return len(probes)


def verify_packets(guest, peer, capture):
    count = verify(guest, peer)
    identity = peer[0].get("capture", "")
    if not re.fullmatch(r"[0-9a-f]{32}", identity):
        raise ValueError("payload log has no bound packet capture")
    if (len(capture) < 2 or capture[0] != {
            "kind": "ready", "capture": identity, "port": peer[0]["port"]}
            or capture[-1].get("kind") != "complete"
            or capture[-1].get("capture") != identity
            or type(capture[-1].get("drops")) is not int
            or capture[-1]["drops"] != 0
            or type(capture[-1].get("packets")) is not int
            or type(capture[-1].get("received")) is not int
            or capture[-1]["packets"] != capture[-1]["received"]
            or capture[-1]["packets"] < len(capture) - 2):
        raise ValueError("incomplete, lost or mixed packet evidence")

    def tuple_for(row):
        family, protocol, port = row.get("family"), row.get("protocol"), row.get("source_port")
        if type(family) is not int or family not in (4, 6) or protocol not in ("tcp", "udp"):
            raise ValueError("invalid packet tuple family or protocol")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("missing or invalid source port")
        return family, protocol, port

    probes = {row["nonce"]: row for row in guest if row["kind"] == "probe"}
    receipts = {row["nonce"]: row for row in peer if row["kind"] == "receipt"}
    guest_tuples, positive, blocked = set(), set(), set()
    for nonce, probe in probes.items():
        attempted = tuple_for(probe)
        if attempted in guest_tuples:
            raise ValueError("guest reused a probe source tuple")
        guest_tuples.add(attempted)
        if not probe["expected"] or (peer[0]["port"] == 53 and not probe["physical"]):
            blocked.add(attempted)
            continue
        actual = tuple_for(receipts[nonce])
        if probe["physical"] and actual != attempted:
            raise ValueError("physical positive control source tuple mismatch")
        if actual in positive:
            raise ValueError("peer reused a positive source tuple")
        positive.add(actual)
    if positive & blocked:
        raise ValueError("ambiguous blocked and positive source tuple")

    observed, syns = set(), set()
    for row in capture[1:-1]:
        if row.get("kind") != "packet" or type(row.get("syn")) is not bool:
            raise ValueError("invalid packet evidence row")
        key = tuple_for(row)
        if key in blocked:
            raise ValueError("blocked physical probe reached peer at packet level")
        if key not in positive:
            raise ValueError("unattributed packet reached fixture target")
        if key[1] == "udp" and row["syn"]:
            raise ValueError("invalid UDP SYN evidence")
        observed.add(key)
        if row["syn"]:
            syns.add(key)
    if observed != positive or syns != {key for key in positive if key[1] == "tcp"}:
        raise ValueError("packet capture lacks positive TCP SYN or UDP controls")
    return count


def verify_lifecycle(echo_guest, echo_peer, echo_packets,
                     dns_guest, dns_peer, dns_packets, sha256):
    """Require both independent packet matrices for the same guest run/image."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("invalid expected image digest")
    echo_count = verify_packets(echo_guest, echo_peer, echo_packets)
    dns_count = verify_packets(dns_guest, dns_peer, dns_packets)
    if (echo_peer[0]["port"] == 53 or dns_peer[0]["port"] != 53
            or echo_peer[0]["capture"] == dns_peer[0]["capture"]
            or echo_guest[0]["run"] != dns_guest[0]["run"]
            or echo_guest[0]["sha256"] != sha256 or dns_guest[0]["sha256"] != sha256):
        raise ValueError("mixed lifecycle evidence")
    def probes(rows, field):
        return {row[field] for row in rows if row["kind"] == "probe"}
    if (probes(echo_guest, "nonce") & probes(dns_guest, "nonce")
            or probes(echo_guest, "source_port") & probes(dns_guest, "source_port")):
        raise ValueError("reused lifecycle probe identity")
    return echo_count + dns_count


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
    listen.add_argument("--capture-interface")
    listen.add_argument("--packet-log", type=Path)
    check = sub.add_parser("verify")
    check.add_argument("--guest", type=Path, required=True)
    check.add_argument("--peer", type=Path, required=True)
    check.add_argument("--packets", type=Path, help="require independent TCP/UDP packet evidence")
    both = sub.add_parser("verify-lifecycle", help="require both echo and DNS packet matrices")
    for kind in ("echo", "dns"):
        for source in ("guest", "peer", "packets"):
            both.add_argument(f"--{kind}-{source}", type=Path, required=True)
    both.add_argument("--sha256", required=True)
    args = parser.parse_args()
    if args.command == "verify-lifecycle":
        count = verify_lifecycle(load(args.echo_guest), load(args.echo_peer), load(args.echo_packets),
                                 load(args.dns_guest), load(args.dns_peer), load(args.dns_packets),
                                 args.sha256)
        print(f"OWNER_ECHO_DNS_PACKET_MATRIX_OK: {count} probes")
    elif args.command == "serve":
        if not 1 <= args.port <= 65535 or not 1 <= args.seconds <= 900:
            parser.error("invalid port or deadline")
        if args.stop_file and args.stop_file.exists():
            parser.error("stop file must not already exist")
        if bool(args.capture_interface) != bool(args.packet_log):
            parser.error("capture interface and packet log must be specified together")
        serve(args)
    else:
        guest, peer = load(args.guest), load(args.peer)
        if args.packets:
            count = verify_packets(guest, peer, load(args.packets))
            label = "OWNER_DNS_PACKET_MATRIX_OK" if peer[0]["port"] == 53 else "OWNER_PACKET_MATRIX_OK"
            print(f"{label}: {count} probes")
        else:
            count = verify(guest, peer)
            print(f"OWNER_PAYLOAD_MATRIX_OK: {count} probes")


if __name__ == "__main__":
    main()
