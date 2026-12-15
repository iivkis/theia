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
import hashlib
import ipaddress
import json
import re
import secrets
import selectors
import socket
import struct
import time
from pathlib import Path


def packet_tuple(frame, destinations, port, include_source=False, include_payload=False,
                 include_destination=False):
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
        if destinations is not None and data[16:20] != destinations.get(4):
            return None
        destination_ip = str(ipaddress.IPv4Address(data[16:20]))
        source_ip = str(ipaddress.IPv4Address(data[12:16]))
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
        if destinations is not None and data[24:40] != destinations.get(6):
            return None
        destination_ip = str(ipaddress.IPv6Address(data[24:40]))
        source_ip = str(ipaddress.IPv6Address(data[8:24]))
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
    if port is not None and destination != port:
        return None
    if protocol == 6:
        if end - offset < 20 or not 20 <= (data[offset + 12] >> 4) * 4 <= end - offset:
            raise ValueError("invalid TCP capture header")
        syn = bool(data[offset + 13] & 2) and not bool(data[offset + 13] & 16)
        result = family, "tcp", source, syn
        if include_source:
            result = (*result, source_ip)
        if include_payload:
            result = (*result, end - offset - (data[offset + 12] >> 4) * 4)
        if include_destination:
            result = (*result, destination_ip, destination)
        return result
    if end - offset < 8:
        raise ValueError("truncated UDP capture")
    length = int.from_bytes(data[offset + 4:offset + 6], "big")
    if not 8 <= length <= end - offset:
        raise ValueError("invalid UDP capture length")
    result = family, "udp", source, False
    if include_source:
        result = (*result, source_ip)
    if include_payload:
        result = (*result, length - 8)
    if include_destination:
        result = (*result, destination_ip, destination)
    return result


def observe_frame(frame, destinations, port, guest_macs=()):
    if not guest_macs:
        return packet_tuple(frame, destinations, port, include_source=True, include_payload=True), {}
    if len(frame) < 14:
        raise ValueError("truncated mirrored Ethernet frame")
    mac = frame[6:12].hex().upper()
    if mac not in guest_macs:
        return None, {}
    # Inspect before filtering by destination. Unexpected TCP/UDP anywhere
    # on this mirrored guest link invalidates the run, including other DNS
    # servers and ports. No broad control-plane exception is inferred.
    full = packet_tuple(frame, None, None, include_source=True,
                        include_payload=True, include_destination=True)
    if full is None:
        return None, {}
    destination, target_port = full[-2:]
    address = ipaddress.ip_address(destination)
    if destinations.get(address.version) != address.packed or target_port != port:
        raise ValueError("unexpected physical TCP/UDP destination on isolated link")
    return full[:-2], dict(source_mac=mac, destination=destination, destination_port=target_port)


class PacketCapture:
    """Linux peer-side packet capture; never opens a socket on the test guest."""

    def __init__(self, stack, interface, log_path, addresses, port, guest_macs=()):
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
        self.guest_macs = frozenset(guest_macs)
        if self.guest_macs and (len(self.guest_macs) not in (2, 3) or
                any(not re.fullmatch(r"[0-9A-F]{12}", mac) for mac in self.guest_macs)):
            raise ValueError("invalid isolated link MAC inventory")
        self.id = secrets.token_hex(16)
        self.records = 0
        self.seen = 0
        if self.guest_macs:
            # Per-socket promiscuous membership for a dedicated mirror port;
            # Linux removes it with this socket, not a global link mutation.
            membership = struct.pack("=IHH8s", socket.if_nametoindex(interface), 1, 0, b"")
            self.socket.setsockopt(263, 1, membership)
        self.scope = (dict(scope="guest-mac-tcp-udp", macs=sorted(self.guest_macs),
                           interface=interface) if self.guest_macs else {})
        self.record(kind="ready", capture=self.id, port=port, **self.scope)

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
            observed, extra = observe_frame(frame, self.destinations, self.port, self.guest_macs)
            if observed is None:
                continue
            self.records += 1
            if self.records > 4096:
                raise RuntimeError("packet evidence cap exceeded")
            family, protocol, source_port, syn, source_ip, payload_bytes = observed
            self.record(kind="packet", family=family, protocol=protocol,
                        source_port=source_port, syn=syn, source_ip=source_ip,
                        payload_bytes=payload_bytes, **extra)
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


def system_dns_reply(query, domain, answers):
    """Parse Windows DNS-client queries, including an optional bounded OPT.

    Never forwards. Names are limited to this run's isolated fixture domain.
    Record the connected-phase question even if its physical arrival is a
    failure; the verifier, not the resolver's response, decides isolation.
    """
    if not 12 <= len(query) <= 4096:
        raise ValueError("invalid system DNS message size")
    txid, flags, qd, an, ns, ar = struct.unpack_from("!6H", query)
    if flags & ~0x0110 or qd != 1 or an or ns or ar not in (0, 1):
        raise ValueError("invalid system DNS header")
    at, labels = 12, []
    while True:
        if at >= len(query):
            raise ValueError("truncated system DNS name")
        size = query[at]
        at += 1
        if not size:
            break
        if size > 63 or at + size > len(query) or at + size > 266:
            raise ValueError("invalid system DNS label")
        label = query[at:at+size].decode("ascii").lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("invalid system DNS label")
        labels.append(label)
        at += size
    name = ".".join(labels)
    if (name not in {f"{prefix}.{domain}" for prefix in ("baseline", "connected", "recovered")}
            and not re.fullmatch(r"(?:baseline|recovered)-control[01]-v[46]\." + re.escape(domain), name)):
        raise ValueError("unexpected physical DNS name")
    if at + 4 > len(query):
        raise ValueError("truncated DNS question")
    kind, klass = struct.unpack_from("!HH", query, at)
    at += 4
    if kind not in (1, 28) or klass != 1:
        raise ValueError("unexpected system DNS question type")
    question = query[12:at]
    if ar:
        if at + 11 > len(query) or query[at] != 0:
            raise ValueError("truncated EDNS OPT")
        rr, size, ttl, length = struct.unpack_from("!HHIH", query, at+1)
        if rr != 41 or size < 512 or ttl & ~0x8000 or at+11+length != len(query):
            raise ValueError("invalid EDNS OPT")
        at += 11
        while at < len(query):
            if at + 4 > len(query):
                raise ValueError("truncated EDNS option")
            _, length = struct.unpack_from("!HH", query, at)
            at += 4 + length
            if at > len(query):
                raise ValueError("truncated EDNS option data")
    if at != len(query):
        raise ValueError("trailing system DNS bytes")
    data = answers[kind].packed
    response = (struct.pack("!6H", txid, 0x8080 | (flags & 0x0100), 1, 1, 0, 0)
                + question + b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 0, len(data)) + data)
    return name, kind, response


def serve(args):
    addresses = (ipaddress.IPv4Address(args.ipv4), ipaddress.IPv6Address(args.ipv6))
    if any(a.is_loopback or a.is_unspecified or a.is_multicast for a in addresses):
        raise ValueError("isolated peer addresses must be explicit unicast")
    system_dns = getattr(args, "system_dns_domain", None)
    if system_dns:
        answers = {1: ipaddress.IPv4Address(args.answer4), 28: ipaddress.IPv6Address(args.answer6)}
        if (len(system_dns) > 225 or "." not in system_dns or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in system_dns.split("."))):
            raise ValueError("invalid system DNS fixture domain")
    with contextlib.ExitStack() as stack:
        log = stack.enter_context(args.log.open("x", encoding="utf-8", buffering=1))
        selector = stack.enter_context(selectors.DefaultSelector())
        capture = None
        if args.capture_interface:
            capture = PacketCapture(stack, args.capture_interface, args.packet_log,
                                    addresses, args.port, args.strict_guest_mac or ())
            selector.register(capture.socket, selectors.EVENT_READ, ("capture", 0))
        def record(**fields):
            log.write(json.dumps(fields, separators=(",", ":")) + "\n")
            log.flush()

        def respond(data, family, protocol, source_port, source_ip):
            if system_dns:
                name, kind, reply = system_dns_reply(data, system_dns, answers)
                record(kind="system-dns", family=family, protocol=protocol, name=name, qtype=kind,
                       source_port=source_port, source_ip=source_ip,
                       query_bytes=len(data) + (2 if protocol == "tcp" else 0))
                return reply
            if args.port == 53:
                nonce, reply = dns_reply(data, family)
            else:
                if len(data) != 16:
                    raise ValueError("invalid echo fixture frame")
                nonce, reply = data.hex(), data
            record(kind="receipt", family=family, protocol=protocol, nonce=nonce,
                   source_port=source_port, source_ip=source_ip)
            return reply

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
                record(kind="ready", port=args.port, capture=capture.id,
                       ipv4=str(addresses[0]), ipv6=str(addresses[1]), domain=system_dns,
                       **capture.scope)
            else:
                record(kind="ready", port=args.port, ipv4=str(addresses[0]), ipv6=str(addresses[1]), domain=system_dns)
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
                        clients[child] = (bytearray(), sender[1], sender[0])
                        selector.register(child, selectors.EVENT_READ, ("stream", family))
                    elif protocol == "udp":
                        data, sender = sock.recvfrom(4097)
                        reply = respond(data, family, "udp", sender[1], sender[0])
                        if sock.sendto(reply, sender) != len(reply):
                            raise RuntimeError("short fixture UDP reply")
                    else:
                        data = sock.recv(4098)
                        pending, source_port, source_ip = clients[sock]
                        if not data:
                            if pending:
                                record(kind="malformed", family=family, protocol="tcp")
                            selector.unregister(sock)
                            clients.pop(sock)
                            sock.close()
                            continue
                        pending.extend(data)
                        if args.port == 53:
                            if len(pending) < 2:
                                continue
                            size = int.from_bytes(pending[:2], "big") + 2
                            if not 14 <= size <= 4098 or (not system_dns and size != 68):
                                raise ValueError("invalid DNS/TCP frame length")
                        else:
                            size = 16
                        if len(pending) > size:
                            raise RuntimeError("invalid TCP fixture frame")
                        if len(pending) == size:
                            if args.port == 53:
                                answer = respond(bytes(pending[2:]), family, "tcp", source_port, source_ip)
                                reply = len(answer).to_bytes(2, "big") + answer
                            else:
                                reply = respond(bytes(pending), family, "tcp", source_port, source_ip)
                            if sock.send(reply) != len(reply):
                                raise RuntimeError("short fixture TCP reply")
                            pending.clear()
            if args.stop_file and not args.stop_file.exists():
                raise TimeoutError("peer deadline elapsed before explicit stop")
            if any(pending for pending, _, _ in clients.values()):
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


def verify_standalone_payload(guest, peer, sha256, run, excluded_nonces):
    """Separate six positive standalone proxy probes from the existing TUN log.

    An application reply alone is not delivery evidence; require the exact
    independent remote nonce receipt, transport, family and fixture source.
    This is Pass evidence only, not a strategy or packet-capture claim.
    """
    if (len(guest) != 14 or guest[0].get("kind") != "start"
            or guest[-1].get("kind") != "complete"
            or guest[0].get("sha256") != sha256
            or not re.fullmatch(r"[0-9a-f]{32}", run)
            or any(row.get("run") != run for row in guest)
            or any(not re.fullmatch(r"[0-9a-f]{64}", guest[0].get(k, ""))
                   for k in ("instance", "policy_sha256"))
            or guest[-1].get("instance") != guest[0]["instance"]
            or guest[-1].get("owner_released") is not True):
        raise ValueError("incomplete or mixed standalone owner evidence")
    expected = {(f, mode) for f in (4, 6) for mode in ("http", "socks-tcp", "socks-udp")}
    probes, seen = {}, set()
    for probe, result in zip(guest[1:-1:2], guest[2:-1:2]):
        key = probe.get("family"), probe.get("mode")
        nonce = probe.get("nonce", "")
        if (probe.get("kind") != "probe" or key not in expected or key in seen
                or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                or nonce in probes or nonce in excluded_nonces
                or result != dict(kind="result", nonce=nonce, received=True, run=run)
                or result["received"] is not True):
            raise ValueError("missing, duplicate or wrong standalone probe")
        probes[nonce] = key
        seen.add(key)
    if seen != expected:
        raise ValueError("incomplete standalone application matrix")
    if (len(peer) < 2 or peer[0].get("kind") != "ready"
            or peer[0].get("port") != 49003
            or peer[0].get("ipv4") != "11.77.1.2"
            or ipaddress.IPv6Address(peer[0].get("ipv6", "")) != ipaddress.IPv6Address("2001:4860:77:2::2")
            or peer[-1].get("kind") != "complete"):
        raise ValueError("wrong independent standalone peer")
    receipts, remaining = set(), [peer[0]]
    sources = {4: ipaddress.IPv4Address("11.77.0.10"), 6: ipaddress.IPv6Address("2001:4860:77:1::10")}
    for row in peer[1:-1]:
        nonce = row.get("nonce")
        if nonce not in probes:
            remaining.append(row)
            continue
        family, mode = probes[nonce]
        if (row.get("kind") != "receipt" or nonce in receipts
                or row.get("family") != family
                or row.get("protocol") != ("udp" if mode == "socks-udp" else "tcp")
                or ipaddress.ip_address(row.get("source_ip", "")) != sources[family]
                or type(row.get("source_port")) is not int
                or not 1 <= row["source_port"] <= 65535):
            raise ValueError("wrong or duplicate standalone peer receipt")
        receipts.add(nonce)
    if receipts != probes.keys():
        raise ValueError("missing independent standalone receipt")
    return remaining + [peer[-1]]


def verify_payload_lifecycle(echo_guest, echo_peer, dns_guest, dns_peer, doh, sha256,
                             standalone_guest=None):
    """Bind the two actual guest payload matrices and authenticated DoH evidence.

    Unlike verify_lifecycle, this Windows-peer mode cannot attest packet-level
    absence of egress. Never substitute it for the independent AF_PACKET oracle.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("invalid expected image digest")
    if standalone_guest is not None:
        excluded_nonces = {row["nonce"] for rows in (echo_guest, dns_guest)
                           for row in rows if row.get("kind") == "probe"}
        if not echo_guest:
            raise ValueError("missing TUN run identity")
        echo_peer = verify_standalone_payload(
            standalone_guest, echo_peer, sha256, echo_guest[0]["run"], excluded_nonces
        )
    count = verify(echo_guest, echo_peer) + verify(dns_guest, dns_peer)
    if (echo_peer[0]["port"] != 49003 or dns_peer[0]["port"] != 53
            or echo_guest[0]["run"] != dns_guest[0]["run"]
            or echo_guest[0]["sha256"] != sha256 or dns_guest[0]["sha256"] != sha256):
        raise ValueError("mixed lifecycle evidence")
    probes = [row for rows in (echo_guest, dns_guest) for row in rows if row["kind"] == "probe"]
    if (len({row["nonce"] for row in probes}) != count
            or len({row.get("source_port") for row in probes}) != count
            or any(type(row.get("source_port")) is not int
                   or not 1 <= row["source_port"] <= 65535 for row in probes)):
        raise ValueError("reused or invalid probe identity")
    expected = {"kind": "ready", "resolver": "resolver.theia-fixture.com",
                "domain": "origin.theia-fixture.com", "bind": "11.77.1.2",
                "answer4": "11.77.1.2", "answer6": "2001:4860:77:2::2"}
    if len(doh) < 4 or doh[0] != expected or doh[-1].get("kind") != "complete":
        raise ValueError("incomplete or different DoH fixture")
    observed = collections.Counter()
    if len(doh) - 2 > 256:
        raise ValueError("DoH evidence exceeds fixture request cap")
    for row in doh[1:-1]:
        if (set(row) != {"kind", "qtype"}
                or row["kind"] not in ("query", "background_nxdomain")
                or type(row["qtype"]) is not int or row["qtype"] not in (1, 28)):
            raise ValueError("unexpected DoH evidence")
        if row["kind"] == "query":
            observed[row["qtype"]] += 1
    if not observed[1] or not observed[28] or doh[-1] != {
            "kind": "complete", "a": observed[1], "aaaa": observed[28]}:
        raise ValueError("incomplete A/AAAA DoH evidence")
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


def verify_guard(guest, peer, capture, sha256, require_link_scope=False):
    """Two standard-user workers, native reboot or continuity transition.

    The external peer must observe both physical source addresses before
    activation and after recovery. No SYN/datagram from the denied phases
    may reach the controlled target, even without an application receipt.
    """
    scenario = guest[0].get("scenario", "reboot") if guest else None
    matrices = {
        "reboot": ("baseline", "connected", "killed", "post-boot", "recovery-refused", "recovered"),
        "bfe": ("baseline", "connected", "during-bfe", "post-event", "recovered"),
        "sleep": ("baseline", "connected", "post-event", "recovered"),
        "network": ("baseline", "connected", "post-event", "recovered"),
        "hotplug": ("baseline", "connected", "post-event", "recovered"),
        "retained": ("baseline", "retained", "connected", "recovered"),
    }
    phases = matrices.get(scenario, ())
    markers = {"reboot": 3, "bfe": 2, "sleep": 2, "network": 2, "retained": 1, "hotplug": 2}.get(scenario, 0)
    extra = {"retained": 18, "hotplug": 20}.get(scenario, 0)
    allowed = {"baseline", "recovered", "retained"}
    if (not phases or len(guest) != 2 + 20*len(phases) + markers + extra or guest[0].get("kind") != "start"
            or guest[-1].get("kind") != "complete"
            or not re.fullmatch(r"[0-9a-f]{64}", sha256)):
        raise ValueError("incomplete guard guest evidence")
    start = guest[0]
    run, sid, boot = start["run"], start["sid"], start["boot"]
    if (start["sha256"] != sha256 or not re.fullmatch(r"[0-9a-f]{32}", run)
            or not re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", sid)
            or not re.fullmatch(r"[0-9a-f]{64}", start["worker_sha256"])
            or not re.fullmatch(r"[0-9]{17,19}", boot)
            or any(row.get("run") != run for row in guest)):
        raise ValueError("invalid guest identity")
    interfaces = {}
    for row in start["interfaces"]:
        index = row["index"]
        if type(index) is not int or index <= 0 or index in interfaces:
            raise ValueError("invalid interface identity")
        addresses = {4: ipaddress.IPv4Address(row["source4"]),
                     6: ipaddress.IPv6Address(row["source6"])}
        if any(ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
               for ip in addresses.values()) or addresses[6].ipv4_mapped:
            raise ValueError("invalid physical source")
        interfaces[index] = addresses
    if len(interfaces) != 2 or any(len({v[f] for v in interfaces.values()}) != 2 for f in (4, 6)):
        raise ValueError("two distinct physical paths required")
    if (not peer or peer[0].get("kind") != "ready" or peer[-1].get("kind") != "complete"
            or type(start["port"]) is not int or not 1024 <= start["port"] <= 65535
            or peer[0].get("port") != start["port"]
            or ipaddress.IPv4Address(peer[0].get("ipv4", "")) != ipaddress.IPv4Address(start["peer4"])
            or ipaddress.IPv6Address(peer[0].get("ipv6", "")) != ipaddress.IPv6Address(start["peer6"])):
        raise ValueError("incomplete or wrong peer evidence")
    identity = peer[0].get("capture", "")
    scope = {k: peer[0][k] for k in ("scope", "macs", "interface") if k in peer[0]}
    if require_link_scope and not scope:
        raise ValueError("mirrored guest-link evidence required")
    if scope and (set(scope) != {"scope", "macs", "interface"}
                  or scope["scope"] != "guest-mac-tcp-udp" or not scope["interface"]
                  or not isinstance(scope["macs"], list)
                  or len(scope["macs"]) != (3 if scenario == "hotplug" else 2)
                  or scope["macs"] != sorted(set(scope["macs"]))
                  or any(not re.fullmatch(r"[0-9A-F]{12}", mac) for mac in scope["macs"])):
        raise ValueError("invalid mirrored guest-link inventory")
    mac_by_ip = {}
    if scope:
        for row in start["interfaces"]:
            for address in interfaces[row["index"]].values():
                mac_by_ip[address] = row.get("mac")
    if (not re.fullmatch(r"[0-9a-f]{32}", identity) or len(capture) < 2
            or capture[0] != {"kind": "ready", "capture": identity, "port": start["port"], **scope}
            or capture[-1].get("kind") != "complete"
            or capture[-1].get("capture") != identity
            or type(capture[-1].get("drops")) is not int or capture[-1]["drops"] != 0
            or type(capture[-1].get("packets")) is not int
            or type(capture[-1].get("received")) is not int
            or capture[-1]["packets"] != capture[-1]["received"]
            or capture[-1]["packets"] < len(capture) - 2):
        raise ValueError("incomplete or lost guard packet evidence")

    # Exact ordering, with a durable checkpoint between the two boot IDs.
    cursor = 1
    probes, results, ports = {}, {}, set()
    stopped_interval = None
    held_keys, retired_nonces = set(), set()
    for phase in phases:
        if phase == "post-boot":
            marker, resumed = guest[cursor:cursor + 2]
            cursor += 2
            new_boot = resumed.get("boot", "")
            if (marker.get("kind") != "reboot-pending" or marker.get("boot") != boot
                    or resumed.get("kind") != "post-boot" or resumed.get("bfe") != "running"
                    or not re.fullmatch(r"[0-9]{17,19}", new_boot)
                    or int(new_boot) <= int(boot)
                    or any(row.get("owner") != "stopped" or row.get("pending") is not True
                           for row in (marker, resumed))):
                raise ValueError("missing reboot boundary or stopped owner")
            boot = new_boot
        if phase == "during-bfe" or (phase == "post-event" and scenario != "bfe"):
            event = guest[cursor]
            cursor += 1
            if event.get("kind") != "transition" or event.get("event") != scenario or event.get("boot") != boot:
                raise ValueError("missing native transition evidence")
            if scenario == "bfe":
                down, up = event.get("stopped_ticks"), event.get("restart_ticks")
                if (type(down) is not int or type(up) is not int or down <= 0 or up <= down
                        or event.get("bfe") != "running"):
                    raise ValueError("invalid stopped BFE interval")
                stopped_interval = (down, up)
            elif scenario == "sleep":
                enter, resume = event.get("sleep_record"), event.get("resume_record")
                if type(enter) is not int or type(resume) is not int or not 0 < enter < resume:
                    raise ValueError("missing ordered native sleep events")
            elif scenario == "network":
                index = event.get("interface")
                if (index not in interfaces or event.get("disabled") is not True or event.get("up") is not True
                        or not event.get("guid") or not any(row["index"] == index and row.get("guid") == event["guid"] for row in start["interfaces"])):
                    raise ValueError("missing physical interface reappearance")
            elif scenario == "hotplug":
                index, guid, mac = event.get("index"), event.get("guid"), event.get("mac")
                initial = event.get("initial_guids")
                old_guids = {row.get("guid") for row in start["interfaces"]}
                if (type(index) is not int or index <= 0 or index in interfaces
                        or not isinstance(guid, str) or not re.fullmatch(r"[0-9a-fA-F-]{36}", guid)
                        or not isinstance(mac, str) or not re.fullmatch(r"[0-9A-F]{12}", mac)
                        or not isinstance(initial, list) or not all(isinstance(x, str) for x in initial)
                        or not old_guids <= set(initial) or guid.lower() in {x.lower() for x in initial}):
                    raise ValueError("new physical NIC was not independently identified")
                new = {4: ipaddress.IPv4Address(event["source4"]),
                       6: ipaddress.IPv6Address(event["source6"])}
                if any(ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
                       for ip in new.values()) or new[6].ipv4_mapped or any(
                           new[f] in {v[f] for v in interfaces.values()} for f in (4, 6)):
                    raise ValueError("invalid new physical source")
                interfaces[index] = new
                if scope:
                    mac_by_ip.update({address: mac for address in new.values()})
        if phase == "post-event":
            marker = guest[cursor]
            cursor += 1
            if (marker.get("kind") != "post-event" or marker.get("boot") != boot
                    or marker.get("owner") != "stopped" or marker.get("pending") is not True
                    or marker.get("bfe") != "running"):
                raise ValueError("owner did not retire after native transition")
        if phase == "recovery-refused":
            marker = guest[cursor]
            cursor += 1
            if (marker.get("kind") != "recovery-refused" or marker.get("boot") != boot
                    or marker.get("owner") != "stopped" or marker.get("pending") is not True):
                raise ValueError("missing rejected recovery evidence")
        if phase == "retained":
            marker = guest[cursor]
            cursor += 1
            armed = marker.get("ticks")
            if (marker.get("kind") != "retained-armed" or marker.get("boot") != boot
                    or marker.get("owner") != "connected" or marker.get("pending") is not True
                    or type(armed) is not int or armed <= 0):
                raise ValueError("missing retained socket Guard activation")
        workers = {}
        for _ in range(len(interfaces)):
            size = 19 if phase == "retained" else 10
            rows = guest[cursor:cursor + size]
            cursor += size
            first, last = rows[0], rows[-1]
            index, pid = first.get("interface"), first.get("pid")
            if (index not in interfaces or index in workers or type(pid) is not int or pid <= 0
                    or first.get("kind") != "worker-start" or first.get("integrity") != "medium"
                    or last.get("kind") != "worker-complete"
                    or any(row.get("phase") != phase or row.get("boot") != boot
                           or row.get("sid") != sid or row.get("pid") != pid
                           or row.get("interface") != index or type(row.get("ticks")) is not int
                           for row in rows)
                    or any(a["ticks"] > b["ticks"] for a, b in zip(rows, rows[1:]))):
                raise ValueError("invalid standard-user worker evidence")
            timings = []
            for n, (family, protocol) in enumerate(((4, "tcp"), (4, "udp"), (6, "tcp"), (6, "udp"))):
                probe, result = rows[1 + 2*n:3 + 2*n]
                nonce, port = probe.get("nonce"), probe.get("source_port")
                if (probe.get("kind") != "probe" or result.get("kind") != "result"
                        or probe.get("family") != family or probe.get("protocol") != protocol
                        or ipaddress.ip_address(probe.get("source_ip", "")) != interfaces[index][family]
                        or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                        or nonce in probes or nonce in retired_nonces or result.get("nonce") != nonce
                        or type(port) is not int or not 1 <= port <= 65535 or port in ports
                        or result.get("received") is not (phase in allowed)):
                    raise ValueError("invalid standard-user probe")
                if phase == "during-bfe" and not stopped_interval[0] <= probe["ticks"] <= result["ticks"] <= stopped_interval[1]:
                    raise ValueError("probe did not execute entirely inside stopped BFE interval")
                ports.add(port)
                probes[nonce] = (family, protocol, port, interfaces[index][family])
                results[nonce] = phase in allowed
                timings.append(probe["ticks"])
                if phase == "retained":
                    held_keys.add(probes[nonce])
            if phase == "retained":
                ready = rows[9]
                if ready.get("kind") != "retained-ready" or ready["ticks"] >= armed:
                    raise ValueError("retained sockets were not established before activation")
                for n in range(4):
                    pre = rows[1+2*n]
                    attempt, result = rows[10+2*n:12+2*n]
                    nonce = attempt.get("nonce")
                    if (attempt.get("kind") != "retained-attempt" or result.get("kind") != "result"
                            or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                            or nonce in probes or nonce in retired_nonces
                            or result.get("nonce") != nonce or result.get("received") is not False
                            or attempt["ticks"] < armed
                            or any(attempt.get(field) != pre[field] for field in ("family", "protocol", "source_port", "source_ip"))):
                        raise ValueError("invalid post-activation retained socket attempt")
                    retired_nonces.add(nonce)
            workers[index] = (pid, timings)
        if len({worker[0] for worker in workers.values()}) != len(interfaces) or any(
                max(times) - min(times) > 5_000_000
                for times in zip(*(worker[1] for worker in workers.values()))):
            raise ValueError("physical interface attempts were not concurrent")
    end = guest[-1]
    if cursor != len(guest)-1 or end.get("boot") != boot or end.get("pending") is not False or end.get("owner") != "stopped":
        raise ValueError("incomplete recovery")
    if scope and set(mac_by_ip.values()) != set(scope["macs"]):
        raise ValueError("guest link inventory does not match observed interfaces")
    if len(probes) != 8*len(phases) + (8 if scenario == "hotplug" else 0):
        raise ValueError("incomplete guard probe matrix")

    def packet_key(row):
        family, protocol, port = row.get("family"), row.get("protocol"), row.get("source_port")
        address = ipaddress.ip_address(row.get("source_ip", ""))
        if type(family) is not int or address.version != family or protocol not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid physical packet tuple")
        return family, protocol, port, address

    positive = {key for nonce, key in probes.items() if results[nonce]}
    blocked = set(probes.values()) - positive
    receipts = set()
    for row in peer[1:-1]:
        nonce = row.get("nonce")
        if (row.get("kind") != "receipt" or nonce not in probes or not results[nonce]
                or nonce in receipts or packet_key(row) != probes[nonce]):
            raise ValueError("unexpected physical application receipt")
        receipts.add(nonce)
    if receipts != {nonce for nonce, wanted in results.items() if wanted}:
        raise ValueError("missing physical application controls")
    observed, syns = set(), set()
    held_bytes, held_syns = collections.Counter(), collections.Counter()
    for row in capture[1:-1]:
        if row.get("kind") != "packet" or type(row.get("syn")) is not bool:
            raise ValueError("invalid guard packet record")
        key = packet_key(row)
        if scope and (row.get("source_mac") != mac_by_ip.get(key[3])
                      or row.get("destination_port") != start["port"]
                      or ipaddress.ip_address(row.get("destination", "")) !=
                         ipaddress.ip_address(start[f"peer{key[0]}"])):
            raise ValueError("physical link packet does not match exact guest path and destination")
        if key in blocked:
            raise ValueError("blocked standard-user physical packet reached peer")
        if key not in positive or (key[1] == "udp" and row["syn"]):
            raise ValueError("unattributed physical packet reached peer")
        if key in held_keys:
            size = row.get("payload_bytes")
            if type(size) is not int or size < 0:
                raise ValueError("missing retained socket payload length")
            held_bytes[key] += size
            held_syns[key] += int(row["syn"])
        observed.add(key)
        if row["syn"]:
            syns.add(key)
    if observed != positive or syns != {key for key in positive if key[1] == "tcp"}:
        raise ValueError("missing independent physical packet controls")
    # Each retained tuple was allowed exactly one initial 16-byte request.
    # Even a partial post-activation payload (no complete echo) invalidates
    # the test. Retransmitted payload is conservatively a failure too.
    if any(held_bytes[key] != 16 or held_syns[key] != int(key[1] == "tcp") for key in held_keys):
        raise ValueError("unexpected retained socket packet payload or reconnect")
    return len(probes) + len(retired_nonces)


def verify_host_guard(host, guest, guest_bytes, peer, capture, sha256):
    """Combine the out-of-band Hyper-V run with independent mirrored packets.

    A changed boot identity plus a continuous link capture is not proof of
    an attempted socket operation before BFE. Report no such conclusion.
    """
    count = verify_guard(guest, peer, capture, sha256, require_link_scope=True)
    if not host or host[0].get("kind") != "start":
        raise ValueError("missing Hyper-V host evidence")
    start = host[0]
    scenario = guest[0].get("scenario", "reboot")
    run = start.get("run", "")
    if (scenario not in ("reboot", "hotplug", "bfe", "sleep", "network", "retained")
            or start.get("scenario") != scenario or start.get("sha256") != sha256
            or not re.fullmatch(r"[0-9a-f]{32}", run)
            or any(row.get("run") != run for row in host)
            or sorted(start.get("macs", [])) != capture[0]["macs"]
            or any(not re.fullmatch(r"[0-9a-fA-F-]{36}",start.get(key,""))
                   for key in ("vm","observer","switch"))
            or start["vm"]==start["observer"]):
        raise ValueError("mixed host topology or image evidence")
    expected = ["start","script","script","script"]
    if scenario=="reboot":
        expected.extend(("reboot-request","reboot-observed"))
    elif scenario=="hotplug":
        expected.append("hotplug")
    expected.extend(("guest-complete","host-complete"))
    if [row.get("kind") for row in host]!=expected:
        raise ValueError("missing or reordered host stage")
    scripts=host[1:4]
    if ([row.get("name") for row in scripts] !=
            ["test-guard-vm.ps1","guard-probe.ps1","guard-system-dns.ps1"]
            or any(not re.fullmatch(r"[0-9a-f]{64}",row.get("sha256","")) for row in scripts)
            or scripts[1]["sha256"] != guest[0]["worker_sha256"]):
        raise ValueError("wrong pinned guest worker")
    if scenario=="reboot":
        boundary=next(row for row in guest if row["kind"]=="post-boot")
        if (host[4].get("boot")!=guest[0]["boot"] or host[5].get("before")!=guest[0]["boot"]
                or host[5].get("after")!=boundary["boot"]):
            raise ValueError("host and guest reboot identity disagree")
    elif scenario=="hotplug":
        event=next(row for row in guest if row["kind"]=="transition")
        if (host[4].get("guest_run")!=guest[0]["run"] or host[4].get("mac")!=event["mac"]
                or host[4].get("switch")!=start["switch"] or not host[4].get("adapter")):
            raise ValueError("host and guest hotplug identity disagree")
    result, end=host[-2:]
    if (result.get("guest_run")!=guest[0]["run"] or
            result.get("guest_sha256")!=hashlib.sha256(guest_bytes).hexdigest()
            or end.get("guest_completed") is not True
            or end.get("added_nic_removed") is not (scenario=="hotplug")
            or end.get("packet_verification") is not False):
        raise ValueError("incomplete or modified guest evidence")
    return count


def verify_system_dns(guest, observations, doh, sha256):
    """Native system resolver, two independently observed physical DNS peers.

    Every allowed physical query has an independently received DNS frame and
    packet byte count. No physical query for the connected name is allowed,
    even if the Windows resolver also obtained a valid virtual answer.
    """
    if (len(guest) != 23 or guest[0].get("kind") != "start"
            or guest[-1].get("kind") != "complete"
            or not re.fullmatch(r"[0-9a-f]{64}", sha256)):
        raise ValueError("incomplete system DNS guest evidence")
    start = guest[0]
    run, sid, boot, domain = (start[key] for key in ("run", "sid", "boot", "domain"))
    if (start.get("scenario") != "dns" or start.get("sha256") != sha256
            or not re.fullmatch(r"[0-9a-f]{32}", run)
            or not re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", sid)
            or not re.fullmatch(r"[0-9a-f]{64}", start["worker_sha256"])
            or not re.fullmatch(r"[0-9]{17,19}", boot)
            or len(domain) > 225 or "." not in domain
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in domain.split("."))
            or any(row.get("run") != run or row.get("boot") != boot for row in guest)
            or guest[-1].get("owner") != "stopped" or guest[-1].get("pending") is not False):
        raise ValueError("invalid system DNS guest identity or recovery")
    if len(start["interfaces"]) != 2 or len(start["peers"]) != 2 or len(observations) != 2:
        raise ValueError("two physical DNS paths required")
    sources, destinations = [], []
    for interface, peer in zip(start["interfaces"], start["peers"]):
        sources.append({4: ipaddress.IPv4Address(interface["source4"]),
                        6: ipaddress.IPv6Address(interface["source6"])})
        destinations.append({4: ipaddress.IPv4Address(peer["ipv4"]),
                             6: ipaddress.IPv6Address(peer["ipv6"])})
    if (len({row["index"] for row in start["interfaces"]}) != 2
            or any(len({path[f] for path in group}) != 2
                   for group in (sources, destinations) for f in (4, 6))):
        raise ValueError("physical DNS paths are not distinct")
    real = {4: ipaddress.IPv4Address(start["real4"]), 6: ipaddress.IPv6Address(start["real6"])}
    cursor = 1
    expected_physical = set()
    native_physical = set()
    for phase in ("baseline", "connected", "recovered"):
        if phase == "connected":
            marker = guest[cursor]
            cursor += 1
            if (marker.get("kind") != "dns-connected" or marker.get("owner") != "connected"
                    or marker.get("pending") is not True):
                raise ValueError("missing active Guard DNS boundary")
        cases = []
        if phase != "connected":
            for i, peer in enumerate(destinations):
                for family in (4, 6):
                    name = f"{phase}-control{i}-v{family}.{domain}"
                    cases.append((name, family, str(peer[family])))
                    expected_physical.add((i, name, 1 if family == 4 else 28, family))
            native_physical.update((f"{phase}.{domain}", kind) for kind in (1, 28))
        cases.extend((f"{phase}.{domain}", family, "") for family in (4, 6))
        rows = guest[cursor:cursor + len(cases)+2]
        cursor += len(rows)
        first, last = rows[0], rows[-1]
        pid = first.get("pid")
        if (first.get("kind") != "worker-start" or first.get("integrity") != "medium"
                or last.get("kind") != "worker-complete"
                or type(pid) is not int or pid <= 0
                or any(row.get("phase") != phase or row.get("sid") != sid or row.get("pid") != pid
                       for row in rows)):
            raise ValueError("invalid standard-user DNS worker")
        for row, (name, family, server) in zip(rows[1:-1], cases):
            if (row.get("kind") != "dns-result" or row.get("name") != name
                    or row.get("family") != family
                    or (ipaddress.ip_address(row["server"]) != ipaddress.ip_address(server)
                        if server else row.get("server") != "")):
                raise ValueError("wrong system DNS question or resolver selection")
            address = ipaddress.ip_address(row["address"])
            if phase == "connected":
                pool = ipaddress.ip_network("198.18.0.0/17" if family == 4 else "fd54:6865:6961::/64")
                slot = int(address) - int(pool.network_address) if address in pool else 0
                if address.version != family or not 1 <= slot <= 4096:
                    raise ValueError("system resolver returned a non-virtual address")
            elif address != real[family]:
                raise ValueError("physical DNS positive control answer mismatch")
    if cursor != len(guest)-1:
        raise ValueError("incomplete system DNS matrix")

    capture_ids = set()
    observed_controls, observed_native = set(), set()
    for i, (peer, packets) in enumerate(observations):
        if (not peer or peer[0].get("kind") != "ready" or peer[-1].get("kind") != "complete"
                or peer[0].get("port") != 53 or peer[0].get("domain") != domain
                or any(ipaddress.ip_address(peer[0][f"ipv{f}"]) != destinations[i][f] for f in (4, 6))):
            raise ValueError("wrong physical DNS observer")
        identity = peer[0].get("capture", "")
        if (not re.fullmatch(r"[0-9a-f]{32}", identity) or identity in capture_ids
                or len(packets) < 2 or packets[0] != {"kind": "ready", "capture": identity, "port": 53}
                or packets[-1].get("kind") != "complete" or packets[-1].get("capture") != identity
                or type(packets[-1].get("drops")) is not int or packets[-1]["drops"] != 0
                or type(packets[-1].get("packets")) is not int or type(packets[-1].get("received")) is not int
                or packets[-1]["packets"] != packets[-1]["received"]
                or packets[-1]["packets"] < len(packets)-2):
            raise ValueError("incomplete physical DNS packet evidence")
        capture_ids.add(identity)

        def key(row):
            family, protocol, port = (row.get(k) for k in ("family", "protocol", "source_port"))
            if (type(family) is not int or family not in (4, 6) or protocol not in ("tcp", "udp")
                    or type(port) is not int or not 1 <= port <= 65535
                    or ipaddress.ip_address(row.get("source_ip", "")) != sources[i][family]):
                raise ValueError("wrong physical DNS path or tuple")
            return family, protocol, port

        expected_bytes, expected_datagrams = collections.Counter(), collections.Counter()
        for row in peer[1:-1]:
            if row.get("kind") != "system-dns":
                raise ValueError("unexpected physical DNS receipt")
            tuple_key = key(row)
            name, kind = row.get("name"), row.get("qtype")
            control = (i, name, kind, tuple_key[0])
            native = (name, kind)
            if control in expected_physical:
                observed_controls.add(control)
            elif native in native_physical:
                observed_native.add(native)
            else:
                raise ValueError("unapproved physical DNS question reached resolver")
            count = row.get("query_bytes")
            if type(count) is not int or not 12 <= count <= 4098:
                raise ValueError("invalid physical DNS receipt length")
            expected_bytes[tuple_key] += count
            if tuple_key[1] == "udp":
                expected_datagrams[tuple_key] += 1
        actual_bytes, actual_datagrams, syns = (collections.Counter() for _ in range(3))
        for row in packets[1:-1]:
            if row.get("kind") != "packet" or type(row.get("syn")) is not bool:
                raise ValueError("invalid physical DNS packet")
            tuple_key = key(row)
            if tuple_key not in expected_bytes:
                raise ValueError("unattributed physical DNS packet, including SYN without receipt")
            count = row.get("payload_bytes")
            if type(count) is not int or not 0 <= count <= 65535:
                raise ValueError("invalid captured DNS payload length")
            actual_bytes[tuple_key] += count
            if tuple_key[1] == "udp":
                if row["syn"]:
                    raise ValueError("invalid DNS UDP SYN")
                actual_datagrams[tuple_key] += 1
            else:
                syns[tuple_key] += int(row["syn"])
        if (actual_bytes != expected_bytes or actual_datagrams != expected_datagrams
                or syns != collections.Counter({k: 1 for k in expected_bytes if k[1] == "tcp"})):
            raise ValueError("extra, missing or retransmitted physical DNS payload/packet")
    if observed_controls != expected_physical or observed_native != native_physical:
        raise ValueError("missing independent physical DNS positive controls")
    if (len(doh) < 4 or doh[0].get("kind") != "ready" or doh[-1].get("kind") != "complete"
            or doh[0].get("resolver") != start["resolver"]
            or doh[0].get("domain") != f"connected.{domain}"
            or ipaddress.ip_address(doh[0].get("answer4") or "") != real[4]
            or ipaddress.ip_address(doh[0].get("answer6") or "") != real[6]):
        raise ValueError("missing or mixed protected DoH evidence")
    kinds = collections.Counter()
    for row in doh[1:-1]:
        if row.get("kind") != "query" or row.get("qtype") not in (1, 28):
            raise ValueError("unexpected protected DoH query")
        kinds[row["qtype"]] += 1
    if not kinds[1] or not kinds[28] or doh[-1].get("a") != kinds[1] or doh[-1].get("aaaa") != kinds[28]:
        raise ValueError("incomplete independent DoH A/AAAA controls")
    return 14


def verify_host_system_dns(host, guest, guest_bytes, observations, doh, sha256):
    """Bind the host transfer to the exact native DNS evidence.

    The two physical DNS captures and protected DoH still supply the network
    oracle. Unlike strict echo link mode, this does not establish arbitrary
    mirrored-link egress isolation.
    """
    count = verify_system_dns(guest, observations, doh, sha256)
    if [row.get("kind") for row in host] != [
            "start", "script", "script", "script", "guest-complete", "host-complete"]:
        raise ValueError("missing or reordered DNS host stage")
    start = host[0]
    run = start.get("run", "")
    macs = sorted(row.get("mac", "") for row in guest[0]["interfaces"])
    if (start.get("scenario") != "dns" or start.get("sha256") != sha256
            or not re.fullmatch(r"[0-9a-f]{32}", run)
            or any(row.get("run") != run for row in host)
            or len(set(macs)) != 2 or any(not re.fullmatch(r"[0-9A-F]{12}", mac) for mac in macs)
            or sorted(start.get("macs", [])) != macs
            or any(not re.fullmatch(r"[0-9a-fA-F-]{36}", start.get(key, ""))
                   for key in ("vm", "observer", "switch"))
            or start["vm"] == start["observer"]):
        raise ValueError("mixed DNS host topology or image evidence")
    scripts = host[1:4]
    if ([row.get("name") for row in scripts] !=
            ["test-guard-vm.ps1", "guard-probe.ps1", "guard-system-dns.ps1"]
            or any(not re.fullmatch(r"[0-9a-f]{64}", row.get("sha256", "")) for row in scripts)
            or scripts[2]["sha256"] != guest[0]["worker_sha256"]):
        raise ValueError("wrong pinned DNS worker")
    result, end = host[-2:]
    if (result.get("guest_run") != guest[0]["run"]
            or result.get("guest_sha256") != hashlib.sha256(guest_bytes).hexdigest()
            or end.get("guest_completed") is not True
            or end.get("added_nic_removed") is not False
            or end.get("packet_verification") is not False):
        raise ValueError("incomplete or modified DNS guest evidence")
    return count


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
    listen.add_argument("--strict-guest-mac", action="append", help="inventory of isolated mirrored guest NIC MACs")
    listen.add_argument("--system-dns-domain", help="isolated Windows DNS client test domain")
    listen.add_argument("--answer4")
    listen.add_argument("--answer6")
    check = sub.add_parser("verify")
    check.add_argument("--guest", type=Path, required=True)
    check.add_argument("--peer", type=Path, required=True)
    check.add_argument("--packets", type=Path, help="require independent TCP/UDP packet evidence")
    payload = sub.add_parser("verify-payload-lifecycle", help="require both native guest payload matrices and DoH; no packet claim")
    for kind in ("echo", "dns"):
        for source in ("guest", "peer"):
            payload.add_argument(f"--{kind}-{source}", type=Path, required=True)
    payload.add_argument("--doh", type=Path, required=True)
    payload.add_argument("--standalone-guest", type=Path,
                         help="also verify separate positive standalone proxy receipts")
    payload.add_argument("--sha256", required=True)
    both = sub.add_parser("verify-lifecycle", help="require both echo and DNS packet matrices")
    for kind in ("echo", "dns"):
        for source in ("guest", "peer", "packets"):
            both.add_argument(f"--{kind}-{source}", type=Path, required=True)
    both.add_argument("--sha256", required=True)
    guard = sub.add_parser("verify-guard", help="require dual-interface reboot/transition packet evidence")
    for key in ("guest", "peer", "packets"):
        guard.add_argument("--" + key, type=Path, required=True)
    guard.add_argument("--sha256", required=True)
    guard.add_argument("--require-link-scope", action="store_true")
    host = sub.add_parser("verify-host-guard", help="bind Hyper-V host, guest and mirrored link evidence")
    for key in ("host", "guest", "peer", "packets"):
        host.add_argument("--"+key,type=Path,required=True)
    host.add_argument("--sha256",required=True)
    system = sub.add_parser("verify-system-dns", help="require both physical DNS packet logs and protected DoH")
    system.add_argument("--guest", type=Path, required=True)
    system.add_argument("--host", type=Path, help="bind Hyper-V host evidence to exact guest log")
    system.add_argument("--doh", type=Path, required=True)
    system.add_argument("--sha256", required=True)
    for i in range(2):
        for source in ("peer", "packets"):
            system.add_argument(f"--{source}{i}", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "verify-host-guard":
        guest = load(args.guest)
        count = verify_host_guard(load(args.host),guest,args.guest.read_bytes(),load(args.peer),load(args.packets),args.sha256)
        print(f"OWNER_HYPERV_GUARD_LINK_MATRIX_OK: {count} probes; pre-BFE attempts not established")
    elif args.command == "verify-system-dns":
        guest = load(args.guest)
        observations = [(load(args.peer0), load(args.packets0)), (load(args.peer1), load(args.packets1))]
        doh = load(args.doh)
        if args.host:
            count = verify_host_system_dns(load(args.host), guest, args.guest.read_bytes(),
                                           observations, doh, args.sha256)
            print(f"OWNER_HYPERV_SYSTEM_DNS_MATRIX_OK: {count} queries")
        else:
            count = verify_system_dns(guest, observations, doh, args.sha256)
            print(f"OWNER_SYSTEM_DNS_MATRIX_OK: {count} queries")
    elif args.command == "verify-guard":
        count = verify_guard(load(args.guest), load(args.peer), load(args.packets), args.sha256,
                             require_link_scope=args.require_link_scope)
        print(f"OWNER_STANDARD_USER_GUARD_PACKET_MATRIX_OK: {count} probes")
    elif args.command == "verify-payload-lifecycle":
        count = verify_payload_lifecycle(load(args.echo_guest), load(args.echo_peer),
                                         load(args.dns_guest), load(args.dns_peer),
                                         load(args.doh), args.sha256,
                                         load(args.standalone_guest) if args.standalone_guest else None)
        print(f"OWNER_ECHO_DNS_PAYLOAD_MATRIX_OK: {count} probes; no packet-level claim")
        if args.standalone_guest:
            print("STANDALONE_PROXY_PAYLOAD_MATRIX_OK: 6 Pass probes; no strategy or packet-level claim")
    elif args.command == "verify-lifecycle":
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
        if args.strict_guest_mac and (not args.capture_interface or not args.stop_file or args.port < 1024
                or len(args.strict_guest_mac) not in (2, 3) or len(set(args.strict_guest_mac)) != len(args.strict_guest_mac)
                or any(not re.fullmatch(r"[0-9A-F]{12}", mac) for mac in args.strict_guest_mac)):
            parser.error("strict link mode requires two/three distinct MACs, capture, explicit stop and echo port")
        if args.system_dns_domain:
            if args.port != 53 or not args.answer4 or not args.answer6 or not args.capture_interface:
                parser.error("system DNS requires port 53, both fixed answers and packet capture")
        elif args.answer4 or args.answer6:
            parser.error("fixed answers require system DNS mode")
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
