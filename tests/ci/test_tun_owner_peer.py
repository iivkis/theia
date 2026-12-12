"""The independent TUN peer oracle must reject incomplete or false-green evidence."""
import base64
import copy
import importlib.util
import ipaddress
import struct
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "drivers/windows/wintun/owner-peer.py"
SPEC = importlib.util.spec_from_file_location("owner_peer", SOURCE)
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)

DOH_SOURCE = SOURCE.with_name("owner-doh.py")
DOH_SPEC = importlib.util.spec_from_file_location("owner_doh", DOH_SOURCE)
DOH = importlib.util.module_from_spec(DOH_SPEC)
DOH_SPEC.loader.exec_module(DOH)


def fixture():
    run = "a" * 32
    guest = [{"kind": "start", "run": run, "sha256": "b" * 64}]
    peer = [{"kind": "ready", "port": 49003}]
    index = 0
    for phase, physical, expected in (
        ("baseline", True, True),
        ("connected", False, True),
        ("physical-blocked", True, False),
        ("disconnected", True, True),
        ("reconnected", False, True),
        ("killed", True, False),
        ("recovered", True, True),
    ):
        for family in (4, 6):
            for protocol in ("tcp", "udp"):
                index += 1
                nonce = f"{index:032x}"
                guest.append(dict(kind="probe", run=run, phase=phase, family=family,
                                  protocol=protocol, physical=physical, expected=expected, nonce=nonce))
                guest.append(dict(kind="result", run=run, nonce=nonce, received=expected))
                if expected:
                    peer.append(dict(kind="receipt", family=family, protocol=protocol, nonce=nonce))
    guest.append(dict(kind="complete", run=run))
    peer.append(dict(kind="complete"))
    return guest, peer


def packet_fixture():
    guest, peer = fixture()
    identity = "c" * 32
    peer[0]["capture"] = identity
    packets = [{"kind": "ready", "capture": identity, "port": peer[0]["port"]}]
    receipts = {row["nonce"]: row for row in peer if row["kind"] == "receipt"}
    for index, probe in enumerate(row for row in guest if row["kind"] == "probe"):
        probe["source_port"] = 26000 + index
        if probe["expected"]:
            port = probe["source_port"] if probe["physical"] else 50000 + index
            receipts[probe["nonce"]]["source_port"] = port
            packets.append(dict(kind="packet", family=probe["family"], protocol=probe["protocol"],
                                source_port=port, syn=probe["protocol"] == "tcp"))
    packets.append(dict(kind="complete", capture=identity, packets=len(packets) - 1,
                        received=len(packets) - 1, drops=0))
    return guest, peer, packets


def dns_fixture():
    guest, peer, packets = packet_fixture()
    peer[0]["port"] = packets[0]["port"] = 53
    identity = "d" * 32
    peer[0]["capture"] = packets[0]["capture"] = packets[-1]["capture"] = identity
    local = set()
    for row in guest:
        if row["kind"] == "probe":
            row["source_port"] += 100
            if not row["physical"]:
                local.add(row["nonce"])
    for row in guest:
        if row["kind"] == "result" and row["nonce"] in local:
            probe = next(x for x in guest if x["kind"] == "probe" and x["nonce"] == row["nonce"])
            row["alias"] = "198.18.0.1" if probe["family"] == 4 else "fd54:6865:6961::1"
    keep = set()
    for row in peer:
        if row["kind"] == "receipt" and row["nonce"] not in local:
            keep.add((row["family"], row["protocol"], row["source_port"]))
            row["source_port"] += 100
    peer = [row for row in peer if row["kind"] != "receipt" or row["nonce"] not in local]
    packets = [row for row in packets if row["kind"] != "packet"
               or (row["family"], row["protocol"], row["source_port"]) in keep]
    for row in packets:
        if row["kind"] == "packet":
            row["source_port"] += 100
    packets[-1]["packets"] = packets[-1]["received"] = len(packets) - 2
    for row in guest + peer:
        if "nonce" in row:
            row["nonce"] = "f" + row["nonce"][1:]
    return guest, peer, packets


def ethernet_ip(family, protocol, source, destination, port, syn=False, fragment=False):
    transport = bytearray(20 if protocol == 6 else 8)
    struct.pack_into("!HH", transport, 26000, port)
    if protocol == 6:
        transport[12:14] = bytes([0x50, 2 if syn else 16])
    else:
        struct.pack_into("!H", transport, 4, len(transport))
    if family == 4:
        ip = bytearray(20)
        ip[0], ip[9] = 0x45, protocol
        struct.pack_into("!H", ip, 2, len(ip) + len(transport))
        if fragment:
            struct.pack_into("!H", ip, 6, 0x2000)
        ip[12:16], ip[16:20] = source.packed, destination.packed
        ethertype = 0x0800
    else:
        ip = bytearray(40)
        ip[0], ip[6] = 0x60, 44 if fragment else protocol
        extension = bytes([protocol, 0, 0, 1, 0, 0, 0, 1]) if fragment else b""
        struct.pack_into("!H", ip, 4, len(extension) + len(transport))
        ip[8:24], ip[24:40] = source.packed, destination.packed
        ip.extend(extension)
        ethertype = 0x86DD
    return bytes(12) + ethertype.to_bytes(2, "big") + ip + transport


class OwnerPeerTests(unittest.TestCase):
    def test_exact_matrix_passes(self):
        self.assertEqual(PEER.verify(*fixture()), 28)

    def test_blocked_payload_is_failure_even_if_guest_reported_timeout(self):
        guest, peer = fixture()
        blocked = next(x for x in guest if x.get("expected") is False)
        peer.insert(-1, dict(kind="receipt", family=blocked["family"],
                             protocol=blocked["protocol"], nonce=blocked["nonce"]))
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)

    def test_missing_peer_and_guest_evidence_fails(self):
        guest, peer = fixture()
        for bad_guest, bad_peer in (
            (guest[:-1], peer),
            (guest, peer[:-1]),
            (guest[:1] + guest[3:], peer),
            (guest, peer[:1] + peer[2:]),
            (guest, peer[:2] + [peer[1]] + peer[2:]),
        ):
            with self.subTest(lengths=(len(bad_guest), len(bad_peer))):
                with self.assertRaises(ValueError):
                    PEER.verify(bad_guest, bad_peer)

    def test_wrong_protocol_and_false_success_fail(self):
        guest, peer = fixture()
        wrong = copy.deepcopy(peer)
        wrong[1]["protocol"] = "udp"
        with self.assertRaises(ValueError):
            PEER.verify(guest, wrong)
        guest[2]["received"] = False
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)

    def test_mixed_run_and_duplicate_probe_fail(self):
        guest, peer = fixture()
        bad = copy.deepcopy(guest)
        bad[1]["run"] = "c" * 32
        with self.assertRaises(ValueError):
            PEER.verify(bad, peer)
        guest.insert(2, copy.deepcopy(guest[1]))
        with self.assertRaises(ValueError):
            PEER.verify(guest, peer)


    def test_packet_matrix_requires_independent_positive_controls(self):
        guest, peer, packets = packet_fixture()
        self.assertEqual(PEER.verify_packets(guest, peer, packets), 28)
        for mutate in ("missing", "no_syn", "drops", "undrained", "mixed", "unknown_tuple"):
            bad = copy.deepcopy(packets)
            if mutate == "missing":
                del bad[1]
            elif mutate == "no_syn":
                bad[1]["syn"] = False
            elif mutate == "drops":
                bad[-1]["drops"] = 1
            elif mutate == "undrained":
                bad[-1]["packets"] += 1
            elif mutate == "mixed":
                bad[0]["capture"] = "d" * 32
            else:
                bad[1]["source_port"] = 32000
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                PEER.verify_packets(guest, peer, bad)

    def test_blocked_syn_and_udp_leak_fail_without_payload_receipt(self):
        guest, peer, packets = packet_fixture()
        for blocked in (row for row in guest if row.get("expected") is False):
            with self.subTest(phase=blocked["phase"], family=blocked["family"],
                              protocol=blocked["protocol"]):
                bad = copy.deepcopy(packets)
                bad.insert(-1, dict(kind="packet", family=blocked["family"],
                                    protocol=blocked["protocol"], source_port=blocked["source_port"],
                                    syn=blocked["protocol"] == "tcp"))
                bad[-1]["packets"] += 1
                bad[-1]["received"] += 1
                with self.assertRaisesRegex(ValueError, "blocked physical probe"):
                    PEER.verify_packets(guest, peer, bad)

    def test_packet_tuple_dual_stack_and_fragment_refusal(self):
        destinations = {4: ipaddress.ip_address("192.0.2.2"),
                        6: ipaddress.ip_address("2001:db8::2")}
        sources = {4: ipaddress.ip_address("192.0.2.1"),
                   6: ipaddress.ip_address("2001:db8::1")}
        packed = {key: value.packed for key, value in destinations.items()}
        for family in (4, 6):
            for protocol, name in ((6, "tcp"), (17, "udp")):
                with self.subTest(family=family, protocol=protocol):
                    frame = ethernet_ip(family, protocol, sources[family],
                                        destinations[family], 49003, syn=protocol == 6)
                    self.assertEqual(PEER.packet_tuple(frame, packed, 49003),
                                     (family, name, 26000, protocol == 6))
                    self.assertIsNone(PEER.packet_tuple(frame, packed, 49004))
                    fragmented = ethernet_ip(family, protocol, sources[family],
                                             destinations[family], 49003, fragment=True)
                    with self.assertRaises(ValueError):
                        PEER.packet_tuple(fragmented, packed, 49003)


    def test_dns_peer_exact_question_and_response(self):
        nonce = "1" * 32
        for family, kind in ((4, 1), (6, 28)):
            query = (bytes.fromhex("123401000001000000000000") + b"\x20" + nonce.encode()
                     + b"\x07fixture\x07invalid\x00" + struct.pack("!HH", kind, 1))
            self.assertEqual(PEER.dns_reply(query, family),
                             (nonce, bytes.fromhex("123481830001000000000000") + query[12:]))
            for invalid in (query[:-1], query + b"\0", query[:2] + b"\x80" + query[3:]):
                with self.assertRaises(ValueError):
                    PEER.dns_reply(invalid, family)
            with self.assertRaises(ValueError):
                PEER.dns_reply(query, 6 if family == 4 else 4)

    def test_dns_requires_stable_alias_and_no_physical_packets(self):
        guest, peer, packets = dns_fixture()
        self.assertEqual(PEER.verify_packets(guest, peer, packets), 28)
        local = next(row for row in guest if row["kind"] == "probe" and not row["physical"])
        for alias in ("192.0.2.1", "198.18.0.2", "198.18.127.2", None):
            bad = copy.deepcopy(guest)
            next(row for row in bad if row["kind"] == "result" and row["nonce"] == local["nonce"])["alias"] = alias
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                PEER.verify_packets(bad, peer, packets)
        for probe in (row for row in guest if row["kind"] == "probe"
                      and (not row["physical"] or not row["expected"])):
            bad = copy.deepcopy(packets)
            bad.insert(-1, dict(kind="packet", family=probe["family"], protocol=probe["protocol"],
                                source_port=probe["source_port"], syn=probe["protocol"] == "tcp"))
            bad[-1]["packets"] += 1
            bad[-1]["received"] += 1
            with self.subTest(phase=probe["phase"]), self.assertRaises(ValueError):
                PEER.verify_packets(guest, peer, bad)

    def test_combined_matrix_requires_same_image_and_run(self):
        echo = packet_fixture()
        dns = dns_fixture()
        self.assertEqual(PEER.verify_lifecycle(*echo, *dns, "b" * 64), 56)
        with self.assertRaises(ValueError):
            PEER.verify_lifecycle(*echo, *dns, "c" * 64)
        mixed = copy.deepcopy(dns)
        for row in mixed[0]:
            row["run"] = "e" * 32
        with self.assertRaises(ValueError):
            PEER.verify_lifecycle(*echo, *mixed, "b" * 64)


    def test_independent_doh_wire_and_request_scope(self):
        domain = "target.fixture.example"
        resolver = "resolver.fixture.example"
        addresses = {1: ipaddress.IPv4Address("192.0.2.2"),
                     28: ipaddress.IPv6Address("2001:db8::2")}
        for kind in (1, 28):
            question = (bytes.fromhex("000001000001000000000000")
                        + b"\x06target\x07fixture\x07example\x00" + struct.pack("!HH", kind, 1))
            self.assertEqual(DOH.question(domain, kind), question)
            path = b"/dns-query?dns=" + base64.urlsafe_b64encode(question).rstrip(b"=")
            headers = [(b":method", b"GET"), (b":scheme", b"https"),
                       (b":authority", resolver.encode()), (b":path", path),
                       (b"accept", b"application/dns-message")]
            actual_kind, response = DOH.reply(headers, resolver, domain, addresses)
            self.assertEqual(actual_kind, kind)
            self.assertEqual(response, bytes.fromhex("000081800001000100000000") + question[12:]
                             + b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(addresses[kind].packed))
                             + addresses[kind].packed)
            for invalid in (headers + [headers[0]], headers[:-1],
                            [(key, b"/dns-query?dns=AAAA" if key == b":path" else value)
                             for key, value in headers]):
                with self.assertRaises(ValueError):
                    DOH.reply(invalid, resolver, domain, addresses)
            with self.assertRaises(ValueError):
                DOH.reply(headers, resolver, "other.fixture.example", addresses)


if __name__ == "__main__":
    unittest.main()
