"""The independent TUN peer oracle must reject incomplete or false-green evidence."""
import asyncio
import base64
import copy
import hashlib
import importlib.util
import ipaddress
import json
import struct
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "drivers/windows/wintun/owner-peer.py"
SPEC = importlib.util.spec_from_file_location("owner_peer", SOURCE)
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)

DOH_SOURCE = SOURCE.with_name("owner-doh.py")
DOH_SPEC = importlib.util.spec_from_file_location("owner_doh", DOH_SOURCE)
DOH = importlib.util.module_from_spec(DOH_SPEC)
DOH_SPEC.loader.exec_module(DOH)
NATIVE_SOURCE = SOURCE.with_name("native-ingress-strategy.py")
NATIVE_SPEC = importlib.util.spec_from_file_location("native_ingress", NATIVE_SOURCE)
NATIVE = importlib.util.module_from_spec(NATIVE_SPEC)
NATIVE_SPEC.loader.exec_module(NATIVE)
GUEST_SPEC = importlib.util.spec_from_file_location("native_guest", SOURCE.with_name("native-strategy-guest.py"))
GUEST = importlib.util.module_from_spec(GUEST_SPEC)
GUEST_SPEC.loader.exec_module(GUEST)
PKTMON_SPEC = importlib.util.spec_from_file_location("pktmon_qualification", SOURCE.with_name("pktmon-qualification.py"))
PKTMON = importlib.util.module_from_spec(PKTMON_SPEC)
PKTMON_SPEC.loader.exec_module(PKTMON)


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


class DohShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def test_close_is_bounded_even_without_tls_close_notify(self):
        class Writer:
            def __init__(self):
                self.closed = False
                self.aborted = False
                self.transport = self
            def close(self):
                self.closed = True
            def abort(self):
                self.aborted = True
            async def wait_closed(self):
                await asyncio.Future()
        writer = Writer()
        await DOH.close_writer(writer, timeout=.01)
        self.assertTrue(writer.closed)
        self.assertTrue(writer.aborted)

    async def test_normal_close_does_not_abort_transport(self):
        class Writer:
            def __init__(self):
                self.closed = False
                self.transport = self
            def close(self):
                self.closed = True
            def abort(self):
                raise AssertionError("normal shutdown aborted")
            async def wait_closed(self):
                return
        writer = Writer()
        await DOH.close_writer(writer)
        self.assertTrue(writer.closed)


class PayloadLifecycleTests(unittest.TestCase):
    def test_standalone_payload_requires_independent_dual_stack_receipts_and_release(self):
        echo, peer, _ = packet_fixture()
        dns, dns_peer, _ = dns_fixture()
        run = echo[0]["run"]
        peer[0].update(ipv4="11.77.1.2", ipv6="2001:4860:77:2::2")
        doh = [
            {"kind": "ready", "resolver": "resolver.theia-fixture.com",
             "domain": "origin.theia-fixture.com", "bind": "11.77.1.2",
             "answer4": "11.77.1.2", "answer6": "2001:4860:77:2::2"},
            {"kind": "query", "qtype": 1}, {"kind": "query", "qtype": 28},
            {"kind": "complete", "a": 1, "aaaa": 1},
        ]
        standalone = [dict(kind="start", run=run, sha256="b"*64,
                           instance="c"*64, policy_sha256="d"*64)]
        for family in (4, 6):
            for mode in ("http", "socks-tcp", "socks-udp"):
                nonce = f"{10000+len(standalone):032x}"
                standalone += [dict(kind="probe", run=run, family=family, mode=mode, nonce=nonce),
                               dict(kind="result", run=run, nonce=nonce, received=True)]
                peer.insert(-1, dict(kind="receipt", family=family, nonce=nonce,
                                    protocol="udp" if mode == "socks-udp" else "tcp",
                                    source_ip="11.77.0.10" if family == 4 else "2001:4860:77:1::10",
                                    source_port=35000+len(standalone)))
        standalone.append(dict(kind="complete", run=run, owner_released=True, instance="c"*64))
        self.assertEqual(PEER.verify_payload_lifecycle(echo, peer, dns, dns_peer, doh, "b"*64, standalone), 56)
        for mutation in ("wrong-image", "wrong-run", "stale-owner", "no-release", "no-receipt",
                         "duplicate-receipt", "wrong-source", "wrong-protocol", "wrong-result",
                         "missing-probe", "reused-nonce", "extra-receipt"):
            a, p = copy.deepcopy(standalone), copy.deepcopy(peer)
            if mutation == "wrong-image":
                a[0]["sha256"] = "a"*64
            elif mutation == "wrong-run":
                a[1]["run"] = "e"*32
            elif mutation == "stale-owner":
                a[-1]["instance"] = "e"*64
            elif mutation == "no-release":
                a[-1]["owner_released"] = False
            elif mutation == "no-receipt":
                p.pop(-2)
            elif mutation == "duplicate-receipt":
                p.insert(-1, dict(p[-2]))
            elif mutation == "wrong-source":
                p[-2]["source_ip"] = "::1"
            elif mutation == "wrong-protocol":
                p[-2]["protocol"] = "tcp"
            elif mutation == "wrong-result":
                a[2]["received"] = False
            elif mutation == "missing-probe":
                del a[1:3]
            elif mutation == "reused-nonce":
                a[1]["nonce"] = a[2]["nonce"] = next(row["nonce"] for row in echo if row["kind"] == "probe")
            else:
                p.insert(-1, dict(p[-2], nonce="f"*32))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_payload_lifecycle(echo, p, dns, dns_peer, doh, "b"*64, a)

    def test_native_payload_matrix_requires_same_image_and_real_doh(self):
        echo, echo_peer, _ = packet_fixture()
        dns, dns_peer, _ = dns_fixture()
        doh = [
            {"kind": "ready", "resolver": "resolver.theia-fixture.com",
             "domain": "origin.theia-fixture.com", "bind": "11.77.1.2",
             "answer4": "11.77.1.2", "answer6": "2001:4860:77:2::2"},
            {"kind": "query", "qtype": 1}, {"kind": "query", "qtype": 28},
            {"kind": "complete", "a": 1, "aaaa": 1},
        ]
        args = (echo, echo_peer, dns, dns_peer, doh, "b" * 64)
        self.assertEqual(PEER.verify_payload_lifecycle(*args), 56)
        negative = {"kind": "background_nxdomain", "qtype": 28}
        mixed = [doh[0], negative, *doh[1:]]
        self.assertEqual(PEER.verify_payload_lifecycle(echo, echo_peer, dns, dns_peer, mixed, "b" * 64), 56)
        for bad in ([doh[0], doh[1], negative, doh[-1]],
                    [doh[0], *([negative] * 255), *doh[1:]],
                    [doh[0], {"kind": "rejected", "reason": "invalid DoH query"}, *doh[1:]],
                    [doh[0], dict(negative, qtype=15), *doh[1:]]):
            with self.assertRaises(ValueError):
                PEER.verify_payload_lifecycle(echo, echo_peer, dns, dns_peer, bad, "b" * 64)
        for index, value in ((5, "a" * 64), (4, doh[:-1]), (4, [doh[0], doh[1], doh[-1]])):
            changed = list(args)
            changed[index] = value
            with self.assertRaises(ValueError):
                PEER.verify_payload_lifecycle(*changed)
        stale = copy.deepcopy(dns)
        for row in stale:
            row["run"] = "e" * 32
        with self.assertRaises(ValueError):
            PEER.verify_payload_lifecycle(echo, echo_peer, stale, dns_peer, doh, "b" * 64)
        reused = copy.deepcopy(dns)
        for row in reused:
            if row["kind"] == "probe":
                row["source_port"] -= 100
        with self.assertRaises(ValueError):
            PEER.verify_payload_lifecycle(echo, echo_peer, reused, dns_peer, doh, "b" * 64)


def guard_fixture(scenario="reboot"):
    run, sid, boot = "a"*32, "S-1-5-21-1-2-3-1001", "638000000000000000"
    next_boot = "638000000100000000"
    interfaces = [{"index": 10, "guid": "guid10", "source4": "192.0.2.10", "source6": "2001:db8::10"},
                  {"index": 11, "guid": "guid11", "source4": "192.0.2.11", "source6": "2001:db8::11"}]
    port, identity = 49003, "c"*32
    guest = [dict(kind="start", scenario=scenario, run=run, boot=boot, sid=sid, sha256="b"*64,
                  worker_sha256="d"*64, interfaces=copy.deepcopy(interfaces), port=port,
                  peer4="192.0.2.2", peer6="2001:db8::2")]
    peer = [dict(kind="ready", port=port, capture=identity, ipv4="192.0.2.2", ipv6="2001:db8::2")]
    packets = [dict(kind="ready", port=port, capture=identity)]
    n = 0
    matrices = {
        "reboot": ("baseline", "connected", "killed", "post-boot", "recovery-refused", "recovered"),
        "bfe": ("baseline", "connected", "during-bfe", "post-event", "recovered"),
        "sleep": ("baseline", "connected", "post-event", "recovered"),
        "network": ("baseline", "connected", "post-event", "recovered"),
        "hotplug": ("baseline", "connected", "post-event", "recovered"),
        "retained": ("baseline", "retained", "connected", "recovered"),
    }
    for phase in matrices[scenario]:
        if phase == "retained":
            guest.append(dict(kind="retained-armed", run=run, boot=boot, owner="connected", pending=True, ticks=1300000000))
        if phase == "during-bfe":
            guest.append(dict(kind="transition", event="bfe", run=run, boot=boot,
                              stopped_ticks=900000000, restart_ticks=1200000000, bfe="running"))
        if phase == "post-event":
            if scenario == "sleep":
                guest.append(dict(kind="transition", event="sleep", run=run, boot=boot,
                                  sleep_record=100, resume_record=101))
            elif scenario == "network":
                guest.append(dict(kind="transition", event="network", run=run, boot=boot,
                                  interface=11, guid="guid11", disabled=True, up=True))
            elif scenario == "hotplug":
                fresh = dict(index=12, guid="12345678-1234-1234-1234-123456789012",
                             source4="192.0.2.12", source6="2001:db8::12")
                guest.append(dict(kind="transition", event="hotplug", run=run, boot=boot,
                                  mac="00155D123456", initial_guids=[x["guid"] for x in interfaces], **fresh))
                interfaces.append(fresh)
            guest.append(dict(kind="post-event", run=run, boot=boot, owner="stopped", pending=True, bfe="running"))
        if phase == "post-boot":
            guest.append(dict(kind="reboot-pending", run=run, boot=boot, owner="stopped", pending=True))
            boot = next_boot
            guest.append(dict(kind="post-boot", run=run, boot=boot, owner="stopped", pending=True, bfe="running"))
        if phase == "recovery-refused":
            guest.append(dict(kind="recovery-refused", run=run, boot=boot, owner="stopped", pending=True))
        for interface in interfaces:
            index = interface["index"]
            common = dict(run=run, boot=boot, sid=sid, phase=phase, interface=index, pid=1000+index)
            ticks = 1000000000 + index
            guest.append(dict(kind="worker-start", integrity="medium", ticks=ticks, **common))
            held = []
            for family, protocol in ((4,"tcp"), (4,"udp"), (6,"tcp"), (6,"udp")):
                n += 1
                nonce = f"{n:032x}"
                source = dict(family=family, protocol=protocol, source_port=28000+n,
                              source_ip=interface[f"source{family}"])
                wanted = phase in ("baseline", "recovered", "retained")
                guest.append(dict(kind="probe", nonce=nonce, ticks=ticks, **source, **common))
                guest.append(dict(kind="result", nonce=nonce, received=wanted, ticks=ticks+1000, **common))
                ticks += 40000000
                if wanted:
                    peer.append(dict(kind="receipt", nonce=nonce, **source))
                    packets.append(dict(kind="packet", syn=protocol=="tcp", payload_bytes=16, **source))
                held.append(source)
            if phase == "retained":
                guest.append(dict(kind="retained-ready", ticks=ticks, **common))
                ticks = 1300000001 + index
                for source in held:
                    n += 1
                    nonce = f"{n:032x}"
                    guest.append(dict(kind="retained-attempt", nonce=nonce, ticks=ticks, **source, **common))
                    guest.append(dict(kind="result", nonce=nonce, received=False, ticks=ticks+1000, **common))
                    ticks += 40000000
            guest.append(dict(kind="worker-complete", ticks=ticks, **common))
    guest.append(dict(kind="complete", run=run, boot=boot, owner="stopped", pending=False))
    peer.append(dict(kind="complete"))
    packets.append(dict(kind="complete", capture=identity, packets=len(packets)-1,
                        received=len(packets)-1, drops=0))
    return guest, peer, packets


def system_dns_fixture():
    run, sid, boot = "a"*32, "S-1-5-21-1-2-3-1001", "638000000000000000"
    domain, resolver = "unique.fixture.example", "resolver.fixture.example"
    real = {4: "192.0.2.20", 6: "2001:db8::20"}
    interfaces = [{"index": 10, "source4": "192.0.2.10", "source6": "2001:db8::10"},
                  {"index": 11, "source4": "192.0.2.11", "source6": "2001:db8::11"}]
    destinations = [{"ipv4": "192.0.2.2", "ipv6": "2001:db8::2"},
                    {"ipv4": "192.0.2.3", "ipv6": "2001:db8::3"}]
    guest = [dict(kind="start", run=run, boot=boot, sid=sid, scenario="dns", sha256="b"*64,
                  worker_sha256="d"*64, interfaces=interfaces, peers=destinations,
                  domain=domain, resolver=resolver, real4=real[4], real6=real[6])]
    observations = []
    for i, peer in enumerate(destinations):
        identity = ("c" if i == 0 else "e")*32
        observations.append(([dict(kind="ready", port=53, capture=identity, domain=domain, **peer)],
                             [dict(kind="ready", port=53, capture=identity)]))
    port = 29000
    for phase in ("baseline", "connected", "recovered"):
        common = dict(run=run, boot=boot, sid=sid, phase=phase, pid=1000)
        if phase == "connected":
            guest.append(dict(kind="dns-connected", run=run, boot=boot, owner="connected", pending=True))
        guest.append(dict(kind="worker-start", integrity="medium", **common))
        cases = []
        if phase != "connected":
            for i, peer in enumerate(destinations):
                for family in (4, 6):
                    cases.append((f"{phase}-control{i}-v{family}.{domain}", family, peer[f"ipv{family}"], i))
        cases.extend((f"{phase}.{domain}", family, "", 0) for family in (4, 6))
        for name, family, server, i in cases:
            address = ("198.18.0.1" if family == 4 else "fd54:6865:6961::1") if phase == "connected" else real[family]
            guest.append(dict(kind="dns-result", name=name, family=family, server=server,
                              address=address, **common))
            if phase == "connected":
                continue
            port += 1
            protocol = "tcp" if family == 6 else "udp"
            source = dict(family=family, protocol=protocol, source_port=port,
                          source_ip=interfaces[i][f"source{family}"])
            peer, packets = observations[i]
            peer.append(dict(kind="system-dns", name=name, qtype=1 if family == 4 else 28,
                             query_bytes=60, **source))
            if protocol == "tcp":
                packets.append(dict(kind="packet", syn=True, payload_bytes=0, **source))
            packets.append(dict(kind="packet", syn=False, payload_bytes=60, **source))
        guest.append(dict(kind="worker-complete", **common))
    guest.append(dict(kind="complete", run=run, boot=boot, owner="stopped", pending=False))
    for peer, packets in observations:
        peer.append(dict(kind="complete"))
        packets.append(dict(kind="complete", capture=packets[0]["capture"], packets=len(packets)-1,
                            received=len(packets)-1, drops=0))
    doh = [dict(kind="ready", resolver=resolver, domain=f"connected.{domain}", answer4=real[4], answer6=real[6]),
           dict(kind="query", qtype=1), dict(kind="query", qtype=28),
           dict(kind="complete", a=1, aaaa=1)]
    return guest, observations, doh


def native_case(ingress="tun", strategy="tcp_header", family=4, phase="modify", index=1):
    run, capture = f"{index:032x}", f"{index+100:032x}"
    transcript = "d"*64
    name = f"{run}.fixture.example"
    app = dict(kind="application", run=run, phase=phase, ingress=ingress,
               strategy=strategy, family=family, name=name, sha256="b"*64,
               transcript=transcript, success=phase=="modify", config_sha256="e"*64,
               policy_sha256="f"*64, revision=1, instance="a"*64, resolver="resolver.fixture.example",
               resolver_bootstrap="192.0.2.53", peer_capture=capture, owner_released=True)
    source = "192.0.2.10" if family==4 else "2001:db8::10"
    address = "192.0.2.2" if family==4 else "2001:db8::2"
    peer = [dict(kind="ready", run=run, phase=phase, ingress=ingress, strategy=strategy,
                 family=family, name=name, origin=address, guest_source=source, capture=capture)]
    port = 3478 if strategy=="stun_fingerprint" else 443
    protocol = "tcp" if strategy.startswith("tcp_") else "udp"
    peer.append(dict(kind="flight", shape=strategy if phase=="modify" else "direct",
                     transcript=transcript, allowed=phase=="modify", source_port=29000))
    if phase=="modify":
        if strategy!="stun_fingerprint":
            peer.append(dict(kind="handshake", transcript=transcript))
        peer.append(dict(kind="receipt", transcript=transcript, run=run))
    peer.append(dict(kind="complete"))
    packets = [dict(kind="ready", capture=capture, port=port),
               dict(kind="packet", family=family, protocol=protocol, source_port=29000,
                    source_ip=source, syn=protocol=="tcp", payload_bytes=100),
               dict(kind="complete", capture=capture, drops=0, received=1, packets=1)]
    doh = [dict(kind="ready", domain=name, resolver="resolver.fixture.example", bind=app["resolver_bootstrap"],
                answer4=address if family==4 else None, answer6=address if family==6 else None),
           dict(kind="query", qtype=1), dict(kind="query", qtype=28),
           dict(kind="complete", a=1, aaaa=1)]
    return app, peer, packets, doh


def ethernet_ip(family, protocol, source, destination, port, syn=False, fragment=False):
    transport = bytearray(20 if protocol == 6 else 8)
    struct.pack_into("!HH", transport, 0, 26000, port)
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


class PktmonQualificationTests(unittest.TestCase):
    @staticmethod
    def trace(blocks, endian="<"):
        def block(kind, body):
            size = len(body)+12
            return struct.pack(endian+"II",kind,size)+body+struct.pack(endian+"I",size)
        header = block(0x0A0D0D0A,struct.pack(endian+"IHHq",0x1A2B3C4D,1,0,-1))
        interface = block(1,struct.pack(endian+"HHI",1,0,0))
        result = header + interface + interface
        for index, frame, original in blocks:
            body=struct.pack(endian+"IIIII",index,0,0,len(frame),original)
            result += block(6,body+frame+bytes((-len(frame))%4))
        return result

    @staticmethod
    def controls():
        guest,peer,_ = packet_fixture()
        baseline = {r["nonce"]:r for r in guest if r.get("kind")=="probe" and r["phase"]=="baseline"}
        for row in peer:
            if row.get("nonce") in baseline:
                row["source_ip"]=PKTMON.SOURCES[row["family"]]
        return guest,peer,PKTMON.baseline_controls(guest,peer)

    @staticmethod
    def frame(key,payload=b"",syn=False):
        family,protocol,port=key
        frame=bytearray(ethernet_ip(family,6 if protocol=="tcp" else 17,
                       ipaddress.ip_address(PKTMON.SOURCES[family]),
                       ipaddress.ip_address(PKTMON.DESTINATIONS[family]),PKTMON.PORT,syn=syn))
        offset=14+(20 if family==4 else 40)
        struct.pack_into("!H",frame,offset,port)
        if family==4:
            struct.pack_into("!H",frame,16,len(frame)-14+len(payload))
        else:
            struct.pack_into("!H",frame,18,len(frame)-54+len(payload))
        if protocol=="udp":
            struct.pack_into("!H",frame,offset+4,8+len(payload))
        return bytes(frame)+payload

    def test_baseline_requires_unique_independent_positive_receipts(self):
        guest,peer,controls=self.controls()
        self.assertEqual(len(controls),4)
        for field,value in (("source_port",1),("source_ip","127.0.0.1"),("protocol","udp")):
            bad=copy.deepcopy(peer)
            bad[1][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                PKTMON.baseline_controls(guest,bad)
        with self.assertRaises(ValueError):
            PKTMON.baseline_controls(guest,peer[:1]+peer[2:])
        bad=copy.deepcopy(guest)
        bad[2]["received"]=False
        with self.assertRaises(ValueError):
            PKTMON.baseline_controls(bad,peer)

    def test_bounded_capture_observes_positive_controls_but_never_qualifies(self):
        _,_,controls=self.controls()
        blocks=[]
        for key,nonce in controls.items():
            if key[1]=="tcp":
                frame=self.frame(key,syn=True)
                blocks.append((0,frame,len(frame)))
            frame=self.frame(key,nonce)
            blocks.append((0,frame,len(frame)))
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"pilot.pcapng"
            for endian in ("<",">"):
                path.write_bytes(self.trace(blocks,endian))
                observation=PKTMON.observe(path,controls)
                self.assertEqual(set(observation["positive_controls"]),{"IPv4-tcp","IPv4-udp","IPv6-tcp","IPv6-udp"})
                self.assertEqual(observation["control_interface_count"],1)
            path.write_bytes(self.trace(blocks[:-1]))
            self.assertEqual(len(PKTMON.observe(path,controls)["positive_controls"]),3)
            # Same payload observed at multiple components cannot qualify
            # an unambiguous single-interface observation.
            path.write_bytes(self.trace(blocks+[(1,blocks[-1][1],blocks[-1][2])]))
            self.assertEqual(PKTMON.observe(path,controls)["control_interface_count"],2)
            path.write_bytes(self.trace([(0,blocks[0][1],blocks[0][2]+1)]))
            with self.assertRaises(ValueError):
                PKTMON.observe(path,controls)
            path.write_bytes(self.trace(blocks)[:-1])
            with self.assertRaises(ValueError):
                PKTMON.observe(path,controls)
        self.assertIs(PKTMON.base_report()["qualified"],False)
        self.assertIs(PKTMON.base_report()["loss_accounting_verified"],False)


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
            self.assertEqual(
                DOH.reply(headers, resolver, "other.fixture.example", addresses,
                          allow_background=True),
                (kind, bytes.fromhex("000081830001000000000000") + question[12:]))
            self.assertEqual(DOH.reply(headers, resolver, domain, addresses,
                                       allow_background=True), (kind, response))
            no_data = dict(addresses)
            no_data[kind] = None
            self.assertEqual(
                DOH.reply(headers, resolver, domain, no_data, allow_background=True),
                (kind, bytes.fromhex("000081800001000000000000") + question[12:]))
            for raw in (question[:-1], question + b"\x00",
                        b"\x01" + question[1:],
                        question[:-4] + struct.pack("!HH", 15, 1),
                        question[:-2] + b"\x00\x03",
                        question[:12] + b"\xc0\x0c" + question[-4:]):
                invalid_path = b"/dns-query?dns=" + base64.urlsafe_b64encode(raw).rstrip(b"=")
                invalid = [(key, invalid_path if key == b":path" else value)
                           for key, value in headers]
                with self.assertRaises(ValueError):
                    DOH.reply(invalid, resolver, domain, addresses, allow_background=True)
            with self.assertRaises(ValueError):
                DOH.reply(headers[:-1], resolver, domain, addresses, allow_background=True)


    def test_guard_standard_user_reboot_matrix(self):
        guest, peer, packets = guard_fixture()
        self.assertEqual(PEER.verify_guard(guest, peer, packets, "b"*64), 48)
        for mutation in ("wrong-sid", "high-integrity", "same-boot", "sequential",
                         "wrong-source", "missing-control", "wrong-peer", "bad-recovery", "no-bfe", "bad-refusal"):
            g, p, c = copy.deepcopy((guest, peer, packets))
            if mutation == "wrong-sid":
                g[1]["sid"] = "S-1-5-18"
            elif mutation == "high-integrity":
                g[1]["integrity"] = "high"
            elif mutation == "same-boot":
                next(row for row in g if row["kind"] == "post-boot")["boot"] = g[0]["boot"]
            elif mutation == "sequential":
                for row in g[11:21]:
                    row["ticks"] += 6000000
            elif mutation == "wrong-source":
                p[1]["source_ip"] = "192.0.2.11"
            elif mutation == "missing-control":
                del c[1]
            elif mutation == "wrong-peer":
                p[0]["ipv4"] = "192.0.2.3"
            elif mutation == "no-bfe":
                next(row for row in g if row["kind"] == "post-boot")["bfe"] = "stopped"
            elif mutation == "bad-refusal":
                next(row for row in g if row["kind"] == "recovery-refused")["pending"] = False
            else:
                g[-1]["pending"] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_guard(g, p, c, "b"*64)

    def test_guard_denied_packets_fail_without_application_receipt(self):
        guest, peer, packets = guard_fixture()
        for row in guest:
            if row["kind"] != "probe" or row["phase"] in ("baseline", "recovered"):
                continue
            bad = copy.deepcopy(packets)
            bad.insert(-1, dict(kind="packet", syn=row["protocol"] == "tcp",
                                **{key: row[key] for key in ("family","protocol","source_port","source_ip")}))
            bad[-1]["packets"] += 1
            bad[-1]["received"] += 1
            with self.subTest(phase=row["phase"], family=row["family"], interface=row["interface"]), self.assertRaisesRegex(ValueError, "blocked standard-user"):
                PEER.verify_guard(guest, peer, bad, "b"*64)

    def test_capture_preserves_source_for_both_ip_families(self):
        for family, src, dst in ((4, "192.0.2.10", "192.0.2.2"), (6, "2001:db8::10", "2001:db8::2")):
            source, destination = ipaddress.ip_address(src), ipaddress.ip_address(dst)
            frame = ethernet_ip(family, 6, source, destination, 49003, syn=True)
            self.assertEqual(PEER.packet_tuple(frame, {family: destination.packed}, 49003, include_source=True),
                             (family, "tcp", 26000, True, src))


    def test_native_transition_matrix_requires_event_and_retirement(self):
        for scenario, count in (("bfe", 40), ("sleep", 32), ("network", 32)):
            guest, peer, packets = guard_fixture(scenario)
            self.assertEqual(PEER.verify_guard(guest, peer, packets, "b"*64), count)
            for mutation in ("wrong-event", "no-owner-retirement", "invalid-native-observation"):
                bad = copy.deepcopy(guest)
                event = next(row for row in bad if row["kind"] == "transition")
                marker = next(row for row in bad if row["kind"] == "post-event")
                if mutation == "wrong-event":
                    event["event"] = "reboot"
                elif mutation == "no-owner-retirement":
                    marker["owner"] = "running"
                elif scenario == "bfe":
                    event["stopped_ticks"] = 1100000000
                elif scenario == "sleep":
                    event["resume_record"] = event["sleep_record"]
                else:
                    event["guid"] = "foreign"
                with self.subTest(scenario=scenario, mutation=mutation), self.assertRaises(ValueError):
                    PEER.verify_guard(bad, peer, packets, "b"*64)


    def test_retained_socket_matrix_rejects_reconnect_and_partial_leak(self):
        guest, peer, packets = guard_fixture("retained")
        self.assertEqual(PEER.verify_guard(guest, peer, packets, "b"*64), 40)
        retained = next(row for row in guest if row["kind"] == "retained-attempt")
        for mutation in ("new-socket", "before-arm", "wrong-nonce", "partial-payload", "second-syn", "missing-size"):
            g, p, c = copy.deepcopy((guest, peer, packets))
            attempt = next(row for row in g if row["kind"] == "retained-attempt")
            captured = next(row for row in c if row.get("source_port") == retained["source_port"])
            if mutation == "new-socket":
                attempt["source_port"] += 500
            elif mutation == "before-arm":
                attempt["ticks"] = 1299999999
            elif mutation == "wrong-nonce":
                attempt["nonce"] = next(row["nonce"] for row in g if row["kind"] == "probe")
            elif mutation == "missing-size":
                del captured["payload_bytes"]
            else:
                leak = dict(captured, payload_bytes=1 if mutation == "partial-payload" else 0,
                            syn=mutation == "second-syn")
                c.insert(-1, leak)
                c[-1]["packets"] += 1
                c[-1]["received"] += 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_guard(g, p, c, "b"*64)


    def test_system_dns_wire_accepts_only_controlled_names_and_bounded_edns(self):
        domain = "unique.fixture.example"
        name = f"baseline-control0-v4.{domain}"
        question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        query = bytes.fromhex("123401000001000000000001") + question + bytes.fromhex("00002904d0000080000000")
        addresses = {1: ipaddress.IPv4Address("192.0.2.20"), 28: ipaddress.IPv6Address("2001:db8::20")}
        actual, kind, reply = PEER.system_dns_reply(query, domain, addresses)
        self.assertEqual((actual, kind), (name, 1))
        self.assertEqual(reply, bytes.fromhex("123481800001000100000000") + question
                         + bytes.fromhex("c00c00010001000000000004") + addresses[1].packed)
        for invalid in (query[:-1], query + b"\0", query[:12]+b"\xc0\x0c"+query[14:]):
            with self.assertRaises(ValueError):
                PEER.system_dns_reply(invalid, domain, addresses)
        with self.assertRaises(ValueError):
            PEER.system_dns_reply(query, "other.fixture.example", addresses)

    def test_multihomed_dns_requires_native_positive_controls_and_protected_doh(self):
        guest, observations, doh = system_dns_fixture()
        self.assertEqual(PEER.verify_system_dns(guest, observations, doh, "b"*64), 14)
        for mutation in ("physical-leak", "syn-only", "partial-leak", "wrong-path", "missing-control",
                         "no-doh", "wrong-doh-name", "physical-answer", "explicit-connected-server"):
            g, obs, d = copy.deepcopy((guest, observations, doh))
            peer, packets = obs[0]
            if mutation == "physical-leak":
                peer[1]["name"] = "connected."+g[0]["domain"]
            elif mutation in ("syn-only", "partial-leak"):
                row = dict(packets[1])
                row["syn"] = mutation == "syn-only"
                row["payload_bytes"] = 1 if mutation == "partial-leak" else 0
                if mutation == "syn-only":
                    row["protocol"], row["source_port"] = "tcp", 42000
                packets.insert(-1, row)
                packets[-1]["packets"] += 1
                packets[-1]["received"] += 1
            elif mutation == "wrong-path":
                peer[1]["source_ip"] = "192.0.2.11"
            elif mutation == "missing-control":
                del peer[1]
            elif mutation == "no-doh":
                del d[1]
            elif mutation == "wrong-doh-name":
                d[0]["domain"] = "other.fixture.example"
            else:
                row = next(row for row in g if row["kind"] == "dns-result" and row["phase"] == "connected")
                if mutation == "physical-answer":
                    row["address"] = g[0]["real4"]
                else:
                    row["server"] = g[0]["peers"][0]["ipv4"]
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_system_dns(g, obs, d, "b"*64)


    def test_mirrored_link_rejects_other_destinations_and_ports(self):
        mac = "00155D123456"
        for family, source, target, foreign in (
                (4, "192.0.2.10", "192.0.2.2", "192.0.2.99"),
                (6, "2001:db8::10", "2001:db8::2", "2001:db8::99")):
            src, dst = ipaddress.ip_address(source), ipaddress.ip_address(target)
            for protocol in (6, 17):
                frame = bytearray(ethernet_ip(family, protocol, src, dst, 49003, syn=protocol==6))
                frame[6:12] = bytes.fromhex(mac)
                observed, meta = PEER.observe_frame(bytes(frame), {family: dst.packed}, 49003, {mac})
                self.assertEqual(observed[:4], (family, "tcp" if protocol==6 else "udp", 26000, protocol==6))
                self.assertEqual(meta, dict(source_mac=mac, destination=target, destination_port=49003))
                for mutation in ("other-address", "other-port"):
                    bad = bytearray(frame)
                    if mutation == "other-address":
                        offset = 30 if family==4 else 38
                        bad[offset:offset+len(dst.packed)] = ipaddress.ip_address(foreign).packed
                    else:
                        offset = 36 if family==4 else 56
                        bad[offset:offset+2] = struct.pack("!H", 53)
                    with self.subTest(family=family,protocol=protocol,mutation=mutation), self.assertRaises(ValueError):
                        PEER.observe_frame(bytes(bad), {family: dst.packed}, 49003, {mac})
                self.assertEqual(PEER.observe_frame(bytes(frame), {family: dst.packed}, 49003,
                                                   {"00155D123457"}), (None, {}))

    def test_mirrored_guard_inventory_is_bound_to_guest_paths(self):
        guest, peer, packets = guard_fixture("hotplug")
        macs = ["00155D123450","00155D123451","00155D123456"]
        sources = {}
        for row, mac in zip(guest[0]["interfaces"],macs):
            row["mac"] = mac
            sources.update({row["source4"]:mac,row["source6"]:mac})
        event = next(row for row in guest if row["kind"]=="transition")
        sources.update({event["source4"]:event["mac"],event["source6"]:event["mac"]})
        for row in (peer[0],packets[0]):
            row.update(scope="guest-mac-tcp-udp",macs=macs,interface="mirror0")
        for row in packets[1:-1]:
            row.update(source_mac=sources[row["source_ip"]],
                       destination=guest[0][f"peer{row['family']}"],destination_port=49003)
        self.assertEqual(PEER.verify_guard(guest,peer,packets,"b"*64,require_link_scope=True),40)
        for mutation in ("wrong-mac","other-port","other-address","missing-scope"):
            g,p,c=copy.deepcopy((guest,peer,packets))
            if mutation=="wrong-mac":
                c[1]["source_mac"]=macs[1]
            elif mutation=="other-port":
                c[1]["destination_port"]=53
            elif mutation=="other-address":
                c[1]["destination"]="192.0.2.99"
            else:
                for row in (p[0],c[0]):
                    for field in ("scope","macs","interface"):
                        del row[field]
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                PEER.verify_guard(g,p,c,"b"*64,require_link_scope=True)



    def test_host_guard_requires_same_reboot_and_unmodified_guest_log(self):
        guest,peer,packets=guard_fixture("reboot")
        macs=["00155D123450","00155D123451"]
        sources={}
        for row,mac in zip(guest[0]["interfaces"],macs):
            row["mac"]=mac
            sources.update({row["source4"]:mac,row["source6"]:mac})
        for row in (peer[0],packets[0]):
            row.update(scope="guest-mac-tcp-udp",macs=macs,interface="mirror0")
        for row in packets[1:-1]:
            row.update(source_mac=sources[row["source_ip"]],
                       destination=guest[0][f"peer{row['family']}"],destination_port=49003)
        raw="".join(json.dumps(row)+"\n" for row in guest).encode()
        before=guest[0]["boot"]
        after=next(row["boot"] for row in guest if row["kind"]=="post-boot")
        run="f"*32
        host=[dict(kind="start",scenario="reboot",sha256="b"*64,macs=macs,
                   vm="11111111-1111-1111-1111-111111111111",
                   observer="22222222-2222-2222-2222-222222222222",
                   switch="33333333-3333-3333-3333-333333333333"),
              dict(kind="script",name="test-guard-vm.ps1",sha256="c"*64),
              dict(kind="script",name="guard-probe.ps1",sha256=guest[0]["worker_sha256"]),
              dict(kind="script",name="guard-system-dns.ps1",sha256="e"*64),
              dict(kind="reboot-request",boot=before),
              dict(kind="reboot-observed",before=before,after=after),
              dict(kind="guest-complete",guest_run=guest[0]["run"],guest_sha256=hashlib.sha256(raw).hexdigest()),
              dict(kind="host-complete",guest_completed=True,added_nic_removed=False,packet_verification=False)]
        for row in host:
            row["run"]=run
        self.assertEqual(PEER.verify_host_guard(host,guest,raw,peer,packets,"b"*64),48)
        for mutation in ("wrong-boot","changed-log","wrong-worker","no-cleanup","fake-packet-pass"):
            h=copy.deepcopy(host)
            if mutation=="wrong-boot":
                h[5]["after"]=before
            elif mutation=="changed-log":
                h[-2]["guest_sha256"]="0"*64
            elif mutation=="wrong-worker":
                h[2]["sha256"]="0"*64
            elif mutation=="no-cleanup":
                del h[-1]
            else:
                h[-1]["packet_verification"]=True
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                PEER.verify_host_guard(h,guest,raw,peer,packets,"b"*64)

    def test_host_sleep_requires_native_transition_evidence(self):
        guest, peer, packets = guard_fixture("sleep")
        macs = ["00155D123450", "00155D123451"]
        sources = {}
        for row, mac in zip(guest[0]["interfaces"], macs):
            row["mac"] = mac
            sources.update({row["source4"]: mac, row["source6"]: mac})
        for row in (peer[0], packets[0]):
            row.update(scope="guest-mac-tcp-udp", macs=macs, interface="mirror0")
        for row in packets[1:-1]:
            row.update(source_mac=sources[row["source_ip"]],
                       destination=guest[0][f"peer{row['family']}"], destination_port=49003)
        raw = "".join(json.dumps(row)+"\n" for row in guest).encode()
        host = [dict(kind="start", scenario="sleep", sha256="b"*64, macs=macs,
                     vm="11111111-1111-1111-1111-111111111111",
                     observer="22222222-2222-2222-2222-222222222222",
                     switch="33333333-3333-3333-3333-333333333333"),
                dict(kind="script", name="test-guard-vm.ps1", sha256="c"*64),
                dict(kind="script", name="guard-probe.ps1", sha256=guest[0]["worker_sha256"]),
                dict(kind="script", name="guard-system-dns.ps1", sha256="e"*64),
                dict(kind="guest-complete", guest_run=guest[0]["run"], guest_sha256=hashlib.sha256(raw).hexdigest()),
                dict(kind="host-complete", guest_completed=True, added_nic_removed=False, packet_verification=False)]
        for row in host:
            row["run"] = "f"*32
        self.assertEqual(PEER.verify_host_guard(host, guest, raw, peer, packets, "b"*64), 32)
        event = next(row for row in guest if row["kind"] == "transition")
        event["resume_record"] = event["sleep_record"]
        raw = "".join(json.dumps(row)+"\n" for row in guest).encode()
        host[-2]["guest_sha256"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaises(ValueError):
            PEER.verify_host_guard(host, guest, raw, peer, packets, "b"*64)

    def test_host_system_dns_binds_exact_log_and_dns_worker(self):
        guest, observations, doh = system_dns_fixture()
        macs = ["00155D123450", "00155D123451"]
        for row, mac in zip(guest[0]["interfaces"], macs):
            row["mac"] = mac
        raw = "".join(json.dumps(row)+"\n" for row in guest).encode()
        host = [dict(kind="start", scenario="dns", sha256="b"*64, macs=macs,
                     vm="11111111-1111-1111-1111-111111111111",
                     observer="22222222-2222-2222-2222-222222222222",
                     switch="33333333-3333-3333-3333-333333333333"),
                dict(kind="script", name="test-guard-vm.ps1", sha256="c"*64),
                dict(kind="script", name="guard-probe.ps1", sha256="e"*64),
                dict(kind="script", name="guard-system-dns.ps1", sha256=guest[0]["worker_sha256"]),
                dict(kind="guest-complete", guest_run=guest[0]["run"], guest_sha256=hashlib.sha256(raw).hexdigest()),
                dict(kind="host-complete", guest_completed=True, added_nic_removed=False, packet_verification=False)]
        for row in host:
            row["run"] = "f"*32
        self.assertEqual(PEER.verify_host_system_dns(host, guest, raw, observations, doh, "b"*64), 14)
        for mutation in ("wrong-scenario", "wrong-mac", "wrong-worker", "wrong-run",
                         "wrong-log", "no-complete", "claimed-packet-pass"):
            h = copy.deepcopy(host)
            if mutation == "wrong-scenario":
                h[0]["scenario"] = "sleep"
            elif mutation == "wrong-mac":
                h[0]["macs"] = ["00155D123450", "00155D123452"]
            elif mutation == "wrong-worker":
                h[3]["sha256"] = "0"*64
            elif mutation == "wrong-run":
                h[-2]["guest_run"] = "0"*32
            elif mutation == "wrong-log":
                h[-2]["guest_sha256"] = "0"*64
            elif mutation == "no-complete":
                h.pop()
            else:
                h[-1]["packet_verification"] = True
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_host_system_dns(h, guest, raw, observations, doh, "b"*64)
        g, obs, d = copy.deepcopy((guest, observations, doh))
        obs[0][0][1]["name"] = "connected."+g[0]["domain"]
        with self.assertRaises(ValueError):
            PEER.verify_host_system_dns(host, g, raw, obs, d, "b"*64)

    def test_hotplug_requires_a_new_third_path_and_recovery_controls(self):
        guest, peer, packets = guard_fixture("hotplug")
        self.assertEqual(PEER.verify_guard(guest, peer, packets, "b"*64), 40)
        for mutation in ("old-guid","old-index","old-source","third-path-leak","third-path-no-control"):
            g,p,c = copy.deepcopy((guest,peer,packets))
            event = next(row for row in g if row["kind"]=="transition")
            if mutation=="old-guid":
                event["initial_guids"].append(event["guid"])
            elif mutation=="old-index":
                event["index"]=10
            elif mutation=="old-source":
                event["source4"]="192.0.2.10"
            elif mutation=="third-path-leak":
                probe=next(row for row in g if row["kind"]=="probe" and row["interface"]==12 and row["phase"]=="post-event")
                c.insert(-1,dict(kind="packet",syn=probe["protocol"]=="tcp",
                                **{key:probe[key] for key in ("family","protocol","source_port","source_ip")}))
                c[-1]["packets"]+=1
                c[-1]["received"]+=1
            else:
                c.remove(next(row for row in c if row.get("source_ip")=="192.0.2.12"))
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                PEER.verify_guard(g,p,c,"b"*64)

    def test_native_ingress_evidence_requires_full_scope(self):
        for strategy in NATIVE.STRATEGIES:
            for family in (4,6):
                for phase in ("direct","modify"):
                    rows = native_case(strategy=strategy, family=family, phase=phase)
                    NATIVE.verify(*rows, "b"*64)
                    for mutation in ("wrong-image","wrong-shape","wrong-family","loss","no-doh",
                                     "wrong-answer","wrong-bootstrap","replayed-flight","wrong-source"):
                        a,p,c,d = copy.deepcopy(rows)
                        if mutation=="wrong-image":
                            a["sha256"]="a"*64
                        elif mutation=="wrong-shape":
                            p[1]["shape"]="other"
                        elif mutation=="wrong-family":
                            c[1]["family"]=6 if family==4 else 4
                        elif mutation=="loss":
                            c[-1]["drops"]=1
                        elif mutation=="no-doh":
                            del d[1]
                        elif mutation=="wrong-answer":
                            d[0]["answer4" if family==4 else "answer6"]="127.0.0.1" if family==4 else "::1"
                        elif mutation=="wrong-bootstrap":
                            d[0]["bind"]="192.0.2.54"
                        elif mutation=="replayed-flight":
                            p.insert(2,dict(p[1]))
                        else:
                            c[1]["source_ip"]="127.0.0.1" if family==4 else "::1"
                        with self.subTest(strategy=strategy,family=family,phase=phase,mutation=mutation), self.assertRaises(ValueError):
                            NATIVE.verify(a,p,c,d,"b"*64)

    def test_native_application_receipt_requires_ordered_unique_origin_evidence(self):
        for strategy in NATIVE.STRATEGIES:
            for ingress in ("proxy", "tun"):
                rows = native_case(ingress=ingress, strategy=strategy)
                for mutation in ("receipt-before-flight", "unbound-handshake", "duplicate-accepted-flight"):
                    a, p, c, d = copy.deepcopy(rows)
                    if mutation == "receipt-before-flight":
                        p.insert(1, p.pop(-2))
                    elif mutation == "unbound-handshake":
                        p.insert(-2, dict(kind="handshake", transcript="0"*64))
                    else:
                        p.insert(2, dict(p[1]))
                    with self.subTest(ingress=ingress, strategy=strategy, mutation=mutation), self.assertRaises(ValueError):
                        NATIVE.verify(a,p,c,d,"b"*64)
                if strategy != "stun_fingerprint":
                    a,p,c,d = copy.deepcopy(rows)
                    handshake = next(i for i,row in enumerate(p) if row["kind"] == "handshake")
                    p.insert(handshake, dict(p[handshake]))
                    with self.assertRaises(ValueError):
                        NATIVE.verify(a,p,c,d,"b"*64)
                    a,p,c,d = copy.deepcopy(rows)
                    p.insert(1, p.pop(handshake))
                    with self.assertRaises(ValueError):
                        NATIVE.verify(a,p,c,d,"b"*64)

    def test_native_matrix_plan_and_guest_handoff(self):
        from argparse import Namespace
        cases=[]
        for ingress in ("proxy","tun"):
            for strategy in NATIVE.STRATEGIES:
                for family in (4,6):
                    for phase in ("direct","modify"):
                        run=f"{len(cases)+1:032x}"
                        cases.append(dict(ingress=ingress,strategy=strategy,family=family,phase=phase,
                            run=run,name=f"{run}.fixture.example.org",origin="93.184.216.34" if family==4 else "2606:4700::1234",
                            guest_source="192.0.2.10" if family==4 else "2001:db8::10",
                            resolver="resolver.fixture.example.org",resolver_bind="93.184.216.35",
                            capture_interface="lab0",policy_sha256="b"*64))
        document=dict(sha256="a"*64,cases=cases)
        self.assertEqual(NATIVE.matrix_plan(document),("a"*64,cases))
        for mutation in ("duplicate","route","resolver","run","missing"):
            bad=copy.deepcopy(document)
            if mutation=="duplicate":
                bad["cases"][1]=bad["cases"][0]
            elif mutation=="route":
                bad["cases"][1]["origin"]="93.184.216.99"
            elif mutation=="resolver":
                bad["cases"][1]["resolver_bind"]="93.184.216.36"
            elif mutation=="run":
                bad["cases"][1]["run"]=bad["cases"][0]["run"]
            else:
                bad["cases"].pop()
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                NATIVE.matrix_plan(bad)
        case=cases[0]
        ready=dict(case,kind="ready",capture="c"*32)
        GUEST.check_ready(ready,Namespace(**case))
        for field in ("run","name","origin","capture"):
            bad=dict(ready,**{field:"bad"})
            with self.subTest(field=field),self.assertRaises(ValueError):
                GUEST.check_ready(bad,Namespace(**case))
        pattern=r"^Confirm policy SHA256=([0-9a-f]{64})\r?$"
        line="Confirm policy SHA256="+"f"*64
        self.assertEqual(GUEST.review_digest(line,pattern),"f"*64)
        for bad in ("",line+"\n"+line):
            with self.assertRaises(ValueError):
                GUEST.review_digest(bad,pattern)

    def test_native_guest_release_requires_exact_capture_and_reviewed_policy(self):
        app, peer, _, _ = native_case()
        capture = peer[0]["capture"]
        NATIVE.check_guest_release(app, capture, app["policy_sha256"])
        for field in ("owner_released", "peer_capture", "policy_sha256"):
            bad = dict(app)
            del bad[field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                NATIVE.check_guest_release(bad, capture, app["policy_sha256"])
        for field, value in (("owner_released", False), ("owner_released", 1),
                             ("peer_capture", "0"*32), ("policy_sha256", "0"*64)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                NATIVE.check_guest_release(dict(app, **{field:value}), capture, app["policy_sha256"])
        with self.assertRaises(ValueError):
            NATIVE.check_guest_release(app, None, app["policy_sha256"])

    def test_native_strategy_matrix_requires_all_48_unique_cases(self):
        cases = {}
        all_rows = {}
        index = 0
        for ingress in ("proxy","tun"):
            for strategy in NATIVE.STRATEGIES:
                for family in (4,6):
                    for phase in ("direct","modify"):
                        index+=1
                        rows=native_case(ingress,strategy,family,phase,index)
                        key=f"{ingress}-{strategy}-v{family}-{phase}"
                        cases[key]=(rows[0],rows[1][0])
                        all_rows[key]=rows
        # These are synthetic offline evidence rows, not runnable network
        # addresses. The CLI separately validates the actual lab plan.
        plan = [
            dict(ingress=a["ingress"], strategy=a["strategy"], family=a["family"],
                 phase=a["phase"], run=a["run"], name=a["name"],
                 resolver=a["resolver"], resolver_bind=a["resolver_bootstrap"],
                 origin=p["origin"], guest_source=p["guest_source"],
                 policy_sha256=a["policy_sha256"])
            for a,p in cases.values()
        ]
        with tempfile.TemporaryDirectory() as directory:
            # Exercise actual JSONL I/O and every case verifier, not just
            # a mocked return value from verify_case.
            for key,(a,p,c,d) in all_rows.items():
                target=Path(directory)/key
                target.mkdir()
                for file,rows in (("app.json",[a]),("peer.jsonl",p),("packets.jsonl",c),("doh.jsonl",d)):
                    (target/file).write_text("".join(json.dumps(row)+"\n" for row in rows),encoding="utf-8")
            self.assertEqual(NATIVE.verify_matrix(Path(directory),"b"*64,plan),48)
            # Directly exercise the offline matrix entry point, which must
            # not accept an application receipt from a still-active owner.
            key="proxy-tcp_header-v4-direct"
            target=Path(directory)/key/"app.json"
            original_bytes=target.read_bytes()
            for field, value in (("owner_released", False), ("peer_capture", "0"*32)):
                bad=dict(all_rows[key][0], **{field:value})
                target.write_text(json.dumps(bad)+"\n",encoding="utf-8")
                with self.subTest(field=field), self.assertRaises(ValueError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,plan)
            target.write_bytes(original_bytes)
            # Even a complete, internally coherent set must correspond to
            # the independently supplied plan, not a different run/policy.
            for field,value in (("run","9"*32), ("name","unrelated.fixture.example"),
                                ("policy_sha256","9"*64), ("resolver","other.fixture.example"),
                                ("resolver_bind","192.0.2.54"), ("origin","192.0.2.99"),
                                ("guest_source","192.0.2.11")):
                changed=copy.deepcopy(plan)
                changed[0][field]=value
                with self.subTest(planned_field=field), self.assertRaises(ValueError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,changed)
            for changed in (plan[:-1], plan[:-1]+[plan[0]]):
                with self.assertRaises(ValueError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,changed)
            with patch.object(NATIVE,"verify_case",side_effect=lambda path, _: cases[path.name]):
                self.assertEqual(NATIVE.verify_matrix(Path(directory),"b"*64,plan),48)
                key="proxy-tcp_header-v4-direct"
                other="proxy-tcp_header-v4-modify"
                original=cases[key]
                cases[key]=cases[other]
                with self.assertRaises(ValueError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,plan)
                cases[key]=original
                for field, value in (("origin","192.0.2.99"),("guest_source","192.0.2.11")):
                    good=cases[other]
                    a,p=copy.deepcopy(good)
                    p[field]=value
                    cases[other]=(a,p)
                    with self.assertRaises(ValueError):
                        NATIVE.verify_matrix(Path(directory),"b"*64,plan)
                    cases[other]=good
                good=cases[other]
                a,p=copy.deepcopy(good)
                a["resolver_bootstrap"]="192.0.2.54"
                cases[other]=(a,p)
                with self.assertRaises(ValueError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,plan)
                cases[other]=good
                del cases[other]
                with self.assertRaises(KeyError):
                    NATIVE.verify_matrix(Path(directory),"b"*64,plan)



    def test_native_case_policy_and_owner_binding(self):
        name = "fixture.example.org"
        policy = "b"*64
        instance = "c"*64
        document = {"schema_version":1,"anti_dpi":{"ingress_mode":"system_proxy","revision":2,
                    "rules":[{"domains":["full:"+name],"action":"direct_via_client_anti_dpi"}],
                    "consent":{"direct_egress":True,"direct_dpi":True,"direct_dpi_stun":False},
                    "resolver":{"hostname":"resolver.fixture.example.org","bootstrap":["93.184.216.34"]},
                    "proxy":{"http_listen":"127.0.0.1:8080","socks5_listen":"127.0.0.1:1080"}}}
        self.assertEqual(NATIVE.policy_scope(document,name,"proxy","modify","tcp_header",8080,1080),
                         (2,"resolver.fixture.example.org","93.184.216.34"))
        for host in ("fixture.example","fixture.invalid","localhost"):
            bad=copy.deepcopy(document)
            bad["anti_dpi"]["resolver"]["hostname"]=host
            with self.assertRaises(ValueError):
                NATIVE.policy_scope(bad,name,"proxy","modify","tcp_header",8080,1080)
        bad=copy.deepcopy(document)
        bad["anti_dpi"]["resolver"]["bootstrap"]=["192.0.2.2"]
        with self.assertRaises(ValueError):
            NATIVE.policy_scope(bad,name,"proxy","modify","tcp_header",8080,1080)
        for phase in ("direct", "modify"):
            bad=copy.deepcopy(document)
            bad["anti_dpi"]["consent"]["direct_egress"]=False
            with self.assertRaises(ValueError):
                NATIVE.policy_scope(bad,name,"proxy",phase,"tcp_header",8080,1080)
        proxy = (f"Theia Anti-DPI: connected revision=2 admission=true\ninstance={instance} policy-sha256={policy}"
                 "\nconnections=1 active=0 errors=0 up=16 down=32")
        tun = f"theia-anti-dpi-machine-v1 status {instance} 2 {policy} connected 1"
        for mode, status in (("proxy",proxy),("tun",tun)):
            self.assertEqual(NATIVE.owner_binding(status,mode,2,policy),instance)
            with self.assertRaises(ValueError):
                NATIVE.owner_binding(status,mode,2,"d"*64)
            with self.assertRaises(ValueError):
                NATIVE.owner_binding(status,mode,3,policy)
            with self.assertRaises(ValueError):
                NATIVE.owner_binding(status.replace("connected","stopped"),mode,2,policy)

    def test_native_tls_shape_distinguishes_all_three_boundaries(self):
        hello = b"\x01\x00\x00\x10"+bytes(range(16))
        for label, cuts in (("direct",()),("tcp_header",(4,)),("tcp_middle",(10,)),
                            ("tcp_balanced",(5,10,15))):
            points=(0,*cuts,len(hello))
            wire=b"".join(b"\x16\x03\x01"+struct.pack("!H",end-start)+hello[start:end]
                          for start,end in zip(points,points[1:]))
            self.assertEqual(NATIVE.tls_shape(wire),(label,NATIVE.digest(hello)))
            with self.assertRaises(ValueError):
                NATIVE.tls_shape(wire[:-1])


if __name__ == "__main__":
    unittest.main()
