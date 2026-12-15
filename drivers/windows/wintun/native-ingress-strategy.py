#!/usr/bin/env python3
"""Independent application/origin fixture for real Windows F-20 ingress.

One isolated case per invocation, never a public destination. No product
test hooks, cached evidence injection, local relay shim or TLS bypass.
The synthetic filter is identical for Direct/Modify. Origin records the
actual received first-flight shape and reassembled transcript digest;
application records its original digest and exact reply. Native execution,
policy review and packet traces remain separately required.
"""
import argparse
import collections
import contextlib
import hashlib
import importlib.util
import ipaddress
import json
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
STRATEGIES = ("tcp_header", "tcp_middle", "tcp_balanced",
              "quic_v1_initial_split", "quic_v2_initial_split", "stun_fingerprint")
VIRTUAL = {4: ipaddress.ip_network("198.18.0.0/17"),
           6: ipaddress.ip_network("fd54:6865:6961::/64")}
CAPTURE_SOURCE = {4: "198.18.127.1", 6: "fd54:6865:6961:0:ffff::1"}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size-len(result))
        if not data:
            raise EOFError("unexpected stream EOF")
        result.extend(data)
    return bytes(result)


def tls_shape(wire):
    at, lengths, hello = 0, [], bytearray()
    while at < len(wire):
        if at+5 > len(wire) or wire[at] != 22 or wire[at+1] != 3:
            raise ValueError("invalid TLS first record")
        n = int.from_bytes(wire[at+3:at+5], "big")
        at += 5
        if not 0 < n <= 16384 or at+n > len(wire):
            raise ValueError("invalid TLS record length")
        lengths.append(n)
        hello.extend(wire[at:at+n])
        at += n
    total = len(hello)
    if total < 8 or hello[0] != 1 or 4+int.from_bytes(hello[1:4], "big") != total:
        raise ValueError("invalid ClientHello transcript")
    shapes = {
        (total,): "direct",
        (4, total-4): "tcp_header",
        (total//2, total-total//2): "tcp_middle",
        (total//4, total//2-total//4, total*3//4-total//2,
         total-total*3//4): "tcp_balanced",
    }
    return shapes.get(tuple(lengths), "other"), digest(hello)


def quic_shape(data, version):
    from aioquic.buffer import Buffer
    from aioquic.quic.crypto import CryptoPair
    from aioquic.quic.packet import QuicPacketType, pull_quic_header
    buf = Buffer(data=data)
    item = pull_quic_header(buf, host_cid_length=12)
    if (item.version != version or item.packet_type != QuicPacketType.INITIAL
            or item.packet_length != len(data) or item.token or len(data) < 1200):
        raise ValueError("not a fresh exact-version QUIC Initial")
    keys = CryptoPair()
    keys.setup_initial(cid=item.destination_cid, is_client=False, version=version)
    _, payload, pn = keys.decrypt_packet(data, buf.tell(), expected_packet_number=0)
    if pn != 0:
        raise ValueError("not first QUIC packet")
    frames, body = [], bytearray()
    source = Buffer(data=payload)
    while not source.eof():
        kind = source.pull_uint_var()
        if kind == 0:
            continue
        if kind != 6:
            raise ValueError("unexpected first Initial frame")
        offset, size = source.pull_uint_var(), source.pull_uint_var()
        if offset != len(body) or not size or len(frames) >= 2:
            raise ValueError("noncontiguous first Initial CRYPTO")
        body.extend(source.pull_bytes(size))
        frames.append(size)
    if len(body) < 8 or body[0] != 1 or int.from_bytes(body[1:4], "big")+4 != len(body):
        raise ValueError("invalid QUIC ClientHello transcript")
    shape = ("direct" if frames == [len(body)] else
             "split" if frames == [len(body)//2, len(body)-len(body)//2] else "other")
    return shape, digest(body), item


def alias(name, family):
    af = socket.AF_INET if family == 4 else socket.AF_INET6
    addresses = {ipaddress.ip_address(row[4][0]) for row in
                 socket.getaddrinfo(name, None, af, socket.SOCK_STREAM)}
    if len(addresses) != 1:
        raise ValueError("expected one native virtual address")
    address = addresses.pop()
    if address not in VIRTUAL[family] or not 1 <= int(address)-int(VIRTUAL[family].network_address) <= 4096:
        raise ValueError("native resolver did not return a mapped alias")
    return str(address)


def check_tun_source(sock, family):
    if ipaddress.ip_address(sock.getsockname()[0]) != ipaddress.ip_address(CAPTURE_SOURCE[family]):
        raise ValueError("application socket did not use Wintun source")


def loopback_proxy(args):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
        if winreg.QueryValueEx(key, "ProxyEnable")[0] != 1:
            raise ValueError("WinINet proxy not enabled")
        value = winreg.QueryValueEx(key, "ProxyServer")[0]
        bind = f"127.0.0.1:{args.http_port}"
        if value != f"http={bind};https={bind}":
            raise ValueError("WinINet HTTP proxy differs from fixture")
        try:
            if winreg.QueryValueEx(key, "AutoConfigURL")[0]:
                raise ValueError("PAC is outside fixture")
        except FileNotFoundError:
            pass
    return ("127.0.0.1", args.http_port)


def tcp_application(args, stack):
    if args.ingress == "tun":
        target = alias(args.name, args.family)
        sock = stack.enter_context(socket.socket(socket.AF_INET if args.family == 4 else socket.AF_INET6))
        sock.settimeout(12)
        sock.connect((target, 443))
        check_tun_source(sock, args.family)
    else:
        sock = stack.enter_context(socket.create_connection(loopback_proxy(args), timeout=12))
        sock.sendall(f"CONNECT {args.name}:443 HTTP/1.1\r\nHost: {args.name}:443\r\n\r\n".encode("ascii"))
        response = bytearray()
        while not response.endswith(b"\r\n\r\n") and len(response) < 8192:
            response.extend(exact(sock, 1))
        if not re.match(rb"HTTP/1\.[01] 200(?: |\r)", response):
            raise ValueError("CONNECT did not reach actual proxy ingress")
    context = ssl.create_default_context(cafile=str(args.ca))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=args.name)
    first = None

    def flush():
        nonlocal first
        while outgoing.pending:
            data = outgoing.read()
            if first is None:
                shape, first = tls_shape(data)
                if shape != "direct":
                    raise ValueError("application originated modified TLS")
            sock.sendall(data)

    def drive(operation):
        while True:
            try:
                result = operation()
                flush()
                return result
            except ssl.SSLWantReadError:
                flush()
                data = sock.recv(16384)
                if not data:
                    raise EOFError("peer closed TLS")
                incoming.write(data)
            except ssl.SSLWantWriteError:
                flush()

    try:
        drive(tls.do_handshake)
        if args.phase == "direct":
            raise ValueError("unmodified control completed TLS")
        payload = bytes.fromhex(args.run)
        if drive(lambda: tls.write(payload)) != len(payload):
            raise ValueError("short TLS application write")
        reply = bytearray()
        while len(reply) < 32:
            part = drive(lambda: tls.read(32-len(reply)))
            if not part:
                raise EOFError("short application reply")
            reply.extend(part)
        if bytes(reply) != hashlib.sha256(payload).digest():
            raise ValueError("TLS application integrity failed")
        return first, True
    except (EOFError, ConnectionResetError, BrokenPipeError, TimeoutError):
        if args.phase != "direct" or first is None:
            raise
        return first, False


class DatagramIngress:
    def __init__(self, args, stack, port):
        self.header = b""
        self.sock = stack.enter_context(socket.socket(
            socket.AF_INET6 if args.ingress == "tun" and args.family == 6 else socket.AF_INET,
            socket.SOCK_DGRAM))
        if args.ingress == "tun":
            self.logical = (alias(args.name, args.family), port)
            self.sock.connect(self.logical)
            check_tun_source(self.sock, args.family)
        else:
            loopback_proxy(args)  # real WinINet owner is active, SOCKS UDP is separate
            self.logical = (str(ipaddress.ip_address(args.origin)), port)
            control = stack.enter_context(socket.create_connection(("127.0.0.1", args.socks_port), timeout=12))
            self.sock.bind(("127.0.0.1", 0))
            control.sendall(b"\x05\x01\x00")
            if exact(control, 2) != b"\x05\x00":
                raise ValueError("SOCKS negotiation refused")
            control.sendall(b"\x05\x03\x00\x01\x7f\x00\x00\x01"+struct.pack("!H", self.sock.getsockname()[1]))
            if exact(control, 4) != b"\x05\x00\x00\x01":
                raise ValueError("SOCKS UDP ASSOCIATE refused")
            address = socket.inet_ntoa(exact(control, 4))
            relay_port = int.from_bytes(exact(control, 2), "big")
            if address != "127.0.0.1" or not relay_port:
                raise ValueError("wrong SOCKS relay")
            self.sock.connect((address, relay_port))
            raw = args.name.encode("ascii")
            self.header = b"\x00\x00\x00\x03"+bytes([len(raw)])+raw+struct.pack("!H", port)

    def send(self, payload):
        wire = self.header+payload
        if self.sock.send(wire) != len(wire):
            raise ValueError("short datagram")

    def recv(self, timeout):
        self.sock.settimeout(timeout)
        wire = self.sock.recv(65535)
        if not wire.startswith(self.header):
            raise ValueError("wrong logical reply from SOCKS")
        return wire[len(self.header):]


def stun_application(args, stack):
    stun = load_module("stun_fixture", "tests/e2e/independent_stun_live_modify.py")
    ingress = DatagramIngress(args, stack, 3478)
    tx = bytes.fromhex(args.run)[:12]
    packet = stun.request(tx)
    ingress.send(packet)
    try:
        result = ingress.recv(12 if args.phase == "modify" else 3)
    except (TimeoutError, ConnectionResetError):
        if args.phase != "direct":
            raise
        return digest(packet), False
    if args.phase == "direct":
        raise ValueError("Direct STUN unexpectedly received response")
    if len(result) not in (32, 44) or result[:2] != b"\x01\x01" or result[4:20] != packet[4:20]:
        raise ValueError("STUN response identity mismatch")
    if int.from_bytes(result[2:4], "big") != len(result)-20 or result[20:22] != b"\x00\x20":
        raise ValueError("wrong STUN response attribute")
    if result[24] != 0 or result[25] != (1 if args.family == 4 else 2) or int.from_bytes(result[26:28], "big") ^ (stun.COOKIE >> 16) == 0:
        raise ValueError("invalid XOR-MAPPED-ADDRESS")
    if int.from_bytes(result[22:24], "big") != len(result)-24:
        raise ValueError("invalid STUN attribute length")
    decoded = bytes(a ^ b for a,b in zip(result[28:], packet[4:20]))
    if ipaddress.ip_address(decoded) != ipaddress.ip_address(args.guest_source):
        raise ValueError("STUN mapped source differs from independent physical path")
    try:
        ingress.recv(.2)
        raise ValueError("duplicate or unrelated STUN response")
    except TimeoutError:
        pass
    return digest(packet), True


def quic_version(strategy):
    from aioquic.quic.packet import QuicProtocolVersion
    return (QuicProtocolVersion.VERSION_1 if strategy == "quic_v1_initial_split"
            else QuicProtocolVersion.VERSION_2)


def quic_application(args, stack):
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived, DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted, ConnectionTerminated
    from aioquic.quic.packet import QuicPacketType
    fixture = load_module("quic_fixture", "tests/e2e/independent_quic_live_modify.py")
    version = quic_version(args.strategy)
    ingress = DatagramIngress(args, stack, 443)
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=args.name,
                               supported_versions=[version], max_datagram_size=1200, connection_id_length=12)
    config.verify_mode = ssl.CERT_REQUIRED
    config.load_verify_locations(cafile=str(args.ca))
    conn = QuicConnection(configuration=config)
    conn.connect(ingress.logical, now=time.monotonic())
    h3 = H3Connection(conn)
    stream = conn.get_next_available_stream_id()
    h3.send_headers(stream, [(b":method",b"GET"),(b":scheme",b"https"),
                             (b":authority",args.name.encode()),(b":path",("/"+args.run).encode())],end_stream=True)
    first, authenticated, status, body = None, False, None, bytearray()
    deadline = time.monotonic() + (18 if args.phase == "modify" else 3)
    while time.monotonic() < deadline:
        now = time.monotonic()
        timer = conn.get_timer()
        if timer is not None and timer <= now:
            conn.handle_timer(now=now)
        for data, _ in conn.datagrams_to_send(now=now):
            if first is None:
                item, offset = fixture.header(data)
                if item.packet_type != QuicPacketType.INITIAL or any(data[item.packet_length:]):
                    raise ValueError("fixture expected fresh Initial only")
                # Originate authenticated padding before first transmission,
                # not a product transform or a replay.
                data = fixture.padded_origin_initial(data[:item.packet_length], item, offset, version)
                shape, first, _ = quic_shape(data, version)
                if shape != "direct":
                    raise ValueError("application originated modified QUIC")
            ingress.send(data)
        try:
            data = ingress.recv(.05)
        except TimeoutError:
            continue
        if args.phase == "direct":
            raise ValueError("Direct QUIC received unexpected response")
        conn.receive_datagram(data, ingress.logical, now=time.monotonic())
        while (event := conn.next_event()) is not None:
            if isinstance(event, ConnectionTerminated):
                raise ValueError("QUIC connection terminated")
            if isinstance(event, HandshakeCompleted):
                if event.alpn_protocol != "h3" or event.session_resumed:
                    raise ValueError("unexpected QUIC handshake")
                authenticated = True
            for item in h3.handle_event(event):
                if isinstance(item, HeadersReceived):
                    if item.stream_id != stream:
                        raise ValueError("unexpected H3 stream")
                    status = dict(item.headers).get(b":status")
                elif isinstance(item, DataReceived):
                    if item.stream_id != stream:
                        raise ValueError("unexpected H3 data stream")
                    body.extend(item.data)
                    if len(body) > 32:
                        raise ValueError("unexpected H3 body length")
                    if item.stream_ended:
                        if not authenticated or status != b"200" or bytes(body) != hashlib.sha256(bytes.fromhex(args.run)).digest():
                            raise ValueError("H3 application integrity failed")
                        return first, True
    if args.phase == "direct" and first is not None:
        return first, False
    raise TimeoutError("H3 exchange timed out")


def product_hostname(value):
    # The live product rejects reserved/non-public suffixes even when the
    # lab overrides DNS. Keep the synthetic oracle data separate from
    # configuration that is supposed to work through the actual owner.
    return (isinstance(value, str) and "." in value and len(value)<=253
            and not value.endswith((".local",".localhost",".internal",".onion",
                                    ".test",".invalid",".example"))
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
                    for label in value.split(".")))


def public_class_address(value):
    address = ipaddress.ip_address(value)
    if (not address.is_global or address.is_multicast or address.is_loopback
            or address.is_unspecified or getattr(address,"ipv4_mapped",None) is not None):
        raise ValueError("use a locally assigned public-class address in the isolated lab")
    return address


def policy_scope(document, name, ingress, phase, strategy, http_port, socks_port):
    settings = document["anti_dpi"]
    wanted_mode = "tun" if ingress=="tun" else "system_proxy"
    wanted_action = "direct_via_client_anti_dpi" if phase=="modify" else "direct_via_client"
    rules = settings["rules"]
    consent = settings["consent"]
    revision = settings["revision"]
    resolver = settings["resolver"]
    if (document.get("schema_version")!=1 or settings.get("ingress_mode")!=wanted_mode
            or type(revision) is not int or revision<=0 or len(rules)!=1
            or rules[0].get("domains")!=["full:"+name] or rules[0].get("action")!=wanted_action
            or rules[0].get("ips",[]) or rules[0].get("applications",[]) or settings.get("geodata")
            or consent.get("direct_egress") is not True
            or consent.get("direct_dpi") is not (phase=="modify")
            or consent.get("direct_dpi_stun") is not (phase=="modify" and strategy=="stun_fingerprint")
            or not product_hostname(name) or not product_hostname(resolver.get("hostname"))
            or resolver["hostname"]==name or len(resolver.get("bootstrap",[]))!=1):
        raise ValueError("fixture requires one exact reviewed target/action and explicit consent")
    if (settings["proxy"].get("http_listen")!=f"127.0.0.1:{http_port}"
            or settings["proxy"].get("socks5_listen")!=f"127.0.0.1:{socks_port}"):
        raise ValueError("fixture listener differs from reviewed configuration")
    bootstrap = public_class_address(resolver["bootstrap"][0])
    return revision, resolver["hostname"], str(bootstrap)


def owner_binding(status, ingress, revision, policy):
    if ingress=="tun":
        match = re.fullmatch(r"theia-anti-dpi-machine-v1 status ([0-9a-f]{64}) ([1-9][0-9]*) ([0-9a-f]{64}) connected 1",status.strip())
        if match:
            instance, actual_revision, actual_policy = match.groups()
        else:
            raise ValueError("native owner is not admitting")
    else:
        match = re.fullmatch(r"Theia Anti-DPI: connected revision=([1-9][0-9]*) admission=true\ninstance=([0-9a-f]{64}) policy-sha256=([0-9a-f]{64})\nconnections=[0-9]+ active=[0-9]+ errors=[0-9]+ up=[0-9]+ down=[0-9]+",status.strip())
        if match:
            actual_revision, instance, actual_policy = match.groups()
        else:
            raise ValueError("proxy owner is not admitting")
    if int(actual_revision)!=revision or actual_policy!=policy:
        raise ValueError("runtime does not own reviewed policy")
    return instance


def read_owner(args, revision):
    result = subprocess.run([str(args.image),"anti-dpi","status","--config",str(args.config)],
                            capture_output=True,text=True,timeout=10,check=True)
    return owner_binding(result.stdout,args.ingress,revision,args.policy_sha256)


def app(args):
    if sys.platform != "win32":
        raise ValueError("native ingress application must run on Windows")
    if digest(args.image.read_bytes()) != args.sha256:
        raise ValueError("unexpected product image digest")
    if args.config.stat().st_size>1024*1024 or not re.fullmatch(r"[0-9a-f]{64}",args.policy_sha256):
        raise ValueError("invalid reviewed config")
    policy_bytes = args.config.read_bytes()
    revision,resolver,bootstrap = policy_scope(tomllib.loads(policy_bytes.decode("utf-8")),args.name,args.ingress,
                                               args.phase,args.strategy,args.http_port,args.socks_port)
    if ipaddress.ip_address(bootstrap)==public_class_address(args.origin):
        raise ValueError("resolver and application origin must be distinct addresses")
    instance = read_owner(args,revision)
    if args.strategy.startswith("tcp_"):
        operation = tcp_application
    elif args.strategy.startswith("quic_"):
        operation = quic_application
    else:
        operation = stun_application
    with contextlib.ExitStack() as stack:
        first, success = operation(args, stack)
    if success != (args.phase == "modify") or not first:
        raise ValueError("wrong application outcome")
    if (args.config.read_bytes()!=policy_bytes or digest(args.image.read_bytes())!=args.sha256
            or read_owner(args,revision)!=instance):
        raise ValueError("owner, configuration or image changed during exchange")
    with args.log.open("x", encoding="utf-8") as out:
        json.dump(dict(kind="application", run=args.run, phase=args.phase, ingress=args.ingress,
                       strategy=args.strategy, family=args.family, name=args.name, sha256=args.sha256,
                       transcript=first, success=success, config_sha256=digest(policy_bytes),
                       policy_sha256=args.policy_sha256, revision=revision, instance=instance,
                       resolver=resolver, resolver_bootstrap=bootstrap), out)
        out.write("\n")


def tls_peer(sock, args, record, ready):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    helper = load_module("tls_fixture", "scripts/anti-dpi-tls-peer.py")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(args.cert, args.key)
    sock.settimeout(.1)
    errors, lock = [], threading.Lock()
    count = 0

    def handler(child, addr):
        with child:
            try:
                check_source(args, addr)
                child.settimeout(8)
                wire, _ = helper.first_flight(child)
                shape, transcript = tls_shape(wire)
                allow = shape == args.strategy
                record(kind="flight", shape=shape, transcript=transcript, allowed=allow,
                       source_port=addr[1])
                if not allow:
                    return
                incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                tls = context.wrap_bio(incoming, outgoing, server_side=True)
                incoming.write(wire)

                def flush():
                    while outgoing.pending:
                        child.sendall(outgoing.read())

                def drive(operation):
                    while True:
                        try:
                            result = operation()
                            flush()
                            return result
                        except ssl.SSLWantReadError:
                            flush()
                            data = child.recv(16384)
                            if not data:
                                raise EOFError
                            incoming.write(data)
                        except ssl.SSLWantWriteError:
                            flush()

                drive(tls.do_handshake)
                record(kind="handshake", transcript=transcript)
                data = bytearray()
                while len(data) < 16:
                    block = drive(lambda: tls.read(16-len(data)))
                    if not block:
                        return  # authenticated capability probe, not application
                    data.extend(block)
                if bytes(data) != bytes.fromhex(args.run):
                    raise ValueError("unexpected TLS application payload")
                reply = hashlib.sha256(data).digest()
                if drive(lambda: tls.write(reply)) != len(reply):
                    raise ValueError("short TLS peer response")
                record(kind="receipt", transcript=transcript, run=args.run)
            except (EOFError, ConnectionResetError, BrokenPipeError, TimeoutError, ssl.SSLEOFError):
                return
            except Exception as error:
                with lock:
                    errors.append(type(error).__name__)

    deadline = time.monotonic()+args.seconds
    with ThreadPoolExecutor(max_workers=8) as pool:
        ready()
        while not args.stop_file.exists():
            if errors or time.monotonic() >= deadline:
                raise ValueError("TLS fixture errors or deadline")
            try:
                child, addr = sock.accept()
            except TimeoutError:
                continue
            count += 1
            if count > 64:
                child.close()
                raise ValueError("TLS fixture connection cap")
            pool.submit(handler, child, addr)
    if errors:
        raise ValueError("TLS fixture handler failed")


def check_source(args, addr):
    if ipaddress.ip_address(addr[0]) != ipaddress.ip_address(args.guest_source):
        raise ValueError("unexpected physical source")


def stun_peer(sock, args, record, ready):
    stun = load_module("stun_fixture", "tests/e2e/independent_stun_live_modify.py")
    app_tx = bytes.fromhex(args.run)[:12]
    deadline = time.monotonic()+args.seconds
    count = 0
    ready()
    while not args.stop_file.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("STUN fixture deadline")
        try:
            data, addr = sock.recvfrom(1024)
        except TimeoutError:
            continue
        check_source(args, addr)
        count += 1
        if count > 64 or len(data) not in (20, 28):
            raise ValueError("STUN fixture request cap or shape")
        original = stun.request(data[8:20])
        shape = "direct" if data == original else "stun_fingerprint" if stun.fingerprint_ok(data, original) else "other"
        transcript = digest(original)
        allowed = shape == args.strategy
        record(kind="flight", shape=shape, transcript=transcript, allowed=allowed,
               source_port=addr[1])
        if not allowed:
            continue
        if data[8:20] == app_tx:
            # Valid but unrelated transaction must be discarded by the relay.
            other = bytes([app_tx[0]^1])+app_tx[1:]
            sock.sendto(stun.response(other, addr), addr)
        sock.sendto(stun.response(data[8:20], addr), addr)
        if data[8:20] == app_tx:
            record(kind="receipt", transcript=transcript, run=args.run)


def quic_peer(sock, args, record, ready):
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived, DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted, ConnectionTerminated
    version = quic_version(args.strategy)
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN,
                               supported_versions=[version], connection_id_length=12)
    config.load_cert_chain(str(args.cert), str(args.key))
    sessions, denied = {}, set()
    ready()
    deadline = time.monotonic()+args.seconds
    while not args.stop_file.exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("QUIC fixture deadline")
        now = time.monotonic()
        try:
            data, addr = sock.recvfrom(65535)
        except TimeoutError:
            data, addr = None, None
        if data is not None:
            check_source(args, addr)
            if addr not in sessions and addr not in denied:
                if len(sessions)+len(denied) >= 64:
                    raise ValueError("QUIC fixture connection cap")
                shape, transcript, item = quic_shape(data, version)
                allow = shape == "split"
                record(kind="flight", shape=args.strategy if allow else shape,
                       transcript=transcript, allowed=allow, source_port=addr[1])
                if not allow:
                    denied.add(addr)
                else:
                    conn = QuicConnection(configuration=config,
                                          original_destination_connection_id=item.destination_cid)
                    sessions[addr] = (conn, H3Connection(conn), transcript)
            if addr in sessions:
                sessions[addr][0].receive_datagram(data, addr, now=now)
        for address, (conn, h3, transcript) in list(sessions.items()):
            timer = conn.get_timer()
            if timer is not None and timer <= now:
                conn.handle_timer(now=now)
            while (event := conn.next_event()) is not None:
                if isinstance(event, ConnectionTerminated):
                    break
                if isinstance(event, HandshakeCompleted):
                    if event.alpn_protocol != "h3" or event.session_resumed:
                        raise ValueError("unexpected QUIC peer handshake")
                    record(kind="handshake", transcript=transcript)
                for item in h3.handle_event(event):
                    if isinstance(item, HeadersReceived):
                        headers = dict(item.headers)
                        if not item.stream_ended or headers.get(b":authority") != args.name.encode():
                            raise ValueError("wrong H3 request authority")
                        if headers.get(b":method") == b"HEAD" and headers.get(b":path") == b"/":
                            h3.send_headers(item.stream_id, [(b":status",b"200")],end_stream=True)
                        elif headers.get(b":method") == b"GET" and headers.get(b":path") == ("/"+args.run).encode():
                            h3.send_headers(item.stream_id, [(b":status",b"200")])
                            h3.send_data(item.stream_id, hashlib.sha256(bytes.fromhex(args.run)).digest(),end_stream=True)
                            record(kind="receipt", transcript=transcript, run=args.run)
                        else:
                            raise ValueError("unexpected H3 request")
                    elif isinstance(item, DataReceived) and item.data:
                        raise ValueError("unexpected H3 request body")
            for outgoing, target in conn.datagrams_to_send(now=now):
                if target != address or sock.sendto(outgoing, target) != len(outgoing):
                    raise ValueError("wrong QUIC reply")


def peer(args):
    import threading
    lock = threading.Lock()
    port = 3478 if args.strategy == "stun_fingerprint" else 443
    af = socket.AF_INET if args.family == 4 else socket.AF_INET6
    stream = args.strategy.startswith("tcp_")
    observer = load_module("packet_fixture", "drivers/windows/wintun/owner-peer.py")
    with contextlib.ExitStack() as stack:
        log = stack.enter_context(args.log.open("x", encoding="utf-8", buffering=1))
        sock = stack.enter_context(socket.socket(af, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM))
        capture = observer.PacketCapture(stack, args.capture_interface, args.packet_log,
                                         [ipaddress.ip_address(args.origin)], port)
        stop = threading.Event()
        errors = []

        def observe():
            try:
                while not stop.is_set():
                    if not capture.drain():
                        stop.wait(.005)
            except Exception as error:
                errors.append(error)
                stop.set()
        def record(**fields):
            with lock:
                log.write(json.dumps(fields,separators=(",",":"))+"\n")
                log.flush()
        if af == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if stream:
            # Sequential matrix cells reuse the same isolated origin:443.
            # TIME_WAIT from the preceding TLS session must not prevent
            # rebinding. SO_REUSEPORT is deliberately never enabled.
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        sock.bind((args.origin,port))
        sock.settimeout(.05)
        if stream:
            sock.listen(16)
        def ready():
            record(kind="ready", run=args.run, strategy=args.strategy, family=args.family,
                   phase=args.phase, ingress=args.ingress, name=args.name,
                   origin=args.origin, guest_source=args.guest_source, capture=capture.id)
            print("NATIVE_STRATEGY_PEER_READY",flush=True)

        worker = threading.Thread(target=observe)
        worker.start()
        try:
            if stream:
                tls_peer(sock,args,record,ready)
            elif args.strategy.startswith("quic_"):
                quic_peer(sock,args,record,ready)
            else:
                stun_peer(sock,args,record,ready)
        finally:
            stop.set()
            worker.join()
        if errors:
            raise ValueError("independent capture failed") from errors[0]
        capture.finish()
        record(kind="complete")


def verify(application, origin, packets, doh, sha256):
    if (not origin or origin[0].get("kind") != "ready" or origin[-1].get("kind") != "complete"
            or application.get("kind") != "application" or application.get("sha256") != sha256):
        raise ValueError("incomplete or wrong image evidence")
    start = origin[0]
    for key in ("run","phase","ingress","strategy","family","name"):
        if application.get(key) != start.get(key):
            raise ValueError("mixed native ingress evidence")
    phase, strategy, transcript = application["phase"], application["strategy"], application["transcript"]
    if (phase not in ("direct","modify") or strategy not in STRATEGIES
            or application["ingress"] not in ("proxy","tun") or application["family"] not in (4,6)
            or not re.fullmatch(r"[0-9a-f]{32}", application["run"])
            or not re.fullmatch(r"[0-9a-f]{64}", transcript)
            or application["run"] not in application["name"].split(".")
            or any(not re.fullmatch(r"[0-9a-f]{64}",application.get(field,""))
                   for field in ("policy_sha256","config_sha256","instance"))
            or type(application.get("revision")) is not int or application["revision"]<=0
            or application.get("success") is not (phase == "modify")):
        raise ValueError("invalid application outcome")
    flights, receipts, handshakes = [], [], set()
    accepted_flights = set()
    for row in origin[1:-1]:
        witness = row.get("transcript", "")
        if not re.fullmatch(r"[0-9a-f]{64}", witness):
            raise ValueError("invalid origin transcript")
        if row.get("kind") == "flight":
            if row.get("allowed") is not (row.get("shape") == strategy):
                raise ValueError("inconsistent independent filter")
            if row["allowed"]:
                if witness in accepted_flights:
                    raise ValueError("repeated accepted origin transcript")
                accepted_flights.add(witness)
            flights.append(row)
        elif row.get("kind") == "handshake":
            if (strategy == "stun_fingerprint" or witness not in accepted_flights
                    or witness in handshakes):
                raise ValueError("unbound or repeated origin handshake")
            handshakes.add(witness)
        elif row.get("kind") == "receipt":
            if (witness not in accepted_flights
                    or (strategy != "stun_fingerprint" and witness not in handshakes)):
                raise ValueError("application receipt precedes authenticated origin evidence")
            receipts.append(row)
        else:
            raise ValueError("unexpected origin evidence")
    protocol = "tcp" if strategy.startswith("tcp_") else "udp"
    port = 3478 if strategy == "stun_fingerprint" else 443
    capture = start.get("capture", "")
    if (not re.fullmatch(r"[0-9a-f]{32}",capture) or len(packets)<2
            or packets[0] != dict(kind="ready",capture=capture,port=port)
            or packets[-1].get("kind")!="complete" or packets[-1].get("capture")!=capture
            or type(packets[-1].get("drops")) is not int or packets[-1]["drops"]!=0
            or type(packets[-1].get("packets")) is not int
            or type(packets[-1].get("received")) is not int
            or packets[-1]["packets"]!=packets[-1]["received"] or packets[-1]["packets"]<len(packets)-2):
        raise ValueError("incomplete or lost physical packet evidence")
    ports = {row.get("source_port") for row in flights}
    if any(type(value) is not int or not 1<=value<=65535 for value in ports):
        raise ValueError("invalid origin tuple")
    observed, syns, payloads = set(), set(), set()
    for row in packets[1:-1]:
        source = row.get("source_port")
        if (row.get("kind")!="packet" or source not in ports or row.get("family")!=application["family"]
                or row.get("protocol")!=protocol or ipaddress.ip_address(row.get("source_ip",""))!=ipaddress.ip_address(start["guest_source"])
                or type(row.get("syn")) is not bool or type(row.get("payload_bytes")) is not int
                or row["payload_bytes"]<0 or (protocol=="udp" and row["syn"])):
            raise ValueError("unattributed physical packet")
        observed.add(source)
        if row["syn"]:
            syns.add(source)
        if row["payload_bytes"]:
            payloads.add(source)
    if observed!=ports or payloads!=ports or (protocol=="tcp" and syns!=ports):
        raise ValueError("missing physical first-flight packet controls")
    family = application["family"]
    if (len(doh)<4 or doh[0].get("kind")!="ready" or doh[-1].get("kind")!="complete"
            or doh[0].get("domain")!=application["name"] or doh[0].get("resolver")!=application.get("resolver")
            or ipaddress.ip_address(doh[0].get("bind",""))!=ipaddress.ip_address(application.get("resolver_bootstrap",""))
            or ipaddress.ip_address(doh[0]["bind"])==ipaddress.ip_address(start["origin"])
            or ipaddress.ip_address(doh[0].get(f"answer{family}") or "")!=ipaddress.ip_address(start["origin"])
            or doh[0].get("answer6" if family==4 else "answer4") is not None):
        raise ValueError("missing exact-family protected DoH")
    counts = collections.Counter()
    for row in doh[1:-1]:
        if row.get("kind")!="query" or row.get("qtype") not in (1,28):
            raise ValueError("unexpected DoH query")
        counts[row["qtype"]]+=1
    if not counts[1] or not counts[28] or doh[-1].get("a")!=counts[1] or doh[-1].get("aaaa")!=counts[28]:
        raise ValueError("incomplete protected DoH evidence")
    matching = [row for row in flights if row["transcript"] == transcript]
    wanted = strategy if phase == "modify" else "direct"
    if len(matching) != 1 or any(row["shape"] != wanted for row in matching):
        raise ValueError("application original transcript not observed in expected wire shape")
    if phase == "modify":
        if receipts != [dict(kind="receipt", transcript=transcript, run=application["run"])]:
            raise ValueError("missing or duplicate application receipt")
        if strategy != "stun_fingerprint" and transcript not in handshakes:
            raise ValueError("missing authenticated origin handshake")
    elif receipts or handshakes or any(row["allowed"] for row in flights):
        raise ValueError("Direct control unexpectedly admitted")


def read_rows(path):
    if path.stat().st_size>1024*1024:
        raise ValueError("oversized evidence")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def verify_case(directory, sha256):
    app_rows = read_rows(directory/"app.json")
    if len(app_rows)!=1:
        raise ValueError("expected exactly one application receipt")
    application = app_rows[0]
    origin = read_rows(directory/"peer.jsonl")
    verify(application, origin, read_rows(directory/"packets.jsonl"), read_rows(directory/"doh.jsonl"), sha256)
    return application, origin[0]


def check_guest_release(application, capture, policy_sha256=None):
    if (application.get("owner_released") is not True
            or not re.fullmatch(r"[0-9a-f]{32}", capture or "")
            or application.get("peer_capture") != capture
            or (policy_sha256 is not None
                and application.get("policy_sha256") != policy_sha256)):
        raise ValueError("missing exact guest lifecycle or reviewed policy evidence")


def verify_matrix(directory, sha256, cases):
    """Revalidate all evidence against the exact, previously validated plan."""
    planned = {(case["ingress"], case["strategy"], case["family"], case["phase"]): case
               for case in cases}
    expected = {(i,s,f,p) for i in ("proxy","tun") for s in STRATEGIES
                for f in (4,6) for p in ("direct","modify")}
    if len(cases) != len(expected) or planned.keys() != expected:
        raise ValueError("matrix evidence requires the complete reviewed plan")
    seen_runs, seen_captures, seen_names = set(), set(), set()
    count = 0
    for ingress in ("proxy","tun"):
        for strategy in STRATEGIES:
            for family in (4,6):
                comparison = None
                for phase in ("direct","modify"):
                    app, peer = verify_case(directory/f"{ingress}-{strategy}-v{family}-{phase}",sha256)
                    case = planned[ingress,strategy,family,phase]
                    check_guest_release(app, peer["capture"], case["policy_sha256"])
                    if (app["ingress"],app["strategy"],app["family"],app["phase"])!=(ingress,strategy,family,phase):
                        raise ValueError("mislabelled matrix case")
                    if (any(app.get(k) != case[k] for k in ("run","name","resolver"))
                            or ipaddress.ip_address(peer["origin"]) != ipaddress.ip_address(case["origin"])
                            or ipaddress.ip_address(peer["guest_source"]) != ipaddress.ip_address(case["guest_source"])
                            or ipaddress.ip_address(app["resolver_bootstrap"]) != ipaddress.ip_address(case["resolver_bind"])):
                        raise ValueError("matrix evidence differs from reviewed case plan")
                    if app["run"] in seen_runs or app["name"] in seen_names or peer["capture"] in seen_captures:
                        raise ValueError("reused matrix identity")
                    seen_runs.add(app["run"])
                    seen_names.add(app["name"])
                    seen_captures.add(peer["capture"])
                    path = (ipaddress.ip_address(peer["origin"]),
                            ipaddress.ip_address(peer["guest_source"]), app["resolver"],
                            ipaddress.ip_address(app["resolver_bootstrap"]))
                    if comparison is not None and comparison != path:
                        raise ValueError("Direct/Modify did not use the same physical path and resolver")
                    comparison = path
                    count+=1
    return count


def matrix_plan(document):
    """Validate the existing 48-case matrix before starting any observer."""
    sha=document["sha256"]
    cases=document["cases"]
    if not re.fullmatch(r"[0-9a-f]{64}",sha) or not isinstance(cases,list) or len(cases)!=48:
        raise ValueError("expected exact image and all 48 cases")
    expected={(i,s,f,p) for i in ("proxy","tun") for s in STRATEGIES
              for f in (4,6) for p in ("direct","modify")}
    seen, runs, names, pairs = set(),set(),set(),{}
    for case in cases:
        key=tuple(case[k] for k in ("ingress","strategy","family","phase"))
        if key not in expected or key in seen:
            raise ValueError("duplicate or unknown matrix cell")
        seen.add(key)
        run,name=case["run"],case["name"]
        if (not re.fullmatch(r"[0-9a-f]{32}",run) or not product_hostname(name)
                or run not in name.split(".") or run in runs or name in names):
            raise ValueError("invalid or reused case identity")
        runs.add(run)
        names.add(name)
        origin=public_class_address(case["origin"])
        source=ipaddress.ip_address(case["guest_source"])
        resolver=public_class_address(case["resolver_bind"])
        if (origin.version!=key[2] or source.version!=key[2] or origin==resolver
                or source.is_unspecified or source.is_multicast or source.is_loopback
                or not product_hostname(case["resolver"]) or name==case["resolver"]):
            raise ValueError("invalid isolated path")
        route=(origin,source,resolver,case["resolver"],case["capture_interface"])
        if key[:3] in pairs and pairs[key[:3]]!=route:
            raise ValueError("Direct/Modify path differs")
        pairs[key[:3]]=route
        if not re.fullmatch(r"[0-9a-f]{64}",case["policy_sha256"]):
            raise ValueError("missing reviewed policy")
    return sha,cases


def peer_matrix(args):
    if args.plan.stat().st_size>1024*1024 or not args.directory.is_dir():
        raise ValueError("bounded matrix plan and existing out-of-band directory required")
    plan_bytes=args.plan.read_bytes()
    sha,cases=matrix_plan(json.loads(plan_bytes))
    if (args.directory/"matrix-complete.json").exists():
        raise ValueError("stale matrix completion")
    for case in cases:
        name=f"{case['ingress']}-{case['strategy']}-v{case['family']}-{case['phase']}"
        fields={k:case[k] for k in ("run","name","origin","guest_source","ingress",
                "phase","strategy","family","resolver","resolver_bind","capture_interface")}
        fields.update({k:Path(case[k]) for k in ("cert","key","resolver_cert","resolver_key")})
        peer_suite(argparse.Namespace(**fields,sha256=sha,seconds=args.seconds,
                                       policy_sha256=case["policy_sha256"],
                                       directory=args.directory/name))
    count=verify_matrix(args.directory,sha,cases)
    temporary=args.directory/"matrix-complete.pending"
    with temporary.open("x",encoding="utf-8") as output:
        json.dump(dict(sha256=sha,plan_sha256=digest(plan_bytes),cases=count),output)
        output.write("\n")
    temporary.rename(args.directory/"matrix-complete.json")
    print(f"NATIVE_STRATEGY_APPLICATION_PEER_MATRIX_OK: {count} cases",flush=True)


def peer_suite(args):
    """Own both observers for one case; app.json is handed in from Windows."""
    if sys.platform != "linux":
        raise ValueError("peer suite requires the isolated Linux observer")
    if not 10 <= args.seconds <= 840 or not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        raise ValueError("invalid suite deadline or image digest")
    origin = public_class_address(args.origin)
    resolver = public_class_address(args.resolver_bind)
    if origin == resolver or not product_hostname(args.resolver) or args.resolver == args.name:
        raise ValueError("resolver and origin must have distinct identities")
    directory = args.directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    stop_file = directory / "stop"
    common = ["--isolated-fixture", "--stop-file", str(stop_file),
              "--seconds", str(args.seconds+30)]
    peer_cmd = [sys.executable, str(Path(__file__).resolve()), "peer", *common]
    for key in ("run", "phase", "ingress", "strategy", "family", "name",
                "origin", "guest_source", "capture_interface", "cert", "key"):
        peer_cmd.extend(["--"+key.replace("_","-"), str(getattr(args,key))])
    peer_cmd += ["--log", str(directory/"peer.jsonl"),
                 "--packet-log", str(directory/"packets.jsonl")]
    # The unselected answer is syntactically valid but suppressed by only-family.
    doh_cmd = [sys.executable, str(Path(__file__).with_name("owner-doh.py").resolve()),
               *common, "--bind", str(resolver), "--resolver", args.resolver,
               "--domain", args.name, "--only-family", str(args.family),
               "--answer4", str(origin) if args.family==4 else "0.0.0.0",
               "--answer6", str(origin) if args.family==6 else "::",
               "--cert", str(args.resolver_cert), "--key", str(args.resolver_key),
               "--log", str(directory/"doh.jsonl")]
    deadline = time.monotonic()+args.seconds
    with contextlib.ExitStack() as stack:
        processes = []
        try:
            for label, command in (("peer",peer_cmd),("doh",doh_cmd)):
                output = stack.enter_context((directory/(label+".stderr")).open("xb"))
                processes.append(subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT))
            while True:
                if any(process.poll() is not None for process in processes):
                    raise RuntimeError("observer exited before completion; inspect observer logs")
                if time.monotonic() >= deadline:
                    raise TimeoutError("peer suite readiness deadline")
                ready = []
                for filename in ("peer.jsonl","packets.jsonl","doh.jsonl"):
                    path = directory/filename
                    if path.exists():
                        with path.open(encoding="utf-8") as handle:
                            line = handle.readline()
                        if line.endswith("\n"):
                            ready.append(json.loads(line).get("kind")=="ready")
                if ready == [True,True,True]:
                    break
                time.sleep(.05)
            # Publish the exact initialized peer identity only after all
            # observers have announced readiness. A fresh directory and
            # atomic rename are the inter-process handoff.
            with (directory/"peer.jsonl").open(encoding="utf-8") as handle:
                ready_row=json.loads(handle.readline())
            with (directory/"doh.jsonl").open(encoding="utf-8") as handle:
                doh_ready=json.loads(handle.readline())
            with (directory/"packets.jsonl").open(encoding="utf-8") as handle:
                packet_ready=json.loads(handle.readline())
            if (any(ready_row.get(k)!=getattr(args,k) for k in
                    ("run","phase","ingress","strategy","family","name","origin","guest_source"))
                    or not re.fullmatch(r"[0-9a-f]{32}",ready_row.get("capture",""))
                    or packet_ready!=dict(kind="ready",capture=ready_row["capture"],
                                         port=3478 if args.strategy=="stun_fingerprint" else 443)
                    or doh_ready.get("resolver")!=args.resolver or doh_ready.get("domain")!=args.name
                    or ipaddress.ip_address(doh_ready.get("bind",""))!=resolver
                    or ipaddress.ip_address(doh_ready.get(f"answer{args.family}") or "")!=origin
                    or doh_ready.get("answer6" if args.family==4 else "answer4") is not None):
                raise ValueError("observer readiness differs from exact planned path")
            ready_row.update(sha256=args.sha256,resolver=args.resolver,resolver_bootstrap=str(resolver))
            ready_tmp = directory/"suite-ready.pending"
            ready_tmp.write_text(json.dumps(ready_row)+"\n",encoding="utf-8")
            ready_tmp.rename(directory/"suite-ready.json")
            print("NATIVE_PEER_SUITE_READY",flush=True)
            # Transfer app.json atomically into this fresh directory only after
            # the Windows app exits successfully and the owner is disconnected.
            while not (directory/"app.json").is_file():
                if any(process.poll() is not None for process in processes):
                    raise RuntimeError("observer exited while waiting for Windows evidence")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Windows evidence deadline")
                time.sleep(.05)
            application = read_rows(directory/"app.json")
            if len(application)!=1 or any(application[0].get(key)!=getattr(args,key)
                    for key in ("run","phase","ingress","strategy","family","name","sha256")):
                raise ValueError("unexpected Windows case evidence")
            check_guest_release(application[0], ready_row.get("capture"),
                                getattr(args, "policy_sha256", None))
            if any(process.poll() is not None for process in processes):
                raise RuntimeError("observer exited before explicit stop")
            stop_file.touch(exist_ok=False)
            for process in processes:
                if process.wait(timeout=20)!=0:
                    raise RuntimeError("observer failed; inspect observer logs")
            verify_case(directory,args.sha256)
            result_tmp=directory/"suite-complete.pending"
            result_tmp.write_text(json.dumps(dict(run=args.run,capture=ready_row["capture"],
                sha256=args.sha256,app_sha256=digest((directory/"app.json").read_bytes()),
                verified=True))+"\n",encoding="utf-8")
            result_tmp.rename(directory/"suite-complete.json")
            print("NATIVE_PEER_SUITE_OK",flush=True)
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command",required=True)
    for command in ("app","peer","peer-suite"):
        item = sub.add_parser(command)
        item.add_argument("--isolated-fixture",required=True,action="store_true")
        item.add_argument("--run",required=True)
        item.add_argument("--phase",choices=("direct","modify"),required=True)
        item.add_argument("--ingress",choices=("proxy","tun"),required=True)
        item.add_argument("--strategy",choices=STRATEGIES,required=True)
        item.add_argument("--family",choices=(4,6),type=int,required=True)
        for key in ("name","origin","guest-source"):
            item.add_argument("--"+key,required=True)
        if command != "peer-suite":
            item.add_argument("--log",type=Path,required=True)
        if command == "app":
            item.add_argument("--image",type=Path,required=True)
            item.add_argument("--config",type=Path,required=True)
            item.add_argument("--policy-sha256",required=True)
            item.add_argument("--sha256",required=True)
            item.add_argument("--ca",type=Path,required=True)
            item.add_argument("--http-port",type=int,default=8080)
            item.add_argument("--socks-port",type=int,default=1080)
        else:
            for key in ("cert","key"):
                item.add_argument("--"+key,type=Path,required=True)
            item.add_argument("--seconds",type=int,default=120)
            item.add_argument("--capture-interface",required=True)
            if command == "peer":
                for key in ("stop-file","packet-log"):
                    item.add_argument("--"+key,type=Path,required=True)
            else:
                for key in ("directory","resolver-cert","resolver-key"):
                    item.add_argument("--"+key,type=Path,required=True)
                for key in ("resolver","resolver-bind","sha256"):
                    item.add_argument("--"+key,required=True)
    item = sub.add_parser("verify")
    item.add_argument("--directory",type=Path,required=True)
    item.add_argument("--sha256",required=True)
    matrix = sub.add_parser("verify-matrix")
    matrix.add_argument("--directory",type=Path,required=True)
    matrix.add_argument("--sha256",required=True)
    matrix.add_argument("--plan",type=Path,required=True,
                        help="original reviewed 48-case plan; never infer it from evidence")
    suite = sub.add_parser("peer-matrix")
    suite.add_argument("--isolated-fixture",required=True,action="store_true")
    suite.add_argument("--plan",type=Path,required=True)
    suite.add_argument("--directory",type=Path,required=True)
    suite.add_argument("--seconds",type=int,default=360)
    args = parser.parse_args()
    if args.command=="peer-matrix":
        peer_matrix(args)
        return
    if args.command in ("verify","verify-matrix"):
        if not re.fullmatch(r"[0-9a-f]{64}",args.sha256):
            raise ValueError("invalid evidence")
        if args.command=="verify":
            verify_case(args.directory,args.sha256)
            print("NATIVE_STRATEGY_APPLICATION_PEER_PACKET_OK")
        else:
            if args.plan.stat().st_size>1024*1024:
                raise ValueError("oversized reviewed matrix plan")
            sha,cases=matrix_plan(json.loads(args.plan.read_bytes()))
            if sha!=args.sha256:
                raise ValueError("reviewed plan image differs from expected image")
            count=verify_matrix(args.directory,sha,cases)
            print(f"NATIVE_STRATEGY_APPLICATION_PEER_MATRIX_OK: {count} cases")
        return
    if (not re.fullmatch(r"[0-9a-f]{32}",args.run) or args.run not in args.name.split(".")
            or not product_hostname(args.name)
            or any(ipaddress.ip_address(raw).version != args.family or ipaddress.ip_address(raw).is_loopback
                   or ipaddress.ip_address(raw).is_multicast or ipaddress.ip_address(raw).is_unspecified
                   for raw in (args.origin,args.guest_source))):
        raise ValueError("invalid isolated case identity")
    public_class_address(args.origin)
    if args.command == "app":
        app(args)
    elif args.command == "peer-suite":
        peer_suite(args)
    else:
        if not 1 <= args.seconds <= 900 or args.stop_file.exists():
            raise ValueError("invalid fixture deadline or stale stop file")
        peer(args)


if __name__ == "__main__":
    main()
