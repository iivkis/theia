"""Pinned aioquic reference for the native QUIC core. Loopback only."""
import asyncio
from pathlib import Path
import socket
import ssl
import sys

from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.asyncio.server import QuicServer
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import ACK_FRAME_CAPACITY
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import QuicFrameType, QuicProtocolVersion, pull_ack_frame, push_ack_frame

REQUEST = b"independent request"
RESPONSE = b"independent response"
VERSIONS = [QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2]


def configuration(directory, version, client):
    cfg = QuicConfiguration(
        is_client=client, alpn_protocols=H3_ALPN,
        supported_versions=[version], connection_id_length=12,
        max_datagram_size=1200)
    if client:
        cfg.server_name = "localhost"
        cfg.verify_mode = ssl.CERT_REQUIRED
        cfg.load_verify_locations(cafile=str(directory / "cert.pem"))
    else:
        cfg.load_cert_chain(str(directory / "cert.pem"), str(directory / "key.pem"))
    return cfg


class EcnSocket(socket.socket):
    """Linux selector UDP socket: read the kernel's actual IPv4 TOS."""
    def __init__(self):
        super().__init__(socket.AF_INET, socket.SOCK_DGRAM)
        self.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
        self.bind(("127.0.0.1", 0))
        self.setblocking(False)
        self.mark = None

    def recvfrom(self, size, flags=0):
        data, control, status, addr = self.recvmsg(size, socket.CMSG_SPACE(1), flags)
        assert not status & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
        marks = [value[0] & 3 for level, kind, value in control
                 if level == socket.IPPROTO_IP and kind == socket.IP_TOS]
        assert len(marks) == 1, control
        self.mark = marks[0]
        return data, addr


class Server(QuicConnectionProtocol):
    def __init__(self, *args, seen, errors, label, pmtud, evidence, oracle, ecn_evidence, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.requests = {}
        self.seen = seen
        self.errors = errors
        self.label = label
        self.pmtud = pmtud
        self.evidence = evidence
        self.probes = []
        self.pending_response = None
        self.oracle = oracle
        self.ecn_evidence = ecn_evidence
        self.ect0 = 0
        self.after_second = None
        self.completed = 0
        self.paths = [b"/interop", b"/ecn-confirmed", b"/ecn-fallback"] if oracle is not None else [b"/interop"]

    def datagram_received(self, data, addr):
        # Independent wire oracle: inspect actual UDP payload lengths at
        # the reference peer, not the native scheduler's internal state.
        # Requests are tiny; a >1200-byte short-header datagram in this
        # phase is a padded path probe. Drop the first one only for v2.
        try:
            if self.oracle is not None and not data[0] & 0x80:
                assert self.oracle.mark in (0, 2), self.oracle.mark
                self.ect0 += self.oracle.mark == 2
            if self.pmtud and len(self.probes) < (3 if self.label else 2) and len(data) > 1200 and not data[0] & 0x80:
                size = len(data)
                assert 1200 < size <= 1452, size
                self.probes.append(size)
                if self.label and len(self.probes) == 1:
                    return
                if self.label and len(self.probes) == 2:
                    assert size == self.probes[0], self.probes
                elif len(self.probes) > 1:
                    assert size > self.probes[-2], self.probes
            # Only the independent QUIC stack decrypts and ACKs a probe.
            super().datagram_received(data, addr)
            self.maybe_respond()
        except Exception as exc:
            self.errors.append(repr(exc))
            self.close()

    def maybe_respond(self):
        if self.pending_response is None:
            return
        if self.pmtud and self.completed == 0:
            needed = 3 if self.label else 2
            if len(self.probes) < needed:
                return
            assert self.label not in self.evidence
            self.evidence[self.label] = tuple(self.probes)
        stream = self.pending_response
        self.pending_response = None
        self.completed += 1
        if self.oracle is not None:
            # aioquic 1.2.0 sends ordinary ACKs, not ACK_ECN. After
            # two completed requests there must have been actual ECT(0)
            # traffic; a third request must use Not-ECT after fallback.
            if self.completed == 2:
                assert self.ect0 > 0, "native sender never tried ECN"
                self.after_second = self.ect0
            elif self.completed == 3:
                assert self.ect0 == self.after_second, "ECT after ordinary ACK fallback"
                assert self.label not in self.ecn_evidence
                self.ecn_evidence[self.label] = self.ect0
        if self.completed == (3 if self.oracle is not None else 1):
            assert self.label not in self.seen
            self.seen.add(self.label)
        self.http.send_headers(stream, [(b":status", b"200")])
        self.http.send_data(stream, RESPONSE, end_stream=True)
        self.transmit()

    def quic_event_received(self, event):
        try:
            for item in self.http.handle_event(event):
                if isinstance(item, HeadersReceived):
                    headers = dict(item.headers)
                    assert headers[b":method"] == b"POST"
                    assert self.completed < len(self.paths)
                    assert headers[b":path"] == self.paths[self.completed]
                    assert not self.requests and self.pending_response is None
                    self.requests[item.stream_id] = bytearray()
                elif isinstance(item, DataReceived):
                    self.requests[item.stream_id].extend(item.data)
                else:
                    continue
                if item.stream_ended:
                    assert bytes(self.requests.pop(item.stream_id)) == REQUEST
                    assert self.pending_response is None
                    assert self.label not in self.seen
                    self.pending_response = item.stream_id
                    self.maybe_respond()
        except Exception as exc:
            self.errors.append(repr(exc))
            self.close()


class FeedbackServer(Server):
    """Test-only ACK_ECN writer on the pinned independent QUIC stack.

    Real kernel ECT0 marks are associated with newly authenticated application
    packet numbers. One marked packet is deliberately reported as CE to model
    a congested path; one impossible cumulative report tests safe fallback.
    This is not a general-purpose ECN implementation in aioquic.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.paths = [b"/ecn-positive/clean", b"/ecn-positive/ce",
                      b"/ecn-positive/invalid", b"/ecn-positive/fallback",
                      b"/ecn-positive/reuse"]
        self.marked = set()
        self.counts = [0, 0, 0]
        self.reported = (0, 0, 0)
        self.injected = False
        self.forged = False
        self.baseline = 0
        self.wire_ect0 = 0
        self.wire_baseline = 0
        self.original_ack = self._quic._write_ack_frame
        self._quic._write_ack_frame = self.write_ecn_ack

    def application_numbers(self):
        space = self._quic._spaces.get(tls.Epoch.ONE_RTT)
        if space is None:
            return set()
        assert sum(len(span) for span in space.ack_queue) <= 4096
        return {pn for span in space.ack_queue for pn in span}

    def datagram_received(self, data, addr):
        try:
            short = not data[0] & 0x80
            before = self.application_numbers() if short else set()
            self._quic.receive_datagram(data, addr, now=self._loop.time())
            if short:
                assert self.oracle.mark in (0, 2), self.oracle.mark
                self.wire_ect0 += self.oracle.mark == 2
                fresh = self.application_numbers() - before - self.marked
                assert len(fresh) <= 1, fresh
                if self.oracle.mark == 2 and fresh:
                    self.marked.update(fresh)
                    assert len(self.marked) <= 4096
                    if self.completed == 1 and not self.injected:
                        self.counts[2] += 1
                        self.injected = True
                    else:
                        self.counts[0] += 1
            self._process_events()
            self.transmit()
        except Exception as exc:
            self.errors.append(repr(exc))
            self.close()

    def write_ecn_ack(self, builder, space, now):
        if space is not self._quic._spaces.get(tls.Epoch.ONE_RTT) or not any(self.counts):
            return self.original_ack(builder, space, now)
        counts = tuple(self.counts)
        forge = self.forged or (self.completed == 2 and len(self.marked) > self.baseline)
        if forge:
            counts = (1 << 20, 0, counts[2])
        delay = int((now - space.largest_received_time) * 1000000) >> self._quic._local_ack_delay_exponent
        buf = builder.start_frame(
            QuicFrameType.ACK_ECN, capacity=ACK_FRAME_CAPACITY + 24,
            handler=self._quic._on_ack_delivery,
            handler_args=(space, space.largest_received_packet))
        ranges = push_ack_frame(buf, space.ack_queue, delay)
        for count in counts:
            buf.push_uint_var(count)
        space.ack_at = None
        self.reported = counts
        self.forged = forge
        if ranges > 1 and builder.packet_number % 8 == 0:
            self._quic._write_ping_frame(builder, comment="ACK-of-ACK trigger")

    def transmit(self):
        super().transmit()
        # A timer-driven ACK must be emitted before releasing the next
        # application response; the next request is the causal barrier.
        self.maybe_respond()

    def maybe_respond(self):
        if self.pending_response is None:
            return
        if self.completed == 0 and not self.reported[0]:
            return
        if self.completed == 1 and not self.reported[2]:
            return
        if self.completed == 2 and not self.forged:
            return
        if self.completed == 4:
            assert len(self.marked) == self.baseline, "authenticated ECT after invalid ACK_ECN"
            assert self.wire_ect0 == self.wire_baseline, "wire ECT after invalid ACK_ECN"
            assert self.label not in self.ecn_evidence
            self.ecn_evidence[self.label] = (tuple(self.counts), self.reported)
            self.seen.add(self.label)
        stream = self.pending_response
        self.pending_response = None
        self.completed += 1
        self.baseline = len(self.marked)
        self.wire_baseline = self.wire_ect0
        self.http.send_headers(stream, [(b":status", b"200")])
        self.http.send_data(stream, RESPONSE, end_stream=True)
        self.transmit()


class BlackholeServer(QuicConnectionProtocol):
    """Independent size-selective UDP loss, followed by exact raw stream reuse.

    The first larger packet is a probe, because the only application data
    is the small barrier. A second larger probe proves the first was ACKed.
    From that point on, all short-header packets above 1200 bytes are lost.
    No native scheduler state or expected MTU is read from the test subject.
    """
    def __init__(self, *args, label, seen, errors, evidence, **kwargs):
        super().__init__(*args, **kwargs)
        self.label = label
        self.seen = seen
        self.errors = errors
        self.evidence = evidence
        self.probes = []
        self.drops = []
        self.data = {}
        self.barrier = False
        self.armed = False
        self.recovered = False
        self.data_drops = None

    def datagram_received(self, data, addr):
        try:
            if len(data) > 1200 and not data[0] & 0x80:
                if self.armed:
                    assert len(self.drops) < 128, self.drops
                    self.drops.append(len(data))
                    return
                self.probes.append(len(data))
                if len(self.probes) == 2:
                    assert self.probes[0] == 1326
                    assert self.probes[1] > self.probes[0]
                    assert self.barrier
                    self.armed = True
                    self._quic.send_stream_data(0, b"size loss armed", end_stream=True)
                    self.transmit()
                    return
            super().datagram_received(data, addr)
        except Exception as exc:
            self.errors.append(repr(exc))
            self.close()

    def quic_event_received(self, event):
        if not isinstance(event, StreamDataReceived):
            return
        assert event.stream_id in (0, 4, 8), event.stream_id
        body = self.data.setdefault(event.stream_id, bytearray())
        body.extend(event.data)
        if event.stream_id == 0:
            expected = b"arm size loss"
        elif event.stream_id == 4:
            assert self.armed
            expected = b"".join(bytes([0x21 + i]) * (630 if i < 6 else 900)
                                for i in range(9))
        else:
            assert self.recovered
            expected = b"\x71" * 630 + b"\x72" * 630
        assert expected.startswith(body)
        if not event.end_stream:
            return
        assert bytes(body) == expected
        if event.stream_id == 0:
            assert not self.barrier
            self.barrier = True
        elif event.stream_id == 4:
            assert not self.recovered
            # 12-byte reference CID, 4-byte PN and 16-byte AEAD tag;
            # length-delimited STREAM frames with 630-byte payloads.
            # These sizes are distinct from the discovered probe lengths.
            self.data_drops = sum(n in (1304, 1305) for n in self.drops)
            assert self.data_drops >= 3, self.drops
            self.recovered = True
            self._quic.send_stream_data(4, b"blackhole recovered", end_stream=True)
        else:
            assert sum(n in (1304, 1305) for n in self.drops) == self.data_drops, self.drops
            assert self.label not in self.seen
            self.evidence[self.label] = (tuple(self.probes), tuple(self.drops))
            self.seen.add(self.label)
            self._quic.send_stream_data(8, b"base reuse", end_stream=True)


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.response = asyncio.get_running_loop().create_future()
        self.body = bytearray()
        self.status = None
        self.stream = None
        self.ack_ecn = []

    async def check_ecn_feedback(self):
        # Pinned aioquic independently authenticates and decodes packets.
        # Its ACK handler discards ECN counters; observe them before handing
        # the same buffer back to the original handler, without altering ACKs.
        handlers = self._quic._QuicConnection__frame_handlers
        original, epochs = handlers[QuicFrameType.ACK_ECN]

        def observe(context, frame_type, buf):
            offset = buf.tell()
            ranges, _ = pull_ack_frame(buf)
            counts = tuple(buf.pull_uint_var() for _ in range(3))
            self.ack_ecn.append((ranges[-1].stop - 1, counts))
            buf.seek(offset)
            original(context, frame_type, buf)

        handlers[QuicFrameType.ACK_ECN] = (observe, epochs)
        sock = self._transport.get_extra_info("socket")
        try:
            # Drain handshake/control activity first. Each subsequent ping
            # is authenticated and acknowledged before changing the IP mark.
            await asyncio.wait_for(self.ping(), 3)
            previous = (0, 0, 0)
            for index, mark in enumerate((2, 1, 3)):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, mark)
                await asyncio.wait_for(self.ping(), 3)
                assert self.ack_ecn, "native peer omitted ACK_ECN"
                current = max(self.ack_ecn, key=lambda item: item[0])[1]
                assert all(a >= b for a, b in zip(current, previous)), (previous, current)
                assert current[index] > previous[index], (mark, previous, current)
                previous = current
            print(f"Independent authenticated ACK_ECN counters: {previous}", flush=True)
        finally:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 0)
            handlers[QuicFrameType.ACK_ECN] = (original, epochs)

    async def request(self):
        self.stream = self._quic.get_next_available_stream_id()
        self.http.send_headers(self.stream, [
            (b":method", b"POST"), (b":scheme", b"https"),
            (b":authority", b"localhost"), (b":path", b"/interop")])
        self.http.send_data(self.stream, REQUEST, end_stream=True)
        self.transmit()
        await asyncio.wait_for(self.response, 12)

    def quic_event_received(self, event):
        try:
            for item in self.http.handle_event(event):
                if not isinstance(item, (HeadersReceived, DataReceived)):
                    continue
                assert item.stream_id == self.stream
                if isinstance(item, HeadersReceived):
                    self.status = dict(item.headers)[b":status"]
                else:
                    self.body.extend(item.data)
                if item.stream_ended:
                    assert self.status == b"200"
                    assert bytes(self.body) == RESPONSE
                    if not self.response.done():
                        self.response.set_result(None)
        except Exception as exc:
            if not self.response.done():
                self.response.set_exception(exc)
            self.close()


async def serve_both(directory, pmtud=False):
    seen, errors, servers, evidence, ecn_evidence = set(), [], [], {}, {}
    positive_seen, positive_evidence = set(), {}
    blackhole_seen, blackhole_evidence = set(), {}
    ecn = pmtud and sys.platform == "linux"
    try:
        for i, version in enumerate(VERSIONS):
            oracle = EcnSocket() if ecn else None

            def factory(*args, label=i, oracle=oracle, **kwargs):
                return Server(*args, seen=seen, errors=errors, label=label,
                              pmtud=pmtud, evidence=evidence, oracle=oracle,
                              ecn_evidence=ecn_evidence, **kwargs)

            cfg = configuration(directory, version, False)
            if oracle is None:
                server = await serve("127.0.0.1", 0, configuration=cfg,
                                     create_protocol=factory, retry=True)
            else:
                try:
                    _, server = await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: QuicServer(configuration=cfg, create_protocol=factory, retry=True),
                        sock=oracle)
                except BaseException:
                    oracle.close()
                    raise
            servers.append(server)
        if ecn:
            for i, version in enumerate(VERSIONS):
                oracle = EcnSocket()

                def factory(*args, label=i, oracle=oracle, **kwargs):
                    return FeedbackServer(*args, seen=positive_seen, errors=errors,
                                          label=label, pmtud=False, evidence={},
                                          oracle=oracle, ecn_evidence=positive_evidence, **kwargs)

                cfg = configuration(directory, version, False)
                try:
                    _, server = await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: QuicServer(configuration=cfg, create_protocol=factory, retry=True),
                        sock=oracle)
                except BaseException:
                    oracle.close()
                    raise
                servers.append(server)
        if pmtud:
            for i, version in enumerate(VERSIONS):
                def factory(*args, label=i, **kwargs):
                    return BlackholeServer(*args, label=label, seen=blackhole_seen,
                                           errors=errors, evidence=blackhole_evidence, **kwargs)

                cfg = configuration(directory, version, False)
                servers.append(await serve("127.0.0.1", 0, configuration=cfg,
                                           create_protocol=factory, retry=True))
        ports = [server._transport.get_extra_info("sockname")[1] for server in servers]
        temp = directory / "ready.tmp"
        temp.write_text("\n".join(map(str, ports)), encoding="ascii")
        temp.replace(directory / "ready")
        while not (directory / "done").exists():
            await asyncio.sleep(.02)
        assert not errors, errors
        assert seen == {0, 1}, seen
        if pmtud:
            assert set(evidence) == {0, 1}, evidence
            assert len(evidence[0]) == 2 and evidence[0][0] < evidence[0][1]
            assert len(evidence[1]) == 3 and evidence[1][0] == evidence[1][1] < evidence[1][2]
            print(f"Independent UDP probe evidence: v1={evidence[0]}, v2={evidence[1]}", flush=True)
            assert blackhole_seen == {0, 1}, blackhole_seen
            assert set(blackhole_evidence) == {0, 1}, blackhole_evidence
            print(f"Independent persistent UDP size loss and base reuse: {blackhole_evidence}", flush=True)
        if ecn:
            assert set(ecn_evidence) == {0, 1}, ecn_evidence
            print(f"Independent ECT0 then Not-ECT fallback: {ecn_evidence}", flush=True)
            assert positive_seen == {0, 1}, positive_seen
            assert set(positive_evidence) == {0, 1}, positive_evidence
            print(f"Independent positive ECN, injected CE and invalid-counter fallback: {positive_evidence}", flush=True)
    finally:
        for server in servers:
            server.close()


async def client_one(directory, port, version):
    async with connect("127.0.0.1", port,
            configuration=configuration(directory, VERSIONS[version-1], True),
            create_protocol=Client) as protocol:
        if sys.platform == "linux":
            await protocol.check_ecn_feedback()
        await protocol.request()


if __name__ == "__main__":
    mode, directory = sys.argv[1:3]
    if mode == "serve":
        assert sys.argv[3:] in ([], ["pmtud"])
        asyncio.run(asyncio.wait_for(serve_both(Path(directory), sys.argv[3:] == ["pmtud"]), 50))
    elif mode == "client":
        asyncio.run(asyncio.wait_for(client_one(Path(directory), int(sys.argv[3]), int(sys.argv[4])), 18))
    else:
        raise ValueError(mode)
