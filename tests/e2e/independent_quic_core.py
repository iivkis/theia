"""Pinned aioquic reference for the native QUIC core. Loopback only."""
import asyncio
from pathlib import Path
import ssl
import sys

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion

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


class Server(QuicConnectionProtocol):
    def __init__(self, *args, seen, errors, label, pmtud, evidence, **kwargs):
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

    def datagram_received(self, data, addr):
        # Independent wire oracle: inspect actual UDP payload lengths at
        # the reference peer, not the native scheduler's internal state.
        # Requests are tiny; a >1200-byte short-header datagram in this
        # phase is a padded path probe. Drop the first one only for v2.
        try:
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
        if self.pmtud:
            needed = 3 if self.label else 2
            if len(self.probes) < needed:
                return
            assert self.label not in self.evidence
            self.evidence[self.label] = tuple(self.probes)
        stream = self.pending_response
        self.pending_response = None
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
                    assert headers[b":path"] == b"/interop"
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


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.response = asyncio.get_running_loop().create_future()
        self.body = bytearray()
        self.status = None
        self.stream = None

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
    seen, errors, servers, evidence = set(), [], [], {}
    try:
        for i, version in enumerate(VERSIONS):
            def factory(*args, label=i, **kwargs):
                return Server(*args, seen=seen, errors=errors, label=label,
                              pmtud=pmtud, evidence=evidence, **kwargs)
            servers.append(await serve("127.0.0.1", 0,
                configuration=configuration(directory, version, False),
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
    finally:
        for server in servers:
            server.close()


async def client_one(directory, port, version):
    async with connect("127.0.0.1", port,
            configuration=configuration(directory, VERSIONS[version-1], True),
            create_protocol=Client) as protocol:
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
