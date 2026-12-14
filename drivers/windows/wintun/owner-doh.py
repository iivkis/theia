#!/usr/bin/env python3
"""Independent, non-forwarding TLS/H2 DoH fixture for an isolated guest.

Use only locally assigned addresses on an isolated network. The certificate
must be trusted by the disposable guest and match the configured resolver
hostname. No certificate bypass, system DNS, public network or forwarding.
"""
import argparse
import asyncio
import base64
import ipaddress
import json
import re
import ssl
import struct
from pathlib import Path


def canonical_name(value):
    if (len(value) > 253 or "." not in value or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in value.split("."))):
        raise ValueError("invalid fixture hostname")
    return value


def question(name, kind):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii")
                      for label in canonical_name(name).split("."))
    return bytes.fromhex("000001000001000000000000") + labels + b"\0" + struct.pack("!HH", kind, 1)


def background_question(raw):
    """Recognize only the client's canonical, uncompressed IN A/AAAA query."""
    if not 17 <= len(raw) <= 271 or raw[:12] != bytes.fromhex("000001000001000000000000"):
        raise ValueError("invalid background DNS header")
    kind, qclass = struct.unpack("!HH", raw[-4:])
    if kind not in (1, 28) or qclass != 1:
        raise ValueError("invalid background DNS type or class")
    pos, labels = 12, []
    while pos < len(raw) - 4:
        size = raw[pos]
        pos += 1
        if size == 0:
            break
        if size > 63 or pos + size > len(raw) - 5:
            raise ValueError("invalid background DNS label")
        labels.append(raw[pos:pos + size].decode("ascii"))
        pos += size
    name = ".".join(labels)
    if pos != len(raw) - 4 or raw != question(name, kind):
        raise ValueError("invalid background DNS question")
    return kind


def reply(headers, resolver, domain, addresses, *, allow_background=False):
    values = dict(headers)
    if (len(values) != len(headers) or values.get(b":method") != b"GET"
            or values.get(b":scheme") != b"https"
            or values.get(b":authority") != resolver.encode("ascii")
            or values.get(b"accept") != b"application/dns-message"):
        raise ValueError("unexpected DoH request headers")
    path = values.get(b":path", b"")
    prefix = b"/dns-query?dns="
    encoded = path[len(prefix):]
    if not path.startswith(prefix) or not re.fullmatch(rb"[A-Za-z0-9_-]{1,512}", encoded):
        raise ValueError("invalid DoH query")
    raw = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != encoded:
        raise ValueError("noncanonical DoH query")
    for kind in (1, 28):
        if raw == question(domain, kind):
            if addresses[kind] is None:
                return kind, bytes.fromhex("000081800001000000000000") + raw[12:]
            data = addresses[kind].packed
            # Single exact IN answer, TTL 30 seconds; no recursive lookups.
            response = (bytes.fromhex("000081800001000100000000") + raw[12:]
                        + b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(data)) + data)
            return kind, response
    if allow_background:
        kind = background_question(raw)
        # No recursion or real address for any name outside this fixture.
        # Negative queries cannot be counted as positive fixture evidence.
        return kind, bytes.fromhex("000081830001000000000000") + raw[12:]
    raise ValueError("unexpected fixture DNS name or type")


# Keep the original admission bound. A completed request must not retain
# a slot indefinitely because its peer omits the TLS close notification.
async def close_writer(writer, timeout=1.0):
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout)
    except (TimeoutError, ConnectionError, ssl.SSLError):
        writer.transport.abort()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise


async def serve(args):
    import h2.config
    import h2.connection
    import h2.events

    addresses = {1: ipaddress.IPv4Address(args.answer4),
                 28: ipaddress.IPv6Address(args.answer6)}
    bind = ipaddress.ip_address(args.bind)
    if bind.is_unspecified or bind.is_multicast or bind.is_loopback:
        raise ValueError("explicit isolated resolver address required")
    if args.only_family:
        addresses[28 if args.only_family == 4 else 1] = None
    if any(not value.is_global for value in addresses.values() if value is not None):
        raise ValueError("answers must be usable public-class addresses assigned to isolated fixture")
    canonical_name(args.resolver)
    canonical_name(args.domain)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    context.load_cert_chain(args.cert, args.key)
    active = set()
    errors = []
    observed = {1: 0, 28: 0}
    background = 0
    with args.log.open("x", encoding="utf-8", buffering=1) as log:
        def record(**fields):
            log.write(json.dumps(fields, separators=(",", ":")) + "\n")

        async def handler(reader, writer):
            nonlocal background
            task = asyncio.current_task()
            active.add(task)
            try:
                if len(active) > 16:
                    raise ValueError("DoH fixture connection cap")
                tls = writer.get_extra_info("ssl_object")
                if tls is None or tls.version() != "TLSv1.3" or tls.selected_alpn_protocol() != "h2":
                    raise ValueError("incorrect TLS/ALPN")
                session = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
                session.initiate_connection()
                writer.write(session.data_to_send())
                await writer.drain()
                loop = asyncio.get_running_loop()
                idle_deadline = loop.time() + 5.0
                served = False
                while not args.stop_file.exists():
                    remaining = idle_deadline - loop.time()
                    if remaining <= 0:
                        if not served:
                            raise ValueError("DoH fixture idle before request")
                        break
                    try:
                        data = await asyncio.wait_for(reader.read(65536), min(.5, remaining))
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    for event in session.receive_data(data):
                        if isinstance(event, h2.events.RequestReceived):
                            if event.stream_ended is None:
                                raise ValueError("GET must end the request stream")
                            kind, body = reply(
                                event.headers, args.resolver, args.domain, addresses,
                                allow_background=args.allow_background_nxdomain)
                            negative = (body[3] & 15) == 3
                            if negative:
                                background += 1
                            else:
                                observed[kind] += 1
                            if sum(observed.values()) + background > 256:
                                raise ValueError("DoH fixture request cap")
                            session.send_headers(event.stream_id, [
                                (b":status", b"200"),
                                (b"content-type", b"application/dns-message"),
                                (b"content-length", str(len(body)).encode("ascii")),
                                (b"cache-control", b"no-store"),
                            ])
                            session.send_data(event.stream_id, body, end_stream=True)
                            record(kind="background_nxdomain" if negative else "query", qtype=kind)
                            served = True
                        elif isinstance(event, h2.events.DataReceived):
                            raise ValueError("unexpected DoH request body")
                    writer.write(session.data_to_send())
                    await asyncio.wait_for(writer.drain(), 5.0)
                    if served:
                        # Product uses a separate H2 connection per query.
                        # Allow a brief reuse window; reclaim idle slots,
                        # even when a peer never sends TLS close_notify.
                        idle_deadline = loop.time() + 1.0
            except (ConnectionError, ssl.SSLError):
                pass
            except Exception as error:
                # The fixed message set identifies the rejected boundary
                # without exporting hostnames, raw requests or credentials.
                reason = str(error) if type(error) is ValueError and str(error) in {
                    "DoH fixture connection cap", "incorrect TLS/ALPN",
                    "DoH fixture idle before request",
                    "GET must end the request stream", "unexpected DoH request headers",
                    "invalid DoH query", "noncanonical DoH query",
                    "unexpected fixture DNS name or type", "invalid fixture hostname",
                    "invalid background DNS header", "invalid background DNS type or class",
                    "invalid background DNS label", "invalid background DNS question",
                    "DoH fixture request cap", "unexpected DoH request body",
                } else type(error).__name__
                errors.append(reason)
                record(kind="rejected", reason=reason)
            finally:
                try:
                    await close_writer(writer)
                finally:
                    active.discard(task)

        listener = await asyncio.start_server(handler, str(bind), 443, ssl=context,
                                              ssl_handshake_timeout=5,
                                              ssl_shutdown_timeout=1.0)
        try:
            record(kind="ready", resolver=args.resolver, domain=args.domain, bind=str(bind),
                   answer4=str(addresses[1]) if addresses[1] is not None else None,
                   answer6=str(addresses[28]) if addresses[28] is not None else None)
            print("OWNER_DOH_READY", flush=True)
            deadline = asyncio.get_running_loop().time() + args.seconds
            while not args.stop_file.exists():
                if asyncio.get_running_loop().time() >= deadline:
                    raise TimeoutError("DoH fixture did not receive stop signal")
                if errors:
                    raise ValueError("DoH fixture rejected unexpected traffic")
                await asyncio.sleep(.05)
            listener.close()
            await listener.wait_closed()
            if active:
                await asyncio.wait_for(asyncio.gather(*tuple(active)), 12)
            if errors or not all(observed.values()):
                raise ValueError("incomplete A/AAAA DoH evidence")
            record(kind="complete", a=observed[1], aaaa=observed[28])
        finally:
            listener.close()
            await listener.wait_closed()
            for task in tuple(active):
                task.cancel()
            if active:
                await asyncio.gather(*tuple(active), return_exceptions=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    for key in ("bind", "resolver", "domain", "answer4", "answer6"):
        parser.add_argument("--" + key, required=True)
    for key in ("cert", "key", "log", "stop-file"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--allow-background-nxdomain", action="store_true",
                        help="isolated Windows lifecycle: deny well-formed other A/AAAA names")
    parser.add_argument("--only-family", choices=(4, 6), type=int,
                        help="native strategy fixture: other family returns NODATA")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 900 or args.stop_file.exists():
        parser.error("invalid deadline or stale stop file")
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
