"""Independent loopback STUN peer for the actual Rust UDP relay.

Use Python's standard-library CRC32, not Theia's parser or transformer.
The synthetic filter drops requests without FINGERPRINT. This is a
controlled differential, not evidence about a provider's real DPI.
"""
import socket
import struct
import sys
import zlib

COOKIE = 0x2112A442


def request(transaction):
    return struct.pack("!HHI12s", 1, 0, COOKIE, transaction)


def response(transaction, address):
    port = address[1] ^ (COOKIE >> 16)
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    packed = socket.inet_pton(family, address[0])
    mask = COOKIE.to_bytes(4, "big") + transaction
    encoded = bytes(a ^ b for a, b in zip(packed, mask))
    attr = struct.pack("!HHBBH", 0x20, 4 + len(encoded), 0,
                       1 if family == socket.AF_INET else 2, port) + encoded
    return struct.pack("!HHI12s", 0x101, len(attr), COOKIE, transaction) + attr


def fingerprint_ok(data, original):
    if len(data) != len(original) + 8 or len(data) != 28:
        return False
    if data[:2] != original[:2] or data[4:20] != original[4:20]:
        return False
    if data[2:4] != b"\x00\x08" or data[20:24] != b"\x80\x28\x00\x04":
        return False
    return int.from_bytes(data[-4:], "big") == (zlib.crc32(data[:-8]) ^ 0x5354554E)


def main(version=4):
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    host = "127.0.0.1" if version == 4 else "::1"
    with socket.socket(family, socket.SOCK_DGRAM) as origin, \
         socket.socket(family, socket.SOCK_DGRAM) as app:
        for sock in (origin, app):
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, 0))
            sock.settimeout(3)
        dest = origin.getsockname()
        # Positive baseline without the filter.
        baseline = request(b"baseline0001")
        app.sendto(baseline, dest)
        got, peer = origin.recvfrom(512)
        assert got == baseline and peer == app.getsockname()
        answer = response(baseline[8:20], peer)
        origin.sendto(answer, peer)
        assert app.recvfrom(512) == (answer, dest)

        # Negative control with the filter: a distinct transaction, no echo.
        blocked = request(b"blocked00001")
        app.sendto(blocked, dest)
        got, peer = origin.recvfrom(512)
        assert got == blocked and not fingerprint_ok(got, blocked)
        app.settimeout(.1)
        try:
            app.recvfrom(512)
            raise AssertionError("unmodified control was not blocked")
        except socket.timeout:
            pass
        app.settimeout(3)

        sys.stdout.buffer.write(
            dest[1].to_bytes(2, "big")
            + app.getsockname()[1].to_bytes(2, "big"))
        sys.stdout.buffer.flush()
        raw = sys.stdin.buffer.read(2)
        assert len(raw) == 2
        port = int.from_bytes(raw, "big")
        ingress = (host, port) if version == 4 else (host, port, 0, 0)
        first = request(b"modified0001")
        app.sendto(first, ingress)
        actual, relay_peer = origin.recvfrom(512)
        assert relay_peer != app.getsockname()
        assert fingerprint_ok(actual, first)
        reply = response(first[8:20], relay_peer)
        # Wrong transaction must not reach the application.
        origin.sendto(response(b"unrelated001", relay_peer), relay_peer)
        origin.sendto(reply, relay_peer)
        assert app.recvfrom(512) == (reply, ingress)
        app.settimeout(.1)
        try:
            app.recvfrom(512)
            raise AssertionError("unexpected duplicate or unrelated STUN response")
        except socket.timeout:
            pass


if __name__ == "__main__":
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1] not in ("4", "6")):
        raise SystemExit("expected IP family 4 or 6")
    main(int(sys.argv[1]) if len(sys.argv) == 2 else 4)
