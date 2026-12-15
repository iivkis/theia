#!/usr/bin/env python3
"""CI-only Linux process inside a separate WSL2 VM.

Runs the *Linux* Theia executable (not a Windows process, mock server or
localhost client fixture). Only sanitized config and public trust anchors are
shared with the Windows test runner. The bearer itself never crosses to this
process: it receives only a SHA-256 digest on stdin.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time


def certificate(directory: Path, name: str) -> tuple[Path, Path]:
    cert = directory / (name + ".pem")
    key = directory / (name + ".key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert),
            "-subj", "/CN=localhost", "-days", "1",
            "-addext", "subjectAltName=DNS:localhost",
            # The actual Linux server presents this certificate as a TLS
            # end entity. CA:TRUE/keyCertSign was rejected by strict clients:
            # trust anchor registration does not make a CA valid as the leaf.
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
        timeout=25,
    )
    return cert, key


def relay(socket_to_echo: socket.socket) -> None:
    with socket_to_echo:
        data = bytearray()
        while True:
            chunk = socket_to_echo.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > 2 * 1024 * 1024:
                return
        socket_to_echo.sendall(b"linux-tcp-origin:" + data)
        socket_to_echo.shutdown(socket.SHUT_WR)


def origin_listener(origin: socket.socket, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            connection, _ = origin.accept()
        except socket.timeout:
            continue
        threading.Thread(target=relay, args=(connection,), daemon=True).start()


def udp_origin_listener(origin: socket.socket, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            data, peer = origin.recvfrom(65535)
        except socket.timeout:
            continue
        # The independent application produces a different response,
        # including for an empty request. A local echo cannot pass.
        if len(data) <= 1024:
            origin.sendto(b"linux-udp-origin:" + data, peer)


def require_guest_ipv4(raw: str) -> None:
    try:
        guest_ip = ipaddress.ip_address(raw)
    except ValueError as error:
        raise RuntimeError("Linux server needs a valid guest IPv4") from error
    if guest_ip.version != 4 or guest_ip.is_loopback or guest_ip.is_unspecified:
        raise RuntimeError("Linux server must bind to a valid non-loopback guest IPv4")


def serve(args: argparse.Namespace) -> None:
    if os.name != "posix" or os.uname().sysname != "Linux":
        raise RuntimeError("Cross-OS server must run inside real Linux")
    require_guest_ipv4(args.ip)
    digest = input().strip()
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise RuntimeError("invalid 32-byte bearer SHA-256 digest")

    shared = Path(args.shared)
    shared.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()

    with (
        tempfile.TemporaryDirectory(prefix="theia-access-key-linux-") as raw,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_origin,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_origin,
    ):
        # Bind both application endpoints before publishing readiness.
        # A failed background bind must never look like a ready fixture.
        tcp_origin.bind(("127.0.0.1", args.origin_port))
        tcp_origin.listen(32)
        tcp_origin.settimeout(0.5)
        udp_origin.bind(("127.0.0.1", args.origin_port))
        udp_origin.settimeout(0.5)
        private = Path(raw)
        trusted, key = certificate(private, "server")
        untrusted, _ = certificate(private, "untrusted")
        binary = private / "theia"
        shutil.copy2(args.binary, binary)
        binary.chmod(0o700)
        shutil.copyfile(trusted, shared / "trusted-ca.pem")
        shutil.copyfile(untrusted, shared / "wrong-ca.pem")
        configuration = f"""schema_version = 1

[server]
enabled = true

[[server.inbounds]]
path_prefix = "/v1/theia-example"
id = "cross"
allowed_user_ids = ["cross-user"]
quic_listen = "0.0.0.0:{args.port}"
h2_listen = "0.0.0.0:{args.port}"
server_name = "localhost"
tls_cert = "file:{trusted}"
tls_key = "file:{key}"

[[server.users]]
id = "cross-user"
token_sha256 = "{digest}"
disabled = false

[server.policy]
allow_private_ips = true
max_connections_per_user = 32
max_connections_total = 64
connect_timeout_ms = 2000

[server.policy.routing]
revision = 2

[[server.policy.routing.rules]]
name = "local direct"
action = "direct_via_client"
domains = ["full:localhost"]

[[server.policy.routing.rules]]
name = "blocked test name"
action = "blackhole"
domains = ["full:blocked.invalid"]

[management]
ipc = "auto"
log_level = "error"

[ui]
language = "ru"
"""
        server_toml = shared / "server.toml"
        server_toml.write_text(configuration, encoding="utf-8")
        origins = [
            threading.Thread(target=handler, args=(sock, stop), daemon=True)
            for handler, sock in (
                (origin_listener, tcp_origin),
                (udp_origin_listener, udp_origin),
            )
        ]
        for thread in origins:
            thread.start()
        logs = private / "server.log"
        with logs.open("wb") as stderr:
            process = subprocess.Popen(
                [str(binary), "server", "run", "--config", str(server_toml)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
            )
            try:
                # A TCP listener alone is not an authenticated tunnel; the
                # native Windows tests verify real H2 and H3 OPEN_OK later.
                deadline = time.monotonic() + 25
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        # Bound the controlled fixture's diagnostics; never
                        # include the bearer digest or the config document.
                        with logs.open("rb") as diagnostic:
                            diagnostic.seek(0, 2)
                            diagnostic.seek(max(0, diagnostic.tell() - 2048))
                            detail = diagnostic.read(2048).decode("utf-8", errors="replace")
                        detail = detail.replace(digest, "[redacted]")
                        raise RuntimeError(f"Linux Theia server exited before readiness (exit={process.returncode}): {detail}")
                    try:
                        with socket.create_connection(("127.0.0.1", args.port), timeout=0.25):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Linux Theia server failed to bind")
                (shared / "ready").write_text("LINUX_SERVER_READY\n", encoding="ascii")
                while not (shared / "stop").exists():
                    if process.poll() is not None:
                        raise RuntimeError("Linux Theia server exited during cross-OS test")
                    if not all(thread.is_alive() for thread in origins):
                        raise RuntimeError("Linux application origin exited during cross-OS test")
                    time.sleep(0.25)
                # The stop file cannot turn an already dead application
                # or server into a successful shutdown.
                if process.poll() is not None or not all(thread.is_alive() for thread in origins):
                    raise RuntimeError("Linux fixture lost a process before shutdown")
            finally:
                stop.set()
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                for thread in origins:
                    thread.join(timeout=2)
                if any(thread.is_alive() for thread in origins):
                    raise RuntimeError("Linux application origin did not stop")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--shared", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--ip", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--origin-port", type=int, required=True)
    serve(parser.parse_args())
