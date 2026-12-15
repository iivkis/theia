#!/usr/bin/env python3
"""Mandatory native Windows client -> real Linux WSL2 VM Access-key acceptance.

WSL2 is a separate Linux kernel and virtual NIC on a Windows-hosted runner,
NOT two independent physical/Internet machines. Files cross the OS boundary
only through explicit bounded stdin/stdout streams, NEVER through fragile
DrvFs /mnt/c or wslpath assumptions. Own-TLS sends only the bearer digest.
The Linux REALITY fixture issues a fresh confidential key, transferred to
the native test process over bounded private pipes, never argv or artifacts.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

DISTRO = "Ubuntu-24.04"
MAX_TRANSFER_BYTES = 256 * 1024 * 1024
WINDOWS_FIXTURE = "linux_server_windows_client_access_key_h2_h3_open_ok"
REALITY_MARKERS = tuple(f"REALITY_CROSS_HOST_{mode}_PASS" for mode in ("H2", "H3", "Auto"))


def wsl_command(*args: str) -> list[str]:
    return ["wsl.exe", "--distribution", DISTRO, "--user", "root", "--", *args]


def linux(*args: str, timeout: float = 20) -> str:
    result = subprocess.run(
        wsl_command(*args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
        timeout=timeout,
    )
    return result.stdout.strip()


def guest_ip() -> str:
    candidates = linux("hostname", "-I").split()
    for address in candidates:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback and not ip.is_unspecified:
            return str(ip)
    raise RuntimeError("WSL2 has no routable non-loopback IPv4 NIC")


def is_listening(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=0.75):
            return True
    except OSError:
        return False


def guest_exists(path: str) -> bool:
    result = subprocess.run(
        wsl_command("test", "-f", path),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=12,
    )
    return result.returncode == 0


def copy_into_guest(source: Path, destination: str) -> None:
    """Stream a non-secret source into a private absolute Linux path."""
    data = source.read_bytes()
    if not 0 < len(data) <= MAX_TRANSFER_BYTES:
        raise RuntimeError("Linux input artifact is empty or oversized")
    # Run dd directly: WSL command-line translation on Windows does not
    # preserve nested sh -c quotes reliably (exit 2 on native runners).
    # Linux coreutils dd is a binary-safe, bounded stdin consumer.
    result = subprocess.run(
        wsl_command("dd", f"of={destination}", "bs=1M", "status=none"),
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=65,
    )
    if result.returncode != 0:
        # Paths are random fixture names and no credentials were sent in stdin.
        diagnostics = result.stderr.decode("utf-8", "replace")[-800:].strip()
        raise RuntimeError(
            f"WSL dd transfer failed (status {result.returncode}): {diagnostics}"
        )
    linux("chmod", "700", destination)
    expected = hashlib.sha256(data).hexdigest()
    actual = linux("sha256sum", destination).split()[0]
    if expected != actual:
        raise RuntimeError("Linux artifact differs from the original Windows-side bytes")


def copy_public_from_guest(source: str, destination: Path) -> None:
    """Fetch only explicitly enumerated public certs and hash-only TOML."""
    result = subprocess.run(
        wsl_command("cat", source),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )
    if result.returncode != 0 or not 0 < len(result.stdout) <= 1024 * 1024:
        raise RuntimeError("Cannot read bounded Linux guest public fixture")
    destination.write_bytes(result.stdout)


def read_private_invitation(guest_dir: str) -> bytes:
    # Only the exact fixture output may cross the boundary. Limit the
    # producer as well as validating the consumer; no on-disk Windows copy.
    result = subprocess.run(
        wsl_command("head", "-c", "2049", guest_dir + "/cross-reality.theia"),
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
    )
    if result.returncode or not 0 < len(result.stdout) <= 2048 or not result.stdout.isascii():
        raise RuntimeError("Cannot read bounded confidential Linux invitation")
    return result.stdout


def run_windows_fixture(windows_test: Path, env: dict[str, str], invitation: bytes) -> None:
    result = subprocess.run(
        [
            str(windows_test.resolve()), "--ignored", "--exact",
            WINDOWS_FIXTURE, "--nocapture",
        ],
        env=env,
        input=invitation,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=300,
    )
    # A libtest executable can exit successfully after selecting zero
    # tests. Require the exact fixture and exactly one successful test.
    # Do not publish arbitrary subprocess output, config or credentials.
    lines = result.stdout.decode("utf-8", "replace").splitlines()
    marker = f"test {WINDOWS_FIXTURE} ... ok"
    summaries = [line for line in lines if line.startswith("test result:")]
    evidence = result.stderr.decode("utf-8", "replace").splitlines()
    confirmed = [marker for marker in REALITY_MARKERS if evidence.count(marker) == 1]
    if (
        result.returncode != 0
        or lines.count(marker) != 1
        or len(summaries) != 1
        or not summaries[0].startswith("test result: ok. 1 passed; 0 failed;")
        or len(confirmed) != len(REALITY_MARKERS)
    ):
        raise RuntimeError(
            f"Native Windows fixture failed or did not run (exit={result.returncode}); "
            f"confirmed REALITY modes={len(confirmed)}/{len(REALITY_MARKERS)}"
        )


def stop_guest(server: subprocess.Popen, guest_dir: str) -> None:
    # A passing Windows test alone is insufficient if the real guest
    # server/origins failed or could not complete their shutdown.
    try:
        if server.poll() is not None:
            raise RuntimeError("Linux guest exited before requested shutdown")
        subprocess.run(
            wsl_command("touch", guest_dir + "/stop"),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=15, check=True,
        )
        status = server.wait(timeout=12)
        if status != 0:
            raise RuntimeError(f"Linux guest shutdown failed (exit={status})")
    finally:
        if server.poll() is None:
            server.kill()
            server.wait(timeout=5)


def main(binary: Path, linux_fixture: Path, windows_test: Path, windows_client: Path) -> None:
    if os.name != "nt":
        raise RuntimeError("native Windows runner is mandatory")
    if any(os.environ.get(key) != value for key, value in (
        ("CI", "true"), ("GITHUB_ACTIONS", "true"), ("RUNNER_ENVIRONMENT", "github-hosted"),
    )):
        raise RuntimeError("Disposable hosted CI is mandatory for the isolated guest fixture")
    if linux("uname", "-s") != "Linux":
        raise RuntimeError("WSL guest did not report a real Linux kernel")
    if not binary.is_file() or not linux_fixture.is_file():
        raise RuntimeError("Linux-built server or registered-key fixture artifact is missing")
    if not windows_test.is_file() or not windows_client.is_file():
        raise RuntimeError("Precompiled native Windows test/client artifacts are missing")
    ip = guest_ip()
    print("Access-key: native Windows client and separate WSL2 Linux VM virtual NIC verified")
    token = secrets.token_bytes(32)
    digest = hashlib.sha256(token).hexdigest()
    token_b64 = base64.urlsafe_b64encode(token).decode("ascii").rstrip("=")
    port = secrets.randbelow(7998) + 42000
    origin = secrets.randbelow(8000) + 52000
    reality_port = secrets.randbelow(8000) + 34000
    if port == origin:
        origin += 1

    # /tmp path is generated locally, cannot escape this fixed safe prefix.
    guest_dir = "/tmp/theia-access-key-xhost-" + secrets.token_hex(12)
    subprocess.run(
        wsl_command("mkdir", "-m", "700", guest_dir),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        check=True,
        timeout=15,
    )
    try:
        server_script = Path(__file__).resolve().with_name("access-key-wsl-server.py")
        guest_script = guest_dir + "/access-key-wsl-server.py"
        guest_binary = guest_dir + "/theia"
        guest_fixture = guest_dir + "/access_key_reality_fixture"
        copy_into_guest(server_script, guest_script)
        copy_into_guest(binary, guest_binary)
        copy_into_guest(linux_fixture, guest_fixture)
        print("Access-key: SHA-256 verified all Linux inputs over WSL stdin without DrvFs mounts")

        with tempfile.TemporaryDirectory(prefix="theia-access-key-host-") as dirname:
            host_files = Path(dirname)
            command = wsl_command(
                "python3", guest_script,
                "--shared", guest_dir,
                "--binary", guest_binary,
                "--fixture", guest_fixture,
                "--reality-port", str(reality_port),
                "--ip", ip, "--port", str(port), "--origin-port", str(origin),
            )
            server = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            accepted = False
            try:
                assert server.stdin is not None
                server.stdin.write(digest.encode("ascii") + b"\n")
                server.stdin.close()
                deadline = time.monotonic() + 65
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        details = server.stderr.read().decode("utf-8", "replace")
                        raise RuntimeError("Linux server failed to start: " + details[-1500:])
                    if guest_exists(guest_dir + "/ready") and is_listening(ip, port):
                        break
                    time.sleep(0.25)
                else:
                    raise RuntimeError("Native Windows cannot reach real WSL2 Linux TCP listener")

                print("Access-key: Windows connected to the Linux VM on its non-loopback IPv4")
                for filename in ("server.toml", "trusted-ca.pem", "wrong-ca.pem"):
                    copy_public_from_guest(guest_dir + "/" + filename, host_files / filename)
                fingerprint = linux("cat", guest_dir + "/cross-reality.identity", timeout=15)
                if len(fingerprint) != 64 or any(ch not in "0123456789abcdef" for ch in fingerprint):
                    raise RuntimeError("Invalid public Linux fixture identity fingerprint")
                invitation = read_private_invitation(guest_dir)
                env = os.environ.copy()
                env.update(
                    THEIA_REALITY_XHOST_IDENTITY=fingerprint,
                    THEIA_ACCESS_KEY_XHOST_RUN="yes",
                    THEIA_ACCESS_KEY_XHOST_ENDPOINT=f"{ip}:{port}",
                    THEIA_ACCESS_KEY_XHOST_ORIGIN_PORT=str(origin),
                    THEIA_ACCESS_KEY_XHOST_SERVER_CONFIG=str(host_files / "server.toml"),
                    THEIA_ACCESS_KEY_XHOST_CA=str(host_files / "trusted-ca.pem"),
                    THEIA_ACCESS_KEY_XHOST_WRONG_CA=str(host_files / "wrong-ca.pem"),
                    THEIA_ACCESS_KEY_XHOST_TOKEN=token_b64,
                    THEIA_ACCESS_KEY_CLIENT_BIN=str(windows_client.resolve()),
                )
                run_windows_fixture(windows_test, env, invitation)
                del invitation
                accepted = True
            finally:
                try:
                    stop_guest(server, guest_dir)
                except (OSError, subprocess.SubprocessError, RuntimeError):
                    if accepted:
                        raise
                    # Preserve the primary test/startup error.
                    print("Access-key: guest shutdown also failed", file=sys.stderr)
            for marker in REALITY_MARKERS:
                print(marker)
            print("Access-key: Own-TLS and authenticated REALITY H2/H3/Auto, independent TCP/UDP application replies, trust/auth/route negatives and guest shutdown passed (external reference not tested)")
    finally:
        subprocess.run(
            wsl_command("rm", "-rf", guest_dir),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=20, check=False,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--linux-binary", type=Path, required=True)
    parser.add_argument("--linux-fixture", type=Path, required=True)
    parser.add_argument("--windows-test", type=Path, required=True)
    parser.add_argument("--windows-client", type=Path, required=True)
    args = parser.parse_args()
    try:
        main(args.linux_binary, args.linux_fixture, args.windows_test, args.windows_client)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as error:
        print(f"Access-key cross-OS acceptance failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
