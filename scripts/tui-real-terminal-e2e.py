#!/usr/bin/env python3
"""M4.2f: drive the compiled Theia TUI in a real Linux PTY / Windows ConPTY.

Only a test tool: no fake ratatui events, injected IPC responses or snapshots.
The real compiled server and its native IPC are started by the Rust test.
"""
import argparse
import codecs
from concurrent.futures import ThreadPoolExecutor
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

import pyte

CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
OSC = re.compile(r"\x1b\][^\x07]*(?:\x07|\x1b\\)")
TIMEOUT = 12.0


class Terminal:
    def __init__(self, command, env_overrides=None):
        self.raw = ""
        self.screen = pyte.Screen(160, 42)
        self.stream = pyte.Stream(self.screen)
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.lock = threading.Lock()
        self.changed = threading.Condition(self.lock)
        self.error = None
        self.closed = False
        self.posix_master = None
        self.win = None
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        if env_overrides is not None:
            env.update(env_overrides)
        if os.name == "nt":
            # Actual Windows ConPTY: neither pipes nor synthetic keyboard events.
            from winpty import PtyProcess

            self.win = PtyProcess.spawn(command, env=env, dimensions=(42, 160))
        else:
            import fcntl
            import pty
            import struct
            import termios

            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 42, 160, 0, 0))
            self.posix_master = master
            try:
                self.child = subprocess.Popen(
                    command, stdin=slave, stdout=slave, stderr=slave,
                    close_fds=True, start_new_session=True, env=env,
                )
            finally:
                os.close(slave)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            if self.win:
                # Process exit does not mean the ConPTY output pipe is drained.
                # Read the final restoration sequences and CLI result until EOF.
                while True:
                    chunk = self.win.read()
                    if chunk:
                        with self.lock:
                            text = chunk if isinstance(chunk, str) else self.decoder.decode(chunk)
                            self.raw += text
                            self.stream.feed(text)
                            self.changed.notify_all()
                    elif not self.win.isalive():
                        break
                    else:
                        time.sleep(0.01)
            else:
                import select

                while True:
                    ready, _, _ = select.select([self.posix_master], [], [], 0.2)
                    if not ready:
                        if self.child.poll() is not None:
                            break
                        continue
                    try:
                        chunk = os.read(self.posix_master, 65536)
                    except OSError:  # Linux PTY EIO means terminal was closed.
                        break
                    if not chunk:
                        break
                    with self.lock:
                        text = self.decoder.decode(chunk)
                        self.raw += text
                        self.stream.feed(text)
                        self.changed.notify_all()
        except EOFError:
            pass
        except Exception as exc:
            with self.changed:
                self.error = str(exc)
        finally:
            with self.changed:
                self.changed.notify_all()

    def snapshot(self):
        with self.lock:
            return len(self.raw)

    def visible(self):
        with self.lock:
            return "\n".join(self.screen.display)

    def wait(self, text, since=0, seconds=TIMEOUT):
        deadline = time.monotonic() + seconds
        # Wake on real terminal output rather than adding a polling delay
        # to each screen transition. The bounded fallback also detects exits
        # without output; the original deadline and visible-screen assertion
        # remain unchanged.
        with self.changed:
            while (remaining := deadline - time.monotonic()) > 0:
                if text in "\n".join(self.screen.display):
                    return
                if self.error:
                    raise AssertionError("PTY read failed: " + self.error)
                if not self.alive():
                    raise AssertionError("TUI exited before modal " + repr(text))
                self.changed.wait(timeout=min(remaining, 0.2))
        # Never dump the whole terminal: other TUI screens may contain secrets.
        raise AssertionError("Missing visible TUI text in real terminal: " + repr(text))

    def send(self, data):
        if self.win:
            self.win.write(data)
        else:
            os.write(self.posix_master, data.encode("utf-8"))

    def alive(self):
        return self.win.isalive() if self.win else self.child.poll() is None

    def wait_exit(self):
        # A normal process exit is an independent witness; the reader may
        # still have buffered terminal restoration output. Never substitute
        # the screen's "stopped" message for actual zero-status process exit.
        deadline = time.monotonic() + 7.0
        while self.alive() and time.monotonic() < deadline:
            time.sleep(0.05)
        if self.alive():
            raise AssertionError("TUI did not exit after q")
        if self.win:
            assert self.win.exitstatus == 0, "Windows TUI exit status not zero"
        else:
            assert self.child.returncode == 0, "Linux TUI exit status not zero"

    def close(self, expect_success=True):
        if self.closed:
            if expect_success:
                raise AssertionError("terminal already closed without new exit evidence")
            return
        try:
            if expect_success:
                self.wait_exit()
                # Process exit is not output EOF. Retain the full independent
                # reader deadline and the existing terminal restoration oracle.
                self.reader.join(timeout=7.0)
                assert not self.reader.is_alive(), "PTY output did not drain after exit"
                assert not self.error, "PTY output read failed after exit"
                with self.lock:
                    output = self.raw
                assert "\x1b[?1049l" in output, "no alternate-screen restoration"
                assert "tui closed" in output, "compiled CLI did not exit normally"
        finally:
            try:
                if self.alive():
                    if self.win:
                        try:
                            terminated = self.win.terminate(force=True)
                        except PermissionError:
                            # Windows may report access denied after the child
                            # has exited between isalive and terminate. Only
                            # accept independently observed process exit.
                            if self.alive():
                                raise
                        else:
                            assert terminated or not self.alive(), "ConPTY child termination failed"
                    else:
                        self.child.kill()
                        self.child.wait(timeout=3)
            finally:
                if self.posix_master is not None:
                    os.close(self.posix_master)
                    self.posix_master = None
            # A failed forced termination must not suppress a later cleanup.
            self.closed = True


def revision(binary, expected):
    process = subprocess.run(
        [binary, "server", "status"], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=7, check=False,
    )
    assert process.returncode == 0, "compiled CLI status request failed"
    assert "authorization revision=" + str(expected) in process.stdout, (
        "CAS revision unexpectedly changed; expected " + str(expected)
    )


def drive(binary, client_binary, config, scenario, expected):
    if scenario == "readonly":
        command = [binary, "tui", "--role", "server"]
    else:
        command = [binary, "tui", "--role", "server", "--config", config]
    if scenario == "client":
        command = [client_binary, "tui", "--role", "client", "--config", config]
    tty = Terminal(command)
    try:
        if scenario == "readonly":
            tty.wait("THEIA  •  Сервер")
            since = tty.snapshot()
            tty.send("v")
            tty.wait("Версия прав доступа: " + str(expected), since=since)
            revision(binary, expected)
            tty.send("y")  # no saved digest: must never apply
            revision(binary, expected)
            # M4.2g: real PTY/ConPTY uppercase R opens a distinct read-only
            # restart readiness modal, not the authorization Apply modal.
            tty.send("\x1b")
            time.sleep(0.1)
            tty.send("R")
            tty.wait("Проверка готовности к перезапуску")
            tty.wait("auth-only CAS Apply")
            tty.send("y")  # never mutates even when the candidate is feasible
            revision(binary, expected)
        else:
            tty.wait("Режим подключения" if scenario == "client" else "Параметры · Enter")
            if scenario == "apply":
                # Both actual terminal creation paths must be reachable and
                # cancel without touching the exact TOML or server revision.
                with open(config, "rb") as file:
                    original = file.read()
                for choice, label in [("1", "Создать подключение (собственный TLS)"),
                                      ("2", "Мастер REALITY")]:
                    since = tty.snapshot()
                    tty.send("N")
                    tty.wait("Theia REALITY", since=since)
                    since = tty.snapshot()
                    tty.send(choice)
                    tty.wait(label, since=since)
                    tty.send("\x1b")
                    time.sleep(0.15)
                    with open(config, "rb") as file:
                        assert file.read() == original
                    revision(binary, expected)
            if scenario == "dirty":
                since = tty.snapshot()
                tty.send("\r")
                tty.wait("Изменение параметра", since=since)
                tty.send("x\r")  # valid but unsaved changed TLS DNS
                tty.wait("Не сохранено")
                since = tty.snapshot()
                tty.send("\x12")  # Ctrl+R while dirty: must reject locally
                tty.wait("Сначала Ctrl+S", since=since)
                revision(binary, expected)
                tty.send("q")
                tty.wait("Сохранить изменения перед выходом?")
                tty.wait("Не сохранять и продолжить")
                revision(binary, expected)
                tty.send("d")  # discard and exit, never save/apply
                tty.close()
                return
            if scenario == "client":
                tty.send("\x12")
                tty.send("y")
                revision(binary, expected)
            else:
                if scenario == "reject":
                    # A same-meaning TOML comment written *after* the editor
                    # loaded must still fail exact-content SHA-256 binding.
                    with open(config, "a", encoding="utf-8") as file:
                        file.write("\n# modified outside TUI after load\n")
                since = tty.snapshot()
                tty.send("\x12")
                tty.wait("revision=" + str(expected), since=since)
                revision(binary, expected)
                if scenario == "apply":
                    since = tty.snapshot()
                    tty.send("n")
                    tty.wait("Сервер работает", since=since)
                    revision(binary, expected)
                    since = tty.snapshot()
                    tty.send("a")
                    tty.wait("Подтвердить применение", since=since)
                    revision(binary, expected)
                since = tty.snapshot()
                tty.send("y")
                if scenario == "apply":
                    tty.wait("Применено: подтверждено сервером", since=since)
                    revision(binary, expected + 1)
                else:
                    tty.wait("Отказ: авторизация не применена", since=since)
                    revision(binary, expected)
        tty.send("\x1b")
        time.sleep(0.15)
        tty.send("q")
        tty.close()
    finally:
        if tty.alive():
            tty.close(expect_success=False)


def proxy_status(binary, expected):
    result = subprocess.run(
        [binary, "client", "proxy", "--status"], capture_output=True,
        text=True, timeout=7, check=False,
    )
    assert result.returncode == 0, "compiled WinINet status failed"
    assert expected in result.stdout, "unexpected journal state: " + expected


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        assert chunk, "unexpected tunnel EOF"
        data.extend(chunk)
    return bytes(data)


def test_tunnels(http_port, socks_port, echo_port, parallel=False):
    def http():
        marker = b"theia-conpty-http-open-ok"
        with socket.create_connection(("127.0.0.1", http_port), timeout=5) as sock:
            sock.sendall(
                f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{echo_port}\r\n\r\n".encode("ascii")
            )
            header = bytearray()
            while not header.endswith(b"\r\n\r\n"):
                assert len(header) < 8192, "oversized CONNECT response"
                header.extend(read_exact(sock, 1))
            assert header.startswith(b"HTTP/1.1 200 "), "CONNECT did not reach OPEN_OK"
            sock.sendall(marker)
            assert read_exact(sock, len(marker)) == marker

    def socks():
        marker = b"theia-conpty-socks-open-ok"
        with socket.create_connection(("127.0.0.1", socks_port), timeout=5) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert read_exact(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo_port))
            prefix = read_exact(sock, 4)
            assert prefix[:3] == b"\x05\x00\x00", "SOCKS did not reach OPEN_OK"
            if prefix[3] == 1:
                read_exact(sock, 6)
            elif prefix[3] == 4:
                read_exact(sock, 18)
            elif prefix[3] == 3:
                read_exact(sock, read_exact(sock, 1)[0] + 2)
            else:
                raise AssertionError("invalid SOCKS address")
            sock.sendall(marker)
            assert read_exact(sock, len(marker)) == marker

    if parallel:
        # Distinct application flows and markers; each must pass its own
        # protocol negotiation, OPEN_OK and exact echo. Join both failures.
        with ThreadPoolExecutor(max_workers=2) as pool:
            probes = [pool.submit(http), pool.submit(socks)]
            for probe in probes:
                probe.result()
    else:
        http()
        socks()


def drive_client_proxy(binary, config, http_port, socks_port, echo_port):
    assert os.name == "nt", "native Windows ConPTY required"
    assert os.environ.get("THEIA_WINDOWS_PROXY_E2E_ALLOWED") == "yes"
    command = [binary, "tui", "--role", "client", "--config", config]

    def open_panel():
        tty = Terminal(command)
        try:
            tty.wait("Режим подключения")
            tty.send("p")
            tty.wait("Состояние прочитано")
            return tty
        except BaseException:
            tty.close(expect_success=False)
            raise

    def review(tty, key, message):
        tty.send(key)
        tty.wait(message)
        tty.wait("Подтвердить")

    def confirm(tty, message):
        tty.send("y")
        tty.wait(message)

    def apply(tty):
        review(tty, "e", "Запустить локальный прокси при необходимости")
        proxy_status(binary, "NoJournal")
        confirm(tty, "Настройки прокси применены по последней проверке")
        proxy_status(binary, "PendingOwned")

    proxy_status(binary, "NoJournal")
    tty = open_panel()
    try:
        tty.send("y")
        proxy_status(binary, "NoJournal")
        review(tty, "e", "Запустить локальный прокси при необходимости")
        tty.send("n")
        tty.wait("Отменено")
        proxy_status(binary, "NoJournal")
        for port in (http_port, socks_port):
            with socket.socket() as sock:
                sock.settimeout(2)
                assert sock.connect_ex(("127.0.0.1", port)) != 0, "listener started without consent"
        review(tty, "e", "Запустить локальный прокси при необходимости")
        proxy_status(binary, "NoJournal")
        confirm(tty, "Настройки прокси применены по последней проверке")
        proxy_status(binary, "PendingOwned")
        test_tunnels(http_port, socks_port, echo_port)
        # Navigation must not tear down the owned runtime.
        tty.send("\x1b")
        tty.wait("Режим подключения")
        proxy_status(binary, "PendingOwned")
        test_tunnels(http_port, socks_port, echo_port)
        tty.send("p")
        tty.wait("Настройки прокси применены по последней проверке")
        review(tty, "x", "Отключиться?")
        confirm(tty, "Сеанс завершён. Результат восстановления")
        proxy_status(binary, "NoJournal")
        for port in (http_port, socks_port):
            with socket.socket() as sock:
                sock.settimeout(2)
                assert sock.connect_ex(("127.0.0.1", port)) != 0, "listener leaked after stop"
        tty.send("\x1b")
        tty.wait("Режим подключения")
        tty.send("q")
        tty.close()
    finally:
        if tty.alive():
            tty.close(expect_success=False)

    # A killed compiled TUI (not a unit-test surrogate) leaves the journal.
    tty = open_panel()
    try:
        apply(tty)
        test_tunnels(http_port, socks_port, echo_port)
        # Explicit process termination, never a graceful Ctrl+C/close request.
        killed = subprocess.run(
            ["taskkill", "/PID", str(tty.win.pid), "/F"],
            capture_output=True, timeout=10, check=False,
        )
        assert killed.returncode == 0, "could not hard-kill compiled TUI"
        deadline = time.monotonic() + 7
        while tty.alive() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not tty.alive(), "compiled TUI survived hard kill"
    finally:
        if tty.alive():
            tty.close(expect_success=False)
    proxy_status(binary, "PendingOwned")

    tty = open_panel()
    try:
        review(tty, "c", "Восстановить проверенный журнал")
        proxy_status(binary, "PendingOwned")
        tty.send("n")
        tty.wait("Отменено")
        proxy_status(binary, "PendingOwned")
        review(tty, "c", "Восстановить проверенный журнал")
        confirm(tty, "Восстановление журнала: Restored")
        proxy_status(binary, "NoJournal")
        tty.send("\x1b")
        tty.wait("Режим подключения")
        tty.send("q")
        tty.close()
    finally:
        if tty.alive():
            tty.close(expect_success=False)



def wininet_snapshot():
    """Independent read-only registry observation; preserve absence and types."""
    import winreg

    def read_values(key, names):
        try:
            handle = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key)
        except FileNotFoundError:
            return None
        with handle:
            values = []
            for name in names:
                try:
                    values.append(winreg.QueryValueEx(handle, name))
                except FileNotFoundError:
                    values.append(None)
            return values

    settings = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    return (
        read_values(settings, ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")),
        read_values(settings + r"\Connections", ("DefaultConnectionSettings", "SavedLegacySettings")),
    )


def wininet_effective_snapshot():
    """Query the actual four documented WinINet options, not registry caches."""
    import ctypes as c
    from ctypes import wintypes as w

    class Value(c.Union):
        _fields_ = [("number", w.DWORD), ("text", c.c_void_p), ("filetime", w.FILETIME)]

    class Option(c.Structure):
        _fields_ = [("id", w.DWORD), ("value", Value)]

    class Options(c.Structure):
        _fields_ = [
            ("size", w.DWORD), ("connection", c.c_void_p),
            ("count", w.DWORD), ("error", w.DWORD), ("options", c.POINTER(Option)),
        ]

    query = c.WinDLL("wininet", use_last_error=True).InternetQueryOptionW
    query.argtypes = [c.c_void_p, w.DWORD, c.c_void_p, c.POINTER(w.DWORD)]
    query.restype = w.BOOL
    free = c.WinDLL("kernel32").GlobalFree
    free.argtypes = [c.c_void_p]
    free.restype = c.c_void_p
    # FLAGS_UI first, then the documented legacy FLAGS option if unavailable.
    for flag in (10, 1):
        fields = (Option * 4)()
        for option, identifier in zip(fields, (flag, 2, 3, 4)):
            option.id = identifier
        request = Options(c.sizeof(Options), None, 4, 0, fields)
        length = w.DWORD(c.sizeof(Options))
        try:
            if query(None, 75, c.byref(request), c.byref(length)) and request.error == 0:
                return (
                    fields[0].value.number,
                    *(c.wstring_at(option.value.text) if option.value.text else ""
                      for option in fields[1:]),
                )
        finally:
            for option in fields[1:]:
                if option.value.text:
                    free(option.value.text)
    raise AssertionError("independent WinINet readback failed")


def drive_standalone_proxy_lifecycle(binary, config):
    """Reuse the disposable native WinINet lane, with no external egress."""
    assert os.name == "nt"
    assert os.environ.get("THEIA_WINDOWS_PROXY_E2E_ALLOWED") == "yes"
    assert os.environ.get("CI") == "true"
    assert os.environ.get("GITHUB_ACTIONS") == "true"
    assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    path = Path(config).parent / "standalone-native-proxy.toml"
    assert not path.exists()
    with socket.socket() as http, socket.socket() as socks:
        http.bind(("127.0.0.1", 0))
        socks.bind(("127.0.0.1", 0))
        http_port = http.getsockname()[1]
        socks_port = socks.getsockname()[1]
    # The all-IP deny rule also denies the configured resolver's bootstrap.
    # No domain resolution, server profile, external peer or Modify traffic
    # is needed for this real native ownership/lifecycle regression.
    source = f"""schema_version = 1

[anti_dpi]
id = "standalone-native-proxy"
revision = 1
ingress_mode = "system_proxy"

[anti_dpi.proxy]
http_listen = "127.0.0.1:{http_port}"
socks5_listen = "127.0.0.1:{socks_port}"

[anti_dpi.consent]
direct_egress = true
direct_dpi = false
direct_dpi_stun = false

[anti_dpi.resolver]
hostname = "resolver.theia-fixture.com"
bootstrap = ["1.1.1.1"]

[[anti_dpi.rules]]
name = "deny-all-fixture"
action = "blackhole"
domains = ["full:blocked.theia-fixture.com"]
ips = ["0.0.0.0/0", "::/0"]

[management]
ipc = "auto"
log_level = "info"

[ui]
language = "ru"
"""
    path.write_text(source, encoding="utf-8")
    initial = path.read_bytes()
    base = [binary, "anti-dpi"]

    def invoke(operation, *extra):
        return subprocess.run(
            [*base, operation, "--config", str(path), *extra],
            capture_output=True, text=True, timeout=7, check=False,
        )

    def assert_closed():
        for port in (http_port, socks_port):
            with socket.socket() as sock:
                sock.settimeout(1)
                assert sock.connect_ex(("127.0.0.1", port)) != 0, "standalone listener leaked"

    def digest_of(preview):
        assert preview.returncode == 0, "standalone review failed"
        matches = re.findall(r"^Confirm policy SHA256=([0-9a-f]{64})\s*$",
                             preview.stdout, re.M)
        assert len(matches) == 1, "standalone review did not supply exact digest"
        return matches[0]

    before = wininet_effective_snapshot()
    proxy_status(binary, "NoJournal")
    digest = digest_of(invoke("enroll"))
    assert digest_of(invoke("connect")) == digest
    assert path.read_bytes() == initial and wininet_effective_snapshot() == before
    assert_closed()
    assert invoke("connect", "--confirm", "00" * 32).returncode != 0
    assert invoke("connect", "--confirm", digest).returncode != 0, "unenrolled policy activated"
    proxy_status(binary, "NoJournal")
    assert_closed()
    assert invoke("enroll", "--confirm", digest).returncode == 0
    assert path.read_bytes() == initial and wininet_effective_snapshot() == before
    proxy_status(binary, "NoJournal")

    prior = None
    for _ in range(2):
        process = subprocess.Popen(
            [*base, "connect", "--config", str(path), "--confirm", digest],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        complete = False
        try:
            deadline = time.monotonic() + 10
            binding = None
            while time.monotonic() < deadline:
                assert process.poll() is None, "standalone owner exited before readiness"
                status = invoke("status")
                if status.returncode == 0:
                    match = re.search(
                        r"^Theia Anti-DPI: connected revision=1 admission=true\r?\n"
                        r"instance=([0-9a-f]{64}) policy-sha256=([0-9a-f]{64})\r?$",
                        status.stdout, re.M,
                    )
                    if match is not None:
                        binding = match.groups()
                        break
                time.sleep(0.05)
            assert binding is not None and binding[1] == digest, "standalone live binding missing"
            instance, policy = binding
            proxy_status(binary, "PendingOwned")
            assert wininet_effective_snapshot() == (
                3, f"http=127.0.0.1:{http_port};https=127.0.0.1:{http_port}",
                "<local>;localhost;127.0.0.1;[::1]", before[3],
            ), "standalone did not publish the exact WinINet settings"
            stale = prior if prior is not None else "00" * 32
            assert instance != stale, "standalone owner identity reused"
            assert invoke("disconnect", "--instance", stale, "--revision", "1",
                          "--policy", policy).returncode != 0
            assert process.poll() is None
            # The first name is conclusively blocked before resolution.
            # The second reaches resolver policy, which denies its bootstrap.
            for host in ("blocked.theia-fixture.com", "resolver-denied.theia-fixture.com"):
                with socket.create_connection(("127.0.0.1", http_port), timeout=3) as sock:
                    sock.sendall(
                        f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii")
                    )
                    assert read_exact(sock, 24) == b"HTTP/1.1 403 Forbidden\r\n"
            with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as sock:
                sock.sendall(b"\x05\x01\x00")
                assert read_exact(sock, 2) == b"\x05\x00"
                sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb")
                assert read_exact(sock, 10) == b"\x05\x02\x00\x01" + bytes(6)
            stopped = invoke("disconnect", "--instance", instance, "--revision", "1",
                             "--policy", policy)
            assert stopped.returncode == 0, "standalone disconnect not accepted"
            assert process.wait(timeout=7) == 0, "standalone owner did not exit cleanly"
            proxy_status(binary, "NoJournal")
            assert wininet_effective_snapshot() == before, "standalone stop did not restore exact WinINet options"
            assert path.read_bytes() == initial
            assert_closed()
            prior = instance
            complete = True
        finally:
            if not complete:
                # The host is disposable and this fixture started with no
                # pending journal. A nonzero child exit may still leave one.
                # Preserve the primary error and never restore a foreign
                # or ambiguous snapshot.
                try:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                    status = subprocess.run(
                        [binary, "client", "proxy", "--status"],
                        capture_output=True, text=True, timeout=7, check=False,
                    )
                    if status.returncode == 0 and "PendingOwned" in status.stdout:
                        recovered = subprocess.run(
                            [binary, "client", "proxy", "--recover", "--confirm"],
                            capture_output=True, timeout=7, check=False,
                        )
                        if recovered.returncode != 0:
                            raise RuntimeError("standalone fixture recovery refused")
                    elif status.returncode != 0 or "NoJournal" not in status.stdout:
                        raise RuntimeError("standalone fixture ownership uncertain")
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    print("Standalone fixture cleanup failed: " + type(error).__name__, file=sys.stderr)
    print("STANDALONE_PROXY_NATIVE_LIFECYCLE_OK", flush=True)


def drive_dual_product(binary, client_binary, server, client, cert, admission, fingerprint,
                       http_port, socks_port, echo_port):
    # Rust starts this process only after real server IPC readiness. The
    # monotonic barrier therefore cannot expire before startup + 121s.
    scenario_started = time.monotonic()
    replay_deadline = scenario_started + 121.0
    phase_started = scenario_started

    def phase(name):
        # Fixed scenario labels and durations only, never terminal contents,
        # configuration, addresses, tokens or invitation URIs.
        nonlocal phase_started
        now = time.monotonic()
        print(f"REAL_TUI_PHASE {name} {now - phase_started:.3f}s", flush=True)
        phase_started = now

    assert Path(cert).is_file()  # The server fixture must have its certificate.
    # Full compiled-binary paths, not an injected TUI/IPC response. The
    # reference inventory is a local, pre-provisioned fixture; no internet.
    server = Path(server)
    client = Path(client)
    base = server.parent

    def read_config(path):
        return tomllib.loads(path.read_text(encoding="utf-8"))

    def active_profile_label(profile_id):
        for index, profile in enumerate(read_config(client)["client"]["profiles"], 1):
            if profile["id"] == profile_id:
                return f"Активный профиль: №{index} · {profile['server']}"
        raise AssertionError("Expected saved profile is missing: " + profile_id)

    def request_exit(tty):
        tty.send("\x1b")
        time.sleep(0.15)
        tty.send("q")

    def finish(tty):
        request_exit(tty)
        tty.close()

    def issue(tty, name):
        before = set(base.glob(".theia-export-*/invitation.theia"))
        tty.send("u")
        tty.wait("Имя пользователя")
        tty.send(name + "\r")
        tty.wait("Подтверждение нового пользователя")
        tty.send("y")
        tty.wait("Одноразовая выдача конфиденциальной ссылки")
        tty.send("f")
        tty.wait("Подтверждение конфиденциального экспорта")
        tty.send("y")
        tty.wait("Конфиденциальный файл создан")
        created = set(base.glob(".theia-export-*/invitation.theia")) - before
        assert len(created) == 1
        path = created.pop()
        with tty.lock:
            # The actual confidential URI must not be in the terminal stream.
            assert path.read_text(encoding="utf-8") not in tty.raw
        revision(binary, 1)
        # Do not concatenate ESC and the next navigation key: real terminals
        # may interpret the resulting sequence as an Alt-modified key.
        tty.send("\x1b")
        tty.wait("Параметры · Enter" if name == "own-user" else
                 "Защищённое подключение · только просмотр")
        return path

    server_cmd = [binary, "tui", "--role", "server", "--config", str(server)]
    tty = Terminal(server_cmd)
    try:
        tty.wait("Параметры · Enter")
        own_link = issue(tty, "own-user")
        tty.send("j")
        tty.wait("Защищённое подключение · только просмотр")
        reality_link = issue(tty, "reality-user")
        saved = read_config(server)["server"]
        assert "own-user" in saved["inbounds"][0]["allowed_user_ids"]
        assert "reality-user" in saved["inbounds"][1]["allowed_user_ids"]
        assert "own-user" not in saved["inbounds"][1]["allowed_user_ids"]
        tty.send("\x12")
        tty.wait("Подтвердить применение авторизации")
        revision(binary, 1)
        tty.send("y")
        tty.wait("Применено: подтверждено сервером")
        revision(binary, 2)
        finish(tty)
    finally:
        if tty.alive():
            tty.close(expect_success=False)

    phase("server-authorization")

    # A refused rollback is nonmutating and needs no REALITY enrollment.
    # Exercise it in a separate real terminal during the startup window.
    # Keep the exact pre-cancellation bytes for the later confirmed rollback.
    before_rollback = server.read_bytes()
    tty = Terminal(server_cmd)
    try:
        tty.wait("Параметры · Enter")
        tty.send("v")
        tty.wait("Версия прав доступа: 2")
        tty.send("b")
        tty.wait("Откат авторизации, revision=2")
        tty.send("n")
        tty.wait("Параметры · Enter")
        revision(binary, 2)
        assert server.read_bytes() == before_rollback
        tty.send("q")
        tty.close()
    finally:
        if tty.alive():
            tty.close(expect_success=False)

    phase("rollback-refusal")

    # Headless Own-TLS client is a real native executable using protected IPC.
    if os.name == "nt":
        os.environ["THEIA_CLIENT_CONTROL_PIPE"] = f"tui-dual-{os.getpid()}"
    else:
        control = base / "client-ipc"
        control.mkdir(mode=0o700)
        os.environ["THEIA_CLIENT_CONTROL_DIR"] = str(control)

    def client_revision(expected):
        out = subprocess.run([client_binary, "client", "status"], capture_output=True,
                             text=True, timeout=3)
        return out.returncode == 0 and f"revision={expected};" in out.stdout

    headless = subprocess.Popen([client_binary, "client", "run", "--config", str(client)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    tty = None
    rollback_tty = None
    try:
        deadline = time.monotonic() + 6
        while not client_revision(1):
            assert headless.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
        client_cmd = [client_binary, "tui", "--role", "client", "--config", str(client)]
        tty = Terminal(client_cmd)
        tty.wait("Режим подключения")
        original = client.read_bytes()
        tty.send("i")
        tty.wait("Вставьте ключ (скрыто)")
        tty.send(str(own_link) + "\r")
        tty.wait("Проверка ключа · собственный TLS")
        # Issued Own-TLS keys carry their verified certificate anchor.
        tty.wait("Закреплён в ключе, соединение ещё НЕ проверено")
        assert client.read_bytes() == original
        tty.send("y")
        tty.wait("Профиль сохранён")
        assert read_config(client)["client"]["active_profile"] == "home"
        assert client_revision(1)
        tty.send("\x1b")
        tty.wait("Режим подключения")
        tty.send("A")
        tty.wait("Активный профиль в TOML:")
        tty.send("y")
        tty.wait(active_profile_label("public"))
        assert read_config(client)["client"]["active_profile"] == "public"
        assert client_revision(1)
        tty.send("V")
        tty.wait("Фоновый клиент: работает (версия 1)")
        tty.send("h")
        tty.wait("Применение настроек фонового клиента (версия 1)")
        assert client_revision(1)
        tty.send("n")
        tty.wait("Фоновый клиент: работает (версия 1)")
        assert client_revision(1)
        tty.send("h")
        tty.wait("Применение настроек фонового клиента (версия 1)")
        tty.send("y")
        tty.wait("Настройки фонового клиента применены (версия 2)")
        assert client_revision(2)
        test_tunnels(http_port, socks_port, echo_port)
        tty.send("\x1b")
        tty.wait("Режим подключения")
        headless.terminate()
        headless.wait(timeout=3)

        phase("own-tls")
        # A local invitation preview validates the signed key but does not
        # enroll, create material, contact a server or change the runtime.
        # Move only this read-only screen into the existing waiting window.
        def preview_enrollment():
            tty.send("i")
            tty.wait("Вставьте ключ (скрыто)")
            tty.send(str(reality_link) + "\r")
            tty.wait("ПРЕДПРОСМОТР: самодостаточный ключ REALITY")

        before = set(base.glob(".theia-enroll-*"))
        saved = client.read_bytes()
        preview_enrollment()
        assert client.read_bytes() == saved
        assert set(base.glob(".theia-enroll-*")) == before
        phase("offline-preview")

        # Keep the independent third server TUI process, but start it while
        # the replay guard is already waiting. No rollback review or mutation
        # has been requested yet. The earlier refusal used its own process.
        rollback_tty = Terminal(server_cmd)
        rollback_tty.wait("Параметры · Enter")
        assert server.read_bytes() == before_rollback
        revision(binary, 2)
        phase("rollback-terminal-ready")

        # Do not confirm enrollment or connect before the real replay window.
        replay_wait_started = time.monotonic()
        while (remaining := replay_deadline - time.monotonic()) > 0:
            time.sleep(remaining)
        assert time.monotonic() >= replay_deadline
        replay_wait = time.monotonic() - replay_wait_started
        phase("replay-wait")
        revision(binary, 2)

        def confirm_enrollment():
            tty.send("y")
            # Successful managed enrollment opens registration automatically.
            tty.wait("Материалы подготовлены")

        def enroll():
            preview_enrollment()
            confirm_enrollment()

        # First complete local enrollment, cancel before TOML registration.
        confirm_enrollment()
        assert client.read_bytes() == saved
        assert len(set(base.glob(".theia-enroll-*")) - before) == 1
        tty.send("\x1b")
        tty.wait("Вставьте ключ (скрыто)")
        assert set(base.glob(".theia-enroll-*")) == before
        assert client.read_bytes() == saved

        phase("enrollment-cancel")

        # Re-run and actually register: still no implicit activation.
        enroll()
        tty.send("\x15reality-profile\r")
        tty.wait("Register REALITY profile")
        assert client.read_bytes() == saved
        tty.send("y")
        tty.wait("Профиль сохранён")
        assert read_config(client)["client"]["active_profile"] == "public"
        tty.send("\x1b")
        tty.wait("Режим подключения")
        tty.send("A")
        tty.wait("Активный профиль в TOML:")
        tty.send("y")
        tty.wait(active_profile_label("reality-profile"))
        assert read_config(client)["client"]["active_profile"] == "reality-profile"
        phase("registration")
        tty.send("V")
        tty.wait("Запустить локальный прокси")
        tty.send("s")
        tty.wait("Запустить локальный прокси для выбранного сервера?")
        tty.send("y")
        tty.wait("Локальный прокси работает. Это не подтверждает связь с сервером.")
        try:
            test_tunnels(http_port, socks_port, echo_port, parallel=True)
        except (AssertionError, OSError) as error:
            # Keep diagnostics bounded and do not print confidential PTY input.
            with tty.lock:
                overflow = "stack overflow" in tty.raw.lower() or "overflowed its stack" in tty.raw.lower()
            error.add_note(f"REALITY local proxy: terminal_alive={tty.alive()}, stack_overflow_marker={overflow}")
            raise
        tty.wait("последнее подтверждённое соединение: H")
        phase("reality-exchange")
        tty.send("x")
        tty.wait("Остановить локальный прокси?")
        tty.send("y")
        tty.wait("Локальный прокси остановлен")
        phase("client-runtime-stopped")
        request_exit(tty)
        # Read-only server review may overlap the client's normal exit. The
        # confirmed rollback still requires actual client exit with status 0.
        with ThreadPoolExecutor(max_workers=1) as pool:
            client_exit = pool.submit(tty.wait_exit)
            rollback_tty.send("v")
            rollback_tty.wait("Версия прав доступа: 2")
            rollback_tty.send("b")
            rollback_tty.wait("Откат авторизации, revision=2")
            phase("rollback-review")
            client_exit.result()
            phase("client-process-exit")
            # The child has exited; its final ConPTY output is independently
            # checked while the server performs the separate confirmed action.
            # Both readers must drain and verify exit evidence before success.
            client_drain = pool.submit(tty.close)
            assert server.read_bytes() == before_rollback
            revision(binary, 2)
            rollback_tty.send("y")
            rollback_tty.wait("Авторизация восстановлена, новая revision=3")
            revision(binary, 3)
            assert server.read_bytes() == before_rollback
            phase("rollback-apply")
            finish(rollback_tty)
            client_drain.result()
            phase("confirmed-rollback")
        tty = None
        rollback_tty = None
    finally:
        original = sys.exception()
        try:
            for terminal in (tty, rollback_tty):
                if terminal is not None:
                    try:
                        terminal.close(expect_success=False)
                    except (AssertionError, OSError) as cleanup_error:
                        if original is None:
                            raise
                        original.add_note(f"Terminal cleanup failed: {type(cleanup_error).__name__}")
        finally:
            if headless.poll() is None:
                headless.kill()
                headless.wait(timeout=3)

    # Preserve the previous active driver budget; only real barrier waiting
    # is excluded. The Rust harness independently enforces the total budget.
    assert time.monotonic() - scenario_started - replay_wait <= 50.0


def drive_anti_dpi_setup_review(binary, config):
    """Actual ConPTY input, offline setup review and saved ingress switch.
    Never accept the elevation/connect review on the CI control-plane host.
    """
    assert os.name == "nt"
    import winreg

    config = Path(config)
    root = Path(os.environ["ProgramFiles"]) / "TheiaAntiDpi"

    def assert_no_setup():
        assert not root.exists(), "offline TUI review published a machine installation"
        service = subprocess.run(
            ["sc.exe", "query", "TheiaAntiDpiOwner"], capture_output=True, timeout=5
        )
        assert service.returncode == 1060, "offline TUI review created an SCM owner"
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\TheiaAntiDpiMachineGuardV1"
            ) as handle:
                try:
                    winreg.QueryValueEx(handle, "RecoveryV1")
                except FileNotFoundError:
                    pass
                else:
                    raise AssertionError("offline TUI review created recovery intent")
        except FileNotFoundError:
            pass

    assert_no_setup()
    before = wininet_snapshot()
    original = config.read_bytes()
    initial = tomllib.loads(original.decode("utf-8"))["anti_dpi"]
    assert initial["ingress_mode"] == "tun"
    # Point diagnostics at an existing regular file, not a directory.
    # This exercises the real error-screen fallback without launching Explorer
    # or requiring elevated access on a headless CI runner.
    tty = Terminal(
        [binary, "anti-dpi", "tui", "--config", str(config)],
        env_overrides={"THEIA_TRACE_DIR": str(config.resolve())},
    )
    finished = False
    try:
        tty.wait("TUN не установлен")
        tty.send("\x1b[19~")  # F8 via actual ConPTY input
        tty.wait("Не удалось открыть папку журналов")
        tty.wait("Каталог:")
        tty.send("\x1b")
        tty.wait("TUN не установлен")
        assert config.read_bytes() == original
        assert_no_setup()
        tty.send("o")
        tty.wait("Не удалось открыть папку журналов")
        tty.wait("Каталог:")
        tty.send("\x1b")
        tty.wait("TUN не установлен")
        assert config.read_bytes() == original
        assert_no_setup()
        tty.send("i")
        tty.wait("Весь TCP/UDP IPv4/IPv6 компьютера")
        tty.wait("официальный Wintun")
        # Enter defaults to cancellation, not installation or UAC.
        tty.send("\r")
        tty.wait("TUN не установлен")
        assert config.read_bytes() == original
        assert_no_setup()
        tty.send("i")
        tty.wait("Весь TCP/UDP IPv4/IPv6 компьютера")
        tty.send("\x1b")
        tty.wait("TUN не установлен")
        assert config.read_bytes() == original
        assert_no_setup()

        tty.send("g")
        tty.wait("Настройки будут использованы при следующем подключении")
        tty.send("y")
        tty.wait("Настройки сохранены. Сеть не запускалась.")
        saved = tomllib.loads(config.read_text(encoding="utf-8"))["anti_dpi"]
        assert saved == dict(initial, ingress_mode="system_proxy", revision=initial["revision"] + 1)
        tty.wait("Выбрать TUN")
        tty.send("g")
        tty.wait("Настройки будут использованы при следующем подключении")
        tty.send("y")
        tty.wait("TUN не установлен")
        saved = tomllib.loads(config.read_text(encoding="utf-8"))["anti_dpi"]
        assert saved == dict(initial, revision=initial["revision"] + 2)
        assert_no_setup()
        assert wininet_snapshot() == before, "offline ingress switch changed WinINet settings"
        tty.send("q")
        finished = True
    finally:
        tty.close(expect_success=finished)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--client-binary")
    parser.add_argument("--config", required=True)
    parser.add_argument("--scenario", choices=("apply", "reject", "dirty", "readonly", "client", "client-proxy", "dual-product", "anti-dpi-setup-review"), required=True)
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--http-port", type=int)
    parser.add_argument("--socks-port", type=int)
    parser.add_argument("--echo-port", type=int)
    parser.add_argument("--client")
    parser.add_argument("--cert")
    parser.add_argument("--admission")
    parser.add_argument("--fingerprint")
    args = parser.parse_args()
    if args.scenario == "dual-product":
        assert args.client_binary, "dual-product requires a distinct client executable"
        drive_dual_product(args.binary, args.client_binary, args.config, args.client, args.cert,
                           args.admission, args.fingerprint, args.http_port,
                           args.socks_port, args.echo_port)
    elif args.scenario == "anti-dpi-setup-review":
        drive_anti_dpi_setup_review(args.binary, args.config)
    elif args.scenario == "client-proxy":
        assert all(port and 0 < port < 65536 for port in
                   (args.http_port, args.socks_port, args.echo_port))
        drive_client_proxy(args.binary, args.config, args.http_port,
                           args.socks_port, args.echo_port)
        drive_standalone_proxy_lifecycle(args.binary, args.config)
    else:
        if args.scenario == "client":
            assert args.client_binary, "client scenario requires a distinct client executable"
        drive(args.binary, args.client_binary, args.config, args.scenario, args.revision)
    print("REAL_TUI_PTY_E2E_OK: " + args.scenario)


if __name__ == "__main__":
    main()
