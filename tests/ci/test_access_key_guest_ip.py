#!/usr/bin/env python3
"""Cheap dependency-free Access-key guest-network preflight.

In particular ipaddress.ip_address(...).is_loopback is a boolean *property*,
not a callable. This regression previously cost over 6 minutes of Rust build.
"""
from __future__ import annotations

import hashlib
import importlib.util
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "access-key-cross-os-ci.py"
spec = importlib.util.spec_from_file_location("theia_access_key_cross_os_ci", SCRIPT)
assert spec is not None and spec.loader is not None
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

guest_server_path = ROOT / "scripts" / "access-key-wsl-server.py"
guest_spec = importlib.util.spec_from_file_location("theia_access_key_wsl_server", guest_server_path)
assert guest_spec is not None and guest_spec.loader is not None
guest_server = importlib.util.module_from_spec(guest_spec)
guest_spec.loader.exec_module(guest_server)


class LinuxGuestAddressTests(TestCase):
    def test_accepts_native_guest_ipv4(self) -> None:
        self.assertIsNone(guest_server.require_guest_ipv4("172.25.17.8"))

    def test_rejects_loopback_unspecified_ipv6_and_invalid(self) -> None:
        for candidate in ("127.0.0.1", "0.0.0.0", "::1", "not-an-ip"):
            with self.subTest(address=candidate):
                with self.assertRaisesRegex(RuntimeError, "guest IPv4"):
                    guest_server.require_guest_ipv4(candidate)


class LinuxCertificateTests(TestCase):
    def test_fixture_cert_must_be_tls_server_leaf_not_ca(self) -> None:
        # Strict rustls trust checks rejected the old CA:TRUE/keyCertSign
        # self-signed certificate as an end-entity during real cross-OS E2E.
        with TemporaryDirectory() as directory:
            cert, key = guest_server.certificate(Path(directory), "server")
            self.assertTrue(key.is_file())
            details = subprocess.run(
                ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                capture_output=True,
                text=True,
                check=True,
                timeout=12,
            ).stdout
            self.assertIn("CA:FALSE", details)
            self.assertIn("TLS Web Server Authentication", details)


class GuestIpTests(TestCase):
    def test_selects_non_loopback_virtual_nic(self) -> None:
        with patch.object(driver, "linux", return_value="127.0.0.1 ::1 172.25.17.8 192.168.0.1"):
            self.assertEqual(driver.guest_ip(), "172.25.17.8")

    def test_rejects_loopback_invalid_and_ipv6_only(self) -> None:
        with patch.object(driver, "linux", return_value="not-an-ip 127.0.0.1 ::1"):
            with self.assertRaisesRegex(RuntimeError, "non-loopback IPv4"):
                driver.guest_ip()


class StreamedGuestArtifactTests(TestCase):
    def test_streams_exact_bytes_to_linux_and_checks_sha256(self) -> None:
        data = b"ELF-like compiled test fixture"
        with TemporaryDirectory() as directory:
            source = Path(directory) / "theia-test"
            source.write_bytes(data)
            reply = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            with patch.object(driver.subprocess, "run", return_value=reply) as run, patch.object(
                driver, "linux", return_value=hashlib.sha256(data).hexdigest() + "  /tmp/theia"
            ):
                driver.copy_into_guest(source, "/tmp/theia")
            self.assertEqual(run.call_args.kwargs["input"], data)
            self.assertIn("dd", run.call_args.args[0])
            self.assertNotIn("sh", run.call_args.args[0])
            self.assertNotIn("wslpath", run.call_args.args[0])

    def test_rejects_changed_guest_artifact_and_empty_source(self) -> None:
        with TemporaryDirectory() as directory:
            source = Path(directory) / "theia-test"
            source.write_bytes(b"ELF-like source")
            reply = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            with patch.object(driver.subprocess, "run", return_value=reply), patch.object(
                driver, "linux", return_value="0" * 64 + "  /tmp/theia"
            ):
                with self.assertRaisesRegex(RuntimeError, "differs"):
                    driver.copy_into_guest(source, "/tmp/theia")
            source.write_bytes(b"")
            with self.assertRaisesRegex(RuntimeError, "empty or oversized"):
                driver.copy_into_guest(source, "/tmp/theia")


class CrossHostEvidenceTests(TestCase):
    def test_requires_exact_named_windows_test_and_success_summary(self) -> None:
        marker = f"test {driver.WINDOWS_FIXTURE} ... ok\n".encode()
        summary = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n"
        for code, output, accepted in (
            (0, marker + summary, True),
            (0, b"test result: ok. 0 passed; 0 failed;\n", False),
            (0, summary, False),
            (0, marker + marker + summary, False),
            (0, marker + summary + summary, False),
            (1, marker + summary, False),
        ):
            with self.subTest(code=code, output=output):
                evidence = ("\n".join(driver.REALITY_MARKERS) + "\n").encode()
                reply = SimpleNamespace(returncode=code, stdout=output, stderr=evidence)
                with patch.object(driver.subprocess, "run", return_value=reply) as run:
                    if accepted:
                        driver.run_windows_fixture(Path("fixture.exe"), {}, b"private-fixture")
                        self.assertEqual(run.call_args.kwargs["input"], b"private-fixture")
                        self.assertNotIn("private-fixture", run.call_args.args[0])
                    else:
                        with self.assertRaisesRegex(RuntimeError, "failed or did not run"):
                            driver.run_windows_fixture(Path("fixture.exe"), {}, b"private-fixture")

    def test_requires_each_reality_outcome_exactly_once(self) -> None:
        output = (f"test {driver.WINDOWS_FIXTURE} ... ok\n"
                  "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n").encode()
        for markers in (driver.REALITY_MARKERS[:-1], (*driver.REALITY_MARKERS, driver.REALITY_MARKERS[0])):
            reply = SimpleNamespace(returncode=0, stdout=output,
                                    stderr="\n".join(markers).encode())
            with patch.object(driver.subprocess, "run", return_value=reply):
                with self.assertRaisesRegex(RuntimeError, "confirmed REALITY modes="):
                    driver.run_windows_fixture(Path("fixture.exe"), {}, b"private-fixture")

    def test_private_invitation_transfer_is_bounded(self) -> None:
        for code, data in ((0, b"key"), (0, b""), (0, b"x" * 2049), (0, b"\xff"), (1, b"key")):
            reply = SimpleNamespace(returncode=code, stdout=data)
            with patch.object(driver.subprocess, "run", return_value=reply) as run:
                if code == 0 and data == b"key":
                    self.assertEqual(driver.read_private_invitation("/tmp/test"), data)
                    self.assertIn("2049", run.call_args.args[0])
                else:
                    with self.assertRaisesRegex(RuntimeError, "bounded confidential"):
                        driver.read_private_invitation("/tmp/test")

    def test_requires_guest_exit_zero_and_no_premature_exit(self) -> None:
        from unittest.mock import Mock
        for status in (0, 7):
            server = Mock()
            server.poll.side_effect = [None, status]
            server.wait.return_value = status
            with patch.object(driver.subprocess, "run") as stop:
                if status == 0:
                    driver.stop_guest(server, "/tmp/test")
                else:
                    with self.assertRaisesRegex(RuntimeError, "shutdown failed"):
                        driver.stop_guest(server, "/tmp/test")
                self.assertTrue(stop.call_args.kwargs["check"])
                server.kill.assert_not_called()
        server = Mock()
        server.poll.return_value = 0
        with patch.object(driver.subprocess, "run") as stop:
            with self.assertRaisesRegex(RuntimeError, "exited before"):
                driver.stop_guest(server, "/tmp/test")
            stop.assert_not_called()

    def test_guest_stop_timeout_kills_and_remains_failure(self) -> None:
        from unittest.mock import Mock
        server = Mock()
        server.poll.return_value = None
        server.wait.side_effect = [subprocess.TimeoutExpired("guest", 12), -9]
        with patch.object(driver.subprocess, "run"):
            with self.assertRaises(subprocess.TimeoutExpired):
                driver.stop_guest(server, "/tmp/test")
        server.kill.assert_called_once()
        self.assertEqual(server.wait.call_count, 2)


class GuestIsolationTests(TestCase):
    def test_owned_fixture_route_is_removed_after_use(self) -> None:
        empty = SimpleNamespace(stdout=b"[]")
        owned = SimpleNamespace(stdout=b'[{"type":"prohibit","dst":"93.184.216.2"}]')
        with patch.object(guest_server.subprocess, "run",
                          side_effect=[empty, empty, owned, owned, empty, empty]) as run:
            with guest_server.isolated_reference():
                pass
            self.assertIn("add", run.call_args_list[1].args[0])
            self.assertIn("del", run.call_args_list[4].args[0])

    def test_existing_or_changed_route_is_not_removed(self) -> None:
        empty = SimpleNamespace(stdout=b"[]")
        owned = SimpleNamespace(stdout=b'[{"type":"prohibit","dst":"93.184.216.2"}]')
        foreign = SimpleNamespace(stdout=b'[{"type":"unicast","dst":"93.184.216.2"}]')
        for replies in ([foreign], [empty, empty, owned, foreign]):
            with patch.object(guest_server.subprocess, "run", side_effect=replies) as run:
                with self.assertRaises(RuntimeError):
                    with guest_server.isolated_reference():
                        pass
                self.assertFalse(any("del" in call.args[0] for call in run.call_args_list))


if __name__ == "__main__":
    main()
