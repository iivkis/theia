import importlib.util
import contextlib
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-wsl.py"
spec = importlib.util.spec_from_file_location("ci_wsl", source)
wsl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wsl)


class WslCaptureTests(unittest.TestCase):
    def invoke(self, run):
        return wsl.run_without_pipes(
            ["wsl.exe", "--version"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=10, check=False, run=run)

    def test_capture_uses_files_not_inherited_pipes(self):
        def run(args, **kw):
            self.assertEqual(kw["timeout"], 10)
            self.assertIs(kw["stdin"], subprocess.DEVNULL)
            self.assertNotEqual(kw["stdout"], subprocess.PIPE)
            self.assertNotEqual(kw["stderr"], subprocess.PIPE)
            kw["stdout"].write(b"Linux")
            kw["stderr"].write(b"diagnostic")
            return subprocess.CompletedProcess(args, 0)
        result = self.invoke(run)
        self.assertEqual(result.stdout, b"Linux")
        self.assertEqual(result.stderr, b"diagnostic")
        self.assertEqual(result.returncode, 0)

    def test_timeout_remains_terminal(self):
        run = Mock(side_effect=subprocess.TimeoutExpired("wsl", 10))
        with self.assertRaises(subprocess.TimeoutExpired):
            self.invoke(run)
        run.assert_called_once()

    def test_oversize_capture_is_rejected(self):
        def run(args, **kw):
            kw["stdout"].write(b"x" * 65537)
            return subprocess.CompletedProcess(args, 0)
        with self.assertRaisesRegex(ValueError, "diagnostic bound"):
            self.invoke(run)


class WslProvisionTests(unittest.TestCase):
    def execute(self, missing=(), kernel=b"Linux", release=b"6.6-microsoft-standard-WSL2",
                version=b'ID=ubuntu\nVERSION_ID="24.04"\n'):
        def invoke(args, **kw):
            self.assertEqual(args[0], "wsl.exe")
            self.assertIs(kw["stdin"], subprocess.DEVNULL)
            self.assertGreater(kw["timeout"], 0)
            self.assertLessEqual(kw["timeout"], 100)
            self.assertFalse(kw["check"])
            output = b""
            code = 0
            if "--" in args:
                guest = args[args.index("--") + 1:]
                self.assertIn("--user", args)
                if guest == ["uname", "-s"]:
                    output = kernel
                elif guest == ["uname", "-r"]:
                    output = release
                elif guest == ["cat", "/etc/os-release"]:
                    output = version
                elif guest[0] == "test":
                    code = int(guest[-1].split("/")[-1] in missing)
            return subprocess.CompletedProcess(args, code, stdout=output, stderr=b"")
        return Mock(side_effect=invoke)

    def test_reuses_registered_wsl2_without_install_or_apt(self):
        execute = self.execute()
        wsl.provision(lambda: 2, execute)
        calls = [c.args[0] for c in execute.call_args_list]
        self.assertFalse(any("--install" in c or "apt-get" in c for c in calls))

    def test_installs_exact_distro_once_without_interactive_launch(self):
        execute = self.execute()
        wsl.provision(Mock(side_effect=[None, 2]), execute)
        calls = [c.args[0] for c in execute.call_args_list]
        self.assertEqual(calls[0], ["wsl.exe", "--set-default-version", "2"])
        self.assertEqual(calls[1], ["wsl.exe", "--install", "--distribution", "Ubuntu-24.04",
                                    "--web-download", "--no-launch"])
        self.assertEqual(sum("--install" in c for c in calls), 1)

    def test_cold_boot_has_longer_limit_but_warm_boot_does_not(self):
        for registered, expected in ((None, 45), (2, 20)):
            with self.subTest(registered=registered):
                execute = self.execute()
                registration = Mock(side_effect=[registered, 2])
                wsl.provision(registration, execute, clock=lambda: 0)
                kernel = next(c for c in execute.call_args_list
                              if c.args[0][-2:] == ["uname", "-s"])
                self.assertEqual(kernel.kwargs["timeout"], expected)

    def test_cold_boot_is_clipped_to_remaining_global_budget(self):
        execute = self.execute()
        base = execute.side_effect
        elapsed = 0

        def invoke(args, **kw):
            nonlocal elapsed
            if "--install" in args:
                elapsed = 120
            if args[-2:] == ["uname", "-s"]:
                self.assertEqual(kw["timeout"], 25)
                raise subprocess.TimeoutExpired(args, kw["timeout"])
            return base(args, **kw)

        execute.side_effect = invoke
        with self.assertRaisesRegex(ValueError, "kernel timed out"):
            wsl.provision(lambda: None, execute, clock=lambda: elapsed)
        self.assertEqual(execute.call_count, 3)

    def test_apt_only_when_missing(self):
        execute = self.execute(missing=("openssl",))
        wsl.provision(lambda: 2, execute)
        calls = [c.args[0] for c in execute.call_args_list if "apt-get" in c.args[0]]
        self.assertEqual(len(calls), 2)
        self.assertIn("APT::Update::Error-Mode=any", calls[0])
        self.assertIn("--no-install-recommends", calls[1])

    def test_wrong_version_kernel_or_distribution_rejected(self):
        for registered, execute in ((1, self.execute()), (2, self.execute(kernel=b"Windows")),
                                    (2, self.execute(release=b"4.4-Microsoft")),
                                    (2, self.execute(version=b"ID=ubuntu\nVERSION_ID=22.04"))):
            with self.subTest(registered=registered), self.assertRaises(ValueError):
                wsl.provision(lambda: registered, execute)

    def test_timeout_and_failure_are_terminal(self):
        for outcome in (subprocess.TimeoutExpired("wsl", 10),
                        subprocess.CompletedProcess(["wsl"], 1, stdout=b"", stderr=b"")):
            execute = Mock(side_effect=outcome) if isinstance(outcome, Exception) else Mock(return_value=outcome)
            with self.assertRaises(ValueError):
                wsl.provision(lambda: None, execute)
            execute.assert_called_once()

    def test_terminal_install_failure_logs_only_numeric_hresult(self):
        execute = self.execute()
        base = execute.side_effect

        def invoke(args, **kw):
            if "--install" in args:
                return subprocess.CompletedProcess(
                    args, 4294967295, stdout=b"private-path 0x80072ee2",
                    stderr="private-account 0x80070005".encode("utf-16-le"))
            return base(args, **kw)

        execute.side_effect = invoke
        log = io.StringIO()
        with contextlib.redirect_stdout(log), self.assertRaisesRegex(ValueError, "install failed"):
            wsl.provision(lambda: None, execute)
        self.assertIn("0X80072EE2", log.getvalue())
        self.assertIn("0X80070005", log.getvalue())
        self.assertNotIn("private-", log.getvalue())
        self.assertEqual(execute.call_count, 2)

    def test_global_deadline_prevents_new_operation(self):
        execute = self.execute()
        with self.assertRaisesRegex(ValueError, "budget exhausted"):
            wsl.provision(lambda: 2, execute, Mock(side_effect=[0, 146]))
        execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
