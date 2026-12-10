import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-wsl.py"
spec = importlib.util.spec_from_file_location("ci_wsl", source)
wsl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wsl)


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

    def test_global_deadline_prevents_new_operation(self):
        execute = self.execute()
        with self.assertRaisesRegex(ValueError, "budget exhausted"):
            wsl.provision(lambda: 2, execute, Mock(side_effect=[0, 146]))
        execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
