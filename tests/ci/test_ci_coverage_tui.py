import importlib.util
from pathlib import Path
import tempfile
import subprocess
import tomllib
import unittest
from unittest.mock import Mock

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-coverage-tui.py"
spec = importlib.util.spec_from_file_location("ci_coverage_tui", source)
tui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tui)
OK = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured"
MISS = "error: no matching package named fixture found\nAs a reminder, you're using offline mode"
DOWNLOAD = "error: failed to download fixture v1.0.0\nCaused by:\n  attempting to make an HTTP request, but --offline was specified"


class CoverageTuiTests(unittest.TestCase):
    def test_exact_target_uses_offline_cache(self):
        execute = Mock(return_value=(0, OK))
        tui.run({"RUNNER_OS": "Windows"}, execute)
        execute.assert_called_once_with({"RUNNER_OS": "Windows", "CARGO_NET_OFFLINE": "true"})

    def test_only_resolution_miss_falls_back(self):
        for miss in (MISS, DOWNLOAD):
            execute = Mock(side_effect=[(101, miss), (0, OK)])
            tui.run({"RUNNER_OS": "Windows"}, execute)
            self.assertEqual(execute.call_count, 2)
            self.assertEqual(execute.call_args.args[0]["CARGO_NET_OFFLINE"], "false")

    def test_compile_or_test_failure_never_retries(self):
        for output in (MISS + "\n   Compiling fixture v1.0.0",
                       MISS + "\n     Running tests/fixture.rs",
                       "error: could not compile fixture", "test result: FAILED", ""):
            execute = Mock(return_value=(101, output))
            with self.assertRaises(ValueError):
                tui.run({"RUNNER_OS": "Windows"}, execute)
            self.assertEqual(execute.call_count, 1)

    def test_success_without_exact_test_is_rejected(self):
        for output in ("", OK + "\n" + OK, "test result: ok. 0 passed; 0 failed; 1 ignored;"):
            execute = Mock(return_value=(0, output))
            with self.assertRaises(ValueError):
                tui.run({"RUNNER_OS": "Windows"}, execute)
            self.assertEqual(execute.call_count, 1)

    def test_debug_override_is_local_and_does_not_change_dependencies(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with tui.lightweight_tui_debug_info(root):
                config = tomllib.loads((root / ".cargo/config.toml").read_text())
                self.assertEqual(config, {"profile": {
                    "dev": {"package": {"theia": {"debug": 0}}},
                    "test": {"package": {"theia": {"debug": 0}}},
                }})
            self.assertFalse((root / ".cargo").exists())

    def test_debug_override_never_overwrites_existing_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / ".cargo/config.toml"
            config.parent.mkdir()
            config.write_text("original")
            with self.assertRaises(FileExistsError):
                with tui.lightweight_tui_debug_info(root):
                    self.fail("unexpected overwrite")
            self.assertEqual(config.read_text(), "original")

    def test_native_integration_keeps_every_target_and_cleans_failed_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def execute(command, **kwargs):
                self.assertEqual(command, ("cargo", "nextest", "run", "--workspace",
                                          "--test", "*", "--locked", "--no-fail-fast"))
                self.assertTrue(kwargs["check"])
                self.assertEqual(kwargs["cwd"], root)
                self.assertTrue((root / ".cargo/config.toml").is_file())
                raise subprocess.CalledProcessError(1, command)
            with self.assertRaises(subprocess.CalledProcessError):
                tui.native_windows_integration({"RUNNER_OS": "Windows"}, root, execute)
            self.assertFalse((root / ".cargo").exists())
            mock = Mock()
            tui.native_windows_integration({"RUNNER_OS": "Windows"}, root, mock)
            mock.assert_called_once()
            with self.assertRaises(ValueError):
                tui.native_windows_integration({"RUNNER_OS": "Linux"}, root, Mock())

    def test_windows_coverage_integration_keeps_all_targets_features_and_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def execute(command, **kwargs):
                self.assertEqual(command, ("cargo", "llvm-cov", "nextest", "--workspace",
                                          "--test", "*", "--all-features", "--locked",
                                          "--no-report", "--no-fail-fast"))
                self.assertTrue(kwargs["check"])
                self.assertEqual(kwargs["cwd"], root)
                self.assertEqual(kwargs["env"], {"RUNNER_OS": "Windows"})
                config = tomllib.loads((root / ".cargo/config.toml").read_text())
                self.assertEqual(config["profile"]["test"]["package"]["theia"]["debug"], 0)
                raise subprocess.CalledProcessError(1, command)
            with self.assertRaises(subprocess.CalledProcessError):
                tui.coverage_windows_integration({"RUNNER_OS": "Windows"}, root, execute)
            self.assertFalse((root / ".cargo").exists())
            mock = Mock()
            tui.coverage_windows_integration({"RUNNER_OS": "Windows"}, root, mock)
            mock.assert_called_once()
            self.assertFalse((root / ".cargo").exists())
            with self.assertRaises(ValueError):
                tui.coverage_windows_integration({"RUNNER_OS": "Linux"}, root, Mock())

    def test_linux_runs_once(self):
        execute = Mock(return_value=(0, OK))
        tui.run({"RUNNER_OS": "Linux"}, execute)
        execute.assert_called_once_with({"RUNNER_OS": "Linux"})


if __name__ == "__main__":
    unittest.main()
