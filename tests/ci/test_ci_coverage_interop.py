import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-coverage-interop.py"
spec = importlib.util.spec_from_file_location("ci_coverage_interop", source)
interop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(interop)

NAME = "module::tests::fixture"
OK = f"test {NAME} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured"
MISS = "error: no matching package named fixture found\nAs a reminder, you're using offline mode"
WINDOWS = {"RUNNER_OS": "Windows"}


class CoverageInteropTests(unittest.TestCase):
    def test_windows_exact_locked_fixture_offline_first(self):
        execute = Mock(return_value=(0, OK))
        interop.run(WINDOWS, ("--lib",), NAME, execute)
        execute.assert_called_once_with(
            dict(WINDOWS, CARGO_NET_OFFLINE="true"),
            ("cargo", "llvm-cov", "test", "--workspace", "--all-features",
             "--locked", "--no-report", "--lib", "--", NAME, "--ignored", "--exact", "--nocapture"))

    def test_exact_integration_target_and_linux_environment(self):
        execute = Mock(return_value=(0, OK))
        env = {"RUNNER_OS": "Linux"}
        interop.run(env, ("--test", "fixture"), NAME, execute)
        execute.assert_called_once_with(
            env, ("cargo", "llvm-cov", "test", "--workspace", "--all-features",
                  "--locked", "--no-report", "--test", "fixture", "--", NAME,
                  "--ignored", "--exact", "--nocapture"))

    def test_only_prebuild_miss_can_retry(self):
        execute = Mock(side_effect=[(101, MISS), (0, OK)])
        interop.run(WINDOWS, ("--lib",), NAME, execute)
        self.assertEqual(execute.call_count, 2)
        self.assertEqual(execute.call_args.args[0]["CARGO_NET_OFFLINE"], "false")
        for activity in ("Compiling fixture", r"Running tests\fixture.rs", "running 1 test"):
            execute = Mock(return_value=(101, MISS + "\n" + activity))
            with self.assertRaises(ValueError):
                interop.run(WINDOWS, ("--lib",), NAME, execute)
            execute.assert_called_once()

    def test_wrong_missing_duplicate_or_failed_fixture_is_rejected(self):
        for status, output in (
            (0, OK.replace(NAME, "other")),
            (0, OK.split("\n")[1]),
            (0, OK + "\n" + OK),
            (0, f"test {NAME} ... ok\ntest result: ok. 0 passed; 0 failed; 1 ignored;"),
            (1, OK),
        ):
            execute = Mock(return_value=(status, output))
            with self.assertRaises(ValueError):
                interop.run(WINDOWS, ("--lib",), NAME, execute)
            execute.assert_called_once()


if __name__ == "__main__":
    unittest.main()
