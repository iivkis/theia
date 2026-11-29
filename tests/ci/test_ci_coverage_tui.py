import importlib.util
from pathlib import Path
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

    def test_linux_runs_once(self):
        execute = Mock(return_value=(0, OK))
        tui.run({"RUNNER_OS": "Linux"}, execute)
        execute.assert_called_once_with({"RUNNER_OS": "Linux"})


if __name__ == "__main__":
    unittest.main()
