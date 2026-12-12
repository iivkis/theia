from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import threading
import tomllib
import unittest
from unittest.mock import Mock, patch

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-coverage-tui.py"
spec = importlib.util.spec_from_file_location("ci_coverage_tui", source)
tui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tui)

# These lifecycle unit tests do not instantiate a terminal or emulate a
# real product. The required native E2E uses the pinned real pyte/ConPTY.
driver_source = source.with_name("tui-real-terminal-e2e.py")
driver_spec = importlib.util.spec_from_file_location("real_terminal", driver_source)
driver = importlib.util.module_from_spec(driver_spec)
with patch.dict(sys.modules, {"pyte": Mock()}):
    driver_spec.loader.exec_module(driver)
OK = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured"
MISS = "error: no matching package named fixture found\nAs a reminder, you're using offline mode"
DOWNLOAD = "error: failed to download fixture v1.0.0\nCaused by:\n  attempting to make an HTTP request, but --offline was specified"


class CoverageTuiTests(unittest.TestCase):
    def test_child_output_survives_legacy_windows_encoding(self):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
        tui.emit_child_line("──── PASS [ 0.1s] fixture\n", stream)
        self.assertIn(b"PASS [ 0.1s] fixture", raw.getvalue())
        self.assertIn(b"\\u2500", raw.getvalue())
        utf8 = io.BytesIO()
        stream2 = io.TextIOWrapper(utf8, encoding="utf-8", errors="strict")
        tui.emit_child_line("──── PASS\n", stream2)
        self.assertEqual(utf8.getvalue().decode("utf-8"), "──── PASS\n")

    def test_native_test_path_reports_both_phases(self):
        for line in (r"     Running tests\tui_real_terminal.rs (fixture.exe)",
                     "     Running tests/tui_real_terminal.rs (fixture)"):
            with self.subTest(line=line), redirect_stdout(io.StringIO()) as output:
                status, evidence = tui.invoke(dict(os.environ),
                                              (sys.executable, "-c", f"print({line!r})"))
                self.assertEqual(status, 0)
                self.assertIn(line, evidence)
                self.assertIn("TUI coverage compile/setup elapsed:", output.getvalue())
                self.assertIn("TUI coverage execution elapsed:", output.getvalue())

    def test_verbose_compile_commands_are_not_tui_harness_launch(self):
        for line in (
            r"Running `C:\tools\cargo.exe test --test tui_real_terminal -- compiled_dual_mode_tui_invitation_import_apply_and_rollback`",
            r"Running `C:\tools\rustc.exe --crate-name tui_real_terminal crates\theia\tests\tui_real_terminal.rs --test`",
            r"Running `D:\target\debug\build\btls-sys\out\build_script_build`",
        ):
            self.assertIsNone(tui.TUI_TEST_START.search(line), line)
        for line in (
            r"Running `D:\target\debug\build\theia\out\tui_real_terminal-c6c245219f668ec8.exe compiled_dual_mode_tui_invitation_import_apply_and_rollback --ignored --exact --nocapture`",
            "Running `/target/debug/deps/tui_real_terminal-c6c245219f668ec8 compiled_dual_mode_tui_invitation_import_apply_and_rollback --ignored --exact`",
        ):
            with self.subTest(line=line), redirect_stdout(io.StringIO()) as output:
                status, evidence = tui.invoke(dict(os.environ),
                                              (sys.executable, "-c", f"print({line!r})"))
                self.assertEqual(status, 0)
                self.assertIn(line, evidence)
                self.assertIn("TUI coverage compile/setup elapsed:", output.getvalue())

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

    def test_verbose_llvm_cov_cargo_child_can_resolve_cold_index_once(self):
        command = (
            r"     Running `C:\Users\runneradmin\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\cargo.exe"
            r" test --manifest-path D:\a\theia\theia\Cargo.toml --target-dir D:\a\theia\theia\target\llvm-cov-target"
            r" --workspace --all-features --locked --test tui_real_terminal -- compiled_dual_mode_tui_invitation_import_apply_and_rollback --ignored --exact --nocapture`"
        )
        output = command + "\n" + MISS
        execute = Mock(side_effect=[(101, output), (0, OK)])
        tui.run({"RUNNER_OS": "Windows"}, execute)
        self.assertEqual(execute.call_count, 2)
        for launched in (r"     Running `C:\tools\rustc.exe --crate-name theia`",
                         r"     Running `D:\target\debug\build\btls-sys\build-script-build.exe`",
                         "     Running tests/tui_real_terminal.rs (fixture.exe)"):
            execute = Mock(return_value=(101, output + "\n" + launched))
            with self.assertRaises(ValueError):
                tui.run({"RUNNER_OS": "Windows"}, execute)
            execute.assert_called_once()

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

    def test_windows_tui_rebuilt_dependencies_only_have_debug_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with tui.lightweight_tui_debug_info(root, windows_tui=True):
                config = tomllib.loads((root / ".cargo/config.toml").read_text())
                expected = {name: {"debug": 0} for name in (
                    "theia",
                )}
                self.assertEqual(config, {"profile": {
                    "dev": {"package": expected}, "test": {"package": expected},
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
            def execute(env, command, cwd):
                self.assertEqual(command, ("cargo", "llvm-cov", "nextest", "--workspace",
                                          "--test", "*", "--all-features", "--locked",
                                          "--no-report", "--no-fail-fast"))
                self.assertEqual(cwd, root)
                self.assertEqual(env, {"RUNNER_OS": "Windows", "CARGO_NET_OFFLINE": "true"})
                config = tomllib.loads((root / ".cargo/config.toml").read_text())
                self.assertEqual(config["profile"]["test"]["package"]["theia"]["debug"], 0)
                return 1, "test result: FAILED"
            with self.assertRaises(subprocess.CalledProcessError):
                tui.coverage_windows_integration({"RUNNER_OS": "Windows"}, root, execute)
            self.assertFalse((root / ".cargo").exists())
            mock = Mock(return_value=(0, ""))
            tui.coverage_windows_integration({"RUNNER_OS": "Windows"}, root, mock)
            mock.assert_called_once()
            self.assertFalse((root / ".cargo").exists())
            with self.assertRaises(ValueError):
                tui.coverage_windows_integration({"RUNNER_OS": "Linux"}, root, Mock())


    def test_windows_coverage_integration_retries_only_prebuild_cache_miss(self):
        env = {"RUNNER_OS": "Windows"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            execute = Mock(side_effect=[(101, MISS), (0, "")])
            tui.coverage_windows_integration(env, root, execute)
            self.assertEqual(execute.call_count, 2)
            self.assertEqual(execute.call_args_list[0].args[0]["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(execute.call_args_list[1].args[0]["CARGO_NET_OFFLINE"], "false")
            for activity in ("Compiling fixture v1.0.0", "Starting 285 tests",
                             "PASS [   0.1s]", "Summary [ 1s]"):
                execute = Mock(return_value=(101, MISS + "\n" + activity))
                with self.assertRaises(subprocess.CalledProcessError):
                    tui.coverage_windows_integration(env, root, execute)
                execute.assert_called_once()

    def test_windows_coverage_profile_prepared_before_cache_is_reused_and_cleaned(self):
        env = {"RUNNER_OS": "Windows"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / ".cargo/config.toml"
            tui.prepare_windows_coverage_profile(env, root)
            before = path.read_bytes()
            parsed = tomllib.loads(before.decode("ascii"))
            self.assertEqual(set(parsed["profile"]["test"]["package"]), {
                "theia",
            })
            self.assertTrue(all(v == {"debug": 0}
                                for v in parsed["profile"]["test"]["package"].values()))
            self.assertEqual(parsed["profile"]["dev"], parsed["profile"]["test"])
            with tui.windows_coverage_profile(root):
                self.assertEqual(path.read_bytes(), before)
            def execute(selected, command, cwd):
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(cwd, root)
                self.assertEqual(selected["CARGO_NET_OFFLINE"], "true")
                return 0, ""
            tui.coverage_windows_integration(env, root, execute)
            self.assertEqual(path.read_bytes(), before)
            tui.cleanup_windows_coverage_profile(env, root)
            self.assertFalse(path.exists())

    def test_prepared_profile_never_overwrites_or_deletes_foreign_config(self):
        env = {"RUNNER_OS": "Windows"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / ".cargo/config.toml"
            path.parent.mkdir()
            path.write_bytes(b"foreign")
            with self.assertRaises(FileExistsError):
                tui.prepare_windows_coverage_profile(env, root)
            with self.assertRaises(ValueError):
                with tui.windows_coverage_profile(root):
                    self.fail("unexpected profile accepted")
            with self.assertRaises(ValueError):
                tui.cleanup_windows_coverage_profile(env, root)
            self.assertEqual(path.read_bytes(), b"foreign")
            with self.assertRaises(ValueError):
                tui.prepare_windows_coverage_profile({"RUNNER_OS": "Linux"}, root)

    def test_linux_runs_once(self):
        execute = Mock(return_value=(0, OK))
        tui.run({"RUNNER_OS": "Linux"}, execute)
        execute.assert_called_once_with({"RUNNER_OS": "Linux"})


class TerminalLifecycleTests(unittest.TestCase):
    def terminal(self, windows=True):
        terminal = driver.Terminal.__new__(driver.Terminal)
        terminal.closed = False
        terminal.error = None
        terminal.lock = threading.Lock()
        terminal.raw = "\x1b[?1049ltui closed"
        terminal.reader = Mock()
        terminal.reader.is_alive.return_value = False
        if windows:
            terminal.win = Mock()
            terminal.win.isalive.return_value = False
            terminal.win.exitstatus = 0
            terminal.posix_master = None
        else:
            terminal.win = None
            terminal.posix_master = 42
            terminal.child = Mock()
            terminal.child.poll.return_value = 0
            terminal.child.returncode = 0
        return terminal

    def test_process_exit_does_not_consume_terminal_restoration_evidence(self):
        for windows in (True, False):
            with self.subTest(windows=windows), patch.object(driver, "os") as os_mock:
                terminal = self.terminal(windows)
                terminal.wait_exit()
                terminal.reader.join.assert_not_called()
                self.assertFalse(terminal.closed)
                terminal.close()
                terminal.reader.join.assert_called_once_with(timeout=7.0)
                self.assertTrue(terminal.closed)
                terminal.close(expect_success=False)
                if windows:
                    terminal.win.terminate.assert_not_called()
                    os_mock.close.assert_not_called()
                else:
                    terminal.child.kill.assert_not_called()
                    os_mock.close.assert_called_once_with(42)
                with self.assertRaisesRegex(AssertionError, "already closed"):
                    terminal.close()

    def test_nonzero_process_exit_cannot_authorize_rollback(self):
        for windows in (True, False):
            with self.subTest(windows=windows), patch.object(driver, "os"):
                terminal = self.terminal(windows)
                if windows:
                    terminal.win.exitstatus = 1
                else:
                    terminal.child.returncode = 1
                with self.assertRaisesRegex(AssertionError, "exit status not zero"):
                    terminal.wait_exit()
                terminal.reader.join.assert_not_called()
                with self.assertRaisesRegex(AssertionError, "exit status not zero"):
                    terminal.close()
                self.assertTrue(terminal.closed)

    def test_drain_failures_still_reject_a_successful_process_exit(self):
        for failure, message in (
            ("alive", "did not drain"),
            ("error", "read failed"),
            ("screen", "no alternate-screen restoration"),
            ("result", "did not exit normally"),
        ):
            with self.subTest(failure=failure), patch.object(driver, "os") as os_mock:
                terminal = self.terminal(False)
                terminal.wait_exit()
                if failure == "alive":
                    terminal.reader.is_alive.return_value = True
                elif failure == "error":
                    terminal.error = "read error"
                elif failure == "screen":
                    terminal.raw = "tui closed"
                else:
                    terminal.raw = "\x1b[?1049l"
                with self.assertRaisesRegex(AssertionError, message):
                    terminal.close()
                terminal.reader.join.assert_called_once_with(timeout=7.0)
                os_mock.close.assert_called_once_with(42)
                self.assertTrue(terminal.closed)

    def test_live_child_timeout_is_fatal_and_force_cleanup_is_required(self):
        terminal = self.terminal()
        terminal.win.isalive.return_value = True
        terminal.win.terminate.return_value = True
        with patch.object(driver, "time") as clock:
            clock.monotonic.side_effect = [0.0, 7.1]
            with self.assertRaisesRegex(AssertionError, "did not exit after q"):
                terminal.close()
        terminal.win.terminate.assert_called_once_with(force=True)
        terminal.reader.join.assert_not_called()
        self.assertTrue(terminal.closed)

    def test_conpty_exit_race_does_not_hide_live_child_or_skip_exit_proof(self):
        terminal = self.terminal()
        terminal.win.isalive.side_effect = [True, False]
        terminal.win.terminate.side_effect = PermissionError(5, "denied")
        terminal.close(expect_success=False)
        self.assertTrue(terminal.closed)
        terminal = self.terminal()
        terminal.win.isalive.return_value = True
        terminal.win.terminate.side_effect = PermissionError(5, "denied")
        with self.assertRaises(PermissionError):
            terminal.close(expect_success=False)
        self.assertFalse(terminal.closed)

    def test_failed_forced_cleanup_is_not_silently_accepted(self):
        terminal = self.terminal()
        terminal.win.isalive.return_value = True
        terminal.win.terminate.return_value = False
        with self.assertRaisesRegex(AssertionError, "termination failed"):
            terminal.close(expect_success=False)
        self.assertFalse(terminal.closed)
        terminal.win.isalive.return_value = False
        terminal.close(expect_success=False)
        self.assertTrue(terminal.closed)


if __name__ == "__main__":
    unittest.main()
