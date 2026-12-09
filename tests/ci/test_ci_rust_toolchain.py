import importlib.util
from pathlib import Path
import subprocess
import threading
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "ci-rust-toolchain.py"
spec = importlib.util.spec_from_file_location("ci_rust_toolchain", SOURCE)
rust = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rust)
RELEASE = "1.100.1"
COMMIT = "a" * 40
HOST = "x86_64-pc-windows-msvc"
VERSION = f"rustc {RELEASE}\nrelease: {RELEASE}\ncommit-hash: {COMMIT}\nhost: {HOST}"
INSTALLED = "\n".join(f"{name}-{HOST}" for name in ("cargo", "rustc", "llvm-tools"))


class ToolchainTests(unittest.TestCase):
    def test_strict_stable_identity(self):
        self.assertEqual(rust.compiler(VERSION), (RELEASE, COMMIT, HOST))
        for value in (VERSION.replace(RELEASE, "nightly"),
                      VERSION.replace(COMMIT, "bad"),
                      VERSION + "\nrelease: 1.2.3",
                      VERSION.replace(f"host: {HOST}", "")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                rust.compiler(value)

    def test_existing_exact_compiler_and_component_can_be_reused(self):
        with patch.object(rust, "command", side_effect=[VERSION, INSTALLED]):
            self.assertTrue(rust.ready("stable", (RELEASE, COMMIT), ["llvm-tools-preview"]))
        with patch.object(rust, "command", side_effect=[VERSION, INSTALLED]):
            self.assertFalse(rust.ready("stable", (RELEASE, COMMIT), ["clippy"]))
        with patch.object(rust, "command", return_value=VERSION):
            self.assertFalse(rust.ready("stable", (RELEASE, "b" * 40), []))
        with patch.object(rust, "command", side_effect=subprocess.CalledProcessError(1, ["rustup"])):
            self.assertFalse(rust.ready("stable", (RELEASE, COMMIT), []))

    def test_ready_toolchain_does_not_trigger_install(self):
        with patch.object(rust, "ready", return_value=True) as ready, \
                patch.object(rust, "command", side_effect=[VERSION, "cargo 1.100.1"]), \
                patch.object(rust.subprocess, "run") as run:
            rust.prepare((RELEASE, COMMIT), [])
            ready.assert_called_once_with("stable", (RELEASE, COMMIT), [])
            run.assert_called_once_with(["rustup", "default", "stable"], check=True)

    def test_stale_stable_installs_only_exact_minimal_release(self):
        with patch.object(rust, "ready", side_effect=[False, False, True]), \
                patch.object(rust, "command", side_effect=[VERSION, "cargo 1.100.1"]), \
                patch.object(rust.subprocess, "run") as run:
            rust.prepare((RELEASE, COMMIT), ["clippy"])
            self.assertEqual(run.call_args_list[0].args[0],
                             ["rustup", "toolchain", "install", RELEASE, "--profile",
                              "minimal", "--no-self-update", "--component", "clippy"])
            self.assertEqual(run.call_args_list[1].args[0], ["rustup", "default", RELEASE])
            self.assertEqual(run.call_count, 2)

    def test_existing_exact_release_avoids_install(self):
        with patch.object(rust, "ready", side_effect=[False, True]), \
                patch.object(rust, "command", side_effect=[VERSION, "cargo 1.100.1"]), \
                patch.object(rust.subprocess, "run") as run:
            rust.prepare((RELEASE, COMMIT), ["clippy"])
            run.assert_called_once_with(["rustup", "default", RELEASE], check=True)

    def test_exact_release_missing_required_components_is_rejected(self):
        with patch.object(rust, "ready", side_effect=[False, False, False]), \
                patch.object(rust.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                rust.prepare((RELEASE, COMMIT), ["clippy"])
            self.assertEqual(run.call_count, 1)

    def test_terminal_provisioning_runs_concurrently_with_toolchain(self):
        started = threading.Event()
        rust_ready = threading.Event()

        def packages(args, check):
            self.assertTrue(check)
            self.assertEqual(args[-2:], ["pyte==0.8.2", "pywinpty==3.0.5"])
            started.set()
            self.assertTrue(rust_ready.wait(timeout=2))

        def prepare(expected, components):
            self.assertEqual(expected, (RELEASE, COMMIT))
            self.assertEqual(components, ["llvm-tools-preview"])
            self.assertTrue(started.wait(timeout=2))
            rust_ready.set()

        with patch.object(rust.subprocess, "run", side_effect=packages), \
                patch.object(rust, "prepare", side_effect=prepare):
            rust.prepare_native((RELEASE, COMMIT), ["llvm-tools-preview"], True)

    def test_linux_tui_dependencies_overlap_compiler_and_are_joined(self):
        packages_started = threading.Event()
        linker_started = threading.Event()
        compiler_ready = threading.Event()

        def provision(args, check):
            self.assertTrue(check)
            if args[0] == "sudo":
                self.assertEqual(args, ["sudo", "-n", "apt-get", "install", "-y",
                                        "--no-install-recommends", "libbpf-dev"])
                linker_started.set()
            else:
                self.assertEqual(args[-1], "pyte==0.8.2")
                packages_started.set()
            self.assertTrue(compiler_ready.wait(timeout=2))

        def prepare(expected, components):
            self.assertEqual(expected, (RELEASE, COMMIT))
            self.assertEqual(components, ["llvm-tools-preview"])
            self.assertTrue(packages_started.wait(timeout=2))
            self.assertTrue(linker_started.wait(timeout=2))
            compiler_ready.set()

        with patch.object(rust.subprocess, "run", side_effect=provision), \
                patch.object(rust, "prepare", side_effect=prepare):
            rust.prepare_native((RELEASE, COMMIT), ["llvm-tools-preview"], linux_tui=True)

    def test_linux_tui_dependency_failure_and_conflicting_modes_are_fatal(self):
        with patch.object(rust, "prepare"), \
                patch.object(rust.subprocess, "run",
                             side_effect=subprocess.CalledProcessError(1, ["apt-get"])):
            with self.assertRaises(subprocess.CalledProcessError):
                rust.prepare_native((RELEASE, COMMIT), ["llvm-tools-preview"], linux_tui=True)
        for terminal, linux_tui, components in ((True, True, ["llvm-tools-preview"]),
                                                (False, True, [])):
            with self.assertRaises(ValueError):
                rust.prepare_native((RELEASE, COMMIT), components, terminal, linux_tui)

    def test_terminal_provisioning_failure_is_fatal(self):
        with patch.object(rust, "prepare"), \
                patch.object(rust.subprocess, "run",
                             side_effect=subprocess.CalledProcessError(1, ["pip"])):
            with self.assertRaises(subprocess.CalledProcessError):
                rust.prepare_native((RELEASE, COMMIT), ["llvm-tools-preview"], True)

    def test_other_native_jobs_do_not_install_terminal_packages(self):
        with patch.object(rust, "prepare") as prepare, \
                patch.object(rust.subprocess, "run") as run:
            rust.prepare_native((RELEASE, COMMIT), [])
            prepare.assert_called_once_with((RELEASE, COMMIT), [])
            run.assert_not_called()

    def test_wrong_active_compiler_is_not_accepted(self):
        with patch.object(rust, "ready", return_value=True), \
                patch.object(rust, "command", return_value=VERSION.replace(COMMIT, "b" * 40)), \
                patch.object(rust.subprocess, "run"):
            with self.assertRaises(ValueError):
                rust.prepare((RELEASE, COMMIT), [])


if __name__ == "__main__":
    unittest.main()
