#!/usr/bin/env python3
"""Lock resolution preflight remains read-only and fail-closed."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "ci_lock", Path(__file__).resolve().parents[2] / "scripts/ci-cargo-lock.py")
lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lock)
SHA = "a" * 40


class LockTests(unittest.TestCase):
    def test_exact_merge_and_diagnostic_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "Cargo.lock"
            path.write_bytes(b"fixture")
            with patch.object(lock.subprocess, "check_output", return_value=SHA + "\n"), \
                 patch.dict(os.environ, {"MERGED_SHA": SHA, "GITHUB_SHA": SHA}):
                for code, error, should_diagnose in (
                    (0, "", False),
                    (101, "cannot update the lock file because --locked was passed", True),
                    (101, "registry unavailable", False),
                ):
                    resolve = Mock(return_value=subprocess.CompletedProcess([], code, stderr=error))
                    diagnose = Mock()
                    if code:
                        with self.assertRaises(ValueError):
                            lock.verify(root, resolve, diagnose)
                    else:
                        lock.verify(root, resolve, diagnose)
                    resolve.assert_called_once_with(root, True)
                    if should_diagnose:
                        diagnose.assert_called_once_with(root, SHA)
                    else:
                        diagnose.assert_not_called()
                    self.assertEqual(path.read_bytes(), b"fixture")
                def mutate(root, locked):
                    path.write_bytes(b"mutated")
                    return subprocess.CompletedProcess([], 0, stderr="")
                with self.assertRaisesRegex(ValueError, "unexpectedly modified"):
                    lock.verify(root, mutate, Mock())

    def test_wrong_sha_never_invokes_resolver(self):
        with patch.object(lock.subprocess, "check_output", return_value=SHA), \
             patch.dict(os.environ, {"MERGED_SHA": "b" * 40, "GITHUB_SHA": SHA}):
            resolve = Mock()
            with self.assertRaisesRegex(ValueError, "exact merge SHA"):
                lock.verify(Path("."), resolve, Mock())
            resolve.assert_not_called()

    def test_tree_uses_locked_all_target_resolution(self):
        with patch.object(lock.subprocess, "run") as run:
            lock.tree(Path("."), True)
            command = run.call_args.args[0]
            self.assertEqual(command[-1], "--locked")
            self.assertIn("--all-features", command)
            self.assertIn("--target", command)
            self.assertEqual(command[command.index("--target") + 1], "all")
            self.assertEqual(run.call_args.kwargs["stdout"], subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
