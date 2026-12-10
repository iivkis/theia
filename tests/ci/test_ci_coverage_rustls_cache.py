import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

source = Path(__file__).resolve().parents[2] / "scripts" / "ci-coverage-rustls-cache.py"
spec = importlib.util.spec_from_file_location("ci_coverage_rustls_cache", source)
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

LOCK = """version = 4
[[package]]
name = "rustls"
version = "0.23.46"
[[package]]
name = "tokio-rustls"
version = "1.0.0"
dependencies = ["rustls"]
[[package]]
name = "rustls-platform-verifier"
version = "1.0.0"
dependencies = ["rustls"]
[[package]]
name = "quinn-proto"
version = "1.0.0"
dependencies = ["rustls"]
[[package]]
name = "quinn"
version = "1.0.0"
dependencies = ["quinn-proto"]
[[package]]
name = "h3-quinn"
version = "1.0.0"
dependencies = ["quinn"]
[[package]]
name = "theia"
version = "1.0.0"
dependencies = ["h3-quinn", "tokio-rustls", "rustls-platform-verifier"]
"""
HASH = "0123456789abcdef"


class RustlsCacheTests(unittest.TestCase):
    def checkout(self, root):
        source_file = root / cache.VENDOR / "src/lib.rs"
        source_file.parent.mkdir(parents=True)
        source_file.write_bytes(b"pub fn fixture() {}\n")
        (root / "Cargo.lock").write_text(LOCK, encoding="utf-8")
        for args in (("init", "-q"), ("add", "."),
                     ("-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
                      "commit", "-qm", "fixture")):
            subprocess.run(["git", *args], cwd=root, check=True)
        return source_file

    def test_exact_reverse_closure(self):
        self.assertEqual(cache.reverse_family(LOCK), set(cache.FAMILY) | cache.WORKSPACE)
        changed = LOCK + '\n[[package]]\nname = "new-dependent"\nversion = "1.0.0"\ndependencies = ["quinn"]\n'
        self.assertIn("new-dependent", cache.reverse_family(changed))

    def test_allowlist_and_purge_leave_unrelated_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            removed = [
                cache.TARGET / ".fingerprint" / f"rustls-{HASH}",
                cache.TARGET / "build" / f"quinn-proto-{HASH}",
                cache.TARGET / "deps" / f"librustls-{HASH}.rlib",
                cache.TARGET / "deps" / f"tokio_rustls-{HASH}.d",
            ]
            retained = [
                cache.TARGET / ".fingerprint" / f"rustls-webpki-{HASH}",
                cache.TARGET / "build" / f"rustls-pki-types-{HASH}",
                cache.TARGET / "deps" / f"librustls_native_certs-{HASH}.rlib",
                cache.TARGET / "deps" / f"libtheia-{HASH}.rlib",
                cache.TARGET / "deps" / f"tui_real_terminal-{HASH}.exe",
                cache.TARGET / "deps" / "run.profraw",
            ]
            for name in removed + retained:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if name.parent.name in {".fingerprint", "build"}:
                    path.mkdir()
                    (path / "fixture").write_text("data")
                else:
                    path.write_text("data")
            globs = cache.cache_paths()
            self.assertTrue(all(any(path.match(pattern) for pattern in globs)
                                for path in removed))
            self.assertFalse(any(path.match(pattern) for path in retained for pattern in globs))
            cache.purge_family(root)
            self.assertTrue(all(not (root / path).exists() for path in removed))
            self.assertTrue(all((root / path).exists() for path in retained))

    def test_exact_hit_changes_only_vendor_mtime_not_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source_file = self.checkout(root)
            output = io.StringIO()
            cache.plan(root, output)
            self.assertIn("enabled=true", output.getvalue())
            digest, _ = cache.vendor_identity(root)
            self.assertIn(f"source_digest={digest}", output.getvalue())
            before = source_file.read_bytes()
            source_time = source_file.stat().st_mtime_ns
            lock_time = (root / "Cargo.lock").stat().st_mtime_ns
            with self.assertRaises(ValueError):
                cache.activate(root, digest, False)
            with self.assertRaises(ValueError):
                cache.activate(root, "0" * 64, True)
            self.assertEqual(source_file.stat().st_mtime_ns, source_time)
            cache.activate(root, digest, True)
            self.assertEqual(source_file.stat().st_mtime, cache.SOURCE_EPOCH)
            self.assertEqual(source_file.read_bytes(), before)
            self.assertEqual(cache.vendor_identity(root)[0], digest)
            self.assertEqual((root / "Cargo.lock").stat().st_mtime_ns, lock_time)

    def test_dirty_or_untracked_vendor_rejected_before_touch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source_file = self.checkout(root)
            digest, _ = cache.vendor_identity(root)
            extra = source_file.with_name("unexpected.rs")
            extra.write_text("unexpected")
            with self.assertRaises(ValueError):
                cache.activate(root, digest, True)
            extra.unlink()
            source_file.write_text("changed")
            with self.assertRaises(ValueError):
                cache.activate(root, digest, True)
            self.assertNotEqual(source_file.stat().st_mtime, cache.SOURCE_EPOCH)

    def test_changed_reverse_closure_disables_cache_before_purge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.checkout(root)
            with (root / "Cargo.lock").open("a", encoding="utf-8") as lock:
                lock.write('\n[[package]]\nname = "new-dependent"\nversion = "1.0.0"\ndependencies = ["quinn"]\n')
            artifact = root / cache.TARGET / "deps" / f"librustls-{HASH}.rlib"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"keep")
            output = io.StringIO()
            cache.plan(root, output)
            self.assertEqual(output.getvalue(), "enabled=false\n")
            self.assertTrue(artifact.exists())


if __name__ == "__main__":
    unittest.main()
