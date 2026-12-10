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
            self.assertTrue(all(cache.family_entry(path.parent.name, path.name)
                                for path in removed))
            self.assertFalse(any(cache.family_entry(path.parent.name, path.name)
                                 for path in retained))
            cache.purge_family(root)
            self.assertTrue(all(not (root / path).exists() for path in removed))
            self.assertTrue(all((root / path).exists() for path in retained))

    def seed_family(self, root):
        for package in cache.FAMILY:
            lib = root / cache.TARGET / "deps" / f"lib{package.replace('-', '_')}-{HASH}.rlib"
            lib.parent.mkdir(parents=True, exist_ok=True)
            lib.write_bytes(package.encode())
        fingerprint = root / cache.TARGET / ".fingerprint" / f"rustls-{HASH}"
        fingerprint.mkdir(parents=True, exist_ok=True)
        (fingerprint / "lib-rustls").write_bytes(b"fingerprint")
        return fingerprint

    def test_stage_restore_roundtrip_has_exact_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.seed_family(root)
            foreign = root / cache.TARGET / "deps" / f"libtheia-{HASH}.rlib"
            foreign.write_bytes(b"workspace")
            cache.stage(root)
            bundle = root / cache.BUNDLE
            self.assertTrue(bundle.is_dir())
            self.assertFalse((bundle / "deps" / foreign.name).exists())
            entries = cache.inventory(bundle, strict=True)
            cache.purge_family(root)
            cache.restore(root)
            self.assertFalse(bundle.exists())
            self.assertEqual(cache.inventory(root / cache.TARGET), entries)
            self.assertEqual(foreign.read_bytes(), b"workspace")
            for package in cache.FAMILY:
                lib = root / cache.TARGET / "deps" / f"lib{package.replace('-', '_')}-{HASH}.rlib"
                self.assertEqual(lib.read_bytes(), package.encode())

    def seed_modern_family(self, root):
        for package in cache.FAMILY:
            unit = root / cache.TARGET / "build" / package / HASH
            output = unit / "out" / f"lib{package.replace('-', '_')}-{HASH}.rlib"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(package.encode())
            fingerprint = unit / "fingerprint"
            fingerprint.mkdir()
            (fingerprint / "lib-fixture").write_bytes(b"fingerprint")

    def test_cargo_1100_layout_roundtrip_without_workspace_or_unrelated_units(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.seed_modern_family(root)
            foreign = root / cache.TARGET / "build" / "theia" / HASH / "out"
            foreign.mkdir(parents=True)
            (foreign / "theia.exe").write_bytes(b"product")
            unrelated = root / cache.TARGET / "build" / "rustls-webpki" / HASH
            unrelated.mkdir(parents=True)
            cache.stage(root)
            bundle = root / cache.BUNDLE
            self.assertEqual(set(p.name for p in (bundle / "build").iterdir()), set(cache.FAMILY))
            cache.purge_family(root)
            cache.restore(root)
            for package in cache.FAMILY:
                unit = root / cache.TARGET / "build" / package / HASH
                self.assertEqual((unit / "fingerprint" / "lib-fixture").read_bytes(),
                                 b"fingerprint")
                self.assertEqual((unit / "out" / f"lib{package.replace('-', '_')}-{HASH}.rlib").read_bytes(),
                                 package.encode())
            self.assertTrue(unrelated.is_dir())
            self.assertEqual((foreign / "theia.exe").read_bytes(), b"product")

    def test_cargo_1100_unknown_unit_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.seed_modern_family(root)
            (root / cache.TARGET / "build" / "rustls" / "unknown").mkdir()
            with self.assertRaises(ValueError):
                cache.stage(root)
            self.assertFalse((root / cache.BUNDLE).exists())

    def test_incomplete_or_foreign_bundle_rejected_before_target_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.seed_family(root)
            cache.stage(root)
            bundle = root / cache.BUNDLE
            original = root / cache.TARGET / "deps" / f"librustls-{HASH}.rlib"
            foreign = bundle / "deps" / f"libtheia-{HASH}.rlib"
            foreign.write_bytes(b"untrusted")
            with self.assertRaises(ValueError):
                cache.restore(root)
            self.assertEqual(original.read_bytes(), b"rustls")
            foreign.unlink()
            (bundle / "deps" / original.name).unlink()
            with self.assertRaises(ValueError):
                cache.restore(root)
            self.assertEqual(original.read_bytes(), b"rustls")
            cache.discard_bundle(root)
            self.assertFalse(bundle.exists())

    def test_coverage_counters_cannot_be_staged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            fingerprint = self.seed_family(root)
            (fingerprint / "run.profraw").write_bytes(b"counter")
            with self.assertRaises(ValueError):
                cache.stage(root)
            self.assertFalse((root / cache.BUNDLE).exists())

    def test_exact_hit_changes_only_vendor_mtime_not_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source_file = self.checkout(root)
            output = io.StringIO()
            cache.plan(root, output)
            self.assertIn("enabled=true", output.getvalue())
            digest, _ = cache.vendor_identity(root)
            self.assertIn(f"source_digest={digest}", output.getvalue())
            self.assertIn(f"paths={cache.BUNDLE.as_posix()}", output.getvalue())
            self.seed_family(root)
            cache.stage(root)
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
