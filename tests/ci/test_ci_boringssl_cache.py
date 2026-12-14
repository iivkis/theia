import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "scripts/ci-boringssl-cache.py"
spec = importlib.util.spec_from_file_location("ci_boringssl_cache", SOURCE)
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


class NativeCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build = self.root / "build"
        (self.build / "lib").mkdir(parents=True)
        self.include = self.root / "include"
        (self.include / "openssl").mkdir(parents=True)
        for name in ("ssl.h", "x509v3.h"):
            (self.include / "openssl" / name).write_bytes(b"/* patched fixture */")
        self.names = ("crypto.lib", "ssl.lib")
        for name in self.names:
            (self.build / "lib" / name).write_bytes(b"!<arch>\n" + name.encode())
        self.entry = self.root / "cache" / ("b" * 64)
        self.identity = {"key": "a" * 64, "variant": "b" * 64,
                         "target": "x86_64-pc-windows-msvc"}
        self.out = self.root / "out"
        self.out.mkdir()
        self.bindings = self.out / "bindings.rs"
        self.bindings.write_bytes(b"/* generated FFI fixture */\n")

    def stage(self):
        cache.stage(self.entry, self.identity, self.names, self.build, self.include, "", self.bindings)

    def test_exact_native_outputs_round_trip_and_miss(self):
        self.assertEqual(cache.restore(self.entry, self.identity, self.names, self.out), cache.MISS)
        self.stage()
        self.assertEqual(cache.restore(self.entry, self.identity, self.names, self.out), 0)
        restored = self.out / "theia-ci-native"
        self.assertEqual((restored / "lib/crypto.lib").read_bytes(),
                         (self.build / "lib/crypto.lib").read_bytes())
        self.assertEqual((restored / "include/openssl/ssl.h").read_bytes(),
                         (self.include / "openssl/ssl.h").read_bytes())
        self.assertFalse((restored / "manifest.json").exists())
        self.assertEqual((restored / "bindings.rs").read_bytes(), self.bindings.read_bytes())

    def test_bindings_required_and_digest_bound(self):
        self.bindings.write_bytes(b"")
        with self.assertRaises(ValueError):
            self.stage()
        self.bindings.write_bytes(b"\xff")
        with self.assertRaises(UnicodeError):
            self.stage()
        self.bindings.write_bytes(b"/* valid FFI */")
        self.stage()
        stored = self.entry / "bindings.rs"
        stored.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            cache.restore(self.entry, self.identity, self.names, self.out)
        stored.unlink()
        with self.assertRaises(ValueError):
            cache.restore(self.entry, self.identity, self.names, self.out)
        self.assertFalse((self.out / "theia-ci-native").exists())

    def test_wrong_identity_and_corrupt_archive_never_materialize(self):
        self.stage()
        with self.assertRaises(ValueError):
            cache.restore(self.entry, {**self.identity, "key": "c" * 64}, self.names, self.out)
        (self.entry / "lib/ssl.lib").write_bytes(b"!<arch>\nchanged")
        with self.assertRaises(ValueError):
            cache.restore(self.entry, self.identity, self.names, self.out)
        self.assertFalse((self.out / "theia-ci-native").exists())

    def test_no_test_executable_or_coverage_file_even_with_matching_digest(self):
        self.stage()
        manifest_path = self.entry / "manifest.json"
        for name in ("include/test.exe", "include/run.profraw", "lib/other.lib"):
            extra = self.entry / name
            extra.write_bytes(b"forbidden")
            manifest = json.loads(manifest_path.read_text())
            manifest["files"][name] = cache.digest(extra)
            manifest_path.write_text(json.dumps(manifest))
            with self.subTest(name=name), self.assertRaises(ValueError):
                cache.verify(self.entry, self.identity, self.names)
            extra.unlink()
            del manifest["files"][name]
            manifest_path.write_text(json.dumps(manifest))

    def test_variant_separates_target_features_and_compile_profile(self):
        base = {"HOST": "x86_64-pc-windows-msvc", "TARGET": "x86_64-pc-windows-msvc",
                "DEBUG": "true", "OPT_LEVEL": "0", "CARGO_FEATURE_MLKEM": "1"}
        original = cache.variant(base)
        for name, value in (("DEBUG", "false"), ("OPT_LEVEL", "3"),
                            ("CARGO_FEATURE_PREFIX_SYMBOLS", "1"),
                            ("CARGO_CFG_TARGET_FEATURE", "crt-static"),
                            ("CMAKE_GENERATOR", "Ninja"), ("CFLAGS", "-O2"),
                            ("LIBCLANG_PATH", "/other/clang"), ("INCLUDE", "/other/sdk"),
                            ("BINDGEN_EXTRA_CLANG_ARGS", "-DOTHER=1")):
            with self.subTest(name=name):
                self.assertNotEqual(cache.variant({**base, name: value}), original)
        self.assertEqual(cache.variant({**base, "OUT_DIR": "/another/runner"}), original)

    def test_ambiguous_source_archives_rejected(self):
        (self.build / "crypto").mkdir()
        (self.build / "crypto/crypto.lib").write_bytes(b"!<arch>\nsecond")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.entry.exists())


if __name__ == "__main__":
    unittest.main()
