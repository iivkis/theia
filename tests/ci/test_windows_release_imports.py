"""Synthetic PE fixtures for normal/delayed import and fail-closed validation."""
import importlib.util
import struct
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "imports", Path(__file__).resolve().parents[2] / "scripts/check-windows-release-imports.py")
imports = importlib.util.module_from_spec(spec)
spec.loader.exec_module(imports)


def fixture(name=b"kernel32.dll", delay=None):
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x8664, 1)
    struct.pack_into("<H", data, 0x94, 240)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<II", data, opt + 120, 0x1000, 40)
    struct.pack_into("<IIII", data, opt + 240 + 8, 0x400, 0x1000, 0x400, 0x200)
    struct.pack_into("<IIIII", data, 0x200, 0x1080, 0, 0, 0x1100, 0x1080)
    data[0x300:0x300 + len(name) + 1] = name + b"\0"
    if delay:
        struct.pack_into("<II", data, opt + 112 + 13 * 8, 0x1040, 64)
        struct.pack_into("<IIIIIIII", data, 0x240, 1, 0x1140, 0, 0, 0, 0, 0, 0)
        data[0x340:0x340 + len(delay) + 1] = delay + b"\0"
    return data


class WindowsReleaseImports(unittest.TestCase):
    def test_inbox_imports(self):
        self.assertEqual(imports.verify(fixture()), ["kernel32.dll"])

    def test_direct_and_delayed_redistributables(self):
        for name in (b"MSVCP140.dll", b"vcruntime140_1.dll", b"concrt140.dll"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "non-inbox"):
                imports.verify(fixture(name))
        with self.assertRaisesRegex(ValueError, "non-inbox"):
            imports.verify(fixture(delay=b"VCRUNTIME140.dll"))

    def test_truncation_and_missing_terminator(self):
        for data in (b"MZ", fixture()[:0x210]):
            with self.assertRaises(ValueError):
                imports.verify(data)
        broken = fixture()
        struct.pack_into("<I", broken, 0x214, 1)
        with self.assertRaises(ValueError):
            imports.verify(broken)


if __name__ == "__main__":
    unittest.main()
