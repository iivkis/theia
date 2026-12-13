#!/usr/bin/env python3
"""Reject redistributable DLL dependencies in a portable Windows x64 product.

Read both regular and delay-load PE import directories without loading the
binary, so a developer runner's installed runtimes cannot mask a dependency.
"""
import re
import struct
import sys
from pathlib import Path


def imported_dlls(data):
    def read(fmt, offset):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(data):
            raise ValueError("truncated PE")
        return struct.unpack_from(fmt, data, offset)

    if data[:2] != b"MZ":
        raise ValueError("not a DOS/PE executable")
    pe, = read("<I", 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not PE")
    machine, count = read("<HH", pe + 4)
    optional_size, = read("<H", pe + 20)
    optional = pe + 24
    magic, = read("<H", optional)
    if machine != 0x8664 or magic != 0x20B or not 1 <= count <= 96:
        raise ValueError("expected x64 PE32+")
    if optional_size < 112 or optional + optional_size > len(data):
        raise ValueError("invalid optional header")
    directories, = read("<I", optional + 108)
    if directories < 14 or 112 + directories * 8 > optional_size:
        raise ValueError("incomplete PE directories")
    sections = []
    for index in range(count):
        off = optional + optional_size + index * 40
        _, rva, size, raw = read("<IIII", off + 8)
        if raw + size > len(data):
            raise ValueError("truncated section")
        sections.append((rva, size, raw))

    def locate(rva, size):
        matches = [(raw + rva - start, raw + length)
                   for start, length, raw in sections
                   if rva >= start and rva - start + size <= length]
        if len(matches) != 1:
            raise ValueError("unmapped or ambiguous import RVA")
        return matches[0]

    names = set()
    for directory, width, name_index in ((1, 20, 3), (13, 32, 1)):
        rva, length = read("<II", optional + 112 + 8 * directory)
        if rva == length == 0:
            continue
        if not rva or length < width or length > 1024 * 1024:
            raise ValueError("invalid import directory")
        offset, limit = locate(rva, length)
        for pos in range(offset, min(offset + length, limit) - width + 1, width):
            row = read("<" + "I" * (width // 4), pos)
            if not any(row):
                break
            if directory == 13 and row[0] != 1:
                raise ValueError("unsupported delay import addressing")
            name_rva = row[name_index]
            if not name_rva:
                raise ValueError("missing import name")
            name_pos, end = locate(name_rva, 1)
            stop = data.find(b"\0", name_pos, min(end, name_pos + 256))
            if stop < 0:
                raise ValueError("unterminated import name")
            name = data[name_pos:stop].decode("ascii").lower()
            if not re.fullmatch(r"[a-z0-9_.-]+\.dll", name):
                raise ValueError("invalid DLL name")
            names.add(name)
        else:
            raise ValueError("unterminated import directory")
    if not names:
        raise ValueError("no PE imports")
    return sorted(names)


def verify(data):
    imports = imported_dlls(data)
    forbidden = [name for name in imports if re.fullmatch(
        r"(?:msvcp|msvcr|vcruntime|vccorlib|concrt|vcomp|mfc|mfcm|atl)\d[\w.-]*\.dll"
        r"|ucrtbased\.dll", name)]
    if forbidden:
        raise ValueError("non-inbox Visual C++ runtime DLLs: " + ", ".join(forbidden))
    return imports


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: check-windows-release-imports.py CLIENT.exe")
    try:
        data = Path(sys.argv[1]).read_bytes()
        print("Windows PE imports: " + ", ".join(imported_dlls(data)))
        verify(data)
    except (OSError, ValueError, UnicodeError, struct.error) as error:
        raise SystemExit(f"Windows portable import contract failed: {error}") from None
    print("Windows portable import contract PASS")


if __name__ == "__main__":
    main()
