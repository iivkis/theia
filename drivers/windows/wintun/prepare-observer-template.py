#!/usr/bin/env python3
"""Convert a pinned, standalone Linux boot disk to a detached Hyper-V VHDX.

No network, package installation, VM boot or guest customization is performed.
The source must already contain a Generation 2 compatible Linux installation.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def convert(source, digest, source_format, output):
    if (source.is_symlink() or not source.is_file() or source_format not in ("raw", "qcow2")
            or not re.fullmatch(r"[0-9a-f]{64}", digest) or sha256(source) != digest):
        raise ValueError("expected exact standalone source disk")
    source = source.resolve()
    output = output.absolute()
    manifest = output.with_suffix(output.suffix + ".json")
    if output.suffix.lower() != ".vhdx" or output.exists() or output.is_symlink() or manifest.exists() or manifest.is_symlink():
        raise ValueError("fresh VHDX and manifest required")
    if not output.parent.is_dir():
        raise ValueError("output parent must exist")

    def info(path, fmt):
        return json.loads(subprocess.check_output(
            ["qemu-img", "info", "--output=json", "-f", fmt, str(path)], timeout=30))

    before = info(source, source_format)
    specific = before.get("format-specific", {}).get("data", {})
    if (before.get("format") != source_format or before.get("backing-filename")
            or before.get("full-backing-filename") or specific.get("data-file")
            or specific.get("data-file-raw") or before.get("encrypted")
            or before.get("virtual-size", 0) <= 0):
        raise ValueError("backing files, external data and encrypted images are unsupported")
    subprocess.run(["qemu-img", "convert", "-f", source_format, "-O", "vhdx",
                    "-o", "subformat=dynamic", str(source), str(output)],
                   check=True, timeout=900)
    after = info(output, "vhdx")
    if (after.get("format") != "vhdx" or after.get("virtual-size") != before["virtual-size"]
            or sha256(source) != digest):
        raise ValueError("converted disk size or source identity mismatch")
    subprocess.run(["qemu-img", "compare", "-f", source_format, "-F", "vhdx",
                    str(source), str(output)], check=True, timeout=900)
    with manifest.open("x", encoding="utf-8") as stream:
        json.dump({"schema": 1, "source_sha256": digest, "vhdx_sha256": sha256(output),
                   "virtual_size": after["virtual-size"], "boot_verified": False,
                   "observer_ready": False, "native_tested": False}, stream, indent=2)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--source-format", choices=("raw", "qcow2"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    convert(args.source, args.sha256, args.source_format, args.output)


if __name__ == "__main__":
    main()
