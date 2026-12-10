#!/usr/bin/env python3
"""Exact, dependency-only cache for the vendored rustls reverse dependency family."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

VENDOR = Path("vendor/rustls")
TARGET = Path("target/llvm-cov-target/debug")
FAMILY = ("rustls", "tokio-rustls", "rustls-platform-verifier",
          "quinn-proto", "quinn", "h3-quinn")
WORKSPACE = {"theia"}
# Cargo hashes are exactly 16 lowercase hex digits. In particular,
# rustls-* must not match rustls-webpki or rustls-pki-types.
HASH_GLOB = "[0-9a-f]" * 16
SOURCE_EPOCH = 946684800  # 2000-01-01, only on exact content-key cache hits.


def reverse_family(lock):
    packages = tomllib.loads(lock)["package"]
    found = {"rustls"}
    while True:
        expanded = found | {
            package["name"] for package in packages
            if any(dep.split()[0] in found for dep in package.get("dependencies", ()))
        }
        if expanded == found:
            return found
        found = expanded


def cache_paths():
    paths = []
    for package in FAMILY:
        for directory in (".fingerprint", "build"):
            paths.append(f"{TARGET.as_posix()}/{directory}/{package}-{HASH_GLOB}")
        crate = package.replace("-", "_")
        for name, extension in ((f"lib{crate}", "rlib"), (f"lib{crate}", "rmeta"),
                                (crate, "d"), (crate, "pdb")):
            paths.append(f"{TARGET.as_posix()}/deps/{name}-{HASH_GLOB}.{extension}")
    return paths


def family_entry(directory, name):
    if directory == "deps":
        names = [prefix + package.replace("-", "_")
                 for package in FAMILY for prefix in ("", "lib")]
        tail = r"[0-9a-f]{16}(?:\..+)?"
    else:
        names = FAMILY
        tail = r"[0-9a-f]{16}"
    return any(re.fullmatch(re.escape(n) + "-" + tail, name) for n in names)


def linked(path):
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def purge_family(root):
    # The general cache has no source-content key for path dependencies.
    # Do not mix its reverse-dependent variants with the exact family cache.
    for directory in (".fingerprint", "build", "deps"):
        parent = root / TARGET / directory
        if not parent.exists():
            continue
        if linked(parent):
            raise ValueError("unexpected linked Cargo target directory")
        for entry in parent.iterdir():
            if not family_entry(directory, entry.name):
                continue
            if linked(entry):
                raise ValueError("unexpected linked dependency cache entry")
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)


def vendor_identity(root):
    # Fresh checkout, exact tracked bytes, including build scripts and
    # non-Rust resources. No untracked/ignored inputs or linked paths.
    if git(root, "status", "--porcelain", "--untracked-files=all", "--ignored",
           "--", VENDOR.as_posix()).strip():
        raise ValueError("vendored rustls tree is not clean")
    entries = git(root, "ls-files", "--stage", "-z", "--", VENDOR.as_posix())
    digest = hashlib.sha256()
    files = []
    for record in entries.split(b"\0"):
        if not record:
            continue
        meta, raw_path = record.split(b"\t", 1)
        mode, _, stage = meta.split()
        if mode not in (b"100644", b"100755") or stage != b"0":
            raise ValueError("unexpected vendored rustls index entry")
        relative = Path(raw_path.decode("utf-8"))
        path = root / relative
        if not relative.is_relative_to(VENDOR) or not path.is_file():
            raise ValueError("missing vendored rustls source")
        for component in (path, *path.parents):
            if component == root:
                break
            if linked(component):
                raise ValueError("unexpected linked vendored source")
        digest.update(mode + b"\0" + raw_path + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
        files.append(path)
    if not files:
        raise ValueError("empty vendored rustls source inventory")
    return digest.hexdigest(), files


def plan(root, output):
    # Refuse the optimization if a later dependency graph has a different
    # reverse closure. The normal Cargo cache/build remains available.
    if reverse_family((root / "Cargo.lock").read_text(encoding="utf-8")) != set(FAMILY) | WORKSPACE:
        output.write("enabled=false\n")
        print("rustls family cache disabled: dependency closure changed")
        return
    digest, _ = vendor_identity(root)
    purge_family(root)
    output.write(f"enabled=true\nsource_digest={digest}\npaths<<RUSTLS_PATHS\n")
    output.write("\n".join(cache_paths()) + "\nRUSTLS_PATHS\n")


def activate(root, expected_digest, exact_hit):
    if not exact_hit:
        raise ValueError("vendor freshness requires an exact family cache hit")
    if reverse_family((root / "Cargo.lock").read_text(encoding="utf-8")) != set(FAMILY) | WORKSPACE:
        raise ValueError("vendored dependency closure changed")
    digest, files = vendor_identity(root)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest) or digest != expected_digest:
        raise ValueError("vendored source content changed after cache planning")
    # Cargo path-dependency freshness uses source mtimes. The immutable
    # cache key includes every tracked vendor byte, lockfile, manifests,
    # compiler and coverage profile. Only an exact hit can make these
    # unchanged inputs older than restored dependency fingerprints.
    # Never touch target fingerprints, product sources or profile counters.
    directories = {parent for path in files for parent in path.parents
                   if parent.is_relative_to(root / VENDOR)}
    for path in files:
        os.utime(path, (SOURCE_EPOCH, SOURCE_EPOCH))
    for directory in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        os.utime(directory, (SOURCE_EPOCH, SOURCE_EPOCH))
    print("Exact vendored rustls dependency cache activated; Cargo still validates fingerprints")


def main():
    if os.environ.get("RUNNER_OS") != "Windows":
        raise ValueError("rustls family cache is Windows coverage only")
    root = Path.cwd().resolve()
    if sys.argv[1:] == ["plan"]:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            plan(root, output)
    elif sys.argv[1:] == ["discard"]:
        # Even an unexpected partial restore must not leave candidate
        # artifacts in the target directory.
        purge_family(root)
    elif sys.argv[1:] == ["activate"]:
        activate(root, os.environ["CI_RUSTLS_SOURCE_DIGEST"],
                 os.environ.get("CI_RUSTLS_CACHE_HIT") == "true")
    else:
        raise ValueError("unknown rustls cache operation")


if __name__ == "__main__":
    main()
