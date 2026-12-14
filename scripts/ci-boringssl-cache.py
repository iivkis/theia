#!/usr/bin/env python3
"""Exact native archives, headers and generated FFI source; no compiled Rust or test evidence."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VENDOR = "vendor/btls-sys"
MISS = 3
HEX = re.compile(r"[0-9a-f]{64}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8").strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def key(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def linked(path):
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def files(directory):
    require(directory.is_dir() and not linked(directory), "invalid native cache directory")
    result = {}
    for path in directory.rglob("*"):
        require(not linked(path), "linked native dependency cache entry")
        if path.is_file():
            result[path.relative_to(directory).as_posix()] = digest(path)
        else:
            require(path.is_dir(), "unexpected native cache entry type")
    return result


def plan(profile):
    require(profile in ("native", "coverage"), "invalid native cache profile")
    # Hosted image identity is part of the native compiler/toolset contract.
    # An unknown image safely disables the optimization.
    image = [os.environ.get(name) for name in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH")]
    output = Path(os.environ["GITHUB_OUTPUT"])
    if not all(image):
        with output.open("a", encoding="utf-8") as stream:
            stream.write("enabled=false\n")
        return
    require(os.environ.get("GITHUB_ACTIONS") == "true", "CI-only native cache")
    revision = (ROOT / VENDOR / "BORINGSSL_REVISION").read_text().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "invalid native source pin")
    require(command("git", "ls-tree", "HEAD", "--", VENDOR + "/deps/boringssl")
            == f"160000 commit {revision}\t{VENDOR}/deps/boringssl", "native source pin mismatch")
    require(not command("git", "status", "--porcelain", "--untracked-files=all", "--", VENDOR),
            "vendored BoringSSL checkout is not clean")
    identity = key({
        "schema": 2, "profile": profile, "image": image,
        "tree": command("git", "rev-parse", "HEAD:" + VENDOR),
        "lock": digest(ROOT / "Cargo.lock"), "script": digest(Path(__file__)),
        "rustc": command("rustc", "-vV"), "cmake": command("cmake", "--version"),
    })
    directory = Path(os.environ["RUNNER_TEMP"]) / "theia-boringssl-native-cache"
    require(not directory.exists(), "native cache destination already exists")
    with output.open("a", encoding="utf-8") as stream:
        stream.write(f"enabled=true\nkey=boringssl-native-v2-{identity}\npath={directory}\n")
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
        stream.write(f"THEIA_CI_NATIVE_CACHE_DIR={directory}\nTHEIA_CI_NATIVE_CACHE_KEY={identity}\n")


def variant(env):
    # These are Cargo build-script inputs rather than paths to Cargo artifacts.
    # Keep target/features/CRT, optimization and native compiler options separate.
    exact = {"HOST", "TARGET", "DEBUG", "OPT_LEVEL", "PROFILE", "CC", "CXX",
             "CFLAGS", "CXXFLAGS", "CPPFLAGS", "AR", "RANLIB", "CL", "_CL_",
             "LINK", "CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS", "CARGO_CFG_TARGET_FEATURE",
             "VCToolsVersion", "WindowsSDKVersion", "WindowsSdkDir", "VCINSTALLDIR",
             "LIBCLANG_PATH", "CLANG_PATH", "INCLUDE", "CPATH", "C_INCLUDE_PATH",
             "CPLUS_INCLUDE_PATH", "SDKROOT", "BINDGEN_EXTRA_CLANG_ARGS", "RUSTFMT"}
    prefixes = ("CARGO_FEATURE_", "CMAKE_", "HOST_", "TARGET_", "CC_", "CXX_",
                "CFLAGS_", "CXXFLAGS_", "BORING_BSSL_", "BINDGEN_EXTRA_CLANG_ARGS_")
    return key({name: value for name, value in env.items()
                if name in exact or name.startswith(prefixes)})


def location():
    env = os.environ
    require(env.get("GITHUB_ACTIONS") == "true", "CI-only native cache")
    identity = env["THEIA_CI_NATIVE_CACHE_KEY"]
    require(HEX.fullmatch(identity), "invalid native cache identity")
    directory = Path(env["THEIA_CI_NATIVE_CACHE_DIR"])
    require(directory == Path(env["RUNNER_TEMP"]) / "theia-boringssl-native-cache",
            "unexpected native cache root")
    require(not linked(directory), "linked native cache root")
    target = env["TARGET"]
    require(target == env["HOST"], "cross compilation is not cached")
    names = {"x86_64-pc-windows-msvc": ("crypto.lib", "ssl.lib"),
             "x86_64-unknown-linux-gnu": ("libcrypto.a", "libssl.a")}[target]
    unit = variant(env)
    return directory / unit, {"key": identity, "variant": unit, "target": target}, names


def validate_bindings(path):
    require(path.is_file() and not linked(path)
            and 0 < path.stat().st_size <= 16 * 1024 * 1024,
            "missing or invalid generated FFI source")
    path.read_text(encoding="utf-8", errors="strict")


def verify(entry, identity, names):
    observed = files(entry)
    manifest_path = entry / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    require(manifest == {**identity, "files": {p: d for p, d in observed.items()
                                               if p != "manifest.json"}},
            "native cache provenance or file digest mismatch")
    require({p for p in observed if p.startswith("lib/")} == {"lib/" + n for n in names},
            "unexpected native archive inventory")
    require("include/openssl/ssl.h" in observed and "include/openssl/x509v3.h" in observed,
            "missing patched headers")
    validate_bindings(entry / "bindings.rs")
    require(all(p in {"manifest.json", "bindings.rs"} or p.startswith("lib/")
                or (p.startswith("include/") and Path(p).suffix in {".h", ".inc"})
                for p in observed),
            "unexpected native cache payload")
    for name in names:
        with (entry / "lib" / name).open("rb") as stream:
            require(stream.read(8) == b"!<arch>\n", "invalid static archive")


def restore(entry, identity, names, out):
    if not entry.exists():
        return MISS
    verify(entry, identity, names)
    destination = out / "theia-ci-native"
    if destination.exists():
        require(destination.is_dir() and not linked(destination), "invalid Cargo native cache destination")
        shutil.rmtree(destination)
    shutil.copytree(entry, destination, ignore=shutil.ignore_patterns("manifest.json"))
    print("BoringSSL exact native dependency cache hit")
    return 0


def stage(entry, identity, names, build, include, subdir, bindings):
    if entry.exists():
        verify(entry, identity, names)
        return
    require((include / "openssl" / "ssl.h").is_file(), "missing source-built headers")
    files(include)
    validate_bindings(bindings)
    search = []
    for path in (build / "lib", build / "crypto", build / "ssl", build):
        candidate = path / subdir if subdir else path
        search.append(candidate if candidate.is_dir() else path)
    entry.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=entry.parent) as temp:
        staging = Path(temp) / "entry"
        (staging / "lib").mkdir(parents=True)
        for name in names:
            candidates = {p.joinpath(name).resolve(strict=True)
                          for p in search if p.joinpath(name).is_file()}
            require(len(candidates) == 1, "missing or ambiguous source-built archive " + name)
            source = candidates.pop()
            require(source.is_relative_to(build.resolve()), "foreign native archive")
            shutil.copyfile(source, staging / "lib" / name)
        shutil.copyfile(bindings, staging / "bindings.rs")
        # Only header inputs, never documentation, executables or counters.
        def ignore_non_headers(directory, names):
            return [name for name in names if (Path(directory) / name).is_file()
                    and Path(name).suffix not in {".h", ".inc"}]
        shutil.copytree(include, staging / "include", ignore=ignore_non_headers)
        (staging / "manifest.json").write_text(
            json.dumps({**identity, "files": files(staging)}, sort_keys=True), encoding="utf-8")
        verify(staging, identity, names)
        try:
            staging.rename(entry)
        except OSError:
            # A concurrent identical Cargo variant may have published first.
            if not entry.exists():
                raise
            verify(entry, identity, names)
    print("Staged source-built BoringSSL dependency archives and headers")


def ready():
    directory = Path(os.environ["THEIA_CI_NATIVE_CACHE_DIR"])
    require(directory == Path(os.environ["RUNNER_TEMP"]) / "theia-boringssl-native-cache",
            "unexpected native cache root")
    count = 0
    if directory.exists():
        require(directory.is_dir() and not linked(directory), "invalid native cache root")
        for entry in directory.iterdir():
            require(HEX.fullmatch(entry.name) and not linked(entry), "unexpected cache variant")
            manifest = json.loads((entry / "manifest.json").read_text(encoding="utf-8"))
            target = manifest["target"]
            names = {"x86_64-pc-windows-msvc": ("crypto.lib", "ssl.lib"),
                     "x86_64-unknown-linux-gnu": ("libcrypto.a", "libssl.a")}[target]
            verify(entry, {"key": os.environ["THEIA_CI_NATIVE_CACHE_KEY"],
                           "variant": entry.name, "target": target}, names)
            count += 1
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"ready={'true' if count else 'false'}\n")
    print(f"Validated {count} native dependency cache variant(s)")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "plan":
        plan(args[1])
        return 0
    if args == ["ready"]:
        ready()
        return 0
    entry, identity, names = location()
    if len(args) == 2 and args[0] == "restore":
        return restore(entry, identity, names, Path(args[1]))
    if len(args) == 5 and args[0] == "stage":
        stage(entry, identity, names, Path(args[1]), Path(args[2]), args[3], Path(args[4]))
        return 0
    raise ValueError("invalid native cache operation")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        sys.exit(f"BoringSSL native cache rejected: {error}")
