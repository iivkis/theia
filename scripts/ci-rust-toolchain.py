#!/usr/bin/env python3
"""Reuse hosted Rust only if it matches the trusted specification compiler."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import re
import subprocess
import sys


def command(*args):
    return subprocess.check_output(args, encoding="utf-8", errors="strict").strip()


def compiler(output):
    fields = {}
    for line in output.splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            if key in fields:
                raise ValueError("duplicate rustc identity field")
            fields[key] = value
    release, commit = fields.get("release", ""), fields.get("commit-hash", "")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release):
        raise ValueError("expected stable numeric Rust release")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid Rust commit hash")
    if not fields.get("host"):
        raise ValueError("missing compiler host")
    return release, commit, fields["host"]


def ready(toolchain, expected, components):
    try:
        version = compiler(command("rustup", "run", toolchain, "rustc", "-vV"))
        if version[:2] != expected:
            return False
        installed = set(command("rustup", "component", "list", "--toolchain",
                                toolchain, "--installed").splitlines())
        host = version[2]
        for component in ("cargo", "rustc", *components):
            names = {component, component + "-" + host}
            if component == "llvm-tools-preview":
                names |= {"llvm-tools", "llvm-tools-" + host}
            if not names & installed:
                return False
        return True
    except (OSError, ValueError, subprocess.CalledProcessError):
        return False


def prepare(expected, components):
    release, commit = expected
    # Validate workflow output before passing it to rustup.
    compiler(f"release: {release}\ncommit-hash: {commit}\nhost: requested")
    chosen = "stable"
    if not ready(chosen, expected, components):
        # Install the exact trusted release with only required components.
        # Updating the image's existing stable channel retains unrelated
        # rustfmt, Clippy and cross-target components, and can race a release.
        chosen = release
        if not ready(chosen, expected, components):
            args = ["rustup", "toolchain", "install", chosen, "--profile", "minimal",
                    "--no-self-update"]
            for component in components:
                args += ["--component", component]
            subprocess.run(args, check=True)
            if not ready(chosen, expected, components):
                raise ValueError("exact specification Rust compiler/components unavailable")
    subprocess.run(["rustup", "default", chosen], check=True)
    if compiler(command("rustc", "-vV"))[:2] != expected:
        raise ValueError("active Rust compiler differs from specification")
    command("cargo", "--version")
    print(f"Verified Rust {release} ({commit}) with {', '.join(components) or 'base tools'}")


def prepare_native(expected, components, terminal=False):
    if not terminal:
        prepare(expected, components)
        return
    if "llvm-tools-preview" not in components:
        raise ValueError("terminal provisioning requires coverage toolchain")
    # Independent operations: neither changes the other's toolchain/cache.
    # Both must finish successfully before Cargo or any native test starts.
    with ThreadPoolExecutor(max_workers=2) as pool:
        packages = pool.submit(
            subprocess.run,
            [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
             "--no-input", "pyte==0.8.2", "pywinpty==3.0.5"],
            check=True,
        )
        prepare(expected, components)
        packages.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["record", "prepare"])
    parser.add_argument("--component", action="append", default=[],
                        choices=["clippy", "llvm-tools-preview"])
    args = parser.parse_args()
    if args.action == "record":
        release, commit, _ = compiler(command("rustc", "-vV"))
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"release={release}\ncommit={commit}\n")
    else:
        terminal = os.environ.get("CI_PREPARE_WINDOWS_TERMINAL", "false")
        if terminal not in ("true", "false"):
            raise ValueError("invalid terminal provisioning flag")
        prepare_native((os.environ["CI_RUST_RELEASE"], os.environ["CI_RUST_COMMIT"]),
                       args.component, terminal == "true")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Native Rust toolchain rejected: {error}")
