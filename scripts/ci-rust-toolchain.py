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


def missing_components(toolchain, expected, components):
    """None means compiler identity or mandatory base tools cannot be verified."""
    try:
        version = compiler(command("rustup", "run", toolchain, "rustc", "-vV"))
        if version[:2] != expected:
            return None
        installed = set(command("rustup", "component", "list", "--toolchain",
                                toolchain, "--installed").splitlines())
        host = version[2]
        missing = []
        for component in ("cargo", "rustc", *components):
            names = {component, component + "-" + host}
            if component == "llvm-tools-preview":
                names |= {"llvm-tools", "llvm-tools-" + host}
            if not names & installed:
                if component in ("cargo", "rustc"):
                    return None
                missing.append(component)
        return missing
    except (OSError, ValueError, subprocess.CalledProcessError):
        return None


def prepare(expected, components):
    release, commit = expected
    # Validate workflow output before passing it to rustup.
    compiler(f"release: {release}\ncommit-hash: {commit}\nhost: requested")
    chosen = "stable"
    missing = missing_components(chosen, expected, components)
    if missing is None:
        # Never update a mismatched stable channel. Install the exact trusted
        # release with only required components, preserving the hosted image.
        chosen = release
        missing = missing_components(chosen, expected, components)
    if missing is None:
        args = ["rustup", "toolchain", "install", chosen, "--profile", "minimal",
                "--no-self-update"]
        for component in components:
            args += ["--component", component]
        subprocess.run(args, check=True)
        if missing_components(chosen, expected, components) != []:
            raise ValueError("exact specification Rust compiler/components unavailable")
    elif missing:
        # The installed compiler is already the exact one. Fetch only the
        # missing optional components, then recheck identity and inventory.
        # A failed or drifting repair must never start native tests.
        subprocess.run(["rustup", "component", "add", "--toolchain", chosen, *missing],
                       check=True)
        if missing_components(chosen, expected, components) != []:
            raise ValueError("exact specification Rust compiler/components unavailable")
    subprocess.run(["rustup", "default", chosen], check=True)
    if compiler(command("rustc", "-vV"))[:2] != expected:
        raise ValueError("active Rust compiler differs from specification")
    command("cargo", "--version")
    print(f"Verified Rust {release} ({commit}) with {', '.join(components) or 'base tools'}")


def install_linux_linker():
    """Use the hosted APT index first; repair missing metadata exactly once."""
    args = ["sudo", "-n", "apt-get", "install", "-y", "--no-install-recommends",
            "libbpf-dev"]
    env = dict(os.environ, LC_ALL="C")
    try:
        result = subprocess.run(args, check=True, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    except subprocess.CalledProcessError as error:
        print(error.stdout or "", end="", flush=True)
        # A missing package index is a pre-install failure. Do not retry
        # dpkg, signature, permissions or arbitrary installation failures.
        missing = re.search(
            r"(?m)^E: (?:Unable to locate package libbpf-dev|"
            r"Package 'libbpf-dev' has no installation candidate)\s*$",
            error.stdout or "",
        )
        if error.returncode != 100 or not missing:
            raise
        print("Hosted APT metadata missing libbpf-dev; refreshing once.", flush=True)
        subprocess.run(["sudo", "-n", "apt-get", "update", "-o",
                        "APT::Update::Error-Mode=any"], check=True, env=env)
        subprocess.run(args, check=True, env=env)
    else:
        print(result.stdout, end="", flush=True)


def prepare_native(expected, components, terminal=False, linux_tui=False, protocol=False):
    if sum((terminal, linux_tui, protocol)) > 1:
        raise ValueError("conflicting fixture provisioning modes")
    if protocol:
        if "llvm-tools-preview" not in components:
            raise ValueError("protocol provisioning requires coverage toolchain")
        with ThreadPoolExecutor(max_workers=2) as pool:
            packages = pool.submit(
                subprocess.run,
                [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                 "--no-input", "h2==4.2.0", "aioquic==1.2.0"],
                check=True,
            )
            prepare(expected, components)
            packages.result()
        return
    if linux_tui:
        if "llvm-tools-preview" not in components:
            raise ValueError("Linux TUI provisioning requires coverage toolchain")
        # APT, Python package installation and rustup use independent
        # stores. Join every producer before compiling or running tests.
        with ThreadPoolExecutor(max_workers=3) as pool:
            packages = pool.submit(
                subprocess.run,
                [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                 "--no-input", "pyte==0.8.2"],
                check=True,
            )
            linker = pool.submit(install_linux_linker)
            prepare(expected, components)
            packages.result()
            linker.result()
        return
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
    parser.add_argument("action", choices=["record", "prepare", "linker"])
    parser.add_argument("--component", action="append", default=[],
                        choices=["clippy", "llvm-tools-preview"])
    args = parser.parse_args()
    if args.action == "linker":
        if args.component:
            parser.error("linker action takes no Rust components")
        install_linux_linker()
    elif args.action == "record":
        release, commit, _ = compiler(command("rustc", "-vV"))
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"release={release}\ncommit={commit}\n")
    else:
        terminal = os.environ.get("CI_PREPARE_WINDOWS_TERMINAL", "false")
        linux_tui = os.environ.get("CI_PREPARE_LINUX_TUI", "false")
        protocol = os.environ.get("CI_PREPARE_PROTOCOL_FIXTURES", "false")
        if any(value not in ("true", "false") for value in (terminal, linux_tui, protocol)):
            raise ValueError("invalid terminal provisioning flag")
        prepare_native((os.environ["CI_RUST_RELEASE"], os.environ["CI_RUST_COMMIT"]),
                       args.component, terminal == "true", linux_tui == "true", protocol == "true")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Native Rust toolchain rejected: {error}")
