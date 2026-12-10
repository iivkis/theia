#!/usr/bin/env python3
"""Run mandatory TUI/integration tests with a scoped first-party debug profile."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys

COMMAND = (
    "cargo", "llvm-cov", "test", "--workspace", "--all-features", "--locked",
    "--no-report", "--test", "tui_real_terminal", "--",
    "compiled_dual_mode_tui_invitation_import_apply_and_rollback",
    "--ignored", "--exact", "--nocapture",
)
WINDOWS_INTEGRATION = (
    "cargo", "nextest", "run", "--workspace", "--test", "*", "--locked", "--no-fail-fast",
)
WINDOWS_COVERAGE_INTEGRATION = (
    "cargo", "llvm-cov", "nextest", "--workspace", "--test", "*", "--all-features",
    "--locked", "--no-report", "--no-fail-fast",
)
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SUCCESS = re.compile(r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", re.M)
CACHE_MISS = re.compile(
    r"(?m)^error: (?:no matching package named .* found|failed to download .*|"
    r"failed to get .* as a dependency of package .*)"
)
OFFLINE = re.compile(r"(?i)(offline mode|--offline|offline flag)")
ACTIVITY = re.compile(
    r"(?m)^\s*(?:Compiling |Checking |Finished |Running |running \d+ tests?\b|test .*? \.\.\.)"
)


def offline_resolution_miss(output):
    return bool(CACHE_MISS.search(output) and OFFLINE.search(output)
                and not ACTIVITY.search(output))


def invoke(env):
    # Preserve the real test's diagnostics and exit code. Bound retained
    # diagnostic text; overflow never qualifies for a retry.
    with subprocess.Popen(COMMAND, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          encoding="utf-8", errors="replace", bufsize=1) as proc:
        retained = []
        size = 0
        for line in proc.stdout:
            print(line, end="", flush=True)
            size += len(line)
            if size <= 1_000_000:
                retained.append(line)
        return proc.wait(), ANSI.sub("", "".join(retained)) if size <= 1_000_000 else ""


# These exact crates are rebuilt in the critical native Windows coverage
# TUI lane because rustls is a checked-out path dependency. Other cached
# dependency fingerprints and all production/release settings stay intact.
WINDOWS_TUI_REBUILT_DEPS = (
    "rustls", "tokio-rustls", "rustls-platform-verifier",
    "quinn-proto", "quinn", "h3-quinn",
)


@contextmanager
def lightweight_tui_debug_info(root, windows_tui=False):
    # Source-based LLVM coverage uses embedded region/counter maps, not
    # DWARF/PDB line tables. Only the uncached first-party crate in the
    # critical TUI/integration shards is changed. In the critical Windows
    # TUI lane only, also disable line tables for the six dependencies
    # observed to rebuild on cache hits. Keep all instrumentation, opt
    # levels, checks and cached unrelated dependency settings unchanged.
    # Never overwrite an existing Cargo config.
    directory = root / ".cargo"
    created = not directory.exists()
    directory.mkdir(exist_ok=True)
    path = directory / "config.toml"
    try:
        if (directory / "config").exists():
            raise ValueError("unexpected existing Cargo config")
        with path.open("x", encoding="utf-8") as config:
            packages = ("theia", *WINDOWS_TUI_REBUILT_DEPS) if windows_tui else ("theia",)
            for profile in ("dev", "test"):
                for package in packages:
                    config.write(f"[profile.{profile}.package.{package}]\ndebug = 0\n")
        try:
            yield
        finally:
            path.unlink()
    finally:
        if created:
            directory.rmdir()


def run(env, execute=invoke):
    env = dict(env)
    if env.get("RUNNER_OS") == "Windows":
        status, output = execute(dict(env, CARGO_NET_OFFLINE="true"))
        if status != 0 and offline_resolution_miss(output):
            print("Locked target dependency missing from cache; resolving online once before any test.", flush=True)
            status, output = execute(dict(env, CARGO_NET_OFFLINE="false"))
    else:
        status, output = execute(env)
    if status != 0 or len(SUCCESS.findall(output)) != 1:
        raise ValueError("mandatory instrumented TUI test failed or did not execute exactly once")


def native_windows_integration(env, root, execute=subprocess.run):
    if env.get("RUNNER_OS") != "Windows":
        raise ValueError("mandatory Windows integration wrapper requires native Windows")
    # All integration targets, no filters or retries. Temporary profile is
    # visible to nextest's child Cargo processes, not the dependency cache.
    with lightweight_tui_debug_info(root):
        execute(WINDOWS_INTEGRATION, env=dict(env), cwd=root, check=True)


def coverage_windows_integration(env, root, execute=subprocess.run):
    if env.get("RUNNER_OS") != "Windows":
        raise ValueError("mandatory Windows coverage wrapper requires native Windows")
    # LLVM source-based coverage uses embedded region maps, not PDB debug
    # symbols. Keep every integration target, all features and every counter.
    with lightweight_tui_debug_info(root):
        execute(WINDOWS_COVERAGE_INTEGRATION, env=dict(env), cwd=root, check=True)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--native-windows-integration"]:
            native_windows_integration(os.environ, Path.cwd())
        elif sys.argv[1:] == ["--coverage-windows-integration"]:
            coverage_windows_integration(os.environ, Path.cwd())
        elif sys.argv[1:]:
            raise ValueError("unknown mandatory test mode")
        elif os.environ.get("RUNNER_OS") in ("Windows", "Linux"):
            with lightweight_tui_debug_info(
                    Path.cwd(), windows_tui=os.environ.get("RUNNER_OS") == "Windows"):
                run(os.environ)
        else:
            run(os.environ)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
