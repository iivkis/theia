#!/usr/bin/env python3
"""Run the exact instrumented TUI test; retry only offline resolution misses."""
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


@contextmanager
def lightweight_windows_debug_info(root):
    # Source-based LLVM coverage uses embedded region/counter maps, not PDB
    # line tables. Only the uncached first-party crate in the critical
    # Windows TUI shard is changed; dependency fingerprints and all release
    # settings stay unchanged. Never overwrite an existing Cargo config.
    directory = root / ".cargo"
    created = not directory.exists()
    directory.mkdir(exist_ok=True)
    path = directory / "config.toml"
    try:
        if (directory / "config").exists():
            raise ValueError("unexpected existing Cargo config")
        with path.open("x", encoding="utf-8") as config:
            config.write("[profile.dev.package.theia]\n"
                         "debug = 0\n"
                         "[profile.test.package.theia]\n"
                         "debug = 0\n")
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


if __name__ == "__main__":
    try:
        if os.environ.get("RUNNER_OS") == "Windows":
            with lightweight_windows_debug_info(Path.cwd()):
                run(os.environ)
        else:
            run(os.environ)
    except (OSError, ValueError) as error:
        sys.exit(str(error))
