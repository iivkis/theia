#!/usr/bin/env python3
"""Run mandatory TUI/integration tests with a narrowly scoped debug profile."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
import time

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
# cargo -v also prints Running cargo, rustc and build_script_build. Count
# only the real TUI harness launch, not one of those compile/setup commands.
TUI_TEST_START = re.compile(
    r"^\s*Running (?:tests[/\\]tui_real_terminal\.rs(?:\s|$)|"
    r"\x60[^\x60\r\n]*[/\\]tui_real_terminal-[0-9a-f]{16}(?:\.exe)?"
    r"\"?\s+compiled_dual_mode_tui_invitation_import_apply_and_rollback(?:\s|\x60))"
)
CACHE_MISS = re.compile(
    r"(?m)^error: (?:no matching package named .* found|failed to download .*|"
    r"failed to get .* as a dependency of package .*)"
)
OFFLINE = re.compile(r"(?i)(offline mode|--offline|offline flag)")
ACTIVITY = re.compile(
    r"(?m)^\s*(?:Compiling |Checking |Finished |Running |Starting \d+ tests?\b|"
    r"running \d+ tests?\b|test .*? \.\.\.|PASS\s+\[|FAIL\s+\[|Summary\s+\[)"
)


# llvm-cov --verbose reports its child Cargo invocation before dependency
# resolution. It is not a compiler or test launch. Only this exact class of
# command is excluded; rustc, build scripts and test binaries remain activity.
CARGO_RESOLUTION_COMMAND = re.compile(
    r"^\s*Running `[^\x60\r\n]*[/\\]cargo(?:\.exe)?\x27?\x22?\s+"
    r"(?:test|nextest run)\s+[^\x60\r\n]*\x60\s*$"
)


def offline_resolution_miss(output):
    activity = "\n".join(line for line in output.splitlines()
                         if not CARGO_RESOLUTION_COMMAND.fullmatch(line))
    return bool(CACHE_MISS.search(output) and OFFLINE.search(output)
                and not ACTIVITY.search(activity))


def emit_child_line(line, stream=None):
    # Redirected Windows stdout may use a legacy code page. Escape only
    # unrepresentable characters; retain original text for evidence parsing.
    stream = sys.stdout if stream is None else stream
    encoding = stream.encoding or "utf-8"
    safe = line.encode(encoding, errors="backslashreplace").decode(encoding)
    print(safe, end="", flush=True, file=stream)


def invoke(env, command=COMMAND, root=None):
    # Preserve the real test's diagnostics and exit code. Bound retained
    # diagnostic text; overflow never qualifies for a retry.
    started = time.monotonic()
    first_running = None
    with subprocess.Popen(command, env=env, cwd=root, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          encoding="utf-8", errors="replace", bufsize=1) as proc:
        retained = []
        size = 0
        for line in proc.stdout:
            emit_child_line(line)
            if first_running is None and TUI_TEST_START.search(ANSI.sub("", line)):
                first_running = time.monotonic()
                print(f"TUI coverage compile/setup elapsed: {first_running - started:.1f}s", flush=True)
            size += len(line)
            if size <= 1_000_000:
                retained.append(line)
        status = proc.wait()
        print(f"TUI coverage total elapsed: {time.monotonic() - started:.1f}s", flush=True)
        if first_running is not None:
            print(f"TUI coverage execution elapsed: {time.monotonic() - first_running:.1f}s", flush=True)
        return status, ANSI.sub("", "".join(retained)) if size <= 1_000_000 else ""


# These exact crates were rebuilt in the critical native Windows coverage
# TUI lane on cache hits. Keep the override identical in all five Windows
# coverage shards, including the trusted dependency-cache producer.
# Other dependency profiles, checks, optimization and release stay intact.
WINDOWS_TUI_REBUILT_DEPS = ()


def profile_bytes(windows_coverage=False):
    # LLVM coverage regions/counters do not depend on PDB/DWARF line tables.
    # All Windows coverage lanes use the same dependency profile so the
    # trusted shard-1 producer and consumers agree on Cargo fingerprints.
    packages = ("theia", *WINDOWS_TUI_REBUILT_DEPS) if windows_coverage else ("theia",)
    return "".join(
        f"[profile.{profile}.package.{package}]\ndebug = 0\n"
        for profile in ("dev", "test") for package in packages
    ).encode("ascii")


def create_profile(root, windows_coverage=False):
    directory = root / ".cargo"
    created = not directory.exists()
    directory.mkdir(exist_ok=True)
    path = directory / "config.toml"
    try:
        if (directory / "config").exists():
            raise ValueError("unexpected existing Cargo config")
        with path.open("xb") as config:
            config.write(profile_bytes(windows_coverage))
    except BaseException:
        if created:
            directory.rmdir()
        raise
    return path, created


def check_windows_profile(root):
    path = root / ".cargo/config.toml"
    if ((path.parent / "config").exists() or path.is_symlink()
            or path.read_bytes() != profile_bytes(True)):
        raise ValueError("unexpected Windows coverage Cargo profile")
    return path


def prepare_windows_coverage_profile(env, root):
    if env.get("RUNNER_OS") != "Windows":
        raise ValueError("Windows coverage profile requires native Windows")
    create_profile(root, windows_coverage=True)


def cleanup_windows_coverage_profile(env, root):
    if env.get("RUNNER_OS") != "Windows":
        raise ValueError("Windows coverage profile requires native Windows")
    # Only the exact file created by the successful preparation step is owned.
    check_windows_profile(root).unlink()


@contextmanager
def lightweight_tui_debug_info(root, windows_tui=False):
    path, created = create_profile(root, windows_coverage=windows_tui)
    try:
        yield
    finally:
        path.unlink()
        if created:
            path.parent.rmdir()


@contextmanager
def windows_coverage_profile(root):
    path = root / ".cargo/config.toml"
    if path.exists() or path.is_symlink():
        # Workflow prepared the exact same profile BEFORE the cache action.
        # Do not recreate, remove or silently replace it inside a test wrapper.
        check_windows_profile(root)
        yield
    else:
        with lightweight_tui_debug_info(root, windows_tui=True):
            yield


def run_windows_cached(env, execute):
    status, output = execute(dict(env, CARGO_NET_OFFLINE="true"))
    if status != 0 and offline_resolution_miss(output):
        print("Locked target dependency missing from cache; resolving online once before any test.", flush=True)
        status, output = execute(dict(env, CARGO_NET_OFFLINE="false"))
    return status, output


def run(env, execute=invoke):
    env = dict(env)
    if env.get("RUNNER_OS") == "Windows":
        status, output = run_windows_cached(env, execute)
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


def coverage_windows_integration(env, root, execute=invoke):
    if env.get("RUNNER_OS") != "Windows":
        raise ValueError("mandatory Windows coverage wrapper requires native Windows")
    # LLVM source-based coverage uses embedded region maps, not PDB debug
    # symbols. Keep every integration target, all features and every counter.
    with windows_coverage_profile(root):
        status, _ = run_windows_cached(
            env, lambda selected: execute(selected, WINDOWS_COVERAGE_INTEGRATION, root)
        )
        if status:
            raise subprocess.CalledProcessError(status, WINDOWS_COVERAGE_INTEGRATION)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--prepare-windows-coverage-profile"]:
            prepare_windows_coverage_profile(os.environ, Path.cwd())
        elif sys.argv[1:] == ["--cleanup-windows-coverage-profile"]:
            cleanup_windows_coverage_profile(os.environ, Path.cwd())
        elif sys.argv[1:] == ["--native-windows-integration"]:
            native_windows_integration(os.environ, Path.cwd())
        elif sys.argv[1:] == ["--coverage-windows-integration"]:
            coverage_windows_integration(os.environ, Path.cwd())
        elif sys.argv[1:]:
            raise ValueError("unknown mandatory test mode")
        elif os.environ.get("RUNNER_OS") == "Windows":
            with windows_coverage_profile(Path.cwd()):
                run(os.environ)
        elif os.environ.get("RUNNER_OS") == "Linux":
            with lightweight_tui_debug_info(Path.cwd()):
                run(os.environ)
        else:
            run(os.environ)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
