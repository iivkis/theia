#!/usr/bin/env python3
"""Run the exact instrumented interoperability fixture without unnecessary registry I/O."""
import importlib.util
import os
from pathlib import Path
import re
import sys

source = Path(__file__).with_name("ci-coverage-tui.py")
spec = importlib.util.spec_from_file_location("coverage_tui", source)
tui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tui)


def run(env, target, name, execute=tui.invoke):
    command = ("cargo", "llvm-cov", "test", "--workspace", "--all-features",
               "--locked", "--no-report", *target, "--", name,
               "--ignored", "--exact", "--nocapture")
    env = dict(env)
    if env.get("RUNNER_OS") == "Windows":
        status, output = tui.run_windows_cached(env, lambda selected: execute(selected, command))
    else:
        status, output = execute(env, command)
    # Require the exact fixture and exactly one successful test, not just
    # Cargo exit status. Never retry a compile or test failure.
    passed = re.findall(r"^test " + re.escape(name) + r" \.\.\. ok\s*$", output, re.M)
    if status or len(passed) != 1 or len(tui.SUCCESS.findall(output)) != 1:
        raise ValueError(f"Instrumented fixture failed or did not execute: {name}")


def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--lib":
        target, name = ("--lib",), args[1]
    elif len(args) == 3 and args[0] == "--test":
        target, name = tuple(args[:2]), args[2]
    else:
        raise ValueError("expected --lib NAME or --test TARGET NAME")
    if not re.fullmatch(r"[a-zA-Z0-9_:]+", name):
        raise ValueError("invalid test name")
    run(os.environ, target, name)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
