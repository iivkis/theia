#!/usr/bin/env python3
"""Verify the committed Cargo lock before native fan-out; diagnose drift without publishing it."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TREE = ("cargo", "tree", "-p", "theia", "-e", "normal,build,dev",
        "--all-features", "--target", "all", "--prefix", "none")
LOCK_ERROR = "cannot update the lock file"


def tree(root, locked):
    return subprocess.run([*TREE, *(["--locked"] if locked else [])],
                          cwd=root, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True, encoding="utf-8",
                          errors="replace", timeout=90)


def diagnostic(root, sha):
    # The unlocked resolver runs ONLY in a disposable detached checkout.
    # No build, test, credentials, cache publication or source publication.
    with tempfile.TemporaryDirectory(prefix="theia-lock-") as directory:
        checkout = Path(directory) / "checkout"
        subprocess.run(["git", "worktree", "add", "--detach", str(checkout), sha],
                       cwd=root, check=True, stdout=subprocess.DEVNULL)
        try:
            result = tree(checkout, False)
            if result.stderr:
                print(result.stderr, file=sys.stderr, end="")
            if result.returncode:
                raise ValueError("Cargo could not resolve the isolated diagnostic checkout")
            status = subprocess.check_output(
                ["git", "status", "--porcelain=v1", "--untracked-files=all"],
                cwd=checkout, text=True)
            if status.splitlines() != [" M Cargo.lock"]:
                raise ValueError("Expected only a modified Cargo.lock in diagnostic checkout")
            verified = tree(checkout, True)
            if verified.returncode:
                raise ValueError("Generated diagnostic lock did not pass locked resolution")
            print("BEGIN CARGO-GENERATED LOCK DIFF", flush=True)
            subprocess.run(["git", "diff", "--no-ext-diff", "--", "Cargo.lock"],
                           cwd=checkout, check=True)
            print("END CARGO-GENERATED LOCK DIFF", flush=True)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(checkout)],
                           cwd=root, check=True)


def verify(root=ROOT, resolve=tree, diagnose=diagnostic):
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root,
                                  text=True).strip()
    if sha != os.environ.get("MERGED_SHA") or sha != os.environ.get("GITHUB_SHA"):
        raise ValueError("Lock preflight is not on the exact merge SHA")
    lock = root / "Cargo.lock"
    original = lock.read_bytes()
    try:
        result = resolve(root, True)
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        if result.returncode:
            if LOCK_ERROR in result.stderr and "--locked" in result.stderr:
                diagnose(root, sha)
            raise ValueError("Committed Cargo.lock did not pass locked resolution")
    finally:
        if lock.read_bytes() != original:
            raise ValueError("Locked preflight unexpectedly modified Cargo.lock")
    print("Exact merged Cargo.lock resolved for all features and targets", flush=True)


if __name__ == "__main__":
    try:
        verify()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Cargo lock preflight refused: {error}")
