#!/usr/bin/env python3
"""Share the real nextest library harness within one trusted CI attempt."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import zipfile

spec = importlib.util.spec_from_file_location(
    "ci_wait_coverage", Path(__file__).with_name("ci-wait-coverage.py"))
rest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rest)

MAX_BINARY = 256 * 1024 * 1024
MAX_ARCHIVE = MAX_BINARY + 1024 * 1024
NAME = "theia-actor.exe"


def context(env, checkout):
    sha = env["CI_TESTED_SHA"]
    commit = env["CI_RUST_COMMIT"]
    run, attempt = int(env["GITHUB_RUN_ID"]), int(env["GITHUB_RUN_ATTEMPT"])
    if (env["GITHUB_ACTIONS"] != "true" or env["RUNNER_OS"] != "Windows"
            or env["GITHUB_REF"] != "refs/heads/main"
            or not re.fullmatch(r"[a-f0-9]{40}", sha)
            or not re.fullmatch(r"[a-f0-9]{40}", commit)
            or checkout != sha or run < 1 or attempt < 1):
        raise ValueError("invalid actor harness provenance")
    return {"schema": 1, "tested_sha": sha, "rust_commit": commit,
            "run_id": run, "attempt": attempt, "target": "x86_64-pc-windows-msvc",
            "profile": "native-default-unit"}


def select_binary(metadata, root):
    root = root.resolve(strict=True)
    target = (root / "target").resolve(strict=True)
    if Path(metadata["rust-build-meta"]["target-directory"]).resolve(strict=True) != target:
        raise ValueError("unexpected nextest target directory")
    records = metadata["rust-binaries"]
    matches = [r for r in records.values()
               if r["binary-name"] == "theia" and r["kind"] == "lib"]
    if len(matches) != 1 or matches[0]["build-platform"] != "target":
        raise ValueError("expected exactly one native Theia library harness")
    raw = Path(matches[0]["binary-path"])
    if raw.is_symlink() or not raw.is_file():
        raise ValueError("invalid actor source image")
    binary = raw.resolve(strict=True)
    if (not binary.is_relative_to(target)
            or not re.fullmatch(r"theia-[a-f0-9]{16}\.exe", binary.name)
            or not 0 < binary.stat().st_size <= MAX_BINARY):
        raise ValueError("unexpected actor source path")
    return binary


def manifest(data, ctx):
    if not 0 < len(data) <= MAX_BINARY or data[:2] != b"MZ":
        raise ValueError("invalid actor executable")
    return {**ctx, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def stage(metadata, root, output, ctx):
    binary = select_binary(json.loads(metadata.read_text(encoding="utf-8-sig")), root)
    data = binary.read_bytes()
    record = manifest(data, ctx)
    output.mkdir()
    (output / NAME).write_bytes(data)
    (output / "manifest.json").write_text(json.dumps(record), encoding="utf-8")
    print("Staged exact nextest actor image:", record["sha256"], flush=True)


def unpack(archive, identity, ctx):
    _, size, digest = identity
    if len(archive) != size or "sha256:" + hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("actor archive size/digest mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        entries = zipped.infolist()
        limits = {NAME: MAX_BINARY, "manifest.json": 4096}
        if len(entries) != 2 or {e.filename for e in entries} != set(limits):
            raise ValueError("unexpected actor archive inventory")
        for entry in entries:
            if (entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16)
                    or not 0 < entry.file_size <= limits[entry.filename]):
                raise ValueError("invalid actor archive entry")
        record = json.loads(zipped.read("manifest.json"))
        data = zipped.read(NAME)
    if record != manifest(data, ctx):
        raise ValueError("actor image/provenance mismatch")
    return data


def receive(output, ctx):
    repo, run, attempt, token, base, deadline = rest.run_deadline()
    if (run, attempt) != (ctx["run_id"], ctx["attempt"]) or output.exists():
        raise ValueError("unexpected actor receive context")
    name = f"windows-unit-actor-a{attempt}"
    print("Waiting for exact current-attempt Windows unit actor harness", flush=True)
    while (remaining := deadline - time.monotonic()) > 0:
        records = rest.list_artifacts(base, token, deadline)
        missing = rest.native_artifacts(records, attempt, "actor", run)
        jobs = rest.get_json(f"{base}/attempts/{attempt}/jobs?per_page=100", token, deadline)
        if jobs["total_count"] != len(jobs["jobs"]):
            raise ValueError("incomplete actor producer manifest")
        if rest.failed_native_jobs(jobs["jobs"], "actor"):
            raise ValueError("Windows unit actor producer failed")
        if not missing:
            record = next(a for a in records if a["name"] == name)
            identity = record["id"], record["size_in_bytes"], record["digest"]
            if identity[1] > MAX_ARCHIVE:
                raise ValueError("actor archive too large")
            try:
                archive = rest.download_archive(repo, token, identity, deadline)
            except rest.NotReady:
                pass
            else:
                data = unpack(archive, identity, ctx)
                output.mkdir()
                image = output / NAME
                image.write_bytes(data)
                with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
                    stream.write(f"THEIA_NATIVE_ACTOR_IMAGE={image}\n")
                print("Verified exact actor image:", hashlib.sha256(data).hexdigest(), flush=True)
                return
        time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
    raise ValueError("actor artifact wait exceeded CI budget")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stage", "receive"))
    parser.add_argument("--metadata", type=Path)
    args = parser.parse_args()
    root = Path.cwd()
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    ctx = context(os.environ, checkout)
    temp = Path(os.environ["RUNNER_TEMP"])
    if args.mode == "stage" and args.metadata:
        stage(args.metadata, root, temp / "theia-actor-stage", ctx)
    elif args.mode == "receive" and args.metadata is None:
        receive(temp / "theia-actor-received", ctx)
    else:
        parser.error("stage requires --metadata; receive does not")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError,
            zipfile.BadZipFile) as error:
        sys.exit(f"Actor artifact rejected: {error}")
