#!/usr/bin/env python3
"""Same-run, same-attempt native client handoff; never an executable cache."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import time
from urllib.error import HTTPError, URLError
import zipfile

spec = importlib.util.spec_from_file_location(
    "ci_wait_coverage", Path(__file__).with_name("ci-wait-coverage.py"))
rest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rest)

MAX_BINARY = 64 * 1024 * 1024
MAX_ARCHIVE = MAX_BINARY + 1024 * 1024
PRODUCER = "TUN exact Windows client build"


def identity():
    sha = os.environ["GITHUB_SHA"]
    run = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if (not re.fullmatch(r"[a-f0-9]{40}", sha) or run < 1 or attempt < 1
            or os.environ["GITHUB_REF"] != "refs/heads/main"):
        raise ValueError("invalid native client provenance")
    return sha, run, attempt


def manifest(data, context):
    sha, run, attempt = context
    if not 0 < len(data) <= MAX_BINARY or data[:2] != b"MZ":
        raise ValueError("invalid native client image")
    return {"schema": 1, "tested_sha": sha, "run_id": run, "attempt": attempt,
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def prepare(binary, output, context):
    if binary.is_symlink() or not binary.is_file() or binary.stat().st_size > MAX_BINARY:
        raise ValueError("invalid native client source")
    data = binary.read_bytes()
    record = manifest(data, context)
    output.mkdir()
    (output / "theia-client.exe").write_bytes(data)
    (output / "manifest.json").write_text(json.dumps(record), encoding="utf-8")
    print("Exact native client prepared:", record["sha256"], flush=True)


def select_artifact(records, context):
    sha, run, attempt = context
    matches = [a for a in records if a["name"] == f"tun-native-client-a{attempt}"]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("duplicate exact native client artifact")
    a = matches[0]
    source = a.get("workflow_run") or {}
    if (a.get("expired") is not False or source.get("id") != run
            or source.get("head_sha") != sha
            or type(a.get("id")) is not int or a["id"] < 1
            or type(a.get("size_in_bytes")) is not int
            or not 0 < a["size_in_bytes"] <= MAX_ARCHIVE
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", a.get("digest") or "")):
        raise ValueError("invalid exact native client artifact metadata")
    return a["id"], a["size_in_bytes"], a["digest"]


def producer_ready(records):
    matches = [j for j in records if j["name"] == PRODUCER]
    if len(matches) > 1:
        raise ValueError("duplicate native client producer")
    if not matches or matches[0]["status"] != "completed":
        return False
    if matches[0]["conclusion"] != "success":
        raise ValueError("native client producer failed")
    return True


def unpack(archive, artifact, context):
    _, size, digest = artifact
    if len(archive) != size or "sha256:" + hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("native client archive size/digest mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        entries = zipped.infolist()
        limits = {"theia-client.exe": MAX_BINARY, "manifest.json": 4096}
        if len(entries) != 2 or {e.filename for e in entries} != set(limits):
            raise ValueError("unexpected native client archive inventory")
        for entry in entries:
            if (entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16)
                    or not 0 < entry.file_size <= limits[entry.filename]):
                raise ValueError("invalid native client archive entry")
        record = json.loads(zipped.read("manifest.json"))
        data = zipped.read("theia-client.exe")
    if record != manifest(data, context):
        raise ValueError("native client image/provenance mismatch")
    return data


def receive(output, context):
    sha, run, attempt = context
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ["GH_TOKEN"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or not token:
        raise ValueError("invalid repository identity")
    if output.exists():
        raise ValueError("native client destination must be new")
    base = f"https://api.github.com/repos/{repo}/actions/runs/{run}"
    deadline = time.monotonic() + 900
    print("Waiting for exact current-attempt native client producer", flush=True)
    while time.monotonic() < deadline:
        try:
            actual = rest.get_json(f"{base}/attempts/{attempt}", token)
            if (actual["id"] != run or actual["run_attempt"] != attempt
                    or actual["head_sha"] != sha or actual["head_branch"] != "main"):
                raise ValueError("native client workflow provenance mismatch")
            jobs = rest.get_json(f"{base}/attempts/{attempt}/jobs?per_page=100", token)
            if jobs["total_count"] != len(jobs["jobs"]):
                raise ValueError("incomplete native producer inventory")
            if producer_ready(jobs["jobs"]):
                artifact = select_artifact(rest.list_artifacts(base, token), context)
                if artifact:
                    archive = rest.download_archive(repo, token, artifact, deadline)
                    data = unpack(archive, artifact, context)
                    output.mkdir()
                    (output / "theia-client.exe").write_bytes(data)
                    print("Verified exact native client:", hashlib.sha256(data).hexdigest(), flush=True)
                    return
        except HTTPError as error:
            if error.code not in (404, 408, 409, 425, 429, 500, 502, 503, 504):
                raise ValueError(f"native client API HTTP {error.code}") from None
        except (rest.NotReady, URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    raise ValueError("native client producer/artifact wait exceeded 900s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "receive"))
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.mode == "prepare":
            if args.binary is None:
                raise ValueError("missing source binary")
            prepare(args.binary, args.output, identity())
        else:
            if args.binary is not None:
                raise ValueError("unexpected source binary")
            receive(args.output, identity())
    except (ValueError, KeyError, OSError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Native client handoff rejected: {type(error).__name__}: {error}") from None


if __name__ == "__main__":
    main()
