#!/usr/bin/env python3
"""Read-only, bounded synchronization for early native and coverage consumers."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen
import zipfile

PLATFORMS = {"Linux": "ubuntu-latest", "Windows": "windows-latest"}
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_REPORT = 64 * 1024 * 1024
CI_BUDGET_SECONDS = 500


class NotReady(Exception):
    """Retryable visibility or transport failure; never an evidence mismatch."""


class AnonymousRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # The REST API supplies an expiring signed blob URL. Never send
        # the workflow token to that host (or any subsequent redirect).
        target = urlsplit(newurl)
        if target.scheme != "https" or not target.hostname or target.username or target.password:
            raise ValueError("unsafe artifact redirect")
        return Request(newurl, headers={"Accept": "application/octet-stream"}, method="GET")


def expected_artifacts(attempt, shards):
    if type(attempt) is not int or attempt < 1 or not 1 <= shards <= 32:
        raise ValueError("invalid coverage matrix identity")
    return {f"coverage-shard-a{attempt}-{platform}-{shard}"
            for platform in PLATFORMS for shard in range(1, shards + 1)}


def artifact_manifest(records, attempt, shards, run_id):
    expected = expected_artifacts(attempt, shards)
    prefix = f"coverage-shard-a{attempt}-"
    seen = {}
    ids = set()
    for artifact in records:
        name = artifact["name"]
        if not name.startswith(prefix):
            continue
        if (name not in expected or name in seen or artifact.get("expired") is not False
                or artifact.get("workflow_run", {}).get("id") != run_id
                or type(artifact.get("id")) is not int or artifact["id"] <= 0
                or artifact["id"] in ids
                or type(artifact.get("size_in_bytes")) is not int
                or not 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE
                or not isinstance(artifact.get("digest"), str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"])):
            raise ValueError("invalid or duplicate current-attempt coverage artifact")
        ids.add(artifact["id"])
        seen[name] = (artifact["id"], artifact["size_in_bytes"], artifact["digest"])
    return seen


def missing_artifacts(records, attempt, shards, run_id):
    return expected_artifacts(attempt, shards) - artifact_manifest(records, attempt, shards, run_id).keys()


def unpack_report(archive, identity):
    _, size, digest = identity
    if len(archive) != size or "sha256:" + hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("coverage artifact archive size/digest mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        entries = zipped.infolist()
        if len(entries) != 1:
            raise ValueError("coverage archive must contain exactly one report")
        entry = entries[0]
        if (entry.filename != "coverage.json" or entry.is_dir()
                or stat.S_ISLNK(entry.external_attr >> 16)
                or not 0 < entry.file_size <= MAX_REPORT):
            raise ValueError("invalid coverage report archive contents")
        with zipped.open(entry) as source:
            data = source.read(MAX_REPORT + 1)
        if len(data) != entry.file_size or len(data) > MAX_REPORT:
            raise ValueError("coverage report size mismatch")
        return data


def download_archive(repo, token, identity, deadline):
    artifact_id, size, _ = identity
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NotReady()
    url = f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip"
    request = Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    try:
        with build_opener(AnonymousRedirect()).open(request, timeout=min(5, remaining)) as response:
            archive = response.read(size + 1)
    except HTTPError as error:
        # REST listing can precede availability of the signed archive too.
        # Only transient statuses may retry; don't log signed blob URLs.
        if error.code in (404, 408, 409, 425, 429, 500, 502, 503, 504):
            raise NotReady() from None
        raise ValueError(f"coverage archive HTTP {error.code}") from None
    except (URLError, TimeoutError, ConnectionError):
        raise NotReady() from None
    return archive


def collect_available(records, attempt, shards, run_id, downloaded, output, fetch):
    manifest = artifact_manifest(records, attempt, shards, run_id)
    for name, identity in sorted(manifest.items()):
        if name in downloaded:
            if downloaded[name] != identity:
                raise ValueError("published coverage artifact identity changed")
            continue
        try:
            data = unpack_report(fetch(identity), identity)
        except NotReady:
            continue
        folder = output / name
        folder.mkdir()
        (folder / "coverage.json").write_bytes(data)
        downloaded[name] = identity
    # Require the final manifest to include all collected exact identities.
    return expected_artifacts(attempt, shards) - (manifest.keys() & downloaded.keys())


def failed_jobs(records, shards):
    required = {f"Coverage instrumented ({os_name}, shard {n}/{shards})"
                for os_name in PLATFORMS.values() for n in range(1, shards + 1)}
    seen = set()
    failed = []
    for job in records:
        name = job["name"]
        if name not in required:
            continue
        if name in seen:
            raise ValueError("duplicate current-attempt coverage job")
        seen.add(name)
        if job["status"] == "completed" and job["conclusion"] != "success":
            failed.append(name)
    return failed


def get_json(url, token, deadline=None):
    """Retry transient REST metadata failures, never invalid evidence.

    The initial run lookup has its own short bound; all subsequent lookups
    share the original absolute attempt deadline, including pagination.
    """
    if deadline is None:
        deadline = time.monotonic() + 10
    request = Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    for attempt in range(3):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("REST metadata request exceeded deadline")
        try:
            with urlopen(request, timeout=min(5, remaining)) as response:
                data = json.load(response)
            if time.monotonic() >= deadline:
                raise ValueError("REST metadata response exceeded deadline")
            return data
        except HTTPError as error:
            status = error.code
            error.close()
            if status not in (408, 500, 502, 503, 504):
                raise ValueError(f"REST metadata HTTP {status}") from None
            reason = f"HTTP {status}"
        except (URLError, TimeoutError, ConnectionError):
            reason = "transport failure"
        remaining = deadline - time.monotonic()
        if attempt == 2 or remaining <= 0:
            raise ValueError(f"REST metadata unavailable: {reason}") from None
        print(f"Retrying transient REST metadata failure ({reason})", flush=True)
        time.sleep(min(2 ** attempt, remaining))
    raise AssertionError("unreachable metadata retry state")


def list_artifacts(base, token, deadline):
    # A full retry has new artifact names. Older attempts can make the
    # manifest larger than one page; do not silently miss those pages.
    result = []
    for page in range(1, 21):
        data = get_json(f"{base}/artifacts?per_page=100&page={page}", token, deadline)
        records = data["artifacts"]
        if not isinstance(records, list) or len(records) > 100:
            raise ValueError("invalid artifact manifest")
        result.extend(records)
        if len(records) < 100:
            return result
    raise ValueError("artifact manifest exceeds bounded pagination")


def run_deadline():
    repo = os.environ["GITHUB_REPOSITORY"]
    run_id = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    token = os.environ["GH_TOKEN"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or run_id < 1 or not token:
        raise ValueError("invalid workflow identity")
    if attempt < 1:
        raise ValueError("invalid run attempt")
    base = f"https://api.github.com/repos/{repo}/actions/runs/{run_id}"
    run = get_json(f"{base}/attempts/{attempt}", token)
    if run["id"] != run_id or run["run_attempt"] != attempt:
        raise ValueError("artifact wait provenance mismatch")
    start = run["created_at"] if attempt == 1 else run["run_started_at"]
    elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(start.replace("Z", "+00:00"))).total_seconds()
    if not 0 <= elapsed < CI_BUDGET_SECONDS:
        raise ValueError(f"artifact wait outside {CI_BUDGET_SECONDS}s budget")
    return repo, run_id, attempt, token, base, time.monotonic() + CI_BUDGET_SECONDS - elapsed


def native_artifacts(records, attempt, mode, run_id):
    suffixes = {
        "clippy": ("access-key-windows-boringssl",),
        "cross-host": ("access-key-linux-server", "access-key-windows-compiled"),
        "actor": ("windows-unit-actor",),
    }
    if type(attempt) is not int or attempt < 1 or mode not in suffixes:
        raise ValueError("invalid native artifact matrix")
    expected = {f"{prefix}-a{attempt}" for prefix in suffixes[mode]}
    seen = {}
    ids = set()
    for artifact in records:
        name = artifact["name"]
        if name not in expected:
            continue
        identity = artifact.get("id")
        if (name in seen or artifact.get("expired") is not False
                or artifact.get("workflow_run", {}).get("id") != run_id
                or type(identity) is not int or identity <= 0 or identity in ids
                or type(artifact.get("size_in_bytes")) is not int
                or not 0 < artifact["size_in_bytes"] <= 512 * 1024 * 1024
                or not isinstance(artifact.get("digest"), str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"])):
            raise ValueError("invalid or duplicate current-attempt native artifact")
        seen[name] = identity
        ids.add(identity)
    return expected - seen.keys()


def failed_native_jobs(records, mode):
    required = ({"windows-smoke (shard 1/2)"} if mode == "actor"
                else {"Access-key native build (windows-latest)"})
    if mode == "cross-host":
        required.add("Access-key native build (ubuntu-24.04)")
    seen = set()
    failed = []
    for job in records:
        name = job["name"]
        if name not in required:
            continue
        if name in seen:
            raise ValueError("duplicate current-attempt native producer")
        seen.add(name)
        if job["status"] == "completed" and job["conclusion"] != "success":
            failed.append(name)
    return failed


def wait_native(mode):
    _, run_id, attempt, token, base, deadline = run_deadline()
    previous = None
    while (remaining := deadline - time.monotonic()) > 0:
        missing = native_artifacts(list_artifacts(base, token, deadline), attempt, mode, run_id)
        jobs = get_json(f"{base}/attempts/{attempt}/jobs?per_page=100", token, deadline)
        if jobs["total_count"] != len(jobs["jobs"]):
            raise ValueError("incomplete current-attempt jobs manifest")
        failed = failed_native_jobs(jobs["jobs"], mode)
        if failed:
            raise ValueError("native producer failed: " + ", ".join(sorted(failed)))
        if not missing:
            print("Exact current-attempt native artifacts available", flush=True)
            return
        if missing != previous:
            print("Waiting for " + ", ".join(sorted(missing)), flush=True)
            previous = missing
        time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
    raise ValueError(f"missing current-attempt native artifacts within {CI_BUDGET_SECONDS}s")


def wait(shards, output):
    repo, run_id, attempt, token, base, deadline = run_deadline()
    expected_artifacts(attempt, shards)
    output.mkdir()
    downloaded = {}
    next_jobs = 0.0
    previous_missing = None
    while (remaining := deadline - time.monotonic()) > 0:
        missing = collect_available(list_artifacts(base, token, deadline), attempt, shards, run_id,
                                    downloaded, output,
                                    lambda identity: download_archive(repo, token, identity, deadline))
        if not missing:
            print("All current-attempt coverage artifacts downloaded and verified", flush=True)
            return
        if missing != previous_missing:
            print(f"Waiting for {len(missing)} coverage artifacts", flush=True)
            previous_missing = missing
        now = time.monotonic()
        if now >= next_jobs:
            jobs = get_json(f"{base}/attempts/{attempt}/jobs?per_page=100", token, deadline)
            if jobs["total_count"] != len(jobs["jobs"]):
                raise ValueError("incomplete current-attempt jobs manifest")
            failed = failed_jobs(jobs["jobs"], shards)
            if failed:
                raise ValueError("native coverage failed: " + ", ".join(sorted(failed)))
            next_jobs = now + 10
        # Avoid constant early polling while still waking promptly for the
        # last artifact. The final gate checks every native job's conclusion.
        delay = 1.0 if len(missing) <= 2 or remaining < 15 else 5.0
        time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
    raise ValueError(f"missing current-attempt coverage artifacts within {CI_BUDGET_SECONDS}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--shards", type=int)
    mode.add_argument("--native", choices=("clippy", "cross-host"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if (args.shards is None) != (args.output is None):
        parser.error("--shards and --output must be supplied together")
    try:
        if args.native:
            wait_native(args.native)
        else:
            wait(args.shards, args.output)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as error:
        sys.exit(f"Coverage wait rejected: {error}")
