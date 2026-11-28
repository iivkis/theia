#!/usr/bin/env python3
"""Read-only, bounded synchronization for early coverage-gate preparation."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
import sys
import time
from urllib.request import Request, urlopen

PLATFORMS = {"Linux": "ubuntu-latest", "Windows": "windows-latest"}


def expected_artifacts(attempt, shards):
    if type(attempt) is not int or attempt < 1 or not 1 <= shards <= 32:
        raise ValueError("invalid coverage matrix identity")
    return {f"coverage-shard-a{attempt}-{platform}-{shard}"
            for platform in PLATFORMS for shard in range(1, shards + 1)}


def missing_artifacts(records, attempt, shards, run_id):
    expected = expected_artifacts(attempt, shards)
    prefix = f"coverage-shard-a{attempt}-"
    seen = set()
    for artifact in records:
        name = artifact["name"]
        if not name.startswith(prefix):
            continue
        if (name not in expected or name in seen or artifact.get("expired") is not False
                or artifact.get("workflow_run", {}).get("id") != run_id
                or type(artifact.get("id")) is not int or artifact["id"] <= 0):
            raise ValueError("invalid or duplicate current-attempt coverage artifact")
        seen.add(name)
    return expected - seen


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


def get_json(url, token):
    request = Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urlopen(request, timeout=5) as response:
        return json.load(response)


def list_artifacts(base, token):
    # A full retry has new artifact names. Older attempts can make the
    # manifest larger than one page; do not silently miss those pages.
    result = []
    for page in range(1, 21):
        data = get_json(f"{base}/artifacts?per_page=100&page={page}", token)
        records = data["artifacts"]
        if not isinstance(records, list) or len(records) > 100:
            raise ValueError("invalid artifact manifest")
        result.extend(records)
        if len(records) < 100:
            return result
    raise ValueError("artifact manifest exceeds bounded pagination")


def wait(shards):
    repo = os.environ["GITHUB_REPOSITORY"]
    run_id = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    token = os.environ["GH_TOKEN"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or run_id < 1 or not token:
        raise ValueError("invalid workflow identity")
    expected_artifacts(attempt, shards)
    base = f"https://api.github.com/repos/{repo}/actions/runs/{run_id}"
    run = get_json(f"{base}/attempts/{attempt}", token)
    if run["id"] != run_id or run["run_attempt"] != attempt:
        raise ValueError("coverage wait provenance mismatch")
    start = run["created_at"] if attempt == 1 else run["run_started_at"]
    elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(start.replace("Z", "+00:00"))).total_seconds()
    if not 0 <= elapsed < 300:
        raise ValueError("coverage wait outside 300s budget")
    deadline = time.monotonic() + 300 - elapsed
    next_jobs = 0.0
    previous_missing = None
    while (remaining := deadline - time.monotonic()) > 0:
        missing = missing_artifacts(list_artifacts(base, token), attempt, shards, run_id)
        if not missing:
            print("All current-attempt coverage artifacts published", flush=True)
            return
        if missing != previous_missing:
            print(f"Waiting for {len(missing)} coverage artifacts", flush=True)
            previous_missing = missing
        now = time.monotonic()
        if now >= next_jobs:
            jobs = get_json(f"{base}/attempts/{attempt}/jobs?per_page=100", token)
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
    raise ValueError("missing current-attempt coverage artifacts within 300s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shards", type=int, required=True)
    try:
        wait(parser.parse_args().shards)
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Coverage wait rejected: {error}")
