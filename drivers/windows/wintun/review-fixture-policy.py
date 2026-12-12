#!/usr/bin/env python3
"""Read the actual Theia policy-review digest in the disposable Windows guest.

Never pass --confirm, publish a policy, change trust, install or start an owner.
The output is review evidence, not consent or native application evidence.
"""
import argparse
import hashlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def review(args):
    if sys.platform != "win32":
        raise RuntimeError("actual Windows client preview required")
    if (args.image.name.lower() != "theia-client.exe" or not args.image.is_absolute()
            or not args.config.is_absolute() or not re.fullmatch(r"[0-9a-f]{64}", args.sha256)
            or not re.fullmatch(r"[0-9a-f]{64}", args.candidate_sha256)
            or digest(args.image) != args.sha256):
        raise ValueError("exact client image and absolute candidate required")
    if args.config.stat().st_size > 1024 * 1024:
        raise ValueError("oversized candidate")
    data = args.config.read_bytes()
    if hashlib.sha256(data).hexdigest() != args.candidate_sha256:
        raise ValueError("candidate digest mismatch")
    document = tomllib.loads(data.decode("utf-8"))
    settings = document["anti_dpi"]
    if (len(settings["rules"]) != 1
            or settings["rules"][0]["domains"] != ["full:" + args.name]
            or not re.fullmatch(r"(?:[a-z0-9-]+\.)+fixture\.example\.org", args.name)
            or settings.get("geodata") or settings["rules"][0].get("ips")
            or settings["rules"][0].get("applications")):
        raise ValueError("expected exact single-target fixture policy")
    result = subprocess.run([str(args.image), "anti-dpi", args.verb, "--config", str(args.config)],
                            capture_output=True, text=True, timeout=75, check=True)
    matches = re.findall(r"^Confirm policy SHA256=([0-9a-f]{64})\r?$", result.stdout, re.MULTILINE)
    if (len(matches) != 1 or args.config.read_bytes() != data or digest(args.image) != args.sha256):
        raise ValueError("missing exact preview or image/candidate changed")
    return matches[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--verb", choices=("connect", "enroll", "apply"), required=True)
    args = parser.parse_args()
    print(review(args))


if __name__ == "__main__":
    main()
