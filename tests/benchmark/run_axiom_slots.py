#!/usr/bin/env python3
"""Measure real own-TLS H2/H3 OPEN with pre-admitted slots off/on.

Run only on a disposable, isolated network. Apply and verify RTT/loss shaping
outside this script; labels are operator-supplied, not measured by the script.
The same native binary and target workload are used for both arms. No runtime
feature flag, acceptance gate, or automatic privileged network changes.
"""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import subprocess


def quantile(values, p):
    values = sorted(values)
    return values[max(0, math.ceil(len(values) * p) - 1)]


def parse_samples(output, samples):
    rows = []
    observed = set()
    for line in output.splitlines():
        if "AXIOM_SLOT_SAMPLE," not in line:
            continue
        _, h3, split, enabled, sample, hit, prepare, opened = (
            line[line.index("AXIOM_SLOT_SAMPLE,"):].split(",")
        )
        if any(value not in ("true", "false") for value in (h3, split, enabled, hit)):
            raise ValueError("invalid native boolean")
        sample, prepare, opened = map(int, (sample, prepare, opened))
        key = (h3, split, enabled, sample)
        if key in observed or prepare < 0 or opened <= 0 or (enabled == "false" and hit == "true"):
            raise ValueError("invalid or duplicate sample")
        observed.add(key)
        rows.append(dict(carrier="h3" if h3 == "true" else "h2",
                         stream_up=split == "true", slots=enabled == "true",
                         sample=sample, hit=hit == "true",
                         prepare_us=prepare, open_us=opened))
    expected = {(h3, split, enabled, sample)
                for h3 in ("true", "false") for split in ("true", "false")
                for enabled in ("true", "false") for sample in range(samples)}
    if observed != expected:
        raise ValueError("incomplete native matrix")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--rtt-ms", type=float, required=True)
    parser.add_argument("--loss-pct", type=float, required=True)
    parser.add_argument("--load", choices=("interactive", "bulk"), required=True)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if revision != args.revision:
        raise ValueError("wrong exact revision")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise ValueError("tracked working tree is not clean")
    if not 1 <= args.samples <= 100 or not 0 <= args.loss_pct <= 100 or not 0 <= args.rtt_ms <= 10000:
        raise ValueError("invalid workload")
    env = dict(os.environ, THEIA_AXIOM_SAMPLES=str(args.samples), THEIA_AXIOM_LOAD=args.load)
    output = subprocess.run(
        ["cargo", "test", "--locked", "-p", "theia", "--release", "--lib",
         "server::hardening_tests::axiom_native_slot_benchmark", "--",
         "--ignored", "--exact", "--nocapture"],
        env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=3600, check=True).stdout
    rows = parse_samples(output, args.samples)
    summary = []
    for carrier in ("h2", "h3"):
        for split in (False, True):
            for enabled in (False, True):
                group = [r for r in rows if (r["carrier"], r["stream_up"], r["slots"])
                         == (carrier, split, enabled)]
                summary.append(dict(carrier=carrier, stream_up=split, slots=enabled,
                                    count=len(group), hits=sum(r["hit"] for r in group),
                                    open_us={f"p{int(p*100)}": quantile([r["open_us"] for r in group], p)
                                             for p in (0.50, 0.95, 0.99)},
                                    prepare_us={f"p{int(p*100)}": quantile([r["prepare_us"] for r in group], p)
                                                for p in (0.50, 0.95, 0.99)}))
    result = dict(revision=revision, profile="release", platform=platform.platform(),
                  network_labels=dict(rtt_ms=args.rtt_ms, loss_pct=args.loss_pct, load=args.load),
                  network_labels_operator_supplied=True, diagnostic_only=True,
                  samples=rows, summary=summary)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
