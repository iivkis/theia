#!/usr/bin/env python3
"""Measure real own-TLS H2/H3 OPEN with pre-admitted slots off/on.

Run only on a disposable, isolated network. Apply and verify RTT/loss shaping
outside this script; labels are operator-supplied, not measured by the script.
Both arms use fresh carrier generations, identical preset arrival gaps,
and the same native binary. The isolated runner can shape only 127.0.0.2
(carrier), keeping 127.0.0.1 (upstream target) unshaped. No runtime flag or gate.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess


def quantile(values, p):
    values = sorted(values)
    return values[max(0, math.ceil(len(values) * p) - 1)]


GAPS_MS = (20, 100, 500, 1500, 2500)

def parse_samples(output, samples, bulk):
    rows = []
    observed = set()
    loads = {}
    arms = {(h3, split, enabled) for h3 in ("true", "false")
            for split in ("true", "false") for enabled in ("true", "false")}
    for line in output.splitlines():
        if "AXIOM_SLOT_LOAD," in line:
            _, h3, split, enabled, is_bulk, size, elapsed = (
                line[line.index("AXIOM_SLOT_LOAD,"):].split(","))
            key = (h3, split, enabled)
            size, elapsed = map(int, (size, elapsed))
            if (key not in arms or key in loads or is_bulk != str(bulk).lower()
                    or size < 0 or elapsed <= 0 or (not bulk and size != 0)
                    or (bulk and (size == 0 or size % 65536))):
                raise ValueError("invalid or duplicate load evidence")
            loads[key] = dict(verified_duplex_bytes=size, elapsed_us=elapsed,
                              duplex_mbps=8 * size / elapsed)
            continue
        if "AXIOM_SLOT_SAMPLE," not in line:
            continue
        _, h3, split, enabled, sample, hit, ready, gap, wait, opened = (
            line[line.index("AXIOM_SLOT_SAMPLE,"):].split(","))
        if any(value not in ("true", "false") for value in (h3, split, enabled, hit, ready)):
            raise ValueError("invalid native boolean")
        sample, gap, wait, opened = map(int, (sample, gap, wait, opened))
        key = (h3, split, enabled, sample)
        if (key in observed or not 0 <= sample < samples or gap != GAPS_MS[sample % len(GAPS_MS)]
                or wait < gap * 1000 or opened <= 0
                or (enabled == "false" and (hit == "true" or ready == "true"))):
            raise ValueError("invalid or duplicate sample")
        observed.add(key)
        rows.append(dict(carrier="h3" if h3 == "true" else "h2",
                         stream_up=split == "true", slots=enabled == "true",
                         sample=sample, hit=hit == "true", ready_at_arrival=ready == "true",
                         gap_ms=gap, wait_us=wait, open_us=opened))
    expected = {(h3, split, enabled, sample)
                for h3 in ("true", "false") for split in ("true", "false")
                for enabled in ("true", "false") for sample in range(samples)}
    if observed != expected or loads.keys() != arms:
        raise ValueError("incomplete native matrix")
    return rows, loads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--rtt-ms", type=float, required=True)
    parser.add_argument("--loss-pct", type=float, required=True)
    parser.add_argument("--load", choices=("interactive", "bulk"), required=True)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--binary", type=Path, help="Operator-supplied prebuilt release lib test; provenance is not inferred")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if revision != args.revision:
        raise ValueError("wrong exact revision")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], text=True).strip():
        raise ValueError("tracked working tree is not clean")
    if not 1 <= args.samples <= 100 or not 0 <= args.loss_pct <= 100 or not 0 <= args.rtt_ms <= 10000:
        raise ValueError("invalid workload")
    env = dict(os.environ, THEIA_AXIOM_SAMPLES=str(args.samples), THEIA_AXIOM_LOAD=args.load)
    test = "server::hardening_tests::axiom_native_slot_benchmark"
    command = ([str(args.binary.resolve(strict=True)), test, "--ignored", "--exact", "--nocapture"]
               if args.binary else ["cargo", "test", "--locked", "-p", "theia", "--release",
                                    "--lib", test, "--", "--ignored", "--exact", "--nocapture"])
    completed = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=3600)
    # Keep errors and partial evidence; they must not disappear from summaries.
    args.output.with_suffix(".log").write_text(completed.stdout, encoding="utf-8")
    completed.check_returncode()
    output = completed.stdout
    rows, loads = parse_samples(output, args.samples, args.load == "bulk")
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
                                    ready_at_arrival=sum(r["ready_at_arrival"] for r in group),
                                    load=loads[(str(carrier == "h3").lower(),
                                                str(split).lower(), str(enabled).lower())],
                                    wait_us={f"p{int(p*100)}": quantile([r["wait_us"] for r in group], p)
                                             for p in (0.50, 0.95, 0.99)}))
    result = dict(revision=revision, profile="release", platform=platform.platform(),
                  binary_sha256=(hashlib.sha256(args.binary.read_bytes()).hexdigest()
                                 if args.binary else None),
                  binary_operator_supplied=bool(args.binary),
                  arrival_gaps_ms=GAPS_MS,
                  network_labels=dict(rtt_ms=args.rtt_ms, loss_pct=args.loss_pct, load=args.load),
                  network_labels_operator_supplied=True, diagnostic_only=True,
                  samples=rows, summary=summary)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
