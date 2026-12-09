#!/usr/bin/env python3
"""Opt-in native Axiom measurement; Linux, Rust, sudo/unshare, iproute2, ping, OpenSSL.

One isolated network namespace per arm. No host qdisc changes, no runtime
feature flags or MVP gates. Recovery compares the same candidate SHA with
only the two threshold accessors frozen; it does not isolate R1/R2.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time

from run_axiom_slots import parse_samples, quantile

LOSS_SOURCE = Path("crates/theia/src/quic_core/loss.rs")
CAUSAL_TEST = "server::hardening_tests::axiom_native_slot_benchmark"
RECOVERY_TEST = "native_quic_two_host_release"
GAP_VALUES = (20, 100, 200)
PATCHES = (
    ("PACKET_THRESHOLD + self.packet_extra",
     "PACKET_THRESHOLD + self.packet_extra.min(0)"),
    ("base.saturating_add(self.time_extra.min(base / 4))",
     "base.saturating_add(self.time_extra.min(Duration::ZERO))"),
)


def command(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exact_checkout(root, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("expected exact SHA")
    if command("git", "rev-parse", "HEAD", cwd=root) != revision:
        raise ValueError("wrong checkout SHA")
    if command("git", "status", "--porcelain", "--untracked-files=no", cwd=root):
        raise ValueError("tracked checkout is dirty")


def frozen_threshold_source(source):
    for old, new in PATCHES:
        if source.count(old) != 1:
            raise ValueError("threshold patch anchor drift")
        source = source.replace(old, new)
    return source


def build(root, kind):
    target = "theia" if kind == "causal" else "native_quic_network"
    selector = ["--lib"] if kind == "causal" else ["--test", target]
    output = subprocess.check_output(
        ["cargo", "test", "--locked", "-p", "theia", "--release", "--no-run",
         "--message-format=json", *selector], cwd=root, text=True)
    executables = []
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (event.get("reason") == "compiler-artifact" and event.get("executable")
                and event["target"]["name"] == target and event["profile"]["test"]):
            executables.append(Path(event["executable"]).resolve(strict=True))
    if len(set(executables)) != 1 or not executables:
        raise ValueError("expected one exact native release test executable")
    return executables[0]


def verify_isolation(host_ns, current_ns, interfaces):
    if (not re.fullmatch(r"net:\[\d+\]", host_ns) or host_ns == current_ns
            or {entry["ifname"] for entry in interfaces} != {"lo"}):
        raise ValueError("refusing to shape a non-disposable namespace")


def topology(payload):
    host_ns = payload["host_ns"]
    interfaces = json.loads(command("ip", "-j", "link", "show"))
    verify_isolation(host_ns, os.readlink("/proc/self/ns/net"), interfaces)
    command("ip", "link", "set", "lo", "up")
    if payload["kind"] == "causal":
        source, peer = "127.0.0.1", "127.0.0.2"
    else:
        source, peer = "192.0.2.1", "192.0.2.2"
        for addr in (source, peer):
            command("ip", "addr", "add", addr + "/32", "dev", "lo")
    # Default every priority to the unshaped band. Only packets to/from
    # the peer enter netem, so Causal's .1 -> .1 target dial is unshaped.
    command("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:",
            "prio", "bands", "3", "priomap", *(["0"] * 16))
    delay = payload["rtt_ms"] / 2
    jitter = payload["jitter_ms"]
    args = ["tc", "qdisc", "add", "dev", "lo", "parent", "1:3",
            "handle", "30:", "netem", "limit", "10000", "delay", f"{delay:g}ms"]
    if jitter:
        args += [f"{jitter:g}ms", "distribution", "normal"]
    args += ["loss", "random", f"{payload['loss_pct']}%"]
    command(*args)
    for priority, field in ((1, "src"), (2, "dst")):
        command("tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:",
                "prio", str(priority), "u32", "match", "ip", field, peer + "/32",
                "flowid", "1:3")
    return source, peer, args


def qdisc():
    rows = json.loads(command("tc", "-s", "-j", "qdisc", "show", "dev", "lo"))
    netem = [row for row in rows if row.get("kind") == "netem" and row.get("handle") == "30:"]
    if len(netem) != 1:
        raise ValueError("netem evidence missing")
    return rows


def ping_evidence(text):
    counts = re.search(r"(\d+) packets transmitted, (\d+) received", text)
    rtt = re.search(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)\s*ms", text)
    if not counts or not rtt or int(counts[1]) != 100 or not 1 <= int(counts[2]) <= 100:
        raise ValueError("independent RTT probe failed")
    values = list(map(float, rtt.groups()))
    if not 0 < values[0] <= values[1] <= values[2] or values[3] < 0:
        raise ValueError("invalid RTT observation")
    return dict(sent=100, received=int(counts[2]), roundtrip_loss_pct=100-int(counts[2]),
                rtt_min_ms=values[0], rtt_mean_ms=values[1], rtt_max_ms=values[2],
                rtt_mdev_ms=values[3], raw=text)


def checked_log(binary, test, env, identity):
    completed = subprocess.run(
        [str(binary), test, "--ignored", "--exact", "--nocapture"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=3600, **identity)
    return completed.returncode, completed.stdout


def recovery_pair(binary, payload, source, peer, identity):
    env = dict(os.environ, THEIA_BENCH_BACKEND="native-v1",
               THEIA_BENCH_SAMPLES=str(payload["samples"]),
               THEIA_BENCH_BYTES=str(payload["size"]),
               THEIA_BENCH_NAME="benchmark.invalid", THEIA_BENCH_CA=payload["cert"],
               THEIA_BENCH_CERT=payload["cert"], THEIA_BENCH_KEY=payload["key"])
    args = [str(binary), RECOVERY_TEST, "--ignored", "--exact", "--nocapture"]
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as log:
        server = subprocess.Popen(
            args, env=dict(env, THEIA_BENCH_ROLE="server", THEIA_BENCH_BIND=peer + ":34371",
                           THEIA_BENCH_PEER=source + ":0"),
            stdout=log, stderr=subprocess.STDOUT, text=True, **identity)
        client_status, client_log, server_status = -1, "", -1
        try:
            deadline = time.monotonic() + 30
            # pread does not move the file offset shared with the writer.
            while time.monotonic() < deadline:
                if b"BENCH_READY" in os.pread(log.fileno(), 65536, 0):
                    break
                if server.poll() is not None:
                    raise RuntimeError("native server exited before readiness")
                time.sleep(0.05)
            else:
                raise RuntimeError("native server readiness timeout")
            client_status, client_log = checked_log(
                binary, RECOVERY_TEST,
                dict(env, THEIA_BENCH_ROLE="client", THEIA_BENCH_BIND=source + ":0",
                     THEIA_BENCH_PEER=peer + ":34371"), identity)
            if client_status == 0:
                server_status = server.wait(timeout=30)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
            log.seek(0)
            server_log = log.read()
        return dict(client_status=client_status, server_status=server_status,
                    client_log=client_log, server_log=server_log)


def inner(payload):
    # This process is privileged only to configure an empty namespace.
    # Actual native binaries run with the invoking non-root UID/GID.
    if os.geteuid() != 0 or payload["uid"] <= 0 or payload["gid"] < 0:
        raise ValueError("namespace setup requires sudo and a non-root invoker")
    source, peer, applied = topology(payload)
    ping = subprocess.run(["ping", "-n", "-q", "-I", source, "-c", "100", "-i", "0.02",
                           "-W", "2", peer], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=60)
    probe = ping_evidence(ping.stdout)
    # A missing shaper must not be reported as a successful shaped run.
    if probe["rtt_mean_ms"] < payload["rtt_ms"] * 0.75:
        raise ValueError("measured mean RTT inconsistent with configured delay")
    before = qdisc()
    usage_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    binary = Path(payload["binary"])
    identity = dict(user=payload["uid"], group=payload["gid"], extra_groups=[])
    if payload["kind"] == "causal":
        status, log = checked_log(
            binary, CAUSAL_TEST,
            dict(os.environ, THEIA_AXIOM_SAMPLES=str(payload["samples"]),
                 THEIA_AXIOM_LOAD=payload["load"]), identity)
        result = dict(status=status, log=log)
    else:
        result = recovery_pair(binary, payload, source, peer, identity)
    usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return dict(result, probe=probe, qdisc_before=before, qdisc_after=qdisc(),
                applied=applied, kernel=platform.release(),
                native_child_cpu_s=(usage_after.ru_utime+usage_after.ru_stime
                                    -usage_before.ru_utime-usage_before.ru_stime))


def run_isolated(payload, out):
    call = ["sudo", "-n", "unshare", "--net", "--", sys.executable,
            str(Path(__file__).resolve()), "--inside"]
    proc = subprocess.run(call, input=json.dumps(payload), text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=3900)
    out.write_text(proc.stdout, encoding="utf-8")
    out.with_suffix(".stderr").write_text(proc.stderr, encoding="utf-8")
    proc.check_returncode()
    return json.loads(proc.stdout)


def recovery_samples(text, count, size):
    rows = []
    for line in text.splitlines():
        if "BENCH_SAMPLE," not in line:
            continue
        _, backend, sample, sent, handshake, opened, relay, start, end = (
            line[line.index("BENCH_SAMPLE,"):].split(","))
        sample, sent, handshake, opened, relay, start, end = map(
            int, (sample, sent, handshake, opened, relay, start, end))
        if (backend != "native-v1" or sent != size or min(handshake, opened, relay) <= 0
                or end <= start):
            raise ValueError("invalid recovery measurement")
        rows.append(dict(sample=sample, handshake_us=handshake, open_us=opened,
                         relay_us=relay, duplex_mbps=16*size/relay))
    if len(rows) != count or {row["sample"] for row in rows} != set(range(count)):
        raise ValueError("incomplete or duplicate recovery samples")
    return rows


def summarize(rows, fields):
    return {field: {f"p{int(p*100)}": quantile([r[field] for r in rows], p)
                    for p in (0.50, 0.95, 0.99)} for field in fields}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--kind", choices=("causal", "recovery"), required=True)
    parser.add_argument("--rtt-ms", type=int, choices=GAP_VALUES, required=True)
    parser.add_argument("--loss-pct", type=int, choices=(0, 1, 3), required=True)
    parser.add_argument("--jitter-ms", type=float, default=0.0)
    parser.add_argument("--load", choices=("interactive", "bulk"), required=True)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if (platform.system() != "Linux" or os.getuid() == 0 or not 1 <= args.samples <= 100
            or not 0 <= args.jitter_ms <= args.rtt_ms/4):
        raise ValueError("invalid bounded isolated Linux workload (run as non-root with sudo)")
    root = Path(command("git", "rev-parse", "--show-toplevel")).resolve()
    exact_checkout(root, args.revision)
    # Fail before an expensive build if the isolated network is unavailable.
    subprocess.run(["sudo", "-n", "unshare", "--net", "--", "true"], check=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    payload = dict(kind=args.kind, revision=args.revision, uid=os.getuid(), gid=os.getgid(),
                   host_ns=os.readlink("/proc/self/ns/net"), rtt_ms=args.rtt_ms,
                   loss_pct=args.loss_pct, jitter_ms=args.jitter_ms, load=args.load,
                   samples=args.samples)
    candidate = build(root, args.kind)
    exact_checkout(root, args.revision)
    if args.kind == "causal":
        evidence = run_isolated(dict(payload, binary=str(candidate)), out / "causal-raw.json")
        if evidence["status"] != 0:
            raise RuntimeError("Causal native benchmark failed; raw evidence retained")
        rows, loads = parse_samples(evidence["log"], args.samples, args.load == "bulk")
        groups = []
        for (h3, split, enabled), load in sorted(loads.items()):
            group = [r for r in rows if (r["carrier"] == "h3", r["stream_up"], r["slots"])
                     == tuple(v == "true" for v in (h3, split, enabled))]
            groups.append(dict(carrier="h3" if h3 == "true" else "h2",
                               stream_up=split == "true", slots=enabled == "true",
                               hits=sum(r["hit"] for r in group),
                               ready=sum(r["ready_at_arrival"] for r in group), load=load,
                               count=len(group), metrics=summarize(group, ("open_us", "wait_us"))))
        result = dict(binary_sha256=digest(candidate), groups=groups, samples=rows)
    else:
        # Temporary detached worktree, never a production branch or runtime
        # switch. Hold all other source, flags and dependencies constant.
        with tempfile.TemporaryDirectory(prefix="axiom-fixed-") as directory:
            tmp = Path(directory)
            fixed = tmp / "fixed"
            command("git", "worktree", "add", "--detach", str(fixed), args.revision, cwd=root)
            try:
                exact_checkout(fixed, args.revision)
                loss = fixed / LOSS_SOURCE
                loss.write_text(frozen_threshold_source(loss.read_text(encoding="utf-8")),
                                encoding="utf-8")
                if command("git", "diff", "--name-only", cwd=fixed) != str(LOSS_SOURCE):
                    raise ValueError("unexpected fixed-arm modification")
                patch = subprocess.check_output(["git", "diff", "--", str(LOSS_SOURCE)], cwd=fixed)
                (out / "fixed-threshold.patch").write_bytes(patch)
                fixed_binary = build(fixed, "recovery")
                if subprocess.check_output(["git", "diff", "--", str(LOSS_SOURCE)], cwd=fixed) != patch:
                    raise ValueError("fixed-arm patch changed during compilation")
                cert, key = tmp / "cert.pem", tmp / "key.pem"
                subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                                "-subj", "/CN=benchmark.invalid", "-addext",
                                "subjectAltName=DNS:benchmark.invalid", "-keyout", str(key),
                                "-out", str(cert)], check=True)
                payload.update(cert=str(cert), key=str(key),
                               size=1024 if args.load == "interactive" else 1024*1024)
                result = dict(patch_sha256=hashlib.sha256(patch).hexdigest(), arms={})
                # Alternate execution order between cells, not by result.
                arms = [("fixed", fixed_binary), ("adaptive", candidate)]
                if (args.rtt_ms//20 + args.loss_pct + (args.load == "bulk")) % 2:
                    arms.reverse()
                for name, binary in arms:
                    evidence = run_isolated(dict(payload, binary=str(binary)),
                                            out / (name+"-raw.json"))
                    if (evidence["client_status"] != 0 or evidence["server_status"] != 0
                            or f"BENCH_COMPLETE,{args.samples}" not in evidence["server_log"]):
                        raise RuntimeError("Recovery native arm failed; raw evidence retained")
                    rows = recovery_samples(evidence["client_log"], args.samples, payload["size"])
                    result["arms"][name] = dict(binary_sha256=digest(binary), samples=rows,
                        metrics=summarize(rows, ("handshake_us", "open_us", "relay_us", "duplex_mbps")),
                        cpu_s=evidence["native_child_cpu_s"])
            finally:
                command("git", "worktree", "remove", "--force", str(fixed), cwd=root)
    result.update(revision=args.revision, kind=args.kind, profile="release",
                  rtt_ms=args.rtt_ms, packet_loss_pct=args.loss_pct,
                  jitter_ms=args.jitter_ms, load=args.load, samples_per_arm=args.samples,
                  diagnostic_only=True, isolated_namespace=True,
                  recovery_retransmissions_measured=False,
                  recovery_load="payload size, not concurrent streams" if args.kind == "recovery" else None)
    (out / "summary.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        print(json.dumps(inner(json.load(sys.stdin))))
    else:
        main()
