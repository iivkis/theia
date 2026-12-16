#!/usr/bin/env python3
"""Opt-in native Axiom measurement; Linux, Rust, sudo/unshare, iproute2, ping, OpenSSL.

One isolated network namespace per cell (per arm for Recovery). No host
qdisc changes, runtime flags or MVP gates. Recovery compares instrumented
detached worktrees of one SHA; only the two threshold accessors differ.
It does not isolate R1/R2.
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
from contextlib import ExitStack, contextmanager
from itertools import product

LOSS_SOURCE = Path("crates/theia-quic/src/quic_core/loss.rs")
SCHEDULER_SOURCE = Path("crates/theia-quic/src/quic_core/scheduler.rs")
HARNESS_SOURCE = Path("crates/theia/tests/native_quic_network.rs")
CAUSAL_TEST = "server::hardening_tests::axiom_native_slot_benchmark"
RECOVERY_TEST = "native_quic_two_host_release"
GAP_VALUES = (20, 100, 200)
BULK_LANES = 4
LINK_MBPS = 50
PATCHES = (
    ("PACKET_THRESHOLD + self.packet_extra", "PACKET_THRESHOLD"),
    ("base.saturating_add(self.time_extra.min(base / 4))", "base"),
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


def replace_anchors(source, patches):
    for old, new in patches:
        if source.count(old) != 1:
            raise ValueError("threshold patch anchor drift")
        source = source.replace(old, new)
    return source


def frozen_threshold_source(source):
    return replace_anchors(source, PATCHES)


def instrument_scheduler(source):
    # This code is injected only into detached benchmark worktrees, identically
    # in both arms. No public metric or experiment switch in product source.
    counters = """
static AXIOM_LOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AXIOM_LATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AXIOM_REPEAT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn axiom_benchmark_counters() -> (u64, u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (AXIOM_LOST.load(Relaxed), AXIOM_LATE.load(Relaxed), AXIOM_REPEAT.load(Relaxed))
}
"""
    return replace_anchors(source, (
        ("const MAX_FRAMES: usize = 128;", counters + "\nconst MAX_FRAMES: usize = 128;"),
        ("struct Pending {\n    bytes: Vec<u8>,\n}", "struct Pending {\n    bytes: Vec<u8>,\n    axiom_sent: bool,\n}"),
        ("self.frames.insert(id, Pending { bytes });",
         "self.frames.insert(id, Pending { bytes, axiom_sent: false });"),
        ("""            self.aliases.insert(number, ids.to_vec());
            for id in ids {
                self.queue.remove(id);
            }""", """            self.aliases.insert(number, ids.to_vec());
            let mut repeated = 0u64;
            for id in ids {
                let frame = self.frames.get_mut(id).expect("recorded frame");
                if frame.axiom_sent {
                    repeated += 1;
                }
                frame.axiom_sent = true;
                self.queue.remove(id);
            }
            if repeated != 0 {
                AXIOM_REPEAT.fetch_add(repeated, std::sync::atomic::Ordering::Relaxed);
            }"""),
        ("""    fn apply_loss(&mut self, outcome: loss::Outcome, now: Instant) -> Result<(), Error> {
        self.path""", """    fn apply_loss(&mut self, outcome: loss::Outcome, now: Instant) -> Result<(), Error> {
        let eligible = |p: &&Sent| p.ack_eliciting && !p.frames.contains(&FrameRef::MtuProbe);
        let lost = outcome.lost.iter().filter(eligible).count() as u64;
        let late = outcome.late_acknowledged.iter().filter(eligible).count() as u64;
        if lost != 0 {
            AXIOM_LOST.fetch_add(lost, std::sync::atomic::Ordering::Relaxed);
        }
        if late != 0 {
            AXIOM_LATE.fetch_add(late, std::sync::atomic::Ordering::Relaxed);
        }
        self.path"""),
    ))


def instrument_harness(source):
    # The final function is the ignored native benchmark. Emit one process-
    # level snapshot after the workload, not per-packet logging on its hot path.
    tail = "    .await\n    .unwrap();\n}\n"
    if not source.endswith(tail):
        raise ValueError("benchmark counter output anchor drift")
    return source[:-len(tail)] + """    .await
    .unwrap();
    let (lost, late, repeat) = theia::quic_core::scheduler::axiom_benchmark_counters();
    println!("AXIOM_RECOVERY_COUNTERS,{lost},{late},{repeat}");
}
"""


@contextmanager
def recovery_worktree(root, revision, path, fixed, out):
    command("git", "worktree", "add", "--detach", str(path), revision, cwd=root)
    try:
        exact_checkout(path, revision)
        changes = {SCHEDULER_SOURCE: instrument_scheduler, HARNESS_SOURCE: instrument_harness}
        if fixed:
            changes[LOSS_SOURCE] = frozen_threshold_source
        for relative, transform in changes.items():
            source = path / relative
            source.write_text(transform(source.read_text(encoding="utf-8")), encoding="utf-8")
        observed = set(command("git", "diff", "--name-only", cwd=path).splitlines())
        if observed != {str(p) for p in changes}:
            raise ValueError("unexpected recovery experiment source changes")
        patch = subprocess.check_output(["git", "diff", "--"], cwd=path)
        out.write_bytes(patch)
        binary = build(path, "recovery")
        if subprocess.check_output(["git", "diff", "--"], cwd=path) != patch:
            raise ValueError("experiment source changed during compilation")
        yield binary, hashlib.sha256(patch).hexdigest()
    finally:
        command("git", "worktree", "remove", "--force", str(path), cwd=root)


def build(root, kind):
    target = "theia" if kind == "causal" else "native_quic_network"
    selector = ["--lib"] if kind == "causal" else ["--test", target]
    output = subprocess.check_output(
        ["cargo", "test", "--locked", "-p", "theia", "--release", "--no-run",
         "--target-dir", str(root / "target" / "axiom-native"),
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
    args += ["loss", "random", f"{payload['loss_pct']}%", "rate", f"{LINK_MBPS}mbit"]
    command(*args)
    for priority, field in ((1, "src"), (2, "dst")):
        command("tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:",
                "prio", str(priority), "u32", "match", "ip", field, peer + "/32",
                "flowid", "1:3")
    return source, peer, args


def netem_stats(rows):
    netem = [row for row in rows if row.get("kind") == "netem" and row.get("handle") == "30:"]
    if len(netem) != 1:
        raise ValueError("netem evidence missing")
    fields = ("bytes", "packets", "drops")
    if any(type(netem[0].get(key)) is not int or netem[0][key] < 0 for key in fields):
        raise ValueError("invalid netem traffic counters")
    return {key: netem[0][key] for key in fields}


def netem_delta(before, after):
    left, right = netem_stats(before), netem_stats(after)
    delta = {key: right[key] - left[key] for key in left}
    if min(delta.values()) < 0 or delta["packets"] == 0 or delta["bytes"] == 0:
        raise ValueError("no monotone shaped traffic evidence")
    return delta


def qdisc():
    rows = json.loads(command("tc", "-s", "-j", "qdisc", "show", "dev", "lo"))
    netem_stats(rows)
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
    try:
        completed = subprocess.run(
            [str(binary), test, "--ignored", "--exact", "--nocapture"],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=3600, **identity)
        return completed.returncode, completed.stdout
    except subprocess.TimeoutExpired as error:
        partial = error.stdout or b""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        return -1, partial + "\nAXIOM_TIMEOUT\n"


def recovery_pairs(binary, payload, source, peer, identity):
    # Independent connections on the same limited shared carrier. Start all
    # listeners before any client and wait for every lane. No successful-only
    # filtering and no leftover process on a failed lane.
    count = BULK_LANES if payload["load"] == "bulk" else 1
    env = dict(os.environ, THEIA_BENCH_BACKEND="native-v1",
               THEIA_BENCH_SAMPLES=str(payload["samples"]),
               THEIA_BENCH_BYTES=str(payload["size"]),
               THEIA_BENCH_NAME="benchmark.invalid", THEIA_BENCH_CA=payload["ca"],
               THEIA_BENCH_CERT=payload["cert"], THEIA_BENCH_KEY=payload["key"])
    args = [str(binary), RECOVERY_TEST, "--ignored", "--exact", "--nocapture"]
    with ExitStack() as stack:
        lanes = []
        failure = None
        try:
            for lane in range(count):
                port = str(34371 + lane)
                server_log = stack.enter_context(tempfile.TemporaryFile(mode="w+t", encoding="utf-8"))
                client_log = stack.enter_context(tempfile.TemporaryFile(mode="w+t", encoding="utf-8"))
                server = subprocess.Popen(
                    args, env=dict(env, THEIA_BENCH_ROLE="server", THEIA_BENCH_BIND=peer + ":" + port,
                                   THEIA_BENCH_PEER=source + ":0"),
                    stdout=server_log, stderr=subprocess.STDOUT, text=True, **identity)
                lanes.append(dict(lane=lane, port=port, server=server, server_log=server_log,
                                  client_log=client_log, client=None))
            deadline = time.monotonic() + 30
            while True:
                ready = [b"BENCH_READY" in os.pread(lane["server_log"].fileno(), 65536, 0)
                         for lane in lanes]
                if any(lane["server"].poll() is not None for lane in lanes):
                    raise RuntimeError("native server exited before readiness")
                if all(ready):
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("native server readiness timeout")
                time.sleep(0.05)
            for lane in lanes:
                lane["client"] = subprocess.Popen(
                    args, env=dict(env, THEIA_BENCH_ROLE="client", THEIA_BENCH_BIND=source + ":0",
                                   THEIA_BENCH_PEER=peer + ":" + lane["port"]),
                    stdout=lane["client_log"], stderr=subprocess.STDOUT, text=True, **identity)
            # One deadline for the entire cohort, not one hour per process.
            deadline = time.monotonic() + 3600
            for lane in lanes:
                if lane["client"].wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
                    raise RuntimeError(f"native client lane {lane['lane']} failed")
            for lane in lanes:
                if lane["server"].wait(timeout=min(30, max(0.01, deadline-time.monotonic()))) != 0:
                    raise RuntimeError(f"native server lane {lane['lane']} failed")
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            failure = str(error)
        finally:
            for lane in lanes:
                for key in ("client", "server"):
                    process = lane[key]
                    if process is not None and process.poll() is None:
                        process.kill()
            for lane in lanes:
                for key in ("client", "server"):
                    process = lane[key]
                    lane[key+"_status"] = process.wait() if process is not None else -1
                    lane[key+"_log"].seek(0)
        return dict(failure=failure, lanes=[
            dict(lane=lane["lane"], client_status=lane["client_status"],
                 server_status=lane["server_status"], client_log=lane["client_log"].read(),
                 server_log=lane["server_log"].read()) for lane in lanes])


def probe_rtt(source, peer):
    ping = subprocess.run(["ping", "-n", "-q", "-I", source, "-c", "100", "-i", "0.02",
                           "-W", "2", peer], text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=60)
    return ping_evidence(ping.stdout)


def probe_topology(payload):
    source, peer, applied = topology(payload)
    before = qdisc()
    probe = probe_rtt(source, peer)
    # A missing shaper or double shaping is not a successful experiment.
    if not payload["rtt_ms"] * 0.75 <= probe["rtt_mean_ms"] <= payload["rtt_ms"] * 1.5:
        raise ValueError("measured mean RTT inconsistent with configured delay")
    after = qdisc()
    delta = netem_delta(before, after)
    if delta["packets"] < 2 * probe["received"]:
        raise ValueError("probe did not traverse both shaped directions")
    unshaped = None
    if payload["kind"] == "causal":
        unshaped = probe_rtt(source, source)
        if unshaped["rtt_mean_ms"] >= payload["rtt_ms"] / 4 or unshaped["received"] != 100:
            raise ValueError("upstream target is unexpectedly shaped")
        if netem_stats(qdisc()) != netem_stats(after):
            raise ValueError("upstream probe used carrier shaper")
    return source, peer, dict(probe=probe, unshaped_probe=unshaped, applied=applied,
                              probe_delta=delta, qdisc_probe=after,
                              kernel=platform.release(), iproute2=command("tc", "-V"))


def inner(payload):
    # This process is privileged only to configure an empty namespace.
    # Actual native binaries run with the invoking non-root UID/GID.
    if os.geteuid() != 0 or payload["uid"] <= 0 or payload["gid"] < 0:
        raise ValueError("namespace setup requires sudo and a non-root invoker")
    source, peer, probe = probe_topology(payload)
    if payload.get("preflight"):
        return probe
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
        result = recovery_pairs(binary, payload, source, peer, identity)
    usage_after = resource.getrusage(resource.RUSAGE_CHILDREN)
    after = qdisc()
    try:
        workload_delta = netem_delta(before, after)
    except ValueError as error:
        # Keep process failures and counters even when traffic evidence fails.
        workload_delta = None
        result["traffic_error"] = str(error)
    return dict(result, **probe, qdisc_before=before, qdisc_after=after,
                workload_delta=workload_delta,
                native_child_cpu_s=(usage_after.ru_utime+usage_after.ru_stime
                                    -usage_before.ru_utime-usage_before.ru_stime))


def run_isolated(payload, out):
    call = ["sudo", "-n", "unshare", "--net", "--", sys.executable,
            str(Path(__file__).resolve()), "--inside"]
    try:
        proc = subprocess.run(call, input=json.dumps(payload), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=3900)
    except subprocess.TimeoutExpired as error:
        def save_partial(path, data):
            if isinstance(data, bytes):
                path.write_bytes(data)
            else:
                path.write_text(data or "", encoding="utf-8")
        save_partial(out, error.stdout)
        save_partial(out.with_suffix(".stderr"), error.stderr)
        raise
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
                         relay_us=relay, wall_start_ns=start, wall_end_ns=end,
                         duplex_mbps=16*size/relay))
    if len(rows) != count or {row["sample"] for row in rows} != set(range(count)):
        raise ValueError("incomplete or duplicate recovery samples")
    return rows


def recovery_counters(text):
    rows = re.findall(r"AXIOM_RECOVERY_COUNTERS,(\d+),(\d+),(\d+)", text)
    if len(rows) != 1:
        raise ValueError("missing or duplicate recovery counter snapshot")
    lost, late, repeated = map(int, rows[0])
    if late > lost:
        raise ValueError("more late original ACKs than loss declarations")
    return dict(loss_declared=lost, late_original_acks=late,
                repeated_frame_id_transmissions=repeated)


def overlapping_relays(lanes):
    # Half-open active relay intervals, not a lane's first-to-last envelope.
    # Reject per-lane overlap and clocks going backwards.
    events = {}
    for rows in lanes:
        previous = None
        for row in sorted(rows, key=lambda row: row["sample"]):
            start, end = row["wall_start_ns"], row["wall_end_ns"]
            if end <= start or (previous is not None and start < previous):
                raise ValueError("invalid relay clock or per-lane overlap")
            previous = end
            events[start] = events.get(start, 0) + 1
            events[end] = events.get(end, 0) - 1
    active = 0
    last = min(events)
    concurrent = all_active = 0
    for stamp, change in sorted(events.items()):
        elapsed = stamp - last
        if active >= 2:
            concurrent += elapsed
        if active == len(lanes):
            all_active += elapsed
        active += change
        last = stamp
    if active != 0:
        raise ValueError("incomplete relay interval evidence")
    return concurrent, all_active


def recovery_cohort(evidence, count, size, lanes):
    if evidence.get("failure") or evidence.get("traffic_error"):
        raise ValueError("native recovery cohort failed")
    observed = evidence.get("lanes", [])
    if len(observed) != lanes or {lane["lane"] for lane in observed} != set(range(lanes)):
        raise ValueError("incomplete or duplicate native recovery lanes")
    result = []
    for lane in sorted(observed, key=lambda lane: lane["lane"]):
        complete = re.findall(r"BENCH_COMPLETE,(\d+)", lane["server_log"])
        if (lane["client_status"] != 0 or lane["server_status"] != 0
                or complete != [str(count)]):
            raise ValueError("native recovery lane failed")
        rows = recovery_samples(lane["client_log"], count, size)
        result.append(dict(lane=lane["lane"], samples=rows,
                           metrics=summarize(rows, ("handshake_us", "open_us", "relay_us", "duplex_mbps")),
                           client_counters=recovery_counters(lane["client_log"]),
                           server_counters=recovery_counters(lane["server_log"])))
    # All endpoints share the same host clock; reject inconsistent
    # samples and require actual overlapping relay activity.
    earliest = min(row["wall_start_ns"] for lane in result for row in lane["samples"])
    latest = max(row["wall_end_ns"] for lane in result for row in lane["samples"])
    overlap, all_active = overlapping_relays([lane["samples"] for lane in result])
    if latest <= earliest or (lanes > 1 and all_active <= 0):
        raise ValueError("no observed concurrent relay workload across all lanes")
    rows = [row for lane in result for row in lane["samples"]]
    return dict(lanes=result, metrics=summarize(rows, ("handshake_us", "open_us", "relay_us", "duplex_mbps")),
                cohort_duplex_mbps=16*size*count*lanes*1000/(latest-earliest),
                concurrent_span_ns=overlap, all_lanes_active_ns=all_active,
                verified_duplex_bytes=2*size*count*lanes)


def summarize(rows, fields):
    return {field: {f"p{int(p*100)}": quantile([r[field] for r in rows], p)
                    for p in (0.50, 0.95, 0.99)} for field in fields}


def run_cell(args, payload, out, binaries, hashes):
    out.mkdir(exist_ok=False)
    if args.kind == "causal":
        candidate = binaries["native"]
        if digest(candidate) != hashes["native"]:
            raise ValueError("Causal binary changed after build")
        evidence = run_isolated(dict(payload, binary=str(candidate)), out / "causal-raw.json")
        if evidence["status"] != 0 or evidence.get("traffic_error"):
            raise RuntimeError("Causal native benchmark failed; raw evidence retained")
        rows, loads = parse_samples(evidence["log"], args.samples, payload["load"] == "bulk")
        groups = []
        for (h3, split, enabled), load in sorted(loads.items()):
            group = [r for r in rows if (r["carrier"] == "h3", r["stream_up"], r["slots"])
                     == tuple(v == "true" for v in (h3, split, enabled))]
            groups.append(dict(carrier="h3" if h3 == "true" else "h2",
                               stream_up=split == "true", slots=enabled == "true",
                               hits=sum(r["hit"] for r in group),
                               ready=sum(r["ready_at_arrival"] for r in group), load=load,
                               count=len(group), metrics=summarize(group, ("open_us", "wait_us"))))
        result = dict(binary_sha256=hashes["native"], groups=groups, samples=rows,
                      cpu_s=evidence["native_child_cpu_s"])
    else:
        payload = dict(payload, size=1024 if payload["load"] == "interactive" else 1024*1024)
        result = dict(arms={})
        # Alternate execution order between cells, not by result.
        arms = ["fixed", "adaptive"]
        if (payload["rtt_ms"]//20 + payload["loss_pct"] + (payload["load"] == "bulk")) % 2:
            arms.reverse()
        for name in arms:
            binary = binaries[name]
            if digest(binary) != hashes[name]:
                raise ValueError("Recovery binary changed after build")
            evidence = run_isolated(dict(payload, binary=str(binary)),
                                    out / (name+"-raw.json"))
            lanes = BULK_LANES if payload["load"] == "bulk" else 1
            cohort = recovery_cohort(evidence, args.samples, payload["size"], lanes)
            result["arms"][name] = dict(cohort, binary_sha256=hashes[name],
                                        cpu_s=evidence["native_child_cpu_s"])
    result.update(revision=args.revision, kind=args.kind, profile="release",
                  rtt_ms=payload["rtt_ms"], packet_loss_pct=payload["loss_pct"],
                  jitter_ms=payload["jitter_ms"], load=payload["load"], samples_per_arm=args.samples,
                  diagnostic_only=True, isolated_namespace=True,
                  shared_link_mbps=LINK_MBPS,
                  recovery_connections=(BULK_LANES if payload["load"] == "bulk" else 1)
                  if args.kind == "recovery" else None)
    (out / "summary.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")


def create_test_pki(tmp):
    # Dedicated disposable root and non-CA TLS server leaf. A default
    # openssl req -x509 CA certificate is not a valid rustls server leaf.
    ca, ca_key = tmp / "ca.pem", tmp / "ca-key.pem"
    cert, key = tmp / "cert.pem", tmp / "key.pem"
    csr, ext = tmp / "leaf.csr", tmp / "leaf.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\n"
                   "extendedKeyUsage=serverAuth\n"
                   "subjectAltName=DNS:benchmark.invalid\n", encoding="ascii")
    common = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    subprocess.run(["openssl", "req", "-x509", *common, "-days", "1", "-subj", "/CN=Axiom Test Root",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(ca_key),
                    "-out", str(ca)], check=True)
    subprocess.run(["openssl", "req", "-new", *common, "-subj", "/CN=benchmark.invalid",
                    "-keyout", str(key), "-out", str(csr)], check=True)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca),
                    "-CAkey", str(ca_key), "-set_serial", "1", "-days", "1",
                    "-extfile", str(ext), "-out", str(cert)], check=True)
    subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname",
                    "benchmark.invalid", "-CAfile", str(ca), str(cert)], check=True)
    return dict(ca=str(ca), cert=str(cert), key=str(key))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--kind", choices=("causal", "recovery"), required=True)
    parser.add_argument("--rtt-ms", type=int, choices=GAP_VALUES, nargs="+", default=list(GAP_VALUES))
    parser.add_argument("--loss-pct", type=int, choices=(0, 1, 3), nargs="+", default=[0, 1, 3])
    parser.add_argument("--jitter-fraction", type=float, default=0.0,
                        help="One-way netem jitter as a fraction of RTT (0..0.25)")
    parser.add_argument("--load", choices=("interactive", "bulk"), nargs="+",
                        default=["interactive", "bulk"])
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if (platform.system() != "Linux" or os.getuid() == 0 or not 1 <= args.samples <= 100
            or not 0 <= args.jitter_fraction <= 0.25
            or any(len(values) != len(set(values)) for values in
                   (args.rtt_ms, args.loss_pct, args.load))):
        raise ValueError("invalid bounded isolated Linux workload (run as non-root with sudo)")
    root = Path(command("git", "rev-parse", "--show-toplevel")).resolve()
    exact_checkout(root, args.revision)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    base = dict(kind=args.kind, revision=args.revision, uid=os.getuid(), gid=os.getgid(),
                host_ns=os.readlink("/proc/self/ns/net"), samples=args.samples)
    plan = list(product(args.rtt_ms, args.loss_pct, args.load))
    # Verify actual qdisc capability and classification before any expensive
    # compile; keep failure stderr in the evidence directory.
    run_isolated(dict(base, rtt_ms=args.rtt_ms[0], loss_pct=0, jitter_ms=0,
                      preflight=True), out / "preflight.json")
    manifest = dict(revision=args.revision, kind=args.kind, profile="release", samples=args.samples,
                    compiler=command("rustc", "-vV"), cargo=command("cargo", "--version"),
                    host=platform.platform(), planned=plan, jitter_fraction=args.jitter_fraction,
                    shared_link_mbps=LINK_MBPS,
                    diagnostic_only=True, cells=[])
    with ExitStack() as stack:
        binaries = {}
        if args.kind == "causal":
            binaries["native"] = build(root, "causal")
        else:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="axiom-recovery-")))
            for name in ("adaptive", "fixed"):
                binary, patch_hash = stack.enter_context(recovery_worktree(
                    root, args.revision, tmp / name, name == "fixed", out / (name+".patch")))
                binaries[name] = binary
                manifest[name+"_patch_sha256"] = patch_hash
            base.update(create_test_pki(tmp))
        hashes = {name: digest(binary) for name, binary in binaries.items()}
        manifest["binary_sha256"] = hashes
        exact_checkout(root, args.revision)
        for rtt, loss, load in plan:
            label = f"rtt-{rtt}-loss-{loss}-{load}"
            cell = out / label
            try:
                run_cell(args, dict(base, rtt_ms=rtt, loss_pct=loss, load=load,
                                   jitter_ms=rtt*args.jitter_fraction), cell, binaries, hashes)
                manifest["cells"].append(dict(name=label, status="complete"))
            except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
                cell.mkdir(exist_ok=True)
                (cell / "error.json").write_text(json.dumps({"error": str(error)})+"\n", encoding="utf-8")
                manifest["cells"].append(dict(name=label, status="failed", error=str(error)))
            (out / "matrix.json").write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf-8")
    if any(cell["status"] != "complete" for cell in manifest["cells"]):
        raise SystemExit("incomplete native matrix; failed cells and raw logs retained")


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        print(json.dumps(inner(json.load(sys.stdin))))
    else:
        main()
