#!/usr/bin/env python3
"""Start the existing independent Guard observers; never claim native acceptance."""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read_record(path, first=False):
    if not path.is_file():
        return None
    with path.open(encoding="utf-8") as stream:
        lines = stream.readlines()
    if not lines:
        return None
    line = lines[0 if first else -1]
    if not line.endswith("\n"):
        return None
    return json.loads(line)


def run(args):
    if (sys.platform != "linux" or os.geteuid() != 0
            or Path("/sys/class/dmi/id/sys_vendor").read_text().strip() != "Microsoft Corporation"):
        raise PermissionError("isolated Hyper-V observer required")
    if not 30 <= args.seconds <= 840:
        raise ValueError("invalid observer deadline")
    if args.plan.stat().st_size > 65536:
        raise ValueError("oversized observer plan")
    data = args.plan.read_bytes()
    plan = json.loads(data)
    if plan["mode"] not in ("echo", "dns"):
        raise ValueError("invalid observer mode")
    dns = plan["mode"] == "dns"
    peers = plan["peers"]
    if len(peers) != (2 if dns else 1):
        raise ValueError("wrong number of physical peer endpoints")
    for family in (4, 6):
        defaults = subprocess.check_output(["ip", "-j", f"-{family}", "route", "show",
                                            "table", "all", "default"], timeout=10)
        if json.loads(defaults):
            raise ValueError("observer has a default route")
    for path in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
        if Path(path).read_text().strip() != "0":
            raise ValueError("observer forwarding enabled")
    interface = plan["capture_interface"]
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
        raise ValueError("invalid capture interface")
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "address", "show"], timeout=10))
    nics = [row for row in interfaces if row["ifname"] != "lo"]
    if len(nics) != 2 or interface not in {row["ifname"] for row in nics}:
        raise ValueError("expected isolated two-NIC observer")
    addresses = {ipaddress.ip_address(a["local"]) for row in nics if row["ifname"] != interface
                 for a in row.get("addr_info", [])}
    mirror_addresses = [a for row in nics if row["ifname"] == interface for a in row.get("addr_info", [])]
    if any(not ipaddress.ip_address(a["local"]).is_link_local for a in mirror_addresses):
        raise ValueError("capture NIC is not a dedicated mirror")
    network_digest = None
    if args.network_evidence:
        evidence_path = args.network_evidence
        if (evidence_path.is_symlink() or not evidence_path.is_file()
                or evidence_path.stat().st_size > 16384
                or not re.fullmatch(r"[0-9a-f]{64}", args.network_sha256 or "")):
            raise ValueError("bounded pinned observer network evidence required")
        evidence_bytes = evidence_path.read_bytes()
        network_digest = hashlib.sha256(evidence_bytes).hexdigest()
        if len(evidence_bytes) > 16384 or network_digest != args.network_sha256:
            raise ValueError("observer network evidence digest mismatch")
        evidence = json.loads(evidence_bytes)
        by_name = {row["ifname"]: row for row in nics}
        assigned = {str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}"))
                    for row in nics if row["ifname"] != interface
                    for a in row.get("addr_info", [])
                    if not ipaddress.ip_address(a["local"]).is_link_local}
        if (evidence.get("schema") != 1 or evidence.get("native_tested") is not False
                or not re.fullmatch(r"[0-9a-f]{32}", evidence.get("run") or "")
                or not re.fullmatch(r"[0-9a-f]{64}", evidence.get("handoff_sha256") or "")
                or evidence.get("mirror") != interface
                or evidence.get("data") not in by_name or evidence["data"] == interface
                or by_name[interface]["address"].replace(":", "").upper() != evidence.get("mirror_mac")
                or by_name[evidence["data"]]["address"].replace(":", "").upper() != evidence.get("data_mac")
                or assigned != set(evidence.get("addresses", []))):
            raise ValueError("observer network state differs from pinned handoff readback")
    elif args.network_sha256:
        raise ValueError("network digest requires network evidence")
    peer_addresses = []
    for peer in peers:
        pair = tuple(ipaddress.ip_address(peer[f"ipv{family}"]) for family in (4, 6))
        if tuple(x.version for x in pair) != (4, 6) or any(x not in addresses or x.is_link_local for x in pair):
            raise ValueError("peer addresses not locally assigned to data NIC")
        peer_addresses.extend(pair)
    if len(set(peer_addresses)) != len(peer_addresses):
        raise ValueError("duplicate peer addresses")
    port = plan["port"]
    if type(port) is not int or (port != 53 if dns else not 1024 <= port <= 65535):
        raise ValueError("wrong fixture port")
    macs = plan.get("guest_macs", [])
    if not dns and (len(macs) not in (2, 3) or len(set(macs)) != len(macs)
                    or any(not re.fullmatch(r"00155D[0-9A-F]{6}", mac) for mac in macs)):
        raise ValueError("exact strict mirror guest MAC inventory required")
    if dns:
        if macs:
            raise ValueError("DNS verifier is not strict echo mirror mode")
        domain = plan["domain"]
        if not re.fullmatch(r"[a-z0-9-]+\.fixture\.example\.org", domain):
            raise ValueError("unique isolated DNS domain required")
        resolver = plan["doh"]
        bind = ipaddress.ip_address(resolver["bind"])
        if bind not in addresses or bind in peer_addresses:
            raise ValueError("distinct assigned DoH bind required")
        if not re.fullmatch(r"[a-z0-9-]+\.fixture\.example\.org", resolver["hostname"]):
            raise ValueError("isolated resolver hostname required")
        for family in (4, 6):
            if ipaddress.ip_address(plan[f"answer{family}"]).version != family:
                raise ValueError("wrong DNS answer family")
    directory = args.directory.resolve()
    directory.mkdir(exist_ok=False)
    stop = directory / "stop"
    common = ["--isolated-fixture", "--stop-file", str(stop),
              "--seconds", str(args.seconds + 30)]
    jobs = []
    expected = []
    for i, peer in enumerate(peers):
        label = f"peer{i}" if dns else "peer"
        log = directory / f"{label}.jsonl"
        packets = directory / (f"packets{i}.jsonl" if dns else "packets.jsonl")
        cmd = [sys.executable, str(HERE / "owner-peer.py"), "serve", *common,
               "--ipv4", peer["ipv4"], "--ipv6", peer["ipv6"], "--port", str(port),
               "--capture-interface", interface, "--log", str(log), "--packet-log", str(packets)]
        if dns:
            cmd += ["--system-dns-domain", domain, "--answer4", plan["answer4"], "--answer6", plan["answer6"]]
        else:
            for mac in macs:
                cmd += ["--strict-guest-mac", mac]
        jobs.append((label, cmd))
        expected.extend([log, packets])
    if dns:
        log = directory / "doh.jsonl"
        jobs.append(("doh", [sys.executable, str(HERE / "owner-doh.py"), *common,
                             "--bind", resolver["bind"], "--resolver", resolver["hostname"],
                             "--domain", "connected." + domain,
                             "--answer4", plan["answer4"], "--answer6", plan["answer6"],
                             "--cert", resolver["cert"], "--key", resolver["key"], "--log", str(log)]))
        expected.append(log)
    processes = []
    deadline = time.monotonic() + args.seconds
    with contextlib.ExitStack() as stack:
        try:
            for label, cmd in jobs:
                log = stack.enter_context((directory / f"{label}.stderr").open("xb"))
                processes.append(subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT))
            ready_deadline = min(deadline, time.monotonic() + 20)
            while True:
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("observer exited before readiness")
                if stop.exists():
                    raise RuntimeError("premature stop")
                records = [read_record(path, first=True) for path in expected]
                if all(record and record.get("kind") == "ready" for record in records):
                    break
                if time.monotonic() >= ready_deadline:
                    raise RuntimeError("observer readiness expired")
                time.sleep(0.1)
            temp = directory / "ready.pending"
            with temp.open("x", encoding="utf-8") as stream:
                json.dump({"plan_sha256": hashlib.sha256(data).hexdigest(),
                           "mode": plan["mode"], "native_tested": False, "records": records,
                           "network_sha256": network_digest}, stream)
                stream.write("\n")
            temp.rename(directory / "ready.json")
            while not stop.exists():
                if any(p.poll() is not None for p in processes):
                    raise RuntimeError("observer exited before explicit stop")
                if time.monotonic() >= deadline:
                    raise TimeoutError("guest did not signal stop before deadline")
                time.sleep(0.1)
            for process in processes:
                if process.wait(timeout=20) != 0:
                    raise RuntimeError("observer failed")
            if any((read_record(path) or {}).get("kind") != "complete" for path in expected):
                raise ValueError("incomplete observer logs")
            with (directory / "observers-complete.json").open("x", encoding="utf-8") as stream:
                json.dump({"plan_sha256": hashlib.sha256(data).hexdigest(),
                           "observers_complete": True, "packet_verification": False}, stream)
                stream.write("\n")
        finally:
            # Only subprocesses owned by this invocation. Never alter guest Guard.
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--network-evidence", type=Path)
    parser.add_argument("--network-sha256")
    run(parser.parse_args())


if __name__ == "__main__":
    main()
