#!/usr/bin/env python3
"""Assign test addresses to the data NIC of a disposable Hyper-V Linux observer.

The mirror NIC receives no assigned test address. No gateway, forwarding,
firewall, network-manager, host configuration or persistent service changes.
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path


def ip(*args):
    return subprocess.check_output(["ip", *args], timeout=10)


def rows(*args):
    return json.loads(ip("-j", *args))


def require_no_uplink():
    if any(rows(f"-{family}", "route", "show", "table", "all", "default")
           for family in (4, 6)):
        raise ValueError("unexpected default route")
    for path in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
        if Path(path).read_text().strip() != "0":
            raise ValueError("observer must not forward traffic")


def load_handoff(path, expected_digest):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size > 16384
            or not re.fullmatch(r"[0-9a-f]{64}", expected_digest)):
        raise ValueError("bounded pinned host handoff required")
    data = path.read_bytes()
    if len(data) > 16384 or hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError("host handoff digest mismatch")
    handoff = json.loads(data)
    if (not isinstance(handoff, dict) or handoff.get("schema") != 1 or handoff.get("native_tested") is not False
            or not re.fullmatch(r"[0-9a-f]{32}", handoff.get("run", ""))
            or any(not re.fullmatch(r"[0-9a-f]{64}", handoff.get(key, ""))
                   for key in ("network_plan_sha256", "infrastructure_sha256", "windows_network_sha256"))
            or not isinstance(handoff.get("addresses"), list)
            or not 2 <= len(handoff["addresses"]) <= 16):
        raise ValueError("invalid host handoff identity")
    if str(uuid.UUID(handoff["observer_vm"])) != handoff["observer_vm"].lower():
        raise ValueError("invalid observer VM identity")
    macs = (handoff["data_mac"], handoff["mirror_mac"])
    if macs[0] == macs[1] or any(not re.fullmatch(r"00155D[0-9A-F]{6}", mac) for mac in macs):
        raise ValueError("invalid observer MAC identity")
    addresses = [ipaddress.ip_interface(value) for value in handoff["addresses"]]
    if ({a.version for a in addresses} != {4, 6}
            or len({a.ip for a in addresses}) != len(addresses)
            or any(a.ip.is_unspecified or a.ip.is_multicast or a.ip.is_loopback
                   or a.ip.is_link_local or getattr(a.ip, "ipv4_mapped", None) for a in addresses)):
        raise ValueError("invalid observer address inventory")
    return handoff


def configure(data_mac, mirror_mac, addresses, evidence, handoff_digest=None, run=None):
    if (sys.platform != "linux" or os.geteuid() != 0
            or Path("/sys/class/dmi/id/sys_vendor").read_text().strip() != "Microsoft Corporation"):
        raise PermissionError("root in disposable Hyper-V Linux guest required")
    if (data_mac == mirror_mac or any(not re.fullmatch(r"00155D[0-9A-F]{6}", mac)
                                     for mac in (data_mac, mirror_mac))):
        raise ValueError("two exact Hyper-V MACs required")
    if evidence.exists() or evidence.is_symlink() or not evidence.parent.is_dir():
        raise ValueError("fresh evidence path required")
    targets = [ipaddress.ip_interface(value) for value in addresses]
    if (not targets or len(targets) > 16 or {x.version for x in targets} != {4, 6}
            or len({x.ip for x in targets}) != len(targets)
            or any(x.ip.is_unspecified or x.ip.is_multicast or x.ip.is_loopback or x.ip.is_link_local
                   or getattr(x.ip, "ipv4_mapped", None) for x in targets)):
        raise ValueError("distinct dual-stack lab addresses required")
    links = [row for row in rows("link", "show") if row["ifname"] != "lo"]
    if len(links) != 2 or {row.get("address", "").replace(":", "").upper() for row in links} != {data_mac, mirror_mac}:
        raise ValueError("unexpected guest NIC inventory")
    by_mac = {row["address"].replace(":", "").upper(): row["ifname"] for row in links}
    data, mirror = by_mac[data_mac], by_mac[mirror_mac]
    require_no_uplink()
    for nic in (data, mirror):
        for row in rows("address", "show", "dev", nic):
            if any(not ipaddress.ip_address(a["local"]).is_link_local for a in row.get("addr_info", [])):
                raise ValueError("existing non-link-local address; refusing to overwrite")
    for nic in (data, mirror):
        ip("link", "set", "dev", nic, "up")
    for address in targets:
        ip(f"-{address.version}", "address", "add", str(address), "dev", data)
    deadline = time.monotonic() + 15
    wanted = {str(a) for a in targets}
    while True:
        actual = set()
        for row in rows("address", "show", "dev", data):
            for a in row.get("addr_info", []):
                if (not ipaddress.ip_address(a["local"]).is_link_local
                        and not a.get("tentative") and not a.get("dadfailed")):
                    actual.add(str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")))
        if actual == wanted:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("observer address readback failed")
        time.sleep(0.25)
    require_no_uplink()
    if any(not ipaddress.ip_address(a["local"]).is_link_local
           for row in rows("address", "show", "dev", mirror) for a in row.get("addr_info", [])):
        raise ValueError("mirror has unexpected assigned address")
    with evidence.open("x", encoding="utf-8") as stream:
        json.dump({"schema": 1, "data": data, "mirror": mirror, "data_mac": data_mac,
                   "mirror_mac": mirror_mac, "addresses": sorted(wanted),
                   "native_tested": False, "handoff_sha256": handoff_digest,
                   "run": run}, stream, indent=2)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    parser.add_argument("--data-mac")
    parser.add_argument("--mirror-mac")
    parser.add_argument("--address", action="append")
    parser.add_argument("--handoff", type=Path)
    parser.add_argument("--handoff-sha256")
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    if args.handoff:
        if not args.handoff_sha256 or args.data_mac or args.mirror_mac or args.address:
            parser.error("handoff mode requires exact digest and no manual addresses")
        handoff = load_handoff(args.handoff, args.handoff_sha256)
        configure(handoff["data_mac"], handoff["mirror_mac"], handoff["addresses"],
                  args.evidence, args.handoff_sha256, handoff["run"])
    else:
        if args.handoff_sha256 or not args.data_mac or not args.mirror_mac or not args.address:
            parser.error("provide both MACs and addresses, or a pinned host handoff")
        configure(args.data_mac, args.mirror_mac, args.address, args.evidence)


if __name__ == "__main__":
    main()
