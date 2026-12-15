"""Diagnostic-only Pktmon pilot on the existing disposable Windows echo peer.

This is not a strategy observer. It compares benign baseline controls against
a bounded NIC capture, and never certifies capture completeness. Raw traces
remain inside the disposable peer VM; only a bounded summary is transferred.
"""
import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("owner_peer", HERE / "owner-peer.py")
PEER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PEER)
LIMIT = 16 * 1024 * 1024
PORT = 49003
SOURCES = {4: "11.77.0.10", 6: "2001:4860:77:1::10"}
DESTINATIONS = {4: ipaddress.ip_address("11.77.1.2").packed,
                6: ipaddress.ip_address("2001:4860:77:2::2").packed}
EXPECTED = {(4, "tcp"), (4, "udp"), (6, "tcp"), (6, "udp")}


def frames(path):
    """Bounded Ethernet EPB reader. Unsupported or truncated data is inconclusive."""
    if not 28 <= path.stat().st_size <= LIMIT:
        raise ValueError("pcapng size outside pilot bound")
    data = path.read_bytes()
    if len(data) > LIMIT:
        raise ValueError("pcapng exceeds bound")
    offset, endian, interfaces, count = 0, None, [], 0
    while offset < len(data):
        if len(data) - offset < 12:
            raise ValueError("truncated pcapng block")
        if data[offset:offset+4] == b"\x0a\x0d\x0d\x0a":
            if endian is not None:
                raise ValueError("multiple pcapng sections")
            magic = data[offset+8:offset+12]
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(magic)
            if endian is None:
                raise ValueError("invalid pcapng byte order")
        if endian is None:
            raise ValueError("pcapng missing section")
        kind, size = struct.unpack_from(endian+"II", data, offset)
        if size < 12 or size % 4 or size > len(data)-offset:
            raise ValueError("invalid pcapng block size")
        if struct.unpack_from(endian+"I", data, offset+size-4)[0] != size:
            raise ValueError("pcapng block footer mismatch")
        body = memoryview(data)[offset+8:offset+size-4]
        if kind == 0x0A0D0D0A:
            if len(body) < 16 or struct.unpack_from(endian+"HH",body,4) != (1,0):
                raise ValueError("unsupported pcapng section")
        elif kind == 1:
            if len(body) < 8 or len(interfaces) >= 64:
                raise ValueError("invalid interface inventory")
            interfaces.append(struct.unpack_from(endian+"H", body)[0])
        elif kind == 6:
            if len(body) < 20:
                raise ValueError("truncated enhanced packet")
            interface, _, _, captured, original = struct.unpack_from(endian+"IIIII",body)
            if (interface >= len(interfaces) or interfaces[interface] != 1
                    or captured != original or captured < 14
                    or 20 + ((captured+3)&~3) > len(body)):
                raise ValueError("unsupported or truncated captured Ethernet frame")
            count += 1
            if count > 32768:
                raise ValueError("pilot frame count exceeds bound")
            yield interface, bytes(body[20:20+captured])
        elif kind in (2,3):
            raise ValueError("unsupported legacy packet block")
        offset += size
    if not count:
        raise ValueError("no packet evidence")


def baseline_controls(guest, peer):
    """Select the independently acknowledged, ordinary physical baseline."""
    if not guest or not peer or guest[0].get("kind") != "start":
        raise ValueError("missing baseline evidence")
    if peer[0].get("kind") != "ready" or peer[0].get("port") != PORT or peer[-1].get("kind") != "complete":
        raise ValueError("wrong echo peer evidence")
    probes = [row for row in guest if row.get("kind")=="probe" and row.get("phase")=="baseline"]
    if len(probes) != 4 or {(p["family"],p["protocol"]) for p in probes} != EXPECTED:
        raise ValueError("incomplete baseline controls")
    controls = {}
    nonces = set()
    for probe in probes:
        nonce = probe["nonce"]
        family, protocol = probe["family"], probe["protocol"]
        if (probe.get("physical") is not True or probe.get("expected") is not True
                or len(nonce)!=32 or len(bytes.fromhex(nonce))!=16 or nonce in nonces):
            raise ValueError("invalid control identity")
        nonces.add(nonce)
        results = [r for r in guest if r.get("kind")=="result" and r.get("nonce")==nonce]
        receipts = [r for r in peer if r.get("kind")=="receipt" and r.get("nonce")==nonce]
        if (len(results)!=1 or results[0].get("received") is not True or len(receipts)!=1):
            raise ValueError("control not independently acknowledged")
        receipt = receipts[0]
        port = probe["source_port"]
        if (type(port) is not int or not 1<=port<=65535
                or (receipt["family"],receipt["protocol"],receipt["source_port"])!=(family,protocol,port)
                or ipaddress.ip_address(receipt["source_ip"])!=ipaddress.ip_address(SOURCES[family])):
            raise ValueError("control tuple differs")
        controls[(family,protocol,port)] = bytes.fromhex(nonce)
    return controls


def observe(path, controls):
    seen = {key: set() for key in controls}
    syn = {key: set() for key in controls}
    count = 0
    for interface, frame in frames(path):
        count += 1
        row = PEER.packet_tuple(frame, DESTINATIONS, PORT, include_source=True, include_payload=True)
        if row is None:
            continue
        family, protocol, port, first_syn, source, payload_bytes = row
        key = family,protocol,port
        if key not in controls or ipaddress.ip_address(source)!=ipaddress.ip_address(SOURCES[family]):
            continue
        if first_syn:
            syn[key].add(interface)
        if payload_bytes == 16 and controls[key] in frame:
            seen[key].add(interface)
    matched = []
    observed_interfaces = set()
    for key in controls:
        common = seen[key] & syn[key] if key[1]=="tcp" else seen[key]
        if common:
            matched.append(f"IPv{key[0]}-{key[1]}")
            observed_interfaces.update(common)
    return dict(positive_controls=sorted(matched), expected_controls=4,
                frames=count, control_interface_count=len(observed_interfaces))


def command(*args):
    result = subprocess.run(["pktmon.exe", *args], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=20, check=False)
    if result.returncode or len(result.stdout)>65536:
        raise RuntimeError("pktmon command failed")
    return result.stdout


def save(path, report):
    raw = json.dumps(report, separators=(",",":"))+"\n"
    if len(raw.encode("utf-8"))>256*1024:
        raise ValueError("qualification report exceeds bound")
    path.write_text(raw, encoding="utf-8")


def base_report():
    return dict(schema=1, outcome="inconclusive", stage="preflight",
                qualified=False, loss_accounting_verified=False, capture_started=False,
                capture_stopped=False)


def run(action):
    # This script is invoked only by the existing private-switch controller.
    # Do not stop or reset a pre-existing observer and do not touch filters.
    if sys.platform!="win32" or os.environ.get("GITHUB_ACTIONS","").lower()=="true":
        raise RuntimeError("disposable Windows peer required")
    import ctypes
    if not ctypes.windll.shell32.IsUserAnAdmin() or HERE != Path(r"C:\theia-fixture"):
        raise RuntimeError("isolated peer fixture directory and elevation required")
    report_path = HERE/"pktmon-qualification.json"
    trace = HERE/"pktmon-pilot"
    etl, pcap, stats = trace/"pilot.etl", trace/"pilot.pcapng", trace/"stats.txt"
    if action=="start":
        report = base_report()
        if report_path.exists() or trace.exists():
            raise RuntimeError("fresh qualification directory required")
        trace.mkdir()
        try:
            report["stage"]="start"
            command("start","--capture","--comp","nics","--pkt-size","0",
                    "--file-name",str(etl),"--file-size","16","--log-mode","multi-file")
            report.update(capture_started=True, stage="await_controls")
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
            report["error"]=type(error).__name__
        save(report_path,report)
        return
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("capture_started") is not True:
        return
    if report.get("capture_stopped") is True or report.get("stage")!="await_controls":
        raise RuntimeError("unexpected pilot ownership state")
    try:
        try:
            report["stage"]="counters"
            try:
                raw = command("counters","--json")
                report["component_counters"]=json.loads(raw)
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
                report["counter_error"]=type(error).__name__
        finally:
            report["stage"]="stop"
            command("stop")
            report["capture_stopped"]=True
        report["stage"]="trace_inventory"
        if set(trace.glob("*.etl"))!={etl} or not 0<etl.stat().st_size<LIMIT:
            raise ValueError("trace rollover or invalid trace size")
        report["etl_bytes"]=etl.stat().st_size
        report["stage"]="export"
        command("etl2pcap",str(etl),"--out",str(pcap))
        report["stage"]="stats"
        try:
            command("etl2txt",str(etl),"--out",str(stats),"--stats-only")
            if stats.stat().st_size>65536:
                raise ValueError("oversized statistics")
            # Statistics only, not event/packet contents. Retain the output
            # to determine what this exact Windows build actually exposes.
            raw=stats.read_bytes()
            report["stats_only"]=raw.decode("utf-16" if raw[:2] in (b"\xff\xfe",b"\xfe\xff") else "utf-8",errors="replace")
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as error:
            report["stats_error"]=type(error).__name__
        report["stage"]="controls"
        controls=baseline_controls(PEER.load(HERE/"pktmon-echo-guest.jsonl"),
                                   PEER.load(HERE/"echo-peer.jsonl"))
        result=observe(pcap,controls)
        report.update(result)
        if len(result["positive_controls"])==4 and result["control_interface_count"]==1:
            report.update(outcome="positive-controls-observed", stage="loss-accounting-unverified")
        else:
            report.update(outcome="inconclusive",stage="control-mismatch")
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as error:
        report["error"]=type(error).__name__
    finally:
        # Even matched positive controls and zero component drop counters
        # do not prove absence of ETW event/buffer loss or capture duplicates.
        # This pilot never qualifies a backend or emits strategy evidence.
        save(report_path,report)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("start","finish"))
    parser.add_argument("--isolated-fixture",required=True,action="store_true")
    args=parser.parse_args()
    run(args.action)
