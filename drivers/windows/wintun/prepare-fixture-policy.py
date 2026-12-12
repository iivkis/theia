#!/usr/bin/env python3
"""Write a new offline lab policy candidate; never enroll, apply or connect."""
import argparse
import hashlib
import ipaddress
import json
import re
import tomllib
from pathlib import Path

STRATEGIES = ("tcp_header", "tcp_middle", "tcp_balanced",
              "quic_v1_initial_split", "quic_v2_initial_split", "stun_fingerprint")


def fixture_name(name):
    return len(name) <= 253 and re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+fixture\.example\.org", name)


def candidate(args):
    if (not fixture_name(args.name) or not fixture_name(args.resolver)
            or args.name == args.resolver or not re.fullmatch(r"[0-9a-f]{32}", args.run)
            or args.run not in args.name.split(".")
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", args.id)
            or not 1 <= args.revision < 2**64
            or args.ingress not in ("proxy", "tun") or args.phase not in ("direct", "modify")
            or args.strategy not in STRATEGIES
            or not 1024 <= args.http_port <= 65535 or not 1024 <= args.socks_port <= 65535
            or args.http_port == args.socks_port):
        raise ValueError("invalid isolated fixture identity or policy parameters")
    bootstrap = ipaddress.ip_address(args.bootstrap)
    if (not bootstrap.is_global or bootstrap.is_multicast or bootstrap.is_loopback
            or bootstrap.is_unspecified or getattr(bootstrap, "ipv4_mapped", None)):
        raise ValueError("expected isolated locally assigned public-class resolver address")
    mode = "system_proxy" if args.ingress == "proxy" else "tun"
    modify = args.phase == "modify"
    action = "direct_via_client_anti_dpi" if modify else "direct_via_client"
    stun = modify and args.strategy == "stun_fingerprint"
    text = f"""schema_version = 1

[anti_dpi]
id = "{args.id}"
revision = {args.revision}
ingress_mode = "{mode}"

[anti_dpi.proxy]
http_listen = "127.0.0.1:{args.http_port}"
socks5_listen = "127.0.0.1:{args.socks_port}"

[anti_dpi.consent]
direct_egress = true
direct_dpi = {str(modify).lower()}
direct_dpi_stun = {str(stun).lower()}

[anti_dpi.resolver]
hostname = "{args.resolver}"
bootstrap = ["{bootstrap}"]

[[anti_dpi.rules]]
name = "fixture-target"
action = "{action}"
domains = ["full:{args.name}"]

[management]
ipc = "auto"
log_level = "info"

[ui]
language = "ru"
"""
    # Syntax check, not the product's canonical policy digest.
    tomllib.loads(text)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-fixture", required=True, action="store_true")
    for field in ("run", "name", "resolver", "bootstrap"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--id", default="local")
    parser.add_argument("--revision", type=int, required=True)
    parser.add_argument("--ingress", choices=("proxy", "tun"), required=True)
    parser.add_argument("--phase", choices=("direct", "modify"), required=True)
    parser.add_argument("--strategy", choices=STRATEGIES, required=True)
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--socks-port", type=int, default=1080)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = candidate(args).encode("utf-8")
    if args.output.suffix.lower() != ".toml":
        raise ValueError("new candidate TOML required")
    with args.output.open("xb") as stream:
        stream.write(data)
    print(json.dumps({"candidate_sha256": hashlib.sha256(data).hexdigest(),
                      "policy_sha256": None, "review_required": True,
                      "published": False}))


if __name__ == "__main__":
    main()
