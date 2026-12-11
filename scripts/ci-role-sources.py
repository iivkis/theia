#!/usr/bin/env python3
"""Verify the exact single-role library's rustc dependency-info, not cached glob results."""
import argparse
import json
from pathlib import Path
import re

FORBIDDEN = {
    "server": (
        "client.rs", "h3_client.rs", "connection_pool.rs", "xhttp/session.rs", "xhttp/slots.rs",
        "local_proxy.rs", "local_proxy", "anti_dpi.rs", "anti_dpi",
        "routing/client_state.rs", "routing/dpi.rs", "routing/dpi",
        "routing/flow.rs", "routing/packet_modify.rs", "routing/policy_lease.rs",
        "routing/tun_stack.rs", "routing/tun_stack", "routing/tun_ledger.rs",
        "routing/tun_ledger", "routing/tun_lifecycle.rs", "routing/windows_guard.rs",
        "routing/windows_guard", "routing/wintun.rs", "routing/wintun",
        "windows_system_proxy.rs", "windows_mode.rs", "routing/windows_carrier.rs",
        "tui_system_proxy.rs", "reality_bootstrap/client.rs", "reality_config/client.rs",
        "tui_editor/client.rs",
        "udp_relay/client_relay.rs", "qr_import.rs", "tui_profile_diagnostics.rs",
        "tui_reality_enroll.rs", "tui/standalone.rs",
    ),
    "client": (
        "server.rs", "h3_server.rs", "live_auth.rs", "quota.rs", "xhttp/server_session.rs",
        "reality_generation.rs", "reality_live.rs", "reality_quic.rs", "reality_tcp.rs",
        "reality_root_history.rs", "runtime_generation.rs", "reload_preflight.rs",
        "restart_guard.rs", "identity_publication.rs", "reality_checkpoint.rs",
        "reality_provision.rs", "reference_cli.rs", "reference_maintenance.rs",
        "tui_reality_provision.rs", "reality_bootstrap/server.rs", "reality_config/server.rs",
        "tui_editor/server.rs", "tui_runtime.rs", "tui_server_process.rs",
    ),
}

REQUIRED = {
    "server": {"lib.rs", "server.rs", "h3_server.rs", "routing.rs", "udp_relay.rs",
               "xhttp/mod.rs", "xhttp/frame_reader.rs", "xhttp/server_session.rs",
               "reality_bootstrap/server.rs", "reality_config/server.rs",
               "tui_editor/server.rs", "tui_runtime.rs", "tui_server_process.rs"},
    "client": {"lib.rs", "client.rs", "h3_client.rs", "routing.rs", "local_proxy.rs",
               "xhttp/mod.rs", "xhttp/frame_reader.rs", "xhttp/session.rs", "xhttp/slots.rs",
               "routing/dpi.rs", "routing/tun_stack.rs", "udp_relay/client_relay.rs",
               "reality_bootstrap/client.rs", "reality_config/client.rs", "tui_editor/client.rs"},
}


WINDOWS_COMMON = {"windows_control.rs", "windows_paths.rs"}
WINDOWS_CLIENT = {"windows_system_proxy.rs", "windows_mode.rs", "routing/windows_guard.rs",
                  "routing/wintun.rs", "routing/windows_carrier.rs"}
WINDOWS_PREFIXES = ("routing/windows_guard", "routing/wintun", "tui_system_proxy.rs")


def library_dep_info(events: Path, role: str) -> Path:
    artifacts = []
    for line in events.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        target = event.get("target", {})
        if (event.get("reason") == "compiler-artifact" and target.get("name") == "theia"
                and target.get("kind") == ["lib"]):
            if event.get("features") != [role + "-runtime"]:
                raise ValueError("unexpected features on the isolated theia library")
            if not target.get("src_path", "").replace("\\", "/").endswith("/crates/theia/src/lib.rs"):
                raise ValueError("unexpected theia library source")
            artifacts.extend(Path(p) for p in event.get("filenames", [])
                             if re.fullmatch(r"(?:lib)?theia-[0-9a-f]+\.rmeta", Path(p).name))
    if len(artifacts) != 1:
        raise ValueError("expected exactly one isolated library metadata artifact")
    meta = artifacts[0]
    dep = meta.with_name(meta.stem.removeprefix("lib") + ".d")
    if not meta.is_file() or not dep.is_file():
        raise ValueError("isolated library metadata or dependency-info missing")
    return dep


def verify_sources(dep_text: str, role: str, target_os: str = "linux") -> set[str]:
    if target_os not in ("linux", "windows"):
        raise ValueError("unsupported target OS")
    normalized = dep_text.replace("\\", "/")
    sources = set(re.findall(r"(?:^|[\s/])crates/theia/src/([\w./-]+\.rs)(?=[:\s]|$)",
                             normalized, re.MULTILINE))
    sources.update(re.findall(r"(?:^|\s)src/([\w./-]+\.rs)(?=[:\s]|$)",
                              normalized, re.MULTILINE))
    required = set(REQUIRED[role])
    forbidden = FORBIDDEN[role]
    if target_os == "windows":
        required.update(WINDOWS_COMMON)
        if role == "client":
            required.update(WINDOWS_CLIENT)
    else:
        forbidden += tuple(WINDOWS_COMMON | WINDOWS_CLIENT) + WINDOWS_PREFIXES
    missing = required - sources
    if missing:
        raise ValueError("missing required role sources: " + ", ".join(sorted(missing)))
    leaked = {source for source in sources for prefix in forbidden
              if source == prefix or source.startswith(prefix + "/")}
    if leaked:
        raise ValueError("foreign runtime source in " + role + ": " + ", ".join(sorted(leaked)))
    return sources


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--role", choices=FORBIDDEN, required=True)
    parser.add_argument("--target-os", choices=("linux", "windows"), required=True)
    args = parser.parse_args()
    dep = library_dep_info(args.events, args.role)
    sources = verify_sources(dep.read_text(encoding="utf-8"), args.role, args.target_os)
    print(f"Verified isolated {args.target_os}/{args.role} compiler dependency-info: {len(sources)} sources")


if __name__ == "__main__":
    main()
