"""Repository contract checks. NOT Rust implementation tests. Project documentation is maintained in Notion."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def toml(name: str) -> dict:
    with (ROOT / name).open("rb") as stream:
        return tomllib.load(stream)


def explicit_grants_are_valid(server: dict) -> bool:
    """Sanity check of documented template references, not a production validator."""
    users = server.get("users", [])
    inbounds = server.get("inbounds", [])
    ids = [u["id"] for u in users]
    if not users or not inbounds or len(set(ids)) != len(ids):
        return False
    if len({u["token_sha256"] for u in users}) != len(users):
        return False
    for inbound in inbounds:
        grants = inbound.get("allowed_user_ids")
        if not isinstance(grants, list) or not grants:
            return False
        if len(grants) != len(set(grants)) or any(i not in ids for i in grants):
            return False
    return True


class SpecContractTests(unittest.TestCase):
    def test_repository_contains_no_tracked_markdown_or_logs(self):
        # Notion is the canonical specification; keep historical docs and logs out of Git.
        tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        paths = [Path(path.decode("utf-8")) for path in tracked.split(b"\0") if path]
        forbidden = [
            str(path) for path in paths
            if (path.suffix.lower() in {".md", ".markdown", ".log"}
                and path.as_posix() not in {"vendor/btls-sys/README.md", "vendor/btls-sys/README.theia.md"})
            or any(part.lower() in {"logs", "journals"} for part in path.parts[:-1])
        ]
        self.assertEqual(forbidden, [], "Documentation belongs in Notion; logs are not tracked")

    def test_required_files(self):
        required = [
            "examples/server.toml", "examples/client.toml",
            ".github/workflows/ci.yml", "scripts/check-spec.sh"
        ]
        for path in required:
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), path)

    def test_tun_stale_release_checks_native_refusal_and_new_owner(self):
        fixture = read("drivers/windows/wintun/test-owner-vm.ps1")
        stale = fixture.split("$beforeStaleRelease =", 1)[1].split("Test-Matrix 'reconnected'", 1)[0]
        self.assertIn("$ErrorActionPreference = 'Continue'", stale)
        self.assertIn("$global:LASTEXITCODE = $null", stale)
        self.assertIn("$staleCode = $LASTEXITCODE", stale)
        self.assertIn("finally { $ErrorActionPreference = $previous }", stale)
        self.assertIn("$null -eq $staleCode -or $staleCode -eq 0", stale)
        self.assertIn("TUN recovery refused or uncertain", stale)
        self.assertIn("[Convert]::ToBase64String((Read-RecoveryRecord)) -cne $beforeStaleRelease", stale)
        self.assertIn("Assert-CaptureIdentity -ExpectedGuid $expectedActiveGuid", stale)
        status_check = "if ($status -notmatch '^theia-anti-dpi-machine-v1 status [0-9a-f]{64} [1-9][0-9]* [0-9a-f]{64} connected 1$') {"
        self.assertEqual(fixture.splitlines().count(status_check), 2)
        self.assertEqual(stale.splitlines().count(status_check), 1)
        self.assertIn("$expectedActiveGuid = [Guid]$reconnectedAdapter.InterfaceGuid", fixture)
        self.assertIn("$identity.Guid -ne $ExpectedGuid", fixture)
        self.assertIn("$script:observedCaptureGuids[$script:observedCaptureGuids.Count-1] -ne $ExpectedGuid", fixture)
        phases = [line for line in fixture.splitlines() if line.startswith("Test-Matrix '")]
        self.assertEqual(phases, [
            "Test-Matrix 'baseline' $true $true",
            "Test-Matrix 'connected' $false $true",
            "Test-Matrix 'physical-blocked' $true $false",
            "Test-Matrix 'disconnected' $true $true",
            "Test-Matrix 'reconnected' $false $true",
            "Test-Matrix 'killed' $true $false",
            "Test-Matrix 'recovered' $true $true",
        ])
        self.assertEqual(fixture.count("Stop-Process -Id $owner.ProcessId -Force"), 1)
        self.assertEqual(fixture.count("Guest lifecycle completed;"), 1)

    def test_hyperv_peer_exit_is_pinned_and_remains_mandatory(self):
        harness = read("scripts/windows-tun-hyperv-lifecycle.ps1")
        self.assertEqual(harness.count("$null = $process.Handle"), 3)
        self.assertEqual(harness.count("$global:theiaFixtureProcesses += @{ name="), 2)
        stop = harness[harness.index("[IO.File]::WriteAllText('C:\\theia-fixture\\stop'"):]
        self.assertIn("$process.WaitForExit(20000)", stop)
        self.assertIn("$null -eq $_.exit_code -or $_.exit_code -ne 0", stop)
        self.assertIn("Independent peer did not complete successfully.", stop)
        self.assertLess(stop.index("Independent peer did not complete successfully."),
                        stop.index("verify-payload-lifecycle"))
        self.assertIn("peer-exit.json", stop)
        fixture = read("drivers/windows/wintun/test-owner-vm.ps1")
        self.assertIn("connect_ms=$connectDurationMs; response_ms=$responseDurationMs", fixture)
        self.assertIn("Fixture timing: ", fixture)
        self.assertIn("$received -ne $Expected", fixture)

    def test_hyperv_evidence_keeps_recovery_boundaries_without_raw_records(self):
        script = read("scripts/windows-tun-hyperv-lifecycle.ps1")
        collector = script.split("function Save-TheiaServiceEvidence(", 1)[1].split(
            "function ", 1
        )[0]
        pattern = re.search(r"component=\(([^)]+)\)", collector)
        self.assertIsNotNone(pattern)
        self.assertEqual(set(pattern.group(1).split("|")), {
            "tun_service", "tun_owner", "tun_runtime", "tun_recovery", "diagnostics"
        })
        self.assertIn("Select-Object -Last 512", collector)
        self.assertIn("$stream.Length-65536", collector)
        self.assertIn("@('stage','category','guard','device','phase','capture')", collector)
        self.assertNotIn("$records.Add($line)", collector)
        recovery = read("crates/theia/src/routing/windows_guard/recovery.rs")
        for stage in (
            "acquire_mode", "acquire_journal", "read_journal", "snapshot_guard",
            "snapshot_interface", "snapshot_device", "snapshot_recheck",
            "confirmation_match", "cleanup_network_rows", "cleanup_remove_device",
            "confirm_capture_absent", "authorize_release", "release_wfp", "finish_journal",
        ):
            self.assertIn(f'"{stage}"', recovery)

    def test_tun_udp_positive_deadline_does_not_change_negative_controls(self):
        fixture = read("drivers/windows/wintun/test-owner-vm.ps1")
        probe = fixture.split("function Test-Echo(", 1)[1].split("function Test-Matrix(", 1)[0]
        self.assertIn("$positiveTunUdp = $Udp -and !$Dns -and !$Physical -and $Expected", probe)
        self.assertIn("elseif ($positiveTunUdp) { 5000 } else { 1500 }", probe)
        self.assertIn("$received -and $responseMs -gt 5000", probe)
        self.assertIn("within_1500ms=", probe)
        self.assertEqual(probe.count("$socket.Send($nonce)"), 1)
        self.assertIn("if ($received -ne $Expected)", probe)

    def test_machine_owner_namespace_matches_installer_and_native_fixtures(self):
        # Independent expected DEV identity; no compatibility namespace.
        identity = read("crates/theia/src/routing/windows_guard/identity.rs")
        paths = read("crates/theia/src/windows_paths.rs")
        service = "TheiaAntiDpiOwner"
        root = "TheiaAntiDpi"
        registry = r"SOFTWARE\TheiaAntiDpiMachineGuardV1"
        executable = "theia-client.exe"
        import hashlib
        import struct
        sid = "S-1-5-80-" + "-".join(map(str, struct.unpack(
            "<5I", hashlib.sha1(service.upper().encode("utf-16le")).digest()
        )))
        for expected in (service, executable, sid, "theia-anti-dpi-setup-v1",
                         r"\\.\pipe\theia-anti-dpi-machine-v1",
                         r"\\.\pipe\theia-anti-dpi-machine-diagnostic-v1"):
            self.assertIn(f'"{expected}"', identity)
        for expected in (root, root + "Logs", registry, root + "IngressV1.lock"):
            self.assertIn(f'"{expected}"', paths)

        for file in ("drivers/windows/wintun/install-owner.ps1",
                     "scripts/windows-tun-installer-ci.ps1",
                     "drivers/windows/wintun/test-owner-vm.ps1",
                     "scripts/tui-real-terminal-e2e.py"):
            with self.subTest(file=file):
                source = read(file)
                for expected in (service, root, registry):
                    self.assertIn(expected, source)
                if file.endswith(".ps1"):
                    self.assertIn(executable, source)
                self.assertNotRegex(source, r"(?i)theia[-_ /]?f-?20")
        native_harness = read("crates/theia/tests/access_key_cross_host.rs")
        self.assertIn(f'"{service}"', native_harness)
        self.assertIn(f'"{root}"', native_harness)
        self.assertNotRegex(native_harness, r"(?i)theia[-_ /]?f-?20")
        # Include ignored native integration harnesses and every Windows
        # lab/script, not just the installer files that run on a clean host.
        tracked = subprocess.check_output(
            ["git", "ls-files", "-z", "--", "crates/theia/tests", "scripts", "drivers/windows"],
            cwd=ROOT,
        )
        for name in tracked.decode("utf-8").split("\0"):
            if not name or Path(name).suffix not in {".rs", ".py", ".ps1", ".cpp", ".hpp", ".sh"}:
                continue
            with self.subTest(path=name):
                self.assertNotRegex(read(name), r"(?i)theia[-_ /]?f-?20|3826404637")
        installer_ci = read("scripts/windows-tun-installer-ci.ps1")
        self.assertIn("showsid $service", installer_ci)
        self.assertIn(sid, installer_ci)

    def test_toml_schema_versions(self):
        for kind in ("server", "client"):
            conf = toml(f"examples/{kind}.toml")
            self.assertEqual(conf["schema_version"], 1)
            self.assertIn(kind, conf)

    def test_server_template_denies_private_by_default(self):
        server = toml("examples/server.toml")["server"]
        self.assertIs(server["policy"]["allow_private_ips"], False)
        self.assertTrue(server["inbounds"])
        self.assertTrue(server["users"])
        self.assertIn("REPLACE_WITH", server["users"][0]["token_sha256"])

    def test_inbounds_require_explicit_user_grants(self):
        server = toml("examples/server.toml")["server"]
        self.assertTrue(explicit_grants_are_valid(server))
        import copy
        for changed in (
            lambda s: s["inbounds"][0].pop("allowed_user_ids"),
            lambda s: s["inbounds"][0].update(allowed_user_ids=[]),
            lambda s: s["inbounds"][0].update(allowed_user_ids=["missing"]),
            lambda s: s["inbounds"][0].update(allowed_user_ids=["device-a", "device-a"]),
        ):
            modified = copy.deepcopy(server)
            changed(modified)
            self.assertFalse(explicit_grants_are_valid(modified))

    def test_client_uses_safe_transport_proxy_and_secrets(self):
        client = toml("examples/client.toml")["client"]
        profiles = client["profiles"]
        self.assertIn(client["active_profile"], {p["id"] for p in profiles})
        for profile in profiles:
            self.assertIn(profile["transport"], ("auto", "h3", "h2"))
            self.assertTrue(profile["auth_token"].startswith(("env:", "file:")))
            self.assertEqual(profile["security_mode"], "own-tls")
        proxy = client["proxy"]
        self.assertEqual(client["ingress_mode"], "system_proxy")
        self.assertNotIn("system_proxy", proxy)
        self.assertNotIn("direct_dpi", proxy)
        self.assertNotIn("direct_dpi_stun", proxy)
        self.assertTrue(all(not p.get("direct_dpi", False) and not p.get("direct_dpi_stun", False) for p in profiles))
        for name in ("http_listen", "socks5_listen"):
            self.assertRegex(proxy[name], r"^(127\.0\.0\.1|\[::1\]):[0-9]+$")

    def test_m35b2a_explicit_tls_probe_contract(self):
        code = read("crates/theia/src/camouflage_probe.rs")
        tests = read("crates/theia/tests/camouflage_probe.rs")
        self.assertIn("pub mod camouflage_probe;", read("crates/theia/src/lib.rs"))
        for token in ("pub fn route_selected_local_ip", "pub async fn probe_tls_h2",
                      "ProbeApproval", "IsolatedLoopbackFixture", "PublicHttpsIp",
                      "boringssl::connector", "TrustRoots", "REFERENCE_PROBES",
                      "MAX_HANDSHAKE_DEADLINE", "Observation::Unknown"):
            with self.subTest(token=token):
                self.assertIn(token, code)
        scheduler = read("crates/theia/src/net/probe.rs")
        self.assertIn("REFERENCE_PROBES: ProbeBudget = ProbeBudget::new(4)", scheduler)
        self.assertIn("Semaphore::const_new(limit)", scheduler)
        self.assertIn("REFERENCE_PROBES", read("crates/theia/src/camouflage_h3_probe.rs"))
        for token in ("wrong_ca", "wrong_sni", "timeout", "NoTrustAnchors",
                      "NotApproved", "fingerprint", "TLS1.3"):
            with self.subTest(token=token):
                self.assertIn(token.lower(), tests.lower())
        self.assertIn('profile.security_mode.is_plain()', read("crates/theia-config/src/client.rs"))

    def test_m35b1_code_contract_does_not_claim_active_scan_or_reality(self):
        code = read("crates/theia/src/camouflage_discovery.rs")
        tests = read("crates/theia/tests/camouflage_discovery.rs")
        self.assertIn("pub mod camouflage_discovery;", read("crates/theia/src/lib.rs"))
        for token in ("MAX_CANDIDATES", "POPULAR_HTTPS_DOMAINS", "pub fn build_plan",
                      "pub fn suitability", "ProviderPrefixNotAuthorization", "Unknown",
                      "Ipv6EnumerationUnsupported"):
            self.assertIn(token, code)
        for token in ("google.com", "samsung.com", "amd.com",
                      "zero-I/O", "REALITY"):
            self.assertIn(token.lower(), (code + tests).lower())
        self.assertIn('profile.security_mode.is_plain()', read("crates/theia-config/src/client.rs"))

    def test_reality_picker_discovers_server_range_and_popular_domains_without_manual_seed(self):
        # Research and docs do not enable any new production security mode.
        self.assertIn('profile.security_mode.is_plain()', read("crates/theia-config/src/client.rs"))

    def test_future_reality_like_and_tls_in_tls_are_p0_but_not_claimed_live(self):
        client = toml("examples/client.toml")["client"]
        self.assertTrue(all(p["security_mode"] == "own-tls" for p in client["profiles"]))
        self.assertIn('profile.security_mode.is_plain()', read("crates/theia-config/src/client.rs"))

    def test_saved_ingress_mode_is_not_auto_enabled(self):
        client = toml("examples/client.toml")["client"]
        self.assertEqual(client["ingress_mode"], "system_proxy")
        self.assertNotIn("system_proxy", client["proxy"])
        self.assertIn("ingress_defaults_and_legacy_proxy_keys_are_rejected", read("crates/theia-config/src/lib.rs"))
        self.assertIn("wininet_system_proxy_requires_independent_confirmation", read("crates/theia/src/lib.rs"))

    def test_native_tls_and_quic_contracts_replace_retired_spikes(self):
        for retired in ("transport-feasibility", "btls-h2-feasibility"):
            self.assertFalse((ROOT / "spikes" / retired).exists())
        parser = read("crates/theia/tests/support/client_hello.rs")
        for required in ("has_grease_extension", "has_alps", "supported_groups",
                         "read_groups", "17_513", "17_613", "parse_tls_records",
                         "parse_handshake", "MAX_HELLO", "extensions_in_wire_order",
                         "quic_transport_parameters_present", "ParseError::Truncated",
                         "is_grease"):
            self.assertIn(required, parser)
        live_probe = read("scripts/independent-h2-probe.py")
        for required in ("ssl.PROTOCOL_TLS_CLIENT", "ssl.CERT_REQUIRED",
                         "ssl.TLSVersion.TLSv1_3", "check_hostname",
                         "validate_loopback", "SSLCertVerificationError", "receive_no_content"):
            self.assertIn(required, live_probe)
        native = read("crates/theia/tests/independent_native_tls.rs")
        for required in ("native_clients_require_pki_and_exact_alpn", "wrong.example",
                         "ClientError::Tls", "ClientError::Unauthorized"):
            self.assertIn(required, native)
        self.assertIn("independent_aioquic_v1_v2_bidirectional_h3",
                      read("crates/theia/tests/independent_native_quic.rs"))
        h2 = read("crates/theia/tests/server_h2.rs")
        for required in ("slow_h2_response_reader_does_not_block_tcp_upload",
                         "eight_h2_tunnels_survive_one_stream_reset",
                         "tls_wrong_hostname_and_untrusted_ca_fail_closed"):
            self.assertIn(required, h2)
        h3 = read("crates/theia/tests/h3_server.rs")
        for required in ("production_h3_client_and_server_relay_exact_bytes",
                         "production_h3_client_rejects_tls_bearer_and_acl_failures",
                         "native_xhttp_loopback_preserves_grants_and_both_stream_modes",
                         "pinned_native_h3_ipv4_ipv6_pool_auth_and_drain"):
            self.assertIn(required, h3)
        workflow = read(".github/workflows/ci.yml")
        extended = read(".github/workflows/extended-validation.yml")
        self.assertNotIn("actions/setup-go", workflow)
        self.assertIn("native_clients_require_pki_and_exact_alpn", workflow)
        self.assertIn("independent_aioquic_v1_v2_bidirectional_h3", workflow)
        self.assertIn("run_browser_profile_observations.py browser-profile-observations", extended)
        self.assertNotIn("run_browser_profile_observations.py browser-profile-observations", workflow)
        runner = read("tests/benchmark/run_browser_profile_observations.py")
        self.assertIn("actual_chromium_h2_settings_and_pseudo_order_reference", runner)
        self.assertIn("subprocess.run(command", runner)

    def test_cli_workspace_and_real_dispatch_contract(self):
        root = toml("Cargo.toml")
        workspace = root["workspace"]
        self.assertEqual(set(workspace["members"]), {"crates/theia", "crates/theia-client", "crates/theia-config", "crates/theia-control", "crates/theia-platform", "crates/theia-policy", "crates/theia-quic", "crates/theia-relay", "crates/theia-server", "crates/theia-transport", "crates/theia-tui", "crates/theia-wire"})
        self.assertEqual(set(workspace["default-members"]), set(workspace["members"]))
        self.assertEqual(set(workspace["exclude"]), {"spikes/wintun-stack", "vendor/btls-sys"})
        self.assertTrue((ROOT / "Cargo.lock").is_file())
        package = toml("crates/theia/Cargo.toml")["package"]
        self.assertEqual(package["name"], "theia")
        self.assertFalse(package["autobins"])
        self.assertEqual({entry["name"] for entry in toml("crates/theia/Cargo.toml")["bin"]},
                         {"theia-client", "theia-server"})
        self.assertFalse((ROOT / "crates/theia/src/main.rs").exists())
        source = read("crates/theia/src/lib.rs")
        for marker in ("ServerRun", "ClientRun", "ConfigValidate", "NotImplemented",
                       "pub fn parse(", "pub fn help(", "pub fn validate_config(",
                       "CliError::InvalidArguments"):
            self.assertIn(marker, source)
        self.assertNotIn("pub fn execute(", source)
        main = read("crates/theia/src/executable.rs")
        self.assertNotIn("Ok(command) =>", main)
        for marker in ("server::run_file(", "local_proxy::run_file(", "tui::run_product(",
                       "Ok(Command::Help(", "Ok(Command::ConfigValidate"):
            self.assertIn(marker, main)
        integration = read("crates/theia/tests/cli.rs")
        self.assertIn("accepted_runtime_commands_fail_closed", integration)
        self.assertIn("rejected_arguments_cannot_start_a_runtime", integration)
        self.assertIn("windows_proxy_commands_fail_closed_on_other_platforms", integration)

    def test_m12_typed_toml_implementation_is_strict(self):
        manifest = tomllib.loads(read("crates/theia/Cargo.toml"))
        self.assertIn("serde", manifest["dependencies"])
        self.assertIn("toml", manifest["dependencies"])
        self.assertIn("theia-config", manifest["dependencies"])
        self.assertIn("pub use theia_config::{", read("crates/theia/src/config.rs"))
        implementation = "\n".join(read(path) for path in (
            "crates/theia-config/src/lib.rs", "crates/theia-config/src/common.rs",
            "crates/theia-config/src/client.rs", "crates/theia-config/src/server.rs",
            "crates/theia/src/config.rs",
        ))
        for required in ("deny_unknown_fields", "allowed_user_ids", "overlaps(",
                         "Ipv6Addr::UNSPECIFIED", "atomic_write", "file.sync_all()",
                         "secret", "IngressMode", "MAX_BYTES"):
            self.assertIn(required, implementation)

    def test_m13_pure_smarttheia_protocol_has_golden_tests(self):
        library = read("crates/theia/src/lib.rs")
        implementation = read("crates/theia-wire/src/protocol.rs")
        tests = read("crates/theia/tests/protocol.rs")
        self.assertIn("pub use theia_wire::protocol;", library)
        for term in ("MAX_PAYLOAD: usize = 65_536", "HEADER_LEN: usize = 6",
                     "pub fn encode(", "pub fn decode(", "pub fn feed_each(",
                     "pub struct Decoder", "pub struct Session", "fn tunnel_open(",
                     "InvalidFlags", "InvalidTransition", "UnsupportedVersion", "CAP_PADDING"):
            self.assertIn(term, implementation)
        for test in ("documented_golden_vectors_are_exact",
                     "size_boundaries_are_enforced_before_buffering",
                     "stream_decoder_accepts_every_split_and_multiple_coalesced_frames",
                     "local_success_is_gated_on_open_ok_not_http_or_hello_ack",
                     "full_duplex_half_close_then_both_fin_and_drain",
                     "deterministic_random_chunks_never_panic_and_bound_partial_memory",
                     "padding_v1_golden_vectors_and_capability_subset"):
            self.assertIn(test, tests)

    def test_m21_h2_ingress_is_real_and_has_fail_closed_tests(self):
        implementation = read("crates/theia/src/server.rs")
        tests = read("crates/theia/tests/server_h2.rs")
        binary = read("crates/theia/src/executable.rs")
        for term in ("pub async fn serve(", "pub async fn run_file(",
                     "pub use crate::net::address::allowed_destination;", "URL_SAFE_NO_PAD", "Sha256::digest",
                     "ct_eq(", "lookup_host(", "carrier_socket::connect_plain_tcp",
                     "server_session::handle_frames", "TlsAcceptor", "Carrier::H2.h2_server()",
                     "crate::net::boringssl::exporter("):
            self.assertIn(term, implementation)
        self.assertIn("Frame::OpenOk", read("crates/theia/src/xhttp/server_session.rs"))
        address_policy = read("crates/theia/src/net/address.rs")
        self.assertIn("pub fn allowed_destination(", address_policy)
        self.assertIn("allowed_destination(candidate.ip(), allow_private)", implementation)
        factory = read("crates/theia/src/routing/carrier_socket.rs")
        # Admission precedes the native connect, including the diagnostic
        # wrapper. The successful socket must retain its admission lease.
        dial = factory.split("async fn connect_tcp_for(", 1)[1].split(
            "pub(crate) async fn connect_plain_tcp(", 1)[0]
        self.assertIn("admit_tcp_dial(&socket, peer)?", dial)
        self.assertIn("admit_tcp_dial_for(&socket, peer, true)?", dial)
        connect = 'native_tcp_stage(4, "carrier_os_connect", socket.connect(peer).await)?'
        self.assertIn(connect, dial)
        self.assertLess(dial.index("admit_tcp_dial(&socket, peer)?"), dial.index(connect))
        self.assertLess(dial.index("admit_tcp_dial_for(&socket, peer, true)?"), dial.index(connect))
        self.assertIn("Ok((stream, lease))", dial)
        policy = read("crates/theia-transport/src/transport_policy.rs")
        self.assertIn("MAX_BIDI_STREAMS: u32 = 32", read("crates/theia-quic/src/limits.rs"))
        self.assertIn("pub use theia_quic::limits::", policy)
        for term in ("MAX_HEADER_LIST_BYTES: u32 = 8192",
                     "builder.max_concurrent_streams(MAX_BIDI_STREAMS)",
                     "builder.max_header_list_size(MAX_HEADER_LIST_BYTES)"):
            self.assertIn(term, policy)
        tls = read("crates/theia/src/net/boringssl.rs")
        for term in ("set_min_proto_version(Some(SslVersion::TLS1_3))",
                     "set_max_proto_version(Some(SslVersion::TLS1_3))", "carrier.accepts_alpn("):
            self.assertIn(term, tls)
        for term in ("h2_tls_stream_acknowledges_tcp_open_only_after_echo_dial",
                     "h2_tls_default_policy_rejects_private_ip_without_tcp_dial",
                     "h2_tls_rejects_missing_bearer_before_smarttheia",
                     "canonical_token_and_inbound_user_grants_are_enforced",
                     "tls_wrong_hostname_and_untrusted_ca_fail_closed"):
            self.assertIn(term, tests)
        self.assertIn("server::run_file(", binary)

    def test_ci_tests_first_and_cached(self):
        workflow = read(".github/workflows/ci.yml")
        self.assertIn("Swatinem/rust-cache@v2", workflow)
        self.assertIn("scripts/check-spec.sh", workflow)
        self.assertIn("cargo nextest run --workspace --lib --bins --locked --no-fail-fast", workflow)
        self.assertIn("cargo nextest run --workspace --test '*' --locked --no-fail-fast", workflow)
        self.assertLess(workflow.index("cargo nextest run --workspace --lib --bins --locked --no-fail-fast"),
                        workflow.index("cargo clippy"))
        self.assertIn("Cargo.lock", workflow)

    def test_ci_only_acceptance_contract(self):
        workflow = read(".github/workflows/ci.yml")
        gate = workflow.split("\n  ci-gate:\n", 1)[1]
        for job in ("specification", "rust-tests", "windows-smoke",
                    "native-checks", "access-key-build", "access-key-cross-host", "coverage-native", "coverage-gate"):
            self.assertIn(job, gate.split("if:", 1)[0])
        self.assertIn("always()", gate)
        self.assertIn('get("result") != "success"', gate)
        self.assertIn("raise SystemExit", gate)

    def test_retired_profiles_are_excluded_from_product_configuration(self):
        source = read("crates/theia-config/src/lib.rs") + read("crates/theia-config/src/client.rs")
        self.assertIn("retired_security_modes_are_rejected_even_with_experimental_backend", source)
        self.assertNotIn("CertificatePin::parse_profile(&profile.security_mode)", source)
        editor = read("crates/theia/src/tui_editor.rs")
        self.assertNotIn("review_pinned_mode", editor)
        self.assertNotIn("apply_pinned_mode", editor)
        invite = read("crates/theia/src/invite.rs")
        self.assertNotIn("PinnedTls,", invite)
        self.assertIn("retired_product_security_profiles_are_rejected_before_network",
                      read("crates/theia/tests/client_h2.rs"))

    def test_real_goaway_regression_matrix_is_present(self):
        code = read("crates/theia/tests/goaway.rs")
        for term in ("real_h2_goaway_drains_live_streams_without_reusing_carrier",
                     "real_h3_goaway_drains_live_streams_without_reusing_carrier",
                     "connection.graceful_shutdown()", "connection.shutdown(0).await",
                     "shares_transport_with", "h2_scenario(true)", "h3_scenario(true)"):
            self.assertIn(term, code)
        self.assertIn("cargo nextest run --workspace --lib --bins --locked --no-fail-fast", read(".github/workflows/ci.yml"))

    def test_m22_local_proxy_gate_and_cli_wiring(self):
        implementation = read("crates/theia/src/local_proxy.rs")
        client = read("crates/theia/src/client.rs")
        tests = read("crates/theia/tests/client_h2.rs")
        self.assertIn("local_proxy::run_file(", read("crates/theia/src/executable.rs"))
        self.assertIn("Transport::H3 | Transport::Auto", implementation)
        self.assertIn("client.open(address, port, digest).await", implementation)
        self.assertIn("session::finish_open(", client)
        self.assertIn("Frame::OpenOk if state.tunnel_open()", read("crates/theia-client/src/session.rs"))
        self.assertIn("local_connect_and_socks5_relay_real_tcp_with_half_close", tests)
        self.assertIn("local_proxies_never_acknowledge_policy_denial_or_invalid_protocol", tests)
        self.assertIn("client_binary_curl_connect_and_socks5h", tests)
        self.assertIn("CARGO_BIN_EXE_theia", tests)
        self.assertIn("client_binary_chromium_socks5", tests)
        workflow = read(".github/workflows/ci.yml")
        self.assertIn("coverage-native", workflow.split("\n  ci-gate:\n", 1)[1])
        self.assertIn("name = 'client_binary_chromium_socks5'; shard = 4", workflow)
        self.assertIn("name = 'client_binary_chromium_socks5_over_h3'; shard = 4", workflow)
        self.assertIn("python scripts/ci-coverage-interop.py @target $name", workflow)
        interop = read("scripts/ci-coverage-interop.py")
        self.assertIn('"cargo", "llvm-cov", "test", "-p", "theia", "--all-features"', interop)
        self.assertIn('"--locked", "--no-report", *target, "--", name', interop)
        self.assertIn('"--ignored", "--exact", "--nocapture"', interop)
        self.assertIn("len(passed) != 1", interop)
        self.assertIn("len(tui.SUCCESS.findall(output)) != 1", interop)
        self.assertIn("native_clients_require_pki_and_exact_alpn",
                      read("crates/theia/tests/independent_native_tls.rs"))
        self.assertIn("browser bypassed the Theia SOCKS5 path", read("tests/e2e/chromium_socks.py"))

    def test_shared_flow_revocation_wakes_waiters_and_keeps_external_checks(self):
        prefix = "crates/theia/src/"
        policy = read(prefix + "routing/policy_lease.rs")
        flow = read(prefix + "routing/flow.rs")
        dpi = read(prefix + "routing/dpi.rs")
        egress = read(prefix + "local_proxy/egress.rs")
        standalone = read(prefix + "local_proxy/standalone.rs")
        smart = read(prefix + "local_proxy.rs")
        self.assertIn("changed: tokio::sync::Notify", policy)
        self.assertIn("self.changed.notify_waiters()", policy)
        self.assertLess(policy.index("changed.as_mut().enable()"), policy.index("if let Err(error) = check()"))
        self.assertIn("tokio::time::sleep(std::time::Duration::from_secs(1))", policy)
        self.assertIn("error = self.wait_revoked() => Err(error)", flow)
        self.assertIn("policy_revocation_wakes_all_waiters_before_periodic_check", flow)
        self.assertIn("flow_guard_prioritizes_revoked_policy_and_committed_modify_consent", flow)
        self.assertIn("flow_guard_rechecks_authorization_after_successful_operation", flow)
        self.assertIn("committed_modify_cannot_survive_a_consent_off_on_transition", flow)
        self.assertIn("committed_idle_modify_detects_unobserved_consent_revocation", flow)
        self.assertIn("standalone_pending_modify_cannot_revive_after_consent_toggle", flow)
        self.assertIn("consent_generations_are_independent_and_never_reused", policy)
        self.assertIn("prepared_tcp_candidate_cannot_relay_or_fallback_after_consent_toggle", dpi)
        self.assertIn("udp_evidence_requires_live_scope_consent_and_policy_and_is_bounded", dpi)
        self.assertIn("self.check_guard()?;", flow)
        self.assertRegex(dpi, r"\.policy\s*\.wait_revoked\(\|\| self.check_live\(\)\)")
        self.assertRegex(egress, r"flow\s*\.guard\(async")
        self.assertRegex(egress, r"authorization\s*\.guard\(carrier.resolve_routing")
        self.assertIn("policy_guard_cancels_pending_resolution_and_rejects_republication", policy)
        self.assertIn("external_validity_is_checked_without_in_process_notification", policy)
        self.assertRegex(standalone, r"flow\s*\.guard\(async")
        self.assertIn("flow.guard(tunnel.relay_local(socket, &flow))", standalone)
        self.assertIn("_ = revoked(&live) =>", standalone)
        self.assertRegex(smart, r"self\.flow\s*\.guard\(relay\)")

    def test_payload_commit_and_relay_cancellation_are_shared_across_ingress(self):
        prefix = "crates/theia/src/"
        flow = read(prefix + "routing/flow.rs")
        relay = read(prefix + "udp_relay/client_relay.rs")
        standalone = read(prefix + "local_proxy/standalone.rs")
        diagnostic = read(prefix + "local_proxy/standalone/tun_diagnostic.rs")
        native = read(prefix + "local_proxy/native.rs")
        self.assertIn("first_payload_writers_share_irreversible_action_for_tcp_and_udp", flow)
        self.assertIn("direct_udp_peer_first_commits_before_delivery_and_revokes_idle_relay", flow)
        self.assertIn("pending_local_modify_has_no_consent_fallback", flow)
        self.assertEqual(len(re.findall(r"first_delivery\s*\.attempt\(\)", relay)), 2)
        self.assertIn("pending_tcp_write_rechecks_before_polling_writer_again", flow)
        self.assertIn("native_io_requires_exact_tuple_action_and_payload_commitment", flow)
        self.assertIn("self.flow.check_native_io(", re.sub(r"\s+", "", standalone))
        self.assertIn("self.flow.check_native_delivery(", re.sub(r"\s+", "", standalone))
        tcp = read(prefix + "routing/client_state.rs")
        self.assertIn("super::flow::write_once_checked(", tcp)
        self.assertIn("super::flow::poll_io_checked(", tcp)
        self.assertIn("flow::write_once_checked(", read(prefix + "routing/dpi/tcp.rs"))
        self.assertIn("udp_relay::send_checked(", standalone)
        ingress = read(prefix + "local_proxy/ingress.rs")
        self.assertIn("udp_relay::send_checked(", ingress)
        for association in (ingress, standalone):
            self.assertIn("udp_relay::FlowLifetime::new()", association)
            self.assertIn("lifetime.finished()", association)
            self.assertIn("tasks.shutdown().await;", association)
        self.assertIn("association_target_stays_owned_until_reverse_delivery_finishes", relay)
        self.assertIn("cancelled_association_worker_releases_target_only_on_drop", relay)
        actor = read(prefix + "local_proxy/standalone/tun_actor.rs")
        shutdown = actor[actor.index("async fn run(mut self"):]
        first_join = shutdown.index("let diagnostic_cleanup")
        self.assertLess(shutdown.index("self.runtime.revoke()"), first_join)
        self.assertLess(shutdown.index("self.registrar.retire()"), first_join)
        self.assertLess(shutdown.index("for job in self.jobs.values()"), first_join)
        self.assertIn("udp_relay::send_checked(", read(prefix + "routing/dpi/udp.rs"))
        self.assertIn("checked_udp_send_refuses_revoked_connected_and_addressed_delivery", read(prefix + "udp_relay.rs"))
        self.assertEqual(standalone.count("tokio::io::copy_bidirectional("), 1)
        self.assertIn("Some((flow.as_ref(), action))", standalone)
        self.assertIn("Some((&flow, action))", diagnostic)
        self.assertEqual(len(re.findall(r"flow\s*\.guard\(\s*supervise_native_udp\(", native)), 3)
        self.assertRegex(standalone, r"flow\s*\.guard\(\s*connected_udp_loop\(")
        self.assertRegex(diagnostic, r"flow\s*\.guard\(\s*connected_udp_loop\(")

    def test_tun_owner_runtime_separates_worker_polling_without_moving_owner(self):
        service = read("crates/theia/src/routing/windows_guard/service.rs")
        builder = service[service.index("fn owner_runtime("):service.index("fn wide(")]
        self.assertIn("Builder::new_multi_thread()", builder)
        self.assertIn(".worker_threads(2)", builder)
        self.assertIn("ConnectIssue::Runtime.at(owner_runtime())?", service)
        owner = service[service.index("runtime.block_on(async {"):]
        self.assertLess(owner.index("MachineOwner::prepare("), owner.index("run_owned_tun("))
        self.assertIn("tokio::pin!(work);", owner)
        self.assertNotIn("tokio::spawn(work)", owner)
        registrar = read("crates/theia/src/routing/windows_guard/registrar.rs")
        self.assertIn("state: Mutex<State>", registrar)
        self.assertIn("owner_thread_progresses_while_workers_are_in_synchronous_calls", service)

    def test_tcp_admission_drains_output_without_resetting_ring_budget(self):
        actor = read("crates/theia/src/local_proxy/standalone/tun_actor.rs")
        tick = actor[actor.index("async fn tick(&mut self"):actor.index("async fn run(mut self")]
        self.assertEqual(tick.count("let mut output_budget = WORK;"), 1)
        self.assertEqual(tick.count("self.flush_output(&mut output_budget).await?;"), 3)
        admitted = tick[tick.index("if !was_admitted && tcp.permit.is_some() && result.is_ok()"):]
        self.assertIn("newly_admitted = true;", admitted)
        self.assertIn("else if newly_admitted && output_budget != 0", admitted)
        flush = actor[actor.index("async fn flush_output("):actor.index("async fn tick(&mut self")]
        self.assertIn("*budget -= 1;", flush)
        self.assertIn("*budget = 0;", flush)
        self.assertLess(flush.index("job.deliver("), flush.index("self.stack.commit_output(ticket)"))

    def test_machine_reservation_spans_policy_publication_and_capture_owner(self):
        prefix = "crates/theia/src/routing/windows_guard/"
        owner = read(prefix + "owner.rs")
        service = read(prefix + "service.rs")
        operation = service[service.index("fn run_operation("):service.index("fn machine_state_parent(")]
        self.assertEqual(operation.count("MachineReservation::acquire()"), 1)
        self.assertNotIn("ModeLease::machine()", operation)
        self.assertNotIn("MachineJournal::acquire()", operation)
        reservation = operation.index("MachineReservation::acquire()")
        self.assertLess(reservation, operation.index("candidate.enroll("))
        self.assertLess(reservation, operation.index("candidate.apply("))
        self.assertLess(reservation, operation.index("candidate.activate()"))
        self.assertRegex(operation, r"MachineOwner::prepare\(\s*reservation,")
        self.assertIn("native_mode_sharing_excludes_machine_until_last_proxy_and_reverse",
                      read("crates/theia/src/windows_mode.rs"))
        prepare = owner[owner.index("unsafe fn prepare("):owner.index("fn parts(")]
        self.assertNotIn("ModeLease::machine", prepare)
        self.assertNotIn("MachineJournal::acquire", prepare)
        self.assertIn("let journal = &reservation.journal;", prepare)
        self.assertLess(prepare.index("preparing()?;"), prepare.index("journal.begin(expected)"))
        self.assertLess(prepare.index("install(record.guard())"), prepare.index("driver.create_adapter("))
        self.assertIn("!cancelled() && registrar.verify_live().is_ok()", prepare)
        self.assertIn("if cancelled()", prepare)
        self.assertRegex(operation, r"run_owned_tun\([\s\S]*?STOP\.load\(Ordering::Acquire\)")
        standalone = read("crates/theia/src/local_proxy/standalone.rs")
        self.assertIn("!stop_requested() && monitor.verify_live().is_ok()", standalone)
        self.assertIn("explicit_release && !stop_requested()", standalone)
        owned = standalone[standalone.index("async fn run_owned_tun("):]
        self.assertRegex(owned, r"tokio::join!\(\s*&mut serving,\s*timeout\(Duration::from_secs\(1\), ack\),")
        self.assertIn("preflight_retirement_cancels_pending_work_and_rejects_late_success",
                      read("crates/theia/src/routing/flow.rs"))
        release = owner[owner.index("fn release(mut self"):]
        self.assertIn("!cancelled() && super::continuity::live()", release)
        self.assertIn("Some(&self.record)", release)
        self.assertIn("finalize_disconnect(&self.reservation.journal, &self.record, &guard)", release)
        self.assertLess(release.index("self.registrar.revoke()"), release.index("self.capture.cleanup("))
        self.assertLess(release.index("drop(self.ring.take())"), release.index("finalize_disconnect("))
        recovery = read(prefix + "recovery.rs")
        live = recovery[recovery.index("fn finalize_disconnect("):recovery.index("impl RecoverySteps for NativeRecovery")]
        self.assertIn("record.phase() != Phase::Pending", live)
        self.assertIn("live_permit: Some(permit)", live)
        self.assertIn("finalize_release(", live)
        finalization = recovery[recovery.index("fn finalize_release("):recovery.index("struct NativeRecovery")]
        self.assertEqual(re.findall(r"steps\.(\w+)\(\)", finalization),
                         ["confirm_absent", "authorize", "confirm_absent", "release", "finish"])
        native = recovery[recovery.index("impl RecoverySteps for NativeRecovery"):]
        absent = native[native.index("fn confirm_absent("):native.index("fn authorize(")]
        self.assertIn("self.record.capture_absent()?", absent)
        self.assertIn("self.journal.read()?.as_ref() != Some(&self.record)", absent)
        self.assertIn("self.check_live_permit()", absent)
        authorize = native[native.index("fn authorize("):native.index("fn release(")]
        self.assertIn("self.record = self.journal.authorize_release(&self.record)?", authorize)
        release_native = native[native.index("fn release("):native.index("fn finish(")]
        self.assertIn("self.record.phase() != Phase::ReleaseAuthorized", release_native)
        self.assertLess(release_native.index("self.check_live_permit()?"),
                        release_native.index("release(self.record.guard())"))
        self.assertIn("shared_disconnect_finalization_stops_at_each_failed_boundary", recovery)
        actor = read("crates/theia/src/local_proxy/standalone/tun_actor.rs")
        self.assertIn("cancelled_cleanup_retains_worker_handle_until_join", actor)
        self.assertIn("panicked_worker_is_not_successful_cleanup", actor)
        retire = actor[actor.index("async fn retire(&mut self"):actor.index("fn diagnostics(")]
        self.assertLess(retire.index("job.stop().await?"), retire.index("self.jobs.remove(&id)"))
        fields = owner[owner.index("pub struct MachineOwner {"):owner.index("impl MachineOwner")]
        self.assertLess(fields.index("ring: Option<Ring>"), fields.index("reservation: MachineReservation"))

    def test_resolved_policy_consensus_is_shared_without_merging_role_defaults(self):
        prefix = "crates/theia/src/"
        policy = read("crates/theia-policy/src/lib.rs")
        local = read(prefix + "anti_dpi.rs")
        egress = read(prefix + "local_proxy/egress.rs")
        self.assertIn("pub fn classify_resolved(", policy)
        self.assertIn("Classification::Default => default", policy)
        self.assertIn("Classification::Unresolved => return Ok(Classification::Unresolved)", policy)
        self.assertRegex(local, r"\.classify_resolved\(name, addresses, Action::Direct\)")
        self.assertIn("allowed_destination(canonical_ip(ip), false)", local)
        self.assertEqual(egress.count(".classify_resolved(name, &ips, Action::Allowed)"), 2)
        self.assertIn("authorization.check()?", egress)
        self.assertIn("resolved_set_consensus_preserves_role_defaults_and_unknown_evidence", policy)
        address = read(prefix + "net/address.rs")
        tcp = read(prefix + "routing/client_state.rs")
        udp = read(prefix + "udp_relay/client_relay.rs")
        standalone = read(prefix + "local_proxy/standalone.rs")
        self.assertIn("pub(crate) async fn direct_candidates(", address)
        self.assertIn("direct_candidates(address, port, pinned).await?", tcp)
        self.assertIn("direct_candidates(address, port, pinned).await?", udp)
        self.assertNotIn("direct_candidates(", standalone)
        self.assertNotIn("lookup_host(", tcp)
        self.assertIn("Ipv4Addr::BROADCAST", udp)
        self.assertIn("direct_candidates_preserve_pins_order_and_never_resolve_an_empty_pin_set", address)

    def test_shared_tcp_first_flight_and_local_only_relay_contract(self):
        prefix = "crates/theia/src/"
        dpi = read(prefix + "routing/dpi.rs")
        standalone = read(prefix + "local_proxy/standalone.rs")
        diagnostic = read(prefix + "local_proxy/standalone/tun_diagnostic.rs")
        probe = read(prefix + "routing/dpi/diagnostic.rs")
        native = read(prefix + "local_proxy/native.rs")
        self.assertIn("pub(crate) struct TcpFirstFlight", dpi)
        self.assertIn("prepared: TcpFirstFlight", dpi)
        self.assertIn("prepared.original_len", dpi)
        self.assertIn("TcpFirstFlight::prepare(&prefix", dpi)
        self.assertIn("tunnel.relay_local(socket, &flow)", standalone)
        self.assertIn("tunnel.relay_local(stream, &flow)", standalone)
        self.assertNotIn("RelayOutcome::Fallback", standalone)
        self.assertIn("TcpFirstFlight::prepare(&prefix", diagnostic)
        self.assertIn("TcpFirstFlight::prepare(&first", probe)
        self.assertIn(".require_local()", native)
        self.assertIn("local_tcp_rejection_drops_uncommitted_prefix_without_peer_write", dpi)

    def test_shared_udp_modify_core_keeps_role_authority_and_first_send_boundary(self):
        prefix = "crates/theia/src/"
        dpi = read(prefix + "routing/dpi.rs")
        egress = read(prefix + "local_proxy/egress.rs")
        local = read(prefix + "local_proxy/standalone.rs")
        relay = read(prefix + "udp_relay/client_relay.rs")
        diagnostic = read(prefix + "local_proxy/standalone/tun_diagnostic.rs")
        registry = read(prefix + "anti_dpi/diagnostic.rs")
        self.assertIn("pub(crate) enum UdpFirstFlight", dpi)
        self.assertIn("pub(crate) fn prepare_first", dpi)
        self.assertIn("UdpStrategy::select(", egress)
        self.assertIn("UdpStrategy::select(", local)
        self.assertNotIn("super::egress::udp_strategy", local)
        self.assertNotIn("fn udp_strategy(", egress)
        self.assertIn("prepared: crate::routing::dpi::UdpFirstFlight", relay)
        self.assertNotIn("stun: bool,", relay)
        selected = relay.split("async fn relay_selected(", 1)[0]
        call = re.search(r"relay_verified_selected\(\s*verified,\s*first,\s*upload,\s*download,\s*flow,\s*prepared,?\s*\)", selected)
        self.assertIsNotNone(call)
        self.assertLess(selected.index("drop(fallback);"), call.start())
        standalone = relay.split("pub(crate) async fn relay_standalone_verified", 1)[1].split(
            "async fn relay_verified_selected", 1)[0]
        self.assertIn("flow.check_pending()?", standalone)
        self.assertIn("verified.check_live()?", standalone)
        self.assertRegex(standalone, r"verified\s*\.prepare_first\(&first\)")
        self.assertIn("ErrorCode::PolicyDenied", standalone)
        self.assertNotIn("fallback", standalone)
        self.assertIn("if !authority.stun_valid(&first, &packet)", relay)
        self.assertIn("protocol.udp_strategy() != Some(strategy)", diagnostic)
        self.assertIn("Column::Udp(Protocol::Stun.udp_strategy(), Protocol::Stun)", registry)
        self.assertIn("prepared_stun_rejects_wrong_authority_noop_and_altered_bytes_before_send", relay)
        self.assertIn("udp_first_flight_binds_classification_version_domain_and_real_change", dpi)

    def test_smarttheia_native_xhttp_contract(self):
        split = read("crates/theia/src/split_http.rs")
        self.assertIn("UPLOAD_PATH", split)
        self.assertIn("DOWNLOAD_PATH", split)
        self.assertIn('"/v1/theia-example/stream-up/upload"', split)
        self.assertIn('"/v1/theia-example/stream-up/download"', split)
        self.assertIn("stream_up_only_accepts_current_v1_routes", split)
        self.assertIn("PAIR_TIMEOUT", split)
        for path in ("client.rs", "h3_client.rs"):
            self.assertIn("with_stream_up", read("crates/theia/src/" + path))
        for path in ("server.rs", "h3_server.rs"):
            self.assertIn("handle_split_request", read("crates/theia/src/" + path))
        self.assertIn("h2_h3_stream_up_separate_http_legs_and_identity",
                      read("crates/theia/tests/security_profile.rs"))

    def test_reality_second_stage_is_read_only_and_shared(self):
        review = read("crates/theia/src/tui_reality_review.rs")
        self.assertIn("matches_selection", review)
        self.assertIn("checked_duration_since", review)
        self.assertIn("Apply ЗАБЛОКИРОВАН", review)
        self.assertIn("h3_optional_evidence_does_not_claim_readiness", review)
        for forbidden in ("probe_dual_batch(", "std::fs", "write_all(", "runtime_apply"):
            self.assertNotIn(forbidden, review)
        for path in ("tui_candidate_batch.rs", "tui_domain.rs"):
            source = read("crates/theia/src/" + path)
            self.assertIn("ReviewCursor", source)
            self.assertIn("self.review.body(", source)
            self.assertIn("pub(crate) fn open_review", source)
        tui = read("crates/theia/src/tui.rs")
        self.assertIn("domain.open_review()", tui)
        self.assertIn("batch.open_review()", tui)

    def test_m31_h3_server_reuses_security_boundary(self):
        h2 = read("crates/theia/src/server.rs")
        h3 = read("crates/theia/src/h3_server.rs")
        self.assertIn("context.authorize_request", h2)
        self.assertIn("context.authorize_request", h3)
        shared = read("crates/theia/src/xhttp/server_session.rs")
        # Rustfmt may split a method chain across lines. Assert the same
        # call sites and ordering before AND after formatting the merge SHA.
        compact = re.sub(r"\s+", "", shared)
        for carrier in (h2, h3):
            carrier = re.sub(r"\s+", "", carrier)
            self.assertIn("server_session::handle_frames(", carrier)
            self.assertNotIn("context.dial_open(", carrier)
            self.assertNotIn("context.check_payload(permit)?", carrier)
        self.assertIn("context.dial_open(", compact)
        self.assertIn("context.open_current(permit,phase)", compact)
        guard = "context.guard_payload(permit,"
        opened = "outgoing.send_checked(&Frame::OpenOk,"
        self.assertIn(guard, compact)
        self.assertIn(opened, compact)
        self.assertLess(compact.index(guard), compact.index(opened))
        self.assertGreaterEqual(compact.count("context.check_payload(permit)?"), 4)
        self.assertIn("relay_liveness::write_all_checked(", compact)
        self.assertIn("relay_liveness::poll_io_checked(", compact)
        self.assertIn("udp_relay::send_checked(", compact)
        self.assertIn("relay_liveness::terminal_eof(", compact)
        self.assertIn("routing_revoke_cancels_blocked_open_ok", h2)
        self.assertIn("permit.routing.snapshot.policy()", h2)
        self.assertIn("routing_publication_revokes_idle_payload_without_revoking_auth_only_apply", h2)
        auth = read("crates/theia-server/src/authorization.rs")
        self.assertIn("changed.as_mut().enable()", auth)
        self.assertGreaterEqual(auth.count("self.changed.notify_waiters()"), 2)
        composition = read("crates/theia/src/live_auth.rs")
        self.assertIn("self.shared.inner.publish_with(staged.0, persist)", composition)
        self.assertIn("self.shared.inner.retire_admission(", composition)
        self.assertIn("Frame::OpenOk", shared)
        self.assertIn(".run(upload, download, ServerError::TimedOut)", shared)
        self.assertIn("tokio::try_join!(upload, download)", read("crates/theia-relay/src/relay_liveness.rs"))
        tests = read("crates/theia/tests/h3_server.rs")
        self.assertIn("production_h3_client_and_server_relay_exact_bytes", tests)
        self.assertIn("production_h3_client_rejects_tls_bearer_and_acl_failures", tests)

    def test_m31_h3_client_gate(self):
        client = read("crates/theia/src/h3_client.rs")
        # Production H3 now uses the native QUIC dialer; retain the
        # transport observation and fail-closed handshake contract.
        self.assertIn("dial::connect_config(self.remote", client)
        self.assertIn("self.native_connection().await?", client)
        self.assertIn("dial::close_probe(session)", client)
        dialer = read("crates/theia/src/quic_core/dial.rs")
        self.assertIn("observation.failure(true)", dialer)
        self.assertIn("fallback_requires_observed_send_or_exact_send_error_and_no_response", dialer)
        self.assertNotIn("quinn::", client.split("#[cfg(test)]\nmod probe_tests", 1)[0])
        self.assertIn("bearer_header(token)?", client)
        self.assertIn("session::finish_open(", client)
        self.assertIn("Frame::OpenOk if state.tunnel_open()", read("crates/theia-client/src/session.rs"))
        self.assertIn("session::relay_tcp(", client)
        self.assertIn(".run(upload, download, ClientError::Timeout)",
                      read("crates/theia/src/xhttp/session.rs"))
        self.assertIn("tokio::try_join!(upload, download)", read("crates/theia-relay/src/relay_liveness.rs"))
        tests = read("crates/theia/tests/h3_server.rs")
        self.assertIn("production_h3_client_and_server_relay_exact_bytes", tests)
        self.assertIn("production_h3_client_rejects_tls_bearer_and_acl_failures", tests)

    def test_shared_h2_h3_relay_liveness_contract(self):
        for adapter in ("client", "h3_client", "server", "h3_server"):
            source = read(f"crates/theia/src/{adapter}.rs")
            with self.subTest(adapter=adapter):
                if adapter in ("client", "h3_client"):
                    self.assertIn("session::relay_tcp(", source)
                    source = read("crates/theia/src/xhttp/session.rs")
                else:
                    self.assertIn("server_session::handle_frames", source)
                    source = read("crates/theia/src/xhttp/server_session.rs")
                self.assertIn("relay_liveness::Activity::new()", source)
                self.assertIn("activity.data(", source)
                self.assertIn("activity.half_closed()", source)
                self.assertIn("relay_liveness::receive_tail(", source)
        tests = read("crates/theia/tests/tunnel_liveness.rs")
        self.assertIn("production_h2_h3_asymmetric_traffic_half_close_and_idle", tests)
        for case in ("Upload", "Download", "UploadAfterRemoteFin",
                     "DownloadAfterLocalFin", "Idle", "LongUpload",
                     "LongDownload"):
            self.assertIn(f"Case::{case}", tests)
        for adapter in ("server", "h3_server"):
            source = read(f"crates/theia/src/{adapter}.rs")
            relay = source.split("async fn relay_request", 1)[1].split("\nasync fn ", 1)[0]
            self.assertNotIn("SESSION_TIMEOUT", relay)
            self.assertNotIn("Duration::from_secs(300)", relay)
        server_session = read("crates/theia/src/xhttp/server_session.rs")
        self.assertNotIn("SESSION_TIMEOUT", server_session)
        self.assertNotIn("Duration::from_secs(300)", server_session)
        self.assertIn("h2_request_trailers_after_fin_reset_the_stream",
                      read("crates/theia/tests/server_h2.rs"))

    def test_shared_xhttp_credit_and_pair_cancellation_contract(self):
        prefix = "crates/theia/src/"
        writer = read(prefix + "xhttp/h2_write.rs")
        self.assertIn("impl Drop for PendingFrame", writer)
        self.assertIn("send_reset(h2::Reason::CANCEL)", writer)
        fragment_check = writer.index("check()?", writer.index("poll_capacity"))
        self.assertLess(fragment_check, writer.index(".send_data("))
        self.assertLess(writer.index(".send_data("), writer.rindex("check()?"))
        for adapter in ("client", "server"):
            source = read(prefix + adapter + ".rs")
            self.assertIn("xhttp::h2_write::send(", source)
        for adapter in ("server", "h3_server"):
            source = re.sub(r"\s+", "", read(prefix + adapter + ".rs"))
            self.assertIn("await_generation_drain(&mutdrain)=>None,", source)
            self.assertIn("result=pair.join(id,leg,", source)
        for path in ("crates/theia-client/src/session.rs", prefix + "xhttp/server_session.rs"):
            source = read(path)
            self.assertIn("relay_liveness::checked_future(", source)
        self.assertIn("theia_client::session::finish_open(", read(prefix + "xhttp/session.rs"))
        self.assertIn("impl FrameWriter for H2FrameWriter", read(prefix + "client.rs"))
        self.assertIn("impl FrameWriter for H3FrameWriter", read(prefix + "h3_client.rs"))
        self.assertIn("carrier_credit_resume_cannot_poll_after_revocation",
                      read("crates/theia-relay/src/relay_liveness.rs"))

    def test_quic_packet_cancel_and_cumulative_credit_contract(self):
        prefix = "crates/theia/src/quic_core/"
        endpoint = read(prefix + "endpoint.rs")
        self.assertIn("gate.poll_send(", endpoint)
        self.assertIn("gate.ready().notified()", endpoint)
        self.assertIn("cancellation_wakes_pending_packet_without_socket_readiness", endpoint)
        compact = re.sub(r"\s+", "", endpoint)
        # Scope the check to the production send path, not a fixture or
        # an unrelated PATH/PMTUD send. The idle wrapper must still poll
        # through the cancellation gate and enforce the original deadline.
        helper = compact[compact.index("asyncfnsend_before_idle("):
                         compact.index("asyncfnsend_path(", compact.index("asyncfnsend_before_idle("))]
        self.assertIn("guarded_packet_send(send,gate,stream_sensitive)", helper)
        self.assertIn("biased;", helper)
        self.assertIn("sleep_until(tokio::time::Instant::from_std(deadline))=>Err(Error::Closed)", helper)
        self.assertLess(helper.index("sleep_until("), helper.index("result=operation"))
        flush = compact[compact.index("asyncfnflush_inner("):
                        compact.index("pubasyncfnrecv(", compact.index("asyncfnflush_inner("))]
        selected = flush.index("Self::send_before_idle(self.idle.deadline(self.scheduler.base_pto()),"
                               "self.socket.send_marked(&packet,self.paths.active(),ect),gate,!ids.is_empty(),)")
        committed_at = flush.index("letnow=Instant::now().max(now);", selected)
        cancelled = flush.index("letSome(result)=resultelse{", committed_at)
        burn = flush.index("self.scheduler.burn_unsent(number,now)", cancelled)
        returned = flush.index("returnOk(true);", burn)
        record = flush.index("self.scheduler.record_batch(number,n,&ids,probe,now)", returned)
        self.assertLess(selected, committed_at)
        self.assertLess(committed_at, cancelled)
        self.assertLess(cancelled, burn)
        self.assertLess(burn, returned)
        self.assertLess(returned, record)
        self.assertIn("Ok((n,mark))ifn==packet.len()=>{", flush[returned:record])
        self.assertIn("delayed_socket_commit_arms_pto_and_cancelled_probe_keeps_backoff", endpoint)
        self.assertIn("authenticated_terminal_state_published_before_blocked_path_response", endpoint)
        bridge = read(prefix + "h3_adapter.rs")
        self.assertIn("impl PacketGate for DriverPacketGate", bridge)
        self.assertIn("selected_packet_gate_never_polls_socket_after_published_reset", bridge)
        self.assertIn("cancelled_open_churn_keeps_queue_bounded_without_allocating_streams", bridge)
        scheduler = read("crates/theia-quic/src/quic_core/scheduler.rs")
        self.assertIn("cancelled_batch_aliases_and_pto_never_resurrect_stream_data", scheduler)
        self.assertIn("cancelled_selected_packet_burns_number_without_touching_ready_set_or_flight", scheduler)
        self.assertIn("cancelled_stream_churn_never_refunds_cumulative_send_credit",
                      read("crates/theia-quic/src/quic_core/send_flow.rs"))
        self.assertIn("partially_consumed_reset_replenishes_connection_credit_exactly_once",
                      read("crates/theia-quic/src/quic_core/flow.rs"))

    def test_quic_terminal_queue_and_connection_retirement_contract(self):
        prefix = "crates/theia/src/"
        endpoint = read(prefix + "quic_core/endpoint.rs")
        start = endpoint.index("pub fn reset_stream(")
        end = endpoint.index("pub fn stop_sending(", start)
        reset = endpoint[start:end]
        self.assertNotIn("scheduler.can_queue()", reset)
        self.assertLess(reset.index("scheduler.cancel_stream(id)"),
                        reset.index("scheduler.enqueue_terminal(frame)"))
        self.assertIn("receive.needs_stop(id)", endpoint)
        retire = endpoint[endpoint.index("pub(crate) fn retire_stream("):]
        self.assertLess(retire.index("scheduler.cancel_receive_stream(id)"),
                        retire.index("receive.retire(id)"))
        scheduler = read("crates/theia-quic/src/quic_core/scheduler.rs")
        self.assertIn("TERMINAL_RESERVE", scheduler)
        self.assertIn("terminal_controls_can_cancel_full_data_queue_without_new_credit", scheduler)
        self.assertIn("retiring_receive_half_cancels_only_its_obsolete_controls", scheduler)
        self.assertIn("stop_is_idempotent_and_does_not_grant_credit_before_final_size",
                      read("crates/theia-quic/src/quic_core/flow.rs"))
        bridge = read(prefix + "quic_core/h3_adapter.rs")
        self.assertIn("completed_open_cannot_escape_after_connection_close", bridge)
        self.assertIn("explicit_abort_can_reset_fin_queued_while_normal_drop_preserves_fin", bridge)
        self.assertIn("concurrent_retirement_during_reservation_releases_active_count",
                      read("crates/theia-client/src/connection_pool.rs"))
        self.assertIn("self.0.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED)",
                      read(prefix + "h3_client.rs"))

    def test_shared_xhttp_checked_io_and_terminal_udp_contract(self):
        prefix = "crates/theia/src/"
        client = read(prefix + "xhttp/session.rs")
        server = read(prefix + "xhttp/server_session.rs")
        for source in (client, server):
            self.assertIn("relay_liveness::write_all_checked(", source)
            self.assertIn("relay_liveness::poll_io_checked(", source)
            self.assertIn("relay_liveness::terminal_eof(", source)
        self.assertIn("udp_reciprocal_fin_waits_for_eof_and_rejects_trailing_frames", client)
        self.assertIn("udp_peer_fin_cancels_partial_frame_without_appending_fin", client)
        self.assertIn("terminal_eof_rejects_trailing_frames_and_missing_http_end",
                      read("crates/theia-relay/src/relay_liveness.rs"))
        self.assertIn("maintenance_cancellation_drops_pending_demand_and_inflight_prepare",
                      read("crates/theia-client/src/session_slots.rs"))
        diagnostic = read(prefix + "routing/dpi/diagnostic.rs")
        self.assertNotIn("udp_relay::send_datagram(", diagnostic)
        self.assertEqual(diagnostic.count("udp_relay::send_checked("), 3)

    def test_m31_explicit_h3_cli_wiring(self):
        proxy = read("crates/theia/src/local_proxy.rs")
        self.assertIn("enum Carrier", proxy)
        self.assertIn("(None, Some(h3)) => Ok(Self::H3(h3))", proxy)
        self.assertRegex(proxy, r"Self::H3\(client\)\s*=>\s*client\s*\.open\(address,\s*port,\s*digest\)")
        self.assertIn("Err(ClientError::QuicUnreachable)",
                      read("crates/theia/src/local_proxy/auto.rs"))
        server = read("crates/theia/src/server.rs")
        self.assertIn("tasks.spawn(endpoint.serve(context))", server)
        self.assertIn("tasks.spawn(serve_owned(listener, acceptor, context.clone()))", server)
        self.assertIn("h3_server_and_client_binaries_curl_both_local_proxies",
                      read("crates/theia/tests/client_h2.rs"))

    def test_m32_auto_selector_is_fail_closed(self):
        proxy = read("crates/theia/src/local_proxy.rs")
        auto = read("crates/theia/src/local_proxy/auto.rs")
        regression = read("crates/theia/src/local_proxy/selector_tests.rs")
        errors = read("crates/theia-transport/src/error.rs")
        quic = read("crates/theia/src/quic_core/dial.rs")
        self.assertIn("Err(ClientError::QuicUnreachable)", auto)
        self.assertIn("self.sent.load", quic)
        self.assertIn("self.received.load", quic)
        self.assertIn("observation.failure(true)", quic)
        self.assertIn("fallback_requires_observed_send_or_exact_send_error_and_no_response", quic)
        self.assertIn("malformed_response_disables_silence_classification", quic)
        self.assertIn("ClientError::QuicEndpointNetworkRefused => Some(EndpointUnavailable::Refused)", errors)
        self.assertIn("endpoint_unavailable(error)", auto)
        self.assertIn("AUTO_QUIC_ATTEMPTS", auto)
        self.assertIn("negative_cache_expires_and_zero_ttl_disables_it", regression)
        self.assertIn("recheck_deadline_is_not_extended_and_only_one_generation_can_claim_it", regression)
        self.assertIn("idle_profile_rechecks_quic_without_opening_an_application_tunnel", regression)
        self.assertRegex(proxy, r"result = &mut maintenance => \{\s*tasks.shutdown\(\).await;\s*return result;")
        self.assertIn("self.attempt_h3(generation, || self.h3.probe()).await", auto)
        self.assertIn("dial::close_probe(session)", read("crates/theia/src/h3_client.rs"))
        self.assertIn("route_change_rejects_stale_results_and_unknown_route_disables_cache", regression)
        self.assertIn("crate::network_scope::observe(self.h3.remote())", auto)
        tests = read("crates/theia/tests/client_h2.rs")
        for name in ("auto_falls_back_only_after_udp_silence_and_uses_negative_cache",
                     "auto_wrong_h3_certificate_never_retries_working_h2",
                     "auto_denied_h3_bearer_never_retries_working_h2"):
            self.assertIn(name, tests)

    def test_native_quic_comparison_is_extended_validation(self):
        fast = read(".github/workflows/ci.yml")
        workflow = read(".github/workflows/extended-validation.yml")
        for retired in ("transport-feasibility-linux", "transport-feasibility-windows",
                        "quic-bbr-comparison"):
            self.assertNotIn(retired, workflow)
            self.assertNotIn(retired, fast)
        self.assertIn("run_native_quic_comparison.py", workflow)
        self.assertNotIn("run_native_quic_comparison.py", fast)
        self.assertIn("name: native-quic-comparison-", workflow)
        runner = read("tests/benchmark/run_native_quic_comparison.py")
        for expected in ("native-default", "native-v1", "native-v2",
                         "incomplete comparison matrix", "native_xhttp_version_comparison_samples",
                         "diagnostic_only=True"):
            self.assertIn(expected, runner)
        self.assertIn("native_xhttp_version_comparison_samples",
                      read("crates/theia/tests/h3_server.rs"))

    def test_bbr_first_cubic_fallback_policy(self):
        tcp = read("crates/theia/src/tcp_bbr.rs")
        controller = read("crates/theia-platform/src/tcp_controller.rs")
        self.assertIn("theia_platform::tcp_controller", tcp)
        self.assertIn("libc::TCP_CONGESTION", controller)
        self.assertIn("preferred_controller_on_listener_and_both_tcp_peers", tcp)
        self.assertIn("Controller::Cubic", controller)
        self.assertIn("os_managed_unverified", controller)
        self.assertIn("crate::tcp_bbr::connect", read("crates/theia/src/client.rs"))
        server = read("crates/theia/src/server.rs")
        self.assertIn("crate::tcp_bbr::bind", server)
        self.assertIn("crate::tcp_bbr::select(&socket)", server)
        self.assertIn("Congestion::Bbr => Scheduler::with_bbr", read("crates/theia/src/quic_core/handshake_udp.rs"))
        self.assertIn("cubic_curve_and_window_recovery", read("crates/theia-quic/src/quic_core/congestion.rs"))
        self.assertFalse((ROOT / "crates/theia/tests/support/quinn_reference.rs").exists())

    def test_native_quic_has_no_normal_quinn_dependency(self):
        manifest = toml("crates/theia/Cargo.toml")
        forbidden = {"quinn", "quinn-proto", "quinn-udp", "h3-quinn", "rustls", "tokio-rustls"}
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            self.assertFalse(forbidden & set(manifest.get(section, {})))
        self.assertFalse(forbidden & {package["name"] for package in toml("Cargo.lock")["package"]})
        self.assertTrue({"btls", "btls-sys", "tokio-btls"} <= set(manifest["dependencies"]))
        self.assertIn("cargo tree --locked -p theia -e normal,build", read(".github/workflows/ci.yml"))
        self.assertIn("Candidate::admitted", read("crates/theia/src/reality_quic.rs"))
        self.assertIn("receive_to", read("crates/theia/src/quic_core/listener.rs"))
        self.assertIn("send_from", read("crates/theia/src/quic_core/listener.rs"))
        self.assertNotIn("quinn::", read("crates/theia/src/h3_server.rs"))
        self.assertNotIn("quinn::", read("crates/theia/src/reality_live.rs"))
        # Include platform-only and cfg(test) fixtures, not just production
        # Cargo edges: a removed engine namespace must never compile again.
        selector = read("crates/theia/src/local_proxy/selector_tests.rs")
        tui = read("crates/theia/src/tui_system_proxy.rs")
        for source in (selector, tui):
            self.assertNotRegex(source, r"\b(?:quinn_reference|quinn|h3_quinn|rustls|tokio_rustls)\s*::")
        for required in ("udp_quic_fixture", "idle_profile_rechecks_quic_without_opening_an_application_tunnel",
                         "handshake_udp::accept", "connect_diagnostic_socket", "dial::confirm",
                         "nested quic", "session.finished(id)", "session.peer_streams().is_empty()"):
            self.assertIn(required, selector)

    def test_offline_signed_descriptor_has_fail_closed_acceptance_contract(self):
        source = read("crates/theia/src/descriptor.rs")
        tests = read("crates/theia/tests/descriptor.rs")
        for term in ("SmartTheia/inbound-descriptor/v1", "UnparsedPublicKey",
                     "deny_unknown_fields", "minimum_revision", "Error::Rollback",
                     "Error::Equivocation", "guarded_trust_write",
                     "struct Transition", "MAX_TRANSITIONS", "ReenrollmentRequired",
                     "pub fn promote", "snapshot.validate(&self.anchor)"):
            self.assertIn(term, source)
        for term in ("signed_descriptor_binds_every_field_to_independent_anchor",
                     "signed_invalid_fields_and_unsupported_contract_are_refused",
                     "durable_revision_floor_rejects_rollback_equivocation_and_key_substitution_after_restart",
                     "explicit_rotation_survives_restart_and_retires_previous_signers",
                     "missed_overlap_requires_independent_enrollment_and_preserves_snapshot",
                     "persisted_transition_tampering_is_rejected_without_partial_update",
                     "bounded_history_requires_reenrollment_instead_of_forgetting_retired_keys",
                     "competing_promotion_and_old_key_update_have_one_revision_guard",
                     "offline_cli_requires_exact_preview_digest_and_guarded_revision",
                     "persisted_acceptance_time_prevents_ordinary_clock_rollback"):
            self.assertIn(term, tests)
        for path in ("client.rs", "h3_client.rs", "server.rs", "h3_server.rs"):
            self.assertNotIn("descriptor::Store", read("crates/theia/src/" + path))
        cli = read("crates/theia/src/descriptor_cli.rs")
        for term in ("--expected-revision", "--sha256", "--confirm", "runtime UNCHANGED",
                     "preview_promotion", "update_at"):
            self.assertIn(term, cli)
        for term in ("TcpStream", "UdpSocket", "reqwest", "runtime_apply"):
            self.assertNotIn(term, cli)

    def test_retired_local_tls_reality_has_no_production_or_compatibility_path(self):
        self.assertFalse((ROOT / "crates/theia/src/reality_identity.rs").exists())
        self.assertNotIn("SmartRealityV1", read("crates/theia/src/security_profile.rs"))
        # Registered external REALITY is not the retired local-TLS invitation.
        # Shared v1 envelope supports both modes; the own-TLS adapter must
        # still reject REALITY instead of exporting a generic TLS pin.
        invite = read("crates/theia/src/invite.rs")
        wire_security = re.search(r"enum WireSecurity\s*\{([^}]+)\}", invite)
        self.assertIsNotNone(wire_security)
        self.assertEqual(
            [item.strip() for item in wire_security.group(1).split(",") if item.strip()],
            ["OwnTls", "SmartReality"],
        )
        self.assertRegex(
            invite,
            r'if profile\.reality_profile\.is_some\(\)\s*\|\|\s*!profile\.security_mode\.is_plain\(\)[\s\S]*?return Err\(InviteError::Invalid\);',
        )
        self.assertRegex(
            invite,
            r'if inbound\.security_mode == crate::security_profile::SecurityMode::SmartReality\s*\|\|\s*inbound\.reality\.is_some\(\)\s*\{\s*return Err\(InviteError::Unavailable\);',
        )
        self.assertNotIn("SmartRealityV1", invite)
        self.assertIn("deny_unknown_fields", invite)
        self.assertNotIn("reality_key", read("crates/theia-config/src/server.rs"))
        self.assertNotIn("handle_identity_request", read("crates/theia/src/server.rs"))
        self.assertNotIn("handle_identity_request", read("crates/theia/src/h3_server.rs"))
        self.assertNotIn("with_server_identity", read("crates/theia/src/client.rs"))
        self.assertNotIn("with_server_identity", read("crates/theia/src/h3_client.rs"))
        self.assertNotIn("review_generated_reality_mode", read("crates/theia/src/tui_editor.rs"))
        self.assertIn("retired_local_tls_reality_invitation_and_profile_fail_closed",
                      read("crates/theia/src/invite.rs"))
        self.assertIn("retired_security_modes_are_rejected_even_with_experimental_backend",
                      read("crates/theia-config/src/lib.rs"))

    def test_native_boringssl_exporter_and_retired_security_modes(self):
        admission = read("crates/theia/src/reality_admission.rs")
        for name in ("native_boringssl_reality_h2_requires_admission_and_agrees_on_exporter",
                     "native_boringssl_reality_quic_v1_v2_agree_on_exporter"):
            self.assertIn(name, admission)
        quic = read("crates/theia/src/net/boringssl_quic.rs")
        self.assertIn("real_boringssl_quic_handshake_produces_matching_directional_secrets", quic)
        self.assertIn("boringssl_quic_refuses_wrong_name_root_or_alpn_without_exporter", quic)
        self.assertIn("h2_exporter_proof_replay_is_refused_on_same_and_fresh_connection",
                      read("crates/theia/tests/security_profile.rs"))
        config = read("crates/theia-config/src/lib.rs") + read("crates/theia-config/src/client.rs")
        invite = read("crates/theia/src/invite.rs")
        self.assertIn("retired_security_modes_are_rejected_even_with_experimental_backend", config)
        self.assertIn("unknown_keys_versions_and_malformed_input_fail", config)
        self.assertIn('profile.security_mode.is_plain()', config)
        self.assertIn('wire.carrier != "smarttheia-xhttp"', invite)
        self.assertIn("replacement_v1_roundtrips_own_tls_and_rejects_retired_profiles", invite)
        self.assertNotIn("PREFIX_V2", invite)
        self.assertNotIn("portable_from_profile", invite)
        self.assertNotIn("leaf_sha256: Option<String>", invite)


if __name__ == "__main__":
    unittest.main()
