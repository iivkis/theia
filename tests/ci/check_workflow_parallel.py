#!/usr/bin/env python3
"""Fail-closed contract for the mandatory MVP and explicitly requested extended DAGs."""
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
extended = (ROOT / ".github/workflows/extended-validation.yml").read_text(encoding="utf-8")
axiom = (ROOT / ".github/workflows/axiom-native.yml").read_text(encoding="utf-8")


def require(ok, message):
    if not ok:
        raise SystemExit("CI graph regression: " + message)


def job(name, source=workflow):
    pattern = r"(?ms)^  " + re.escape(name) + r":\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)"
    matches = re.findall(pattern, source)
    require(len(matches) == 1, f"expected one job: {name}")
    return matches[0]


def required_step(payload, name):
    match = re.search(r"(?ms)^      - name: " + re.escape(name) + r"\n(.*?)(?=^      - |\Z)", payload)
    require(match is not None, "missing isolated profile check: " + name)
    step = match.group(1)
    require("continue-on-error" not in step, "isolated profiles must be mandatory")
    return step


def needs(name, source=workflow):
    match = re.search(r"(?m)^    needs:\s*(.+)$", job(name, source))
    require(match is not None, f"{name} must declare prerequisites")
    return set(match.group(1).strip("[]").replace(" ", "").split(","))


def jobs(source):
    return set(re.findall(r"(?m)^  ([a-z][a-z0-9-]*):\n", source.split("\njobs:\n", 1)[1]))


def contains(source, *terms):
    for term in terms:
        require(term in source, "missing CI contract: " + term)


def expected_set(payload):
    match = re.search(r"expected = \{([^}]+)\}", payload)
    require(match is not None, "missing gate inventory")
    return set(re.findall(r'"([^"]+)"', match.group(1)))


mandatory = {"specification", "rust-tests", "windows-smoke", "native-checks", "access-key-build",
             "access-key-cross-host", "coverage-native", "coverage-gate"}
deferred = {"native-performance",
            "classifier-performance", "btls-h2-production-feature",
            "browser-e2e", "native-backend-build", "network-kernel", "release-profile"}
require(jobs(workflow) == mandatory | {"ci-gate"}, "ordinary MVP inventory changed")
require(jobs(extended) == deferred | {"specification", "extended-gate", "tun-hyperv-probe", "tun-hyperv-guest", "tun-hyperv-client"},
        "extended inventory changed")
require(needs("ci-gate") == expected_set(job("ci-gate")) == mandatory, "MVP gate must require all jobs")
require(needs("extended-gate", extended) == expected_set(job("extended-gate", extended))
        == deferred | {"specification"}, "extended gate must require all jobs")
for name in ("rust-tests", "windows-smoke", "coverage-native", "access-key-build"):
    require(needs(name) == {"specification"}, f"{name} must run in parallel")
require(needs("native-checks") == {"specification"},
        "Windows Clippy preparation must overlap the native producer")
require(needs("access-key-cross-host") == {"specification"}, "WSL preparation must overlap native builds")
require(needs("coverage-gate") == {"specification"}, "coverage preparation must overlap native jobs")
for name in deferred:
    require(needs(name, extended) == {"specification"}, "extended jobs must run independently")
def trigger_contract(source):
    match = re.search(r"(?ms)^on:\n(.*?)(?=^[a-z])", source)
    require(match is not None, "missing workflow trigger")
    return "\n".join(line for line in match.group(1).splitlines()
                     if line.strip() and not line.lstrip().startswith("#")).strip()


require(trigger_contract(workflow) == "pull_request:\n    branches: [main]\n    types: [closed]",
        "ordinary workflow trigger drift")
require(trigger_contract(axiom).startswith("workflow_dispatch:\n    inputs:")
        and not re.search(r"(?m)^  (push|pull_request|workflow_run|schedule):", axiom)
        and jobs(axiom) == {"native"},
        "Axiom research is explicit-only and independent of MVP")
contains(axiom, "contents: read", "cache-mode: read",
         "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'",
         "kind: [causal, recovery]", "rtt: [20, 100, 200]",
         "sudo -n unshare --net -- true", "run_axiom_isolated.py",
         "test_axiom_evidence.py")
require("contents: write" not in axiom and "actions: write" not in axiom
        and "continue-on-error" not in axiom and "git push" not in axiom,
        "no privilege or publication in diagnostic workflow")
require(trigger_contract(extended) == (
    "push:\n"
    "    branches: [main]\n"
    "    paths:\n"
    "      - scripts/windows-tun-hyperv-probe.ps1\n"
    "      - scripts/windows-tun-hyperv-guest.ps1\n"
    "      - scripts/windows-tun-hyperv-base.ps1\n"
    "      - scripts/ci-tun-client-artifact.py\n"
    "      - scripts/ci-boringssl-cache.py\n"
    "      - vendor/btls-sys/**\n"
    "      - Cargo.lock\n"
    "      - Cargo.toml\n"
    "      - crates/theia/Cargo.toml\n"
    "      - scripts/ci-wait-coverage.py\n"
    "      - tests/ci/test_tun_client_artifact.py\n"
    "      - scripts/windows-tun-hyperv-lifecycle.ps1\n"
    "      - scripts/check-windows-release-imports.py\n"
    "      - tests/ci/test_windows_release_imports.py\n"
    "      - .github/workflows/build.yml\n"
    "      - .github/workflows/extended-validation.yml\n"
    "      - drivers/windows/wintun/test-owner-vm.ps1\n"
    "      - drivers/windows/wintun/install-owner.ps1\n"
    "      - drivers/windows/wintun/owner-peer.py\n"
    "      - drivers/windows/wintun/owner-doh.py\n"
    "      - crates/theia/src/routing/windows_guard/**\n"
    "      - crates/theia/src/routing/wintun/**\n"
    "      - crates/theia/src/routing/wintun.rs\n"
    "      - crates/theia/src/local_proxy/standalone/tun_actor.rs\n"
    "  workflow_dispatch:\n"
    "    inputs:\n"
    "      tun_hyperv_probe:\n"
    "        description: \"Only probe isolated Hyper-V capability on windows-2025 (no Windows image or TUN)\"\n"
    "        type: boolean\n"
    "        default: false\n"
    "      tun_hyperv_guest:\n"
    "        description: \"Boot a verified isolated Windows 11 guest and check PowerShell Direct (no TUN)\"\n"
    "        type: boolean\n"
    "        default: false\n"
    "      tun_hyperv_lifecycle:\n"
    "        description: \"Run native TUN lifecycle in isolated Windows guests\"\n"
    "        type: boolean\n"
    "        default: false"
), "extended trigger must isolate TUN changes on main and explicit dispatch")
probe = job("tun-hyperv-probe", extended)
contains(probe, "if: github.event_name == 'push' || inputs.tun_hyperv_probe",
         "runs-on: windows-2025", "timeout-minutes: 5", "persist-credentials: false",
         "ref: ${{ github.sha }}", "$env:GITHUB_REF -ne 'refs/heads/main'",
         "(git rev-parse HEAD).Trim() -ne $env:GITHUB_SHA",
         "windows-tun-hyperv-probe.ps1", "-TestedSha $env:GITHUB_SHA",
         "path: tun-hyperv-probe.json", "if-no-files-found: error")
require("needs:" not in probe and "cargo " not in probe and "wintun.dll" not in probe,
        "host capability probe must remain independent of native product runs")
contains(job("specification", extended),
         "if: github.event_name == 'workflow_dispatch' && !inputs.tun_hyperv_probe && !inputs.tun_hyperv_guest && !inputs.tun_hyperv_lifecycle")
contains(job("extended-gate", extended),
         "if: always() && github.event_name == 'workflow_dispatch' && !inputs.tun_hyperv_probe && !inputs.tun_hyperv_guest && !inputs.tun_hyperv_lifecycle")
probe_script = (ROOT / "scripts/windows-tun-hyperv-probe.ps1").read_text(encoding="utf-8")
contains(probe_script, "'github-hosted'", "'refs/heads/main'", "New-VMSwitch -Name $name -SwitchType Private",
         "Get-VMNetworkAdapter -ManagementOS", "-NoVHD", "Get-VMHardDiskDrive",
         "diskless_vm_running", "windows_guest_booted = $false",
         "powershell_direct_verified = $false", "tun_tested = $false",
         "Remove-VM -VM $remaining -Force", "Remove-VMSwitch -VMSwitch $remainingSwitch -Force",
         "throw $primaryError", "cleanup_complete")
require("tun-hyperv-probe" not in workflow and "-SwitchType External" not in probe_script
        and "-SwitchType Internal" not in probe_script and "Install-WindowsFeature" not in probe_script,
        "no host network mutation or extra mandatory CI job")
guest = job("tun-hyperv-guest", extended)
contains(guest, "if: github.event_name == 'push' || inputs.tun_hyperv_guest || inputs.tun_hyperv_lifecycle",
         "runs-on: windows-2025", "timeout-minutes: 60", "persist-credentials: false",
         "ref: ${{ github.sha }}", "$env:GITHUB_REF -ne 'refs/heads/main'",
         "(git rev-parse HEAD).Trim() -ne $env:GITHUB_SHA",
         "windows-tun-hyperv-guest.ps1 @parameters", "TestedSha = $env:GITHUB_SHA",
         "tun-hyperv-guest.json", "tun-lifecycle-evidence/", "if-no-files-found: error")
release_workflow = (ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
portable_flag = "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS: '-C target-feature=+crt-static'"
contains(release_workflow, portable_flag, "v3-static-crt",
         "python scripts/check-windows-release-imports.py",
         "Windows portable import contract failed.")
client_build = job("tun-hyperv-client", extended)
contains(client_build, "if: github.event_name == 'push' || inputs.tun_hyperv_lifecycle",
         portable_flag, "tun-release-client-v1-static-crt-x86_64-pc-windows-msvc",
         "cache-mode: write", "persist-credentials: false", "Wrong immutable main source.",
         "git rev-parse HEAD:vendor/btls-sys", "key: ${{ steps.native-source.outputs.vendor_tree }}",
         "env-vars: ImageOS ImageVersion", "cache-workspace-crates: false",
         "cache-bin: false", "cache-all-crates: false", "cache-on-failure: false",
         "save-if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}")
native_plan = required_step(client_build, "Plan exact release BoringSSL dependency cache")
native_restore = required_step(client_build, "Restore exact release BoringSSL archives")
native_ready = required_step(client_build, "Validate release BoringSSL cache payload")
native_save = required_step(client_build, "Save verified release BoringSSL archives")
contains(native_plan, "ci-boringssl-cache.py plan native", "id: tun-boringssl-key")
contains(native_restore, "actions/cache/restore@v4", "steps.tun-boringssl-key.outputs.enabled == 'true'",
         "steps.tun-boringssl-key.outputs.path",
         "steps.tun-boringssl-key.outputs.key }}-tun-release-static-crt-v1")
contains(native_ready, "success() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
         "steps.tun-boringssl-cache.outputs.cache-hit != 'true'", "ci-boringssl-cache.py ready")
contains(native_save, "success() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
         "steps.tun-boringssl-ready.outputs.ready == 'true'", "actions/cache/save@v4",
         "steps.tun-boringssl-key.outputs.path",
         "steps.tun-boringssl-key.outputs.key }}-tun-release-static-crt-v1")
require("restore-keys" not in native_restore and client_build.index("Publish exact native client handoff")
        < client_build.index("Validate release BoringSSL cache payload")
        < client_build.index("Save verified release BoringSSL archives"),
        "release native archive cache is exact, dependency-only and success-gated")
contains(job("specification"), "test_windows_release_imports.py", "test_tun_client_artifact.py")
compile_client = required_step(client_build, "Compile exact native client for isolated lifecycle")
contains(compile_client,
         "cargo build --locked --release --no-default-features --features client-runtime --bin theia-client --target x86_64-pc-windows-msvc",
         "if ($buildCode -ne 0)", "python scripts/check-windows-release-imports.py",
         "Windows portable import contract failed.", "--timings",
         "Native release compilation seconds:", "Rust dependency cache hit:",
         "BoringSSL release archive cache hit:")
contains(required_step(client_build, "Upload native release compilation timing"),
         "target/cargo-timings/cargo-timing.html", "actions/upload-artifact@v4")
contains(required_step(client_build, "Publish exact native client handoff"),
         "actions/upload-artifact@v4", "tun-native-client-a" + "${{ github.run_attempt }}",
         "tun-client-handoff/", "if-no-files-found: error")
contains(compile_client, "ci-tun-client-artifact.py prepare")
require("needs:" not in client_build and "cargo build" not in guest
        and "Receive exact current-attempt native client" not in guest
        and guest.index("Prepare or verify pristine Windows base")
        < guest.index("Boot verified Windows 11 on exact main source"),
        "native build and guest provisioning must overlap until guest readiness")
contains(required_step(guest, "Validate isolated lifecycle scripts and evidence verifier"),
         "if: github.event_name == 'push' || inputs.tun_hyperv_lifecycle",
         "Parser]::ParseFile", "test_tun_owner_peer.py",
         "Read-CaptureIdentity", "Select-CaptureAdapter",
         "Test-CaptureIdentityOracle", "FunctionDefinitionAst")
owner_fixture = (ROOT / "drivers/windows/wintun/test-owner-vm.ps1").read_text(encoding="utf-8")
contains(owner_fixture, "RegistryView]::Registry64", "RegistryValueKind]::Binary",
         "Read-CaptureIdentity $bytes", "Select-CaptureAdapter $identity $rows",
         "$row.NetLuid", "$row.ifIndex", "$script:observedCaptureGuids.Contains",
         "@(Capture-Adapters).Count", "Capture journal changed during independent observation.")
identity_calls = [line.strip() for line in owner_fixture.splitlines()
                  if " = Assert-CaptureIdentity" in line]
require(identity_calls == [
    "$adapter = Assert-CaptureIdentity",
    "$reconnectedAdapter = Assert-CaptureIdentity",
    "$null = Assert-CaptureIdentity -ExpectedGuid $expectedActiveGuid",
], "verify fresh ownership twice and exact same-owner identity after stale refusal")
require([line.strip() for line in owner_fixture.splitlines() if line.startswith("Test-Matrix '")] == [
    "Test-Matrix 'baseline' $true $true",
    "Test-Matrix 'connected' $false $true",
    "Test-Matrix 'physical-blocked' $true $false",
    "Test-Matrix 'disconnected' $true $true",
    "Test-Matrix 'reconnected' $false $true",
    "Test-Matrix 'killed' $true $false",
    "Test-Matrix 'recovered' $true $true",
], "preserve all seven isolated lifecycle phases in exact order")
require(owner_fixture.count("Stop-Process -Id $owner.ProcessId -Force") == 1
        and owner_fixture.count("Guest lifecycle completed;") == 1,
        "one exact hard-kill and one completion marker")
contains(required_step(guest, "Boot verified Windows 11 on exact main source"),
         "RUN_TUN_LIFECYCLE: ${{ github.event_name == 'push' || inputs.tun_hyperv_lifecycle }}",
         "GH_TOKEN:", "$parameters.LifecycleEvidence",
         "windows-tun-hyperv-guest.ps1 @parameters")
require("needs:" not in guest and "wintun.dll" not in guest,
        "native lifecycle must remain isolated from mandatory product jobs")
guest_script = (ROOT / "scripts/windows-tun-hyperv-guest.ps1").read_text(encoding="utf-8")
contains(guest_script, "ci-tun-client-artifact.py", "receive --output $clientHandoff",
         "Windows portable import contract failed.", "Invalid client bundle identity.",
         "Remove-Item Env:\\GH_TOKEN", "$env:GH_TOKEN = $clientToken",
         "$report.client_sha256 -cne $sourceSha")
require(guest_script.index("Start-VM -VM $vm")
        < guest_script.index("New-TheiaLifecycleBundle $bundle")
        < guest_script.index("Wait-Job -Job $job -Timeout 660")
        < guest_script.index("$report.powershell_direct_verified = $true")
        < guest_script.index("receive --output $clientHandoff")
        < guest_script.index("Windows portable import contract failed.")
        < guest_script.index("Invoke-TheiaLifecycle $vm $peerVm"),
        "prepare bundle during guest boot; join verified client only after readiness")
require(guest_script.count("Start-VM -VM $peerVm") == 1
        and guest_script.index("$report.powershell_direct_verified = $true")
        < guest_script.index("Start-VM -VM $peerVm")
        < guest_script.index("receive --output $clientHandoff"),
        "stagger initial guest boot and overlap peer readiness with exact client handoff")
contains(guest_script, "last_error_category = $category", "last_hresult = $hresult",
         "$category = [int]$_.CategoryInfo.Category", "$hresult = [int]$_.Exception.HResult",
         "$report.direct_probe = [ordered]@{",
         "if ($probe[0].ready -ne $true) { throw 'PowerShell Direct readiness expired.' }")
require(guest_script.index("$report.direct_probe = [ordered]@{")
        < guest_script.index("if ($probe[0].ready -ne $true)")
        < guest_script.index("$report.powershell_direct_verified = $true"),
        "readiness failures retain numeric evidence and never claim guest boot")
require(guest_script.index("Remove-Item Env:\\GH_TOKEN")
        < guest_script.index("Start-VM -VM $vm")
        < guest_script.index("$env:GH_TOKEN = $clientToken")
        < guest_script.index("receive --output $clientHandoff")
        < guest_script.rindex("Remove-Item Env:\\GH_TOKEN")
        < guest_script.index("Invoke-TheiaLifecycle $vm $peerVm"),
        "workflow token confined to local artifact receiver")
base_script = (ROOT / "scripts/windows-tun-hyperv-base.ps1").read_text(encoding="utf-8")
contains(base_script, "'github-hosted'", "'refs/heads/main'",
         "Get-FileHash -LiteralPath $iso -Algorithm SHA256", "ISO SHA-256 mismatch",
         "Mount-VHD -Path $vhd -Passthru", "$disk.IsBoot -or $disk.IsSystem",
         "Initialize-Disk -InputObject $disk", "/s $efiRoot /f UEFI",
         "Base cache identity mismatch", "(Get-BaseDigest) -cne $manifest.base_sha256",
         "[IO.FileOptions]::SequentialScan", "$sha.ComputeHash($stream)",
         "$stream.Position -ne $length", "Base full SHA-256:", "Base VHDX metadata:",
         "builder_sha256", "unbooted = $true")
require("New-VM " not in base_script and "$password" not in base_script
        and "unattend.xml" not in base_script and "theia-client.exe" not in base_script,
        "cached image must remain pristine and credential-free")
restore = required_step(guest, "Restore pristine Windows base")
prepare = required_step(guest, "Prepare or verify pristine Windows base")
contains(prepare, "if: steps.guest-base-cache.outputs.cache-hit != 'true'")
save = required_step(guest, "Save credential-free Windows base")
contains(restore, "actions/cache/restore@v4", "runner.temp }}/theia-clean-base-v1",
         "hashFiles('scripts/windows-tun-hyperv-base.ps1')")
contains(save, "actions/cache/save@v4", "github.event_name == 'push'",
         "github.ref == 'refs/heads/main'", "steps.guest-base.outputs.created == 'true'",
         "steps.guest-base-cache.outputs.cache-primary-key", "runner.temp }}/theia-clean-base-v1")
require("restore-keys" not in restore and guest.index("Save credential-free Windows base")
        < guest.index("Boot verified Windows 11 on exact main source"),
        "exact base cache only, saved before credentials or guest boot")
contains(guest_script, "'github-hosted'", "'refs/heads/main'",
         "windows-tun-hyperv-base.ps1') -VerifyOnly", "Mount-VHD -Path $child -Passthru",
         "$metadata.ParentPath -ine $vhd", "base_cache_hit", "stage_seconds",
         "New-VMSwitch -Name $name -SwitchType Private", "Get-VMNetworkAdapter -ManagementOS",
         "Set-VMFirmware -VM $created -EnableSecureBoot On", "Enable-VMTPM",
         "Invoke-Command -VMId $id", "Wait-Job -Job $job -Timeout 660",
         "$reply[0].nonce -cne $nonce", "tun_tested = $false",
         "packet_capture_verified = $false", "interactive_uac_verified = $false",
         "New-VHD -Path $clientDisk -ParentPath $vhd -Differencing",
         "New-VHD -Path $peerDisk -ParentPath $vhd -Differencing",
         "Invoke-TheiaLifecycle $vm $peerVm",
         "foreach ($vmName in @($name,$peerName))",
         "Remove-VM -VM $remaining -Force", "Remove-VMSwitch -VMSwitch $remainingSwitch -Force",
         "cleanup_complete")
require(base_script.index("ISO SHA-256 mismatch") < base_script.index("Mount-DiskImage"),
        "guest ISO must be verified before mounting")
require(base_script.index("Refusing to initialize unexpected disk") < base_script.index("Initialize-Disk"),
        "only a new non-system guest disk may be initialized")
require("tun-hyperv-guest" not in workflow and "-SwitchType External" not in guest_script
        and "-SwitchType Internal" not in guest_script and "Install-WindowsFeature" not in guest_script,
        "no host network mutation or extra mandatory CI job")
lifecycle_script = (ROOT / "scripts/windows-tun-hyperv-lifecycle.ps1").read_text(encoding="utf-8")
contains(lifecycle_script, "Get-VMNetworkAdapter -ManagementOS", "SwitchType -ne 'Private'",
         "New-PSSession -VMId", "Copy-Item", "-ToSession",
         "Receive-TheiaFixtureEvidence", "startup.json", "WaitForExit(15000)",
         "Evidence transfer digest mismatch.", "Clean startup evidence rejected.",
         "guest-setup.json", "Guest setup evidence rejected.",
         "Fixture handoff identity mismatch.", "Fixture CA readback mismatch.",
         "'-ExecutionPolicy','RemoteSigned','-File'", "[IO.FileShare]::ReadWrite",
         "test-owner-vm.ps1", "verify-payload-lifecycle",
         "Official Wintun archive could not be verified.", "Client transfer digest mismatch.",
         "Independent lifecycle payload evidence rejected.",
         "-StandaloneEvidencePath", "standalone-guest.jsonl", "--standalone-guest",
         "pktmon-qualification.py start --isolated-fixture",
         "pktmon-qualification.py finish --isolated-fixture",
         "PKTMON_QUALIFICATION_OBSERVATION:", "qualified=false")
contains((ROOT / "drivers/windows/wintun/pktmon-qualification.py").read_text(encoding="utf-8"),
         "qualified=False", "loss_accounting_verified=False", "positive-controls-observed",
         "baseline_controls", "unsupported or truncated captured Ethernet frame")
require(lifecycle_script.index("Independent lifecycle payload evidence rejected.") <
        lifecycle_script.index("pktmon-qualification.py finish --isolated-fixture"),
        "experimental observer must not replace independent lifecycle verification")
contains(owner_fixture, "function Test-StandaloneProxy", "Test-StandaloneProxy\nAssert-PhysicalSettings",
         "owner_released=$true", "HTTP CONNECT did not open.", "UDP relay response bytes or target differ.")
contains((ROOT / "drivers/windows/wintun/owner-peer.py").read_text(encoding="utf-8"),
         "verify_standalone_payload", "STANDALONE_PROXY_PAYLOAD_MATRIX_OK: 6 Pass probes",
         "missing independent standalone receipt")
contains((ROOT / "crates/theia/tests/tui_real_terminal.rs").read_text(encoding="utf-8"),
         "native standalone owner lifecycle evidence missing", "STANDALONE_PROXY_NATIVE_LIFECYCLE_OK")
require("-SwitchType External" not in lifecycle_script and "-SwitchType Internal" not in lifecycle_script
        and "Install-WindowsFeature" not in lifecycle_script
        and "Set-ExecutionPolicy" not in lifecycle_script and "'Bypass'" not in lifecycle_script,
        "no host network attachment in the isolated lifecycle controller")
dev_merge = ("github.event.pull_request.merged == true && github.event.pull_request.head.ref == 'dev'"
             " && github.event.pull_request.head.repo.full_name == github.repository")
spec, gate = job("specification"), job("ci-gate")
contains(spec, "if: " + dev_merge, "fetch-depth: 2", 'test "$MERGED_SHA" = "$GITHUB_SHA"',
         'test "$(git rev-parse HEAD)" = "$MERGED_SHA"', "python3 -m compileall -q scripts tests",
         "python3 tests/ci/test_access_key_guest_ip.py", "test_ci_coverage.py",
         "test_ci_scope.py", "test_ci_timing.py", "test_independent_h2_probe.py",
         "test_ci_boringssl.py", "test_ci_rust_toolchain.py",
         "python3 scripts/ci-rust-toolchain.py record",
         "rust_release: "+ "${{ steps.compiler.outputs.release }}",
         "rust_commit: "+ "${{ steps.compiler.outputs.commit }}",
         "python3 scripts/ci-native-targets.py", "test_ci_native_targets.py",
         "test_ci_format_repair.py", "scripts/check-spec.sh", "scripts/ci-format-repair.py prepare-merged",
         'echo "native_required=true"', 'echo "tested_sha=$FORMATTED_SHA"',
         'git push --atomic origin "$FORMATTED_SHA:refs/heads/main" "$FORMATTED_SHA:refs/heads/dev"',
         'git push origin "$FORMATTED_SHA:refs/heads/main"', '[[ "$tip" == "$MERGED_SHA" ]]',
         '[[ "$dev" == "$DEV_SHA" ]]', "git merge-base --is-ancestor")
contains(spec, "test_ci_cargo_lock.py", "python3 scripts/ci-cargo-lock.py")
require(spec.index("python3 scripts/ci-cargo-lock.py") < spec.index("scripts/ci-format-repair.py prepare-merged"),
        "locked resolution must precede native fan-out and source publication")
require(spec.count("scripts/ci-format-repair.py verify-merged") == 2, "format must be verified twice")
require("rust-cache" not in spec and "actions/cache" not in spec and "--force" not in spec,
        "privileged publication cannot restore executable caches or force-push")
contains(gate, "always() && " + dev_merge, 'results.get(name, {}).get("result") != "success"',
         'native != "true"', "TESTED_SHA:", "MERGED_SHA:", "native CI passed on exact source",
         "actions: read", 'https://api.github.com/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}',
         'urlopen(request, timeout=10)', 'run.get("id") != int(os.environ["GITHUB_RUN_ID"])',
         'run.get("run_attempt") != int(os.environ["GITHUB_RUN_ATTEMPT"])',
         'run["created_at"]', 'run["run_started_at"]', "elapsed > 500",
         'failed.append("wall-clock budget (500s)")', 'failed.append("incomplete current-attempt execution")',
         '/attempts/{attempt}/jobs?per_page=100', 'job_data["total_count"] != len(jobs)')
require(workflow.count("contents: write") == 1 and "contents: write" in spec
        and "contents: write" not in extended and "actions: write" not in workflow + extended,
        "only specification may write source")
require("gh workflow run" not in workflow + extended and "git push" not in extended,
        "no recursive dispatch or extended publication")
contains(extended, 'test "$GITHUB_REF" = refs/heads/main',
         'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', 'echo "tested_sha=$GITHUB_SHA"',
         "cache-mode: read")
require(extended.count("cache-mode: write") == 2 and "cache-mode: write" in guest
        and "cache-mode: write" in client_build and "continue-on-error" not in workflow + extended,
        "extended writers limited to pristine guest base and trusted release dependencies")
contains(workflow, "cache-mode: read", "cancel-in-progress: false",
         "ci-main-merge-${{ github.event.pull_request.merge_commit_sha || github.run_id }}")
# Only trusted Windows cache producers get a cold recovery budget.
# The separate mandatory wall-clock gate still rejects over-500s attempts.
contains(job("windows-smoke"), "timeout-minutes: ${{ matrix.shard == 1 && 15 || 9 }}")
contains(job("native-checks"), "check: windows-clippy", "timeout-minutes: 15")
contains(job("access-key-build"),
         "timeout-minutes: ${{ matrix.os == 'windows-latest' && matrix.lane != 'native' && 15 || 9 }}")
for name in ("rust-tests", "access-key-cross-host", "coverage-gate"):
    contains(job(name), "    timeout-minutes: 9")
wait_budget = (ROOT / "scripts/ci-wait-coverage.py").read_text(encoding="utf-8")
contains(wait_budget, "CI_BUDGET_SECONDS = 500", "0 <= elapsed < CI_BUDGET_SECONDS",
         "time.monotonic() + CI_BUDGET_SECONDS - elapsed")
contains(job("coverage-native"),
         "timeout-minutes: ${{ matrix.os == 'windows-latest' && matrix.shard <= 3 && 15 || 9 }}")
writers = {"rust-tests", "windows-smoke", "coverage-native", "native-checks", "access-key-build"}
for name in mandatory - {"specification"}:
    payload = job(name)
    contains(payload, "needs.specification.outputs.native_required",
             "needs.specification.outputs.rust_ready",
             "ref: ${{ needs.specification.outputs.tested_sha }}")
    require("git push" not in payload and "cargo fmt " not in payload, "publish only in specification")
    require(("    cache-mode: write" in payload) == (name in writers), "cache permission drift")
    if name in writers:
        contains(payload, "if: " + dev_merge, "cache-workspace-crates: false", "cache-bin: false")
        if name == "coverage-native":
            contains(payload, "save-if: ${{ matrix.shard == 1 || (runner.os == 'Windows' && matrix.shard == 3) }}",
                     "key: native-coverage-dependencies-v2${{ runner.os == 'Windows' && matrix.shard == 3 && '-tui-test-v2' || '' }}")
        elif name == "access-key-build":
            contains(payload, "save-if: false")
        elif name != "native-checks":
            contains(payload, "save-if: ${{ matrix.shard == 1 }}")
    if name in {"rust-tests", "windows-smoke", "native-checks", "access-key-build", "coverage-native"}:
        contains(payload, "CI_RUST_RELEASE: "+ "${{ needs.specification.outputs.rust_release }}",
                 "CI_RUST_COMMIT: "+ "${{ needs.specification.outputs.rust_commit }}",
                 "python scripts/ci-rust-toolchain.py prepare")
        require("dtolnay/rust-toolchain" not in payload, "native toolchain must verify exact compiler")
    if name in {"rust-tests", "windows-smoke", "native-checks", "access-key-build"}:
        contains(payload, "shared-key: native-default-deps-v4",
                 'CARGO_PROFILE_DEV_DEBUG: "line-tables-only"',
                 'CARGO_PROFILE_TEST_DEBUG: "line-tables-only"')
# Native BoringSSL cache is exact-only, independent of Rust and test artifacts.
for name in ("access-key-build", "coverage-native", "rust-tests", "windows-smoke"):
    payload = job(name)
    profile = "coverage" if name == "coverage-native" else "native"
    contains(payload, f"ci-boringssl-cache.py plan {profile}",
             "id: boringssl-native-key", "id: boringssl-native-cache",
             "path: ${{ steps.boringssl-native-key.outputs.path }}",
             "key: ${{ steps.boringssl-native-key.outputs.key }}")
    require("restore-keys:" not in payload, "native dependency cache must never restore a prefix")
    if name == "access-key-build":
        contains(payload, "ci-boringssl-cache.py ready",
                 "success() && runner.os == 'Windows' && steps.boringssl-native-key.outputs.enabled == 'true' && steps.boringssl-native-cache.outputs.cache-hit != 'true'",
                 "if: success() && runner.os == 'Windows' && steps.boringssl-native-ready.outputs.ready == 'true'",
                 "actions/cache/save@v4")
        require(max(payload.index("Compile-check isolated Windows client profile"),
                    payload.index("Cross-logon Windows pipe kernel-denial E2E (mandatory)"),
                    payload.index("Real elevated TUN installer and repair lifecycle (mandatory)"))
                < payload.index("Detect source-built native dependency archives")
                < payload.index("Save exact BoringSSL native dependency archives"),
                "publish only after successful isolated role or full native lifecycle verification")
    else:
        native_writer = ("(matrix.shard == 1 || runner.os == 'Windows')"
                         if name == "coverage-native" else "matrix.shard == 1")
        contains(payload, "ci-boringssl-cache.py ready",
                 f"success() && {native_writer} && steps.boringssl-native-key.outputs.enabled == 'true' && steps.boringssl-native-cache.outputs.cache-hit != 'true'",
                 "if: success() && steps.boringssl-native-ready.outputs.ready == 'true'")
contains(job("specification"), "test_ci_boringssl_cache.py")
require("CARGO_PROFILE_RELEASE_DEBUG" not in workflow, "release settings must not change")
for name in ("rust-tests", "windows-smoke"):
    payload = job(name)
    contains(payload, "shard: [1, 2]", "fail-fast: false", "tool: cargo-nextest@0.9.140")
    if name == "windows-smoke":
        contains(required_step(payload, "Build exact Windows unit and binary test inventory"),
                 "if: matrix.shard == 1", 'CARGO_TERM_VERBOSE: "true"',
                 "cargo nextest list --workspace --lib --bins --locked --list-type binaries-only --message-format json",
                 "ci-actor-artifact.py stage", "CI_TESTED_SHA:", "CI_RUST_COMMIT:")
        contains(required_step(payload, "Native Windows unit and binary tests"),
                 "if: matrix.shard == 1", "cargo nextest run --binaries-metadata",
                 "cargo metadata --locked --format-version 1", "--cargo-metadata",
                 "--no-fail-fast", "if ($LASTEXITCODE -ne 0)")
        require(payload.index("Build exact Windows unit and binary test inventory")
                < payload.index("name: windows-unit-actor-a")
                < payload.index("Native Windows unit and binary tests"),
                "publish the actual unit harness before running the same inventory")
    else:
        contains(required_step(payload, "Native Linux unit and binary tests"), "if: matrix.shard == 1",
                 "run: cargo nextest run --workspace --lib --bins --locked --no-fail-fast")
    if name == "windows-smoke":
        contains(payload, "if: matrix.shard == 2\n        run: python scripts/ci-coverage-tui.py --native-windows-integration")
    else:
        contains(payload, "if: matrix.shard == 2\n        run: cargo nextest run --workspace --test '*' --locked --no-fail-fast")
    require("--filter-expr" not in payload and "--retries" not in payload
            and "--partition" not in payload, "complete disjoint native build groups")
contains(job("rust-tests"), "if: matrix.shard == 2\n        run: python -m pip install --disable-pip-version-check --no-input pyte==0.8.2")
contains(job("windows-smoke"), "if: matrix.shard == 2\n        run: python -m pip install --disable-pip-version-check --no-input pywinpty==3.0.5 pyte==0.8.2")
checks = job("native-checks")
contains(checks, "check: windows-clippy", "if: matrix.check == 'windows-clippy'",
         "cargo clippy --workspace --all-targets --features experimental-btls-h2 --locked -- -D warnings",
         "id: clippy-cache", "shared-key: native-clippy-deps-v2",
         "name: access-key-windows-boringssl", "scripts/ci-boringssl.py verify",
         'BORING_BSSL_PATH: ${{ runner.temp }}/theia-boringssl',
         "THEIA_CI_BORINGSSL_BUNDLE: verified",
         "if: steps.clippy-cache.outputs.cache-hit != 'true'",
         "shared-key: native-default-deps-v4", "save-if: false")
require(checks.count("save-if: true") == 1, "only trusted Windows Clippy writes its dependency cache")
contains(checks, "actions: read", "scripts/ci-wait-coverage.py --native clippy",
         "cargo fetch --locked --target x86_64-pc-windows-msvc")
require(checks.index("cargo fetch --locked") < checks.index("--native clippy")
        < checks.index("actions/download-artifact@v4") < checks.index("scripts/ci-boringssl.py verify"),
        "prepare first; wait for exact native bundle before downloading and verifying")
require(checks.index("scripts/ci-boringssl.py verify") < checks.index("BORING_BSSL_PATH:"),
        "the exact native bundle must be verified before use")
require("BORING_BSSL_ASSUME_PATCHED" not in workflow, "do not bypass patch provenance")
require("check: linux-clippy" not in checks and "check: windows-cross-sid" not in checks,
        "do not allocate duplicate runners for short checks")
contains(job("rust-tests"), "Linux all-feature Clippy", "if: matrix.shard == 1\n        run: cargo clippy --workspace --all-targets --all-features --locked -- -D warnings")
access_build, cross = job("access-key-build"), job("access-key-cross-host")
contains(required_step(access_build, "Cross-logon Windows pipe kernel-denial E2E (mandatory)"),
         "if: runner.os == 'Windows' && matrix.lane == 'native'",
         'windows-cross-sid-ci.ps1 -Harness "$env:THEIA_CROSS_SID_IMAGE"')
require(workflow.count("windows-cross-sid-ci.ps1") == 1
        and "windows-cross-sid-ci.ps1" not in job("windows-smoke"),
        "run the mandatory real Cross-SID test once in the existing F-14 native lane")
contains(required_step(access_build, "Stage Windows E2E binaries from Cargo JSON artifact paths"),
         "--test access_key_cross_host --test windows_pipe_cross_sid --no-run",
         "$_.target.name -eq 'windows_pipe_cross_sid'", "$sidTests.Count -ne 1",
         "THEIA_CROSS_SID_IMAGE=$($sidTests[0].executable)")
actor_step = required_step(access_build, "Receive exact Windows unit actor harness")
contains(actor_step, "if: runner.os == 'Windows' && matrix.lane == 'native'",
         "GH_TOKEN:", "CI_TESTED_SHA:", "CI_RUST_COMMIT:", "ci-actor-artifact.py receive")
require(access_build.index("name: access-key-windows-compiled-a")
        < access_build.index("name: access-key-windows-boringssl-a")
        < access_build.index("Receive exact Windows unit actor harness")
        < access_build.index("Real elevated TUN installer and repair lifecycle (mandatory)"),
        "publish cross-host and Clippy artifacts before receiving the shared unit harness")
require("cargo test --workspace --locked --lib --no-run" not in access_build,
        "do not recompile the Windows unit harness in native installer lane")
contains(job("specification"), "test_ci_actor_artifact.py")
sid_launcher = (ROOT / "scripts/windows-cross-sid-probe.ps1").read_text(encoding="utf-8")
sid_test = (ROOT / "crates/theia/tests/windows_pipe_cross_sid.rs").read_text(encoding="utf-8")
contains(sid_launcher, "Start-Process -FilePath $harness -Credential $credential",
         "'--ignored', '--exact', 'cross_sid_native_child', '--nocapture'",
         "Remove-Item Env:THEIA_CROSS_SID_PASSWORD", "WaitForExit(45000)",
         "$child.Kill()", "CROSS_SID_KERNEL_DENY_OK")
contains(sid_test, "current_user_sid()", "IsUserAnAdmin()", "share_mode(0)",
         'open("THEIA_CROSS_SID_POSITIVE_PIPE").is_ok()',
         'open("THEIA_CROSS_SID_TARGET_PIPE")',
         "child.try_wait()", "child.kill()", "CROSS_SID_KERNEL_DENY_OK")
require(re.search(r'assert_eq!\(\s*denied\.raw_os_error\(\)\s*,\s*Some\(5\)\s*,'
                  r'\s*"expected ERROR_ACCESS_DENIED"\s*,?\s*\)', sid_test),
        "Cross-SID must require exact kernel ERROR_ACCESS_DENIED, independent of rustfmt layout")
require("Add-Type" not in sid_launcher and "cargo test" not in
        (ROOT / "scripts/windows-cross-sid-ci.ps1").read_text(encoding="utf-8"),
        "no nested runtime compilation in cross-logon security regression")
contains(access_build, "name: ${{ matrix.job_name }}", "fail-fast: false",
         "cargo tree --locked -p theia -e normal,build",
         "Build genuine Linux server for Windows cross-OS access-key E2E",
         "Stage Windows E2E binaries from Cargo JSON artifact paths",
         "name: access-key-linux-server", "name: access-key-windows-compiled",
         "name: access-key-windows-boringssl", "Tee-Object -FilePath $eventFile",
         "scripts/ci-boringssl.py stage", "access-key-cargo-events.jsonl",
         "$bins = @($testEvents | Where-Object", "if ($bins.Count -eq 0)",
         "$_.profile.test -eq $false", "$_.target.kind -contains 'bin'",
         "save-if: false", "actions/upload-artifact@v4",
         "Real elevated TUN installer and repair lifecycle (mandatory)\n        if: runner.os == 'Windows' && matrix.lane == 'native'\n        shell: powershell",
         'scripts/windows-tun-installer-ci.ps1 -Image "$env:RUNNER_TEMP/theia-client.exe"',
         '-ActorHarness "$env:THEIA_NATIVE_ACTOR_IMAGE"')
# Both native role graphs now require the shared BoringSSL engine, while
# Retired QUIC and TLS engines must be absent from every dependency graph.
contains(access_build, "cargo tree --locked -p theia -e normal,build,dev --all-features --target all",
         "for dep in btls btls-sys tokio-btls; do",
         "if grep -E '^(quinn|quinn-proto|quinn-udp|h3-quinn|rustls|tokio-rustls) v' \"$graph\"; then")
# Exact lane inventory: no optional or extra artifact-producing jobs.
matrix_rows = re.findall(
    r"(?m)^          - os: (\S+)\n            lane: (\S+)\n            job_name: (.+)$", access_build)
require(matrix_rows == [
    ("windows-latest", "native", "Access-key native build (windows-latest)"),
    ("ubuntu-24.04", "native", "Access-key native build (ubuntu-24.04)"),
    ("windows-latest", "client-profile", "Isolated Windows client (windows-latest)"),
], "native access-key matrix must include only the supported isolated Windows role")
contains(job("ci-gate"), '"Isolated Windows client (windows-latest)",')
require("Isolated Windows server" not in workflow and "server-profile" not in access_build,
        "Windows server is outside the mandatory MVP product matrix")
require(access_build.count("save-if: false") == 1 and access_build.count("actions/cache/save@v4") == 1,
        "only verified exact native archives may be saved by access-key lanes")
for artifact in ("access-key-windows-compiled", "access-key-windows-boringssl"):
    contains(access_build, "if: runner.os == 'Windows' && matrix.lane == 'native'\n"
                  "        with:\n          name: " + artifact)


linux_step = required_step(access_build, "Compile-check isolated Linux server profile")
contains(linux_step, "if: runner.os == 'Linux'",
         'cargo check --locked -p theia --no-default-features --features server-runtime --bin theia-server --message-format=json',
         'python3 scripts/ci-role-sources.py --role server --target-os linux --events "$events"',
         "set -euo pipefail", "exit 1", 'events="role-check-server.jsonl"')
require("client-runtime" not in linux_step, "no isolated Linux client build in MVP")
step = required_step(access_build, "Compile-check isolated Windows client profile")
contains(step, "if: runner.os == 'Windows' && matrix.lane == 'client-profile'",
         "shell: pwsh", '$events = "role-check-client.jsonl"',
         "cargo check --locked -p theia --no-default-features --features client-runtime --bin theia-client --message-format=json > $events",
         "python scripts/ci-role-sources.py --role client --target-os windows --events $events",
         "if ($LASTEXITCODE -ne 0) { Get-Content $events; throw",
         "if ($LASTEXITCODE -ne 0) { throw 'client source isolation failed' }")
require(step.count("if ($LASTEXITCODE -ne 0)") == 2, "both Windows checks must fail closed")
graph_step = required_step(access_build, "Verify isolated MVP dependency profiles")
contains(graph_step, 'case "$RUNNER_OS" in',
         "Linux) role=server; target=x86_64-unknown-linux-gnu ;;",
         "Windows) role=client; target=x86_64-pc-windows-msvc ;;")
require("for role in server client" not in graph_step, "no non-MVP isolated dependency graphs")
contains(required_step(access_build, "Stage Windows E2E binaries from Cargo JSON artifact paths"),
         "profile.dev.package.theia.debug=0", "profile.test.package.theia.debug=0")
contains(required_step(access_build, "Real elevated TUN installer and repair lifecycle (mandatory)"),
         "if: runner.os == 'Windows' && matrix.lane == 'native'")
for name in ("Stage Windows E2E binaries from Cargo JSON artifact paths",
             "Stage exact native BoringSSL libraries and patched headers for Clippy"):
    contains(required_step(access_build, name), "if: runner.os == 'Windows' && matrix.lane == 'native'")
for name in ("Verify full native graph has no retired QUIC or TLS engines",
             "Verify isolated MVP dependency profiles"):
    contains(required_step(access_build, name),
             "if: (runner.os == 'Linux' && matrix.lane == 'native') || (runner.os == 'Windows' && matrix.lane == 'client-profile')")
require("Compile-check isolated Windows server profile" not in workflow,
        "no dedicated Windows server compilation in mandatory CI")
contains(required_step(access_build, "Build genuine Linux server for Windows cross-OS access-key E2E"),
         "--no-default-features --features server-runtime --test access_key_reality_fixture --no-run --message-format=json",
         "Unexpected client artifact in Linux server profile",
         '("theia-server", "bin", False)', '("access_key_reality_fixture", "test", True)',
         'len(images) != 1')
contains(access_build, "access-key-linux/theia-server", "access-key-linux/access_key_reality_fixture")
contains(cross, "runs-on: windows-2025", "scripts/ci-wsl.py",
         "name: access-key-linux-server", "name: access-key-windows-compiled",
         "scripts/access-key-cross-os-ci.py", "--windows-client", "--windows-test",
         "--linux-fixture",
         "Provision exact Ubuntu guest and prove separate Linux VM kernel")
wsl = (ROOT / "scripts/ci-wsl.py").read_text(encoding="utf-8")
contains(wsl, 'DISTRO = "Ubuntu-24.04"', '"--web-download"', '"--no-launch"',
         '"--set-default-version", "2"', 'version != 2',
         '"uname", "-s"', '"uname", "-r"', '"apt-get", "update"',
         '"--no-install-recommends", "python3", "openssl"', "timeout=timeout")
require("Vampire/setup-wsl" not in cross, "do not reintroduce unbounded external WSL setup")
contains(cross, "actions: read", "scripts/ci-wait-coverage.py --native cross-host")
require(cross.index("Provision exact Ubuntu guest and prove separate Linux VM kernel") < cross.index("--native cross-host")
        < cross.index("actions/download-artifact@v4") < cross.index("Run native Windows import"),
        "prepare WSL before waiting; run only after both native images arrive")
require("additional-packages:" not in cross, "avoid unconditional WSL apt update")
require("cargo build" not in cross and "|| true" not in cross, "cross-host must use native artifacts")
cov, cg = job("coverage-native"), job("coverage-gate")
contains(cov, 'PYTHONIOENCODING: "utf-8"',
         "THEIA_TRACE_DIR: ${{ github.workspace }}/theia-coverage-traces",
         "diagnostic-traces-coverage-a${{ github.run_attempt }}-${{ runner.os }}-${{ matrix.shard }}",
         "runs-on: ${{ matrix.os == 'ubuntu-latest' && 'ubuntu-24.04' || matrix.os }}",
         'CARGO_PROFILE_DEV_DEBUG: "line-tables-only"',
         'CARGO_PROFILE_TEST_DEBUG: "line-tables-only"')
contains(cov, "os: [ubuntu-latest, windows-latest]", "shard: [3, 1, 5, 2, 4]",
         "fail-fast: false", "llvm-tools-preview", "cargo-llvm-cov@0.9.1", "tool: cargo-nextest@0.9.140",
         "cargo llvm-cov clean --profraw-only", 'workspaces: ". -> target/llvm-cov-target"',
         "if: runner.os == 'Linux' && matrix.shard == 2",
         "if: runner.os == 'Linux' && matrix.shard != 2 && matrix.shard != 3",
         "CI_PREPARE_LINUX_TUI: ${{ runner.os == 'Linux' && (matrix.shard == 2 || matrix.shard == 3) }}",
         "CI_PREPARE_PROTOCOL_FIXTURES: ${{ matrix.shard == 5 }}",
         "if: runner.os == 'Windows'\n        id: coverage-index",
         "cache-targets: true",
         "if: matrix.shard == 1\n        run: cargo llvm-cov nextest --workspace --lib --bins --all-features --locked --no-report --no-fail-fast",
         "if: runner.os == 'Linux' && matrix.shard == 2\n        run: cargo llvm-cov nextest --workspace --test '*' --all-features --locked --no-report --no-fail-fast",
         "if: runner.os == 'Windows' && matrix.shard == 2\n        run: python scripts/ci-coverage-tui.py --coverage-windows-integration",
         "if: matrix.shard == 3",
         "python scripts/ci-coverage-tui.py",
         "CI_PREPARE_WINDOWS_TERMINAL: ${{ runner.os == 'Windows' && (matrix.shard == 2 || matrix.shard == 3 || matrix.shard == 4) }}",
         "actions/cache/restore@v4", "actions/cache/save@v4",
         "path: ~/.cargo/registry/index", "windows-coverage-registry-index-v1-",
         "success() && runner.os == 'Windows' && matrix.shard == 1 && steps.coverage-index.outputs.cache-hit != 'true'",
         "THEIA_WINDOWS_PROXY_E2E_ALLOWED",
         "cargo llvm-cov test -p theia --all-features --locked --no-report --lib -- windows_system_proxy::tests::native_wininet_cas_recovery_and_foreign_override --ignored --exact",
         "--no-report --test tui_real_terminal -- compiled_client_proxy_conpty_lifecycle --ignored --exact",
         "Instrumented real WinINet CAS and recovery failed or did not execute",
         "Instrumented real ConPTY lifecycle failed or did not execute",
         "Instrument real disposable Windows WinINet lifecycle\n        if: runner.os == 'Windows' && matrix.shard == 1",
         "Instrument real disposable Windows ConPTY lifecycle\n        if: runner.os == 'Windows' && matrix.shard == 4",
         "if: matrix.shard >= 4", "$_.shard -eq [int]$env:COVERAGE_SHARD",
         "No mandatory fixtures assigned to coverage shard", "python scripts/ci-coverage-interop.py @target $name",
         "cargo llvm-cov report --lcov --include-build-script",
         "cargo llvm-cov report --json --include-build-script",
         "ci-coverage.py collect", "--llvm-json coverage-segments.json",
         "--shard ${{ matrix.shard }} --shards 5", "name: coverage-shard-a${{ github.run_attempt }}-${{ runner.os }}-${{ matrix.shard }}",
         "coverage-raw-failure-", "if-no-files-found: error")
# Registry reference peers use the ordinary dependency cache only.
require("coverage-rustls" not in cov, "retired vendored TLS cache must not return")
contains(job("specification"), "test_ci_coverage_interop.py")
interop_source = (ROOT / "scripts/ci-coverage-interop.py").read_text(encoding="utf-8")
contains(interop_source, '"cargo", "llvm-cov", "test", "-p", "theia", "--all-features"',
         '"--locked", "--no-report", *target, "--", name',
         '"--ignored", "--exact", "--nocapture"',
         'tui.run_windows_cached', 'len(passed) != 1', 'len(tui.SUCCESS.findall(output)) != 1')
require("Install independent protocol fixtures for instrumented interoperability" not in cov,
        "protocol fixtures must overlap exact toolchain preparation")

require(cov.index("shard: [3, 1, 5, 2, 4]") < cov.index("os: [ubuntu-latest, windows-latest]")
        and workflow.index("  access-key-build:\n") < workflow.index("  coverage-native:\n"),
        "submit the shared native artifact producer first without adding a gate")
fixtures = {"client_binary_chromium_socks5": 4, "client_binary_chromium_socks5_over_h3": 4,
            "native_clients_require_pki_and_exact_alpn": 5,
            "independent_aioquic_v1_v2_bidirectional_h3": 5,
            "routing::packet_modify::tests::independent_aioquic_initial_modify_v1_v2": 5,
            "independent_aioquic_live_modify_v1_v2": 5,
            "udp_relay::client_relay::tests::independent_quic_product_relay_v1_v2": 5,
            "server::hardening_tests::independent_external_reference_through_registered_reality_dispatchers": 5}
observed = re.findall(r"name = '([^']+)'; shard = (\d+) \}", cov)
require(len(observed) == len(fixtures) and {n: int(s) for n, s in observed} == fixtures,
        "every independent MVP fixture must execute once per platform")
require(cov.count("Instrument independent protocol and browser interoperability") == 1
        and cov.index("name = 'independent_aioquic_live_modify_v1_v2'")
        < cov.index("name = 'routing::packet_modify::tests::independent_aioquic_initial_modify_v1_v2'"),
        "run the consolidated independent integration targets before the shared lib harness")
contains(job("ci-gate"), 'shard {n}/5', 'for n in range(1, 6)')
require("shared-key: native-default-deps-v4" not in cov and "--filter-expr" not in cov
        and "--partition" not in cov,
        "instrumentation must be isolated and complete")
require(cov.count("cargo llvm-cov report --lcov --include-build-script") == 1, "export once per shard")
for name in ("Instrument real dual-mode TUI", "Instrument real disposable Windows WinINet",
             "Instrument real disposable Windows ConPTY", "Instrument independent protocol and browser interoperability"):
    require(cov.index(name) < cov.index("Export LCOV once"), "fixture must precede export")
contains(cg, "actions: read", "--wait-current-attempt",
         "ci-coverage.py gate --reports-dir coverage-shards --shards 5 --attempt ${{ github.run_attempt }}",
         "THEIA_COVERAGE_SYNTAX_TESTS", "coverage-summary-a${{ github.run_attempt }}")
coverage_source = (ROOT / "scripts/ci-coverage.py").read_text(encoding="utf-8")
require(coverage_source.index("excluded, lengths, zero_executable = classify_sources(sources)")
        < coverage_source.index('str(ROOT / "scripts/ci-wait-coverage.py")')
        < coverage_source.index("reports = read_shards(args.reports_dir, args.shards, args.attempt)")
        and "actions/download-artifact" not in cg,
        "classify exact source before download by verified REST ID and union")
require((cov + cg).count('--sha "${{ needs.specification.outputs.tested_sha }}"') == 2, "exact coverage SHA")
contains((ROOT / "scripts/ci-coverage.py").read_text(encoding="utf-8"), "MIN_PERCENT = 50",
         "read_shards", "identity in seen", 'report["inventory"] != expected',
         "Production sources missing executable evidence", "max(combined[name].get(number, 0), hits)")
linker_prepare = (ROOT / "scripts/ci-rust-toolchain.py").read_text(encoding="utf-8")
contains(linker_prepare, "def install_linux_linker():", "Unable to locate package libbpf-dev",
         "APT::Update::Error-Mode=any", "linker = pool.submit(install_linux_linker)")
require(workflow.count("run: python scripts/ci-rust-toolchain.py linker") == 2,
        "both direct native Linux provisioning paths must repair missing APT metadata")
require(cov.index("Prepare common Windows coverage profile") < cov.index("uses: Swatinem/rust-cache@v2")
        < cov.index("Instrument all native unit and binary tests"),
        "Windows coverage producer and consumers must hash the same profile before cache restore")
contains(cov, "if: runner.os == 'Windows'\n        id: coverage-profile",
         "python scripts/ci-coverage-tui.py --prepare-windows-coverage-profile",
         "always() && runner.os == 'Windows' && steps.coverage-profile.outcome == 'success'",
         "python scripts/ci-coverage-tui.py --cleanup-windows-coverage-profile")
coverage_tui = (ROOT / "scripts/ci-coverage-tui.py").read_text(encoding="utf-8")
contains(coverage_tui, "def profile_bytes(", "def check_windows_profile(",
         "with windows_coverage_profile(root):", "with windows_coverage_profile(Path.cwd()):",
         'with path.open("xb") as config:', "check_windows_profile(root).unlink()")
contains(coverage_tui, '"cargo", "llvm-cov", "test", "--workspace", "--all-features", "--locked"',
         '"--no-report", "--test", "tui_real_terminal", "--"',
         '"compiled_dual_mode_tui_invitation_import_apply_and_rollback"',
         '"--ignored", "--exact", "--nocapture"',
         'offline_resolution_miss(output)', 'CARGO_RESOLUTION_COMMAND.fullmatch(line)', 'and not ACTIVITY.search(activity)',
         '"cargo", "nextest", "run", "--workspace", "--test", "*", "--locked", "--no-fail-fast"',
         "execute(WINDOWS_INTEGRATION, env=dict(env), cwd=root, check=True)",
         '"cargo", "llvm-cov", "nextest", "--workspace", "--test", "*", "--all-features"',
         '"--locked", "--no-report", "--no-fail-fast"',
         "def run_windows_cached(env, execute):",
         'status, output = execute(dict(env, CARGO_NET_OFFLINE="true"))',
         'status, output = execute(dict(env, CARGO_NET_OFFLINE="false"))',
         "env, lambda selected: execute(selected, WINDOWS_COVERAGE_INTEGRATION, root)",
         "raise subprocess.CalledProcessError(status, WINDOWS_COVERAGE_INTEGRATION)")
tui = (ROOT / "crates/theia/tests/tui_real_terminal.rs").read_text(encoding="utf-8")
contains(tui, '#[ignore = "mandatory dedicated native coverage shard: real startup replay guard"]',
         "async fn compiled_dual_mode_tui_invitation_import_apply_and_rollback()",
         "Duration::from_secs(171)",
         'assert!(running.0.try_wait().unwrap().is_none())')
driver = (ROOT / "scripts/tui-real-terminal-e2e.py").read_text(encoding="utf-8")
contains(driver, "scenario_started = time.monotonic()", "replay_deadline = scenario_started + 121.0",
         "while (remaining := replay_deadline - time.monotonic()) > 0:", "time.sleep(remaining)",
         "assert time.monotonic() >= replay_deadline",
         "assert time.monotonic() - scenario_started - replay_wait <= 50.0")
require(driver.index("replay_deadline = scenario_started + 121.0")
        < driver.index("assert time.monotonic() >= replay_deadline")
        < driver.index("        def enroll():"),
        "REALITY cannot enroll before the full real startup window")
contains(driver, "def preview_enrollment():", 'phase("offline-preview")',
         "def confirm_enrollment():", "assert set(base.glob(\".theia-enroll-*\")) == before",
         'phase("replay-wait")', 'phase("confirmed-rollback")', "REAL_TUI_PHASE")
require(driver.index('phase("offline-preview")')
        < driver.index("assert time.monotonic() >= replay_deadline")
        < driver.index("        def confirm_enrollment():")
        < driver.index("        confirm_enrollment()", driver.index("        # First complete local enrollment")),
        "only offline preview may precede the real replay barrier")
contains(driver, "before_rollback = server.read_bytes()",
         "assert server.read_bytes() == before_rollback",
         "test_tunnels(http_port, socks_port, echo_port, parallel=True)",
         "with ThreadPoolExecutor(max_workers=2) as pool:",
         "probes = [pool.submit(http), pool.submit(socks)]", "probe.result()",
         'b"theia-conpty-http-open-ok"', 'b"theia-conpty-socks-open-ok"')
require(driver.index("before_rollback = server.read_bytes()")
        < driver.index("assert time.monotonic() >= replay_deadline")
        < driver.index("test_tunnels(http_port, socks_port, echo_port, parallel=True)")
        < driver.index('rollback_tty.wait("Авторизация восстановлена, новая revision=3")'),
        "nonmutating refusal may overlap replay; confirmed rollback follows real REALITY exchange")
contains(driver, "def wait_exit(self):", "self.reader.join(timeout=7.0)",
         'assert self.win.exitstatus == 0', 'assert self.child.returncode == 0',
         'rollback_tty = Terminal(server_cmd)', 'phase("rollback-terminal-ready")',
         "client_exit = pool.submit(tty.wait_exit)", "client_exit.result()",
         "client_drain = pool.submit(tty.close)", "client_drain.result()")
require(driver.index('phase("rollback-terminal-ready")')
        < driver.index("assert time.monotonic() >= replay_deadline")
        < driver.index('tty.wait("Локальный прокси остановлен")', driver.index('phase("reality-exchange")'))
        < driver.index("client_exit.result()")
        < driver.index('rollback_tty.send("y")')
        < driver.index("finish(rollback_tty)")
        < driver.index("client_drain.result()"),
        "warm only a separate idle server terminal before replay; zero-status client exit precedes confirmed rollback, both drains joined")
live = (ROOT / "crates/theia/tests/tunnel_liveness.rs").read_text(encoding="utf-8")
contains(live, "async fn production_h2_h3_asymmetric_traffic_half_close_and_idle()",
         "for transport in [Transport::H2, Transport::H3]", "cases.spawn(async move", "Case::LongUpload,",
         "Case::LongDownload,", "(23, Duration::from_secs(2))", "if long { 40 } else { 30 }", "Duration::from_secs(55)")
require("#[ignore" not in live, "real liveness remains mandatory")
contains((ROOT / "crates/theia-relay/src/relay_liveness.rs").read_text(encoding="utf-8"),
         "async fn sustained_progress_beyond_300_seconds_in_either_direction()",
         "#[tokio::test(start_paused = true)]", "for _ in 0..32", "Duration::from_secs(320)",
         "activity.run(progress, inactive", "activity.run(inactive, progress, \"idle\")")
profile = tomllib.loads((ROOT / ".config/nextest.toml").read_text(encoding="utf-8"))["profile"]["default"]
require(profile["default-filter"] == "all()" and profile["retries"] == 0
        and profile["fail-fast"] is False and profile["test-threads"] == 4,
        "bounded scheduling without exclusions or retries")
require({entry["filter"]: entry["priority"] for entry in profile["overrides"]} == {
    "test(=production_h2_h3_asymmetric_traffic_half_close_and_idle)": 100,
    "test(=compiled_tui_real_terminal_needs_y_and_obeys_content_bound_cas)": 90,
    "test(=auto_falls_back_only_after_udp_silence_and_uses_negative_cache)": 95,
}, "start long integration and Auto preflight cases early without changing their deadlines")
for term in ("run_browser_profile_observations.py browser-profile-observations", "run_native_quic_comparison.py",
             "native_binary_performance_comparison",
             "drivers/windows/windivert/test-package.ps1", "scripts/network-kernel-tests.py",
             "cargo build --locked -p theia --release --no-default-features --features server-runtime --bin theia-server",
             "cargo build --locked -p theia --release --no-default-features --features client-runtime --bin theia-client"):
    require(term not in workflow, "deferred work returned to critical path: " + term)
    contains(extended, term)
contains(job("network-kernel", extended), "sudo -n unshare -n true", "network-kernel-coverage-build.json --coverage",
         "cargo llvm-cov show-env --sh", "scripts/network-kernel-tests.py --verify-coverage coverage.json")
contains(job("native-backend-build", extended), "make -C drivers/linux",
         "drivers/windows/windivert/test-package.ps1", "OfficialPackageVerified=$false", "if-no-files-found: error")
contains(job("native-performance", extended), "abbb89834a406b4c53be0f1ac0b3ab1a65e66f8d",
         "check_native_performance.py", "--require-comparison", "--require-smoke")
contains(job("classifier-performance", extended), "917417b09f209334939c38551112081c480eb958",
         "THEIA_CLASSIFIER_BASELINE_BIN", "classifier-comparison.json", "--require-comparison")
contains(job("browser-e2e", extended), "run_browser_profile_observations.py", "--samples 3",
         "check_browser_profile_observations.py", "run_native_quic_comparison.py")
print("CI_MVP_SHARDS_EXTENDED_SCOPE_AND_SECURITY_CONTRACT_OK")
