#!/usr/bin/env python3
"""Regression tests for the merge-only coverage evidence gate."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_coverage", ROOT / "scripts/ci-coverage.py")
cov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cov)
wait_spec = importlib.util.spec_from_file_location("ci_wait_coverage", ROOT / "scripts/ci-wait-coverage.py")
wait_cov = importlib.util.module_from_spec(wait_spec)
wait_spec.loader.exec_module(wait_cov)

SHA = "1" * 40
A = "crates/theia/src/lib.rs"
B = "crates/theia/src/windows.rs"
FILES = {A: "a" * 64, B: "b" * 64}
LENGTHS = {A: 10, B: 10}
EXCLUDED = {A: {6}, B: set()}


def report(platform, files, sha=SHA):
    return {"schema": 1, "platform": platform, "sha": sha, "inventory": FILES.copy(), "files": files}


class CoverageTests(unittest.TestCase):
    def test_artifact_deadline_uses_absolute_500_second_attempt_budget(self):
        env = {"GITHUB_REPOSITORY": "owner/repo", "GITHUB_RUN_ID": "42",
               "GITHUB_RUN_ATTEMPT": "1", "GH_TOKEN": "fixture-token"}
        start = datetime(2026, 12, 12, tzinfo=timezone.utc)
        for attempt in (1, 2):
            env["GITHUB_RUN_ATTEMPT"] = str(attempt)
            run = {"id": 42, "run_attempt": attempt,
                   "created_at": (start if attempt == 1 else start - timedelta(days=1)).isoformat(),
                   "run_started_at": start.isoformat()}
            for elapsed in (0, 300, 499, 500, 501, -1):
                with self.subTest(attempt=attempt, elapsed=elapsed), \
                        patch.dict(os.environ, env), \
                        patch.object(wait_cov, "get_json", return_value=run), \
                        patch.object(wait_cov, "datetime", wraps=datetime) as clock, \
                        patch.object(wait_cov.time, "monotonic", return_value=1000.0):
                    clock.now.return_value = start + timedelta(seconds=elapsed)
                    if 0 <= elapsed < 500:
                        self.assertEqual(wait_cov.run_deadline()[-1], 1500.0 - elapsed)
                    else:
                        with self.assertRaisesRegex(ValueError, "outside 500s budget"):
                            wait_cov.run_deadline()

    def test_rest_metadata_retries_transient_errors_without_extending_deadline(self):
        import io
        from urllib.error import HTTPError, URLError

        url = "https://api.github.com/repos/owner/repo/actions/runs/42/artifacts"
        def error(status):
            return HTTPError(url, status, "fixture", {}, io.BytesIO(b""))
        clock = [1000.0]
        def sleep(delay):
            clock[0] += delay

        with patch.object(wait_cov.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(wait_cov.time, "sleep", side_effect=sleep), \
                patch.object(wait_cov, "urlopen", side_effect=[
                    error(500), URLError("temporary"), io.BytesIO(b'{"artifacts":[]}'),
                ]) as fetch:
            self.assertEqual(wait_cov.get_json(url, "fixture-token", 1005.0), {"artifacts": []})
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(clock[0], 1003.0)
            self.assertEqual([call.kwargs["timeout"] for call in fetch.call_args_list],
                             [5, 4, 2])

        clock[0] = 1000.0
        with patch.object(wait_cov.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(wait_cov.time, "sleep", side_effect=sleep), \
                patch.object(wait_cov, "urlopen", side_effect=error(500)) as fetch:
            with self.assertRaisesRegex(ValueError, "exceeded deadline"):
                wait_cov.get_json(url, "fixture-token", 1000.5)
            self.assertEqual(fetch.call_count, 1)
            self.assertEqual(clock[0], 1000.5)

        for status in (401, 403, 404):
            with self.subTest(status=status), \
                    patch.object(wait_cov, "urlopen", side_effect=error(status)) as fetch:
                with self.assertRaisesRegex(ValueError, f"HTTP {status}"):
                    wait_cov.get_json(url, "fixture-token")
                self.assertEqual(fetch.call_count, 1)

        with patch.object(wait_cov, "urlopen", return_value=io.BytesIO(b"bad json")) as fetch:
            with self.assertRaises(json.JSONDecodeError):
                wait_cov.get_json(url, "fixture-token")
            self.assertEqual(fetch.call_count, 1)

    def test_native_wait_requires_exact_attempt_unique_artifacts_and_producers(self):
        names = ("access-key-linux-server-a2", "access-key-windows-compiled-a2", "access-key-windows-boringssl-a2")
        records = [{"name": name, "id": n + 1, "expired": False,
                    "workflow_run": {"id": 42}, "size_in_bytes": 100,
                    "digest": "sha256:" + "a" * 64}
                   for n, name in enumerate(names)]
        stale = {**records[0], "name": "access-key-linux-server-a1"}
        self.assertEqual(wait_cov.native_artifacts(records + [stale], 2, "cross-host", 42), set())
        self.assertEqual(wait_cov.native_artifacts(records[:1], 2, "cross-host", 42), {names[1]})
        self.assertEqual(wait_cov.native_artifacts(records[:2], 2, "clippy", 42), {names[2]})
        self.assertEqual(wait_cov.native_artifacts(records, 2, "clippy", 42), set())
        actor = {**records[0], "name": "windows-unit-actor-a2", "id": 4}
        self.assertEqual(wait_cov.native_artifacts(records, 2, "actor", 42), {actor["name"]})
        self.assertEqual(wait_cov.native_artifacts(records + [actor], 2, "actor", 42), set())
        with self.assertRaises(ValueError):
            wait_cov.native_artifacts([actor, actor], 2, "actor", 42)
        failed_actor = {"name": "windows-smoke (shard 1/2)", "status": "completed", "conclusion": "failure"}
        self.assertEqual(wait_cov.failed_native_jobs([failed_actor], "actor"), [failed_actor["name"]])
        for bad in (records + [records[0]],
                    [{**records[0], "expired": True}] + records[1:],
                    [{**records[0], "workflow_run": {"id": 43}}] + records[1:],
                    [{**records[0], "id": records[1]["id"]}] + records[1:],
                    [{**records[0], "digest": None}] + records[1:]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wait_cov.native_artifacts(bad, 2, "cross-host", 42)
        failed = {"name": "Access-key native build (windows-latest)",
                  "status": "completed", "conclusion": "failure"}
        self.assertEqual(wait_cov.failed_native_jobs([failed], "clippy"), [failed["name"]])
        self.assertEqual(wait_cov.failed_native_jobs([{**failed, "status": "in_progress"}],
                                                     "clippy"), [])
        with self.assertRaises(ValueError):
            wait_cov.failed_native_jobs([failed, failed], "cross-host")

    def test_wait_requires_exact_attempt_complete_artifact_matrix(self):
        names = sorted(wait_cov.expected_artifacts(2, 2))
        records = [{"name": name, "id": n + 1, "expired": False, "workflow_run": {"id": 42},
                    "size_in_bytes": 100, "digest": "sha256:" + "a" * 64}
                   for n, name in enumerate(names)]
        stale = {**records[0], "name": records[0]["name"].replace("-a2-", "-a1-")}
        self.assertEqual(wait_cov.missing_artifacts(records + [stale], 2, 2, 42), set())
        self.assertEqual(wait_cov.missing_artifacts(records[:-1] + [stale], 2, 2, 42), {names[-1]})
        for bad in (records + [records[0]],
                    [{**records[0], "expired": True}] + records[1:],
                    [{**records[0], "workflow_run": {"id": 43}}] + records[1:],
                    records + [{**records[0], "name": "coverage-shard-a2-Other-1"}]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wait_cov.missing_artifacts(bad, 2, 2, 42)
        failed = {"name": "Coverage instrumented (windows-latest, shard 2/2)",
                  "status": "completed", "conclusion": "failure"}
        self.assertEqual(wait_cov.failed_jobs([failed], 2), [failed["name"]])
        self.assertEqual(wait_cov.failed_jobs([{**failed, "status": "in_progress", "conclusion": None}], 2), [])
        with self.assertRaises(ValueError):
            wait_cov.failed_jobs([failed, failed], 2)

    def test_consolidated_five_shard_artifact_inventory(self):
        names = sorted(wait_cov.expected_artifacts(3, 5))
        self.assertEqual(len(names), 10)
        records = [{"name": name, "id": n + 1, "expired": False,
                    "workflow_run": {"id": 42}, "size_in_bytes": 100,
                    "digest": "sha256:" + "a" * 64}
                   for n, name in enumerate(names)]
        self.assertEqual(wait_cov.missing_artifacts(records, 3, 5, 42), set())
        for platform in ("Linux", "Windows"):
            missing = f"coverage-shard-a3-{platform}-5"
            partial = [record for record in records if record["name"] != missing]
            self.assertEqual(wait_cov.missing_artifacts(partial, 3, 5, 42), {missing})
            extra = {**records[0], "id": 100, "name": f"coverage-shard-a3-{platform}-6"}
            with self.assertRaises(ValueError):
                wait_cov.missing_artifacts(records + [extra], 3, 5, 42)
        failed = {"name": "Coverage instrumented (windows-latest, shard 5/5)",
                  "status": "completed", "conclusion": "failure"}
        self.assertEqual(wait_cov.failed_jobs([failed], 5), [failed["name"]])

    def test_incremental_rest_download_retries_only_missing_archive(self):
        import hashlib
        import io
        import zipfile
        payload = b'{"fixture":true}'
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
            zipped.writestr("coverage.json", payload)
        archive = buffer.getvalue()
        names = sorted(wait_cov.expected_artifacts(1, 2))
        records = [{"name": name, "id": n + 1, "expired": False, "workflow_run": {"id": 42},
                    "size_in_bytes": len(archive),
                    "digest": "sha256:" + hashlib.sha256(archive).hexdigest()}
                   for n, name in enumerate(names)]
        calls = []
        unavailable = {4}

        def fetch(identity):
            calls.append(identity[0])
            if identity[0] in unavailable:
                raise wait_cov.NotReady()
            return archive

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            downloaded = {}
            self.assertEqual(wait_cov.collect_available(records[:3], 1, 2, 42,
                downloaded, output, fetch), {names[3]})
            self.assertEqual(wait_cov.collect_available(records, 1, 2, 42,
                downloaded, output, fetch), {names[3]})
            self.assertEqual(calls, [1, 2, 3, 4])
            unavailable.clear()
            self.assertEqual(wait_cov.collect_available(records, 1, 2, 42,
                downloaded, output, fetch), set())
            self.assertEqual(calls, [1, 2, 3, 4, 4])
            self.assertEqual({p.name for p in output.iterdir()}, set(names))
            for name in names:
                self.assertEqual((output / name / "coverage.json").read_bytes(), payload)
            mutated = [{**records[0], "id": 99}] + records[1:]
            with self.assertRaises(ValueError):
                wait_cov.collect_available(mutated, 1, 2, 42, downloaded, output, fetch)
        identity = (1, len(archive), "sha256:" + hashlib.sha256(archive).hexdigest())
        with self.assertRaises(ValueError):
            wait_cov.unpack_report(archive + b"x", identity)
        with self.assertRaises(ValueError):
            wait_cov.unpack_report(archive, (1, len(archive), "sha256:" + "0" * 64))
        for paths in (["../coverage.json"], ["coverage.json", "extra.json"]):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as zipped:
                for path in paths:
                    zipped.writestr(path, payload)
            broken = buffer.getvalue()
            with self.assertRaises(ValueError):
                wait_cov.unpack_report(broken, (1, len(broken),
                    "sha256:" + hashlib.sha256(broken).hexdigest()))

    def test_archive_redirect_never_forwards_workflow_token(self):
        from urllib.request import Request
        handler = wait_cov.AnonymousRedirect()
        request = Request("https://api.github.com/repos/a/b/actions/artifacts/1/zip",
                          headers={"Authorization": "Bearer secret"})
        redirected = handler.redirect_request(request, None, 302, "", {},
                                              "https://blob.example/signed")
        self.assertIsNone(redirected.get_header("Authorization"))
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "", {}, "http://blob.example/signed")

    def test_visual_review_test_fragments_are_not_production_sources(self):
        from unittest.mock import patch
        fixtures = (
            "tools/tui-review/gallery.rs",
            "tools/tui-review/reality-wizard-fixtures.rs",
            "tools/tui-review/profile-diagnostics-fixtures.rs",
        )
        sources = cov.inventory(ROOT)
        for name in fixtures:
            self.assertTrue((ROOT / name).is_file())
            self.assertNotIn(name, sources)
        for name in ("crates/theia/src/bin/theia-client.rs",
                     "crates/theia/src/bin/theia-server.rs",
                     "crates/theia/src/executable.rs",
                     "crates/theia/src/product.rs",
                     "crates/theia/build.rs"):
            self.assertIn(name, sources)
        # A future Rust module under tools must not silently disappear from
        # the denominator just because these three test fixtures are exempt.
        for unknown in ("tools/tui-review/runtime.rs", "tools/new.rs"):
            with patch.object(cov.subprocess, "check_output",
                              return_value=unknown.encode() + bytes([0])):
                with self.assertRaisesRegex(cov.EvidenceError, "Unclassified tracked Rust source"):
                    cov.inventory(ROOT)

    def test_vendored_boringssl_is_dependency_not_product_coverage(self):
        from unittest.mock import patch
        sources = cov.inventory(ROOT)
        expected = {
            "vendor/btls-sys/build/config.rs",
            "vendor/btls-sys/build/main.rs",
            "vendor/btls-sys/build/prefix.rs",
            "vendor/btls-sys/src/lib.rs",
        }
        self.assertEqual(cov.VENDORED_DEPENDENCY_SOURCES, expected)
        for name in expected:
            self.assertTrue((ROOT / name).is_file())
            self.assertNotIn(name, sources)
        for name in ("crates/theia/src/net/boringssl.rs",
                     "crates/theia/src/net/boringssl_quic.rs",
                     "crates/theia/src/reality_admission.rs",
                     "crates/theia/src/h2_btls.rs",
                     "crates/theia/build.rs"):
            self.assertIn(name, sources)
        for unknown in ("vendor/btls-sys/src/new.rs", "vendor/other/src/lib.rs"):
            with patch.object(cov.subprocess, "check_output",
                              return_value=unknown.encode() + bytes([0])):
                with self.assertRaisesRegex(cov.EvidenceError, "Unclassified tracked Rust source"):
                    cov.inventory(ROOT)

    def test_exact_head_rejects_modified_vendored_boringssl_and_manifest(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
            git("init", "-q")
            paths = ("vendor/btls-sys/build/main.rs", "vendor/btls-sys/BORINGSSL_REVISION",
                     "Cargo.toml", "Cargo.lock", "crates/theia/src/lib.rs")
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("original\n", encoding="utf-8")
            git("add", ".")
            git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
                "commit", "-qm", "fixture")
            sha = git("rev-parse", "HEAD")
            cov.exact_head(root, sha)
            for name in paths:
                with self.subTest(name=name):
                    (root / name).write_text("changed\n", encoding="utf-8")
                    with self.assertRaises(subprocess.CalledProcessError):
                        cov.exact_head(root, sha)
                    git("restore", "--", name)
                    cov.exact_head(root, sha)

    def test_wintun_fixture_is_isolated_but_product_tun_sources_are_in_inventory(self):
        import tomllib
        spike = "spikes/wintun-stack"
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
        self.assertIn(spike, workspace["exclude"])
        self.assertNotIn(spike, workspace["members"])
        manifest = tomllib.loads((ROOT / spike / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertFalse(manifest["package"]["publish"])
        self.assertIn("workspace", manifest)
        sources = cov.inventory(ROOT)
        self.assertTrue((ROOT / spike / "src/lib.rs").is_file())
        self.assertFalse((ROOT / spike / "src/flow_stack.rs").exists())
        self.assertNotIn(f"{spike}/src/lib.rs", sources)
        for path in ("routing/tun_stack.rs", "routing/tun_ledger.rs",
                     "routing/tun_ledger/store.rs", "routing/tun_ledger/dns.rs",
                     "routing/tun_lifecycle.rs", "routing/carrier_socket.rs",
                     "routing/wintun.rs", "routing/wintun/capture.rs",
                     "routing/windows_guard.rs", "routing/windows_guard/journal.rs",
                     "routing/windows_guard/registrar.rs", "routing/windows_guard/owner.rs",
                     "routing/windows_guard/service.rs",
                     "routing/windows_guard/service/installation.rs",
                     "routing/windows_guard/service/pipe.rs",
                     "local_proxy/standalone.rs", "local_proxy/standalone/tun_actor.rs"):
            self.assertTrue((ROOT / "crates/theia/src" / path).is_file())
            self.assertIn(f"crates/theia/src/{path}", sources)

    def test_kernel_coverage_verifier_rejects_missing_or_zero_actual_counts(self):
        kernel_spec = importlib.util.spec_from_file_location(
            "network_kernel_tests", ROOT / "scripts/network-kernel-tests.py")
        kernel = importlib.util.module_from_spec(kernel_spec)
        kernel_spec.loader.exec_module(kernel)
        anchors = [
            ("crates/theia/src/routing/linux_rules.rs", "self.admissions = next_admissions;"),
            ("crates/theia/src/routing/linux_carrier.rs", "set_mark(&lease.fd, mark)?;"),
            ("crates/theia/src/routing/linux_rules.rs", "journal.restored = true;"),
            ("crates/theia/src/routing/linux_rules.rs", "journal.restored = true; // old-boot absence reconciliation"),
            ("crates/theia/src/routing/packet_modify.rs", "assert_eq!(count, 3);"),
            ("crates/theia/src/routing/linux_ingress.rs", "Ok(TransparentTcp { stream, key })"),
        ]
        evidence = {"platform": "Linux", "files": {}}
        locations = []
        for source, anchor in anchors:
            lines = (ROOT / source).read_text(encoding="utf-8").splitlines()
            numbers = [str(n) for n, line in enumerate(lines, 1) if line.strip() == anchor]
            self.assertEqual(len(numbers), 1)
            evidence["files"].setdefault(source, {})[numbers[0]] = 1
            locations.append((source, numbers[0]))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "coverage.json"
            path.write_text(json.dumps(evidence), encoding="utf-8")
            kernel.verify_coverage(path)
            for source, line in locations:
                for value in (0, None):
                    if value is None:
                        evidence["files"][source].pop(line)
                    else:
                        evidence["files"][source][line] = value
                    path.write_text(json.dumps(evidence), encoding="utf-8")
                    with self.assertRaises(SystemExit):
                        kernel.verify_coverage(path)
                    evidence["files"][source][line] = 1

    def test_union_not_average_and_exact_threshold(self):
        linux = report("Linux", {A: {"1": 1, "2": 0, "3": 1, "6": 1}})
        windows = report("Windows", {A: {"1": 0, "2": 1, "3": 0}, B: {"1": 1, "2": 0, "3": 0, "4": 0, "5": 0}})
        result = cov.combine([linux, windows], FILES, SHA, EXCLUDED, LENGTHS)
        self.assertEqual(result["minimum_percent"], 50)
        self.assertEqual((result["covered"], result["total"]), (4, 8))
        self.assertEqual(result["percent"], 50.0)
        self.assertTrue(result["passed"])
        windows["files"][B]["1"] = 0
        self.assertFalse(cov.combine([linux, windows], FILES, SHA, EXCLUDED, LENGTHS)["passed"])

    def test_missing_platform_file_stale_and_invalid_evidence_fail_closed(self):
        linux = report("Linux", {A: {"1": 1}})
        cases = [
            [linux],
            [linux, report("Linux", {B: {"1": 1}})],
            [linux, report("Windows", {A: {"1": 1}})],
            [linux, report("Windows", {B: {"1": 1}}, "2" * 40)],
            [linux, report("Windows", {B: {"11": 1}})],
            [linux, report("Windows", {B: {"1": True}})],
            [linux, report("Windows", {B: {"1": 2}})],
            [linux, report("Windows", {B: {}})],
        ]
        for reports in cases:
            with self.subTest(reports=reports), self.assertRaises(cov.EvidenceError):
                cov.combine(reports, FILES, SHA, EXCLUDED, LENGTHS)

    def test_shard_matrix_union_and_artifact_identity(self):
        from copy import deepcopy
        reports = []
        for platform in sorted(cov.PLATFORMS):
            for shard in (1, 2):
                value = report(platform, {A: {"1": int(shard == 1), "2": int(shard == 2)},
                                          B: {"1": int(platform == "Windows")}})
                value.update(schema=2, shard=shard, shards=2)
                reports.append(value)
        result = cov.combine(reports, FILES, SHA, EXCLUDED, LENGTHS, shards=2)
        self.assertEqual((result["covered"], result["total"]), (3, 3))
        self.assertEqual(result["shards_per_platform"], 2)
        for mutate in ("missing", "duplicate", "stale", "wrong-count", "boolean", "inventory"):
            broken = deepcopy(reports)
            if mutate == "missing":
                broken.pop()
            elif mutate == "duplicate":
                broken[-1] = deepcopy(broken[0])
            elif mutate == "stale":
                broken[0]["sha"] = "2" * 40
            elif mutate == "wrong-count":
                broken[0]["shards"] = 3
            elif mutate == "boolean":
                broken[0]["shard"] = True
            else:
                broken[0]["inventory"].pop(A)
            with self.subTest(mutate=mutate), self.assertRaises(cov.EvidenceError):
                cov.combine(broken, FILES, SHA, EXCLUDED, LENGTHS, shards=2)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for value in reports:
                folder = root / f"coverage-shard-{value['platform']}-{value['shard']}"
                folder.mkdir()
                (folder / "coverage.json").write_text(json.dumps(value), encoding="utf-8")
            self.assertEqual(len(cov.read_shards(root, 2)), 4)
            with self.assertRaises(cov.EvidenceError):
                cov.read_shards(root, 2, attempt=2)
            for folder in list(root.iterdir()):
                folder.rename(folder.with_name(folder.name.replace("coverage-shard-", "coverage-shard-a2-")))
            self.assertEqual(len(cov.read_shards(root, 2, attempt=2)), 4)
            with self.assertRaises(cov.EvidenceError):
                cov.read_shards(root, 2, attempt=1)
            wrong = root / "coverage-shard-a2-Linux-1" / "coverage.json"
            wrong.write_text(json.dumps(reports[1]), encoding="utf-8")
            with self.assertRaises(cov.EvidenceError):
                cov.read_shards(root, 2, attempt=2)

    def test_lcov_rejects_truncation_wrong_counts_and_duplicate_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            text = f"TN:\nSF:{root / A}\nDA:1,3\nDA:2,0\nLF:2\nLH:1\nend_of_record\n"
            self.assertEqual(cov.read_lcov(text, root, FILES), {A: {"1": 1, "2": 0}})
            for bad in (text.replace("end_of_record\n", ""), text.replace("LF:2", "LF:3"),
                        text.replace("LH:1", "LH:2"), text.replace("DA:2,0", "DA:1,0"), text + text):
                with self.subTest(bad=bad), self.assertRaises(cov.EvidenceError):
                    cov.read_lcov(bad, root, FILES)

    def test_llvm_file_union_can_differ_from_function_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / A
            source.parent.mkdir(parents=True)
            source.write_text("first\nsecond\nthird\n", encoding="utf-8")
            record = {
                "filename": str(source),
                "segments": [[1, 1, 3, True, True, False],
                             [2, 1, 0, True, True, False],
                             [2, 5, 0, False, False, False]],
                "summary": {"lines": {"count": 3, "covered": 2}},
            }
            export = {"type": "llvm.coverage.json.export", "version": "2.0.1",
                      "data": [{"files": [record]}]}
            for version in ("2.0.1", "3.1.0"):
                export["version"] = version
                llvm = cov.read_llvm_export(export, root, FILES)
                self.assertEqual(llvm[A], ({"1": 1, "2": 1}, 3, 2))
            for version in ("3.2.0", "4.0.0", "invalid", None):
                with self.subTest(version=version), self.assertRaises(cov.EvidenceError):
                    cov.read_llvm_export({**export, "version": version}, root, FILES)
            for bad in ({"type": "other"}, {"data": []}, {"data": [{"files": None}]}):
                with self.subTest(bad=bad), self.assertRaises(cov.EvidenceError):
                    cov.read_llvm_export({**export, **bad}, root, FILES)
            text = f"SF:{source}\nDA:1,3\nDA:2,3\nLF:3\nLH:2\nend_of_record\n"
            self.assertEqual(cov.read_lcov(text, root, FILES, llvm), {A: {"1": 1, "2": 1}})
            for bad in (text.replace("DA:2,3\n", ""), text.replace("DA:2,3", "DA:2,0"),
                        text.replace("LF:3", "LF:2"), text.replace("end_of_record\n", ""),
                        text + text):
                with self.subTest(bad=bad), self.assertRaises(cov.EvidenceError):
                    cov.read_lcov(bad, root, FILES, llvm)
            with self.assertRaises(cov.EvidenceError):
                cov.read_lcov(text, root, FILES, {**llvm, B: ({}, 0, 0)})
            with self.assertRaises(cov.EvidenceError):
                cov.llvm_segment_lines([[1, 1, 0, True, True, False],
                                       [1, 1, 0, False, False, False]], 3)

    def test_llvm_segment_skips_gaps_and_tracks_wrapped_regions(self):
        segments = [[1, 1, 0, True, True, False],
                    [3, 1, 0, False, True, False],
                    [4, 1, 7, True, True, False],
                    [5, 1, 0, False, True, False],
                    [5, 2, 0, True, True, True],
                    [6, 1, 0, False, False, False]]
        self.assertEqual(cov.llvm_segment_lines(segments, 6),
                         {"1": 0, "2": 0, "4": 1, "5": 1, "6": 0})

    def test_llvm_zero_length_skipped_segment_can_share_position(self):
        segments = [[1, 1, 5, True, True, False],
                    [2, 3, 0, False, True, False],
                    [2, 3, 5, True, False, False],
                    [4, 1, 0, False, False, False]]
        # A skipped entry at the start of line 2 suppresses mapping on that
        # line; the resumed region supplies the wrapped count on line 3.
        self.assertEqual(cov.llvm_segment_lines(segments, 4),
                         {"1": 1, "3": 1, "4": 1})
        for bad in ([segments[0], segments[2], segments[1]],
                    [segments[2], segments[0]], [segments[0], segments[0]]):
            with self.subTest(bad=bad), self.assertRaises(cov.EvidenceError):
                cov.llvm_segment_lines(bad, 4)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(cov.EvidenceError):
            cov.strict_object([("a", 1), ("a", 0)])

    def test_exclude_only_test_only_rust_syntax(self):
        try:
            import tree_sitter
            import tree_sitter_rust
        except ImportError:
            if os.environ.get("THEIA_COVERAGE_SYNTAX_TESTS") == "required":
                raise
            self.skipTest("syntax parser installed in coverage-gate")
        source = b"""fn production() -> u32 { 1 }
#[cfg(not(test))]
fn live() -> u32 { 2 }
#[cfg(test)]
mod tests {
    #[test]
    fn test_it() { assert_eq!(1, 1); }
}
#[tokio::test]
async fn test_async() {}
#[cfg(any(test, windows))]
fn maybe_live() {}
"""
        self.assertEqual(cov.test_only_lines(source), set(range(4, 11)))
        self.assertFalse(cov.test_only_attribute(b"#[cfg(not(test))]"))
        self.assertFalse(cov.test_only_attribute(b"#[cfg(any(test, windows))]"))
        self.assertTrue(cov.test_only_attribute(b'#[cfg(all(target_os = "linux", test))]'))
        self.assertTrue(cov.test_only_attribute(b"#[cfg(not(any(not(test), windows)))]"))
        self.assertFalse(cov.test_only_attribute(b"#[cfg(all(not(test), windows))]"))
        self.assertFalse(cov.test_only_attribute(b"#[custom::test]"))


    def test_source_classification_reports_exact_failing_paths_and_positions(self):
        try:
            import tree_sitter
            import tree_sitter_rust
        except ImportError:
            if os.environ.get("THEIA_COVERAGE_SYNTAX_TESTS") == "required":
                raise
            self.skipTest("syntax parser installed in coverage-gate")
        sources = {A: b"fn production() {}\n#[cfg(test)]\nfn fixture() {}\n",
                   B: b"mod nested;\n"}
        excluded, lengths, zero = cov.classify_sources(sources)
        self.assertEqual(excluded, {A: {2, 3}, B: set()})
        self.assertEqual(lengths, {A: 3, B: 1})
        self.assertEqual(zero, {B})
        invalid = b"fn malformed( {\n"
        with self.assertRaises(cov.EvidenceError) as error:
            cov.classify_sources({A: invalid, B: invalid})
        message = str(error.exception)
        self.assertIn("2 source classification error(s)", message)
        for name in (A, B):
            self.assertRegex(message, name.replace(".", r"\.") + r": \d+:\d+")

    def test_cfg_local_witness_keeps_production_moves_in_inventory(self):
        try:
            import tree_sitter
            import tree_sitter_rust
        except ImportError:
            if os.environ.get("THEIA_COVERAGE_SYNTAX_TESTS") == "required":
                raise
            self.skipTest("syntax parser installed in coverage-gate")
        source = b"""struct Prepared {
    #[cfg(test)]
    witness: bool,
    state: u32,
}
fn finish(prepared: Prepared) -> u32 {
    #[cfg(test)]
    let witness = prepared.witness;
    let state = prepared.state;
    #[cfg(test)]
    assert!(witness);
    state
}
"""
        excluded, lengths, zero = cov.classify_sources({A: source})
        self.assertTrue({7, 8, 10, 11} <= excluded[A])
        self.assertNotIn(9, excluded[A])
        self.assertNotIn(12, excluded[A])
        self.assertEqual(lengths[A], 13)
        self.assertEqual(zero, set())

    def test_literal_identity_module_keeps_inventory_without_fake_executable_lines(self):
        try:
            import tree_sitter
            import tree_sitter_rust
        except ImportError:
            if os.environ.get("THEIA_COVERAGE_SYNTAX_TESTS") == "required":
                raise
            self.skipTest("syntax parser installed in coverage-gate")
        source = rb'''//! installed namespace
pub(super) const NAME: &str = "TheiaAntiDpiOwner";
pub(super) const PIPE: &str = r"\\.\pipe\theia-anti-dpi-machine-v1";
pub(super) const MARKER: &[u8] = b"setup-v1";
#[cfg(test)]
mod tests { #[test] fn check() {} }
'''
        excluded, lengths, zero = cov.classify_sources({A: source})
        self.assertEqual(zero, {A})
        self.assertEqual(excluded[A], {5, 6})
        self.assertEqual(lengths[A], 6)
        for live in (
            b'const NAME: &str = build_name();',
            b'const NAME: &str = { "name" };',
            b'const NAME: &str = concat!("a", "b");',
            b'const NAME: &str = "name";\nfn live() {}',
            b'#[custom]\nconst NAME: &str = "name";',
            b'#[cfg(any(test, windows))]\nfn live() {}',
            b'static NAME: &str = "name";',
        ):
            with self.subTest(live=live):
                self.assertFalse(cov.zero_executable_source(live))

    def test_module_indexes_and_test_only_files_keep_inventory_without_fake_lines(self):
        try:
            import tree_sitter
            import tree_sitter_rust
        except ImportError:
            if os.environ.get("THEIA_COVERAGE_SYNTAX_TESTS") == "required":
                raise
            self.skipTest("syntax parser installed in coverage-gate")
        for source in (b"//! module index\npub(crate) mod tls;\nmod error;\n",
                       b"#[cfg(feature = \"server-runtime\")]\npub(crate) mod server_session;\n"
                       b"#[cfg(any(feature = \"client-runtime\", test))]\npub(crate) mod session;\n",
                       b"#![cfg(test)]\nuse super::*;\nfn helper() {}\n"):
            self.assertTrue(cov.zero_executable_source(source))
        for source in (b"mod inline { fn live() {} }", b"mod tls;\nfn live() {}",
                       b"#![cfg(any(test, windows))]\nfn live() {}",
                       b"#[cfg(test)]\nfn helper() {}\nfn live() {}",
                       b'#[cfg(feature = "client-runtime")]\nmod inline { fn live() {} }',
                       b'#[cfg(feature = "client-runtime")]\nfn live() {}',
                       b'#[cfg_attr(unix, custom)]\nmod tls;',
                       b'#[custom]\nmod tls;',
                       b'include!("generated.rs");', b"macro_rules! live { () => {} }"):
            self.assertFalse(cov.zero_executable_source(source))
        self.assertEqual(cov.test_only_lines(b"#![cfg(test)]\nfn helper() {}\n"), {1, 2})
        linux = report("Linux", {A: {"1": 1}})
        windows = report("Windows", {A: {"1": 1}})
        with self.assertRaises(cov.EvidenceError):
            cov.combine([linux, windows], FILES, SHA, EXCLUDED, LENGTHS)
        result = cov.combine([linux, windows], FILES, SHA, EXCLUDED, LENGTHS, {B})
        self.assertEqual(result["files"][B], {"covered": 0, "total": 0})
        self.assertEqual((result["covered"], result["total"]), (1, 1))
        windows["files"][B] = {"1": 0}
        result = cov.combine([linux, windows], FILES, SHA, EXCLUDED, LENGTHS, {B})
        self.assertEqual((result["covered"], result["total"]), (1, 2))


if __name__ == "__main__":
    unittest.main()
