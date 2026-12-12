#!/usr/bin/env python3
"""Fail-closed production Rust line coverage for the exact merged commit.

Use the union of executable line identities from native Linux and Windows
LLVM reports. A line is covered if either platform executed it. Never average
percentages or count a source file twice. Exclude only test-only syntax and
non-product sources (integration tests, dependency and research spike code).
Missing production files, incomplete evidence and stale reports fail the gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {"Linux", "Windows"}
SHA = re.compile(r"[0-9a-f]{40}\Z")
MIN_PERCENT = 50
# Verified six-field segment layouts, including LLVM 23.1.5 (Rust 1.100).
LLVM_EXPORT_VERSIONS = {"2.0.1", "3.1.0"}
# These exact files are injected only into the visual-review test harness.
# Keep any new, unclassified Rust source fail-closed; do not exclude tools/**.
VISUAL_TEST_FIXTURES = frozenset({
    "tools/tui-review/gallery.rs",
    "tools/tui-review/reality-wizard-fixtures.rs",
    "tools/tui-review/profile-diagnostics-fixtures.rs",
})


# Pinned third-party btls-sys wrapper (including dependency-build glue).
# Do not exclude vendor/** or new, unclassified Rust files. Theia runtime
# TLS/QUIC/admission code under crates/theia/src remains in the denominator.
VENDORED_DEPENDENCY_SOURCES = frozenset({
    "vendor/btls-sys/build/config.rs",
    "vendor/btls-sys/build/main.rs",
    "vendor/btls-sys/build/prefix.rs",
    "vendor/btls-sys/src/lib.rs",
})

class EvidenceError(ValueError):
    pass


def inventory(root: Path) -> dict[str, str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=root)
    sources = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        name = item.decode("utf-8")
        path = PurePosixPath(name)
        if path.suffix != ".rs":
            continue
        parts = path.parts
        if len(parts) >= 4 and parts[0] == "crates" and parts[2] == "src":
            pass
        elif len(parts) == 3 and parts[0] == "crates" and parts[2] == "build.rs":
            pass
        elif name in VISUAL_TEST_FIXTURES or name in VENDORED_DEPENDENCY_SOURCES or parts[0] in {"spikes", "tests"} or (
            len(parts) >= 4 and parts[0] == "crates" and parts[2] in {"tests", "benches", "examples"}
        ):
            continue
        else:
            raise EvidenceError(f"Unclassified tracked Rust source: {name}")
        file = root / name
        if file.is_symlink() or not file.is_file():
            raise EvidenceError(f"Source is not a regular file: {name}")
        # Git on Windows may check out CRLF; line identities remain the same.
        sources[name] = hashlib.sha256(file.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if not sources:
        raise EvidenceError("Empty production source inventory")
    return sources


def exact_head(root: Path, sha: str) -> None:
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if not SHA.fullmatch(sha) or actual != sha:
        raise EvidenceError("Coverage does not belong to the checked-out merge SHA")
    subprocess.run(["git", "diff", "--quiet", "--ignore-submodules=none", "HEAD", "--",
                    "crates", "Cargo.toml", "Cargo.lock", "vendor/btls-sys"],
                   cwd=root, check=True)


def source_name(raw: str, root: Path) -> str | None:
    path = Path(raw)
    if not path.is_absolute():
        path = root / path
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None  # External dependency, not an owned source.


def llvm_segment_lines(segments: list, max_line: int) -> dict[str, int]:
    """Reconstruct LLVM file-level LineCoverageStats from export segments.

    The line summary is calculated per function group, not from these unique
    file lines. Match the actual LCOV DA records instead of equating counts.
    """
    if not isinstance(segments, list):
        raise EvidenceError("Missing LLVM file segments")
    grouped = {}
    previous = (0, 0)
    previous_has_count = True
    for segment in segments:
        if (not isinstance(segment, list) or len(segment) != 6
                or any(type(value) is not int for value in segment[:3])
                or any(type(value) is not bool for value in segment[3:])):
            raise EvidenceError("Malformed LLVM coverage segment")
        line, column, hits, has_count, entry, gap = segment
        position = (line, column)
        # Match LLVM SegmentBuilder's invariant: a skipped zero-length
        # region can be followed by another segment at the same position.
        if (not 1 <= line <= max_line + 1 or column < 1 or hits < 0
                or position < previous or (position == previous and previous_has_count)):
            raise EvidenceError(f"Invalid or unordered LLVM coverage segment at {line}:{column}")
        previous = position
        previous_has_count = has_count
        grouped.setdefault(line, []).append(segment)
    result = {}
    wrapped = None
    for line in range(1, previous[0] + 1):
        current = grouped.get(line, [])
        starts = [s for s in current if s[3] and s[4] and not s[5]]
        skipped = bool(current and not current[0][3] and current[0][4])
        mapped = (not skipped and ((wrapped is not None and wrapped[3]) or bool(starts))
                  or any(s[3] and s[4] for s in current))
        if mapped:
            if line > max_line:
                raise EvidenceError("LLVM mapped line outside tracked source")
            count = max([wrapped[2] if wrapped is not None else 0] + [s[2] for s in starts])
            result[str(line)] = int(count > 0)
        if current:
            wrapped = current[-1]
    return result


def read_llvm_export(data: dict, root: Path, expected: dict[str, str]) -> dict:
    if not isinstance(data, dict) or data.get("type") != "llvm.coverage.json.export":
        raise EvidenceError("Invalid LLVM JSON export type")
    version = data.get("version")
    if not isinstance(version, str) or version not in LLVM_EXPORT_VERSIONS:
        raise EvidenceError(f"Unsupported LLVM JSON export version: {version!r}")
    print(f"LLVM JSON export version: {version}", flush=True)
    if (not isinstance(data.get("data"), list) or len(data["data"]) != 1
            or not isinstance(data["data"][0], dict)
            or not isinstance(data["data"][0].get("files"), list)):
        raise EvidenceError("Incomplete LLVM JSON file export")
    result = {}
    for record in data["data"][0]["files"]:
        if not isinstance(record, dict) or not isinstance(record.get("filename"), str):
            raise EvidenceError("Malformed LLVM file record")
        name = source_name(record["filename"], root)
        if name not in expected:
            continue
        if name in result:
            raise EvidenceError(f"Duplicate LLVM production source: {name}")
        summary = record.get("summary")
        if not isinstance(summary, dict) or not isinstance(summary.get("lines"), dict):
            raise EvidenceError(f"Missing LLVM line summary: {name}")
        summary = summary["lines"]
        lf, lh = summary.get("count"), summary.get("covered")
        if type(lf) is not int or type(lh) is not int or not 0 <= lh <= lf:
            raise EvidenceError(f"Malformed LLVM line summary: {name}")
        length = len((root / name).read_bytes().splitlines())
        try:
            lines = llvm_segment_lines(record.get("segments"), length)
        except EvidenceError as error:
            raise EvidenceError(f"{name}: {error}") from error
        result[name] = (lines, lf, lh)
    if not result:
        raise EvidenceError("Empty LLVM production export")
    return result


def read_lcov(text: str, root: Path, expected: dict[str, str],
              llvm: dict | None = None) -> dict[str, dict[str, int]]:
    files: dict[str, dict[str, int]] = {}
    active = False
    source = None
    lines: dict[str, int] = {}
    lf = lh = None
    for raw in text.splitlines():
        if raw.startswith("SF:"):
            if active:
                raise EvidenceError("LCOV record missing end_of_record")
            active = True
            source = source_name(raw[3:], root)
            lines = {}
            lf = lh = None
        elif raw.startswith("DA:"):
            if not active:
                raise EvidenceError("LCOV line outside a source record")
            fields = raw[3:].split(",")
            if len(fields) not in {2, 3} or not all(v.isascii() and v.isdecimal() for v in fields[:2]):
                raise EvidenceError("Malformed LCOV DA")
            number, hits = map(int, fields[:2])
            if number < 1 or str(number) in lines:
                raise EvidenceError("Invalid or duplicate executable line")
            lines[str(number)] = int(hits > 0)
        elif raw.startswith(("LF:", "LH:")):
            if not active or not raw[3:].isascii() or not raw[3:].isdecimal():
                raise EvidenceError("Malformed LCOV line summary")
            if raw.startswith("LF:"):
                if lf is not None:
                    raise EvidenceError("Duplicate LF")
                lf = int(raw[3:])
            else:
                if lh is not None:
                    raise EvidenceError("Duplicate LH")
                lh = int(raw[3:])
        elif raw == "end_of_record":
            if not active or lf is None or lh is None or not 0 <= lh <= lf:
                raise EvidenceError(f"Incomplete or inconsistent LCOV record: {source}")
            if llvm is None:
                if lf != len(lines) or lh != sum(lines.values()):
                    raise EvidenceError(f"Inconsistent LCOV line counts: {source}")
            elif source in expected:
                # LLVM LF/LH are summed per function group. DA is the union
                # of unique mapped lines in the file. Verify both against the
                # second export from the exact same instrumented profiles.
                if source not in llvm:
                    raise EvidenceError(f"LCOV source absent from LLVM export: {source}")
                expected_lines, expected_lf, expected_lh = llvm[source]
                if (lf, lh) != (expected_lf, expected_lh):
                    raise EvidenceError(f"LCOV/LLVM summary mismatch: {source}; "
                                        f"LCOV={lf}/{lh}, LLVM={expected_lf}/{expected_lh}")
                if lines != expected_lines:
                    missing = sorted(set(expected_lines) - set(lines), key=int)
                    extra = sorted(set(lines) - set(expected_lines), key=int)
                    different = sorted((n for n in lines.keys() & expected_lines.keys()
                                        if lines[n] != expected_lines[n]), key=int)
                    raise EvidenceError(f"LCOV/LLVM segment mismatch: {source}; "
                                        f"missing={missing[:10]} ({len(missing)}), "
                                        f"extra={extra[:10]} ({len(extra)}), "
                                        f"hit mismatch={different[:10]} ({len(different)})")
            if source in expected:
                if source in files:
                    raise EvidenceError(f"Duplicate production source record: {source}")
                files[source] = lines
            active = False
        elif raw and not raw.startswith(("TN:", "FN:", "FNDA:", "FNF:", "FNH:", "BRDA:", "BRF:", "BRH:", "VER:")):
            raise EvidenceError("Unrecognized LCOV record")
    if active or not files:
        raise EvidenceError("Incomplete or empty native coverage report")
    if llvm is not None and set(files) != set(llvm):
        raise EvidenceError("LCOV/LLVM production source inventory mismatch")
    return files


def cfg_production_values(expression: bytes) -> set[bool]:
    """Conservative Boolean analysis with test=false; other cfg atoms unknown."""
    token_re = re.compile(rb'[A-Za-z_][A-Za-z_0-9]*|"(?:\\.|[^"\\])*"|[(),=]')
    tokens = token_re.findall(expression)
    if b"".join(tokens) != expression:
        raise EvidenceError("Unrecognized cfg expression")
    pos = 0

    def take():
        nonlocal pos
        if pos >= len(tokens):
            raise EvidenceError("Incomplete cfg predicate")
        token = tokens[pos]
        pos += 1
        return token

    def predicate():
        nonlocal pos
        name = take()
        if not re.fullmatch(rb"[A-Za-z_][A-Za-z_0-9]*", name):
            raise EvidenceError("Invalid cfg predicate")
        if pos < len(tokens) and tokens[pos] == b"=":
            pos += 1
            if not take().startswith(b'"'):
                raise EvidenceError("Invalid cfg value")
            return {False, True}
        if pos >= len(tokens) or tokens[pos] != b"(":
            return {False} if name == b"test" else {False, True}
        pos += 1
        args = []
        while pos < len(tokens) and tokens[pos] != b")":
            args.append(predicate())
            separator = take()
            if separator == b")":
                pos -= 1
                break
            if separator != b",":
                raise EvidenceError("Invalid cfg arguments")
        if take() != b")":
            raise EvidenceError("Unclosed cfg expression")
        if name == b"not" and len(args) == 1:
            return {not value for value in args[0]}
        if name == b"all":
            result = {True}
            for arg in args:
                result = {left and right for left in result for right in arg}
            return result
        if name == b"any":
            result = {False}
            for arg in args:
                result = {left or right for left in result for right in arg}
            return result
        return {False, True}

    values = predicate()
    if pos != len(tokens):
        raise EvidenceError("Trailing cfg tokens")
    return values


def test_only_attribute(raw: bytes) -> bool:
    compact = re.sub(rb"\s+", b"", raw)
    if compact.startswith(b"#[cfg(") and compact.endswith(b")]"):
        try:
            return True not in cfg_production_values(compact[6:-2])
        except EvidenceError:
            # Never exclude code based on a predicate we cannot prove test-only.
            return False
    return re.fullmatch(rb"#\[(?:test|tokio::test)(?:\(.*\))?\]", compact) is not None


def rust_syntax_root(source: bytes, name: str = "<source>"):
    from tree_sitter import Language, Parser
    import tree_sitter_rust

    root = Parser(Language(tree_sitter_rust.language())).parse(source).root_node
    if root.has_error:
        # Report actual parser error nodes, not just the enclosing file.
        # Never treat unclassified syntax as production or omit the source.
        stack = [root]
        locations = []
        while stack and len(locations) < 8:
            node = stack.pop()
            if node.is_error or node.is_missing:
                point = node.start_point
                locations.append(f"{point.row + 1}:{point.column + 1} ({node.type})")
            if node.has_error:
                stack.extend(reversed([child for child in node.children
                                       if child.has_error or child.is_error or child.is_missing]))
        raise EvidenceError(f"Rust syntax parser cannot classify source {name}: "
                            + (", ".join(locations) or "unknown parser error"))
    return root


def whole_file_test_only(source: bytes, root) -> bool:
    # A provably test-only inner cfg disables the complete module.
    for child in root.named_children:
        if child.type == "inner_attribute_item":
            raw = source[child.start_byte:child.end_byte]
            compact = re.sub(rb"\s+", b"", raw)
            if compact.startswith(b"#![cfg(") and test_only_attribute(b"#" + compact[2:]):
                return True
    return False


def zero_executable_source(source: bytes, root=None) -> bool:
    """Prove a source has no production executable items, without a path allowlist."""
    if root is None:
        root = rust_syntax_root(source)
    if whole_file_test_only(source, root):
        return True
    # Keep every file in the exact-SHA inventory. A declaration-only
    # module may legitimately have no LLVM executable lines, even if it
    # contains test-only code. Only prove the narrow, known syntax below;
    # macros, unknown attributes and computed initializers remain fail-closed.
    pending = []
    for child in root.named_children:
        if child.type in {"line_comment", "block_comment"}:
            continue
        if child.type == "attribute_item":
            pending.append(child)
            continue
        if pending:
            if any(test_only_attribute(source[a.start_byte:a.end_byte]) for a in pending):
                pending = []
                continue
            # Built-in cfg only controls whether an external module exists;
            # its implementation remains a separately inventoried source.
            # Never accept cfg_attr or procedural attributes here.
            if child.type != "mod_item" or child.child_by_field_name("body") is not None:
                return False
            for attribute in pending:
                raw = re.sub(rb"\s+", b"", source[attribute.start_byte:attribute.end_byte])
                if not raw.startswith(b"#[cfg(") or not raw.endswith(b")]"):
                    return False
                try:
                    cfg_production_values(raw[6:-2])
                except EvidenceError:
                    return False
            pending = []
        if child.type == "mod_item" and child.child_by_field_name("body") is None:
            continue
        if child.type == "const_item":
            value = child.child_by_field_name("value")
            kind = child.child_by_field_name("type")
            if value is not None and kind is not None:
                raw_type = re.sub(rb"\s+", b"", source[kind.start_byte:kind.end_byte])
                raw_value = source[value.start_byte:value.end_byte]
                # Plain string/byte-string literals are data, not code.
                # A call, const block, macro, interpolation or expression
                # is never accepted by this intentionally narrow predicate.
                if (raw_type == b"&str" and
                        re.fullmatch(rb'(?:r"[^"\r\n]*"|"[^"\\\r\n]*")', raw_value)):
                    continue
                if raw_type == b"&[u8]" and re.fullmatch(rb'b"[^"\\\r\n]*"', raw_value):
                    continue
        return False
    return not pending


def test_only_lines(source: bytes, root=None) -> set[int]:
    # Use the Rust syntax tree, not regex brace matching or a file allowlist.
    # Exclude a line only if the test-only item occupies the entire line;
    # shared production/test lines remain in the denominator.
    if root is None:
        root = rust_syntax_root(source)
    source_lines = source.splitlines()
    if whole_file_test_only(source, root):
        return set(range(1, len(source_lines) + 1))
    result: set[int] = set()

    def exclude(first, last):
        start = first.start_point.row
        end = last.end_point.row
        for row in range(start, end + 1):
            if row >= len(source_lines):
                continue
            if row == start and source_lines[row][:first.start_point.column].strip():
                continue
            if row == end and source_lines[row][last.end_point.column:].strip():
                continue
            result.add(row + 1)

    def visit(node):
        pending = []
        for child in node.named_children:
            if child.type == "attribute_item":
                pending.append(child)
                continue
            if child.type in {"line_comment", "block_comment"}:
                continue
            if pending and any(test_only_attribute(source[a.start_byte:a.end_byte]) for a in pending):
                exclude(pending[0], child)
            else:
                visit(child)
            pending = []

    visit(root)
    return result


def classify_sources(sources):
    excluded, lengths, zero_executable = {}, {}, set()
    errors = []
    for name, source in sorted(sources.items()):
        try:
            root = rust_syntax_root(source, name)
            excluded[name] = test_only_lines(source, root)
            lengths[name] = len(source.splitlines())
            if zero_executable_source(source, root):
                zero_executable.add(name)
        except EvidenceError as error:
            errors.append(str(error))
    if errors:
        raise EvidenceError(f"{len(errors)} source classification error(s):\n"
                            + "\n".join(errors[:24]))
    return excluded, lengths, zero_executable


def strict_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise EvidenceError("Duplicate JSON key in coverage evidence")
        value[key] = item
    return value


def read_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)


def combine(reports: list[dict], expected: dict[str, str], sha: str,
            excluded: dict[str, set[int]], lengths: dict[str, int],
            zero_executable: set[str] | None = None, shards: int = 1) -> dict:
    zero_executable = zero_executable or set()
    if not zero_executable <= set(expected):
        raise EvidenceError("Unknown zero-executable source")
    if type(shards) is not int or not 1 <= shards <= 32:
        raise EvidenceError("Invalid native shard count")
    required = {(platform, shard) for platform in PLATFORMS for shard in range(1, shards + 1)}
    if len(reports) != len(required):
        raise EvidenceError("Every native platform and shard report is required")
    seen = set()
    combined = {name: {} for name in expected}
    for report in reports:
        fields = {"schema", "sha", "platform", "inventory", "files"}
        if shards > 1:
            fields.update({"shard", "shards"})
        if not isinstance(report, dict) or set(report) != fields:
            raise EvidenceError("Unknown or missing native evidence fields")
        platform = report["platform"]
        if (type(report["schema"]) is not int or report["schema"] != (2 if shards > 1 else 1)
                or report["sha"] != sha):
            raise EvidenceError("Stale or incompatible coverage evidence")
        shard = 1
        if shards > 1:
            shard = report["shard"]
            if type(shard) is not int or type(report["shards"]) is not int or report["shards"] != shards:
                raise EvidenceError("Invalid shard identity")
        if not isinstance(platform, str):
            raise EvidenceError("Invalid platform")
        identity = (platform, shard)
        if identity not in required or identity in seen or report["inventory"] != expected:
            raise EvidenceError("Wrong or duplicate native shard or source inventory mismatch")
        seen.add(identity)
        files = report["files"]
        if not isinstance(files, dict) or not files or not set(files) <= set(expected):
            raise EvidenceError("Missing or unexpected native coverage source")
        for name, lines in files.items():
            if not isinstance(lines, dict):
                raise EvidenceError("Malformed native line mapping")
            for number, hits in lines.items():
                if (not isinstance(number, str) or not number.isascii() or not number.isdecimal()
                    or number.startswith("0") or not 1 <= int(number) <= lengths[name]
                    or type(hits) is not int or hits not in {0, 1}):
                    raise EvidenceError("Malformed coverage line identity")
                if int(number) not in excluded[name]:
                    combined[name][number] = max(combined[name].get(number, 0), hits)
    if seen != required:
        raise EvidenceError("All native platform shards must be measured")
    missing = [name for name, lines in combined.items() if not lines and name not in zero_executable]
    if missing:
        raise EvidenceError("Production sources missing executable evidence: " + ", ".join(sorted(missing)))
    files = {name: {"covered": sum(lines.values()), "total": len(lines)}
             for name, lines in sorted(combined.items())}
    covered = sum(value["covered"] for value in files.values())
    total = sum(value["total"] for value in files.values())
    if not total:
        raise EvidenceError("No production executable lines measured")
    return {"schema": 1, "sha": sha, "platforms": sorted(PLATFORMS), "shards_per_platform": shards,
            "minimum_percent": MIN_PERCENT,
            "covered": covered, "total": total, "percent": covered * 100 / total,
            "passed": covered * 100 >= MIN_PERCENT * total, "files": files}


def read_shards(directory: Path, shards: int, attempt: int | None = None) -> list[dict]:
    """Require the complete artifact matrix and bind each report to its artifact name."""
    if attempt is not None and (type(attempt) is not int or attempt < 1):
        raise EvidenceError("Invalid run attempt")
    prefix = f"coverage-shard-a{attempt}-" if attempt is not None else "coverage-shard-"
    names = {f"{prefix}{platform}-{shard}": (platform, shard)
             for platform in PLATFORMS for shard in range(1, shards + 1)}
    if not directory.is_dir() or directory.is_symlink():
        raise EvidenceError("Missing coverage shard artifact directory")
    actual = {entry.name: entry for entry in directory.iterdir()}
    if set(actual) != set(names):
        raise EvidenceError("Missing or unexpected coverage shard artifacts")
    reports = []
    for name, (platform, shard) in sorted(names.items()):
        folder = actual[name]
        path = folder / "coverage.json"
        if (not folder.is_dir() or folder.is_symlink() or not path.is_file()
                or path.is_symlink() or {entry.name for entry in folder.iterdir()} != {"coverage.json"}):
            raise EvidenceError("Invalid coverage shard artifact contents")
        report = read_report(path)
        if (not isinstance(report, dict) or report.get("platform") != platform
                or report.get("shard") != shard or report.get("shards") != shards):
            raise EvidenceError("Coverage artifact identity mismatch")
        reports.append(report)
    return reports


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect")
    collect.add_argument("--lcov", type=Path, required=True)
    collect.add_argument("--llvm-json", type=Path, required=True)
    collect.add_argument("--platform", choices=sorted(PLATFORMS), required=True)
    collect.add_argument("--shard", type=int, default=1)
    collect.add_argument("--shards", type=int, default=1)
    gate = commands.add_parser("gate")
    gate.add_argument("--linux", type=Path)
    gate.add_argument("--windows", type=Path)
    gate.add_argument("--reports-dir", type=Path)
    gate.add_argument("--shards", type=int, default=1)
    gate.add_argument("--attempt", type=int)
    gate.add_argument("--wait-current-attempt", action="store_true",
                      help="Classify exact source first, then use the verified bounded REST collector")
    for command in (collect, gate):
        command.add_argument("--sha", required=True)
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    exact_head(ROOT, args.sha)
    expected = inventory(ROOT)
    if args.command == "collect":
        llvm = read_llvm_export(read_report(args.llvm_json), ROOT, expected)
        files = read_lcov(args.lcov.read_text(encoding="utf-8"), ROOT, expected, llvm)
        if not 1 <= args.shard <= args.shards <= 32:
            raise EvidenceError("Invalid shard identity")
        report = {"schema": 1, "sha": args.sha, "platform": args.platform,
                  "inventory": expected, "files": files}
        if args.shards > 1:
            report.update(schema=2, shard=args.shard, shards=args.shards)
        write_json(args.output, report)
        return 0
    if args.reports_dir is not None:
        if args.linux is not None or args.windows is not None or not 2 <= args.shards <= 32:
            raise EvidenceError("Sharded gate requires only an explicit directory and shard count")
    elif args.attempt is not None or args.shards != 1 or args.linux is None or args.windows is None:
        raise EvidenceError("Unsharded evidence requires both native reports")
    if args.wait_current_attempt:
        if (args.reports_dir is None or args.attempt is None or args.attempt < 1
                or str(args.attempt) != os.environ.get("GITHUB_RUN_ATTEMPT")):
            raise EvidenceError("Coverage wait requires the exact current attempt and sharded reports")
    # Parse each exact-SHA source once while native jobs are still running.
    # No intermediate exclusion artifact or parser-error fallback is trusted.
    sources = {name: (ROOT / name).read_bytes() for name in expected}
    excluded, lengths, zero_executable = classify_sources(sources)
    print(f"Classified all {len(sources)} exact-SHA Rust sources", flush=True)
    if args.wait_current_attempt:
        subprocess.run([sys.executable, str(ROOT / "scripts/ci-wait-coverage.py"),
                        "--shards", str(args.shards), "--output", str(args.reports_dir)],
                       check=True)
        exact_head(ROOT, args.sha)
        if inventory(ROOT) != expected:
            raise EvidenceError("Source inventory changed during artifact wait")
    if args.reports_dir is not None:
        reports = read_shards(args.reports_dir, args.shards, args.attempt)
    else:
        reports = [read_report(args.linux), read_report(args.windows)]
    summary = combine(reports, expected, args.sha, excluded, lengths, zero_executable,
                      shards=args.shards)
    write_json(args.output, summary)
    print(f'Production line coverage: {summary["covered"]}/{summary["total"]} '
          f'({summary["percent"]:.2f}%), required {MIN_PERCENT}%')
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EvidenceError, OSError, ValueError, subprocess.CalledProcessError, ImportError, TypeError) as error:
        sys.exit(f"Coverage evidence rejected: {error}")
