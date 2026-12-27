#!/usr/bin/env python3
"""Deterministic Longest Processing Time (LPT) weighted shard selector for macOS CI.

Reads a ``cargo nextest list --message-format json`` file (or lists tests directly
from a ``macos-nextest-archive.tar.zst`` archive) and a schema-version-1 shard
weights manifest (default ``.config/macos-shard-weights.json``), partitions 100%
of listed tests across ``1..shard_count`` with zero duplicates and zero omissions,
and writes a temporary nextest TOML config file inheriting from
``.config/nextest.toml`` with ``default-filter`` set to the assigned shard's tests.

When invoked with ``--run-nextest``, executes ``cargo-nextest nextest run`` for
the requested shard, normalizes JUnit XML to ``target/nextest/ci/junit.xml``, and
degrades cleanly to deterministic ``--partition "hash:${shard}/${shard_count}"``
when the weights manifest is missing, unreadable, or malformed.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

DEFAULT_WEIGHTS_FILE = Path(".config/macos-shard-weights.json")
DEFAULT_BASE_CONFIG = Path(".config/nextest.toml")
DEFAULT_PARENT_PROFILE = "ci"
DEFAULT_PROFILE_NAME = "ci-weighted-shard"
DEFAULT_NEXTEST_BIN = "cargo-nextest"
DEFAULT_JUNIT_OUTPUT = Path("target/nextest/ci/junit.xml")
DEFAULT_WEIGHT_SECS = 0.05


class ShardSelectionError(ValueError):
    """Raised when test-list parsing, weight loading, or partitioning fails closed."""


@dataclass(frozen=True)
class ListedTest:
    package: str
    binary: str
    selector: str
    ignored: bool

    @property
    def test_id(self) -> str:
        return f"{self.package}::{self.binary}${self.selector}"


@dataclass(frozen=True)
class ShardWeights:
    default_weight_ms: int
    test_weights_ms: dict[str, int]
    module_weights_ms: dict[str, int]
    binary_weights_ms: dict[str, int]

    def lookup_weight_ms(self, test: ListedTest) -> int | None:
        test_id = test.test_id
        if test_id in self.test_weights_ms:
            return self.test_weights_ms[test_id]

        bin_test_key = f"{test.package}::{test.binary}::{test.selector}"
        if bin_test_key in self.test_weights_ms:
            return self.test_weights_ms[bin_test_key]

        pkg_test_key = f"{test.package}::{test.selector}"
        if pkg_test_key in self.test_weights_ms:
            return self.test_weights_ms[pkg_test_key]

        prefix = test.selector
        while "::" in prefix:
            prefix, _ = prefix.rsplit("::", 1)
            bin_mod_key = f"{test.package}::{test.binary}::{prefix}"
            if bin_mod_key in self.module_weights_ms:
                return self.module_weights_ms[bin_mod_key]
            pkg_mod_key = f"{test.package}::{prefix}"
            if pkg_mod_key in self.module_weights_ms:
                return self.module_weights_ms[pkg_mod_key]

        pkg_bin_key = f"{test.package}::{test.binary}"
        if pkg_bin_key in self.binary_weights_ms:
            return self.binary_weights_ms[pkg_bin_key]
        if pkg_bin_key in self.module_weights_ms:
            return self.module_weights_ms[pkg_bin_key]
        if test.package in self.binary_weights_ms:
            return self.binary_weights_ms[test.package]
        if test.package in self.module_weights_ms:
            return self.module_weights_ms[test.package]
        return None


@dataclass(frozen=True)
class PartitionPlan:
    buckets: tuple[tuple[ListedTest, ...], ...]
    shard_loads_ms: tuple[int, ...]

    @property
    def estimated_spread_ms(self) -> int:
        if not self.shard_loads_ms:
            return 0
        return max(self.shard_loads_ms) - min(self.shard_loads_ms)


def _seconds_to_ms(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ShardSelectionError(f"{label} must be a positive finite number, got {value!r}")
    secs = float(value)
    if not math.isfinite(secs) or secs <= 0.0:
        raise ShardSelectionError(f"{label} must be a positive finite number, got {value!r}")
    ms = round(secs * 1000.0)
    return max(1, int(ms))


def _parse_weight_map(root: dict[str, object], key: str) -> dict[str, int]:
    raw = root.get(key)
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ShardSelectionError(f"weights field {key!r} must be a JSON object")
    parsed: dict[str, int] = {}
    for entry_key, entry_val in raw.items():
        if not isinstance(entry_key, str) or not entry_key:
            raise ShardSelectionError(f"weights field {key!r} contains empty or non-string key")
        parsed[entry_key] = _seconds_to_ms(entry_val, label=f"{key}[{entry_key!r}]")
    return parsed


def load_shard_weights(path: Path) -> ShardWeights:
    """Load and validate a schema_version=1 shard weights JSON file (fail-closed)."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ShardSelectionError(f"unable to read weights file {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ShardSelectionError(f"invalid JSON in weights file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ShardSelectionError(f"weights file {path} root must be a JSON object")

    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise ShardSelectionError(
            f"weights file {path} must declare integer schema_version=1, got {schema_version!r}"
        )

    default_raw = data.get("default_weight_secs", DEFAULT_WEIGHT_SECS)
    default_weight_ms = _seconds_to_ms(default_raw, label="default_weight_secs")
    test_weights_ms = _parse_weight_map(data, "test_weights_secs")
    module_weights_ms = _parse_weight_map(data, "module_weights_secs")
    binary_weights_ms = _parse_weight_map(data, "binary_weights_secs")

    if not (test_weights_ms or module_weights_ms or binary_weights_ms):
        raise ShardSelectionError(
            f"weights file {path} contains no usable test, module, or binary weights"
        )

    return ShardWeights(
        default_weight_ms=default_weight_ms,
        test_weights_ms=test_weights_ms,
        module_weights_ms=module_weights_ms,
        binary_weights_ms=binary_weights_ms,
    )


def load_optional_shard_weights(path: Path | None) -> ShardWeights | None:
    """Load shard weights from disk, degrading cleanly to ``None`` on invalid input.

    Mirrors ``crates/pqvcs-feature-qualification-adapter/src/weighted_partition.rs``:
    missing, unreadable, malformed, wrong-schema, or empty weight manifests emit a
    diagnostic note to stderr and return ``None`` so callers fall back cleanly to
    deterministic ``--partition "hash:<shard>/<shard_count>"``.
    """
    if path is None:
        return None
    try:
        return load_shard_weights(path)
    except ShardSelectionError as exc:
        print(
            f"note: shard weights file {path} unavailable or invalid ({exc}); "
            "falling back to deterministic hash partitioning",
            file=sys.stderr,
        )
        return None


def _parse_nextest_list_payload(data: object, *, source_label: str) -> list[ListedTest]:
    if not isinstance(data, dict):
        raise ShardSelectionError(f"test list {source_label} root must be a JSON object")

    rust_suites = data.get("rust-suites")
    if not isinstance(rust_suites, dict):
        raise ShardSelectionError(f"test list {source_label} is missing a 'rust-suites' JSON object")

    tests: list[ListedTest] = []
    seen_ids: set[str] = set()

    for suite_id, suite in rust_suites.items():
        if not isinstance(suite, dict):
            raise ShardSelectionError(f"suite {suite_id!r} in {source_label} must be a JSON object")
        package_name = suite.get("package-name")
        binary_name = suite.get("binary-name")
        if not isinstance(package_name, str) or not package_name:
            raise ShardSelectionError(f"suite {suite_id!r} in {source_label} is missing 'package-name'")
        if not isinstance(binary_name, str) or not binary_name:
            raise ShardSelectionError(f"suite {suite_id!r} in {source_label} is missing 'binary-name'")
        testcases = suite.get("testcases")
        if not isinstance(testcases, dict):
            raise ShardSelectionError(f"suite {suite_id!r} in {source_label} is missing 'testcases' object")

        for selector, testcase in testcases.items():
            if not isinstance(selector, str) or not selector:
                raise ShardSelectionError(f"suite {suite_id!r} contains empty or non-string test name")
            if not isinstance(testcase, dict):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {source_label} must be a JSON object"
                )
            ignored = testcase.get("ignored")
            if not isinstance(ignored, bool):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {source_label} lacks boolean 'ignored'"
                )
            filter_match = testcase.get("filter-match")
            if not isinstance(filter_match, dict):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {source_label} lacks 'filter-match' object"
                )
            status = filter_match.get("status")
            if not isinstance(status, str):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {source_label} lacks string 'filter-match.status'"
                )
            if status != "matches":
                if not ignored:
                    raise ShardSelectionError(
                        f"testcase {suite_id!r}::{selector!r} in {source_label} has non-matching "
                        f"filter status {status!r}; precomputed test list must cover all runnable tests"
                    )
            listed = ListedTest(
                package=package_name,
                binary=binary_name,
                selector=selector,
                ignored=ignored,
            )
            if listed.test_id in seen_ids:
                raise ShardSelectionError(f"duplicate test ID in {source_label}: {listed.test_id}")
            seen_ids.add(listed.test_id)
            tests.append(listed)

    if not tests:
        raise ShardSelectionError(f"test list {source_label} contains zero tests")

    declared_count = data.get("test-count")
    if declared_count is not None:
        if isinstance(declared_count, bool) or not isinstance(declared_count, int):
            raise ShardSelectionError(
                f"test list {source_label} has invalid 'test-count': {declared_count!r}"
            )
        if declared_count != len(tests):
            raise ShardSelectionError(
                f"test list {source_label} declared test-count={declared_count}, but parsed {len(tests)} tests"
            )

    tests.sort(key=lambda t: t.test_id)
    return tests


def load_nextest_list(path: Path) -> list[ListedTest]:
    """Load and validate a precomputed ``cargo nextest list --message-format json`` file."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ShardSelectionError(f"unable to read test list JSON {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ShardSelectionError(f"invalid JSON in test list {path}: {exc}") from exc
    return _parse_nextest_list_payload(data, source_label=str(path))


def list_tests_from_archive(
    *,
    nextest_bin: str,
    archive_file: Path,
    workspace_remap: Path,
) -> list[ListedTest]:
    """List tests directly from a nextest archive via ``cargo-nextest nextest list``."""
    cmd = [
        nextest_bin,
        "nextest",
        "list",
        "--archive-file",
        str(archive_file),
        "--workspace-remap",
        str(workspace_remap),
        "--run-ignored",
        "all",
        "--message-format",
        "json",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise ShardSelectionError(f"failed to invoke {nextest_bin!r} to list archive tests: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise ShardSelectionError(
            f"{nextest_bin} nextest list failed with exit code {proc.returncode}: {detail}"
        )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ShardSelectionError(
            f"invalid JSON from {nextest_bin} nextest list for {archive_file}: {exc}"
        ) from exc
    return _parse_nextest_list_payload(data, source_label=str(archive_file))


def _fnv1a_64(text: str) -> int:
    h = 0xCBF29CE484222325
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def partition_tests_lpt(
    tests: Sequence[ListedTest],
    shard_count: int,
    weights: ShardWeights,
) -> PartitionPlan:
    """Partition ``tests`` across ``shard_count`` shards via deterministic LPT.

    Executable tests are assigned in descending weight order (using looked-up
    duration weights and ``weights.default_weight_ms`` for unseen tests) to the
    shard with the lowest accumulated load (breaking ties by lowest shard index).
    Ignored tests are assigned via deterministic FNV-1a hash so they do not skew
    active load estimates while keeping 100% of listed tests covered.
    """
    if shard_count < 1:
        raise ShardSelectionError(f"shard_count must be >= 1, got {shard_count}")
    if not tests:
        raise ShardSelectionError("cannot partition an empty test list")

    buckets: list[list[ListedTest]] = [[] for _ in range(shard_count)]
    shard_loads = [0] * shard_count

    runnable: list[tuple[int, str, ListedTest]] = []
    ignored_tests: list[ListedTest] = []

    for test in tests:
        if test.ignored:
            ignored_tests.append(test)
            continue
        weight_ms = weights.lookup_weight_ms(test)
        if weight_ms is None:
            weight_ms = weights.default_weight_ms
        runnable.append((weight_ms, test.test_id, test))

    # Deterministic LPT order: heaviest first, then canonical test_id ascending.
    runnable.sort(key=lambda item: (-item[0], item[1]))

    for weight_ms, _test_id, test in runnable:
        best_shard = 0
        best_load = shard_loads[0]
        for shard_idx in range(1, shard_count):
            if shard_loads[shard_idx] < best_load:
                best_load = shard_loads[shard_idx]
                best_shard = shard_idx
        shard_loads[best_shard] += weight_ms
        buckets[best_shard].append(test)

    for test in sorted(ignored_tests, key=lambda t: t.test_id):
        bucket_idx = _fnv1a_64(test.test_id) % shard_count
        buckets[bucket_idx].append(test)

    for bucket in buckets:
        bucket.sort(key=lambda t: t.test_id)

    plan = PartitionPlan(
        buckets=tuple(tuple(bucket) for bucket in buckets),
        shard_loads_ms=tuple(shard_loads),
    )
    verify_partition_completeness(tests, plan)
    return plan


def verify_partition_completeness(tests: Sequence[ListedTest], plan: PartitionPlan) -> None:
    """Fail closed if any test is dropped or duplicated across the shards."""
    expected_ids = {t.test_id for t in tests}
    if len(expected_ids) != len(tests):
        raise ShardSelectionError("input test list contains duplicate test IDs")

    seen: set[str] = set()
    for shard_idx, bucket in enumerate(plan.buckets, start=1):
        for test in bucket:
            if test.test_id in seen:
                raise ShardSelectionError(
                    f"partition verification failed: duplicate test {test.test_id!r} on shard {shard_idx}"
                )
            seen.add(test.test_id)

    missing = expected_ids - seen
    extra = seen - expected_ids
    if missing or extra:
        raise ShardSelectionError(
            f"partition verification failed: missing={len(missing)}, extra={len(extra)}"
        )


def _escape_nextest_exact_matcher(value: str) -> str:
    return value.replace("\\", "\\\\").replace(")", "\\)")


def _escape_toml_basic_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_nextest_filterset(assigned: Sequence[ListedTest]) -> str:
    """Render a nextest filterset expression matching exactly ``assigned`` tests."""
    if not assigned:
        return "none()"

    by_binary: dict[tuple[str, str], list[str]] = {}
    for test in assigned:
        by_binary.setdefault((test.package, test.binary), []).append(test.selector)

    clauses: list[str] = []
    for (package, binary), selectors in sorted(by_binary.items()):
        unique_selectors = sorted(set(selectors))
        pkg_esc = _escape_nextest_exact_matcher(package)
        bin_esc = _escape_nextest_exact_matcher(binary)
        tests_expr = " | ".join(
            f"test(={_escape_nextest_exact_matcher(selector)})" for selector in unique_selectors
        )
        clauses.append(f"(package(={pkg_esc}) & binary(={bin_esc}) & ({tests_expr}))")

    return " | ".join(clauses)


def write_weighted_nextest_config(
    *,
    output_path: Path,
    base_config_path: Path,
    assigned: Sequence[ListedTest],
    parent_profile: str = DEFAULT_PARENT_PROFILE,
    profile_name: str = DEFAULT_PROFILE_NAME,
) -> None:
    """Write a temporary nextest TOML config with ``default-filter`` for one shard."""
    try:
        base_config = base_config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ShardSelectionError(
            f"unable to read base nextest config {base_config_path}: {exc}"
        ) from exc

    filter_expr = build_nextest_filterset(assigned)
    escaped_filter = _escape_toml_basic_string(filter_expr)
    rendered = base_config
    if rendered and not rendered.endswith("\n"):
        rendered += "\n"
    rendered += (
        f"\n[profile.{profile_name}]\n"
        f'inherits = "{_escape_toml_basic_string(parent_profile)}"\n'
        f'default-filter = "{escaped_filter}"\n'
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(rendered, encoding="utf-8")
    os.replace(tmp_path, output_path)


def _sync_junit_output(
    *,
    workspace_remap: Path,
    profile_name: str,
    junit_output: Path | None,
) -> None:
    """Copy profile-scoped JUnit XML to ``junit_output`` (default ``target/nextest/ci/junit.xml``)."""
    if junit_output is None:
        return
    source_junit = workspace_remap / "target" / "nextest" / profile_name / "junit.xml"
    dest_junit = junit_output if junit_output.is_absolute() else (workspace_remap / junit_output)
    if not source_junit.is_file():
        return
    if source_junit.resolve() == dest_junit.resolve():
        return
    dest_junit.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_junit, dest_junit)


def run_nextest_shard(
    *,
    nextest_bin: str,
    archive_file: Path,
    workspace_remap: Path,
    base_config: Path,
    shard: int,
    shard_count: int,
    weights_file: Path | None,
    test_list_json: Path | None,
    output_config: Path | None,
    parent_profile: str = DEFAULT_PARENT_PROFILE,
    profile_name: str = DEFAULT_PROFILE_NAME,
    junit_output: Path | None = DEFAULT_JUNIT_OUTPUT,
) -> int:
    """Execute ``cargo-nextest nextest run`` with LPT weights or hash-partition fallback."""
    weights = load_optional_shard_weights(weights_file)
    if weights is None:
        cmd = [
            nextest_bin,
            "nextest",
            "run",
            "--archive-file",
            str(archive_file),
            "--workspace-remap",
            str(workspace_remap),
            "--config-file",
            str(base_config),
            "--profile",
            parent_profile,
            "--partition",
            f"hash:{shard}/{shard_count}",
        ]
        print(
            f"macos hash shard {shard}/{shard_count}: "
            f"running --partition hash:{shard}/{shard_count} (profile {parent_profile})"
        )
        proc = subprocess.run(cmd, check=False)
        _sync_junit_output(
            workspace_remap=workspace_remap,
            profile_name=parent_profile,
            junit_output=junit_output,
        )
        return proc.returncode

    if test_list_json is not None:
        tests = load_nextest_list(test_list_json)
    else:
        tests = list_tests_from_archive(
            nextest_bin=nextest_bin,
            archive_file=archive_file,
            workspace_remap=workspace_remap,
        )

    plan = partition_tests_lpt(tests, shard_count, weights)
    assigned = plan.buckets[shard - 1]
    est_load_secs = plan.shard_loads_ms[shard - 1] / 1000.0
    est_spread_secs = plan.estimated_spread_ms / 1000.0
    print(
        f"macos weighted shard {shard}/{shard_count}: "
        f"{len(assigned)}/{len(tests)} tests "
        f"(est. {est_load_secs:.2f}s; spread est. {est_spread_secs:.2f}s across {shard_count} shards)"
    )

    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if output_config is None:
            temp_dir = tempfile.TemporaryDirectory(prefix="macos-weighted-shard-")
            config_path = Path(temp_dir.name) / f"macos-shard-{shard}-nextest.toml"
        else:
            config_path = output_config

        write_weighted_nextest_config(
            output_path=config_path,
            base_config_path=base_config,
            assigned=assigned,
            parent_profile=parent_profile,
            profile_name=profile_name,
        )
        cmd = [
            nextest_bin,
            "nextest",
            "run",
            "--archive-file",
            str(archive_file),
            "--workspace-remap",
            str(workspace_remap),
            "--config-file",
            str(config_path),
            "--profile",
            profile_name,
        ]
        proc = subprocess.run(cmd, check=False)
        return proc.returncode
    finally:
        _sync_junit_output(
            workspace_remap=workspace_remap,
            profile_name=profile_name,
            junit_output=junit_output,
        )
        if temp_dir is not None:
            temp_dir.cleanup()


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compute and optionally run a deterministic LPT weighted nextest shard for macOS CI."
    )
    parser.add_argument(
        "--test-list-json",
        type=Path,
        default=None,
        help="Path to precomputed `cargo nextest list --message-format json` output (optional when --archive-file is provided).",
    )
    parser.add_argument(
        "--archive-file",
        type=Path,
        default=None,
        help="Path to macos-nextest-archive.tar.zst (required for --run-nextest or when --test-list-json is omitted).",
    )
    parser.add_argument(
        "--workspace-remap",
        type=Path,
        default=Path("."),
        help="Workspace remap directory passed to cargo-nextest (default: .).",
    )
    parser.add_argument(
        "--weights-file",
        type=Path,
        default=DEFAULT_WEIGHTS_FILE,
        help=f"Path to schema_version=1 shard weights JSON (default: {DEFAULT_WEIGHTS_FILE}).",
    )
    parser.add_argument(
        "--shard",
        type=int,
        required=True,
        help="1-based shard index to select.",
    )
    parser.add_argument(
        "--shard-count",
        type=int,
        default=4,
        help="Total number of shards (default: 4).",
    )
    parser.add_argument(
        "--base-config",
        type=Path,
        default=DEFAULT_BASE_CONFIG,
        help=f"Base nextest TOML config file (default: {DEFAULT_BASE_CONFIG}).",
    )
    parser.add_argument(
        "--output-config",
        type=Path,
        default=None,
        help="Destination path for the generated weighted shard nextest TOML config (required unless --run-nextest is set).",
    )
    parser.add_argument(
        "--parent-profile",
        default=DEFAULT_PARENT_PROFILE,
        help=f"Nextest profile to inherit from (default: {DEFAULT_PARENT_PROFILE}).",
    )
    parser.add_argument(
        "--profile-name",
        default=DEFAULT_PROFILE_NAME,
        help=f"Generated nextest profile name (default: {DEFAULT_PROFILE_NAME}).",
    )
    parser.add_argument(
        "--nextest-bin",
        default=DEFAULT_NEXTEST_BIN,
        help=f"cargo-nextest executable path or name (default: {DEFAULT_NEXTEST_BIN}).",
    )
    parser.add_argument(
        "--junit-output",
        type=Path,
        default=DEFAULT_JUNIT_OUTPUT,
        help=f"Normalized JUnit XML destination in --run-nextest mode (default: {DEFAULT_JUNIT_OUTPUT}).",
    )
    parser.add_argument(
        "--run-nextest",
        action="store_true",
        help="Run cargo-nextest directly with weighted partitioning or automatic hash:<shard>/<shard_count> fallback.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.shard_count < 1:
            raise ShardSelectionError(f"--shard-count must be >= 1, got {args.shard_count}")
        if args.shard < 1 or args.shard > args.shard_count:
            raise ShardSelectionError(
                f"--shard must be between 1 and {args.shard_count}, got {args.shard}"
            )

        if args.run_nextest:
            if args.archive_file is None:
                raise ShardSelectionError("--archive-file is required when --run-nextest is set")
            return run_nextest_shard(
                nextest_bin=args.nextest_bin,
                archive_file=args.archive_file,
                workspace_remap=args.workspace_remap,
                base_config=args.base_config,
                shard=args.shard,
                shard_count=args.shard_count,
                weights_file=args.weights_file,
                test_list_json=args.test_list_json,
                output_config=args.output_config,
                parent_profile=args.parent_profile,
                profile_name=args.profile_name,
                junit_output=args.junit_output,
            )

        if args.output_config is None:
            raise ShardSelectionError("--output-config is required unless --run-nextest is set")
        if args.test_list_json is not None:
            tests = load_nextest_list(args.test_list_json)
        elif args.archive_file is not None:
            tests = list_tests_from_archive(
                nextest_bin=args.nextest_bin,
                archive_file=args.archive_file,
                workspace_remap=args.workspace_remap,
            )
        else:
            raise ShardSelectionError("either --test-list-json or --archive-file must be provided")

        weights = load_shard_weights(args.weights_file)
        plan = partition_tests_lpt(tests, args.shard_count, weights)
        assigned = plan.buckets[args.shard - 1]
        write_weighted_nextest_config(
            output_path=args.output_config,
            base_config_path=args.base_config,
            assigned=assigned,
            parent_profile=args.parent_profile,
            profile_name=args.profile_name,
        )
    except ShardSelectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    est_load_secs = plan.shard_loads_ms[args.shard - 1] / 1000.0
    est_spread_secs = plan.estimated_spread_ms / 1000.0
    print(
        f"macos weighted shard {args.shard}/{args.shard_count}: "
        f"{len(assigned)}/{len(tests)} tests "
        f"(est. {est_load_secs:.2f}s; spread est. {est_spread_secs:.2f}s across {args.shard_count} shards)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
