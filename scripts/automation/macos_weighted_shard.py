#!/usr/bin/env python3
"""Deterministic Longest Processing Time (LPT) weighted shard selector for macOS CI.

Reads a precomputed ``cargo nextest list --message-format json`` file and a
schema-version-1 shard weights manifest (default ``.config/macos-shard-weights.json``),
partitions 100% of listed tests across ``1..shard_count`` with zero duplicates and
zero omissions, and writes a temporary nextest TOML config file inheriting from
``.config/nextest.toml`` with ``default-filter`` set to the assigned shard's tests.

Fails closed on malformed JSON, invalid weights or shard overheads, missing tests,
or partition verification errors.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_WEIGHTS_FILE = Path(".config/macos-shard-weights.json")
DEFAULT_BASE_CONFIG = Path(".config/nextest.toml")
DEFAULT_PARENT_PROFILE = "ci"
DEFAULT_PROFILE_NAME = "ci-weighted-shard"
DEFAULT_WEIGHT_SECS = 0.05
DEFAULT_RUNNER_CONCURRENCY = 1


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
    shard_overhead_ms: dict[int, int] = field(default_factory=dict)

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


@dataclass(frozen=True)
class ThreadsRequiredRule:
    package: str | None
    binary: str | None
    selector_exact: str | None
    selector_regex: re.Pattern[str] | None
    threads_required: int | None

    def matches(self, test: ListedTest) -> bool:
        if self.package is not None and test.package != self.package:
            return False
        if self.binary is not None and test.binary != self.binary:
            return False
        if self.selector_exact is not None and test.selector != self.selector_exact:
            return False
        if self.selector_regex is not None and self.selector_regex.search(test.selector) is None:
            return False
        return True


def _parse_threads_required_filter(
    filter_expr: str,
) -> tuple[str | None, str | None, str | None, re.Pattern[str] | None] | None:
    package = binary = selector_exact = None
    selector_regex: re.Pattern[str] | None = None
    clauses = [part.strip().strip("()") if part.strip().startswith("(") and part.strip().endswith(")") else part.strip() for part in filter_expr.split("&")]
    if not clauses or any(not clause for clause in clauses):
        return None
    for clause in clauses:
        if m := re.fullmatch(r"package\(=([^)]+)\)", clause):
            package = m.group(1)
        elif m := re.fullmatch(r"binary\(=([^)]+)\)", clause):
            binary = m.group(1)
        elif m := re.fullmatch(r"test\(=([^)]+)\)", clause):
            selector_exact = m.group(1)
        elif m := re.fullmatch(r"test\(/(.+)/\)", clause):
            try:
                selector_regex = re.compile(m.group(1))
            except re.error as exc:
                raise ShardSelectionError(
                    f"invalid regex in nextest threads-required override filter {filter_expr!r}: {exc}"
                ) from exc
        else:
            return None
    return package, binary, selector_exact, selector_regex


def _parse_threads_required_value(raw: object, *, label: str) -> int | None:
    if not isinstance(raw, bool) and isinstance(raw, int) and raw >= 1:
        return raw
    if isinstance(raw, str) and raw in ("num-cpus", "num-test-threads"):
        return None
    raise ShardSelectionError(
        f"{label} must be a positive integer or 'num-cpus'/'num-test-threads', got {raw!r}"
    )


def load_threads_required_rules(
    base_config_path: Path,
    *,
    profile_name: str = DEFAULT_PARENT_PROFILE,
) -> tuple[ThreadsRequiredRule, ...]:
    """Load ordered ``threads-required`` override rules for ``profile_name`` from nextest TOML."""
    try:
        data = tomllib.loads(base_config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ShardSelectionError(f"unable to load base nextest config {base_config_path}: {exc}") from exc

    profiles = data.get("profile")
    if not isinstance(profiles, dict):
        return ()

    chain: list[str] = []
    visited: set[str] = set()
    current: str | None = profile_name
    while current is not None and current not in visited:
        visited.add(current)
        profile_cfg = profiles.get(current)
        if isinstance(profile_cfg, dict):
            chain.append(current)
            inherits = profile_cfg.get("inherits")
            current = inherits if isinstance(inherits, str) and inherits else ("default" if current != "default" else None)
        else:
            current = "default" if current != "default" else None

    rules: list[ThreadsRequiredRule] = []
    for prof_name in chain:
        overrides = profiles.get(prof_name, {}).get("overrides") if isinstance(profiles.get(prof_name), dict) else None
        if not isinstance(overrides, list):
            continue
        for idx, override in enumerate(overrides):
            if not isinstance(override, dict) or "threads-required" not in override:
                continue
            threads_val = _parse_threads_required_value(
                override["threads-required"],
                label=f"profile.{prof_name}.overrides[{idx}].threads-required",
            )
            filter_expr = override.get("filter")
            if not isinstance(filter_expr, str) or not filter_expr.strip():
                continue
            parsed = _parse_threads_required_filter(filter_expr)
            if parsed is not None:
                rules.append(ThreadsRequiredRule(*parsed, threads_required=threads_val))
    return tuple(rules)


def resolve_threads_required(
    test: ListedTest,
    rules: Sequence[ThreadsRequiredRule],
    runner_concurrency: int,
) -> int:
    """Resolve effective nextest ``threads-required`` slot count clamped to ``runner_concurrency``."""
    for rule in rules:
        if rule.matches(test):
            return runner_concurrency if rule.threads_required is None else min(runner_concurrency, rule.threads_required)
    return 1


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


def _non_negative_seconds_to_ms(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ShardSelectionError(f"{label} must be a non-negative finite number, got {value!r}")
    secs = float(value)
    if not math.isfinite(secs) or secs < 0.0:
        raise ShardSelectionError(f"{label} must be a non-negative finite number, got {value!r}")
    return int(round(secs * 1000.0))


def _parse_shard_index(raw: object, *, label: str) -> int:
    if not isinstance(raw, str) or not raw or not raw.isascii() or not raw.isdigit():
        raise ShardSelectionError(f"{label} must be a positive integer shard index, got {raw!r}")
    shard_idx = int(raw)
    if shard_idx < 1 or str(shard_idx) != raw:
        raise ShardSelectionError(f"{label} must be a canonical positive integer shard index, got {raw!r}")
    return shard_idx


def _parse_shard_overhead_map(root: dict[str, object]) -> dict[int, int]:
    raw = root.get("shard_overhead_secs")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ShardSelectionError("weights field 'shard_overhead_secs' must be a JSON object")
    parsed: dict[int, int] = {}
    for entry_key, entry_val in raw.items():
        shard_idx = _parse_shard_index(entry_key, label="shard_overhead_secs key")
        parsed[shard_idx] = _non_negative_seconds_to_ms(
            entry_val,
            label=f"shard_overhead_secs[{entry_key!r}]",
        )
    return parsed


def parse_shard_overhead_arg(raw: str) -> tuple[int, int]:
    """Parse a CLI ``SHARD=SECONDS`` overhead override into ``(shard_idx, overhead_ms)``."""
    if "=" not in raw:
        raise ShardSelectionError(f"--shard-overhead-secs expects SHARD=SECONDS, got {raw!r}")
    shard_str, secs_str = raw.split("=", 1)
    shard_idx = _parse_shard_index(shard_str.strip(), label="--shard-overhead-secs shard")
    try:
        secs = float(secs_str.strip())
    except ValueError as exc:
        raise ShardSelectionError(
            f"--shard-overhead-secs seconds must be a non-negative finite number, got {secs_str!r}"
        ) from exc
    return shard_idx, _non_negative_seconds_to_ms(secs, label=f"--shard-overhead-secs[{shard_idx}]")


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
    shard_overhead_ms = _parse_shard_overhead_map(data)

    if not (test_weights_ms or module_weights_ms or binary_weights_ms):
        raise ShardSelectionError(
            f"weights file {path} contains no usable test, module, or binary weights"
        )

    return ShardWeights(
        default_weight_ms=default_weight_ms,
        test_weights_ms=test_weights_ms,
        module_weights_ms=module_weights_ms,
        binary_weights_ms=binary_weights_ms,
        shard_overhead_ms=shard_overhead_ms,
    )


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
    if not isinstance(data, dict):
        raise ShardSelectionError(f"test list {path} root must be a JSON object")

    rust_suites = data.get("rust-suites")
    if not isinstance(rust_suites, dict):
        raise ShardSelectionError(f"test list {path} is missing a 'rust-suites' JSON object")

    tests: list[ListedTest] = []
    seen_ids: set[str] = set()

    for suite_id, suite in rust_suites.items():
        if not isinstance(suite, dict):
            raise ShardSelectionError(f"suite {suite_id!r} in {path} must be a JSON object")
        package_name = suite.get("package-name")
        binary_name = suite.get("binary-name")
        if not isinstance(package_name, str) or not package_name:
            raise ShardSelectionError(f"suite {suite_id!r} in {path} is missing 'package-name'")
        if not isinstance(binary_name, str) or not binary_name:
            raise ShardSelectionError(f"suite {suite_id!r} in {path} is missing 'binary-name'")
        testcases = suite.get("testcases")
        if not isinstance(testcases, dict):
            raise ShardSelectionError(f"suite {suite_id!r} in {path} is missing 'testcases' object")

        for selector, testcase in testcases.items():
            if not isinstance(selector, str) or not selector:
                raise ShardSelectionError(f"suite {suite_id!r} contains empty or non-string test name")
            if not isinstance(testcase, dict):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {path} must be a JSON object"
                )
            ignored = testcase.get("ignored")
            if not isinstance(ignored, bool):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {path} lacks boolean 'ignored'"
                )
            filter_match = testcase.get("filter-match")
            if not isinstance(filter_match, dict):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {path} lacks 'filter-match' object"
                )
            status = filter_match.get("status")
            if not isinstance(status, str):
                raise ShardSelectionError(
                    f"testcase {suite_id!r}::{selector!r} in {path} lacks string 'filter-match.status'"
                )
            if status != "matches":
                if not ignored:
                    raise ShardSelectionError(
                        f"testcase {suite_id!r}::{selector!r} in {path} has non-matching "
                        f"filter status {status!r}; precomputed test list must cover all runnable tests"
                    )
            listed = ListedTest(
                package=package_name,
                binary=binary_name,
                selector=selector,
                ignored=ignored,
            )
            if listed.test_id in seen_ids:
                raise ShardSelectionError(f"duplicate test ID in {path}: {listed.test_id}")
            seen_ids.add(listed.test_id)
            tests.append(listed)

    if not tests:
        raise ShardSelectionError(f"test list {path} contains zero tests")

    declared_count = data.get("test-count")
    if declared_count is not None:
        if isinstance(declared_count, bool) or not isinstance(declared_count, int):
            raise ShardSelectionError(f"test list {path} has invalid 'test-count': {declared_count!r}")
        if declared_count != len(tests):
            raise ShardSelectionError(
                f"test list {path} declared test-count={declared_count}, but parsed {len(tests)} tests"
            )

    tests.sort(key=lambda t: t.test_id)
    return tests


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
    shard_overhead_ms: Mapping[int, int] | None = None,
    *,
    runner_concurrency: int = DEFAULT_RUNNER_CONCURRENCY,
    threads_required_rules: Sequence[ThreadsRequiredRule] | None = None,
    ignore_manifest_shard_overhead: bool = False,
) -> PartitionPlan:
    """Partition ``tests`` across ``shard_count`` shards via concurrency-aware LPT.

    Each shard is modeled as ``runner_concurrency`` parallel worker slots initialized
    to any configured per-shard serial wall-clock overhead (from
    ``weights.shard_overhead_ms`` unless ``ignore_manifest_shard_overhead`` is set,
    merged with optional ``shard_overhead_ms`` overrides). Executable tests are
    assigned in descending weight order (then descending ``threads-required``, then
    canonical ``test_id`` ascending) to the shard with the lowest resulting simulated
    makespan (breaking ties by lowest total slot load, earliest completion time, and
    lowest shard index). Ignored tests are assigned via deterministic FNV-1a hash so
    they do not skew active load estimates while keeping 100% of listed tests covered.
    """
    if isinstance(shard_count, bool) or not isinstance(shard_count, int) or shard_count < 1:
        raise ShardSelectionError(f"shard_count must be >= 1, got {shard_count}")
    if (
        isinstance(runner_concurrency, bool)
        or not isinstance(runner_concurrency, int)
        or runner_concurrency < 1
    ):
        raise ShardSelectionError(
            f"runner_concurrency must be an integer >= 1, got {runner_concurrency!r}"
        )
    if not tests:
        raise ShardSelectionError("cannot partition an empty test list")

    effective_overheads: dict[int, int] = (
        {} if ignore_manifest_shard_overhead else dict(weights.shard_overhead_ms)
    )
    if shard_overhead_ms is not None:
        effective_overheads.update(shard_overhead_ms)

    buckets: list[list[ListedTest]] = [[] for _ in range(shard_count)]
    shard_slots: list[list[int]] = [[0] * runner_concurrency for _ in range(shard_count)]
    shard_slot_sums: list[int] = [0] * shard_count
    for shard_idx, overhead_ms in effective_overheads.items():
        if isinstance(shard_idx, bool) or not isinstance(shard_idx, int) or shard_idx < 1 or shard_idx > shard_count:
            raise ShardSelectionError(
                f"shard overhead index {shard_idx!r} is outside valid range 1..{shard_count}"
            )
        if isinstance(overhead_ms, bool) or not isinstance(overhead_ms, int) or overhead_ms < 0:
            raise ShardSelectionError(
                f"shard overhead for shard {shard_idx} must be a non-negative integer ms, got {overhead_ms!r}"
            )
        shard_slots[shard_idx - 1] = [overhead_ms] * runner_concurrency
        shard_slot_sums[shard_idx - 1] = overhead_ms * runner_concurrency

    rules = tuple(threads_required_rules) if threads_required_rules else ()
    by_binary: dict[tuple[str, str], list[tuple[int, int, str, ListedTest]]] = {}
    ignored_tests: list[ListedTest] = []
    total_runnable_ms = 0

    for test in tests:
        if test.ignored:
            ignored_tests.append(test)
            continue
        weight_ms = weights.lookup_weight_ms(test)
        if weight_ms is None:
            weight_ms = weights.default_weight_ms
        threads_req = resolve_threads_required(test, rules, runner_concurrency)
        total_runnable_ms += weight_ms
        by_binary.setdefault((test.package, test.binary), []).append((weight_ms, threads_req, test.test_id, test))

    # Affinity-capped LPT: keep light binaries atomic and cap heavy binaries to K deterministic affinity shards.
    target_chunk_ms = max(1, total_runnable_ms // (5 * shard_count)) if shard_count > 1 else max(1, total_runnable_ms)
    planned_load, all_shards = list(shard_slot_sums), tuple(range(shard_count))
    ranked_bins = sorted(((sum(i[0] for i in items), pkg, binary, items) for (pkg, binary), items in by_binary.items()), key=lambda r: (-r[0], r[1], r[2]))
    units: list[tuple[int, int, str, list[tuple[int, int, str, ListedTest]], tuple[int, ...]]] = []
    for bin_weight, pkg, binary, items in ranked_bins:
        items.sort(key=lambda item: (-item[0], -item[1], item[2]))
        k = shard_count if (len(by_binary) <= 1 and shard_count > 1) else min(shard_count, max(1, (bin_weight + target_chunk_ms - 1) // target_chunk_ms))
        ordered = sorted(range(shard_count), key=lambda s: (planned_load[s], s))
        if k <= 1:
            planned_load[ordered[0]] += bin_weight
            units.append((bin_weight, max(item[1] for item in items), f"{pkg}::{binary}", items, all_shards))
        else:
            aff = tuple(sorted(ordered[:k]))
            for s in aff:
                planned_load[s] += bin_weight // k
            units.extend((item[0], item[1], item[2], [item], aff) for item in items)
    units.sort(key=lambda item: (len(item[4]), -item[0], -item[1], item[2]))

    binary_shards: dict[tuple[str, str], set[int]] = {}
    for _unit_weight, _unit_threads, _unit_key, unit_items, unit_affinity in units:
        best_shard, best_score, best_slots, best_slot_sum = unit_affinity[0], None, [], 0
        for shard_idx in unit_affinity:
            sim_slots = list(shard_slots[shard_idx])
            sim_sum = shard_slot_sums[shard_idx]
            last_finish = sim_slots[-1]
            for weight_ms, threads_req, _test_id, _test in unit_items:
                finish_time = sim_slots[threads_req - 1] + weight_ms
                sim_sum += threads_req * finish_time - sum(sim_slots[:threads_req])
                for slot_idx in range(threads_req):
                    sim_slots[slot_idx] = finish_time
                sim_slots.sort()
                last_finish = finish_time
            score = (sim_slots[-1], sim_sum, last_finish, shard_idx)
            if best_score is None or score < best_score:
                best_score, best_shard, best_slots, best_slot_sum = score, shard_idx, sim_slots, sim_sum
        shard_slots[best_shard] = best_slots
        shard_slot_sums[best_shard] = best_slot_sum
        for _w, _tr, _tid, test in unit_items:
            buckets[best_shard].append(test)
            binary_shards.setdefault((test.package, test.binary), set()).add(best_shard)

    for test in sorted(ignored_tests, key=lambda t: t.test_id):
        owners = sorted(binary_shards.get((test.package, test.binary), ()))
        if owners:
            bucket_idx = owners[_fnv1a_64(test.test_id) % len(owners)]
        else:
            bucket_idx = _fnv1a_64(f"{test.package}::{test.binary}") % shard_count
        buckets[bucket_idx].append(test)

    for bucket in buckets:
        bucket.sort(key=lambda t: t.test_id)

    plan = PartitionPlan(
        buckets=tuple(tuple(bucket) for bucket in buckets),
        shard_loads_ms=tuple(slots[-1] for slots in shard_slots),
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


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compute a deterministic LPT weighted nextest shard config for macOS CI."
    )
    parser.add_argument(
        "--test-list-json",
        type=Path,
        required=True,
        help="Path to precomputed `cargo nextest list --message-format json` output.",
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
        "--runner-concurrency",
        type=int,
        default=DEFAULT_RUNNER_CONCURRENCY,
        help=(
            "Parallel test worker slots per runner (default: 1 for scalar sum; "
            "set to 3 on 3-vCPU macos-15 runners)."
        ),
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
        required=True,
        help="Destination path for the generated weighted shard nextest TOML config.",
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
        "--shard-overhead-secs",
        action="append",
        default=[],
        metavar="SHARD=SECONDS",
        help=(
            "Override per-shard serial overhead in seconds before LPT assignment "
            "(repeatable; e.g. --shard-overhead-secs 4=12.0)."
        ),
    )
    parser.add_argument(
        "--ignore-manifest-shard-overhead",
        action="store_true",
        default=False,
        help=(
            "Ignore shard_overhead_secs entries from the weights manifest "
            "(useful when partitioning with a different shard count than the manifest)."
        ),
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
        if args.runner_concurrency < 1:
            raise ShardSelectionError(
                f"--runner-concurrency must be >= 1, got {args.runner_concurrency}"
            )

        cli_overheads: dict[int, int] = {}
        for raw_overhead in args.shard_overhead_secs:
            shard_idx, overhead_ms = parse_shard_overhead_arg(raw_overhead)
            cli_overheads[shard_idx] = overhead_ms

        tests = load_nextest_list(args.test_list_json)
        weights = load_shard_weights(args.weights_file)
        threads_required_rules = load_threads_required_rules(
            args.base_config,
            profile_name=args.parent_profile,
        )
        plan = partition_tests_lpt(
            tests,
            args.shard_count,
            weights,
            shard_overhead_ms=cli_overheads or None,
            runner_concurrency=args.runner_concurrency,
            threads_required_rules=threads_required_rules,
            ignore_manifest_shard_overhead=args.ignore_manifest_shard_overhead,
        )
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
