#!/usr/bin/env python3
"""Deterministic LPT shard partitioner for Windows CI cargo-nextest runs.

Reads the full `cargo nextest list --message-format json` output for non-sharded
workspace tests and a checked-in duration weight table, packs heavy suites onto
the lightest shard using Longest Processing Time first (LPT), distributes
unweighted tests deterministically across all shards, verifies 100% disjoint
partition completeness across all shards, and writes a combined nextest config
for the requested shard.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


def format_nextest_exact_matcher(value: str) -> str:
    """Escapes a string for nextest's `test(=...)` / `binary_id(=...)` syntax."""
    return value.replace("\\", "\\\\").replace(")", "\\)")


def load_weights(weights_path: Path) -> tuple[float, list[tuple[str, float]]]:
    """Loads and validates the checked-in shard duration weight table."""
    raw = json.loads(weights_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"weight table must be a JSON object: {weights_path}")
    if raw.get("schema_version") != 1:
        raise ValueError(
            f"unsupported weight table schema_version {raw.get('schema_version')!r}: {weights_path}"
        )
    default_weight = float(raw.get("default_weight", 1.0))
    if default_weight <= 0:
        raise ValueError(f"default_weight must be positive: {default_weight}")
    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list):
        raise ValueError(f"weight table 'rules' must be a list: {weights_path}")
    rules: list[tuple[str, float]] = []
    for index, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise ValueError(f"rule #{index} must be an object")
        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"rule #{index} must have a non-empty string 'pattern'")
        weight = float(entry["weight"])
        if weight <= 0:
            raise ValueError(f"rule #{index} ({pattern!r}) weight must be positive: {weight}")
        rules.append((pattern, weight))
    return default_weight, rules


def extract_matched_tests(list_data: dict[str, Any]) -> list[tuple[str, str]]:
    """Extracts sorted unique `(binary_id, test_name)` pairs from nextest list JSON."""
    rust_suites = list_data.get("rust-suites")
    if not isinstance(rust_suites, dict):
        return []
    tests: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for suite_name, suite in rust_suites.items():
        if not isinstance(suite, dict):
            continue
        if suite.get("status") != "listed":
            continue
        testcases = suite.get("testcases")
        if not isinstance(testcases, dict):
            continue
        binary_id = str(suite.get("binary-id") or suite_name)
        for test_name, tc in testcases.items():
            if not isinstance(tc, dict):
                continue
            filter_match = tc.get("filter-match")
            if isinstance(filter_match, dict) and filter_match.get("status") == "matches":
                pair = (binary_id, str(test_name))
                if pair not in seen:
                    seen.add(pair)
                    tests.append(pair)
    tests.sort()
    return tests


def classify_weight(
    binary_id: str,
    test_name: str,
    default_weight: float,
    rules: list[tuple[str, float]],
) -> tuple[float, bool]:
    """Returns `(weight, is_explicitly_weighted)` for a test."""
    qualified = f"{binary_id}::{test_name}"
    for pattern, weight in rules:
        if pattern in test_name or pattern in qualified:
            return weight, True
    return default_weight, False


def _stable_test_digest(binary_id: str, test_name: str) -> bytes:
    return hashlib.sha256(f"{binary_id}\0{test_name}".encode("utf-8")).digest()


def partition_tests_lpt(
    tests: list[tuple[str, str]],
    shard_count: int,
    default_weight: float,
    rules: list[tuple[str, float]],
) -> tuple[list[list[tuple[str, str]]], list[float]]:
    """Partitions tests across `shard_count` shards using deterministic LPT.

    1. Weighted (heavy) tests are sorted by descending weight with deterministic
       tie-breaking and greedily assigned to the lightest shard.
    2. Unweighted tests are ordered by a stable SHA-256 digest so modules are
       spread uniformly, then greedily assigned to the lightest shard so they
       backfill any remaining weight differences.
    """
    if shard_count < 1:
        raise ValueError(f"shard_count must be >= 1, got {shard_count}")

    weighted: list[tuple[float, str, str]] = []
    unweighted: list[tuple[bytes, str, str]] = []
    for binary_id, test_name in tests:
        weight, is_weighted = classify_weight(binary_id, test_name, default_weight, rules)
        if is_weighted:
            weighted.append((weight, binary_id, test_name))
        else:
            unweighted.append((_stable_test_digest(binary_id, test_name), binary_id, test_name))

    weighted.sort(key=lambda item: (-item[0], item[1], item[2]))
    unweighted.sort(key=lambda item: (item[0], item[1], item[2]))

    shards: list[list[tuple[str, str]]] = [[] for _ in range(shard_count)]
    loads: list[float] = [0.0] * shard_count

    for weight, binary_id, test_name in weighted:
        target = min(range(shard_count), key=lambda idx: (loads[idx], len(shards[idx]), idx))
        shards[target].append((binary_id, test_name))
        loads[target] += weight

    for _, binary_id, test_name in unweighted:
        target = min(range(shard_count), key=lambda idx: (loads[idx], len(shards[idx]), idx))
        shards[target].append((binary_id, test_name))
        loads[target] += default_weight

    for shard_tests in shards:
        shard_tests.sort()

    return shards, loads


def verify_partition_completeness(
    all_tests: list[tuple[str, str]],
    shards: list[list[tuple[str, str]]],
    shard_count: int,
) -> None:
    """Verifies that the shards form an exact disjoint partition of `all_tests`."""
    if len(shards) != shard_count:
        raise ValueError(f"expected {shard_count} shards, got {len(shards)}")

    expected = set(all_tests)
    if len(expected) != len(all_tests):
        raise ValueError("input test list contains duplicate (binary_id, test_name) entries")

    seen: set[tuple[str, str]] = set()
    overlaps: list[tuple[str, str]] = []
    for shard_idx, shard_tests in enumerate(shards):
        shard_seen: set[tuple[str, str]] = set()
        for pair in shard_tests:
            if pair in shard_seen:
                raise ValueError(f"duplicate test {pair!r} inside shard {shard_idx + 1}")
            shard_seen.add(pair)
            if pair in seen:
                overlaps.append(pair)
            else:
                seen.add(pair)

    if overlaps:
        raise ValueError(
            f"partition overlap detected ({len(overlaps)} tests), e.g. {overlaps[0]!r}"
        )

    missing = expected - seen
    extra = seen - expected
    if missing or extra:
        raise ValueError(
            f"partition mismatch: {len(missing)} missing, {len(extra)} unexpected tests"
        )


def render_combined_nextest_config(
    base_config_text: str,
    sharded_property_filter: str,
    shard_tests: list[tuple[str, str]],
) -> str:
    """Renders `[profile.ci-windows-shard-combined]` appended to the base config."""
    clauses: list[str] = [f"({sharded_property_filter})"]
    by_binary: dict[str, list[str]] = defaultdict(list)
    for binary_id, test_name in shard_tests:
        by_binary[binary_id].append(test_name)

    for binary_id in sorted(by_binary):
        escaped_binary = format_nextest_exact_matcher(binary_id)
        test_exprs = [
            f"test(={format_nextest_exact_matcher(test_name)})"
            for test_name in sorted(by_binary[binary_id])
        ]
        clauses.append(f"(binary_id(={escaped_binary}) & ({' | '.join(test_exprs)}))")

    combined_filter = " | ".join(clauses)
    escaped_toml_filter = combined_filter.replace("\\", "\\\\").replace('"', '\\"')
    profile_block = (
        "\n[profile.ci-windows-shard-combined]\n"
        'inherits = "ci-windows-shard"\n'
        f'default-filter = "{escaped_toml_filter}"\n'
    )
    return base_config_text + profile_block


M7_OFFLINE_TEST_RE = re.compile(r"(^|::)(m6_export|m6_journey|m6_pilot)(::|_|$)")


def compute_shard_preflight_requirements(
    list_data: dict[str, Any],
    shard_tests: list[tuple[str, str]],
) -> dict[str, bool]:
    """Computes archive-shard preflight flags from the tests assigned to this shard."""
    binary_to_package: dict[str, str] = {}
    rust_suites = list_data.get("rust-suites")
    if isinstance(rust_suites, dict):
        for suite_name, suite in rust_suites.items():
            if not isinstance(suite, dict):
                continue
            binary_id = str(suite.get("binary-id") or suite_name)
            package_name = str(suite.get("package-name") or "")
            binary_to_package[binary_id] = package_name

    needs_offline_metadata = False
    needs_m7_offline_probe = False
    for binary_id, test_name in shard_tests:
        package_name = binary_to_package.get(binary_id, "")
        if (
            package_name == "pqvcs-build-firewall"
            or binary_id == "pqvcs-build-firewall"
            or binary_id.startswith("pqvcs-build-firewall::")
        ):
            needs_offline_metadata = True
        if (
            package_name == "pqvcs-server-sim"
            or binary_id == "pqvcs-server-sim"
            or binary_id.startswith("pqvcs-server-sim::")
        ) and M7_OFFLINE_TEST_RE.search(test_name):
            needs_m7_offline_probe = True

    return {
        "needs_offline_metadata": needs_offline_metadata,
        "needs_m7_offline_probe": needs_m7_offline_probe,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic LPT-balanced Windows CI nextest shard config."
    )
    parser.add_argument(
        "--list-json",
        required=True,
        type=Path,
        help="Path to full `cargo nextest list --message-format json` output for non-sharded tests.",
    )
    parser.add_argument(
        "--weights",
        required=True,
        type=Path,
        help="Path to the checked-in JSON duration weight table.",
    )
    parser.add_argument(
        "--shard",
        required=True,
        type=int,
        help="1-based shard index (1..shard-count).",
    )
    parser.add_argument(
        "--shard-count",
        required=True,
        type=int,
        help="Total number of shards (e.g. 8).",
    )
    parser.add_argument(
        "--sharded-property-filter",
        required=True,
        help="Nextest filter expression for this shard's pre-sharded property tests.",
    )
    parser.add_argument(
        "--base-config",
        required=True,
        type=Path,
        help="Path to the repository .config/nextest.toml file.",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        help="Output path for the generated combined nextest TOML config.",
    )
    parser.add_argument(
        "--preflight-json",
        required=False,
        type=Path,
        help="Optional output path for JSON shard preflight requirements.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.shard_count < 1:
        raise ValueError(f"--shard-count must be >= 1, got {args.shard_count}")
    if args.shard < 1 or args.shard > args.shard_count:
        raise ValueError(f"--shard must be in 1..{args.shard_count}, got {args.shard}")

    list_data = json.loads(args.list_json.read_text(encoding="utf-8"))
    default_weight, rules = load_weights(args.weights)
    all_tests = extract_matched_tests(list_data)
    shards, loads = partition_tests_lpt(all_tests, args.shard_count, default_weight, rules)
    verify_partition_completeness(all_tests, shards, args.shard_count)

    selected_tests = shards[args.shard - 1]
    base_config_text = args.base_config.read_text(encoding="utf-8")
    rendered = render_combined_nextest_config(
        base_config_text, args.sharded_property_filter, selected_tests
    )
    args.output.write_text(rendered, encoding="utf-8", newline="\n")
    if args.preflight_json is not None:
        preflight = compute_shard_preflight_requirements(list_data, selected_tests)
        args.preflight_json.write_text(
            json.dumps(preflight, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    min_load = min(loads) if loads else 0.0
    max_load = max(loads) if loads else 0.0
    print(
        f"Windows CI shard {args.shard}/{args.shard_count}: "
        f"{len(selected_tests)}/{len(all_tests)} non-sharded tests "
        f"(est. weight {loads[args.shard - 1]:.1f}, "
        f"shard range {min_load:.1f}..{max_load:.1f}); "
        f"completeness verified across all {args.shard_count} shards."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
