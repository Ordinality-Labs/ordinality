#!/usr/bin/env python3
"""Refresh .config/windows-shard-weights.json from cargo-nextest JUnit XML reports.

Parses one or more nextest JUnit XML files (such as `windows-shard-junit-*`
artifacts uploaded from Windows CI `main` runs or
`target/nextest/ci-windows-shard-combined/junit.xml`) or directories containing
JUnit XML files, aggregates per-test and per-module durations, and writes a
deterministic timing manifest consumed by `scripts/check.ps1` for
concurrency-aware LPT bin-packing across 8 shards.

Usage:
    python3 scripts/update-windows-shard-weights.py path/to/junit.xml [...]
    python3 scripts/update-windows-shard-weights.py path/to/junit-dir/ --output .config/windows-shard-weights.json
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / ".config" / "windows-shard-weights.json"
DEFAULT_MACOS_OUTPUT = ROOT / ".config" / "macos-shard-weights.json"
DEFAULT_LINUX_OUTPUT = ROOT / ".config" / "linux-shard-weights.json"
SCHEMA_VERSION = 1
MIN_EMITTED_WEIGHT_SECS = 0.001
DEFAULT_WEIGHT_SECS = 0.25
DEFAULT_MIN_TEST_WEIGHT_SECS = 0.5
DEFAULT_MIN_MODULE_WEIGHT_SECS = 0.5
DEFAULT_SHARD_OVERHEAD_SECS = {"1": 0.0}
DEFAULT_M7_PROBE_OVERHEAD_SECS = 9.0
M7_PROBE_TIMING_GLOB = "*m7-probe-timing*.json"
DEFAULT_MACOS_WEIGHT_SECS = 0.05
DEFAULT_MACOS_MIN_TEST_WEIGHT_SECS = 0.15
DEFAULT_MACOS_MIN_MODULE_WEIGHT_SECS = 0.15
DEFAULT_MACOS_SHARD_OVERHEAD_SECS = {"4": 12.0}
DEFAULT_LINUX_WEIGHT_SECS = 0.05
DEFAULT_LINUX_MIN_TEST_WEIGHT_SECS = 0.15
DEFAULT_LINUX_MIN_MODULE_WEIGHT_SECS = 0.15
DEFAULT_LINUX_SHARD_OVERHEAD_SECS = {"1": 1.0}


def discover_junit_files(inputs: Iterable[Path]) -> list[Path]:
    """Expand file and directory inputs into a deterministic sorted list of XML paths."""
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in inputs:
        path = raw.resolve()
        if path.is_file():
            if path not in seen:
                seen.add(path)
                found.append(path)
        elif path.is_dir():
            for candidate in sorted(path.rglob("*.xml")):
                resolved = candidate.resolve()
                if resolved.is_file() and resolved not in seen:
                    seen.add(resolved)
                    found.append(resolved)
        else:
            raise FileNotFoundError(f"JUnit input not found: {raw}")
    found.sort(key=lambda p: p.as_posix())
    return found


def parse_junit_xml(path: Path, *, skip_failed: bool = True) -> list[tuple[str, str, float]]:
    """Parse a cargo-nextest JUnit XML file into (binary_id, test_name, seconds) tuples.

    When ``skip_failed`` is True (the default), ``<testcase>`` elements containing
    ``<failure>`` or ``<error>`` children are ignored so aborted or timed-out flaky
    runs do not skew aggregated duration weights.
    """
    tree = ET.parse(path)
    root = tree.getroot()

    suites: list[ET.Element] = []
    if root.tag == "testsuite":
        suites.append(root)
    elif root.tag == "testsuites":
        suites.extend(root.findall("testsuite"))
    else:
        raise ValueError(f"Unsupported JUnit root element <{root.tag}> in {path}")

    records: list[tuple[str, str, float]] = []
    for suite in suites:
        suite_name = (suite.get("name") or "").strip()
        for case in suite.findall("testcase"):
            if case.find("skipped") is not None:
                continue
            if skip_failed and (
                case.find("failure") is not None or case.find("error") is not None
            ):
                continue
            test_name = (case.get("name") or "").strip()
            binary_id = (case.get("classname") or suite_name).strip()
            raw_time = (case.get("time") or "").strip()
            if not binary_id or not test_name or not raw_time:
                continue
            try:
                duration = float(raw_time)
            except ValueError:
                continue
            if not math.isfinite(duration) or duration < 0.0:
                continue
            records.append((binary_id, test_name, duration))
    return records


def _aggregate(values: list[float], mode: str) -> float:
    if mode == "median":
        return statistics.median(values)
    if mode == "mean":
        return statistics.fmean(values)
    if mode == "max":
        return max(values)
    raise ValueError(f"Unsupported aggregation mode: {mode}")


def load_existing_overhead(
    path: Path,
    *,
    default_overhead: dict[str, float] | None = None,
) -> dict[str, float]:
    """Read shard_overhead_secs from an existing weights manifest if present."""
    fallback = dict(default_overhead if default_overhead is not None else DEFAULT_SHARD_OVERHEAD_SECS)
    if not path.is_file():
        return fallback
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return fallback
    overhead_raw = raw.get("shard_overhead_secs")
    if not isinstance(overhead_raw, dict):
        return fallback
    result: dict[str, float] = {}
    for key, val in overhead_raw.items():
        if isinstance(key, str) and isinstance(val, (int, float)) and not isinstance(val, bool):
            val_f = float(val)
            if math.isfinite(val_f) and val_f >= 0.0:
                result[key] = round(val_f, 3)
    return result or fallback


def load_existing_m7_probe_overhead(path: Path) -> float:
    """Read m7_probe_overhead_secs from an existing weights manifest if present."""
    if not path.is_file():
        return DEFAULT_M7_PROBE_OVERHEAD_SECS
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return DEFAULT_M7_PROBE_OVERHEAD_SECS
    val = raw.get("m7_probe_overhead_secs")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        val_f = float(val)
        if math.isfinite(val_f) and val_f >= 0.0:
            return round(val_f, 3)
    return DEFAULT_M7_PROBE_OVERHEAD_SECS


def discover_m7_probe_timing_files(
    inputs: Iterable[Path],
    *,
    strict: bool = False,
) -> list[Path]:
    """Discover optional M7 probe timing JSON sidecars from directories or matching XML siblings."""
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in inputs:
        path = raw.resolve()
        if path.is_dir():
            for candidate in sorted(path.rglob(M7_PROBE_TIMING_GLOB)):
                resolved = candidate.resolve()
                if resolved.is_file() and resolved not in seen:
                    seen.add(resolved)
                    found.append(resolved)
        elif path.is_file():
            lower_name = path.name.lower()
            if "m7-probe-timing" in lower_name and lower_name.endswith(".json"):
                if path not in seen:
                    seen.add(path)
                    found.append(path)
            elif lower_name.endswith("-junit.xml"):
                sibling = path.with_name(path.name[: -len("-junit.xml")] + "-m7-probe-timing.json")
                if sibling.is_file():
                    resolved = sibling.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(resolved)
        elif strict:
            raise FileNotFoundError(f"M7 probe timing input not found: {raw}")
    found.sort(key=lambda p: p.as_posix())
    return found


def parse_m7_probe_timing(path: Path) -> float | None:
    """Parse an M7 probe timing JSON sidecar and return elapsed seconds if valid."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    val = raw.get("m7_probe_elapsed_secs")
    if val is None:
        val = raw.get("elapsed_secs")
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        val_f = float(val)
        if math.isfinite(val_f) and val_f >= 0.0:
            return val_f
    return None


def aggregate_m7_probe_timings(
    paths: Iterable[Path],
    *,
    aggregate_mode: str = "median",
) -> float | None:
    """Aggregate valid M7 probe timing sidecars into a single rounded duration in seconds."""
    values: list[float] = []
    for path in paths:
        parsed = parse_m7_probe_timing(path)
        if parsed is not None:
            values.append(parsed)
    if not values:
        return None
    return round(_aggregate(values, aggregate_mode), 3)


def compute_manifest_drift(
    old_manifest: dict[str, object] | None,
    new_manifest: dict[str, object],
) -> dict[str, object]:
    """Compute per-key weight drift between an existing manifest and a regenerated manifest."""
    old_default = float((old_manifest or {}).get("default_weight_secs", DEFAULT_WEIGHT_SECS))
    new_default = float(new_manifest.get("default_weight_secs", DEFAULT_WEIGHT_SECS))
    changes: list[dict[str, object]] = []
    max_abs_delta = 0.0

    for section in ("test_weights_secs", "module_weights_secs"):
        old_map = (old_manifest or {}).get(section)
        old_entries = old_map if isinstance(old_map, dict) else {}
        new_map = new_manifest.get(section)
        new_entries = new_map if isinstance(new_map, dict) else {}
        for key in sorted(set(old_entries) | set(new_entries)):
            old_val = float(old_entries[key]) if key in old_entries else old_default
            new_val = float(new_entries[key]) if key in new_entries else new_default
            delta = round(new_val - old_val, 3)
            abs_delta = round(abs(delta), 3)
            if abs_delta > 0.0:
                if abs_delta > max_abs_delta:
                    max_abs_delta = abs_delta
                changes.append(
                    {
                        "section": section,
                        "key": key,
                        "old_secs": round(old_val, 3),
                        "new_secs": round(new_val, 3),
                        "delta_secs": delta,
                        "abs_delta_secs": abs_delta,
                    }
                )

    changes.sort(key=lambda item: (-float(item["abs_delta_secs"]), str(item["section"]), str(item["key"])))
    return {
        "max_abs_delta_secs": round(max_abs_delta, 3),
        "changed_keys": len(changes),
        "top_changes": changes[:15],
    }


def _module_prefix_keys(binary_id: str, test_name: str) -> list[str]:
    """Return every ``::``-separated module prefix key of ``test_name`` under ``binary_id``."""
    prefixes: list[str] = []
    prefix = test_name
    while "::" in prefix:
        prefix, _ = prefix.rsplit("::", 1)
        if prefix:
            prefixes.append(f"{binary_id}::{prefix}")
    return prefixes


def find_scaled_clone_violation(
    candidate_weights: dict[str, object],
    reference_weights: dict[str, object],
    *,
    min_overlap: int = 25,
    max_rel_iqr: float = 0.05,
    max_near_median_fraction: float = 0.85,
    near_median_tolerance: float = 0.05,
) -> str | None:
    """Return an error message if overlapping weights collapse to a narrow constant ratio."""
    ratios: list[float] = []
    for key, cand_raw in candidate_weights.items():
        if key not in reference_weights:
            continue
        ref_raw = reference_weights[key]
        if (
            isinstance(cand_raw, bool)
            or isinstance(ref_raw, bool)
            or not isinstance(cand_raw, (int, float))
            or not isinstance(ref_raw, (int, float))
        ):
            continue
        cand_val = float(cand_raw)
        ref_val = float(ref_raw)
        if not (math.isfinite(cand_val) and math.isfinite(ref_val)) or cand_val <= 0.0 or ref_val <= 0.0:
            continue
        ratios.append(cand_val / ref_val)

    overlap = len(ratios)
    if overlap < min_overlap:
        return None

    ratios.sort()
    p25 = ratios[overlap // 4]
    median_ratio = statistics.median(ratios)
    p75 = ratios[(3 * overlap) // 4]
    if median_ratio <= 0.0:
        return None

    rel_iqr = (p75 - p25) / median_ratio
    near_median = sum(
        1 for ratio in ratios if abs(ratio - median_ratio) <= near_median_tolerance * median_ratio
    ) / overlap

    if rel_iqr <= max_rel_iqr or near_median >= max_near_median_fraction:
        return (
            f"weight ratios collapse to a constant factor of reference weights "
            f"(overlap={overlap}, median_ratio={median_ratio:.4f}, p25={p25:.4f}, p75={p75:.4f}, "
            f"rel_iqr={rel_iqr:.4f}, within_5pct={near_median:.1%}); "
            f"regenerate from native platform JUnit XML artifacts instead of scaling Windows weights"
        )
    return None


def build_weights_manifest(
    records: Iterable[tuple[str, str, float]],
    *,
    aggregate_mode: str = "median",
    min_test_weight_secs: float = DEFAULT_MIN_TEST_WEIGHT_SECS,
    min_module_weight_secs: float = DEFAULT_MIN_MODULE_WEIGHT_SECS,
    default_weight_secs: float = DEFAULT_WEIGHT_SECS,
    shard_overhead_secs: dict[str, float] | None = None,
    m7_probe_overhead_secs: float = DEFAULT_M7_PROBE_OVERHEAD_SECS,
    include_m7_probe_overhead: bool = True,
    platform: str | None = None,
    junit_file_count: int | None = None,
    testcase_record_count: int | None = None,
) -> dict[str, object]:
    """Aggregate parsed JUnit records into a deterministic weights manifest dict."""
    per_test: dict[str, list[float]] = defaultdict(list)
    per_module: dict[str, list[float]] = defaultdict(list)
    test_ancestors: dict[str, set[str]] = defaultdict(set)

    for binary_id, test_name, duration in records:
        full_key = f"{binary_id}::{test_name}"
        per_test[full_key].append(duration)
        for mod_key in _module_prefix_keys(binary_id, test_name):
            per_module[mod_key].append(duration)
            test_ancestors[full_key].add(mod_key)

    module_weights: dict[str, float] = {}
    for key in sorted(per_module):
        agg = round(_aggregate(per_module[key], aggregate_mode), 3)
        if agg >= min_module_weight_secs:
            module_weights[key] = max(MIN_EMITTED_WEIGHT_SECS, agg)

    test_weights: dict[str, float] = {}
    for key in sorted(per_test):
        agg = round(_aggregate(per_test[key], aggregate_mode), 3)
        has_weighted_ancestor = any(mod_key in module_weights for mod_key in test_ancestors.get(key, ()))
        if agg >= min_test_weight_secs or has_weighted_ancestor:
            test_weights[key] = max(MIN_EMITTED_WEIGHT_SECS, agg)

    overhead = {
        str(k): round(float(v), 3)
        for k, v in sorted(
            (shard_overhead_secs if shard_overhead_secs is not None else DEFAULT_SHARD_OVERHEAD_SECS).items(),
            key=lambda item: (int(item[0]) if item[0].isdigit() else 999, item[0]),
        )
    }

    manifest: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "default_weight_secs": round(float(default_weight_secs), 3),
        "shard_overhead_secs": overhead,
        "module_weights_secs": module_weights,
        "test_weights_secs": test_weights,
    }
    if include_m7_probe_overhead:
        manifest["m7_probe_overhead_secs"] = round(float(m7_probe_overhead_secs), 3)
    provenance: dict[str, object] = {}
    if platform is not None:
        provenance["platform"] = platform
    if junit_file_count is not None:
        provenance["junit_file_count"] = int(junit_file_count)
    if testcase_record_count is not None:
        provenance["testcase_record_count"] = int(testcase_record_count)
    if provenance:
        manifest["provenance"] = provenance
    return manifest


def _parse_overhead_arg(raw: str) -> tuple[str, float]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(f"Expected SHARD=SECONDS, got: {raw!r}")
    shard_str, secs_str = raw.split("=", 1)
    shard_str = shard_str.strip()
    if not shard_str.isdigit() or int(shard_str) < 1:
        raise argparse.ArgumentTypeError(f"Shard must be a positive integer, got: {shard_str!r}")
    try:
        secs = float(secs_str.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid seconds value: {secs_str!r}") from exc
    if not math.isfinite(secs) or secs < 0.0:
        raise argparse.ArgumentTypeError(f"Overhead seconds must be finite and >= 0: {secs!r}")
    return shard_str, secs


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="One or more cargo-nextest JUnit XML files or directories containing them.",
    )
    parser.add_argument(
        "--platform",
        choices=("windows", "macos", "linux"),
        default="windows",
        help="Target shard weights platform manifest defaults (default: windows).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            f"Output weights manifest JSON path (default: {DEFAULT_OUTPUT} for windows, "
            f"{DEFAULT_MACOS_OUTPUT} for macos, {DEFAULT_LINUX_OUTPUT} for linux)."
        ),
    )
    parser.add_argument(
        "--aggregate",
        choices=("median", "mean", "max"),
        default="median",
        help="Aggregation mode across multiple runs of the same test (default: median).",
    )
    parser.add_argument(
        "--min-test-weight",
        type=float,
        default=None,
        help=(
            f"Minimum test duration in seconds to record in test_weights_secs "
            f"(default: {DEFAULT_MIN_TEST_WEIGHT_SECS} for windows, "
            f"{DEFAULT_MACOS_MIN_TEST_WEIGHT_SECS} for macos, {DEFAULT_LINUX_MIN_TEST_WEIGHT_SECS} for linux)."
        ),
    )
    parser.add_argument(
        "--min-module-weight",
        type=float,
        default=None,
        help=(
            f"Minimum module duration in seconds to record in module_weights_secs "
            f"(default: {DEFAULT_MIN_MODULE_WEIGHT_SECS} for windows, "
            f"{DEFAULT_MACOS_MIN_MODULE_WEIGHT_SECS} for macos, {DEFAULT_LINUX_MIN_MODULE_WEIGHT_SECS} for linux)."
        ),
    )
    parser.add_argument(
        "--default-weight",
        type=float,
        default=None,
        help=(
            f"Fallback weight in seconds for unlisted tests "
            f"(default: {DEFAULT_WEIGHT_SECS} for windows, "
            f"{DEFAULT_MACOS_WEIGHT_SECS} for macos, {DEFAULT_LINUX_WEIGHT_SECS} for linux)."
        ),
    )
    parser.add_argument(
        "--shard-overhead",
        action="append",
        type=_parse_overhead_arg,
        default=None,
        help="Override shard overhead as SHARD=SECONDS (may be repeated; e.g. --shard-overhead 1=15.0).",
    )
    parser.add_argument(
        "--m7-probe-overhead",
        type=float,
        default=None,
        help=(
            f"Override M7 offline preflight probe overhead in seconds "
            f"(default: median of M7 probe timing sidecars when present, else existing manifest or {DEFAULT_M7_PROBE_OVERHEAD_SECS})."
        ),
    )
    parser.add_argument(
        "--m7-probe-timing",
        action="append",
        type=Path,
        default=None,
        help="Optional M7 probe timing JSON sidecar file or directory (may be repeated).",
    )
    parser.add_argument(
        "--drift-report",
        type=Path,
        default=None,
        help="Optional JSON path to write weight drift metrics comparing existing and regenerated manifests.",
    )
    parser.add_argument(
        "--drift-threshold-secs",
        type=float,
        default=None,
        help="Optional minimum max absolute weight drift in seconds; records drift_exceeded in --drift-report.",
    )
    parser.add_argument(
        "--skip-failed",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Ignore failed or errored JUnit testcase durations when aggregating weights (default: true).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print summary and manifest preview without writing the output file.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    try:
        xml_files = discover_junit_files(args.inputs)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if not xml_files:
        print("ERROR: No JUnit XML files found in the provided inputs.", file=sys.stderr)
        return 1

    all_records: list[tuple[str, str, float]] = []
    for xml_path in xml_files:
        try:
            all_records.extend(parse_junit_xml(xml_path, skip_failed=args.skip_failed))
        except (OSError, ET.ParseError, ValueError) as exc:
            print(f"ERROR: Failed to parse {xml_path}: {exc}", file=sys.stderr)
            return 1

    if not all_records:
        print("ERROR: No valid testcase duration records found in JUnit XML inputs.", file=sys.stderr)
        return 1

    if args.platform == "macos":
        platform_output = DEFAULT_MACOS_OUTPUT
        platform_min_test = DEFAULT_MACOS_MIN_TEST_WEIGHT_SECS
        platform_min_module = DEFAULT_MACOS_MIN_MODULE_WEIGHT_SECS
        platform_default_weight = DEFAULT_MACOS_WEIGHT_SECS
        default_overhead = DEFAULT_MACOS_SHARD_OVERHEAD_SECS
    elif args.platform == "linux":
        platform_output = DEFAULT_LINUX_OUTPUT
        platform_min_test = DEFAULT_LINUX_MIN_TEST_WEIGHT_SECS
        platform_min_module = DEFAULT_LINUX_MIN_MODULE_WEIGHT_SECS
        platform_default_weight = DEFAULT_LINUX_WEIGHT_SECS
        default_overhead = DEFAULT_LINUX_SHARD_OVERHEAD_SECS
    else:
        platform_output = DEFAULT_OUTPUT
        platform_min_test = DEFAULT_MIN_TEST_WEIGHT_SECS
        platform_min_module = DEFAULT_MIN_MODULE_WEIGHT_SECS
        platform_default_weight = DEFAULT_WEIGHT_SECS
        default_overhead = DEFAULT_SHARD_OVERHEAD_SECS

    output_path = args.output if args.output is not None else platform_output
    min_test_weight = args.min_test_weight if args.min_test_weight is not None else platform_min_test
    min_module_weight = args.min_module_weight if args.min_module_weight is not None else platform_min_module
    default_weight = args.default_weight if args.default_weight is not None else platform_default_weight

    if args.shard_overhead is not None:
        overhead = {shard: secs for shard, secs in args.shard_overhead}
    else:
        overhead = load_existing_overhead(output_path, default_overhead=default_overhead)

    if args.m7_probe_overhead is not None:
        if not math.isfinite(args.m7_probe_overhead) or args.m7_probe_overhead < 0.0:
            print(f"ERROR: --m7-probe-overhead must be finite and >= 0: {args.m7_probe_overhead!r}", file=sys.stderr)
            return 1
        m7_probe_overhead = args.m7_probe_overhead
    else:
        aggregated_m7: float | None = None
        if args.platform == "windows":
            try:
                explicit_sidecars = discover_m7_probe_timing_files(args.m7_probe_timing or [], strict=True)
            except FileNotFoundError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            discovered_sidecars = discover_m7_probe_timing_files(args.inputs)
            sidecars = sorted({*discovered_sidecars, *explicit_sidecars}, key=lambda p: p.as_posix())
            aggregated_m7 = aggregate_m7_probe_timings(sidecars, aggregate_mode=args.aggregate)
        m7_probe_overhead = (
            aggregated_m7 if aggregated_m7 is not None else load_existing_m7_probe_overhead(output_path)
        )

    old_manifest: dict[str, object] | None = None
    if output_path.is_file():
        try:
            loaded = json.loads(output_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                old_manifest = loaded
        except (OSError, json.JSONDecodeError):
            old_manifest = None

    manifest = build_weights_manifest(
        all_records,
        aggregate_mode=args.aggregate,
        min_test_weight_secs=min_test_weight,
        min_module_weight_secs=min_module_weight,
        default_weight_secs=default_weight,
        shard_overhead_secs=overhead,
        m7_probe_overhead_secs=m7_probe_overhead,
        include_m7_probe_overhead=(args.platform == "windows"),
        platform=args.platform,
        junit_file_count=len(xml_files),
        testcase_record_count=len(all_records),
    )

    drift = compute_manifest_drift(old_manifest, manifest)
    if args.drift_threshold_secs is not None:
        drift["threshold_secs"] = round(float(args.drift_threshold_secs), 3)
        drift["drift_exceeded"] = float(drift["max_abs_delta_secs"]) >= float(args.drift_threshold_secs)
    if args.drift_report is not None:
        args.drift_report.parent.mkdir(parents=True, exist_ok=True)
        args.drift_report.write_text(json.dumps(drift, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    rendered = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if args.dry_run:
        print(
            f"Dry run: parsed {len(all_records)} testcase record(s) from {len(xml_files)} XML file(s); "
            f"{len(manifest['test_weights_secs'])} test weight(s), "
            f"{len(manifest['module_weights_secs'])} module weight(s)."
        )
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8", newline="\n")
    print(
        f"Wrote {output_path} from {len(xml_files)} JUnit XML file(s) "
        f"({len(all_records)} testcase record(s); "
        f"{len(manifest['test_weights_secs'])} test weight(s), "
        f"{len(manifest['module_weights_secs'])} module weight(s))."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
