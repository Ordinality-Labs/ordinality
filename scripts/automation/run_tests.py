#!/usr/bin/env python3
"""Zero-dependency stdlib parallel, path-aware unittest runner for scripts/automation.

Discovers unittest cases and executes balanced batches across worker processes
using concurrent.futures.ProcessPoolExecutor. Only plain picklable values
(strings, lists, dicts) cross process boundaries so both POSIX `fork` and
cross-platform `spawn` start methods work identically.

Supports `--paths-stdin` to run only the automation test modules owning a set
of changed repo-relative paths (failing open to all discovered modules on
unknown automation paths, `scripts/automation/run_tests.py`, or empty input).

Usage:
    python3 scripts/automation/run_tests.py [-j N] [-s DIR] [-p PATTERN] [--paths-stdin] [-v]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import math
import multiprocessing
import os
import shutil
import site
import subprocess
import sys
import tempfile
import time
import traceback
import unittest
from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

AUTOMATION_DIR = Path(__file__).resolve().parent
CARGO_METADATA_ENV_VAR = "ORD_AUTOMATION_CARGO_METADATA_FILE"
PARALLEL_RUNNER_ENV_VAR = "ORD_AUTOMATION_PARALLEL_RUNNER"
CARGO_METADATA_MODULES: frozenset[str] = frozenset(
    {
        "test_check_ps1",
        "test_enterprise_license_manifests",
        "test_githooks_worker",
    }
)
MAX_AUTOMATION_MODULES_OUTPUT_LEN = 4096

try:
    from scripts.automation.path_maps import (
        CI_SCOPE_MODULES,
        EXACT_PATH_MODULES,
        GITHOOKS_MODULES,
        GLOB_PATH_MODULES,
        PREFIX_PATH_MODULES,
    )
except ModuleNotFoundError:
    from path_maps import (
        CI_SCOPE_MODULES,
        EXACT_PATH_MODULES,
        GITHOOKS_MODULES,
        GLOB_PATH_MODULES,
        PREFIX_PATH_MODULES,
    )


def normalize_repo_path(raw: str) -> str:
    path = raw.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


_RATCHET_CLASSIFY_SOURCE: Any = None
_RATCHET_CLASSIFY_LOADED = False
_NON_RUST_ALLOWLIST_PATTERNS: tuple[str, ...] | None = None
_NON_RUST_ALLOWLIST_LOADED = False


def _load_classify_source() -> Any:
    global _RATCHET_CLASSIFY_SOURCE, _RATCHET_CLASSIFY_LOADED
    if _RATCHET_CLASSIFY_LOADED:
        return _RATCHET_CLASSIFY_SOURCE
    _RATCHET_CLASSIFY_LOADED = True
    try:
        from scripts.check_file_size_ratchet import classify_source
    except ModuleNotFoundError:
        repo_root = AUTOMATION_DIR.parents[1] if len(AUTOMATION_DIR.parents) >= 2 else None
        if (
            repo_root is not None
            and (repo_root / "scripts" / "check_file_size_ratchet.py").is_file()
        ):
            site.addsitedir(str(repo_root))
            try:
                from scripts.check_file_size_ratchet import classify_source
            except ModuleNotFoundError:
                classify_source = None
        else:
            classify_source = None
    _RATCHET_CLASSIFY_SOURCE = classify_source
    return classify_source


def _load_non_rust_allowlist_patterns() -> tuple[str, ...] | None:
    global _NON_RUST_ALLOWLIST_PATTERNS, _NON_RUST_ALLOWLIST_LOADED
    if _NON_RUST_ALLOWLIST_LOADED:
        return _NON_RUST_ALLOWLIST_PATTERNS
    _NON_RUST_ALLOWLIST_LOADED = True
    try:
        from scripts.ci_scope_graph import NON_RUST_ALLOWLIST_PATTERNS
    except ModuleNotFoundError:
        repo_root = AUTOMATION_DIR.parents[1] if len(AUTOMATION_DIR.parents) >= 2 else None
        if (
            repo_root is not None
            and (repo_root / "scripts" / "ci_scope_graph.py").is_file()
        ):
            site.addsitedir(str(repo_root))
            try:
                from scripts.ci_scope_graph import NON_RUST_ALLOWLIST_PATTERNS
            except ModuleNotFoundError:
                NON_RUST_ALLOWLIST_PATTERNS = None
        else:
            NON_RUST_ALLOWLIST_PATTERNS = None
    _NON_RUST_ALLOWLIST_PATTERNS = NON_RUST_ALLOWLIST_PATTERNS
    return NON_RUST_ALLOWLIST_PATTERNS


def discover_test_modules(automation_dir: Path = AUTOMATION_DIR) -> list[str]:
    return sorted(
        path.stem
        for path in automation_dir.glob("test_*.py")
        if path.is_file()
    )


def select_modules_for_paths(
    paths: Iterable[str],
    discovered: Sequence[str] | None = None,
) -> list[str]:
    all_modules = sorted(discovered) if discovered is not None else discover_test_modules()
    discovered_set = set(all_modules)
    classify_source = (
        _load_classify_source() if "test_file_size_ratchet" in discovered_set else None
    )
    non_rust_allowlist = (
        _load_non_rust_allowlist_patterns()
        if "test_ci_scope_workflow_contracts" in discovered_set
        else None
    )
    selected: set[str] = set()
    saw_path = False

    for raw in paths:
        path = normalize_repo_path(raw)
        if not path:
            continue
        saw_path = True

        mapped: tuple[str, ...] | None = EXACT_PATH_MODULES.get(path)
        if mapped is None:
            for prefix, modules in PREFIX_PATH_MODULES:
                if path.startswith(prefix):
                    mapped = modules
                    break

        if mapped is None:
            for pattern, modules in GLOB_PATH_MODULES:
                if fnmatch.fnmatchcase(path, pattern):
                    mapped = modules
                    break

        if mapped is None and path.startswith("crates/") and path.endswith("/Cargo.toml"):
            mapped = (
                "test_bencher_paths",
                "test_ci_scope",
                "test_enterprise_license_manifests",
                "test_manifest_bench_harness",
                "test_repro_paths",
            )

        if mapped is None and path.startswith("scripts/automation/"):
            rel = path[len("scripts/automation/") :]
            if rel.endswith(".md"):
                continue
            if "/" not in rel and rel.startswith("test_") and rel.endswith(".py"):
                stem = rel[:-3]
                if stem in discovered_set:
                    mapped = (stem,)
                else:
                    return all_modules
            else:
                # Unknown automation file (including scripts/automation/run_tests.py):
                # fail open to the full suite.
                return all_modules

        if mapped is not None:
            for module in mapped:
                if module not in discovered_set:
                    return all_modules
                selected.add(module)
        elif (
            not path.startswith("crates/")
            and "test_ci_scope_workflow_contracts" in discovered_set
            and (
                non_rust_allowlist is None
                or not any(fnmatch.fnmatchcase(path, pat) for pat in non_rust_allowlist)
            )
        ):
            selected.add("test_ci_scope_workflow_contracts")

        if classify_source is not None and classify_source(path) is not None:
            selected.add("test_file_size_ratchet")

    if not saw_path or not selected:
        return all_modules
    return sorted(selected)


def format_selected_modules(
    selected: Sequence[str],
    discovered: Sequence[str],
    *,
    max_length: int = MAX_AUTOMATION_MODULES_OUTPUT_LEN,
) -> str:
    all_modules = sorted(discovered)
    unique_selected = sorted(set(selected))
    if not unique_selected or unique_selected == all_modules:
        return "all"
    joined = ",".join(unique_selected)
    if len(joined) > max_length:
        return "all"
    return joined


def parse_modules_arg(
    spec: str,
    discovered: Sequence[str] | None = None,
) -> list[str]:
    all_modules = sorted(discovered) if discovered is not None else discover_test_modules()
    discovered_set = set(all_modules)
    trimmed = spec.strip()
    if not trimmed or trimmed == "all":
        return all_modules
    selected: set[str] = set()
    for token in trimmed.replace(",", " ").split():
        if token == "all" or token not in discovered_set:
            return all_modules
        selected.add(token)
    return sorted(selected) if selected else all_modules


class _BatchResult(unittest.TestResult):
    """Collects test outcomes as plain picklable tuples."""

    def __init__(self) -> None:
        super().__init__()
        self.passed: list[str] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed.append(test.id())

    def to_payload(self) -> dict[str, Any]:
        return {
            "tests_run": self.testsRun,
            "passed": list(self.passed),
            "failures": [(str(test), tb) for test, tb in self.failures],
            "errors": [(str(test), tb) for test, tb in self.errors],
            "skipped": [(str(test), reason) for test, reason in self.skipped],
            "expected_failures": [(str(test), tb) for test, tb in self.expectedFailures],
            "unexpected_successes": [str(test) for test in self.unexpectedSuccesses],
        }


def _iter_test_cases(suite: unittest.TestSuite | unittest.TestCase):
    if isinstance(suite, unittest.TestSuite):
        for item in suite:
            yield from _iter_test_cases(item)
    else:
        yield suite


def _is_failed_discovery_test(case: unittest.TestCase) -> bool:
    return case.__class__.__name__ == "_FailedTest"


def _run_batch(start_dir: str, test_ids: list[str]) -> dict[str, Any]:
    _ = start_dir
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(test_ids)
    result = _BatchResult()
    suite.run(result)
    return result.to_payload()


_DEFAULT_TEST_WEIGHT: float = 1.0
_CARGO_TEST_WEIGHT: float = 25.0
_MAX_BATCH_CHUNK: int = 4
_MAX_FAST_BATCH_CHUNK: int = 16

_MODULE_TEST_WEIGHTS: dict[str, float] = {
    "test_check_cli_mldsa_cfg": 16.0,
    "test_prune_target_cache": 16.0,
    "test_check_static_workers": 12.0,
    "test_cli_docs_coverage": 12.0,
    "test_check_ps1": 10.0,
    "test_ci_scope_gha_events": 10.0,
    "test_ci_scope_workflow_diff": 10.0,
    "test_githooks_guards": 10.0,
    "test_githooks_launcher_env": 10.0,
    "test_githooks_pre_commit": 10.0,
    "test_githooks_pre_push": 10.0,
    "test_githooks_worker": 10.0,
    "test_githooks_zero_diff": 10.0,
    "test_agent_navigation_hygiene": 8.0,
    "test_ci_scope_treeless_fallback": 8.0,
    "test_ci_scope_workflow_contracts": 8.0,
    "test_gha_sccache_and_scoped_caches": 8.0,
    "test_ci_scope_automation_runner": 7.0,
    "test_enterprise_license_manifests": 7.0,
    "test_naming_guard": 7.0,
    "test_ci_runner": 6.0,
    "test_ci_scope_action_cold": 6.0,
    "test_ci_scope_appliance_container": 6.0,
    "test_ci_scope_push_doctest": 6.0,
    "test_ci_scope_workflows": 6.0,
    "test_ci_scope": 5.0,
    "test_ci_scope_visual_tools": 5.0,
    "test_manifest_bench_harness": 5.0,
    "test_run_tests": 5.0,
    "test_worker_overlap": 5.0,
}

_SLOW_METHOD_WEIGHTS: dict[str, float] = {
    "test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates": 260.0,
    "test_worker_mode_scopes_static_firewall_clippy_and_fails_closed": 120.0,
    "test_check_sh_worker_fail_closed_on_root_manifest": 100.0,
    "test_check_sh_worker_handles_deleted_and_mixed_changed_files": 95.0,
    "test_check_sh_worker_fail_closed_on_unreadable_manifest": 90.0,
    "test_check_sh_worker_fail_closed_on_empty_manifest": 88.0,
    "test_check_sh_worker_fail_closed_on_absent_manifest": 85.0,
    "test_repo_passes_with_full_coverage": 83.0,
    "test_clean_workspace_passes": 82.0,
    "test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open": 44.0,
    "test_treeless_git_fallback_on_300_file_compare_ceiling": 40.0,
    "test_rejects_mldsa_context_cfg_gates_in_all_cli_crates": 35.0,
    "test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required": 34.0,
    "test_check_sh_active_units_capture_for_ci_build_static_and_lanes": 30.0,
    "test_pre_commit_falls_back_on_nested_dual_risky_config_or_invalid_manifests": 26.0,
    "test_lane_cache_hash_is_scoped_to_transitive_crate_closure": 25.0,
    "test_check_sh_local_mode_shares_metadata_overlaps_checks_and_preserves_compile_only": 25.0,
    "test_ci_static_scopes_secondary_clippy_and_fails_closed": 22.0,
    "test_check_sh_debuginfo_defaults_overrides_and_opt_in_flag": 22.0,
    "test_pre_commit_fails_open_to_cargo_fmt_all_on_uncertain_scope_or_config": 20.0,
    "test_pre_push_targets_owning_automation_module_and_fails_open": 19.0,
    "test_check_sh_worker_overlaps_static_with_clippy_propagates_failures_and_skips_naming_guard": 18.0,
    "test_pre_push_advances_base_for_rebased_and_merged_docs_branch": 17.0,
}


def _module_name(test_id: str) -> str:
    """Return the leaf module segment from a bare or package-prefixed test ID."""
    parts = test_id.split(".")
    if len(parts) >= 3:
        return parts[-3]
    return parts[0]


def _needs_cargo_metadata(batches: Sequence[Sequence[str]]) -> bool:
    """Return True if any scheduled test ID belongs to a registered cargo metadata consumer."""
    return any(
        _module_name(test_id) in CARGO_METADATA_MODULES
        for batch in batches
        for test_id in batch
    )


def _test_weight(test_id: str) -> float:
    module_name = _module_name(test_id)
    method_name = test_id.rsplit(".", 1)[-1]
    weight = _MODULE_TEST_WEIGHTS.get(module_name, _DEFAULT_TEST_WEIGHT)
    slow_override = _SLOW_METHOD_WEIGHTS.get(method_name)
    if slow_override is not None and slow_override > weight:
        weight = slow_override
    if "cargo" in test_id.lower() and _CARGO_TEST_WEIGHT > weight:
        weight = _CARGO_TEST_WEIGHT
    return weight


def _is_singleton_test(test_id: str) -> bool:
    method_name = test_id.rsplit(".", 1)[-1]
    return "cargo" in test_id.lower() or method_name in _SLOW_METHOD_WEIGHTS


def _batch_weight(batch: Sequence[str]) -> float:
    return sum(_test_weight(test_id) for test_id in batch)


def _batch_priority(batch: list[str]) -> tuple[float, int, str]:
    return (-_batch_weight(batch), -len(batch), batch[0])


def _build_batches(test_ids: list[str], workers: int) -> list[list[str]]:
    by_class: dict[str, list[str]] = defaultdict(list)
    singleton_batches: list[list[str]] = []

    for test_id in sorted(test_ids):
        if _is_singleton_test(test_id):
            singleton_batches.append([test_id])
            continue
        class_key = test_id.rsplit(".", 1)[0]
        by_class[class_key].append(test_id)

    batches: list[list[str]] = list(singleton_batches)
    for class_key in sorted(by_class):
        ids = by_class[class_key]
        if len(ids) <= 1 or workers <= 1:
            batches.append(ids)
            continue
        module_name = _module_name(ids[0])
        if module_name in _MODULE_TEST_WEIGHTS:
            chunk_size = max(1, min(_MAX_BATCH_CHUNK, math.ceil(len(ids) / workers)))
        else:
            chunk_size = _MAX_FAST_BATCH_CHUNK
        for idx in range(0, len(ids), chunk_size):
            batches.append(ids[idx : idx + chunk_size])

    batches.sort(key=_batch_priority)
    return batches


def _is_readable_nonempty_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return bool(handle.read(1))
    except OSError:
        return False


def _resolve_preinstalled_rustup_toolchain() -> str | None:
    try:
        from scripts.automation.githooks_test_support import (
            resolve_preinstalled_rustup_toolchain,
        )
    except ModuleNotFoundError:
        try:
            from githooks_test_support import resolve_preinstalled_rustup_toolchain
        except ModuleNotFoundError:
            return None
    return resolve_preinstalled_rustup_toolchain()


def _precompute_cargo_metadata(repo_root: Path) -> Path | None:
    if not (repo_root / "Cargo.toml").is_file():
        return None
    real_cargo = shutil.which("cargo")
    if not real_cargo:
        return None
    env = os.environ.copy()
    if not env.get("RUSTUP_TOOLCHAIN"):
        preinstalled_tc = _resolve_preinstalled_rustup_toolchain()
        if preinstalled_tc:
            env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
    base_cmd = [
        real_cargo,
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--all-features",
    ]
    try:
        proc = subprocess.run(
            [*base_cmd, "--offline"],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            proc = subprocess.run(
                base_cmd,
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
    except OSError:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="ord-automation-cargo-metadata-",
            suffix=".json",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(proc.stdout)
    except OSError:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return None
    return temp_path


def main(argv: list[str] | None = None) -> int:
    default_start = AUTOMATION_DIR
    default_jobs = max(1, min(os.cpu_count() or 1, 8))

    parser = argparse.ArgumentParser(
        description="Run automation unittest suite in parallel using Python stdlib."
    )
    parser.add_argument(
        "-s",
        "--start-directory",
        type=Path,
        default=default_start,
        help=f"Directory to start discovery (default: {default_start}).",
    )
    parser.add_argument(
        "-p",
        "--pattern",
        default="test_*.py",
        help="Pattern to match test files (default: test_*.py).",
    )
    scope_group = parser.add_mutually_exclusive_group()
    scope_group.add_argument(
        "--paths-stdin",
        action="store_true",
        help=(
            "Read newline-delimited repo-relative paths from stdin and run only "
            "owning automation test modules (fails open on unknown/empty input)."
        ),
    )
    scope_group.add_argument(
        "--modules",
        default=None,
        help=(
            "Comma-separated automation test module names to run, or 'all' for "
            "the full discovered suite (fails open on unknown/empty input)."
        ),
    )
    parser.add_argument(
        "--print-modules",
        action="store_true",
        help=(
            "Print selected module names (comma-separated, or 'all') to stdout "
            "and exit without running tests."
        ),
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=default_jobs,
        help=f"Number of parallel worker processes (default: {default_jobs}).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print each executed test ID.",
    )
    parser.add_argument(
        "--start-method",
        choices=("fork", "spawn", "forkserver"),
        default=None,
        help="Optional multiprocessing start method override.",
    )
    args = parser.parse_args(argv)

    start_dir = args.start_directory.resolve()
    start_dir_str = str(start_dir)
    repo_root = AUTOMATION_DIR.parents[1]
    use_repo_top_level = (
        start_dir == AUTOMATION_DIR.resolve()
        and (repo_root / "scripts" / "__init__.py").is_file()
    )
    top_level_dir = str(repo_root) if use_repo_top_level else None

    # Prevent temporary test Git repositories from spawning detached
    # fsmonitor--daemon background processes when a developer enables
    # core.fsmonitor globally (e.g. on Windows).
    if "GIT_CONFIG_COUNT" not in os.environ:
        os.environ["GIT_CONFIG_COUNT"] = "1"
        os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
        os.environ["GIT_CONFIG_VALUE_0"] = "false"

    workers = max(1, args.jobs)
    t0 = time.monotonic()

    loader = unittest.TestLoader()
    total_run = 0
    passed: list[str] = []
    failures: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    expected_failures: list[tuple[str, str]] = []
    unexpected_successes: list[str] = []

    if args.print_modules:
        discovered_modules = discover_test_modules(start_dir)
        if args.paths_stdin:
            try:
                raw_stdin = sys.stdin.read()
            except OSError:
                selected_modules = discovered_modules
            else:
                selected_modules = select_modules_for_paths(
                    raw_stdin.splitlines(), discovered_modules
                )
        elif args.modules is not None:
            selected_modules = parse_modules_arg(args.modules, discovered_modules)
        else:
            selected_modules = discovered_modules
        print(format_selected_modules(selected_modules, discovered_modules))
        return 0

    if args.paths_stdin or args.modules is not None:
        discovered_modules = discover_test_modules(start_dir)
        if args.paths_stdin:
            try:
                raw_stdin = sys.stdin.read()
            except OSError:
                selected_modules = discovered_modules
            else:
                selected_modules = select_modules_for_paths(
                    raw_stdin.splitlines(), discovered_modules
                )
        else:
            selected_modules = parse_modules_arg(args.modules or "", discovered_modules)
        discovered = unittest.TestSuite()
        for mod_name in selected_modules:
            try:
                if top_level_dir is not None:
                    discovered.addTest(
                        loader.discover(
                            start_dir=start_dir_str,
                            pattern=f"{mod_name}.py",
                            top_level_dir=top_level_dir,
                        )
                    )
                else:
                    discovered.addTest(loader.loadTestsFromName(mod_name))
            except BaseException:
                total_run += 1
                errors.append((mod_name, traceback.format_exc()))
    else:
        discovered = loader.discover(
            start_dir=start_dir_str,
            pattern=args.pattern,
            top_level_dir=top_level_dir,
        )

    test_ids: list[str] = []
    discovery_failures: list[unittest.TestCase] = []
    for case in _iter_test_cases(discovered):
        if _is_failed_discovery_test(case):
            discovery_failures.append(case)
        else:
            test_ids.append(case.id())

    if discovery_failures:
        res = _BatchResult()
        unittest.TestSuite(discovery_failures).run(res)
        payload = res.to_payload()
        total_run += payload["tests_run"]
        errors.extend(payload["errors"])
        failures.extend(payload["failures"])

    batches = _build_batches(test_ids, workers)
    effective_workers = min(workers, len(batches)) if batches else 1

    shared_metadata_path: Path | None = None
    previous_metadata_env = os.environ.get(CARGO_METADATA_ENV_VAR)
    has_existing_metadata = bool(
        previous_metadata_env and _is_readable_nonempty_file(Path(previous_metadata_env))
    )
    if batches and not has_existing_metadata and _needs_cargo_metadata(batches):
        shared_metadata_path = _precompute_cargo_metadata(repo_root)
        if shared_metadata_path is not None:
            os.environ[CARGO_METADATA_ENV_VAR] = str(shared_metadata_path)

    previous_parallel_runner_env = os.environ.get(PARALLEL_RUNNER_ENV_VAR)
    set_parallel_runner_env = effective_workers > 1
    if set_parallel_runner_env:
        os.environ[PARALLEL_RUNNER_ENV_VAR] = "1"

    try:
        if effective_workers <= 1:
            for batch in batches:
                payload = _run_batch(start_dir_str, batch)
                total_run += payload["tests_run"]
                passed.extend(payload["passed"])
                failures.extend(payload["failures"])
                errors.extend(payload["errors"])
                skipped.extend(payload["skipped"])
                expected_failures.extend(payload["expected_failures"])
                unexpected_successes.extend(payload["unexpected_successes"])
        else:
            mp_ctx = (
                multiprocessing.get_context(args.start_method)
                if args.start_method is not None
                else multiprocessing.get_context()
            )
            with concurrent.futures.ProcessPoolExecutor(
                max_workers=effective_workers,
                mp_context=mp_ctx,
            ) as executor:
                futures = [
                    executor.submit(_run_batch, start_dir_str, batch) for batch in batches
                ]
                for future in concurrent.futures.as_completed(futures):
                    payload = future.result()
                    total_run += payload["tests_run"]
                    passed.extend(payload["passed"])
                    failures.extend(payload["failures"])
                    errors.extend(payload["errors"])
                    skipped.extend(payload["skipped"])
                    expected_failures.extend(payload["expected_failures"])
                    unexpected_successes.extend(payload["unexpected_successes"])
    finally:
        if set_parallel_runner_env:
            if previous_parallel_runner_env is None:
                os.environ.pop(PARALLEL_RUNNER_ENV_VAR, None)
            else:
                os.environ[PARALLEL_RUNNER_ENV_VAR] = previous_parallel_runner_env
        if shared_metadata_path is not None:
            if previous_metadata_env is None:
                os.environ.pop(CARGO_METADATA_ENV_VAR, None)
            else:
                os.environ[CARGO_METADATA_ENV_VAR] = previous_metadata_env
            try:
                shared_metadata_path.unlink(missing_ok=True)
            except OSError:
                pass

    elapsed = time.monotonic() - t0

    failures.sort(key=lambda item: item[0])
    errors.sort(key=lambda item: item[0])
    skipped.sort(key=lambda item: item[0])
    expected_failures.sort(key=lambda item: item[0])
    unexpected_successes.sort()

    out = sys.stderr
    if args.verbose:
        for test_id in sorted(passed):
            out.write(f"{test_id} ... ok\n")
        for test_id, reason in skipped:
            out.write(f"{test_id} ... skipped {reason!r}\n")
        for test_id, _ in failures:
            out.write(f"{test_id} ... FAIL\n")
        for test_id, _ in errors:
            out.write(f"{test_id} ... ERROR\n")
        for test_id in unexpected_successes:
            out.write(f"{test_id} ... unexpected success\n")
    else:
        dots = (
            "." * len(passed)
            + "s" * len(skipped)
            + "x" * len(expected_failures)
            + "u" * len(unexpected_successes)
            + "F" * len(failures)
            + "E" * len(errors)
        )
        out.write(dots + "\n")

    for label, tb in errors:
        out.write("=" * 70 + "\n")
        out.write(f"ERROR: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label, tb in failures:
        out.write("=" * 70 + "\n")
        out.write(f"FAIL: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label in unexpected_successes:
        out.write("=" * 70 + "\n")
        out.write(f"UNEXPECTED SUCCESS: {label}\n")

    out.write("-" * 70 + "\n")
    out.write(
        f"Ran {total_run} {'test' if total_run == 1 else 'tests'} in {elapsed:.3f}s "
        f"({effective_workers} {'worker' if effective_workers == 1 else 'workers'})\n\n"
    )

    was_successful = (
        len(failures) == 0
        and len(errors) == 0
        and len(unexpected_successes) == 0
        and total_run > 0
    )

    infos: list[str] = []
    if failures:
        infos.append(f"failures={len(failures)}")
    if errors:
        infos.append(f"errors={len(errors)}")
    if skipped:
        infos.append(f"skipped={len(skipped)}")
    if expected_failures:
        infos.append(f"expected failures={len(expected_failures)}")
    if unexpected_successes:
        infos.append(f"unexpected successes={len(unexpected_successes)}")
    suffix = f" ({', '.join(infos)})" if infos else ""

    if was_successful:
        out.write(f"OK{suffix}\n")
        return 0
    if total_run == 0 and not infos:
        out.write("FAILED (no tests discovered)\n")
        return 1
    out.write(f"FAILED{suffix}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
