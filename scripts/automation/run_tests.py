#!/usr/bin/env python3
"""Parallel, path-aware test runner for scripts/automation/test_*.py.

Uses only the Python standard library so local Git hooks and CI workflows
require no third-party dependencies.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import os
import sys
import time
import traceback
import unittest
from pathlib import Path
from typing import Iterable, Sequence

AUTOMATION_DIR = Path(__file__).resolve().parent

EXACT_PATH_MODULES: dict[str, tuple[str, ...]] = {
    ".mergify.yml": ("test_required_checks",),
    ".github/workflows/gitleaks.yml": (
        "test_required_checks",
        "test_workflow_concurrency",
    ),
    ".github/workflows/privacy-guard.yml": (
        "test_required_checks",
        "test_workflow_concurrency",
    ),
    ".github/workflows/ruleset-drift.yml": ("test_required_checks",),
    ".github/workflows/repro.yml": ("test_workflow_concurrency",),
    ".github/workflows/bencher.yml": ("test_workflow_concurrency",),
    "scripts/automation/ruleset_sync.py": ("test_required_checks",),
    ".github/workflows/codeql.yml": ("test_ci_scope",),
    ".github/codeql/codeql-config.yml": ("test_ci_scope",),
    ".github/workflows/check.yml": (
        "test_ci_scope",
        "test_required_checks",
        "test_workflow_concurrency",
    ),
    "scripts/ci-scope.sh": ("test_ci_scope", "test_githooks"),
    "scripts/ci-scope-graph.py": ("test_ci_scope",),
    "scripts/cargo-env.sh": ("test_githooks",),
    "scripts/check-action-pins.py": ("test_githooks",),
    "scripts/privacy-guard.py": ("test_privacy_guard", "test_githooks"),
    "scripts/prune-target-cache.py": ("test_prune_target_cache",),
    "scripts/prune-gha-target-caches.py": ("test_prune_gha_target_caches",),
    "scripts/restore-git-mtime.py": ("test_restore_git_mtime",),
    "scripts/diff-pe-summary.py": ("test_diff_pe_summary",),
    "scripts/automation/pr_brief.py": ("test_preflight",),
    "scripts/automation/review_check.py": ("test_preflight",),
    "scripts/automation/repair_worker.py": ("test_repair_worker",),
    "scripts/automation/installed_tool.py": ("test_repair_worker",),
    "scripts/automation/resolve_registry.py": ("test_resolve_registry",),
}

PREFIX_PATH_MODULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".githooks/", ("test_githooks",)),
    ("scripts/ci-runner/", ("test_ci_runner",)),
)


def normalize_repo_path(raw: str) -> str:
    path = raw.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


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

        if mapped is None and path.startswith("scripts/automation/"):
            rel = path[len("scripts/automation/") :]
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

    if not saw_path or not selected:
        return all_modules
    return sorted(selected)


def _run_module(module_name: str, automation_dir_str: str) -> dict[str, object]:
    if automation_dir_str not in sys.path:
        sys.path.insert(0, automation_dir_str)

    stream = io.StringIO()
    start = time.monotonic()
    try:
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromName(module_name)
        runner = unittest.TextTestRunner(stream=stream, verbosity=1)
        result = runner.run(suite)
        elapsed = time.monotonic() - start
        return {
            "module": module_name,
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "skipped": len(result.skipped),
            "expected_failures": len(result.expectedFailures),
            "unexpected_successes": len(result.unexpectedSuccesses),
            "was_successful": result.wasSuccessful(),
            "elapsed_s": elapsed,
            "output": stream.getvalue(),
        }
    except BaseException:
        elapsed = time.monotonic() - start
        tb = traceback.format_exc()
        output = stream.getvalue()
        if output and not output.endswith("\n"):
            output += "\n"
        output += tb
        return {
            "module": module_name,
            "tests_run": 0,
            "failures": 0,
            "errors": 1,
            "skipped": 0,
            "expected_failures": 0,
            "unexpected_successes": 0,
            "was_successful": False,
            "elapsed_s": elapsed,
            "output": output,
        }


def run_modules(
    modules: Sequence[str],
    automation_dir: Path = AUTOMATION_DIR,
    max_workers: int | None = None,
) -> list[dict[str, object]]:
    ordered = list(modules)
    if not ordered:
        return []

    automation_dir_str = str(automation_dir)
    if max_workers is None:
        worker_count = max(1, min(len(ordered), os.cpu_count() or 1))
    else:
        worker_count = max(1, min(len(ordered), max_workers))

    if len(ordered) == 1 or worker_count == 1:
        return [_run_module(mod, automation_dir_str) for mod in ordered]

    results_by_module: dict[str, dict[str, object]] = {}
    with concurrent.futures.ProcessPoolExecutor(max_workers=worker_count) as executor:
        future_to_module = {
            executor.submit(_run_module, mod, automation_dir_str): mod
            for mod in ordered
        }
        for future in concurrent.futures.as_completed(future_to_module):
            mod = future_to_module[future]
            try:
                results_by_module[mod] = future.result()
            except BaseException:
                results_by_module[mod] = {
                    "module": mod,
                    "tests_run": 0,
                    "failures": 0,
                    "errors": 1,
                    "skipped": 0,
                    "expected_failures": 0,
                    "unexpected_successes": 0,
                    "was_successful": False,
                    "elapsed_s": 0.0,
                    "output": traceback.format_exc(),
                }

    return [results_by_module[mod] for mod in ordered]


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run scripts/automation Python unit tests concurrently."
    )
    parser.add_argument(
        "--paths-stdin",
        action="store_true",
        help=(
            "Read newline-delimited repo-relative paths from stdin and run only "
            "owning automation test modules (fails open on unknown/empty input)."
        ),
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=None,
        help="Maximum number of worker processes (defaults to CPU count).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print captured unittest output for passing modules too.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    discovered = discover_test_modules(AUTOMATION_DIR)
    if not discovered:
        print(
            f"No test_*.py modules found in {AUTOMATION_DIR}",
            file=sys.stderr,
        )
        return 1

    if args.paths_stdin:
        try:
            raw_stdin = sys.stdin.read()
        except OSError:
            modules = discovered
        else:
            modules = select_modules_for_paths(raw_stdin.splitlines(), discovered)
    else:
        modules = discovered

    wall_start = time.monotonic()
    results = run_modules(modules, automation_dir=AUTOMATION_DIR, max_workers=args.jobs)
    wall_elapsed = time.monotonic() - wall_start

    total_tests = 0
    all_ok = True
    for entry in results:
        mod = str(entry["module"])
        tests_run = int(entry["tests_run"])
        elapsed_s = float(entry["elapsed_s"])
        ok = bool(entry["was_successful"])
        total_tests += tests_run
        status = "PASS" if ok else "FAIL"
        print(f"{status} {mod} ({tests_run} tests in {elapsed_s:.2f}s)")
        if not ok:
            all_ok = False
            output = str(entry["output"])
            if output:
                print(output, file=sys.stderr, end="" if output.endswith("\n") else "\n")
        elif args.verbose:
            output = str(entry["output"])
            if output:
                print(output, end="" if output.endswith("\n") else "\n")

    summary_status = "OK" if all_ok else "FAILED"
    print(
        f"Ran {total_tests} tests across {len(results)} modules in {wall_elapsed:.2f}s ({summary_status})"
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
