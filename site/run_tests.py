#!/usr/bin/env python3
"""Zero-dependency stdlib parallel unittest runner for site/test_*.py.

Discovers unittest cases under site/ and executes isolated temp-directory and
read-only tests in parallel across worker processes using
concurrent.futures.ProcessPoolExecutor. Tests that build into or read from the
live site/dist/ directory are run sequentially in one isolated batch to avoid
rmSync/write races in site/build.mjs.

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 site/run_tests.py [-j N] [-s DIR] [-p PATTERN] [-v]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import multiprocessing
import os
import site as py_site
import sys
import time
import unittest
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent

# Tests that invoke `node site/build.mjs` against live `site/` or read `site/dist/`
# must execute in one sequential batch so parallel workers never race on `site/dist/`.
ISOLATED_LIVE_BUILD_PREFIXES: tuple[str, ...] = (
    "test_live_parity.LiveParityTests.",
    "test_live_parity_worker.LiveParityRealWorkerTests.",
)
ISOLATED_LIVE_BUILD_SUFFIXES: tuple[str, ...] = (
    ".test_repo_site_passes_full_audit",
    ".test_external_link_check_passes_on_200_and_fails_on_404",
    ".test_rejects_worker_bundle_exceeding_size_budget",
    ".test_worker_bundle_passes_default_budget_and_deduplicates_assets",
    ".test_metadata_and_social_passes_on_repo",
    ".test_skip_build_omits_cli_contract_and_in_process_import_avoids_subprocess",
    ".test_rendered_external_links_reports_non_2xx_and_passes_on_200",
    ".test_main_json_flag_emits_valid_json_report",
)

_MAX_BATCH_CHUNK = 4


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


def _iter_test_cases(suite: unittest.TestSuite | unittest.TestCase) -> Iterator[unittest.TestCase]:
    if isinstance(suite, unittest.TestSuite):
        for item in suite:
            yield from _iter_test_cases(item)
    else:
        yield suite


def _is_failed_discovery_test(case: unittest.TestCase) -> bool:
    return case.__class__.__name__ == "_FailedTest"


def _is_isolated_live_build_test(test_id: str) -> bool:
    return test_id.startswith(ISOLATED_LIVE_BUILD_PREFIXES) or test_id.endswith(
        ISOLATED_LIVE_BUILD_SUFFIXES
    )


def _build_batches(test_ids: list[str], workers: int) -> list[list[str]]:
    ordered = sorted(test_ids)
    if not ordered:
        return []
    if workers <= 1 or len(ordered) <= 1:
        return [ordered]
    chunk_size = max(1, min(_MAX_BATCH_CHUNK, (len(ordered) + workers * 2 - 1) // (workers * 2)))
    return [ordered[idx : idx + chunk_size] for idx in range(0, len(ordered), chunk_size)]


def _ensure_import_dir(start_dir: str) -> None:
    resolved = str(Path(start_dir).resolve())
    if resolved not in sys.path:
        py_site.addsitedir(resolved)
    repo_root = str(REPO_ROOT.resolve())
    if repo_root not in sys.path:
        py_site.addsitedir(repo_root)


def _run_batch(start_dir: str, test_ids: list[str]) -> dict[str, Any]:
    _ensure_import_dir(start_dir)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(test_ids)
    result = _BatchResult()
    suite.run(result)
    return result.to_payload()


def _run_batches(
    start_dir: str,
    batches: list[list[str]],
    isolated_test_ids: list[str],
    workers: int,
    start_method: str | None,
) -> Iterator[dict[str, Any]]:
    scheduled: list[list[str]] = []
    if isolated_test_ids:
        scheduled.append(isolated_test_ids)
    scheduled.extend(batches)
    if workers <= 1 or len(scheduled) <= 1:
        yield from (_run_batch(start_dir, batch) for batch in scheduled)
        return
    with concurrent.futures.ProcessPoolExecutor(
        max_workers=workers,
        mp_context=multiprocessing.get_context(start_method),
    ) as executor:
        futures = [executor.submit(_run_batch, start_dir, batch) for batch in scheduled]
        yield from (future.result() for future in concurrent.futures.as_completed(futures))


def main(argv: list[str] | None = None) -> int:
    default_jobs = max(1, min(os.cpu_count() or 1, 4))

    parser = argparse.ArgumentParser(
        description="Run site/ unittest suite in parallel using Python stdlib."
    )
    parser.add_argument(
        "-s",
        "--start-directory",
        type=Path,
        default=SITE_DIR,
        help=f"Directory to start discovery (default: {SITE_DIR}).",
    )
    parser.add_argument(
        "-p",
        "--pattern",
        default="test_*.py",
        help="Pattern to match test files (default: test_*.py).",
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

    start_dir_str = str(args.start_directory.resolve())
    _ensure_import_dir(start_dir_str)
    workers = max(1, args.jobs)
    t0 = time.monotonic()

    loader = unittest.TestLoader()
    discovered = loader.discover(start_dir=start_dir_str, pattern=args.pattern)

    total_run = 0
    passed: list[str] = []
    failures: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    expected_failures: list[tuple[str, str]] = []
    unexpected_successes: list[str] = []

    test_ids: list[str] = []
    isolated_test_ids: list[str] = []
    discovery_failures: list[unittest.TestCase] = []
    for case in _iter_test_cases(discovered):
        if _is_failed_discovery_test(case):
            discovery_failures.append(case)
        else:
            test_id = case.id()
            if _is_isolated_live_build_test(test_id):
                isolated_test_ids.append(test_id)
            else:
                test_ids.append(test_id)

    if discovery_failures:
        res = _BatchResult()
        unittest.TestSuite(discovery_failures).run(res)
        payload = res.to_payload()
        total_run += payload["tests_run"]
        errors.extend(payload["errors"])
        failures.extend(payload["failures"])

    batches = _build_batches(test_ids, workers)
    effective_workers = min(workers, len(batches)) if batches else 1

    for payload in _run_batches(
        start_dir_str,
        batches,
        sorted(isolated_test_ids),
        effective_workers,
        args.start_method,
    ):
        total_run += payload["tests_run"]
        passed.extend(payload["passed"])
        failures.extend(payload["failures"])
        errors.extend(payload["errors"])
        skipped.extend(payload["skipped"])
        expected_failures.extend(payload["expected_failures"])
        unexpected_successes.extend(payload["unexpected_successes"])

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
