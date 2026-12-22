#!/usr/bin/env python3
"""Zero-dependency stdlib parallel unittest runner for scripts/automation.

Discovers unittest cases and executes balanced batches across worker processes
using concurrent.futures.ProcessPoolExecutor. Only plain picklable values
(strings, lists, dicts) cross process boundaries so both POSIX `fork` and
cross-platform `spawn` start methods work identically.

Usage:
    python3 scripts/automation/run_tests.py [-j N] [-s DIR] [-p PATTERN] [-v]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import math
import multiprocessing
import os
import sys
import time
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Any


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
    if start_dir not in sys.path:
        sys.path.insert(0, start_dir)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(test_ids)
    result = _BatchResult()
    suite.run(result)
    return result.to_payload()


def _batch_priority(batch: list[str]) -> tuple[int, int, str]:
    first = batch[0]
    lower = first.lower()
    if "cargo" in lower:
        return (0, -len(batch), first)
    if "test_githooks" in lower:
        return (1, -len(batch), first)
    if "test_ci_scope" in lower:
        return (2, -len(batch), first)
    return (3, -len(batch), first)


def _build_batches(test_ids: list[str], workers: int) -> list[list[str]]:
    by_class: dict[str, list[str]] = defaultdict(list)
    singleton_batches: list[list[str]] = []

    for test_id in sorted(test_ids):
        if "cargo" in test_id.lower():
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
        max_chunk = 2 if "test_githooks" in class_key else 4
        chunk_size = max(1, min(max_chunk, math.ceil(len(ids) / workers)))
        for idx in range(0, len(ids), chunk_size):
            batches.append(ids[idx : idx + chunk_size])

    batches.sort(key=_batch_priority)
    return batches


def main(argv: list[str] | None = None) -> int:
    default_start = Path(__file__).resolve().parent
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
    if start_dir_str not in sys.path:
        sys.path.insert(0, start_dir_str)

    workers = max(1, args.jobs)
    t0 = time.monotonic()

    loader = unittest.TestLoader()
    discovered = loader.discover(start_dir=start_dir_str, pattern=args.pattern)

    test_ids: list[str] = []
    discovery_failures: list[unittest.TestCase] = []
    for case in _iter_test_cases(discovered):
        if _is_failed_discovery_test(case):
            discovery_failures.append(case)
        else:
            test_ids.append(case.id())

    total_run = 0
    passed: list[str] = []
    failures: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    expected_failures: list[tuple[str, str]] = []
    unexpected_successes: list[str] = []

    if discovery_failures:
        res = _BatchResult()
        unittest.TestSuite(discovery_failures).run(res)
        payload = res.to_payload()
        total_run += payload["tests_run"]
        errors.extend(payload["errors"])
        failures.extend(payload["failures"])

    batches = _build_batches(test_ids, workers)
    effective_workers = min(workers, len(batches)) if batches else 1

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
