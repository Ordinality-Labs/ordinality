#!/usr/bin/env python3
"""Auto-discovering runner for Playwright prototype test suites under docs/prototypes/."""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

PROTOTYPES_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPES_DIR.parents[1]


def default_jobs() -> int:
    """Return bounded default worker count for parallel Playwright suite execution."""
    return min(4, os.cpu_count() or 1)


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return parsed


def _suite_label(suite: Path) -> str:
    try:
        return suite.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return suite.as_posix()


@dataclass(frozen=True)
class SuiteResult:
    rel: str
    returncode: int
    elapsed: float
    stdout: str
    stderr: str


def imports_playwright(path: Path) -> bool:
    """Return True if the Python file at `path` imports `playwright`."""
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError):
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "playwright" or alias.name.startswith("playwright."):
                    return True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "playwright" or module.startswith("playwright."):
                return True
    return False


def discover_playwright_suites(prototypes_dir: Path = PROTOTYPES_DIR) -> list[Path]:
    """Return sorted `test_*.py` files in `prototypes_dir` that import `playwright`."""
    return [
        path
        for path in sorted(prototypes_dir.glob("test_*.py"))
        if path.is_file() and imports_playwright(path)
    ]


def _run_single_suite(
    suite: Path,
    env: dict[str, str],
    stop_event: threading.Event,
    *,
    fail_fast: bool = False,
) -> SuiteResult | None:
    if stop_event.is_set():
        return None
    rel = _suite_label(suite)
    suite_start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(suite)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - suite_start
    if proc.returncode != 0 and fail_fast:
        stop_event.set()
    return SuiteResult(
        rel=rel,
        returncode=proc.returncode,
        elapsed=elapsed,
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def _emit_suite_result(result: SuiteResult) -> None:
    header = f"\n=== Running {result.rel} ===\n"
    if result.stdout:
        out_text = result.stdout if result.stdout.endswith("\n") else f"{result.stdout}\n"
        sys.stdout.write(header + out_text)
    else:
        sys.stdout.write(header)
    sys.stdout.flush()

    if result.stderr:
        err_text = result.stderr if result.stderr.endswith("\n") else f"{result.stderr}\n"
        sys.stderr.write(err_text)
        sys.stderr.flush()

    if result.returncode == 0:
        sys.stdout.write(f"PASS {result.rel} ({result.elapsed:.2f}s)\n")
    else:
        sys.stdout.write(
            f"FAIL {result.rel} (exit {result.returncode}, {result.elapsed:.2f}s)\n"
        )
    sys.stdout.flush()


def run_suites(
    suites: list[Path],
    *,
    fail_fast: bool = False,
    jobs: int | None = None,
) -> int:
    """Execute each Playwright suite as a subprocess and report per-suite timings."""
    if not suites:
        print(
            f"ERROR: No Playwright suites found under {PROTOTYPES_DIR}",
            file=sys.stderr,
        )
        return 1

    requested_jobs = default_jobs() if jobs is None else max(1, jobs)
    effective_jobs = max(1, min(requested_jobs, len(suites)))

    print(
        f"Discovered {len(suites)} Playwright prototype suites "
        f"(jobs={effective_jobs}):",
        flush=True,
    )
    for suite in suites:
        print(f"  - {_suite_label(suite)}", flush=True)

    failed: list[tuple[str, int, float]] = []
    passed = 0
    total_start = time.monotonic()

    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH", "")
    repo_root_str = str(REPO_ROOT)
    env["PYTHONPATH"] = (
        f"{repo_root_str}{os.pathsep}{existing_pythonpath}"
        if existing_pythonpath
        else repo_root_str
    )

    stop_event = threading.Event()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=effective_jobs)
    futures: list[concurrent.futures.Future[SuiteResult | None]] = []
    try:
        futures = [
            executor.submit(_run_single_suite, suite, env, stop_event, fail_fast=fail_fast)
            for suite in suites
        ]
        for future in concurrent.futures.as_completed(futures):
            if future.cancelled():
                continue
            result = future.result()
            if result is None:
                continue
            _emit_suite_result(result)
            if result.returncode == 0:
                passed += 1
            else:
                failed.append((result.rel, result.returncode, result.elapsed))
                if fail_fast:
                    stop_event.set()
                    for pending in futures:
                        pending.cancel()
                    break
    finally:
        executor.shutdown(wait=True, cancel_futures=True)

    total_elapsed = time.monotonic() - total_start
    print(
        f"\nPlaywright prototype suites summary: {passed}/{len(suites)} passed, "
        f"{len(failed)} failed in {total_elapsed:.2f}s",
        flush=True,
    )
    if failed:
        for rel, rc, elapsed in sorted(failed, key=lambda item: item[0]):
            print(f"  FAILED: {rel} (exit {rc}, {elapsed:.2f}s)", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Auto-discover and run all Playwright prototype suites under docs/prototypes/."
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List discovered Playwright suites and exit without running them.",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop immediately after the first failing suite.",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=_positive_int,
        default=default_jobs(),
        help="Maximum number of Playwright suites to run concurrently (default: min(4, cpu_count)).",
    )
    args = parser.parse_args(argv)

    suites = discover_playwright_suites()
    if args.list:
        if not suites:
            print(
                f"ERROR: No Playwright suites found under {PROTOTYPES_DIR}",
                file=sys.stderr,
            )
            return 1
        for suite in suites:
            print(_suite_label(suite))
        return 0

    return run_suites(suites, fail_fast=args.fail_fast, jobs=args.jobs)


if __name__ == "__main__":
    raise SystemExit(main())
