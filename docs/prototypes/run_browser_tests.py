#!/usr/bin/env python3
"""Auto-discovering runner for Playwright prototype test suites under docs/prototypes/."""

from __future__ import annotations

import argparse
import ast
import os
from pathlib import Path
import subprocess
import sys
import time

PROTOTYPES_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPES_DIR.parents[1]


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


def run_suites(suites: list[Path], *, fail_fast: bool = False) -> int:
    """Execute each Playwright suite as a subprocess and report per-suite timings."""
    if not suites:
        print(
            f"ERROR: No Playwright suites found under {PROTOTYPES_DIR}",
            file=sys.stderr,
        )
        return 1

    print(f"Discovered {len(suites)} Playwright prototype suites:", flush=True)
    for suite in suites:
        print(f"  - {suite.relative_to(REPO_ROOT).as_posix()}", flush=True)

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

    for suite in suites:
        rel = suite.relative_to(REPO_ROOT).as_posix()
        print(f"\n=== Running {rel} ===", flush=True)
        suite_start = time.monotonic()
        proc = subprocess.run([sys.executable, str(suite)], cwd=REPO_ROOT, env=env)
        elapsed = time.monotonic() - suite_start
        if proc.returncode == 0:
            passed += 1
            print(f"PASS {rel} ({elapsed:.2f}s)", flush=True)
        else:
            failed.append((rel, proc.returncode, elapsed))
            print(f"FAIL {rel} (exit {proc.returncode}, {elapsed:.2f}s)", flush=True)
            if fail_fast:
                break

    total_elapsed = time.monotonic() - total_start
    print(
        f"\nPlaywright prototype suites summary: {passed}/{len(suites)} passed, "
        f"{len(failed)} failed in {total_elapsed:.2f}s",
        flush=True,
    )
    if failed:
        for rel, rc, elapsed in failed:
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
            print(suite.relative_to(REPO_ROOT).as_posix())
        return 0

    return run_suites(suites, fail_fast=args.fail_fast)


if __name__ == "__main__":
    raise SystemExit(main())
