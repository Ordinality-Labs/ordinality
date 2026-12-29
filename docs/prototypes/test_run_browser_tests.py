"""Unit tests for the parallel Playwright prototype browser test runner."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

try:
    from docs.prototypes import run_browser_tests
except ModuleNotFoundError:
    import run_browser_tests  # type: ignore[import-not-found,no-redef]


def _write_suite(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    return path


class RunBrowserTestsTest(unittest.TestCase):
    def test_default_jobs_is_bounded_by_four(self) -> None:
        with mock.patch.object(os, "cpu_count", return_value=16):
            self.assertEqual(run_browser_tests.default_jobs(), 4)
        with mock.patch.object(os, "cpu_count", return_value=2):
            self.assertEqual(run_browser_tests.default_jobs(), 2)
        with mock.patch.object(os, "cpu_count", return_value=None):
            self.assertEqual(run_browser_tests.default_jobs(), 1)

    def test_jobs_flag_rejects_non_positive_values(self) -> None:
        for bad_value in ("0", "-2", "abc"):
            with self.subTest(jobs=bad_value):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                    run_browser_tests.main(["--jobs", bad_value])
                self.assertEqual(ctx.exception.code, 2)

    def test_serial_execution_with_jobs_1_and_pythonpath_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            order_file = tmp_dir / "order.txt"
            suites = [
                _write_suite(
                    tmp_dir,
                    f"test_serial_{idx}.py",
                    (
                        "import os, pathlib, sys\n"
                        f"assert str({str(run_browser_tests.REPO_ROOT)!r}) in os.environ['PYTHONPATH'].split(os.pathsep)\n"
                        f"with pathlib.Path({str(order_file)!r}).open('a', encoding='utf-8') as f:\n"
                        f"    f.write('{idx}\\n')\n"
                        f"print('serial-out-{idx}')\n"
                    ),
                )
                for idx in range(3)
            ]

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run_browser_tests.run_suites(suites, jobs=1)

            self.assertEqual(rc, 0, stderr.getvalue())
            self.assertEqual(order_file.read_text(encoding="utf-8").splitlines(), ["0", "1", "2"])
            out = stdout.getvalue()
            self.assertIn("(jobs=1)", out)
            self.assertIn("3/3 passed, 0 failed", out)

    def test_parallel_execution_runs_suites_concurrently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            suites = [
                _write_suite(
                    tmp_dir,
                    f"test_parallel_{idx}.py",
                    "import time\ntime.sleep(0.35)\nprint('done')\n",
                )
                for idx in range(4)
            ]

            stdout = io.StringIO()
            stderr = io.StringIO()
            start = time.monotonic()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run_browser_tests.run_suites(suites, jobs=4)
            elapsed = time.monotonic() - start

            self.assertEqual(rc, 0, stderr.getvalue())
            # 4 suites * 0.35s = 1.4s serially; parallel with 4 workers should complete well under 1.2s.
            self.assertLess(elapsed, 1.2, f"expected parallel speedup, took {elapsed:.2f}s")
            self.assertIn("(jobs=4)", stdout.getvalue())
            self.assertIn("4/4 passed, 0 failed", stdout.getvalue())

    def test_parallel_output_blocks_do_not_interleave(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            suites = [
                _write_suite(
                    tmp_dir,
                    f"test_atomic_{idx}.py",
                    (
                        "import time\n"
                        f"for line in range(12):\n"
                        f"    print(f'SUITE_{idx}_LINE_{{line}}', flush=True)\n"
                        f"    time.sleep(0.01)\n"
                    ),
                )
                for idx in range(4)
            ]

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run_browser_tests.run_suites(suites, jobs=4)

            self.assertEqual(rc, 0, stderr.getvalue())
            lines = stdout.getvalue().splitlines()
            for idx in range(4):
                expected_block = [f"SUITE_{idx}_LINE_{line}" for line in range(12)]
                first_pos = lines.index(expected_block[0])
                self.assertEqual(
                    lines[first_pos : first_pos + 12],
                    expected_block,
                    f"suite {idx} output was interleaved:\n{stdout.getvalue()}",
                )

    def test_fail_fast_cancels_queued_suites(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ran_file = tmp_dir / "ran.txt"
            suites = [
                _write_suite(
                    tmp_dir,
                    "test_00_fail.py",
                    (
                        "import pathlib, sys\n"
                        f"with pathlib.Path({str(ran_file)!r}).open('a', encoding='utf-8') as f:\n"
                        "    f.write('fail\\n')\n"
                        "print('boom', file=sys.stderr)\n"
                        "raise SystemExit(2)\n"
                    ),
                ),
                _write_suite(
                    tmp_dir,
                    "test_01_should_not_run.py",
                    (
                        "import pathlib\n"
                        f"with pathlib.Path({str(ran_file)!r}).open('a', encoding='utf-8') as f:\n"
                        "    f.write('second\\n')\n"
                    ),
                ),
                _write_suite(
                    tmp_dir,
                    "test_02_should_not_run.py",
                    (
                        "import pathlib\n"
                        f"with pathlib.Path({str(ran_file)!r}).open('a', encoding='utf-8') as f:\n"
                        "    f.write('third\\n')\n"
                    ),
                ),
            ]

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run_browser_tests.run_suites(suites, fail_fast=True, jobs=1)

            self.assertEqual(rc, 1)
            self.assertEqual(ran_file.read_text(encoding="utf-8").splitlines(), ["fail"])
            self.assertIn("FAIL ", stdout.getvalue())
            self.assertIn("0/3 passed, 1 failed", stdout.getvalue())
            self.assertIn("FAILED: ", stderr.getvalue())
            self.assertIn("exit 2", stderr.getvalue())

    def test_failure_summary_reports_all_failures_without_fail_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            suites = [
                _write_suite(tmp_dir, "test_a_pass.py", "print('ok')\n"),
                _write_suite(tmp_dir, "test_b_fail.py", "raise SystemExit(3)\n"),
                _write_suite(tmp_dir, "test_c_fail.py", "raise SystemExit(5)\n"),
            ]

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run_browser_tests.run_suites(suites, fail_fast=False, jobs=2)

            self.assertEqual(rc, 1)
            self.assertIn("1/3 passed, 2 failed", stdout.getvalue())
            err = stderr.getvalue()
            self.assertIn("test_b_fail.py (exit 3,", err)
            self.assertIn("test_c_fail.py (exit 5,", err)

    def test_this_unit_test_file_is_not_discovered_as_playwright_suite(self) -> None:
        discovered = [p.name for p in run_browser_tests.discover_playwright_suites()]
        self.assertNotIn("test_run_browser_tests.py", discovered)


if __name__ == "__main__":
    unittest.main()
