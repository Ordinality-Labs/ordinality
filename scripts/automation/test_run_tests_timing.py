"""Verify that the automation runner isolates wall-clock checks."""

from __future__ import annotations

import concurrent.futures
import contextlib
import unittest
from unittest import mock

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests


class IsolatedTimingTest(unittest.TestCase):
    def test_wall_clock_tests_run_after_parallel_workers_exit(self) -> None:
        events: list[str] = []
        normal_ids = ["test_alpha.AlphaTest.test_one", "test_beta.BetaTest.test_two"]
        timing_id = (
            "test_stitch_loop_sync_hardening.StitchLoopSyncHardeningTest."
            "test_live_repo_compact_cli_median_latency_under_80ms"
        )
        timing_result = {"failures": [(timing_id, "budget exceeded")]}

        def run_batch(start_dir, test_ids):
            if test_ids == [timing_id]:
                self.assertEqual(events, ["pool exited"])
                return timing_result
            return {"passed": test_ids}

        @contextlib.contextmanager
        def executor(**kwargs):
            def submit(fn, *args):
                future = concurrent.futures.Future()
                future.set_result(fn(*args))
                return future

            yield mock.Mock(submit=submit)
            events.append("pool exited")

        with (
            mock.patch.object(run_tests.concurrent.futures, "ProcessPoolExecutor", executor),
            mock.patch.object(run_tests, "_run_batch", side_effect=run_batch),
        ):
            results = list(
                run_tests._run_batches(
                    ".", [[test_id] for test_id in normal_ids], [timing_id], 2, None
                )
            )
            self.assertEqual(list(run_tests._run_batches(".", [], [], 1, None)), [])

        self.assertEqual(sorted(result["passed"][0] for result in results[:-1]), normal_ids)
        self.assertEqual(results[-1], timing_result)
