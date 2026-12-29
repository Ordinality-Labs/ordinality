"""Unit tests for weighted LPT batch scheduling and worker template caching."""

from __future__ import annotations

import ast
import concurrent.futures
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import githooks_test_support, run_tests
except ModuleNotFoundError:
    import githooks_test_support
    import run_tests


class WeightedLptBatchingTest(unittest.TestCase):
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

    def test_build_batches_schedules_heavy_modules_and_singletons_first(self) -> None:
        test_ids = [
            "test_fast_alpha.FastAlphaTest.test_a",
            "test_fast_alpha.FastAlphaTest.test_b",
            "test_fast_alpha.FastAlphaTest.test_c",
            "test_fast_alpha.FastAlphaTest.test_d",
            "test_unknown_future_module.FutureTest.test_new",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_root_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_unreadable_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_empty_manifest",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_absent_manifest",
            "test_cli_docs_coverage.CliDocsCoverageTests.test_repo_passes_with_full_coverage",
            "test_cli_docs_coverage.CliDocsCoverageTests.test_a",
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_clean_workspace_passes",
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_a",
            "test_githooks_zero_diff.PrePushZeroDiffTest.test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open",
            "test_githooks_zero_diff.PrePushZeroDiffTest.test_a",
            "test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required",
            "test_gha_sccache_and_scoped_caches.GhaSccacheTest.test_a",
            "test_gha_sccache_and_scoped_caches.GhaSccacheTest.test_b",
            "test_ci_runner.CiRunnerTest.test_idle_container_stops_for_refresh_while_busy_container_finishes",
            "test_ci_runner.CiRunnerTest.test_a",
            "test_ci_runner.CiRunnerTest.test_b",
            "test_ci_runner.CiRunnerTest.test_c",
            "test_ci_runner.CiRunnerTest.test_d",
            "test_ci_scope.CiScopeTest.test_non_rust_paths_and_static_scripts_scope_and_allowlist",
            "test_ci_scope.CiScopeTest.test_a",
            "test_ci_scope.CiScopeTest.test_b",
            "test_ci_scope.CiScopeTest.test_c",
            "test_ci_scope.CiScopeTest.test_d",
            "test_githooks_pre_commit.PreCommitHooksTest.test_a",
            "test_githooks_pre_commit.PreCommitHooksTest.test_b",
            "test_githooks_pre_commit.PreCommitHooksTest.test_c",
            "test_githooks_pre_commit.PreCommitHooksTest.test_d",
            "test_githooks_worker.CheckShWorkerHooksTest.test_a",
            "test_githooks_worker.CheckShWorkerHooksTest.test_b",
            "test_naming_guard.NamingTest.test_a",
            "test_naming_guard.NamingTest.test_b",
            "test_naming_guard.NamingTest.test_c",
            "test_naming_guard.NamingTest.test_d",
            "test_check_static_workers.StaticWorkersTest.test_a",
            "test_check_static_workers.StaticWorkersTest.test_b",
            "test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker",
        ]

        batches = run_tests._build_batches(test_ids, workers=4)

        # Every discovered test ID is preserved exactly once.
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(len(flattened), len(test_ids))
        self.assertEqual(set(flattened), set(test_ids))

        # Slow methods and cargo tests are isolated as singletons at the front.
        expected_front_singletons = [
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_root_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_unreadable_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_empty_manifest"],
            ["test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_fail_closed_on_absent_manifest"],
            ["test_cli_docs_coverage.CliDocsCoverageTests.test_repo_passes_with_full_coverage"],
            ["test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_clean_workspace_passes"],
            ["test_githooks_zero_diff.PrePushZeroDiffTest.test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open"],
            ["test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required"],
            ["test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker"],
        ]
        self.assertEqual(batches[: len(expected_front_singletons)], expected_front_singletons)

        # Legacy fast-now methods are no longer treated as slow singletons.
        self.assertFalse(
            run_tests._is_singleton_test(
                "test_ci_runner.CiRunnerTest.test_idle_container_stops_for_refresh_while_busy_container_finishes"
            )
        )
        self.assertFalse(
            run_tests._is_singleton_test(
                "test_ci_scope.CiScopeTest.test_non_rust_paths_and_static_scripts_scope_and_allowlist"
            )
        )

        # Batches are ordered by (-weight, -len, first_id).
        priorities = [run_tests._batch_priority(batch) for batch in batches]
        self.assertEqual(priorities, sorted(priorities))

        # Every heavy module batch precedes fast and unknown modules.
        heavy_modules = set(run_tests._MODULE_TEST_WEIGHTS) | {
            "test_cargo_env_windows_linker",
        }
        fast_indices = [
            idx
            for idx, batch in enumerate(batches)
            if batch[0].split(".", 1)[0] not in heavy_modules
        ]
        heavy_indices = [
            idx
            for idx, batch in enumerate(batches)
            if batch[0].split(".", 1)[0] in heavy_modules
        ]
        self.assertTrue(fast_indices and heavy_indices)
        self.assertLess(max(heavy_indices), min(fast_indices))

    def test_unknown_module_uses_default_weight(self) -> None:
        tid = "test_brand_new_module.BrandNewTest.test_something"
        self.assertEqual(run_tests._test_weight(tid), run_tests._DEFAULT_TEST_WEIGHT)
        batches = run_tests._build_batches([tid], workers=4)
        self.assertEqual(batches, [[tid]])

    def test_githooks_uses_balanced_chunks_instead_of_two_test_microbatches(self) -> None:
        githooks_ids = [
            f"test_githooks_pre_commit.PreCommitHooksTest.test_case_{idx:02d}" for idx in range(44)
        ]
        batches = run_tests._build_batches(githooks_ids, workers=4)

        self.assertEqual(len(batches), 11)
        self.assertTrue(all(len(batch) == 4 for batch in batches))
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(flattened, sorted(githooks_ids))

    def test_slow_hook_and_worker_tests_run_as_high_priority_singletons(self) -> None:
        slow_ids = [
            "test_check_cli_mldsa_cfg.CheckCliMldsaCfgTest.test_rejects_mldsa_context_cfg_gates_in_all_cli_crates",
            "test_naming_guard.PrePushNamingGuardHookTest.test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required",
            "test_check_static_workers.CheckShCiStaticBehaviorTest.test_check_sh_active_units_capture_for_ci_build_static_and_lanes",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_handles_deleted_and_mixed_changed_files",
        ]
        regular_githooks = [
            f"test_githooks_worker.CheckShWorkerHooksTest.test_regular_{idx:02d}" for idx in range(8)
        ]
        batches = run_tests._build_batches(slow_ids + regular_githooks, workers=4)

        for tid in slow_ids:
            self.assertIn([tid], batches, f"{tid} must be scheduled as a singleton")

        slow_indices = [batches.index([tid]) for tid in slow_ids]
        regular_indices = [
            idx for idx, batch in enumerate(batches) if batch[0] in regular_githooks
        ]
        self.assertTrue(regular_indices)
        self.assertLess(max(slow_indices), min(regular_indices))

    def test_fast_modules_use_larger_chunks_to_reduce_batch_loading_overhead(self) -> None:
        fast_ids = [
            f"test_fast_suite.FastSuiteTest.test_case_{idx:02d}" for idx in range(36)
        ]
        batches = run_tests._build_batches(fast_ids, workers=4)

        self.assertEqual([len(batch) for batch in batches], [16, 16, 4])
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(flattened, sorted(fast_ids))

        small_fast_ids = [
            f"test_fast_small.FastSmallTest.test_case_{idx:02d}" for idx in range(12)
        ]
        small_batches = run_tests._build_batches(small_fast_ids, workers=8)
        self.assertEqual(small_batches, [sorted(small_fast_ids)])

    def test_single_worker_preserves_all_ids(self) -> None:
        test_ids = [
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_fast",
            "test_alpha.AlphaTest.test_1",
            "test_alpha.AlphaTest.test_2",
        ]
        batches = run_tests._build_batches(test_ids, workers=1)
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(set(flattened), set(test_ids))
        self.assertEqual(len(flattened), len(test_ids))

    def test_module_name_extracts_leaf_segment_for_prefixed_bare_and_short_ids(self) -> None:
        self.assertEqual(
            run_tests._module_name(
                "scripts.automation.test_githooks_pre_commit.PreCommitHooksTest.test_case_00"
            ),
            "test_githooks_pre_commit",
        )
        self.assertEqual(
            run_tests._module_name("a.b.c.test_ci_scope.CiScopeTest.test_case"),
            "test_ci_scope",
        )
        self.assertEqual(
            run_tests._module_name("test_githooks_pre_commit.PreCommitHooksTest.test_case_00"),
            "test_githooks_pre_commit",
        )
        self.assertEqual(
            run_tests._module_name("test_githooks_pre_commit.test_short"),
            "test_githooks_pre_commit",
        )
        self.assertEqual(
            run_tests._module_name("test_githooks_pre_commit"),
            "test_githooks_pre_commit",
        )

    def test_prefixed_and_bare_ids_produce_identical_weights_singletons_and_chunking(self) -> None:
        prefix = "scripts.automation."
        bare_ids = [
            *(
                f"test_githooks_pre_commit.PreCommitHooksTest.test_case_{idx:02d}"
                for idx in range(16)
            ),
            *(f"test_fast_suite.FastSuiteTest.test_case_{idx:02d}" for idx in range(16)),
            "test_ci_scope_treeless_fallback.CiScopeTreelessFallbackTest.test_treeless_git_fallback_on_300_file_compare_ceiling",
            "test_githooks_pre_commit.PreCommitHooksTest.test_pre_commit_falls_back_on_nested_dual_risky_config_or_invalid_manifests",
            "test_githooks_pre_commit.PreCommitHooksTest.test_pre_commit_fails_open_to_cargo_fmt_all_on_uncertain_scope_or_config",
            "test_githooks_pre_push.PrePushHooksTest.test_pre_push_targets_owning_automation_module_and_fails_open",
            "test_worker_overlap.WorkerOverlapBehaviorTests.test_check_sh_worker_overlaps_static_with_clippy_propagates_failures_and_skips_naming_guard",
            "test_githooks_pre_push.PrePushHooksTest.test_pre_push_advances_base_for_rebased_and_merged_docs_branch",
        ]
        prefixed_ids = [f"{prefix}{tid}" for tid in bare_ids]

        max_module_weight = max(run_tests._MODULE_TEST_WEIGHTS.values())
        for bare_tid, prefixed_tid in zip(bare_ids, prefixed_ids):
            self.assertEqual(
                run_tests._test_weight(prefixed_tid),
                run_tests._test_weight(bare_tid),
                f"weight mismatch for {prefixed_tid}",
            )
            self.assertEqual(
                run_tests._is_singleton_test(prefixed_tid),
                run_tests._is_singleton_test(bare_tid),
                f"singleton mismatch for {prefixed_tid}",
            )

        bare_batches = run_tests._build_batches(bare_ids, workers=4)
        prefixed_batches = run_tests._build_batches(prefixed_ids, workers=4)

        stripped_prefixed_batches = [
            [tid.removeprefix(prefix) for tid in batch] for batch in prefixed_batches
        ]
        self.assertEqual(stripped_prefixed_batches, bare_batches)

        # Heavy prefixed module tests are chunked into 4-test batches, not 16-test mega-batches.
        heavy_non_singleton_batches = [
            batch
            for batch in prefixed_batches
            if run_tests._module_name(batch[0]) == "test_githooks_pre_commit"
            and not run_tests._is_singleton_test(batch[0])
        ]
        self.assertEqual([len(batch) for batch in heavy_non_singleton_batches], [4, 4, 4, 4])

        # Fast prefixed module tests still use the 16-test chunk limit.
        fast_batches = [
            batch
            for batch in prefixed_batches
            if run_tests._module_name(batch[0]) == "test_fast_suite"
        ]
        self.assertEqual([len(batch) for batch in fast_batches], [16])

        # All 7 newly added slow methods are isolated as singletons with weights above module weights.
        for tid in prefixed_ids[32:]:
            self.assertTrue(run_tests._is_singleton_test(tid))
            self.assertGreater(run_tests._test_weight(tid), max_module_weight)
            self.assertIn([tid], prefixed_batches)

    def test_live_discovery_matches_module_test_weights(self) -> None:
        repo_root = AUTOMATION_DIR.parents[1]
        loader = unittest.TestLoader()
        suite = loader.discover(
            start_dir=str(AUTOMATION_DIR),
            pattern="test_*.py",
            top_level_dir=str(repo_root),
        )
        discovered_ids = [
            case.id()
            for case in run_tests._iter_test_cases(suite)
            if not run_tests._is_failed_discovery_test(case)
        ]
        self.assertGreater(len(discovered_ids), 0)
        matched_ids = [
            tid
            for tid in discovered_ids
            if run_tests._module_name(tid) in run_tests._MODULE_TEST_WEIGHTS
        ]
        self.assertGreater(len(matched_ids), 0)
        for tid in matched_ids:
            self.assertGreaterEqual(
                run_tests._test_weight(tid),
                run_tests._MODULE_TEST_WEIGHTS[run_tests._module_name(tid)],
            )

    def test_check_ps1_and_worker_mode_schedule_ahead_of_default_fast_modules(self) -> None:
        worker_tid = (
            "scripts.automation.test_check_ps1.CheckPs1ActiveUnitsTest."
            "test_worker_mode_scopes_static_firewall_clippy_and_fails_closed"
        )
        ps1_regular_ids = [
            f"scripts.automation.test_check_ps1.CheckPs1ActiveUnitsTest.test_ps1_{idx:02d}"
            for idx in range(8)
        ]
        fast_ids = [
            f"scripts.automation.test_fast_default.FastDefaultTest.test_fast_{idx:02d}"
            for idx in range(16)
        ]

        batches = run_tests._build_batches([worker_tid, *ps1_regular_ids, *fast_ids], workers=4)

        self.assertIn("test_check_ps1", run_tests._MODULE_TEST_WEIGHTS)
        self.assertIn(
            "test_worker_mode_scopes_static_firewall_clippy_and_fails_closed",
            run_tests._SLOW_METHOD_WEIGHTS,
        )
        self.assertTrue(run_tests._is_singleton_test(worker_tid))
        self.assertEqual(batches[0], [worker_tid])

        ps1_regular_batches = [
            (idx, batch)
            for idx, batch in enumerate(batches)
            if run_tests._module_name(batch[0]) == "test_check_ps1" and batch != [worker_tid]
        ]
        fast_batches = [
            (idx, batch)
            for idx, batch in enumerate(batches)
            if run_tests._module_name(batch[0]) == "test_fast_default"
        ]
        self.assertEqual([len(batch) for _, batch in ps1_regular_batches], [2, 2, 2, 2])
        self.assertEqual([len(batch) for _, batch in fast_batches], [16])
        self.assertLess(
            max(idx for idx, _ in ps1_regular_batches),
            min(idx for idx, _ in fast_batches),
        )

    def test_newly_weighted_heavy_modules_schedule_ahead_of_default_fast_modules(self) -> None:
        weighted_modules = (
            "test_agent_navigation_hygiene",
            "test_ci_scope_workflow_diff",
            "test_ci_scope_visual_tools",
        )
        for mod_name in weighted_modules:
            self.assertIn(mod_name, run_tests._MODULE_TEST_WEIGHTS)
            self.assertGreater(
                run_tests._MODULE_TEST_WEIGHTS[mod_name],
                run_tests._DEFAULT_TEST_WEIGHT,
            )

        heavy_ids = [
            f"scripts.automation.{mod_name}.Suite.test_case_{idx:02d}"
            for mod_name in weighted_modules
            for idx in range(16)
        ]
        fast_ids = [
            f"scripts.automation.test_fast_default.FastDefaultTest.test_fast_{idx:02d}"
            for idx in range(16)
        ]
        batches = run_tests._build_batches([*heavy_ids, *fast_ids], workers=4)
        heavy_indices = [
            idx
            for idx, batch in enumerate(batches)
            if run_tests._module_name(batch[0]) in weighted_modules
        ]
        fast_indices = [
            idx
            for idx, batch in enumerate(batches)
            if run_tests._module_name(batch[0]) == "test_fast_default"
        ]
        self.assertTrue(heavy_indices and fast_indices)
        self.assertLess(max(heavy_indices), min(fast_indices))

    def test_precompute_cargo_metadata_offline_first_fallback_and_failure_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            (fake_root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")

            # 1. Offline succeeds on first attempt with pinned preinstalled toolchain.
            offline_ok = subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"packages":[]}\n', stderr=""
            )
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value="stable-mock",
                ),
                mock.patch.object(run_tests.subprocess, "run", return_value=offline_ok) as run_mock,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("RUSTUP_TOOLCHAIN", None)
                meta_path = run_tests._precompute_cargo_metadata(fake_root)
                self.assertIsNotNone(meta_path)
                try:
                    self.assertTrue(meta_path.is_file())
                    self.assertEqual(meta_path.read_text(encoding="utf-8"), '{"packages":[]}\n')
                    self.assertEqual(run_mock.call_count, 1)
                    called_cmd = run_mock.call_args.args[0]
                    self.assertIn("--offline", called_cmd)
                    self.assertEqual(run_mock.call_args.kwargs["env"]["RUSTUP_TOOLCHAIN"], "stable-mock")
                finally:
                    meta_path.unlink(missing_ok=True)

            # 2. Offline fails -> falls back to online invocation without --offline.
            offline_fail = subprocess.CompletedProcess(args=[], returncode=101, stdout="", stderr="offline")
            online_ok = subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"packages":["online"]}\n', stderr=""
            )
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value="stable-mock",
                ),
                mock.patch.object(
                    run_tests.subprocess, "run", side_effect=[offline_fail, online_ok]
                ) as run_mock,
            ):
                meta_path = run_tests._precompute_cargo_metadata(fake_root)
                self.assertIsNotNone(meta_path)
                try:
                    self.assertEqual(
                        meta_path.read_text(encoding="utf-8"), '{"packages":["online"]}\n'
                    )
                    self.assertEqual(run_mock.call_count, 2)
                    self.assertIn("--offline", run_mock.call_args_list[0].args[0])
                    self.assertNotIn("--offline", run_mock.call_args_list[1].args[0])
                finally:
                    meta_path.unlink(missing_ok=True)

            # 3. Missing cargo or failed metadata returns None without raising.
            with mock.patch.object(run_tests.shutil, "which", return_value=None):
                self.assertIsNone(run_tests._precompute_cargo_metadata(fake_root))
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value=None,
                ),
                mock.patch.object(
                    run_tests.subprocess, "run", side_effect=[offline_fail, offline_fail]
                ),
            ):
                self.assertIsNone(run_tests._precompute_cargo_metadata(fake_root))

    def test_main_exports_and_cleans_up_shared_cargo_metadata_on_pass_and_fail(self) -> None:
        for should_fail in (False, True):
            with self.subTest(should_fail=should_fail):
                with tempfile.TemporaryDirectory() as tmp:
                    suite_dir = Path(tmp)
                    observed_file = suite_dir / "observed.txt"
                    created_meta = suite_dir / "precomputed-meta.json"
                    created_meta.write_text('{"packages":[]}\n', encoding="utf-8")

                    assertion = "self.assertEqual(1, 2)" if should_fail else "self.assertTrue(True)"
                    mod_name = "test_meta_check_fail" if should_fail else "test_meta_check_pass"
                    (suite_dir / f"{mod_name}.py").write_text(
                        "import os\n"
                        "import unittest\n"
                        "from pathlib import Path\n\n\n"
                        "class MetaCheckTest(unittest.TestCase):\n"
                        "    def test_env_visible(self):\n"
                        f"        path = os.environ.get({run_tests.CARGO_METADATA_ENV_VAR!r}, '')\n"
                        "        self.assertTrue(path and Path(path).is_file(), path)\n"
                        f"        Path({str(observed_file)!r}).write_text(path, encoding='utf-8')\n"
                        f"        {assertion}\n",
                        encoding="utf-8",
                    )

                    prev_env = os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
                    try:
                        with (
                            mock.patch.object(
                                run_tests,
                                "CARGO_METADATA_MODULES",
                                run_tests.CARGO_METADATA_MODULES | {mod_name},
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_cargo_metadata", return_value=created_meta
                            ) as precompute_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            rc = run_tests.main(["-s", str(suite_dir), "-j", "1"])
                        self.assertEqual(rc, 1 if should_fail else 0)
                        precompute_mock.assert_called_once()
                        self.assertEqual(
                            observed_file.read_text(encoding="utf-8"), str(created_meta)
                        )
                        self.assertFalse(created_meta.exists())
                        self.assertNotIn(run_tests.CARGO_METADATA_ENV_VAR, os.environ)
                    finally:
                        sys.modules.pop(mod_name, None)
                        if prev_env is not None:
                            os.environ[run_tests.CARGO_METADATA_ENV_VAR] = prev_env

    def test_needs_cargo_metadata_handles_bare_prefixed_and_empty_batches(self) -> None:
        self.assertFalse(run_tests._needs_cargo_metadata([]))
        self.assertFalse(run_tests._needs_cargo_metadata([[]]))
        self.assertFalse(
            run_tests._needs_cargo_metadata(
                [
                    ["test_fast_alpha.FastAlphaTest.test_a"],
                    ["scripts.automation.test_run_tests.WeightedLptBatchingTest.test_a"],
                ]
            )
        )
        for consumer in sorted(run_tests.CARGO_METADATA_MODULES):
            with self.subTest(consumer=consumer):
                self.assertTrue(
                    run_tests._needs_cargo_metadata([[f"{consumer}.SomeTest.test_case"]])
                )
                self.assertTrue(
                    run_tests._needs_cargo_metadata(
                        [
                            ["scripts.automation.test_fast_alpha.FastAlphaTest.test_a"],
                            [f"scripts.automation.{consumer}.SomeTest.test_case"],
                        ]
                    )
                )

    def test_main_gates_cargo_metadata_precomputation_by_selected_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            (suite_dir / "test_non_consumer_mod.py").write_text(
                "import os\n"
                "import unittest\n\n\n"
                "class NonConsumerTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                f"        self.assertNotIn({run_tests.CARGO_METADATA_ENV_VAR!r}, os.environ)\n",
                encoding="utf-8",
            )
            (suite_dir / "test_consumer_mod.py").write_text(
                "import unittest\n\n\n"
                "class ConsumerTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            existing_meta = suite_dir / "existing-meta.json"
            existing_meta.write_text('{"packages":[]}\n', encoding="utf-8")

            prev_env = os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
            try:
                # 1. Non-consumer module skips _precompute_cargo_metadata.
                with (
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_non_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_not_called()

                # 2. Registered consumer module invokes _precompute_cargo_metadata.
                with (
                    mock.patch.object(
                        run_tests,
                        "CARGO_METADATA_MODULES",
                        run_tests.CARGO_METADATA_MODULES | {"test_consumer_mod"},
                    ),
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_called_once()

                # 3. Pre-populated readable metadata file still bypasses precomputation.
                os.environ[run_tests.CARGO_METADATA_ENV_VAR] = str(existing_meta)
                with (
                    mock.patch.object(
                        run_tests,
                        "CARGO_METADATA_MODULES",
                        run_tests.CARGO_METADATA_MODULES | {"test_consumer_mod"},
                    ),
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_not_called()
            finally:
                sys.modules.pop("test_non_consumer_mod", None)
                sys.modules.pop("test_consumer_mod", None)
                if prev_env is None:
                    os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
                else:
                    os.environ[run_tests.CARGO_METADATA_ENV_VAR] = prev_env

    def test_cargo_metadata_modules_registry_matches_automation_consumers(self) -> None:
        markers = (run_tests.CARGO_METADATA_ENV_VAR, "CARGO_METADATA_ENV_VAR")
        excluded_test_modules = frozenset({"test_run_tests"})

        # Build reverse import graph across scripts/automation/*.py so helper
        # modules that read the env var map back to every importing test module.
        importers: dict[str, set[str]] = {}
        py_files = sorted(AUTOMATION_DIR.glob("*.py"))
        all_stems = {path.stem for path in py_files}
        for path in py_files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported_stems: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        leaf = alias.name.rsplit(".", 1)[-1]
                        if leaf in all_stems:
                            imported_stems.add(leaf)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        leaf = node.module.rsplit(".", 1)[-1]
                        if leaf in all_stems:
                            imported_stems.add(leaf)
                    for alias in node.names:
                        if alias.name in all_stems:
                            imported_stems.add(alias.name)
            for target in imported_stems:
                importers.setdefault(target, set()).add(path.stem)

        discovered_consumers: set[str] = set()
        for path in py_files:
            stem = path.stem
            if stem == "run_tests" or stem in excluded_test_modules:
                continue
            source = path.read_text(encoding="utf-8")
            if not any(marker in source for marker in markers):
                continue
            if stem.startswith("test_"):
                discovered_consumers.add(stem)
            else:
                # Traverse reverse imports to find all test_* modules depending on this helper.
                stack = [stem]
                visited: set[str] = set()
                helper_test_consumers: set[str] = set()
                while stack:
                    current = stack.pop()
                    if current in visited:
                        continue
                    visited.add(current)
                    for importer in importers.get(current, ()):
                        if importer == "run_tests" or importer in excluded_test_modules:
                            continue
                        if importer.startswith("test_"):
                            helper_test_consumers.add(importer)
                        else:
                            stack.append(importer)
                self.assertTrue(
                    helper_test_consumers,
                    f"Helper {path.name} references cargo metadata env var but no test_*.py imports it",
                )
                discovered_consumers.update(helper_test_consumers)

        self.assertEqual(discovered_consumers, set(run_tests.CARGO_METADATA_MODULES))

    def test_runner_cli_paths_stdin_and_failure_reporting_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            shutil.copy2(AUTOMATION_DIR / "run_tests.py", suite_dir / "run_tests.py")
            shutil.copy2(AUTOMATION_DIR / "path_maps.py", suite_dir / "path_maps.py")
            (suite_dir / "test_one.py").write_text(
                "import unittest\n\n\nclass OneTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (suite_dir / "test_two.py").write_text(
                "import unittest\n\n\nclass TwoTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )

            targeted = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--paths-stdin", "-j", "2"],
                input="scripts/automation/test_one.py\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(targeted.returncode, 0, targeted.stdout + targeted.stderr)
            self.assertIn("OK", targeted.stderr)
            self.assertIn("Ran 1 test", targeted.stderr)

            printed = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--paths-stdin", "--print-modules"],
                input="scripts/automation/test_one.py\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(printed.returncode, 0, printed.stdout + printed.stderr)
            self.assertEqual(printed.stdout.strip(), "test_one")

            by_modules = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--modules", "test_one", "-j", "2"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(by_modules.returncode, 0, by_modules.stdout + by_modules.stderr)
            self.assertIn("OK", by_modules.stderr)
            self.assertIn("Ran 1 test", by_modules.stderr)

            failing = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--start-method", "spawn", "-j", "2"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(failing.returncode, 0)
            self.assertIn("FAIL: test_fail", failing.stderr)
            self.assertIn("FAILED (failures=1)", failing.stderr)

    def test_path_maps_reexport_and_module_formatting_and_parsing(self) -> None:
        try:
            from scripts.automation import path_maps
        except ModuleNotFoundError:
            import path_maps

        self.assertIs(run_tests.CI_SCOPE_MODULES, path_maps.CI_SCOPE_MODULES)
        self.assertIs(run_tests.GITHOOKS_MODULES, path_maps.GITHOOKS_MODULES)
        self.assertIs(run_tests.EXACT_PATH_MODULES, path_maps.EXACT_PATH_MODULES)
        self.assertIs(run_tests.PREFIX_PATH_MODULES, path_maps.PREFIX_PATH_MODULES)

        discovered = ["test_a", "test_b", "test_c"]
        self.assertEqual(run_tests.format_selected_modules(["test_a"], discovered), "test_a")
        self.assertEqual(run_tests.format_selected_modules(["test_b", "test_a"], discovered), "test_a,test_b")
        self.assertEqual(run_tests.format_selected_modules(discovered, discovered), "all")
        self.assertEqual(run_tests.format_selected_modules([], discovered), "all")
        self.assertEqual(
            run_tests.format_selected_modules(["test_a", "test_b"], discovered, max_length=10),
            "all",
        )

        self.assertEqual(run_tests.parse_modules_arg("test_b,test_a", discovered), ["test_a", "test_b"])
        self.assertEqual(run_tests.parse_modules_arg("all", discovered), discovered)
        self.assertEqual(run_tests.parse_modules_arg("", discovered), discovered)
        self.assertEqual(run_tests.parse_modules_arg("test_a,test_missing", discovered), discovered)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook template cache tests need git, sh, and bash",
)
class GitHooksTemplateCacheTest(unittest.TestCase):
    def test_template_cache_reused_across_setupclass_and_remains_unmodified(self) -> None:
        githooks_test_support.GitHooksTestBase.setUpClass()
        first_rename = githooks_test_support.GitHooksTestBase._template_rename_repo
        first_hook = githooks_test_support.GitHooksTestBase._template_hook_repo
        self.assertTrue(first_rename.is_dir())
        self.assertTrue(first_hook.is_dir())

        # Second setUpClass in the same worker process reuses the exact same template dirs.
        githooks_test_support.GitHooksTestBase.tearDownClass()
        githooks_test_support.GitHooksTestBase.setUpClass()
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_rename_repo, first_rename)
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_hook_repo, first_hook)

        # Copying into a per-test directory and mutating it never touches the template repos.
        case = githooks_test_support.GitHooksTestBase("setUp")
        case.setUp()
        try:
            case.init_rename_repo()
            (case.repo / "mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_rename / "mutated.txt").exists())
            case.init_hook_repo()
            (case.repo / "hook_mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_hook / "hook_mutated.txt").exists())
        finally:
            case.doCleanups()

    def test_cleanup_template_cache_tolerates_missing_directory(self) -> None:
        fixture = githooks_test_support.get_default_template_fixture()
        tmp_dir = Path(fixture[0].name)
        self.assertTrue(tmp_dir.exists())

        # Simulate directory already removed before atexit cleanup runs.
        shutil.rmtree(tmp_dir)
        self.assertFalse(tmp_dir.exists())
        githooks_test_support.cleanup_template_cache()
        self.assertIsNone(githooks_test_support._TEMPLATE_CACHE)

        # Subsequent call re-initializes cleanly.
        rebuilt = githooks_test_support.get_default_template_fixture()
        self.assertTrue(rebuilt[1].exists())
        self.assertTrue(rebuilt[3].exists())

    @unittest.skipIf(os.name == "nt", "POSIX python3 no-op shim targets POSIX sh")
    def test_python3_noop_shim_short_circuits_stubs_and_forwards_real_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shim = tmp_root / "python3"
            githooks_test_support.write_executable(
                shim, githooks_test_support.python3_noop_shim_script()
            )
            stub = tmp_root / "stub.py"
            stub.write_text("# no-op test stub\n", encoding="utf-8")
            real = tmp_root / "real.py"
            real.write_text("import sys; print('real:' + ','.join(sys.argv[1:]))\n", encoding="utf-8")
            stub_with_code = tmp_root / "stub_with_code.py"
            stub_with_code.write_text("# no-op test stub\nprint('not-noop')\n", encoding="utf-8")

            res_stub = subprocess.run([str(shim), str(stub), "--staged"], capture_output=True, text=True, check=False)
            self.assertEqual(res_stub.returncode, 0, res_stub.stderr)
            self.assertEqual(res_stub.stdout, "")

            res_real = subprocess.run([str(shim), str(real), "a", "b"], capture_output=True, text=True, check=False)
            self.assertEqual(res_real.returncode, 0, res_real.stderr)
            self.assertEqual(res_real.stdout.strip(), "real:a,b")

            res_code = subprocess.run([str(shim), str(stub_with_code)], capture_output=True, text=True, check=False)
            self.assertEqual(res_code.returncode, 0, res_code.stderr)
            self.assertEqual(res_code.stdout.strip(), "not-noop")

            res_c = subprocess.run([str(shim), "-c", "print('from-c')"], capture_output=True, text=True, check=False)
            self.assertEqual(res_c.returncode, 0, res_c.stderr)
            self.assertEqual(res_c.stdout.strip(), "from-c")

            res_m = subprocess.run([str(shim), "-m", "json.tool"], input='{"a":1}\n', capture_output=True, text=True, check=False)
            self.assertEqual(res_m.returncode, 0, res_m.stderr)
            self.assertIn('"a": 1', res_m.stdout)

            res_stdin = subprocess.run([str(shim), "-"], input="print('from-stdin')\n", capture_output=True, text=True, check=False)
            self.assertEqual(res_stdin.returncode, 0, res_stdin.stderr)
            self.assertEqual(res_stdin.stdout.strip(), "from-stdin")


class SelectModulesRatchetTest(unittest.TestCase):
    def test_selects_file_size_ratchet_for_tracked_automation_test_and_source_files(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        self.assertIn("test_file_size_ratchet", discovered)

        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/test_agent_navigation_hygiene.py"],
                discovered,
            ),
            ["test_agent_navigation_hygiene", "test_file_size_ratchet"],
        )
        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/agent_navigation_hygiene_support.py"],
                discovered,
            ),
            ["test_agent_navigation_hygiene", "test_file_size_ratchet"],
        )
        for path in (
            "editors/vscode/test/extensionRuntime.test.mjs",
            "crates/pqvcs-hosted-net/examples/keep_alive_bench.rs",
            "crates/demo/benches/perf.rs",
            "crates/pqvcs-cli/build.rs",
        ):
            with self.subTest(newly_classified=path):
                self.assertIn(
                    "test_file_size_ratchet",
                    run_tests.select_modules_for_paths([path], discovered),
                )

    def test_omits_file_size_ratchet_for_untracked_paths(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        selected_docs = run_tests.select_modules_for_paths(
            ["README.md", "AGENTS.md"],
            discovered,
        )
        self.assertNotIn("test_file_size_ratchet", selected_docs)
        self.assertEqual(
            selected_docs,
            [
                "test_agent_navigation_hygiene",
                "test_stitch_snapshot",
            ],
        )

        selected_workflow = run_tests.select_modules_for_paths(
            ["README.md", ".github/workflows/privacy-guard.yml"],
            discovered,
        )
        self.assertNotIn("test_file_size_ratchet", selected_workflow)
        self.assertEqual(
            selected_workflow,
            [
                "test_required_checks",
                "test_workflow_concurrency",
            ],
        )

    def test_does_not_fail_open_when_file_size_ratchet_not_in_discovered(self) -> None:
        synthetic_discovered = ["test_one", "test_two"]
        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/test_one.py"],
                synthetic_discovered,
            ),
            ["test_one"],
        )

    def test_preserves_fail_open_behavior(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        for paths in (
            [],
            [""],
            ["scripts/automation/run_tests.py"],
            ["scripts/automation/unmapped_helper.py"],
            ["scripts/automation/test_deleted_module.py"],
            ["docs/architecture.md"],
        ):
            with self.subTest(paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    discovered,
                )


if __name__ == "__main__":
    unittest.main()
