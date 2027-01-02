"""Unit tests for weighted LPT batch scheduling and worker template caching."""

from __future__ import annotations

import unittest
from pathlib import Path

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import run_tests
    from scripts.automation.run_tests_cargo_metadata_test import (
        CargoMetadataPrecomputeMixin,
        _discover_cargo_metadata_consumers,
    )
    from scripts.automation.run_tests_ci_scope_fixtures_test import CiScopeSharedFixturesTest
    from scripts.automation.run_tests_githooks_cache_test import GitHooksTemplateCacheTest
    from scripts.automation.run_tests_template_cache_test import PruneTargetCacheTemplateCacheTest
except ModuleNotFoundError:
    import run_tests
    from run_tests_cargo_metadata_test import (
        CargoMetadataPrecomputeMixin,
        _discover_cargo_metadata_consumers,
    )
    from run_tests_ci_scope_fixtures_test import CiScopeSharedFixturesTest
    from run_tests_githooks_cache_test import GitHooksTemplateCacheTest
    from run_tests_template_cache_test import PruneTargetCacheTemplateCacheTest


class WeightedLptBatchingTest(CargoMetadataPrecomputeMixin, unittest.TestCase):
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
            "test_prune_target_cache.PruneTargetCacheTest.test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit",
            "test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker",
        ]

        batches = run_tests._build_batches(test_ids, workers=4)

        # Every discovered test ID is preserved exactly once.
        flattened = [tid for batch in batches for tid in batch]
        self.assertEqual(len(flattened), len(test_ids))
        self.assertEqual(set(flattened), set(test_ids))

        # Slow methods (including explicit real-Cargo tests) are isolated as singletons at the front.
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
            ["test_prune_target_cache.PruneTargetCacheTest.test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit"],
        ]
        self.assertEqual(batches[: len(expected_front_singletons)], expected_front_singletons)

        # Pure unit tests containing "cargo" are not treated as singletons.
        for non_singleton in (
            "test_cargo_env_windows_linker.CargoEnvTest.test_cargo_linker",
            "scripts.automation.test_prune_target_cache.PruneTargetCacheTest.test_cargo_units_fails_open_on_missing_empty_or_malformed_manifest",
            "scripts.automation.test_githooks_pre_commit.PreCommitHooksTest.test_pre_commit_automation_only_passes_and_fails_without_cargo",
        ):
            self.assertFalse(run_tests._is_singleton_test(non_singleton), non_singleton)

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
        heavy_modules = set(run_tests._MODULE_TEST_WEIGHTS)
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

    def test_single_worker_groups_each_class_into_one_batch(self) -> None:
        test_ids = [
            "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
            "test_githooks_worker.CheckShWorkerHooksTest.test_fast",
            "test_prune_target_cache.PruneTargetCacheTest.test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit",
            "test_prune_target_cache.PruneTargetCacheTest.test_missing_target_dir_exits_zero",
            "test_alpha.AlphaTest.test_1",
            "test_alpha.AlphaTest.test_2",
        ]
        batches = run_tests._build_batches(test_ids, workers=1)
        self.assertEqual(len(batches), 3)
        self.assertEqual(
            batches,
            [
                [
                    "test_githooks_worker.CheckShWorkerHooksTest.test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates",
                    "test_githooks_worker.CheckShWorkerHooksTest.test_fast",
                ],
                [
                    "test_prune_target_cache.PruneTargetCacheTest.test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit",
                    "test_prune_target_cache.PruneTargetCacheTest.test_missing_target_dir_exits_zero",
                ],
                [
                    "test_alpha.AlphaTest.test_1",
                    "test_alpha.AlphaTest.test_2",
                ],
            ],
        )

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


__all__ = [
    "CiScopeSharedFixturesTest",
    "GitHooksTemplateCacheTest",
    "PruneTargetCacheTemplateCacheTest",
    "WeightedLptBatchingTest",
]


if __name__ == "__main__":
    unittest.main()
