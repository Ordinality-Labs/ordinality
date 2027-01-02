"""Unit tests for weighted LPT batch scheduling and worker template caching."""

from __future__ import annotations

import contextlib
import io
import json
import multiprocessing
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import ci_scope_shared_fixtures, run_tests
    from scripts.automation.run_tests_cargo_metadata_test import (
        CargoMetadataPrecomputeMixin,
        _discover_cargo_metadata_consumers,
    )
    from scripts.automation.run_tests_githooks_cache_test import GitHooksTemplateCacheTest
    from scripts.automation.run_tests_template_cache_test import PruneTargetCacheTemplateCacheTest
except ModuleNotFoundError:
    import ci_scope_shared_fixtures
    import run_tests
    from run_tests_cargo_metadata_test import (
        CargoMetadataPrecomputeMixin,
        _discover_cargo_metadata_consumers,
    )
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


def _write_fake_shared_ci_scope_fixtures_dir(
    fixtures_dir: Path, *, include_tracked_scopes: bool = True
) -> None:
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    for repo_name in ("repo", "workspace_repo", "check_workflow_repo", "workspace_docs_repo"):
        (fixtures_dir / repo_name / ".git").mkdir(parents=True, exist_ok=True)
    (fixtures_dir / "workspace_graph_cache.json").write_text('{"version":1}\n', encoding="utf-8")
    if include_tracked_scopes:
        (fixtures_dir / "tracked_non_crate_check_scopes.json").write_text(
            json.dumps({"README.md": {"rust": "false", "tier": "0"}}), encoding="utf-8"
        )
    manifest = {
        "version": ci_scope_shared_fixtures.SHARED_FIXTURES_MANIFEST_VERSION,
        "template_head_sha": "1" * 40,
        "workspace_base_sha": "2" * 40,
        "workspace_pr_shas": {"sim_tests_only": "3" * 40},
        "check_workflow_base_sha": "4" * 40,
        "check_workflow_text": "name: check\n",
        "check_workflow_pr_shas": {"pulumi": "5" * 40},
        "workspace_docs_failed_sha": "6" * 40,
        "workspace_docs_head_sha": "7" * 40,
    }
    (fixtures_dir / ci_scope_shared_fixtures.SHARED_FIXTURES_MANIFEST_FILENAME).write_text(
        json.dumps(manifest), encoding="utf-8"
    )


def _worker_probe_shared_fixtures(expected_dir: str) -> dict[str, object]:
    fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
    try:
        tpl_repo, tpl_sha = fixtures.get_template_repo()
        ws_repo, ws_sha = fixtures.get_workspace_template_repo()
        ws_pr = fixtures.get_workspace_pr_shas()
        wf_repo, wf_sha, wf_text = fixtures.get_check_workflow_template_repo()
        wf_pr = fixtures.get_check_workflow_pr_shas()
        docs_repo, docs_failed, docs_head = fixtures.get_workspace_docs_template_repo()
        graph_cache = fixtures.get_graph_cache_path()
        tracked = fixtures.get_tracked_non_crate_check_scopes()
        return {
            "env": os.environ.get(ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR),
            "expected_dir": expected_dir,
            "tmp_is_none": fixtures._tmp is None,
            "tpl_repo": str(tpl_repo),
            "tpl_sha": tpl_sha,
            "ws_repo": str(ws_repo),
            "ws_sha": ws_sha,
            "ws_pr": ws_pr,
            "wf_repo": str(wf_repo),
            "wf_sha": wf_sha,
            "wf_text": wf_text,
            "wf_pr": wf_pr,
            "docs_repo": str(docs_repo),
            "docs_failed": docs_failed,
            "docs_head": docs_head,
            "graph_cache": str(graph_cache),
            "tracked": tracked,
        }
    finally:
        fixtures.cleanup()


class CiScopeSharedFixturesTest(unittest.TestCase):
    def test_needs_ci_scope_fixtures_handles_bare_prefixed_and_empty_batches(self) -> None:
        self.assertFalse(run_tests._needs_ci_scope_fixtures([]))
        self.assertFalse(run_tests._needs_ci_scope_fixtures([[]]))
        self.assertFalse(
            run_tests._needs_ci_scope_fixtures([["scripts.automation.test_run_tests.T.test_a"]])
        )
        for consumer in ("test_ci_scope", "test_ci_scope_workflow_contracts", "test_ci_scope_push_doctest"):
            self.assertTrue(run_tests._needs_ci_scope_fixtures([[f"{consumer}.Suite.test_a"]]))
            self.assertTrue(
                run_tests._needs_ci_scope_fixtures([[f"scripts.automation.{consumer}.Suite.test_a"]])
            )

    def test_ensure_pid_preserves_read_only_caches_and_resets_process_local_state(self) -> None:
        fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
        fixtures._workspace_graph = {"graph": True}
        fixtures._root_cargo_bytes = b"[workspace]\n"
        fixtures._tracked_non_crate_check_scopes = {"README.md": {"rust": "false"}}
        fixtures._tmp = mock.MagicMock()
        fixtures._classify_worker = mock.MagicMock()
        fixtures._helper_worker = mock.MagicMock()
        fixtures._helper_addr = "127.0.0.1:9999"
        fixtures._helper_token = "tok"
        fixtures._owner_pid = os.getpid() + 1

        fixtures._ensure_pid()

        self.assertEqual(fixtures._owner_pid, os.getpid())
        self.assertEqual(fixtures._workspace_graph, {"graph": True})
        self.assertEqual(fixtures._root_cargo_bytes, b"[workspace]\n")
        self.assertEqual(fixtures._tracked_non_crate_check_scopes, {"README.md": {"rust": "false"}})
        self.assertIsNone(fixtures._tmp)
        self.assertIsNone(fixtures._classify_worker)
        self.assertIsNone(fixtures._helper_worker)
        self.assertIsNone(fixtures._helper_addr)
        self.assertIsNone(fixtures._helper_token)

    def test_workers_reuse_parent_shared_dir_under_fork_and_spawn_without_deleting_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_shared_") as tmp:
            shared_dir = Path(tmp)
            _write_fake_shared_ci_scope_fixtures_dir(shared_dir)
            methods = [m for m in ("fork", "spawn") if m in multiprocessing.get_all_start_methods()]
            with mock.patch.dict(
                os.environ, {ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR: str(shared_dir)}
            ):
                for method in methods:
                    with self.subTest(start_method=method):
                        ctx = multiprocessing.get_context(method)
                        with ctx.Pool(processes=1) as pool:
                            probe = pool.apply(_worker_probe_shared_fixtures, (str(shared_dir),))
                        self.assertEqual(probe["env"], str(shared_dir))
                        self.assertTrue(probe["tmp_is_none"])
                        self.assertEqual(probe["tpl_repo"], str(shared_dir / "repo"))
                        self.assertEqual(probe["tpl_sha"], "1" * 40)
                        self.assertEqual(probe["ws_repo"], str(shared_dir / "workspace_repo"))
                        self.assertEqual(probe["ws_sha"], "2" * 40)
                        self.assertEqual(probe["ws_pr"], {"sim_tests_only": "3" * 40})
                        self.assertEqual(probe["wf_repo"], str(shared_dir / "check_workflow_repo"))
                        self.assertEqual(probe["wf_sha"], "4" * 40)
                        self.assertEqual(probe["wf_text"], "name: check\n")
                        self.assertEqual(probe["wf_pr"], {"pulumi": "5" * 40})
                        self.assertEqual(probe["docs_repo"], str(shared_dir / "workspace_docs_repo"))
                        self.assertEqual(probe["docs_failed"], "6" * 40)
                        self.assertEqual(probe["docs_head"], "7" * 40)
                        self.assertEqual(
                            probe["graph_cache"], str(shared_dir / "workspace_graph_cache.json")
                        )
                        self.assertEqual(probe["tracked"], {"README.md": {"rust": "false", "tier": "0"}})
                        self.assertTrue(shared_dir.is_dir())
                        self.assertTrue((shared_dir / "manifest.json").is_file())

    def test_shared_fixtures_fallback_when_env_absent_or_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = Path(tmp) / "corrupt_shared"
            bad_dir.mkdir()
            (bad_dir / "manifest.json").write_text("{not-json", encoding="utf-8")
            missing_dir = Path(tmp) / "does_not_exist"

            for env_val in (None, str(missing_dir), str(bad_dir)):
                with self.subTest(env_val=env_val):
                    fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
                    try:
                        with mock.patch.dict(os.environ, {}, clear=False):
                            if env_val is None:
                                os.environ.pop(ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR, None)
                            else:
                                os.environ[ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR] = env_val
                            cache_path = fixtures.get_graph_cache_path()
                            self.assertIsNotNone(fixtures._tmp)
                            self.assertEqual(cache_path.parent, Path(fixtures._tmp.name))
                            self.assertTrue(cache_path.is_file())
                    finally:
                        fixtures.cleanup()

    def test_main_gates_exports_and_cleans_up_shared_ci_scope_fixtures(self) -> None:
        for should_fail in (False, True):
            with self.subTest(should_fail=should_fail):
                with tempfile.TemporaryDirectory() as tmp:
                    suite_dir = Path(tmp)
                    observed_file = suite_dir / "observed.txt"
                    created_dir = Path(tempfile.mkdtemp(prefix="ci_scope_shared_"))
                    _write_fake_shared_ci_scope_fixtures_dir(created_dir)

                    assertion = "self.assertEqual(1, 2)" if should_fail else "self.assertTrue(True)"
                    mod_name = "test_ci_scope_fail_stub" if should_fail else "test_ci_scope_pass_stub"
                    (suite_dir / f"{mod_name}.py").write_text(
                        "import os\nimport unittest\nfrom pathlib import Path\n\n\n"
                        "class StubTest(unittest.TestCase):\n"
                        "    def test_env_visible(self):\n"
                        f"        val = os.environ.get({run_tests.CI_SCOPE_FIXTURES_ENV_VAR!r}, '')\n"
                        "        self.assertTrue(val and Path(val).is_dir(), val)\n"
                        f"        Path({str(observed_file)!r}).write_text(val, encoding='utf-8')\n"
                        f"        {assertion}\n",
                        encoding="utf-8",
                    )

                    prev_env = os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)
                    try:
                        # Non-consumer module skips parent precomputation even with -j 2.
                        with (
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()

                        # Single worker (-j 1) skips parent precomputation.
                        with (
                            mock.patch.object(
                                run_tests, "CI_SCOPE_FIXTURE_MODULES", run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "1"])
                        pre_mock.assert_not_called()

                        # Pre-populated valid shared dir bypasses precomputation and is not deleted.
                        os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = str(created_dir)
                        with (
                            mock.patch.object(
                                run_tests, "CI_SCOPE_FIXTURE_MODULES", run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()
                        self.assertTrue(created_dir.is_dir())
                        os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)

                        # Missing ci_scope_shared_fixtures.py in start_dir skips precomputation even with -j 2.
                        ci_mods = run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                        with mock.patch.object(run_tests, "CI_SCOPE_FIXTURE_MODULES", ci_mods), mock.patch.object(
                            run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                        ) as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()

                        # Multi-worker (-j 2) with ci_scope_shared_fixtures.py present precomputes, exports, and cleans up even on failure.
                        (suite_dir / "ci_scope_shared_fixtures.py").write_text("", encoding="utf-8")
                        with mock.patch.object(run_tests, "CI_SCOPE_FIXTURE_MODULES", ci_mods), mock.patch.object(
                            run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                        ) as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                            rc = run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        self.assertEqual(rc, 1 if should_fail else 0)
                        pre_mock.assert_called_once_with(suite_dir.resolve(), workers=2, include_tracked_non_crate_scopes=False)
                        self.assertEqual(observed_file.read_text(encoding="utf-8"), str(created_dir))
                        self.assertFalse(created_dir.exists())
                        self.assertNotIn(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, os.environ)
                    finally:
                        sys.modules.pop(mod_name, None)
                        shutil.rmtree(created_dir, ignore_errors=True)
                        if prev_env is not None:
                            os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = prev_env

    def test_precompute_ci_scope_fixtures_requires_helper_in_start_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            self.assertIsNone(run_tests._precompute_ci_scope_fixtures(temp_dir, workers=2))
            (temp_dir / "test_ci_scope_workflows.py").write_text(
                "import unittest\nclass StubTest(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            prev_env = os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)
            try:
                with mock.patch.object(run_tests, "_precompute_ci_scope_fixtures") as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(run_tests.main(["-s", str(temp_dir), "-j", "2"]), 0)
                pre_mock.assert_not_called()
                created_dir = Path(tempfile.mkdtemp(prefix="ci_scope_real_dir_"))
                try:
                    _write_fake_shared_ci_scope_fixtures_dir(created_dir)
                    fake_batch = [{"tests_run": 1, "passed": ["test_ok"], "failures": [], "errors": [], "skipped": [], "expected_failures": [], "unexpected_successes": []}]
                    with mock.patch.object(run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir) as pre_mock, mock.patch.object(run_tests, "_run_batches", return_value=iter(fake_batch)), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(run_tests.main(["-s", str(run_tests.AUTOMATION_DIR), "--modules", "test_ci_scope_workflows", "-j", "2"]), 0)
                    pre_mock.assert_called_once_with(run_tests.AUTOMATION_DIR.resolve(), workers=2, include_tracked_non_crate_scopes=False)
                finally:
                    shutil.rmtree(created_dir, ignore_errors=True)
            finally:
                sys.modules.pop("test_ci_scope_workflows", None)
                if prev_env is not None:
                    os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = prev_env

    def test_needs_tracked_non_crate_scopes_gates_only_actual_consumers(self) -> None:
        self.assertFalse(run_tests._needs_tracked_non_crate_scopes([]))
        self.assertFalse(run_tests._needs_tracked_non_crate_scopes([[]]))
        for non_consumer in (
            "test_run_tests",
            "test_ci_scope_push_doctest",
            "test_ci_scope_workflow_diff",
            "test_ci_scope_sentry_sidecar",
            "test_windows_secondary_sharding",
        ):
            self.assertFalse(run_tests._needs_tracked_non_crate_scopes([[f"{non_consumer}.S.test_a"]]))
            self.assertFalse(
                run_tests._needs_tracked_non_crate_scopes([[f"scripts.automation.{non_consumer}.S.test_a"]])
            )
        for consumer in ("test_ci_scope", "test_ci_scope_workflow_contracts"):
            self.assertTrue(run_tests._needs_tracked_non_crate_scopes([[f"{consumer}.S.test_a"]]))
            self.assertTrue(
                run_tests._needs_tracked_non_crate_scopes([[f"scripts.automation.{consumer}.S.test_a"]])
            )

    def test_manifest_valid_without_tracked_scopes_and_falls_back_on_demand(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_shared_") as tmp:
            shared_dir = Path(tmp)
            _write_fake_shared_ci_scope_fixtures_dir(shared_dir, include_tracked_scopes=False)
            self.assertFalse((shared_dir / "tracked_non_crate_check_scopes.json").exists())
            self.assertIsNotNone(ci_scope_shared_fixtures.load_shared_ci_scope_fixtures_manifest(shared_dir))

            fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
            try:
                fake_results = [{"rust": "false", "tier": "0"}, {"rust": "true", "tier": "3"}]
                with (
                    mock.patch.dict(os.environ, {ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR: str(shared_dir)}),
                    mock.patch.object(
                        ci_scope_shared_fixtures,
                        "git",
                        return_value="README.md\ncrates/pqvcs-kernel/src/lib.rs\nscripts/ci-scope.sh\n",
                    ),
                    mock.patch.object(fixtures, "run_classify_stdin_batch", return_value=fake_results) as batch_mock,
                ):
                    self.assertEqual(fixtures.get_graph_cache_path(), shared_dir / "workspace_graph_cache.json")
                    scopes = fixtures.get_tracked_non_crate_check_scopes()
                    self.assertEqual(scopes, {"README.md": fake_results[0], "scripts/ci-scope.sh": fake_results[1]})
                    batch_mock.assert_called_once_with(
                        ["README.md\n", "scripts/ci-scope.sh\n"], mode="check", include_metadata=True
                    )
                    self.assertIs(fixtures.get_tracked_non_crate_check_scopes(), scopes)
                    self.assertEqual(batch_mock.call_count, 1)
            finally:
                fixtures.cleanup()

    def test_build_workspace_pr_shas_fast_import_parity_and_keeps_main(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_ws_pr_") as tmp:
            tmp_path = Path(tmp)
            root_cargo_bytes = (ci_scope_shared_fixtures.ROOT / "Cargo.toml").read_bytes()
            base_repo, _ = ci_scope_shared_fixtures._build_template_repo(tmp_path / "repo")
            ws_repo, base_sha = ci_scope_shared_fixtures._build_workspace_template_repo(
                base_repo, tmp_path / "workspace_repo", root_cargo_bytes
            )
            pr_shas = ci_scope_shared_fixtures._build_workspace_pr_shas(ws_repo, base_sha, root_cargo_bytes)

            self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", "--abbrev-ref", "HEAD"), "main")
            self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", "HEAD"), base_sha)
            self.assertEqual(
                list(pr_shas.keys()), [label for label, _ in ci_scope_shared_fixtures._WORKSPACE_PR_FIXTURES]
            )
            root_cargo_text = root_cargo_bytes.decode("utf-8")
            for label, files in ci_scope_shared_fixtures._WORKSPACE_PR_FIXTURES:
                sha = pr_shas[label]
                self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", f"refs/heads/pr-{label}"), sha)
                self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", f"{sha}^"), base_sha)
                expected_files = (
                    {"Cargo.toml": root_cargo_text + "\n# touch\n"} if label == "root_cargo_toml" else files
                )
                changed = ci_scope_shared_fixtures.git(ws_repo, "diff", "--name-only", base_sha, sha).splitlines()
                self.assertEqual(sorted(changed), sorted(expected_files.keys()))
                for rel_path, expected_content in expected_files.items():
                    self.assertEqual(
                        ci_scope_shared_fixtures.git(ws_repo, "show", f"{sha}:{rel_path}") + "\n",
                        expected_content,
                    )

    def test_sharded_classification_matches_single_worker_output(self) -> None:
        sample_paths = [
            "README.md\n", "Cargo.toml\n", "scripts/ci-scope.sh\n", ".github/workflows/check.yml\n",
            "docs/agent-context/architecture.md\n", "site/build.mjs\n", "sidecars/sentry-telemetry/Cargo.toml\n",
            "scripts/file-size-ratchet-baseline.json\n", "scripts/automation/run_tests.py\n",
            "editors/vscode/package.json\n", "infra/pulumi/Pulumi.yaml\n", ".github/actions/sign/action.yml\n",
        ]
        single = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
            sample_paths, mode="check", include_metadata=True, workers=1
        )
        sharded = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
            sample_paths, mode="check", include_metadata=True, workers=4
        )
        self.assertEqual(len(sharded), len(sample_paths))
        self.assertEqual(sharded, single)


__all__ = [
    "GitHooksTemplateCacheTest",
    "PruneTargetCacheTemplateCacheTest",
    "WeightedLptBatchingTest",
]


if __name__ == "__main__":
    unittest.main()
