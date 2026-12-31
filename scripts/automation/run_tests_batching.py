"""Weighted batch scheduling for the automation test runner."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence


_DEFAULT_TEST_WEIGHT: float = 1.0
_MAX_BATCH_CHUNK: int = 4
_MAX_FAST_BATCH_CHUNK: int = 16

_MODULE_TEST_WEIGHTS: dict[str, float] = {
    "test_check_cli_mldsa_cfg": 16.0,
    "test_prune_target_cache": 16.0,
    "test_check_static_workers": 12.0,
    "test_cli_docs_coverage": 12.0,
    "test_check_ps1": 10.0,
    "test_ci_scope_gha_events": 10.0,
    "test_ci_scope_workflow_diff": 10.0,
    "test_githooks_guards": 10.0,
    "test_githooks_launcher_env": 10.0,
    "test_githooks_pre_commit": 10.0,
    "test_githooks_pre_push": 10.0,
    "test_githooks_site": 10.0,
    "test_githooks_worker": 10.0,
    "test_githooks_zero_diff": 10.0,
    "test_agent_navigation_hygiene": 8.0,
    "test_ci_scope_treeless_fallback": 8.0,
    "test_ci_scope_workflow_contracts": 8.0,
    "test_gha_sccache_and_scoped_caches": 8.0,
    "test_ci_scope_automation_runner": 7.0,
    "test_enterprise_license_manifests": 7.0,
    "test_naming_guard": 7.0,
    "test_ci_runner": 6.0,
    "test_ci_scope_action_cold": 6.0,
    "test_ci_scope_appliance_container": 6.0,
    "test_ci_scope_push_doctest": 6.0,
    "test_ci_scope_workflows": 6.0,
    "test_ci_scope": 5.0,
    "test_ci_scope_visual_tools": 5.0,
    "test_manifest_bench_harness": 5.0,
    "test_run_tests": 5.0,
    "test_worker_overlap": 5.0,
}

_SLOW_METHOD_WEIGHTS: dict[str, float] = {
    "test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates": 260.0,
    "test_worker_mode_scopes_static_firewall_clippy_and_fails_closed": 120.0,
    "test_check_sh_worker_fail_closed_on_root_manifest": 100.0,
    "test_check_sh_worker_handles_deleted_and_mixed_changed_files": 95.0,
    "test_check_sh_worker_fail_closed_on_unreadable_manifest": 90.0,
    "test_check_sh_worker_fail_closed_on_empty_manifest": 88.0,
    "test_check_sh_worker_fail_closed_on_absent_manifest": 85.0,
    "test_repo_passes_with_full_coverage": 83.0,
    "test_clean_workspace_passes": 82.0,
    "test_pre_push_fast_paths_zero_diff_empty_commit_multi_ref_and_fail_open": 44.0,
    "test_treeless_git_fallback_on_300_file_compare_ceiling": 40.0,
    "test_rejects_mldsa_context_cfg_gates_in_all_cli_crates": 35.0,
    "test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required": 34.0,
    "test_check_sh_active_units_capture_for_ci_build_static_and_lanes": 30.0,
    "test_pre_commit_falls_back_on_nested_dual_risky_config_or_invalid_manifests": 26.0,
    "test_lane_cache_hash_is_scoped_to_transitive_crate_closure": 25.0,
    "test_check_sh_local_mode_shares_metadata_overlaps_checks_and_preserves_compile_only": 25.0,
    "test_cargo_clippy_reuses_cache_when_clippy_toml_unchanged_and_rechecks_on_edit": 25.0,
    "test_cargo_units_real_cargo_retains_unhashed_bin_and_example_for_warm_reuse": 25.0,
    "test_cargo_units_real_cargo_warm_build_preserves_build_script_and_prunes_stale": 25.0,
    "test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit": 25.0,
    "test_prepare_and_prune_keeps_warm_cargo_cache_and_removes_stale_unit": 25.0,
    "test_ci_static_scopes_secondary_clippy_and_fails_closed": 22.0,
    "test_check_sh_debuginfo_defaults_overrides_and_opt_in_flag": 22.0,
    "test_pre_commit_fails_open_to_cargo_fmt_all_on_uncertain_scope_or_config": 20.0,
    "test_pre_push_targets_owning_automation_module_and_fails_open": 19.0,
    "test_check_sh_worker_overlaps_static_with_clippy_propagates_failures_and_skips_naming_guard": 18.0,
    "test_pre_push_advances_base_for_rebased_and_merged_docs_branch": 17.0,
}


def _module_name(test_id: str) -> str:
    """Return the leaf module segment from a bare or package-prefixed test ID."""
    parts = test_id.split(".")
    if len(parts) >= 3:
        return parts[-3]
    return parts[0]


def _test_weight(test_id: str) -> float:
    module_name = _module_name(test_id)
    method_name = test_id.rsplit(".", 1)[-1]
    weight = _MODULE_TEST_WEIGHTS.get(module_name, _DEFAULT_TEST_WEIGHT)
    slow_override = _SLOW_METHOD_WEIGHTS.get(method_name)
    if slow_override is not None and slow_override > weight:
        weight = slow_override
    return weight


def _is_singleton_test(test_id: str) -> bool:
    method_name = test_id.rsplit(".", 1)[-1]
    return method_name in _SLOW_METHOD_WEIGHTS


def _batch_weight(batch: Sequence[str]) -> float:
    return sum(_test_weight(test_id) for test_id in batch)


def _batch_priority(batch: list[str]) -> tuple[float, int, str]:
    return (-_batch_weight(batch), -len(batch), batch[0])


def _build_batches(test_ids: list[str], workers: int) -> list[list[str]]:
    by_class: dict[str, list[str]] = defaultdict(list)
    singleton_batches: list[list[str]] = []

    for test_id in sorted(test_ids):
        if workers > 1 and _is_singleton_test(test_id):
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
        module_name = _module_name(ids[0])
        if module_name in _MODULE_TEST_WEIGHTS:
            chunk_size = max(1, min(_MAX_BATCH_CHUNK, math.ceil(len(ids) / workers)))
        else:
            chunk_size = _MAX_FAST_BATCH_CHUNK
        for idx in range(0, len(ids), chunk_size):
            batches.append(ids[idx : idx + chunk_size])

    batches.sort(key=_batch_priority)
    return batches
