import io
import os
import re
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import ruleset_sync
    from scripts.automation.ruleset_drift_alert_test import RulesetDriftAlertTestMixin
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.harness_helpers import strip_yaml_scalar
    from scripts.automation.required_checks_support import (
        assert_mergify_full_ci_guards, assert_mergify_queue_policy,
        assert_reusable_workflow_permission_gap_detection,
        assert_reusable_workflow_permissions_superset,
        assert_ruleset_apply_preflight_behavior, assert_ruleset_plan_preflight_behavior,
        extract_job_property, extract_mergify_block, extract_mergify_check_names,
        extract_mergify_conditions, extract_mergify_queue_rules,
        extract_pull_request_trigger_block, extract_trigger_block,
        extract_trigger_branches, extract_trigger_paths, extract_trigger_types,
        extract_workflow_job_block, extract_workflow_job_ids,
        extract_workflow_step_script, has_path_filters,
        sample_compliant_ruleset as _sample_compliant_ruleset,
    )
    from scripts.automation.ruleset_sync import EXPECTED_REQUIRED_CHECKS
except ModuleNotFoundError:
    from harness_helpers import strip_yaml_scalar
    from required_checks_support import (
        assert_mergify_full_ci_guards, assert_mergify_queue_policy,
        assert_reusable_workflow_permission_gap_detection,
        assert_reusable_workflow_permissions_superset,
        assert_ruleset_apply_preflight_behavior, assert_ruleset_plan_preflight_behavior,
        extract_job_property, extract_mergify_block, extract_mergify_check_names,
        extract_mergify_conditions, extract_mergify_queue_rules,
        extract_pull_request_trigger_block, extract_trigger_block,
        extract_trigger_branches, extract_trigger_paths, extract_trigger_types,
        extract_workflow_job_block, extract_workflow_job_ids,
        extract_workflow_step_script, has_path_filters,
        sample_compliant_ruleset as _sample_compliant_ruleset,
    )
    import ruleset_sync
    from ruleset_drift_alert_test import RulesetDriftAlertTestMixin
    from ruleset_sync import EXPECTED_REQUIRED_CHECKS
    import test_workflow_concurrency as wf_concurrency
    import test_workflow_permissions as wf_permissions

ROOT = Path(__file__).resolve().parents[2]
MERGIFY_CONFIG = ROOT / ".mergify.yml"
CONTRIBUTING_DOC = ROOT / "CONTRIBUTING.md"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
FULL_CI_WORKFLOW = ROOT / ".github" / "workflows" / "full-ci.yml"
REPRO_WORKFLOW = ROOT / ".github" / "workflows" / "repro.yml"
BENCHER_WORKFLOW = ROOT / ".github" / "workflows" / "bencher.yml"
GITLEAKS_WORKFLOW = ROOT / ".github" / "workflows" / "gitleaks.yml"
PRIVACY_GUARD_WORKFLOW = ROOT / ".github" / "workflows" / "privacy-guard.yml"
TRUNK_INTEGRITY_GUARD_WORKFLOW = ROOT / ".github" / "workflows" / "trunk-integrity-guard.yml"
RULESET_DRIFT_WORKFLOW = ROOT / ".github" / "workflows" / "ruleset-drift.yml"
RULESET_SYNC_WORKFLOW = ROOT / ".github" / "workflows" / "ruleset-sync.yml"


class RequiredChecksContractTest(unittest.TestCase):
    def test_mergify_requires_all_five_checks_on_main(self) -> None:
        mergify_text = MERGIFY_CONFIG.read_text(encoding="utf-8")

        for name, rule in extract_mergify_queue_rules(mergify_text).items():
            with self.subTest(queue_rule=name):
                queue_conditions = extract_mergify_conditions(rule, "queue_conditions")
                merge_conditions = extract_mergify_conditions(rule, "merge_conditions")
                self.assertIn("base=main", queue_conditions)
                self.assertIn("-draft", queue_conditions)
                self.assertIn("-label=hold", queue_conditions)
                self.assertEqual(
                    extract_mergify_check_names(queue_conditions),
                    list(EXPECTED_REQUIRED_CHECKS),
                )
                self.assertEqual(
                    extract_mergify_check_names(merge_conditions),
                    list(EXPECTED_REQUIRED_CHECKS),
                )

        protection_conditions = extract_mergify_conditions(
            mergify_text, "success_conditions"
        )
        self.assertEqual(
            extract_mergify_check_names(protection_conditions),
            list(EXPECTED_REQUIRED_CHECKS),
        )

    def test_mergify_queue_batch_sizes_parallel_checks_and_core_routing(self) -> None:
        assert_mergify_queue_policy(self, MERGIFY_CONFIG.read_text(encoding="utf-8"))

    def test_mergify_prioritizes_trunk_repairs(self) -> None:
        text = MERGIFY_CONFIG.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^priority_rules:\s*$")
        rules = extract_mergify_block(text, "priority_rules")
        self.assertRegex(
            "\n".join(rules),
            r"(?m)^  - name: trunk repair\n"
            r"    conditions:\n"
            r"      - label = trunk-fix\n"
            r"    priority: high\n"
            r"    allow_checks_interruption: true$",
        )

    def test_workflow_job_names_match_mergify(self) -> None:
        mergify_text = MERGIFY_CONFIG.read_text(encoding="utf-8")

        workflow_job_names = {
            extract_job_property(extract_workflow_job_block(text, job_id), "name")
            for text, job_id in (
                (CHECK_WORKFLOW.read_text(encoding="utf-8"), "linux"),
                (CHECK_WORKFLOW.read_text(encoding="utf-8"), "windows"),
                (CHECK_WORKFLOW.read_text(encoding="utf-8"), "macos"),
                (GITLEAKS_WORKFLOW.read_text(encoding="utf-8"), "gitleaks"),
                (PRIVACY_GUARD_WORKFLOW.read_text(encoding="utf-8"), "privacy-guard"),
                (TRUNK_INTEGRITY_GUARD_WORKFLOW.read_text(encoding="utf-8"), "trunk-integrity-guard"),
            )
        }

        self.assertEqual(workflow_job_names, set(EXPECTED_REQUIRED_CHECKS))
        for name, rule in extract_mergify_queue_rules(mergify_text).items():
            with self.subTest(queue_rule=name):
                mergify_checks = set(
                    extract_mergify_check_names(
                        extract_mergify_conditions(rule, "merge_conditions")
                    )
                )
                self.assertEqual(workflow_job_names, mergify_checks)

    def test_security_workflows_run_unconditionally_on_pull_requests_to_main(self) -> None:
        security_workflows = (
            (GITLEAKS_WORKFLOW, "gitleaks", "Gitleaks secret scan"),
            (PRIVACY_GUARD_WORKFLOW, "privacy-guard", "Privacy & hygiene guard"),
        )

        for workflow_path, job_id, expected_name in security_workflows:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                pr_block = extract_pull_request_trigger_block(text)
                branches = extract_trigger_branches(pr_block)
                self.assertIn(
                    "main",
                    branches,
                    f"{workflow_path.name} pull_request trigger must target main",
                )
                self.assertFalse(
                    has_path_filters(pr_block),
                    f"{workflow_path.name} pull_request trigger must not use paths/paths-ignore filters",
                )

                job_block = extract_workflow_job_block(text, job_id)
                self.assertEqual(extract_job_property(job_block, "name"), expected_name)
                self.assertIsNone(
                    extract_job_property(job_block, "if"),
                    f"{workflow_path.name} job {job_id!r} must not have a job-level if condition",
                )

    def test_label_triggered_workflows_include_labeled_and_guard_jobs(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        check_pr_types = extract_trigger_types(extract_pull_request_trigger_block(check_text))
        self.assertEqual(
            check_pr_types,
            ["opened", "synchronize", "reopened", "ready_for_review"],
            "check.yml must not trigger on pull_request labeled events",
        )
        self.assertNotIn("labeled", check_pr_types)
        extract_trigger_block(check_text, "workflow_call")

        scope_block = extract_workflow_job_block(check_text, "scope")
        self.assertIsNone(
            extract_job_property(scope_block, "if"),
            "check.yml job 'scope' must not carry a labeled event guard once labeled is split to full-ci.yml",
        )
        for job_id in ("linux", "windows", "macos"):
            job_block = extract_workflow_job_block(check_text, job_id)
            self.assertEqual(
                extract_job_property(job_block, "if"),
                "always() && !cancelled()",
                f"check.yml job {job_id!r} must run on non-cancelled runs via if: always() && !cancelled()",
            )
            job_text = "\n".join(job_block)
            self.assertNotIn("checks: read", job_text)
            self.assertNotIn("EVENT_ACTION:", job_text)
            self.assertNotIn("/check-runs?", job_text)

        full_ci_text = FULL_CI_WORKFLOW.read_text(encoding="utf-8")
        full_ci_pr_types = extract_trigger_types(extract_pull_request_trigger_block(full_ci_text))
        self.assertEqual(
            full_ci_pr_types,
            ["labeled"],
            "full-ci.yml must trigger only on pull_request labeled events",
        )
        self.assertNotIn("pull_request_target", full_ci_text)
        full_ci_job_ids = extract_workflow_job_ids(full_ci_text)
        self.assertEqual(full_ci_job_ids, ["full_ci"])
        full_ci_job = extract_workflow_job_block(full_ci_text, "full_ci")
        self.assertEqual(extract_job_property(full_ci_job, "name"), "full-ci")
        self.assertEqual(
            extract_job_property(full_ci_job, "if"),
            "github.event.pull_request.draft == false && github.event.label.name == 'full-ci'",
            "full-ci.yml caller job must guard on non-draft PRs and the 'full-ci' label",
        )
        self.assertEqual(
            extract_job_property(full_ci_job, "uses"),
            "./.github/workflows/check.yml",
            "full-ci.yml must reuse ./.github/workflows/check.yml via workflow_call",
        )
        assert_reusable_workflow_permissions_superset(
            self,
            full_ci_text,
            "full_ci",
            check_text,
            caller_name=FULL_CI_WORKFLOW.name,
            callee_name=CHECK_WORKFLOW.name,
        )

        opt_in_workflows = (
            (REPRO_WORKFLOW, "build", "run-repro"),
            (BENCHER_WORKFLOW, "bench", "run-bench"),
        )
        for workflow_path, job_id, label in opt_in_workflows:
            with self.subTest(workflow=workflow_path.name):
                text = workflow_path.read_text(encoding="utf-8")
                pr_types = extract_trigger_types(extract_pull_request_trigger_block(text))
                self.assertIn(
                    "labeled",
                    pr_types,
                    f"{workflow_path.name} pull_request.types must include labeled",
                )
                job_block = extract_workflow_job_block(text, job_id)
                expected_if = (
                    "github.event_name != 'pull_request' || "
                    "(github.event.pull_request.draft == false && "
                    f"((github.event.action == 'labeled' && github.event.label.name == '{label}') || "
                    f"(github.event.action != 'labeled' && contains(github.event.pull_request.labels.*.name, '{label}'))))"
                )
                self.assertEqual(
                    extract_job_property(job_block, "if"),
                    expected_if,
                    f"{workflow_path.name} job {job_id!r} must guard labeled events on {label!r} and non-draft PRs",
                )

    def test_gitleaks_workflow_scopes_pull_request_and_push_scans(self) -> None:
        text = GITLEAKS_WORKFLOW.read_text(encoding="utf-8")
        job_block = "\n".join(extract_workflow_job_block(text, "gitleaks"))

        self.assertIn("PR_BASE_SHA: ${{ github.event.pull_request.base.sha }}", job_block)
        self.assertIn("PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}", job_block)
        self.assertIn("PUSH_BEFORE_SHA: ${{ github.event.before }}", job_block)
        self.assertIn("PUSH_HEAD_SHA: ${{ github.sha }}", job_block)

        self.assertIn('if [ "${EVENT_NAME}" = "pull_request" ]; then', job_block)
        self.assertIn('args+=(--log-opts "${PR_BASE_SHA}..${PR_HEAD_SHA}")', job_block)

        self.assertIn('elif [ "${EVENT_NAME}" = "push" ]; then', job_block)
        self.assertIn("0000000000000000000000000000000000000000", job_block)
        self.assertIn('git cat-file -e "${PUSH_BEFORE_SHA}^{commit}"', job_block)
        self.assertIn('args+=(--log-opts "${PUSH_BEFORE_SHA}..${PUSH_HEAD_SHA}")', job_block)
        self.assertNotIn('EVENT_NAME}" = "workflow_dispatch"', job_block)

    def test_target_cache_jobs_use_daily_bucket_and_hash_unit_pruner(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        key_re = re.compile(r"^\s+key:\s*(?P<value>rust-target-.+?)\s*$")
        restore_re = re.compile(r"^\s+(?P<value>rust-target-.+?)\s*$")
        pruner_hash = "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')"
        manifest_hash = "hashFiles('Cargo.toml', 'crates/**/Cargo.toml')"

        scope_block = "\n".join(extract_workflow_job_block(check_text, "scope"))
        self.assertIn(
            "cache_bucket: ${{ steps.cache_bucket.outputs.date }}",
            scope_block,
            "scope job must expose cache_bucket output",
        )
        self.assertIn(
            "date -u +%Y-%m-%d",
            scope_block,
            "scope job must compute UTC YYYY-MM-DD cache bucket",
        )

        suite_workflows = [CHECK_WORKFLOW, CHECK_WORKFLOW.parent / "windows-checks.yml", CHECK_WORKFLOW.parent / "macos-checks.yml"]
        checked_jobs: set[str] = set()
        for wf_path in suite_workflows:
            wf_text = wf_path.read_text(encoding="utf-8")
            bucket_expr = "${{ needs.scope.outputs.cache_bucket }}" if wf_path == CHECK_WORKFLOW else "${{ inputs.cache_bucket }}"
            for job_id in extract_workflow_job_ids(wf_text):
                job_block = extract_workflow_job_block(wf_text, job_id)
                primary_keys = [
                    strip_yaml_scalar(match.group("value"))
                    for line in job_block
                    if (match := key_re.match(line))
                ]
                save_gate_tokens = (
                    "steps.target_cache.outputs.cache-hit != 'true'", "steps.restore_mtimes.outputs.needs_refresh == 'true'",
                    "steps.static_checks.outputs.duration_refresh == 'true'", "steps.build_archive.outputs.duration_refresh == 'true'",
                )
                has_cache_miss_save_gate = any(any(tok in line for tok in save_gate_tokens) for line in job_block)
                if not primary_keys or not has_cache_miss_save_gate:
                    continue

                checked_jobs.add(job_id)
                restore_entries: list[str] = []
                in_restore_keys = False
                restore_indent = 0
                for line in job_block:
                    stripped = line.strip()
                    if stripped.startswith("restore-keys:"):
                        in_restore_keys = True
                        restore_indent = len(line) - len(line.lstrip(" "))
                        continue
                    if in_restore_keys:
                        if not stripped:
                            continue
                        indent = len(line) - len(line.lstrip(" "))
                        if indent <= restore_indent:
                            in_restore_keys = False
                            continue
                        if match := restore_re.match(line):
                            restore_entries.append(match.group("value"))

                self.assertTrue(restore_entries, f"{wf_path.name} job {job_id!r} must define rust-target-* restore-keys")
                self.assertIn(pruner_hash, restore_entries[0], f"{wf_path.name} job {job_id!r} first restore-key must hash both pruner scripts: {restore_entries[0]}")
                if job_id in {"linux_build", "linux_static", "windows_build", "windows_static", "macos_build", "macos_clippy"}:
                    self.assertTrue(
                        restore_entries[0].endswith(f"${{{{ {manifest_hash} }}}}-{bucket_expr}-"),
                        f"{wf_path.name} job {job_id!r} first restore-key must end with manifest hash and cache bucket: {restore_entries[0]}",
                    )
                expected_linker_hash = (
                    "steps.windows_linker.outputs.rustflags_hash"
                    if (job_id.startswith("windows_") and job_id != "windows_static")
                    else None
                )
                if expected_linker_hash is not None:
                    self.assertIn(expected_linker_hash, restore_entries[0], f"{wf_path.name} job {job_id!r} first restore-key must include {expected_linker_hash}: {restore_entries[0]}")
                elif job_id == "windows_static":
                    self.assertNotIn("steps.windows_linker.outputs.rustflags_hash", restore_entries[0])

                job_text = "\n".join(job_block)
                for key_value in primary_keys:
                    with self.subTest(job_id=job_id):
                        self.assertNotIn("'crates/**/*.rs'", key_value, f"{wf_path.name} job {job_id!r} must not hash 'crates/**/*.rs' in its primary key: {key_value}")
                        self.assertIn(bucket_expr, key_value, f"{wf_path.name} job {job_id!r} must include the shared UTC cache bucket in its primary key: {key_value}")
                        if job_id in {"linux_build", "linux_static", "windows_build", "windows_static", "macos_build", "macos_clippy"}:
                            self.assertTrue(
                                key_value.endswith(f"{bucket_expr}-r${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}"),
                                f"{wf_path.name} job {job_id!r} primary key must append -r<run_id>-<run_attempt> after cache_bucket: {key_value}",
                            )
                        self.assertIn(pruner_hash, key_value, f"{wf_path.name} job {job_id!r} must hash both pruner scripts in its primary key: {key_value}")
                        if expected_linker_hash is not None:
                            self.assertIn(expected_linker_hash, key_value, f"{wf_path.name} job {job_id!r} must include {expected_linker_hash} in its primary key: {key_value}")
                        elif job_id == "windows_static":
                            self.assertNotIn("steps.windows_linker.outputs.rustflags_hash", key_value)
                        if job_id in {
                            "linux_secondary",
                            "windows_secondary_fault_build",
                            "windows_secondary_no_default_build",
                            "macos_secondary",
                        }:
                            self.assertIn(
                                "steps.lane_cache_key.outputs.manifest_hash",
                                key_value,
                                f"{wf_path.name} job {job_id!r} must scope its primary "
                                f"rust-target-* cache key to steps.lane_cache_key.outputs.manifest_hash: {key_value}",
                            )
                            self.assertIn(
                                "scripts/ci-scope-graph.py --repo-root . --lane-cache-hash",
                                job_text,
                                f"{wf_path.name} job {job_id!r} must compute lane_cache_key "
                                f"via scripts/ci-scope-graph.py --lane-cache-hash",
                            )
                        else:
                            self.assertIn(
                                manifest_hash,
                                key_value,
                                f"{wf_path.name} job {job_id!r} must hash Cargo manifests in its primary key: {key_value}",
                            )

        expected_jobs = {
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
            "macos_build",
            "macos_clippy",
            "macos_secondary",
        }
        self.assertTrue(
            expected_jobs.issubset(checked_jobs),
            f"expected all target-cache jobs {sorted(expected_jobs)} to be checked, "
            f"got {sorted(checked_jobs)}",
        )

        bencher_text = BENCHER_WORKFLOW.read_text(encoding="utf-8")
        self.assertGreaterEqual(
            bencher_text.count("'scripts/prune_target_cache_units.py'"),
            2,
            "bencher.yml push and pull_request path triggers must include scripts/prune_target_cache_units.py",
        )
        bench_block = extract_workflow_job_block(bencher_text, "bench")
        bench_keys = [
            strip_yaml_scalar(match.group("value"))
            for line in bench_block
            if (match := key_re.match(line))
        ]
        self.assertEqual(len(bench_keys), 1)
        self.assertIn(pruner_hash, bench_keys[0])
        self.assertNotIn("steps.linux_linker.outputs.rustflags_hash", bench_keys[0])
        bench_restores = [
            match.group("value")
            for line in bench_block
            if (match := restore_re.match(line)) and not line.strip().startswith("key:")
        ]
        self.assertTrue(bench_restores)
        self.assertIn(pruner_hash, bench_restores[0])
        self.assertNotIn("steps.linux_linker.outputs.rustflags_hash", bench_restores[0])

    def test_parsers_detect_filters_and_branch_styles(self) -> None:
        block_list_workflow = (
            "name: Demo\n"
            "on:\n"
            "  pull_request:\n"
            "    branches:\n"
            "      - 'main'\n"
            "    paths:\n"
            "      - 'crates/**'\n"
            "jobs:\n"
            "  demo:\n"
            "    name: Demo check\n"
            "    if: github.event.pull_request.draft == false\n"
        )
        pr_block = extract_pull_request_trigger_block(block_list_workflow)
        self.assertEqual(extract_trigger_branches(pr_block), ["main"])
        self.assertTrue(has_path_filters(pr_block))

        job_block = extract_workflow_job_block(block_list_workflow, "demo")
        self.assertEqual(extract_job_property(job_block, "name"), "Demo check")
        self.assertEqual(
            extract_job_property(job_block, "if"),
            "github.event.pull_request.draft == false",
        )

    def test_reusable_workflow_permission_superset_detects_missing_and_weaker_scopes(self) -> None:
        assert_reusable_workflow_permission_gap_detection(self)


class RulesetSyncContractTest(RulesetDriftAlertTestMixin, unittest.TestCase):
    def test_compliant_ruleset_has_no_drift(self) -> None:
        ruleset = _sample_compliant_ruleset()
        self.assertEqual(ruleset_sync.find_ruleset_drift(ruleset), [])

    def test_drift_detected_when_strict_status_checks_policy_is_enabled(self) -> None:
        for bad_value in (True, None):
            with self.subTest(strict_policy=bad_value):
                drifted = _sample_compliant_ruleset()
                drifted["rules"][2]["parameters"][
                    "strict_required_status_checks_policy"
                ] = bad_value
                drift = ruleset_sync.find_ruleset_drift(drifted)
                joined = "\n".join(drift)
                self.assertIn("strict_required_status_checks_policy", joined)
                self.assertIn("expected False", joined)
                self.assertIn(f"got {bad_value!r}", joined)

        missing = _sample_compliant_ruleset()
        del missing["rules"][2]["parameters"]["strict_required_status_checks_policy"]
        drift = ruleset_sync.find_ruleset_drift(missing)
        joined = "\n".join(drift)
        self.assertIn("strict_required_status_checks_policy", joined)
        self.assertIn("expected False, got None", joined)

    def test_drift_detected_for_missing_checks_and_missing_integration_id(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)", "integration_id": None},
        ]

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("check (linux)", joined)
        self.assertIn("check (windows)", joined)
        self.assertIn("integration_id=None", joined)
        self.assertIn("missing check 'check (macos apple silicon)'", joined)
        self.assertIn("missing check 'Gitleaks secret scan'", joined)
        self.assertIn("missing check 'Privacy & hygiene guard'", joined)

    def test_drift_detected_for_wrong_integration_id_and_extra_checks(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["required_status_checks"][0]["integration_id"] = 99999
        drifted["rules"][2]["parameters"]["required_status_checks"].append(
            {"context": "CodeQL", "integration_id": 15368}
        )

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("integration_id=99999", joined)
        self.assertIn("unexpected check 'CodeQL'", joined)

    def test_drift_detected_for_enforcement_target_and_non_check_rules(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["enforcement"] = "evaluate"
        drifted["conditions"]["ref_name"]["include"] = ["refs/heads/release"]
        drifted["rules"] = [drifted["rules"][2]]

        drift = ruleset_sync.find_ruleset_drift(drifted)
        joined = "\n".join(drift)
        self.assertIn("enforcement", joined)
        self.assertIn("~DEFAULT_BRANCH", joined)
        self.assertIn("missing required rule type 'deletion'", joined)
        self.assertIn("missing required rule type 'non_fast_forward'", joined)

    def test_build_payload_updates_checks_and_preserves_non_check_rules(self) -> None:
        live = _sample_compliant_ruleset()
        live["enforcement"] = "evaluate"
        live["conditions"]["ref_name"]["include"] = ["refs/heads/main"]
        live["rules"] = [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_linear_history"},
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "do_not_enforce_on_create": True,
                    "required_status_checks": [
                        {"context": "check (linux)"},
                        {"context": "check (windows)"},
                    ],
                },
            },
        ]

        payload = ruleset_sync.build_ruleset_update_payload(live)

        # Read-only response keys are omitted from PUT payload
        for readonly_key in ("id", "node_id", "source_type", "source", "_links", "created_at", "updated_at"):
            self.assertNotIn(readonly_key, payload)

        self.assertEqual(payload["name"], "main")
        self.assertEqual(payload["target"], "branch")
        self.assertEqual(payload["enforcement"], "active")
        self.assertEqual(payload["bypass_actors"], live["bypass_actors"])
        self.assertIn("~DEFAULT_BRANCH", payload["conditions"]["ref_name"]["include"])

        rule_types = [r["type"] for r in payload["rules"]]
        self.assertIn("deletion", rule_types)
        self.assertIn("non_fast_forward", rule_types)
        self.assertIn("required_linear_history", rule_types)

        status_rule = next(r for r in payload["rules"] if r["type"] == "required_status_checks")
        self.assertFalse(status_rule["parameters"]["strict_required_status_checks_policy"])
        self.assertTrue(status_rule["parameters"]["do_not_enforce_on_create"])
        self.assertEqual(
            status_rule["parameters"]["required_status_checks"],
            [
                {"context": "check (linux)", "integration_id": 15368},
                {"context": "check (windows)", "integration_id": 15368},
                {"context": "check (macos apple silicon)", "integration_id": 15368},
                {"context": "Gitleaks secret scan", "integration_id": 15368},
                {"context": "Privacy & hygiene guard", "integration_id": 15368},
                {"context": "Trunk integrity guard", "integration_id": 15368},
            ],
        )
        # Resulting payload satisfies drift check
        self.assertEqual(ruleset_sync.find_ruleset_drift(payload), [])

    def test_build_payload_creates_loose_status_checks_rule_when_missing(self) -> None:
        live = _sample_compliant_ruleset()
        live["rules"] = [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
        ]
        payload = ruleset_sync.build_ruleset_update_payload(live)
        status_rule = next(
            r for r in payload["rules"] if r["type"] == "required_status_checks"
        )
        self.assertIs(
            status_rule["parameters"]["strict_required_status_checks_policy"], False
        )
        self.assertEqual(ruleset_sync.find_ruleset_drift(payload), [])

    def test_cli_verify_fails_clearly_when_required_token_env_missing(self) -> None:
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True):
            with redirect_stderr(stderr):
                exit_code = ruleset_sync.main(
                    ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
                )

        self.assertEqual(exit_code, 1)
        output = stderr.getvalue()
        self.assertIn("RULESET_AUDIT_TOKEN", output)
        self.assertIn("administration: read", output)

    def test_cli_verify_reports_drift_and_repair_command(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["strict_required_status_checks_policy"] = True
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)"},
        ]
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", return_value=drifted),
            redirect_stderr(stderr),
        ):
            exit_code = ruleset_sync.main(
                ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
            )

        self.assertEqual(exit_code, 1)
        output = stderr.getvalue()
        self.assertIn("strict_required_status_checks_policy", output)
        self.assertIn("Expected strict_required_status_checks_policy: False", output)
        self.assertIn("Gitleaks secret scan", output)
        self.assertIn("Privacy & hygiene guard", output)
        self.assertIn("python3 scripts/automation/ruleset_sync.py --apply", output)

    def test_cli_verify_passes_for_compliant_ruleset(self) -> None:
        compliant = _sample_compliant_ruleset()
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", return_value=compliant),
            redirect_stdout(stdout),
        ):
            exit_code = ruleset_sync.main(
                ["--verify", "--token-env", "RULESET_AUDIT_TOKEN"]
            )

        self.assertEqual(exit_code, 0)
        self.assertIn("matches contract", stdout.getvalue())
        self.assertIn("strict_required_status_checks_policy=False", stdout.getvalue())

    def test_cli_apply_sends_put_payload_and_verifies_result(self) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["strict_required_status_checks_policy"] = True
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            {"context": "check (linux)"},
            {"context": "check (windows)"},
        ]
        updated = _sample_compliant_ruleset()
        captured_calls: list[tuple[str, dict | None]] = []

        def fake_request(method, **kwargs):
            captured_calls.append((method, kwargs.get("payload")))
            return drifted if method == "GET" else updated

        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GH_TOKEN": "write-token"}, clear=True),
            mock.patch.object(ruleset_sync, "github_ruleset_request", side_effect=fake_request),
            redirect_stdout(stdout),
        ):
            exit_code = ruleset_sync.main(["--apply"])

        self.assertEqual(exit_code, 0)
        self.assertEqual([method for method, _ in captured_calls], ["GET", "PUT"])
        put_payload = captured_calls[1][1]
        self.assertIsNotNone(put_payload)
        self.assertEqual(ruleset_sync.find_ruleset_drift(put_payload), [])
        self.assertIn("strict_required_status_checks_policy=False", stdout.getvalue())

    def test_mergify_blocks_failed_full_ci_caller_checks(self) -> None:
        assert_mergify_full_ci_guards(self, MERGIFY_CONFIG.read_text(encoding="utf-8"))

    def test_contributing_lists_all_expected_required_checks(self) -> None:
        text = CONTRIBUTING_DOC.read_text(encoding="utf-8")
        match = re.search(
            r"^- All required checks on `main`.*?(?=\n(?:- |## |\Z))",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            match,
            "CONTRIBUTING.md must document the required checks on `main`",
        )
        assert match is not None
        bullet_text = match.group(0)
        for check_name in EXPECTED_REQUIRED_CHECKS:
            with self.subTest(check=check_name):
                self.assertIn(
                    f"`{check_name}`",
                    bullet_text,
                    f"CONTRIBUTING.md required checks bullet is missing {check_name!r}",
                )

    def test_ruleset_sync_workflow_is_dispatch_only_read_only_top_level_and_environment_gated(
        self,
    ) -> None:
        self.assertTrue(RULESET_SYNC_WORKFLOW.is_file())
        text = RULESET_SYNC_WORKFLOW.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertEqual(set(triggers.keys()), {"workflow_dispatch"})

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("ruleset-sync.yml", text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("ruleset-sync.yml", text),
            [],
        )
        self.assertIn("contents: read", text)
        self.assertIsNone(
            re.search(r":\s*write\b", text),
            "ruleset-sync.yml must keep least-privilege read-only permissions and use environment-gated secret",
        )

        self.assertEqual(extract_workflow_job_ids(text), ["plan", "apply"])

        plan_text = "\n".join(extract_workflow_job_block(text, "plan"))
        self.assertIn("secrets.RULESET_AUDIT_TOKEN", plan_text)
        self.assertIn("--apply", plan_text)
        self.assertIn("--dry-run", plan_text)
        self.assertIn("--token-env RULESET_AUDIT_TOKEN", plan_text)
        self.assertIn("GITHUB_STEP_SUMMARY", plan_text)
        self.assertIn("actions/upload-artifact@", plan_text)
        self.assertNotIn("RULESET_SYNC_TOKEN", plan_text)

        apply_text = "\n".join(extract_workflow_job_block(text, "apply"))
        self.assertIn("needs: plan", apply_text)
        self.assertIn("if: ${{ inputs.apply == true }}", apply_text)
        self.assertIn("name: ruleset-remediation", apply_text)
        self.assertIn("secrets.RULESET_SYNC_TOKEN", apply_text)
        self.assertIn("--apply", apply_text)
        self.assertIn("--verify", apply_text)
        self.assertIn("--token-env RULESET_SYNC_TOKEN", apply_text)
        self.assertLess(
            apply_text.index("--apply"),
            apply_text.index("--verify"),
            "apply job must run --verify after --apply",
        )

    def test_ruleset_sync_workflow_plan_preflight_checks_remediation_environment(
        self,
    ) -> None:
        text = RULESET_SYNC_WORKFLOW.read_text(encoding="utf-8")
        plan_text = "\n".join(extract_workflow_job_block(text, "plan"))
        preflight_name = "Check ruleset-remediation environment prerequisite"
        self.assertIn(preflight_name, plan_text)
        self.assertLess(
            plan_text.index(preflight_name),
            plan_text.index("Generate dry-run ruleset sync plan"),
            "plan preflight must run before dry-run payload generation",
        )
        step_header, script = extract_workflow_step_script(plan_text, preflight_name)
        self.assertIn("RULESET_AUDIT_TOKEN: ${{ secrets.RULESET_AUDIT_TOKEN }}", step_header)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", step_header)
        self.assertNotIn("RULESET_SYNC_TOKEN", step_header)
        self.assertNotIn("RULESET_SYNC_TOKEN", script)
        assert_ruleset_plan_preflight_behavior(self, script)

    def test_ruleset_sync_workflow_apply_preflight_checks_missing_token_with_setup_guidance(
        self,
    ) -> None:
        text = RULESET_SYNC_WORKFLOW.read_text(encoding="utf-8")
        apply_text = "\n".join(extract_workflow_job_block(text, "apply"))
        preflight_name = "Verify RULESET_SYNC_TOKEN is configured"
        self.assertIn(preflight_name, apply_text)
        self.assertLess(
            apply_text.index(preflight_name),
            apply_text.index("Apply ruleset 29454572 updates"),
            "apply token preflight must run before applying ruleset updates",
        )
        step_header, script = extract_workflow_step_script(apply_text, preflight_name)
        self.assertIn("RULESET_SYNC_TOKEN: ${{ secrets.RULESET_SYNC_TOKEN }}", step_header)
        assert_ruleset_apply_preflight_behavior(self, script)

    def test_cli_apply_dry_run_missing_token_requests_read_permission(self) -> None:
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            redirect_stderr(stderr),
        ):
            exit_code = ruleset_sync.main(
                ["--apply", "--dry-run", "--token-env", "RULESET_AUDIT_TOKEN"]
            )

        self.assertEqual(exit_code, 1)
        output = stderr.getvalue()
        self.assertIn("RULESET_AUDIT_TOKEN", output)
        self.assertIn("administration: read", output)


if __name__ == "__main__":
    unittest.main()
