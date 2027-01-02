import fnmatch
import itertools
import json
import os
import re
import subprocess
import sys
import unittest

try:
    from scripts.automation.ci_scope_toolchain_contracts_test import CiScopeToolchainContractsMixin
    from scripts.automation.workflow_linker_hash_support import DRIFT_REFRESH_JOBS, static_drift_refresh_cache_clause, static_drift_refresh_prepare_clause
except ModuleNotFoundError:
    from ci_scope_toolchain_contracts_test import CiScopeToolchainContractsMixin
    from workflow_linker_hash_support import DRIFT_REFRESH_JOBS, static_drift_refresh_cache_clause, static_drift_refresh_prepare_clause

from ci_scope_test_support import (
    BASH,
    CHECK_WORKFLOW,
    CiScopeTestBase,
    GRAPH_HELPER,
    ROOT,
    SCRIPT,
    expected_check_outputs,
    git,
    parse_kv,
)
from ci_scope_macos_contracts_test import CiScopeMacosContractsMixin
from ci_scope_site_test import SiteCiScopeMixin
from ci_scope_workflow_actions_test import CiScopeWorkflowActionsMixin
from harness_helpers import check_workflow_suite_paths, read_check_workflow_suite_text


class CiScopeWorkflowContractsTest(
    CiScopeToolchainContractsMixin,
    CiScopeMacosContractsMixin,
    SiteCiScopeMixin,
    CiScopeWorkflowActionsMixin,
    CiScopeTestBase,
):
    def _get_tracked_non_crate_check_scopes(self) -> dict[str, dict[str, str]]:
        return self.get_tracked_non_crate_check_scopes()

    def test_classify_stdin_cache_pruning_scope(self) -> None:
        trigger_paths = (
            "scripts/prune-target-cache.py",
            "scripts/prune_target_cache.py",
            "scripts/prune_target_cache_units.py",
            "scripts/prune-gha-target-caches.py",
            "scripts/prune_gha_target_caches.py",
        )
        for path in trigger_paths:
            with self.subTest(trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "true")

        non_trigger_paths = (
            ".github/workflows/check.yml",
            "scripts/check.ps1",
            "scripts/check.sh",
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-cli/src/main.rs",
            "docs/architecture.md",
            "scripts/ci-scope.sh",
            "scripts/restore-git-mtime.py",
            ".github/workflows/codeql.yml",
        )
        for path in non_trigger_paths:
            with self.subTest(non_trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "false")

        # Empty input fails open to cache_pruning=true.
        self.assertEqual(self.run_classify_stdin("", mode="check")["cache_pruning"], "true")

    def test_check_workflow_scoped_cache_pruning_dry_run_contract(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)

        # Scope job must expose cache_pruning.
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn(
            "cache_pruning: ${{ steps.scope.outputs.cache_pruning }}",
            scope_body,
            "scope must expose cache_pruning output",
        )

        # All compile jobs must run Prepare & Prune with active-units,
        # while keeping Save target cache strictly main-push-only.
        for job_name in (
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
        ):
            with self.subTest(compile_job=job_name):
                body = self._extract_check_workflow_job_body(workflow_text, job_name)
                scope_ref = "inputs" if job_name.startswith(("windows_", "macos_")) else "needs.scope.outputs"
                pr_clause = f"(github.event_name == 'pull_request' && {scope_ref}.cache_pruning == 'true')"
                cache_gate = static_drift_refresh_cache_clause(job_name) if job_name in DRIFT_REFRESH_JOBS else "steps.target_cache.outputs.cache-hit != 'true'"
                static_full_scope_guard = f"{scope_ref}.fault == 'true' && {scope_ref}.no_default == 'true'" + (f" && {scope_ref}.doctest == 'true'" if job_name == "windows_static" else "")

                prep_match = re.search(
                    r"^      - name: Prepare target cache pruning\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prep_match, f"{job_name} missing Prepare target cache pruning")
                assert prep_match is not None
                self.assertIn(pr_clause, prep_match.group(1))
                if job_name in DRIFT_REFRESH_JOBS:
                    self.assertIn(f"({static_drift_refresh_prepare_clause(job_name)}) || {pr_clause}", prep_match.group(1))
                self.assertIn("--prepare", prep_match.group(1))
                self.assertIn("CARGO_ACTIVE_UNITS_FILE=", prep_match.group(1))
                self.assertIn("--skip-atime-rewind", prep_match.group(1))
                if job_name.startswith("linux_"):
                    self.assertIn('--active-units-file "${CARGO_ACTIVE_UNITS_FILE:-}"', body)
                if job_name.startswith("macos_"):
                    self.assertIn(': > "$active_units"', prep_match.group(1))
                    self.assertIn("scripts/cargo-tee-active-units.sh" if job_name == "macos_build" else "--message-format=json-render-diagnostics", body)
                prune_match = re.search(
                    r"^      - name: Prune stale target artifacts\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prune_match, f"{job_name} missing Prune stale target artifacts")
                assert prune_match is not None
                self.assertIn(pr_clause, prune_match.group(1))
                if job_name in ("linux_static", "windows_static"):
                    self.assertIn(f"(github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.aws_lc_prefix.outputs.valid == 'true' && {cache_gate} && {static_full_scope_guard}) || {pr_clause}", prune_match.group(1))
                self.assertIn("--active-units", prune_match.group(1))
                self.assertIn("--dry-run", prune_match.group(1))

                save_match = re.search(
                    r"^      - name: Save target cache\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(save_match, f"{job_name} missing Save target cache")
                assert save_match is not None
                save_if = next((line.strip() for line in save_match.group(1).splitlines() if line.strip().startswith("if:")), "")
                expected_save_if = f"if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.aws_lc_prefix.outputs.valid == 'true' && {cache_gate}"
                if job_name == "linux_static":
                    expected_save_if = f"if: (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.aws_lc_prefix.outputs.valid == 'true' && {cache_gate}"
                if job_name in ("linux_static", "windows_static"):
                    expected_save_if += f" && {static_full_scope_guard}"
                if job_name in ("linux_build", "windows_build", "macos_build", "windows_secondary_fault_build", "windows_secondary_no_default_build"):
                    expected_save_if += " && steps.prune_target_cache.outputs.should_save == 'true'"
                self.assertEqual(save_if, expected_save_if)

        for ro_job in ("windows_pr_core_build", "windows_e5", "macos_pr_core_build"):
            with self.subTest(read_only_prune_job=ro_job):
                ro_body = self._extract_check_workflow_job_body(workflow_text, ro_job)
                for needle in (
                    "- name: Prepare target cache pruning",
                    "--prepare --skip-atime-rewind",
                    "- name: Prune stale target artifacts",
                    "inputs.cache_pruning == 'true'",
                    "--dry-run",
                ):
                    self.assertIn(needle, ro_body)
                self.assertNotIn("- name: Save target cache", ro_body)

        bencher_text = (ROOT / ".github" / "workflows" / "bencher.yml").read_text(encoding="utf-8")
        for needle in ("--prepare --skip-atime-rewind", "CARGO_ACTIVE_UNITS_FILE=", "--message-format=json-render-diagnostics", "--active-units"):
            self.assertIn(needle, bencher_text)

        # Read-only PR dry-run cache pruning job must not request actions: write.
        dry_run_body = self._extract_check_workflow_job_body(
            workflow_text, "prune_target_caches_dry_run"
        )
        self.assertIn(
            "if: github.event_name == 'pull_request' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cache_pruning == 'true'",
            dry_run_body,
        )
        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            dry_run_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match)
        assert perm_match is not None
        perm_lines = {
            line.strip() for line in perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(
            perm_lines,
            {"actions: read", "contents: read", "pull-requests: read"},
        )
        self.assertNotIn("actions: write", dry_run_body)
        self.assertIn(
            "python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run --buildkit-max-mib 0",
            dry_run_body,
        )

        # Live prune_target_caches job must remain push-to-main only, isolate per run,
        # and guard against stale commits via --expected-head.
        live_prune_body = self._extract_check_workflow_job_body(
            workflow_text, "prune_target_caches"
        )
        self.assertIn(
            "if: always() && !cancelled() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            live_prune_body,
        )
        self.assertIn("group: prune-target-caches-${{ github.run_id }}", live_prune_body)
        self.assertIn("cancel-in-progress: false", live_prune_body)
        self.assertIn("EXPECTED_HEAD: ${{ github.sha }}", live_prune_body)
        self.assertIn(
            'python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --expected-head "$EXPECTED_HEAD" --buildkit-max-mib 0',
            live_prune_body,
        )

        # Linux aggregator must depend on and enforce prune_target_caches_dry_run.
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn("prune_target_caches_dry_run", linux_body)

    def test_check_mode_pr_secondary_lane_closures_against_real_workspace(self) -> None:
        cases = (
            ("sim_tests_only", ["crates/pqvcs-server-sim/tests/pr545.rs"], False, False, False, False),
            ("bench_crate_only", ["crates/pqvcs-bench/src/lib.rs"], False, False, False, False),
            ("hosted_service_no_doctest", ["crates/pqvcs-hosted-service/src/lib.rs"], False, False, False, False),
            ("hosted_store_no_doctest", ["crates/pqvcs-hosted-store/src/lib.rs"], False, False, False, False),
            ("sim_lib_no_doctest_dep", ["crates/pqvcs-server-sim/src/lib.rs"], False, False, False, False),
            ("concealment_doctest", ["crates/pqvcs-server-concealment/src/lib.rs"], False, False, True, True),
            ("server_ops_e5", ["crates/pqvcs-server-ops/src/lib.rs"], False, False, True, False),
            ("wire_test_support_dev_dep_of_e5_root", ["crates/pqvcs-wire-test-support/src/lib.rs"], False, False, True, False),
            ("sign_no_default_only", ["crates/pqvcs-sign/src/lib.rs"], False, True, False, False),
            ("cli_fault_and_no_default", ["crates/pqvcs-cli/src/main.rs"], True, True, False, False),
            ("kernel_fault_and_no_default_decoupled_from_e5", ["crates/pqvcs-kernel/src/lib.rs"], True, True, False, False),
            ("wire_all_closures", ["crates/pqvcs-wire/src/lib.rs"], True, True, True, True),
            ("sim_tests_plus_readme", ["crates/pqvcs-server-sim/tests/pr545.rs", "README.md"], False, False, False, False),
            ("bench_plus_sidecar_manifest", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/Cargo.toml"], False, False, False, False),
            ("bench_plus_sidecar_lock", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/Cargo.lock"], False, False, False, False),
            ("bench_plus_sidecar_src", ["crates/pqvcs-bench/src/lib.rs", "sidecars/sentry-telemetry/src/main.rs"], False, False, False, False),
            ("sim_tests_plus_ci_scope_fails_closed", ["crates/pqvcs-server-sim/tests/pr545.rs", "scripts/ci_scope_graph.py"], True, True, True, True),
        )
        for label, rel_paths, exp_fault, exp_no_default, exp_e5, exp_doctest in cases:
            expected = expected_check_outputs(
                True,
                False,
                sign_action=any(
                    p.startswith(("crates/pqvcs-sign/", "crates/pqvcs-kernel/"))
                    or p == "scripts/ci_scope_graph.py"
                    for p in rel_paths
                ),
                fault=exp_fault,
                no_default=exp_no_default,
                e5=exp_e5,
                doctest=exp_doctest,
            )
            with self.subTest(case=label):
                self.assertEqual(self.evaluate_check_pr_in_process(rel_paths), expected)
                if label in self._workspace_pr_shas:
                    out = self.run_gha_mode(
                        self._workspace_template_repo,
                        {
                            "EVENT_NAME": "pull_request",
                            "BASE_SHA": self._workspace_base_sha,
                            "HEAD_SHA": self._workspace_pr_shas[label],
                        },
                        mode="check",
                    )
                    self.assertEqual(out, expected)

    def test_check_mode_pr_doctest_enabled_crate_and_dev_dep_trigger_doctest_without_e5(self) -> None:
        repo, _ = self.init_workspace_repo()
        hosted_manifest = repo / "crates" / "pqvcs-hosted-service" / "Cargo.toml"
        hosted_manifest.write_text(
            hosted_manifest.read_text(encoding="utf-8").replace("doctest = false\n", ""),
            encoding="utf-8",
        )
        mutated_graph = self._ci_scope_graph.load_workspace_graph(repo)

        cases = (
            ("hosted_service_doctest", "crates/pqvcs-hosted-service/src/lib.rs"),
            ("sim_lib_dev_dep_of_doctest", "crates/pqvcs-server-sim/src/lib.rs"),
        )
        for label, rel_path in cases:
            with self.subTest(case=label):
                lanes = self._ci_scope_graph.classify_secondary_lanes_for_graph(
                    mutated_graph, [rel_path]
                )
                self.assertEqual(lanes, {"fault": False, "no_default": False, "e5": False, "doctest": True})

        # Verify end-to-end GHA check mode on the mutated workspace repo.
        git(repo, "add", "crates/pqvcs-hosted-service/Cargo.toml")
        git(repo, "commit", "-m", "enable doctests on pqvcs-hosted-service")
        base = git(repo, "rev-parse", "HEAD")
        target = repo / "crates/pqvcs-server-sim/src/lib.rs"
        target.write_text("// change sim_lib_dev_dep_of_doctest\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/src/lib.rs")
        git(repo, "commit", "-m", "sim_lib_dev_dep_of_doctest")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(
            out,
            expected_check_outputs(
                True,
                False,
                sign_action=False,
                fault=False,
                no_default=False,
                e5=False,
                doctest=True,
            ),
        )

    def test_check_mode_pr_fail_closed_triggers_and_graph_errors(self) -> None:
        fail_closed_cases = (
            ("root_cargo_toml", "Cargo.toml", False, True, True, False),
            ("cargo_lock", "Cargo.lock", False, True, True, False),
            ("rust_toolchain", "rust-toolchain.toml", False, True, True, False),
            ("cargo_config", ".cargo/config.toml", False, True, True, False),
            ("deny_toml", "deny.toml", False, True, True, False),
            ("supply_chain", "supply-chain/approved-graph.toml", False, True, True, False),
            ("check_sh", "scripts/check.sh", False, True, False, False),
            ("check_ps1", "scripts/check.ps1", False, False, True, False),
            ("check_workflow", ".github/workflows/check.yml", True, True, True, False),
            ("sidecar_other", "sidecars/other/src/main.rs", False, True, True, False),
            ("sidecar_other_manifest", "sidecars/other/Cargo.toml", False, True, True, False),
            ("unknown_crate_dir", "crates/pqvcs-unknown/src/lib.rs", False, True, True, False),
            ("unknown_top_level", "new-top-level/file.txt", False, True, True, False),
        )
        for label, rel_path, exp_actions, exp_linux_rust, exp_windows_rust, exp_cache_pruning in fail_closed_cases:
            expected = expected_check_outputs(
                True,
                exp_actions,
                linux_rust=exp_linux_rust,
                windows_rust=exp_windows_rust,
                cache_pruning=exp_cache_pruning,
                sign_action=True,
                fault=True,
                no_default=True,
                e5=True,
            )
            with self.subTest(case=label):
                self.assertEqual(self.evaluate_check_pr_in_process([rel_path]), expected)
                if label in self._workspace_pr_shas:
                    out = self.run_gha_mode(
                        self._workspace_template_repo,
                        {
                            "EVENT_NAME": "pull_request",
                            "BASE_SHA": self._workspace_base_sha,
                            "HEAD_SHA": self._workspace_pr_shas[label],
                        },
                        mode="check",
                    )
                    self.assertEqual(out, expected)

        # Explicit subprocess CLI contract checks for scripts/ci-scope-graph.py:
        # valid invocation stdout format and non-zero exit on invalid CLI / missing manifest.
        with self.subTest(case="graph_cli_valid"):
            graph_ok = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                input="crates/pqvcs-bench/src/lib.rs\nREADME.md\n",
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(
                parse_kv(graph_ok.stdout),
                {
                    "fault": "false", "no_default": "false", "e5": "false", "doctest": "false",
                    "sign_action": "false", "verify_proof_action": "false", "verify_provenance_action": "false",
                    "ord_tui": "false", "ord_mcp": "false", "vscode_extension": "false", "neovim_plugin": "false", "appliance_container": "false",
                    "static_clippy_packages": "pqvcs-bench", "no_default_clippy": "false", "sign_https_clippy": "false", "firewall_provenance_clippy": "false",
                    "windows_pr_core": "false", "windows_static": "false", "macos_pr_core": "false", "macos_clippy": "false", "cli_smoke": "false", "linux_test_packages": "pqvcs-bench", "linux_shard_matrix": "[1]", "linux_shard_count": "1", "windows_pr_core_packages": "all", "windows_pr_core_shard_matrix": "[1,2,3,4,5,6]", "windows_pr_core_shard_count": "6", "macos_pr_core_packages": "all", "macos_pr_core_shard_matrix": "[1,2]", "macos_pr_core_shard_count": "2",
                },
            )

        with self.subTest(case="graph_cli_invalid_repo_root"):
            graph_err = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(self.tmp_root / "missing")],
                input="crates/pqvcs-bench/src/lib.rs\n",
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(graph_err.returncode, 0)

        # Malformed root Cargo.toml on an isolated crate PR must fail closed.
        # Copy the read-only workspace fixture so mutation stays isolated.
        repo, base = self.init_workspace_repo()
        (repo / "Cargo.toml").write_text("[workspace\nbroken toml\n", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": self._workspace_pr_shas["sim_tests_only"],
            },
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

    def test_check_mode_push_scoping_and_fail_closed_events(self) -> None:
        repo = self._workspace_template_repo
        base = self._workspace_base_sha
        head = self._workspace_pr_shas["sim_tests_only"]

        # Linear push to main with an isolated crate change scopes secondary lanes via ci-scope-graph.py.
        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": base,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        push_out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "901",
            },
            mode="check",
        )
        self.assertEqual(push_out, expected_check_outputs(True, False, sign_action=False, fault=False, no_default=False, e5=False, doctest=False))

        # workflow_dispatch and schedule always fail closed with all secondary lanes and doctests enabled.
        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": event, "BASE_SHA": head, "HEAD_SHA": head},
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(True, True, cache_pruning=True, fault=True, no_default=True, e5=True, doctest=True),
                )

    def test_static_jobs_check_preinstalled_cargo_deny_before_cache(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        setup_step = re.search(
            r"^      - name: Setup CI tools\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(setup_step, "missing Setup CI tools step in linux_static")
        assert setup_step is not None
        setup_lines = {line.strip() for line in setup_step.group(1).splitlines()}
        self.assertIn("if: needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true'", setup_lines)
        self.assertIn("uses: ./actions/setup-ci-tools", setup_lines)
        self.assertNotIn("save:", setup_step.group(1))
        for obsolete in ("Restore cargo-deny cache", "Save cargo-deny cache", "Install cargo-deny"):
            self.assertNotIn(obsolete, linux_body)
        action_text = (ROOT / "actions" / "setup-ci-tools" / "action.yml").read_text(encoding="utf-8")
        self.assertIn('cargo-deny --version 2>/dev/null)" == "cargo-deny 0.22.3"*', action_text)
        self.assertIn("tool: cargo-deny@0.22.3", action_text)
        self.assertNotIn("cargo-deny", self._extract_check_workflow_job_body(workflow_text, "windows_static"))

    def test_static_jobs_cache_cargo_deny_advisory_db(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)
        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        restore_pos = linux_body.find("- name: Restore cargo-deny advisory-db cache")
        run_pos = linux_body.find("- name: Run Linux static checks")
        save_pos = linux_body.find("- name: Save cargo-deny advisory-db cache")
        self.assertGreater(restore_pos, -1)
        self.assertGreater(run_pos, restore_pos)
        self.assertGreater(save_pos, run_pos)
        restore_step = re.search(r"^      - name: Restore cargo-deny advisory-db cache\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        assert restore_step is not None
        restore_lines = {line.strip() for line in restore_step.group(1).splitlines()}
        self.assertIn("id: cargo_deny_advisory_db_cache", restore_lines)
        self.assertIn("if: (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && runner.environment == 'github-hosted'", restore_lines)
        self.assertIn("path: ~/.cargo/advisory-dbs", restore_lines)
        self.assertIn("key: cargo-deny-advisory-db-${{ runner.os }}-${{ runner.arch }}-${{ needs.scope.outputs.cache_bucket }}", restore_lines)
        self.assertIn("cargo-deny-advisory-db-${{ runner.os }}-${{ runner.arch }}-", restore_lines)
        save_step = re.search(r"^      - name: Save cargo-deny advisory-db cache\n(.*?)(?=^      - |\Z)", linux_body, flags=re.MULTILINE | re.DOTALL)
        assert save_step is not None
        save_lines = {line.strip() for line in save_step.group(1).splitlines()}
        self.assertIn("if: (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cargo_deny_advisory_db_cache.outputs.cache-hit != 'true'", save_lines)
        self.assertIn("path: ~/.cargo/advisory-dbs", save_lines)
        self.assertIn("key: ${{ steps.cargo_deny_advisory_db_cache.outputs.cache-primary-key }}", save_lines)
        windows_body = self._extract_check_workflow_job_body(workflow_text, "windows_static")
        self.assertNotIn("advisory-db", windows_body)

    def test_non_rust_paths_and_static_scripts_scope_and_allowlist(self) -> None:
        non_rust_paths = (
            "infra/pulumi/.gitignore",
            "infra/pulumi/Pulumi.dev.yaml",
            "infra/pulumi/Pulumi.yaml",
            "infra/pulumi/esc/ordinality-dev.yaml",
            "infra/pulumi/index.ts",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/package.json",
            "infra/pulumi/policy/PulumiPolicy.yaml",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
            "scripts/install-ord.ps1",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/badges/license-apache-2.0.svg", ".github/npm-tools/package.json", ".github/scip/js/tsconfig.json",
            "Dockerfile",
            ".dockerignore",
            ".devcontainer/devcontainer.json",
            "examples/ci/sign-release.yml",
            "examples/ci/verify-proofs.yml",
            "actions/compare-repro-records/action.yml",
            "actions/verify-proof/action.yml",
            "actions/verify-proof/run.sh",
            "deploy/helm/ordinality-appliance/Chart.yaml",
            "editors/vscode/package.json",
        )
        static_script_paths = (
            "scripts/naming-guard.py",
            "scripts/naming-guard-baseline.json",
            "scripts/check-no-path-attrs.py",
            "scripts/check-wildcard-reexports.py",
            "scripts/test_check_wildcard_reexports.py",
            "scripts/wildcard-ratchet-baseline.json",
            "scripts/rust_lexer.py",
            "scripts/check-python-imports.py",
            "scripts/test_check_python_imports.py",
            "scripts/check-cli-mldsa-cfg.py",
            "scripts/check-file-size-ratchet.py",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/check-visibility-ratchet.py",
            "scripts/visibility-ratchet-baseline.json",
            "scripts/check-cli-docs-coverage.py",
            "scripts/artifact_schema_fixtures.py",
            "scripts/onramp_schema_fixtures.py",
            "scripts/test_artifact_schemas.py",
            "scripts/test_artifact_schemas_batch.py",
            "scripts/validate_artifact_schemas.py",
            "scripts/test_doc_honesty.py",
        )
        rust_coupled_static_script_paths = ("scripts/prune-target-cache.py", "scripts/prune_target_cache_units.py")
        linux_rust_static_script_paths = (
            "scripts/check_fmt.py", "scripts/test_check_fmt.py",
            "scripts/check-feature-parity.py", "scripts/check_feature_parity.py", "scripts/test_check_feature_parity.py",
            "scripts/update-third-party-notice.py", "scripts/update_third_party_notice.py",
        )

        # Empty diff must fail open to static_scripts=true, linux_rust_static=true, cli_smoke=true, conformance_static=true, docs_static=true, and binary_replay=true as well.
        for mode in ("check", "codeql"):
            empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
            self.assertEqual({k: empty_out[k] for k in ("static_scripts", "linux_rust_static", "cli_smoke", "conformance_static", "docs_static", "binary_replay", "rust")}, {"static_scripts": "true", "linux_rust_static": "true", "cli_smoke": "true", "conformance_static": "true", "docs_static": "true", "binary_replay": "true", "rust": "true"})

        for path in non_rust_paths:
            for mode in ("check", "codeql"):
                with self.subTest(non_rust_path=path, mode=mode):
                    out = self.run_classify_stdin(f"{path}\n", mode=mode, include_metadata=True)
                    self.assertEqual({k: out[k] for k in ("rust", "linux_rust", "windows_rust", "static_scripts", "deps")}, {"rust": "false", "linux_rust": "false", "windows_rust": "false", "static_scripts": "false", "deps": "false"})

        for path in static_script_paths:
            with self.subTest(static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("static_scripts", "rust", "linux_rust", "windows_rust", "deps", "tier")}, {"static_scripts": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "tier": "automation"})
                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual((out_codeql["static_scripts"], out_codeql["rust"]), ("true", "false"))

        for path in rust_coupled_static_script_paths:
            with self.subTest(rust_coupled_static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("static_scripts", "rust", "linux_rust", "windows_rust", "deps", "tier")}, {"static_scripts": "true", "rust": "true", "linux_rust": "true", "windows_rust": "false", "deps": "false", "tier": "automation"})
                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual((out_codeql["static_scripts"], out_codeql["rust"]), ("true", "false"))
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        for path in linux_rust_static_script_paths:
            with self.subTest(linux_rust_static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("static_scripts", "linux_rust_static", "rust", "linux_rust", "windows_rust", "macos_rust", "deps", "tier")}, {"static_scripts": "true", "linux_rust_static": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "deps": "false", "tier": "automation"})
                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual((out_codeql["static_scripts"], out_codeql["rust"]), ("true", "false"))
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        # All non-Rust paths and the 16 pure Python/JSON static guardrail paths must remain allowlisted
        # in ci-scope-graph.py when paired with a crate-local change that needs no secondary lanes.
        for path in (*non_rust_paths, *static_script_paths):
            with self.subTest(graph_allowlist_path=path):
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        # Preserve existing Rust coverage for artifacts/* and scope standalone sidecars/sentry-telemetry/Cargo.{toml,lock}.
        artifact_out = self.run_classify_stdin("artifacts/m5-handoff/m5-handoff-packet.schema.json\n", mode="check", include_metadata=True)
        self.assertEqual({k: artifact_out[k] for k in ("rust", "linux_rust", "windows_rust", "static_scripts")}, {"rust": "true", "linux_rust": "true", "windows_rust": "true", "static_scripts": "false"})

        for sidecar_manifest, expected_tier in (("sidecars/sentry-telemetry/Cargo.toml", "automation"), ("sidecars/sentry-telemetry/Cargo.lock", "docs")):
            with self.subTest(sidecar_manifest=sidecar_manifest):
                out = self.run_classify_stdin(f"{sidecar_manifest}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out[k] for k in ("sentry_sidecar", "docs_static", "deps", "rust", "linux_rust", "windows_rust", "macos_rust", "tier")}, {"sentry_sidecar": "true", "docs_static": "true", "deps": "false", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "tier": expected_tier})
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", sidecar_manifest]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        for ord_tui_path, expected_tier in (("sidecars/ord-tui/src/main.rs", "docs"), ("sidecars/ord-tui/Cargo.toml", "automation"), ("sidecars/ord-tui/Cargo.lock", "docs")):
            with self.subTest(ord_tui_path=ord_tui_path):
                out_check = self.run_classify_stdin(f"{ord_tui_path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("docs_static", "static_scripts", "deps", "rust", "linux_rust", "windows_rust", "macos_rust", "tier")}, {"docs_static": "true", "static_scripts": "false", "deps": "false", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "tier": expected_tier})
                out_codeql = self.run_classify_stdin(f"{ord_tui_path}\n", mode="codeql", include_metadata=True)
                self.assertEqual({k: out_codeql[k] for k in ("rust", "linux_rust", "windows_rust", "deps")}, {"rust": "true", "linux_rust": "true", "windows_rust": "true", "deps": "false"})
                self.assertEqual(self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", ord_tui_path]), {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"})

        # Verify GHA check mode emits static_scripts=true on static-script-only and mixed PR diffs.
        repo, base = self._workspace_template_repo, self._workspace_base_sha
        for pr_key, expected in (
            ("static_only", {"static_scripts": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "tier": "automation", "fault": "false", "no_default": "false", "e5": "false"}),
            ("static_plus_crate", {"static_scripts": "true", "rust": "true", "linux_rust": "true", "windows_rust": "true", "tier": "crate-local", "fault": "false", "no_default": "false", "e5": "false"}),
            ("sidecar_cargo", {"sentry_sidecar": "true", "docs_static": "true", "rust": "false", "linux_rust": "false", "windows_rust": "false", "macos_rust": "false", "fault": "false", "no_default": "false", "e5": "false", "doctest": "false"}),
        ):
            with self.subTest(gha_pr=pr_key):
                gha = self.run_gha_mode(repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": self._workspace_pr_shas[pr_key]}, mode="check", include_metadata=True)
                self.assertEqual({k: gha[k] for k in expected}, expected)

    def test_tracked_non_crate_files_allowlist_parity(self) -> None:
        graph = self._ci_scope_graph
        tracked_scopes = self._get_tracked_non_crate_check_scopes()
        self.assertGreater(len(tracked_scopes), 0)

        missing_from_allowlist: list[str] = []
        fail_closed_leaks: list[str] = []
        unexpected_allowlisted: list[str] = []
        for path, scoped in tracked_scopes.items():
            is_non_rust = scoped["rust"] == "false" and scoped["deps"] == "false" and scoped["binary_replay"] == "false"
            in_fail_closed = graph._matches_any(path, graph.FAIL_CLOSED_PATTERNS)
            in_allowlist = graph._matches_any(path, graph.NON_RUST_ALLOWLIST_PATTERNS)
            in_replay = graph._matches_any(path, graph.E5_BINARY_REPLAY_PATTERNS)
            in_fixture = graph._match_single_crate_fixture(path) is not None
            if is_non_rust:
                if in_fail_closed:
                    if self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]) != {"fault": "true", "no_default": "true", "e5": "true", "doctest": "true"}:
                        fail_closed_leaks.append(path)
                elif not in_allowlist or self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", path]) != {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"}:
                    missing_from_allowlist.append(path)
            elif in_allowlist and not in_fail_closed and not in_replay and not in_fixture:
                unexpected_allowlisted.append(path)

        self.assertEqual(missing_from_allowlist, [], "Non-Rust tracked files missing from NON_RUST_ALLOWLIST_PATTERNS in scripts/ci-scope-graph.py")
        self.assertEqual(fail_closed_leaks, [], "FAIL_CLOSED_PATTERNS files did not fail closed in scripts/ci-scope-graph.py")
        self.assertEqual(unexpected_allowlisted, [], "Rust/deps/replay tracked files matched NON_RUST_ALLOWLIST_PATTERNS")

        expected_ci_config_paths = (
            ".config/windows-shard-weights.json",
            ".config/linux-shard-weights.json",
            ".config/macos-shard-weights.json",
            ".config/nextest.toml",
            ".config/nextest-archive-bins.txt",
            "actions/configure-windows-lld-link/action.yml",
            "scripts/prune-target-cache.py",
            "scripts/prune_target_cache.py",
            "scripts/prune_target_cache_units.py", "scripts/ci-target-rebuilt.py",
            "scripts/check_sh/ci_modes.sh", "scripts/check_ps1/sharding.ps1", "scripts/macos-pr-core-build.sh",
            "scripts/cargo-env.sh",
            "scripts/cargo-tee-active-units.sh",
            "scripts/cargo-tee-active-units.cmd",
            "scripts/cargo_tee_active_units.py",
            "scripts/sccache-probe.ps1",
            "scripts/aws-lc-prefix.py", "scripts/aws_lc_prefix.py",
            "scripts/zstd-prefix.py", "scripts/zstd_prefix.py",
            "scripts/generate-firewall-graph.py", "scripts/generate_firewall_graph.py",
            "scripts/partition-nextest-archive.py", "scripts/partition_nextest_archive.py", "scripts/partition_nextest_archive_io.py",
            "actions/batch-upload-artifacts/*", "actions/cargo-registry-cache/*", "actions/disable-windows-defender/*", "actions/download-artifact-retry/*",
            "actions/export-gha-cache-env/*",
            "actions/restore-aws-lc-prefix/*", "actions/restore-zstd-prefix/*",
            "actions/setup-ci-tools/*", "actions/setup-rust-toolchain/*",
        )
        self.assertEqual(graph.NON_SECONDARY_CI_CONFIG_PATTERNS, expected_ci_config_paths)
        for ci_cfg_path in expected_ci_config_paths:
            with self.subTest(ci_config_allowlist_path=ci_cfg_path):
                self.assertFalse(graph._matches_any(ci_cfg_path, graph.NON_RUST_ALLOWLIST_PATTERNS), f"{ci_cfg_path} must stay disjoint from NON_RUST_ALLOWLIST_PATTERNS")
                self.assertFalse(graph._matches_any(ci_cfg_path, graph.FAIL_CLOSED_PATTERNS), f"{ci_cfg_path} must stay disjoint from FAIL_CLOSED_PATTERNS")
                scoped = self.run_classify_stdin(f"{ci_cfg_path}\n", mode="check", include_metadata=True)
                self.assertEqual(scoped["rust"], "true")
                self.assertEqual(
                    self.classify_graph_in_process([ci_cfg_path]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )
                self.assertEqual(
                    self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", ci_cfg_path]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

        for lint_cfg_path in ("rustfmt.toml", "clippy.toml"):
            with self.subTest(lint_config_path=lint_cfg_path):
                out_check = self.run_classify_stdin(f"{lint_cfg_path}\n", mode="check", include_metadata=True)
                self.assertEqual({k: out_check[k] for k in ("rust", "linux_rust", "linux_rust_static", "windows_rust", "macos_rust", "deps")}, {"rust": "false", "linux_rust": "false", "linux_rust_static": "true", "windows_rust": "false", "macos_rust": "false", "deps": "false"})
                self.assertEqual(self.run_classify_stdin(f"{lint_cfg_path}\n", mode="codeql", include_metadata=True)["rust"], "false")
                self.assertEqual(graph.classify_action_lanes_for_graph(self._workspace_graph, [lint_cfg_path]), {"sign_action": False, "verify_proof_action": False, "verify_provenance_action": False})
                self.assertTrue(graph.compute_worker_plan(ROOT, [lint_cfg_path]).fail_closed)

        for script_path, target_flag in (("scripts/sccache-probe.sh", "automation"), ("scripts/onramp-action-test.sh", "sign_action")):
            out = self.run_classify_stdin(f"{script_path}\n", mode="check", include_metadata=True)
            self.assertEqual({k: out[k] for k in (target_flag, "rust", "linux_rust", "linux_rust_static", "cli_smoke", "macos_rust", "macos_specific", "deps")}, {target_flag: "true", "rust": "false", "linux_rust": "false", "linux_rust_static": "false", "cli_smoke": "false", "macos_rust": "false", "macos_specific": "false", "deps": "false"})

        for helper_path in (
            "scripts/generate-firewall-graph.py",
            "scripts/generate_firewall_graph.py",
            "actions/cargo-registry-cache/action.yml",
            "actions/export-gha-cache-env/action.yml",
            "actions/export-gha-cache-env/index.js",
            "actions/restore-aws-lc-prefix/action.yml", "actions/restore-zstd-prefix/action.yml",
            "actions/setup-ci-tools/action.yml",
        ):
            with self.subTest(automation_helper_path=helper_path):
                self.assertEqual(
                    self.classify_graph_in_process([helper_path]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )
                self.assertEqual(
                    graph.classify_action_lanes_for_graph(self._workspace_graph, [helper_path]),
                    {"sign_action": False, "verify_proof_action": False, "verify_provenance_action": False},
                )

        self.assertEqual(
            self.classify_graph_in_process(["docs/onramp/format.md"]),
            {"fault": "false", "no_default": "true", "e5": "false", "doctest": "false"},
        )
        self.assertEqual(
            self.classify_graph_in_process(["artifacts/m5-handoff/m5-handoff-packet.schema.json"]),
            {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
        )

        for synced_script in (
            "scripts/naming-guard.py",
            "scripts/naming-guard-baseline.json",
            "scripts/diff-pe-summary.py",
            "scripts/prune-gha-target-caches.py",
            "scripts/stitch_loop_sync.py",
            "scripts/update-windows-shard-weights.py",
        ):
            with self.subTest(synced_script=synced_script):
                self.assertEqual(
                    self.classify_graph_in_process(["crates/pqvcs-bench/src/lib.rs", synced_script]),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

        self.assertEqual(
            self.classify_graph_in_process(["crates/pqvcs-server-ops/src/lib.rs", "scripts/naming-guard-baseline.json"]),
            {"fault": "false", "no_default": "false", "e5": "true", "doctest": "false"},
        )

    def test_tracked_scripts_no_unlisted_fallthrough(self) -> None:
        tracked_scopes = self._get_tracked_non_crate_check_scopes()
        self.assertGreater(len(tracked_scopes), 0)

        # Cross-OS Rust/workspace/tooling files outside crates/ that intentionally trigger
        # all three OS Rust lanes (with macos_specific=false).
        intentional_all_os_fallthrough = {
            ".cargo/config.toml",
            ".config/nextest.toml",
            ".github/workflows/check.yml",
            "Cargo.lock",
            "Cargo.toml", *(f"actions/batch-upload-artifacts/{p}" for p in (".gitignore", "action.yml", "dist/index.cjs", "package-lock.json", "package.json", "src/build.mjs", "src/index.mjs", "src/uploader.mjs", "test/uploader.test.mjs")),
            "actions/cargo-registry-cache/action.yml", "actions/download-artifact-retry/action.yml",
            "actions/export-gha-cache-env/action.yml",
            "actions/export-gha-cache-env/index.js",
            "actions/restore-aws-lc-prefix/action.yml", "actions/restore-zstd-prefix/action.yml",
            "actions/setup-ci-tools/action.yml",
            "actions/setup-rust-toolchain/action.yml",
            "docs/m4/operations-guide.md",
            "rust-toolchain.toml",
            "scripts/generate-firewall-graph.py", "scripts/generate_firewall_graph.py",
            "scripts/partition-nextest-archive.py", "scripts/partition_nextest_archive.py", "scripts/partition_nextest_archive_io.py",
        }
        actual_all_os_fallthrough: set[str] = set()
        for path, scoped in tracked_scopes.items():
            # Artifact schemas are explicitly classified as all-OS Rust fixture paths.
            if fnmatch.fnmatchcase(path, "artifacts/*/*.schema.json"):
                continue
            if (
                scoped["linux_rust"] == "true"
                and scoped["windows_rust"] == "true"
                and scoped["macos_rust"] == "true"
                and scoped["macos_specific"] == "false"
            ):
                actual_all_os_fallthrough.add(path)

        self.assertEqual(
            actual_all_os_fallthrough,
            intentional_all_os_fallthrough,
            "Tracked non-crate files fell through to the all-OS wildcard branch in scripts/ci-scope.sh; "
            "classify new paths explicitly in scripts/ci-scope.sh and scripts/ci_scope_graph.py "
            "or document why they require cross-OS Rust checks",
        )

        # Unknown/untracked paths must still fail closed via the `*)` wildcard branch.
        for sentinel in (
            "scripts/__unlisted_fallthrough_sentinel__.sh",
            "__unlisted_top_level_sentinel__/file.txt",
        ):
            with self.subTest(sentinel=sentinel):
                unknown_out = self.run_classify_stdin(
                    f"{sentinel}\n",
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(
                    {
                        k: unknown_out[k]
                        for k in (
                            "rust", "linux_rust", "windows_rust", "macos_rust",
                            "macos_specific", "static_scripts", "automation", "tier", "affected_crates",
                        )
                    },
                    {
                        "rust": "true", "linux_rust": "true", "windows_rust": "true", "macos_rust": "true",
                        "macos_specific": "false", "static_scripts": "false", "automation": "true",
                        "tier": "high-risk-core",
                        "affected_crates": "",
                    },
                )

    def _expand_check_workflow_job_names(self, workflow_text: str) -> list[str]:
        jobs_section = workflow_text.split("\njobs:\n", 1)[1]
        full_outputs = expected_check_outputs(True, True)
        dynamic_matrix_values = {
            "linux_shard_matrix": [1, 2, 3, 4], "linux_secondary_lanes": json.loads(full_outputs["linux_secondary_lanes"]), "windows_pr_core_shard_matrix": [1, 2, 3, 4, 5, 6], "macos_pr_core_shard_matrix": [1, 2],
            "macos_secondary_lanes": json.loads(full_outputs["linux_secondary_lanes"]),
            "windows_secondary_lanes": json.loads(full_outputs["windows_secondary_lanes"]),
        }
        expanded: list[str] = []
        for match in re.finditer(
            r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            jobs_section,
            flags=re.MULTILINE | re.DOTALL,
        ):
            job_id, body = match.group(1), match.group(2)
            if job_id == "scope":
                continue
            name_match = re.search(r"^    name:\s*(.+)$", body, flags=re.MULTILINE)
            template = name_match.group(1).strip().strip("'\"") if name_match else job_id
            matrix_match = re.search(r"^      matrix:\n((?:        .*\n)+)", body, flags=re.MULTILINE)
            if not matrix_match:
                self.assertNotIn("${{", template, f"unexpanded expression in job {job_id}: {template}")
                expanded.append(template)
                continue
            axes: list[tuple[str, list[str]]] = []
            for line in matrix_match.group(1).splitlines():
                axis_match = re.match(r"^        ([A-Za-z0-9_-]+):\s*(.+)$", line)
                if not axis_match:
                    continue
                key, raw_val = axis_match.group(1), axis_match.group(2).strip()
                scope_out_match = re.search(r"(?:needs\.scope\.outputs|inputs)\.([A-Za-z0-9_]+)", raw_val)
                if scope_out_match:
                    out_name = scope_out_match.group(1)
                    self.assertIn(out_name, dynamic_matrix_values, f"unknown dynamic matrix output {out_name}")
                    axes.append((key, [str(v) for v in dynamic_matrix_values[out_name]]))
                elif raw_val.startswith("[") and raw_val.endswith("]"):
                    axes.append((key, [str(v) for v in json.loads(raw_val)]))
                else:
                    self.fail(f"unsupported matrix definition for {job_id}.{key}: {raw_val}")
            for combo in itertools.product(*(vals for _, vals in axes)):
                job_name = template
                for (key, _), val in zip(axes, combo):
                    job_name = job_name.replace(f"${{{{ matrix.{key} }}}}", val)
                self.assertNotIn("${{", job_name, f"unexpanded expression in job {job_id}: {job_name}")
                expanded.append(job_name)
        return expanded

    def _find_unmapped_check_workflow_jobs(self, workflow_text: str) -> tuple[list[str], list[str]]:
        expanded = self._expand_check_workflow_job_names(workflow_text)
        script_text = SCRIPT.read_text(encoding="utf-8")
        fn_match = re.search(
            r"^(reset_forced_scope_flags\(\)\s*\{.*?^map_failed_job_to_flags\(\)\s*\{.*?^\})",
            script_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(fn_match, "could not extract map_failed_job_to_flags from scripts/ci-scope.sh")
        assert fn_match is not None
        probe = (
            fn_match.group(1)
            + "\nmode=check\n"
            + 'while IFS= read -r job_name; do\n'
            + '  [[ -z "$job_name" ]] && continue\n'
            + '  reset_forced_scope_flags\n'
            + '  if ! map_failed_job_to_flags "$job_name"; then printf "%s\\n" "$job_name"; fi\n'
            + "done\n"
        )
        res = subprocess.run(
            [BASH, "-euo", "pipefail", "-c", probe],
            input="\n".join(expanded) + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
        unmapped = [line for line in res.stdout.splitlines() if line]
        return expanded, unmapped

    def test_check_workflow_jobs_map_in_ci_scope(self) -> None:
        expanded, unmapped = [], []
        for p in check_workflow_suite_paths(ROOT):
            exp, unm = self._find_unmapped_check_workflow_jobs(p.read_text(encoding="utf-8"))
            expanded.extend(exp); unmapped.extend(unm)
        self.assertGreaterEqual(len(expanded), 52)
        for required_job in ("check (macos build)", "check (macos clippy)", "check (macos shard 1)", "check (macos FaultInjection)", "check (macos NoDefaultBackend)", "check (macos apple silicon)", "check (windows NoDefaultTests build)", "check (windows NoDefaultTests shard 1/2)"):
            self.assertIn(required_job, expanded)
        self.assertEqual(unmapped, [], f"unmapped check.yml jobs in map_failed_job_to_flags: {unmapped}")

        synthetic_workflow = (
            CHECK_WORKFLOW.read_text(encoding="utf-8")
            + "\n  synthetic_unmapped:\n"
            + "    name: check (synthetic unmapped lane)\n"
            + "    runs-on: ubuntu-latest\n"
        )
        _, synthetic_unmapped = self._find_unmapped_check_workflow_jobs(synthetic_workflow)
        self.assertEqual(synthetic_unmapped, ["check (synthetic unmapped lane)"])

    def test_crate_fixture_patterns_parity_between_shell_and_graph(self) -> None:
        graph = self._ci_scope_graph
        self.assertGreater(len(graph.CRATE_FIXTURE_PATTERNS), 0)
        for pattern, expected_crates in graph.CRATE_FIXTURE_PATTERNS:
            sample_path = pattern.replace("*", "sample")
            expected_sorted = ",".join(sorted(expected_crates)); expected_compile = "true" if graph._is_compile_embedded_fixture(sample_path) else "false"
            with self.subTest(fixture_pattern=pattern, sample_path=sample_path):
                self.assertEqual(graph._match_fixture_crates(sample_path), expected_crates); scoped = self.run_classify_stdin(f"{sample_path}\n", mode="check", include_metadata=True)
                self.assertEqual((scoped["rust"], scoped["rust_compile"], scoped["rust_workspace"], scoped["affected_crates"]), ("true", expected_compile, "false", expected_sorted))
        readme = "docs/m7/wire-vectors/README.md"; self.assertEqual(graph._match_fixture_crates(readme), ())
        readme_scoped = self.run_classify_stdin(f"{readme}\n", mode="check", include_metadata=True)
        self.assertEqual((readme_scoped["rust"], readme_scoped["rust_compile"], readme_scoped["affected_crates"]), ("false", "false", ""))
        tracked = [p for p in git(ROOT, "ls-files").splitlines() if p]; matched_tracked, embedded_tracked = 0, 0
        for path in tracked:
            fixture_crates = graph._match_fixture_crates(path)
            if not fixture_crates: continue
            matched_tracked += 1; is_embedded = graph._is_compile_embedded_fixture(path); embedded_tracked += int(is_embedded)
            scoped = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
            self.assertEqual((scoped["rust"], scoped["rust_compile"], scoped["rust_workspace"], scoped["affected_crates"]), ("true", "true" if is_embedded else "false", "false", ",".join(sorted(fixture_crates))), path)
        self.assertGreaterEqual(matched_tracked, 57)
        self.assertEqual(embedded_tracked, len(graph.COMPILE_EMBEDDED_FIXTURE_PATTERNS))
        inc_re, discovered, root_resolved = re.compile(r'include_(?:str|bytes)!\s*\(\s*"([^"]+)"', re.DOTALL), {}, ROOT.resolve()
        for rs_file in (ROOT / "crates").rglob("*.rs"):
            crate_name = rs_file.relative_to(ROOT / "crates").parts[0]
            for match in inc_re.finditer(rs_file.read_text(encoding="utf-8", errors="ignore")):
                try:
                    rel = (rs_file.parent / match.group(1)).resolve().relative_to(root_resolved).as_posix()
                except ValueError:
                    continue
                if graph._match_fixture_crates(rel): discovered.setdefault(rel, set()).add(crate_name)
        self.assertEqual(discovered, {pat: set(crates) for pat, crates in graph.COMPILE_EMBEDDED_FIXTURE_PATTERNS}, "crates/ include_str!/include_bytes! fixture refs drifted from COMPILE_EMBEDDED_FIXTURE_PATTERNS")


if __name__ == "__main__":
    unittest.main()
