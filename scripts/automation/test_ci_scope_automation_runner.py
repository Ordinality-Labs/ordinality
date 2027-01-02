import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

try:
    from scripts.automation.ci_scope_automation_head_test import CiScopeAutomationHeadMixin
    from scripts.automation.ci_scope_test_support import (
        CHECK_WORKFLOW, CiScopeTestBase, ROOT, SCRIPT, ZERO_OID, extract_referenced_repo_paths, git,
    )
    from scripts.automation import path_maps
except ModuleNotFoundError:
    from ci_scope_automation_head_test import CiScopeAutomationHeadMixin
    from ci_scope_test_support import (
        CHECK_WORKFLOW, CiScopeTestBase, ROOT, SCRIPT, ZERO_OID, extract_referenced_repo_paths, git,
    )
    import path_maps


class CiScopeAutomationRunnerTest(CiScopeAutomationHeadMixin, CiScopeTestBase):
    _bindings_cache: dict[Path, dict[str, frozenset[str]]] = {}
    _resolved_automation_dir: Path = (ROOT / "scripts" / "automation").resolve()
    def test_classify_stdin_newly_classified_automation_paths(self) -> None:
        cases = (
            (
                "scripts/diff-pe-summary.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".mergify.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/check.yml",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/gitleaks.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/privacy-guard.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/codeql.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/cargo-env.sh",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/check-action-pins.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard-baseline.json",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/workflows/ruleset-drift.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                ".github/codeql/codeql-config.yml",
                {"rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "actions": "false", "action_pins": "false", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
                {"rust": "true", "linux_rust": "true", "windows_rust": "true", "deps": "false", "actions": "false", "action_pins": "false", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
            ),
            (
                "actions/batch-upload-artifacts/action.yml",
                {"rust": "true", "linux_rust": "true", "windows_rust": "true", "deps": "false", "actions": "true", "action_pins": "true", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
                {"rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "actions": "true", "action_pins": "true", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
            ),
            (
                "actions/batch-upload-artifacts/src/index.mjs",
                {"rust": "true", "linux_rust": "true", "windows_rust": "true", "deps": "false", "actions": "true", "action_pins": "false", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
                {"rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "actions": "true", "action_pins": "false", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
            ),
        )

        for path, expected_check, expected_codeql in cases:
            with self.subTest(path=path, mode="check"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    expected_check,
                )
            with self.subTest(path=path, mode="codeql"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    expected_codeql,
                )

        # Any workflow file under .github/workflows/* must trigger automation contract checks.
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/sample.yml\n", mode="check"),
            {"rust": "false", "linux_rust": "false", "windows_rust": "false", "deps": "false", "actions": "true", "action_pins": "true", "automation": "true", "m8_lab": "false", "cache_pruning": "false", "sign_action": "false"},
        )
        # docs/SUMMARY.md must trigger automation (book SEO), site, and docs_static without Rust.
        summary_check = self.run_classify_stdin("docs/SUMMARY.md\n", mode="check", include_metadata=True)
        for key, expected in (
            ("automation", "true"), ("site", "true"), ("docs_static", "true"),
            ("rust", "false"), ("rust_compile", "false"), ("linux_rust", "false"), ("windows_rust", "false"), ("macos_rust", "false"),
        ):
            self.assertEqual(summary_check[key], expected, f"docs/SUMMARY.md check {key}")
        summary_codeql = self.run_classify_stdin("docs/SUMMARY.md\n", mode="codeql")
        self.assertEqual((summary_codeql["automation"], summary_codeql["rust"]), ("true", "false"))

    def _extract_referenced_repo_paths(self, test_file: Path) -> set[str]:
        cached = self._referenced_repo_paths_cache.get(test_file)
        if cached is not None:
            return set(cached)
        discovered = extract_referenced_repo_paths(
            test_file, resolved_automation_dir=self._resolved_automation_dir, bindings_cache=self._bindings_cache
        )
        self._referenced_repo_paths_cache[test_file] = frozenset(discovered)
        return discovered

    def test_extract_referenced_repo_paths_resolves_sibling_imports_and_cycles(self) -> None:
        fake_dir = self.tmp_root / "ast_import_scan"
        fake_dir.mkdir()
        (fake_dir / "mod_a.py").write_text(
            "from pathlib import Path\n"
            "REPO_ROOT = Path(__file__).resolve().parents[2]\n"
            'SH_PATH = REPO_ROOT / "scripts" / "install-ord.sh"\n'
            'NON_PATH = "plain-string"\n'
            "def helper():\n    return 1\n",
            encoding="utf-8",
        )
        (fake_dir / "mod_b.py").write_text(
            "from scripts.automation.mod_a import REPO_ROOT, SH_PATH, helper\n"
            'EXTRA = REPO_ROOT / "scripts" / "extra.sh"\n',
            encoding="utf-8",
        )
        (fake_dir / "cyc_a.py").write_text(
            "from scripts.automation.cyc_b import CYC_B\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[2]\n"
            'CYC_A = ROOT / "scripts" / "a.sh"\n',
            encoding="utf-8",
        )
        (fake_dir / "cyc_b.py").write_text(
            "from scripts.automation.cyc_a import CYC_A\n"
            "from pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[2]\n"
            'CYC_B = ROOT / "scripts" / "b.sh"\n',
            encoding="utf-8",
        )
        consumer = fake_dir / "test_consumer.py"
        consumer.write_text(
            "from scripts.automation.mod_b import SH_PATH, EXTRA, helper\n"
            "from scripts.automation.mod_a import NON_PATH\n"
            "from scripts.automation.cyc_a import CYC_A, CYC_B\n"
            "from scripts.automation.missing_mod import DOES_NOT_EXIST\n",
            encoding="utf-8",
        )
        paths = extract_referenced_repo_paths(consumer, automation_dir=fake_dir)
        self.assertEqual(paths, {"scripts/install-ord.sh", "scripts/extra.sh", "scripts/a.sh", "scripts/b.sh"})

    def test_automation_suite_referenced_non_rust_paths_classify_as_automation(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        referenced: set[str] = set()
        for test_file in sorted(automation_dir.glob("test_*.py")):
            for rel_path in self._extract_referenced_repo_paths(test_file):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if (ROOT / rel_path).is_file():
                    referenced.add(rel_path)

        self.assertTrue(referenced, "expected scripts/automation tests to reference repo files")
        sorted_refs = sorted(referenced)
        results = self.run_classify_stdin_batch([f"{p}\n" for p in sorted_refs], mode="check")
        for rel_path, out in zip(sorted_refs, results):
            with self.subTest(referenced_path=rel_path):
                self.assertEqual(out["automation"], "true", f"{rel_path} is referenced by scripts/automation tests but classified automation=false")

    def test_automation_runner_maps_every_test_module_referenced_repo_path(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        checked_pairs = 0
        for test_file in sorted(automation_dir.glob("test_*.py")):
            module_name = test_file.stem
            for rel_path in sorted(self._extract_referenced_repo_paths(test_file)):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if not (ROOT / rel_path).is_file():
                    continue
                checked_pairs += 1
                with self.subTest(module=module_name, referenced_path=rel_path):
                    selected = run_tests.select_modules_for_paths([rel_path], discovered)
                    self.assertIn(
                        module_name,
                        selected,
                        f"{rel_path} is referenced by {test_file.name} but not mapped to {module_name} in run_tests.py",
                    )

        self.assertGreater(checked_pairs, 0, "expected AST scan to verify at least one referenced path")

    def test_automation_runner_path_selection_and_fail_open(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        expected_discovered = sorted(
            path.stem for path in automation_dir.glob("test_*.py") if path.is_file()
        )
        self.assertEqual(discovered, expected_discovered)
        self.assertGreaterEqual(len(discovered), 15)

        targeted_cases = (
            (
                [".github/workflows/privacy-guard.yml"],
                ["test_required_checks", "test_workflow_concurrency"],
            ),
            ([".mergify.yml"], ["test_required_checks"]),
            (["scripts/automation/ruleset_sync.py"], ["test_file_size_ratchet", "test_required_checks"]),
            ([".github/workflows/codeql.yml"], ["test_ci_scope_workflows", "test_gha_sccache_and_scoped_caches", "test_workflow_cache_keys"]),
            ([".github/codeql/codeql-config.yml"], ["test_ci_scope_workflows"]),
            (
                [".github/workflows/check.yml"],
                [
                    "test_aws_lc_prefix", "test_batch_upload_artifacts", "test_cancel_closed_pr_runs",
                    "test_check_archive_bin_allowlist", "test_check_workflow_modularization", "test_check_workflow_runner_guard",
                    "test_ci_scope_action_cold", "test_ci_scope_automation_runner", "test_ci_scope_cross_os_pr_lanes", "test_ci_scope_linux_pr",
                    "test_ci_scope_push_doctest",
                    "test_ci_scope_secondary_lanes", "test_ci_scope_sentry_sidecar", "test_ci_scope_static_clippy",
                    "test_ci_scope_visual_tools",
                    "test_ci_scope_workflow_contracts",
                    "test_ci_scope_workflow_diff",
                    "test_ci_scope_workflows",
                    "test_configure_windows_lld_link",
                    "test_docs_static_scope",
                    "test_gha_sccache_and_scoped_caches", "test_m7_probe_timing_and_publish", "test_partition_nextest_archive",
                    "test_preview_release",
                    "test_required_checks", "test_sidecar_deny",
                    "test_site_try_smoke", "test_static_guardrail_parity", "test_trunk_integrity_guard",
                    "test_windows_pr_core_sharding",
                    "test_windows_secondary_sharding",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency",
                    "test_workflow_defender_shell", "test_zstd_prefix",
                ],
            ),
            (
                [".github/workflows/repro.yml"],
                [
                    "test_aws_lc_prefix",
                    "test_repro_paths",
                    "test_required_checks",
                    "test_storefront_audit",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency",
                    "test_workflow_defender_shell", "test_zstd_prefix",
                ],
            ),
            (
                [".github/workflows/bencher.yml"],
                [
                    "test_aws_lc_prefix",
                    "test_bencher_paths",
                    "test_ci_scope",
                    "test_ci_scope_workflow_contracts",
                    "test_gha_sccache_and_scoped_caches",
                    "test_required_checks",
                    "test_workflow_cache_keys",
                    "test_workflow_concurrency", "test_zstd_prefix",
                ],
            ),
            (
                [".github/workflows/nightly.yml"],
                [
                    "test_aws_lc_prefix",
                    "test_ci_scope_action_cold",
                    "test_ci_scope_workflows", "test_gha_sccache_and_scoped_caches",
                    "test_workflow_cache_keys", "test_zstd_prefix",
                ],
            ),
            (
                [".github/workflows/preview-release.yml"],
                [
                    "test_check_pe_imports",
                    "test_ci_scope_workflow_contracts",
                    "test_preview_release",
                    "test_release_distribution", "test_sidecar_profiles",
                    "test_workflow_cache_keys",
                    "test_workflow_defender_shell", "test_zstd_prefix",
                ],
            ),
            (
                [".github/workflows/release.yml"],
                [
                    "test_check_pe_imports",
                    "test_ci_scope_visual_tools",
                    "test_ci_scope_workflow_contracts",
                    "test_preview_release",
                    "test_release_distribution", "test_sidecar_profiles",
                    "test_workflow_cache_keys", "test_zstd_prefix",
                ],
            ),
            (
                ["scripts/automation/release_workflow_test_support.py"],
                ["test_file_size_ratchet", "test_preview_release", "test_release_distribution"],
            ),
            (["packaging/homebrew/ordinality.rb.tmpl"], ["test_release_distribution"]),
            (["scripts/render-homebrew-formula.py"], ["test_file_size_ratchet", "test_release_distribution"]),
            (["scripts/render_homebrew_formula.py"], ["test_file_size_ratchet", "test_release_distribution"]),
            (["scripts/fetch-release-binary.sh"], ["test_file_size_ratchet", "test_release_distribution"]),
            (["actions/fetch-preview-binary.sh"], ["test_file_size_ratchet", "test_preview_release"]),
            (["scripts/install-ord.sh"], ["test_file_size_ratchet", "test_install_ord", "test_install_ord_mcp", "test_release_distribution"]),
            (["scripts/install-ord.ps1"], ["test_file_size_ratchet", "test_install_ord", "test_release_distribution"]),
            (["scripts/automation/test_install_ord.py"], ["test_file_size_ratchet", "test_install_ord", "test_install_ord_mcp"]),
            (
                [".github/workflows/sample.yml"],
                [
                    "test_ci_scope_workflow_contracts",
                    "test_workflow_cache_keys",
                    "test_workflow_defender_shell",
                ],
            ),
            (["scripts/ci-runner/runner_staleness.py"], ["test_ci_runner", "test_file_size_ratchet"]),
            (
                ["scripts/ci-scope.sh"],
                [
                    "test_ci_scope",
                    "test_ci_scope_action_cold",
                    "test_ci_scope_appliance_container",
                    "test_ci_scope_automation_runner", "test_ci_scope_cross_os_pr_lanes",
                    "test_ci_scope_gha_events", "test_ci_scope_linux_pr", "test_ci_scope_lock_diff",
                    "test_ci_scope_push_doctest",
                    "test_ci_scope_secondary_lanes", "test_ci_scope_static_clippy",
                    "test_ci_scope_treeless_fallback",
                    "test_ci_scope_visual_tools",
                    "test_ci_scope_workflow_contracts",
                    "test_ci_scope_workflow_diff",
                    "test_ci_scope_workflows",
                    "test_docs_static_scope",
                    "test_file_size_ratchet",
                    "test_githooks_guards",
                    "test_naming_guard",
                    "test_windows_secondary_sharding",
                ],
            ),
            (
                [".githooks/pre-commit"],
                [
                    "test_githooks_guards",
                    "test_githooks_launcher_env",
                    "test_githooks_neovim", "test_githooks_ord_mcp", "test_githooks_pre_commit", "test_githooks_site", "test_static_guardrail_parity",
                ],
            ),
            (
                [".githooks/pre-push"],
                [
                    "test_docs_static_scope",
                    "test_githooks_guards",
                    "test_githooks_launcher_env",
                    "test_githooks_neovim", "test_githooks_ord_mcp", "test_githooks_pre_push", "test_githooks_site",
                    "test_githooks_worker",
                    "test_githooks_zero_diff",
                    "test_naming_guard", "test_static_guardrail_parity",
                    "test_worker_overlap",
                ],
            ),
            (["scripts/cargo-env.sh"], ["test_cargo_env_windows_linker", "test_file_size_ratchet", "test_githooks_launcher_env"]),
            (
                ["scripts/check.sh"],
                [
                    "test_check_archive_bin_allowlist",
                    "test_check_debuginfo", "test_check_scope_e5",
                    "test_check_static_workers", "test_ci_scope_linux_pr",
                    "test_ci_scope_push_doctest", "test_ci_scope_static_clippy",
                    "test_file_size_ratchet",
                    "test_generate_firewall_graph",
                    "test_gha_sccache_and_scoped_caches",
                    "test_githooks_worker",
                    "test_no_default_package_parity", "test_partition_nextest_archive", "test_sidecar_deny",
                    "test_sparse_registry_config", "test_static_guardrail_parity",
                    "test_worker_overlap",
                ],
            ),
            (
                ["scripts/check.ps1"],
                [
                    "test_check_archive_bin_allowlist",
                    "test_check_debuginfo",
                    "test_check_ps1", "test_check_scope_e5",
                    "test_check_static_workers", "test_ci_scope_cross_os_pr_lanes",
                    "test_file_size_ratchet",
                    "test_generate_firewall_graph", "test_gha_sccache_and_scoped_caches", "test_m7_probe_timing_and_publish",
                    "test_no_default_package_parity", "test_partition_nextest_archive", "test_sidecar_deny",
                    "test_sparse_registry_config", "test_static_guardrail_parity",
                    "test_windows_pr_core_sharding",
                    "test_windows_secondary_sharding",
                ],
            ),
            (["scripts/check-action-pins.py"], ["test_check_action_pins", "test_file_size_ratchet", "test_githooks_guards"]),
            (["scripts/check-cli-docs-coverage.py"], ["test_cli_docs_coverage", "test_file_size_ratchet"]),
            (["crates/pqvcs-cli/src/cli.rs"], ["test_cli_docs_coverage", "test_cli_docs_drift", "test_file_size_ratchet"]),
            (["crates/pqvcs-cli/src/cli/mod.rs"], ["test_cli_docs_coverage", "test_cli_docs_drift", "test_file_size_ratchet"]),
            (["scripts/check-file-size-ratchet.py"], ["test_file_size_ratchet", "test_file_size_ratchet_git"]),
            (["scripts/file-size-ratchet-baseline.json"], ["test_file_size_ratchet", "test_file_size_ratchet_git"]),
            (
                ["scripts/guard_git.py"],
                ["test_file_size_ratchet", "test_githooks_guards", "test_naming_guard", "test_privacy_guard"],
            ),
            (
                ["scripts/rust_lexer.py"],
                [
                    "test_check_cli_mldsa_cfg",
                    "test_check_rust_static_guards",
                    "test_file_size_ratchet",
                    "test_rust_lexer",
                    "test_visibility_ratchet",
                ],
            ),
            (["scripts/privacy-guard.py"], ["test_file_size_ratchet", "test_githooks_guards", "test_privacy_guard"]),
            (["scripts/naming-guard.py"], ["test_file_size_ratchet", "test_githooks_guards", "test_naming_guard"]),
            (["scripts/prune-target-cache.py"], ["test_cargo_tee_active_units", "test_check_ps1", "test_file_size_ratchet", "test_prune_target_cache"]),
            (["scripts/prune_target_cache_units.py"], ["test_check_ps1", "test_file_size_ratchet", "test_prune_target_cache"]),
            (["scripts/prune-gha-target-caches.py"], ["test_file_size_ratchet", "test_gha_sccache_and_scoped_caches", "test_prune_gha_target_caches"]),
            (["scripts/diff-pe-summary.py"], ["test_diff_pe_summary", "test_file_size_ratchet"]),
            (["scripts/automation/pr_brief.py"], ["test_file_size_ratchet", "test_preflight"]),
            (["scripts/automation/path_maps.py"], ["test_ci_scope_automation_runner", "test_file_size_ratchet", "test_run_tests", "test_run_tests_selection"]),
            (["scripts/automation/review_check.py"], ["test_file_size_ratchet", "test_preflight"]),
            (["scripts/automation/repair_worker.py"], ["test_file_size_ratchet", "test_repair_worker"]),
            (["scripts/automation/installed_tool.py"], ["test_file_size_ratchet", "test_repair_worker"]),
            (["scripts/automation/resolve_registry.py"], ["test_file_size_ratchet", "test_resolve_registry"]),
            (["scripts/automation/stitch_snapshot.py"], ["test_file_size_ratchet", "test_stitch_snapshot"]),
            (["scripts/automation/test_diff_pe_summary.py"], ["test_diff_pe_summary", "test_file_size_ratchet"]),
            (["scripts/sccache-probe.sh"], ["test_ci_runner", "test_file_size_ratchet", "test_gha_sccache_and_scoped_caches"]),
            (["actions/batch-upload-artifacts/action.yml"], ["test_batch_upload_artifacts"]),
            (["actions/batch-upload-artifacts/src/index.mjs"], ["test_batch_upload_artifacts", "test_file_size_ratchet"]),
            (
                ["actions/setup-rust-toolchain/action.yml"],
                ["test_ci_scope_workflow_contracts", "test_workflow_cache_keys"],
            ),
            (
                ["actions/cargo-registry-cache/action.yml"],
                ["test_ci_scope_workflow_contracts", "test_workflow_cache_keys"],
            ),
            (
                ["actions/restore-aws-lc-prefix/action.yml"],
                ["test_aws_lc_prefix", "test_workflow_cache_keys"],
            ),
            (["actions/configure-windows-lld-link/action.yml"], ["test_configure_windows_lld_link"]),
            (["actions/compare-repro-records/action.yml"], ["test_workflow_cache_keys"]),
            (["AGENTS.md"], ["test_agent_navigation_hygiene", "test_static_guardrail_parity", "test_stitch_snapshot"]),
            (["docs/agent-context/README.md"], ["test_stitch_snapshot"]),
            ([".cargo/config.toml"], ["test_githooks_launcher_env", "test_preview_release"]),
            (
                ["Cargo.toml"],
                [
                    "test_bencher_paths",
                    "test_ci_scope_visual_tools",
                    "test_ci_scope_workflow_contracts",
                    "test_enterprise_license_manifests",
                    "test_preview_release",
                    "test_release_distribution",
                    "test_repro_paths",
                    "test_stitch_loop_sync_hardening",
                    "test_stitch_snapshot",
                    "test_windows_secondary_sharding",
                ],
            ),
            (["README.md", "AGENTS.md"], ["test_agent_navigation_hygiene", "test_static_guardrail_parity", "test_stitch_snapshot"]),
            (["README.md", ".github/workflows/privacy-guard.yml"], ["test_required_checks", "test_workflow_concurrency"]),
            (["scripts/automation/README.md", "scripts/check-action-pins.py"], ["test_check_action_pins", "test_file_size_ratchet", "test_githooks_guards"]),
            (["docs/SUMMARY.md"], ["test_postprocess_book_seo"]),
            (["docs/SUMMARY.md", "crates/pqvcs-cli/src/commands/bundle/format_tests.rs"], ["test_cli_docs_coverage", "test_cli_docs_drift", "test_file_size_ratchet", "test_postprocess_book_seo"]),
        )
        for paths, expected in targeted_cases:
            with self.subTest(paths=paths):
                self.assertEqual(run_tests.select_modules_for_paths(paths, discovered), expected)
        for cli_src_path in ("crates/pqvcs-cli/src/cli.rs", "crates/pqvcs-cli/src/cli/help.rs", "crates/pqvcs-cli/src/cli/dispatch.rs", "crates/pqvcs-cli/src/commands/status.rs", "crates/pqvcs-cli-inspect/src/commands/file.rs"):
            with self.subTest(cli_src_path=cli_src_path):
                self.assertEqual(run_tests.select_modules_for_paths([cli_src_path], discovered), ["test_cli_docs_coverage", "test_cli_docs_drift", "test_file_size_ratchet"])

        fail_open_cases = ([], [""], ["scripts/automation/run_tests.py"], ["scripts/automation/unmapped_helper.py"], ["scripts/automation/test_deleted_module.py"], ["docs/architecture.md"], ["README.md"], ["docs/README.md"], ["docs/reference/cli-commands.md"])
        for paths in fail_open_cases:
            with self.subTest(fail_open_paths=paths):
                self.assertEqual(run_tests.select_modules_for_paths(paths, discovered), discovered)

    def test_automation_runner_maps_all_ci_scope_automation_patterns_and_scripts(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        discovered_set = set(discovered)
        prefix_map = dict(run_tests.PREFIX_PATH_MODULES)
        glob_map = dict(run_tests.GLOB_PATH_MODULES)

        ci_scope_text = SCRIPT.read_text(encoding="utf-8")
        case_blocks = re.findall(
            r'case "\$path" in\s*\n(.*?)^\s*esac',
            ci_scope_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        automation_patterns: list[str] = []
        for block in case_blocks:
            if not re.search(r"(?m)^\s*automation=true\s*$", block):
                continue
            for match in re.finditer(
                r"^\s*([^\n#]+?)\)\s*\n(.*?)(?=^\s*;;)",
                block,
                flags=re.MULTILINE | re.DOTALL,
            ):
                pattern_group, body = match.group(1), match.group(2)
                if not re.search(r"(?m)^\s*automation=true\s*$", body):
                    continue
                for raw_pattern in pattern_group.split("|"):
                    pattern = raw_pattern.strip()
                    if pattern:
                        automation_patterns.append(pattern)

        self.assertTrue(
            automation_patterns,
            "expected to extract automation=true case patterns from scripts/ci-scope.sh",
        )

        for pattern in automation_patterns:
            if pattern == "scripts/automation/*":
                continue
            with self.subTest(ci_scope_pattern=pattern):
                if pattern.endswith("/*") and not any(
                    ch in pattern[:-2] for ch in "*?["
                ):
                    prefix = pattern[:-1]
                    self.assertIn(
                        prefix,
                        prefix_map,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but {prefix!r} "
                        "is missing from PREFIX_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(prefix_map[prefix])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    self.assertEqual(
                        run_tests.select_modules_for_paths([f"{prefix}sample.txt"], discovered),
                        mapped,
                    )
                elif not any(ch in pattern for ch in "*?["):
                    self.assertIn(
                        pattern,
                        run_tests.EXACT_PATH_MODULES,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but is missing "
                        "from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(run_tests.EXACT_PATH_MODULES[pattern])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    expected = (
                        sorted(set(mapped) | {"test_file_size_ratchet"})
                        if run_tests._load_classify_source()(pattern) is not None
                        else mapped
                    )
                    self.assertEqual(
                        run_tests.select_modules_for_paths([pattern], discovered),
                        expected,
                    )
                elif pattern in glob_map:
                    mapped = sorted(glob_map[pattern])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    sample = pattern.replace("*", "sample")
                    self.assertEqual(run_tests.select_modules_for_paths([sample], discovered), mapped)
                else:
                    self.fail(
                        f"Unsupported wildcard automation pattern {pattern!r} in scripts/ci-scope.sh; "
                        "update scripts/automation/run_tests.py and this parity test."
                    )

        non_test_scripts = sorted(
            path.relative_to(ROOT).as_posix()
            for path in automation_dir.rglob("*.py")
            if "__pycache__" not in path.parts
            and not path.name.startswith("test_")
            and path.name != "run_tests.py"
        )
        self.assertTrue(
            non_test_scripts,
            "expected at least one non-test Python script under scripts/automation/",
        )
        for rel_path in non_test_scripts:
            with self.subTest(automation_script=rel_path):
                self.assertIn(
                    rel_path,
                    run_tests.EXACT_PATH_MODULES,
                    f"{rel_path} is missing from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                )
                mapped = sorted(run_tests.EXACT_PATH_MODULES[rel_path])
                self.assertTrue(mapped)
                self.assertTrue(set(mapped).issubset(discovered_set))
                expected = sorted(set(mapped) | {"test_file_size_ratchet"})
                self.assertEqual(
                    run_tests.select_modules_for_paths([rel_path], discovered),
                    expected,
                )

    def test_automation_runner_parallel_execution_and_failure_exit(self) -> None:
        temp_suite = self.tmp_root / "runner_suite"
        temp_suite.mkdir()
        for name in ("run_tests.py", "run_tests_batching.py", "path_maps.py"):
            shutil.copy2(ROOT / "scripts" / "automation" / name, temp_suite / name)
        (temp_suite / "test_alpha.py").write_text(
            "import unittest\n\n\nclass AlphaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        (temp_suite / "test_beta.py").write_text(
            "import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )

        ok_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertRegex(ok_proc.stderr, r"Ran 2 tests in [\d.]+s \(\d+ workers?\)")
        self.assertIn("OK", ok_proc.stderr)

        # Targeted --paths-stdin runs only the requested test module.
        targeted_proc = subprocess.run([sys.executable, str(temp_suite / "run_tests.py"), "--paths-stdin", "-j", "2"], input="scripts/automation/test_alpha.py\n", capture_output=True, text=True)
        self.assertEqual(targeted_proc.returncode, 0, targeted_proc.stdout + targeted_proc.stderr)
        self.assertRegex(targeted_proc.stderr, r"Ran 1 test in [\d.]+s \(1 worker\)")
        self.assertIn("OK", targeted_proc.stderr)

        # Failing test module exits non-zero.
        (temp_suite / "test_beta.py").write_text("import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_boom(self):\n        self.assertEqual(1, 2)\n", encoding="utf-8")
        fail_proc = subprocess.run([sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"], capture_output=True, text=True)
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("FAIL: test_boom", fail_proc.stderr)
        self.assertIn("AssertionError", fail_proc.stderr)
        self.assertIn("FAILED (failures=1)", fail_proc.stderr)

        # Import error module exits non-zero.
        (temp_suite / "test_beta.py").write_text("import nonexistent_module_for_runner_test\n", encoding="utf-8")
        import_err_proc = subprocess.run([sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"], capture_output=True, text=True)
        self.assertNotEqual(import_err_proc.returncode, 0)
        self.assertIn("ERROR:", import_err_proc.stderr)
        self.assertIn("nonexistent_module_for_runner_test", import_err_proc.stderr)

    def test_check_mode_main_push_automation_modules_and_fail_closed(self) -> None:
        repo, green_sha = self.init_repo()
        (repo / "scripts").mkdir(parents=True, exist_ok=True)
        (repo / "scripts" / "file-size-ratchet-baseline.json").write_text("{}\n", encoding="utf-8")
        git(repo, "add", "scripts/file-size-ratchet-baseline.json"); git(repo, "commit", "-m", "update baseline")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/951/jobs"
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path), "EVENT_NAME": "push", "EVENT_FORCED": "false",
            "BASE_SHA": green_sha, "HEAD_SHA": head_sha, "GH_REPO": "danielrwhitaker/ordinality",
            "WORKFLOW_FILE": "check.yml", "REF_NAME": "main", "CURRENT_RUN_ID": "952",
        }
        config_path.write_text(json.dumps({runs_key: {"json": {"workflow_runs": [{"id": 950, "event": "push", "conclusion": "success", "head_sha": green_sha}]}}}), encoding="utf-8")
        scoped = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        self.assertEqual((scoped["automation"], scoped["automation_modules"]), ("true", "test_file_size_ratchet,test_file_size_ratchet_git"))

        for label, extra_env in (("force_push", {"EVENT_FORCED": "true"}), ("zero_oid_base", {"BASE_SHA": ZERO_OID})):
            with self.subTest(fail_closed=label):
                out = self.run_gha_mode(repo, {**base_env, **extra_env}, mode="check", include_metadata=True)
                self.assertEqual(out["automation_modules"], "all")

        config_path.write_text(json.dumps({
            runs_key: {"json": {"workflow_runs": [{"id": 951, "event": "push", "conclusion": "failure", "head_sha": green_sha}]}},
            jobs_key: {"json": {"total_count": 2, "jobs": [
                {"name": "check (linux automation)", "status": "completed", "conclusion": "failure"},
                {"name": "check (linux)", "status": "completed", "conclusion": "failure"},
            ]}},
        }), encoding="utf-8")
        forced = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        self.assertEqual((forced["automation"], forced["automation_modules"]), ("true", "all"))

        wf_path = repo / ".github" / "workflows" / "check.yml"
        wf_path.parent.mkdir(parents=True, exist_ok=True)
        wf_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        wf_path.write_text(wf_text, encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml"); git(repo, "commit", "-m", "add check.yml")
        wf_base = git(repo, "rev-parse", "HEAD")
        wf_path.write_text(wf_text.replace("\n  linux_pulumi:\n", "\n  linux_pulumi:\n    # diff-test\n", 1), encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml"); git(repo, "commit", "-m", "scope check.yml")
        wf_head = git(repo, "rev-parse", "HEAD")
        wf_env = {**base_env, "BASE_SHA": wf_base, "HEAD_SHA": wf_head}
        expected_wf_mods = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))
        config_path.write_text(json.dumps({runs_key: {"json": {"workflow_runs": [{"id": 950, "event": "push", "conclusion": "success", "head_sha": wf_base}]}}}), encoding="utf-8")
        self.assertEqual(self.run_gha_mode(repo, wf_env, mode="check", include_metadata=True)["automation_modules"], expected_wf_mods)
        config_path.write_text(json.dumps({runs_key: {"json": {"workflow_runs": [{"id": 951, "event": "push", "conclusion": "failure", "head_sha": wf_base}]}}, jobs_key: {"json": {"total_count": 2, "jobs": [{"name": "check (linux automation)", "status": "completed", "conclusion": "failure"}, {"name": "check (linux)", "status": "completed", "conclusion": "failure"}]}}}), encoding="utf-8")
        self.assertEqual(self.run_gha_mode(repo, wf_env, mode="check", include_metadata=True)["automation_modules"], "all")


if __name__ == "__main__":
    unittest.main()
