"""End-to-end PR-mode tests for scoping newly added scripts/automation/ files."""

from __future__ import annotations

from pathlib import Path

try:
    from scripts.automation.ci_scope_test_support import ROOT, git
except ModuleNotFoundError:
    from ci_scope_test_support import ROOT, git


class CiScopeAutomationHeadMixin:
    def _pr_env(self, base_sha: str, head_sha: str, **extra: str) -> dict[str, str]:
        return {
            "EVENT_NAME": "pull_request",
            "BASE_SHA": base_sha,
            "HEAD_SHA": head_sha,
            "WORKFLOW_FILE": "check.yml",
            **extra,
        }

    def test_pr_adding_new_automation_test_file_scopes_without_fail_open(self) -> None:
        repo, base_sha = self.init_repo()
        new_test = repo / "scripts" / "automation" / "test_newly_added_pr_scope.py"
        new_test.parent.mkdir(parents=True, exist_ok=True)
        new_test.write_text("import unittest\n", encoding="utf-8")
        git(repo, "add", "scripts/automation/test_newly_added_pr_scope.py")
        git(repo, "commit", "-m", "add new automation test")
        head_sha = git(repo, "rev-parse", "HEAD")
        # Simulate check (scope) running on pull_request.base.sha checkout.
        git(repo, "checkout", base_sha)

        out = self.run_gha_mode(repo, self._pr_env(base_sha, head_sha), mode="check", include_metadata=True)
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["automation_modules"], "test_file_size_ratchet,test_newly_added_pr_scope")

        # FULL_CI=true must still emit AUTOMATION_MODULES=all.
        full_ci = self.run_gha_mode(
            repo, self._pr_env(base_sha, head_sha, FULL_CI="true"), mode="check", include_metadata=True
        )
        self.assertEqual(full_ci["automation_modules"], "all")

    def test_pr_adding_new_helper_with_literal_path_maps_entry_scopes_targeted_modules(self) -> None:
        repo, base_sha = self.init_repo()
        base_path_maps = (ROOT / "scripts" / "automation" / "path_maps.py").read_text(encoding="utf-8")
        pm_file = repo / "scripts" / "automation" / "path_maps.py"
        pm_file.parent.mkdir(parents=True, exist_ok=True)
        pm_file.write_text(base_path_maps, encoding="utf-8")
        git(repo, "add", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "seed path_maps")
        base_sha = git(repo, "rev-parse", "HEAD")

        # Case 1: New helper mapped to an existing base.sha test module.
        helper = repo / "scripts" / "automation" / "newly_added_helper.py"
        helper.write_text("VALUE = 1\n", encoding="utf-8")
        updated_pm = base_path_maps.replace(
            '    "scripts/automation/path_maps.py":',
            '    "scripts/automation/newly_added_helper.py": ("test_storefront_audit",),\n'
            '    "scripts/automation/path_maps.py":',
            1,
        )
        pm_file.write_text(updated_pm, encoding="utf-8")
        git(repo, "add", "scripts/automation/newly_added_helper.py", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "add mapped helper")
        head_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out = self.run_gha_mode(repo, self._pr_env(base_sha, head_sha), mode="check", include_metadata=True)
        self.assertEqual(out["automation"], "true")
        self.assertEqual(
            out["automation_modules"],
            "test_ci_scope_automation_runner,test_file_size_ratchet,test_run_tests,test_run_tests_selection,test_storefront_audit",
        )

        # Case 2: New helper mapped to a newly added HEAD_SHA test_*.py in the same PR.
        git(repo, "checkout", "-B", "new-helper-and-test", base_sha)
        helper.write_text("VALUE = 2\n", encoding="utf-8")
        new_test = repo / "scripts" / "automation" / "test_newly_added_helper.py"
        new_test.write_text("import unittest\n", encoding="utf-8")
        pm_file.write_text(
            base_path_maps.replace(
                '    "scripts/automation/path_maps.py":',
                '    "scripts/automation/newly_added_helper.py": ("test_newly_added_helper",),\n'
                '    "scripts/automation/path_maps.py":',
                1,
            ),
            encoding="utf-8",
        )
        git(
            repo,
            "add",
            "scripts/automation/newly_added_helper.py",
            "scripts/automation/test_newly_added_helper.py",
            "scripts/automation/path_maps.py",
        )
        git(repo, "commit", "-m", "add helper and new test")
        head2_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out2 = self.run_gha_mode(repo, self._pr_env(base_sha, head2_sha), mode="check", include_metadata=True)
        self.assertEqual(
            out2["automation_modules"],
            "test_ci_scope_automation_runner,test_file_size_ratchet,test_newly_added_helper,test_run_tests,test_run_tests_selection",
        )

    def test_pr_head_path_maps_security_rejects_dynamic_code_syntax_errors_and_base_narrowing(self) -> None:
        repo, _ = self.init_repo()
        base_path_maps = (ROOT / "scripts" / "automation" / "path_maps.py").read_text(encoding="utf-8")
        pm_file = repo / "scripts" / "automation" / "path_maps.py"
        pm_file.parent.mkdir(parents=True, exist_ok=True)
        pm_file.write_text(base_path_maps, encoding="utf-8")
        existing_mapped = repo / "scripts" / "automation" / "storefront_audit.py"
        existing_mapped.write_text("X = 1\n", encoding="utf-8")
        existing_unmapped = repo / "scripts" / "automation" / "legacy_unmapped_helper.py"
        existing_unmapped.write_text("Y = 1\n", encoding="utf-8")
        git(
            repo,
            "add",
            "scripts/automation/path_maps.py",
            "scripts/automation/storefront_audit.py",
            "scripts/automation/legacy_unmapped_helper.py",
        )
        git(repo, "commit", "-m", "seed base automation files")
        base_sha = git(repo, "rev-parse", "HEAD")

        # 1. Dynamic Python code in HEAD path_maps.py must NEVER execute and must fail open to all.
        marker = self.tmp_root / "pwned_marker.txt"
        git(repo, "checkout", "-B", "malicious-exec", base_sha)
        (repo / "scripts" / "automation" / "evil_helper.py").write_text("Z = 1\n", encoding="utf-8")
        pm_file.write_text(
            f'open({str(marker)!r}, "w").write("pwned")\n'
            'EXACT_PATH_MODULES = {"scripts/automation/evil_helper.py": ("test_storefront_audit",)}\n',
            encoding="utf-8",
        )
        git(repo, "add", "scripts/automation/evil_helper.py", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "malicious path_maps")
        malicious_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out_mal = self.run_gha_mode(repo, self._pr_env(base_sha, malicious_sha), mode="check", include_metadata=True)
        self.assertFalse(marker.exists(), "HEAD path_maps.py code must never be executed")
        self.assertEqual(out_mal["automation_modules"], "all")

        # 2. Syntax error in HEAD path_maps.py must fail open to all.
        git(repo, "checkout", "-B", "syntax-err", base_sha)
        (repo / "scripts" / "automation" / "syntax_helper.py").write_text("Z = 1\n", encoding="utf-8")
        pm_file.write_text("EXACT_PATH_MODULES = {\n  'scripts/automation/syntax_helper.py': ('test_a',)\n", encoding="utf-8")
        git(repo, "add", "scripts/automation/syntax_helper.py", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "broken syntax path_maps")
        syntax_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out_syn = self.run_gha_mode(repo, self._pr_env(base_sha, syntax_sha), mode="check", include_metadata=True)
        self.assertEqual(out_syn["automation_modules"], "all")

        # 3. Attempting to narrow an existing base.sha mapping in HEAD path_maps.py cannot reduce base coverage.
        git(repo, "checkout", "-B", "narrow-base", base_sha)
        existing_mapped.write_text("X = 2\n", encoding="utf-8")
        pm_file.write_text(
            'EXACT_PATH_MODULES = {"scripts/automation/storefront_audit.py": ("test_storefront_audit",)}\n',
            encoding="utf-8",
        )
        git(repo, "add", "scripts/automation/storefront_audit.py", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "attempt to narrow storefront_audit mapping")
        narrow_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out_narrow = self.run_gha_mode(repo, self._pr_env(base_sha, narrow_sha), mode="check", include_metadata=True)
        self.assertEqual(
            out_narrow["automation_modules"],
            "test_ci_scope_automation_runner,test_file_size_ratchet,test_run_tests,test_run_tests_selection,"
            "test_storefront_audit,test_storefront_audit_tokens,test_storefront_drift_issue",
        )

        # 4. Editing an existing unmapped file and trying to map it in HEAD path_maps.py must fail open to all.
        git(repo, "checkout", "-B", "map-existing-unmapped", base_sha)
        existing_unmapped.write_text("Y = 2\n", encoding="utf-8")
        pm_file.write_text(
            base_path_maps.replace(
                '    "scripts/automation/path_maps.py":',
                '    "scripts/automation/legacy_unmapped_helper.py": ("test_storefront_audit",),\n'
                '    "scripts/automation/path_maps.py":',
                1,
            ),
            encoding="utf-8",
        )
        git(repo, "add", "scripts/automation/legacy_unmapped_helper.py", "scripts/automation/path_maps.py")
        git(repo, "commit", "-m", "map existing unmapped helper")
        existing_unmapped_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out_unmapped = self.run_gha_mode(
            repo, self._pr_env(base_sha, existing_unmapped_sha), mode="check", include_metadata=True
        )
        self.assertEqual(out_unmapped["automation_modules"], "all")

        # 5. Editing scripts/automation/run_tests.py must still emit AUTOMATION_MODULES=all.
        git(repo, "checkout", "-B", "edit-run-tests", base_sha)
        (repo / "scripts" / "automation" / "run_tests.py").write_text("# edited\n", encoding="utf-8")
        git(repo, "add", "scripts/automation/run_tests.py")
        git(repo, "commit", "-m", "edit run_tests.py")
        run_tests_sha = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", base_sha)

        out_rt = self.run_gha_mode(repo, self._pr_env(base_sha, run_tests_sha), mode="check", include_metadata=True)
        self.assertEqual(out_rt["automation_modules"], "all")
