import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_scope_test_support import (
    BASE_LINUX_GATE_ENV, BASH, CHECK_WORKFLOW, CODEQL_CONFIG, CODEQL_WORKFLOW,
    LINUX_GATE_BASE_ENV, ZERO_OID, CiScopeTestBase,
    assert_docs_static_workflow_contract, git,
)
from workflow_ui_parity_support import assert_ord_upload_guards_and_adapter_dedupe, assert_windows_and_macos_ui_cache_and_sccache_parity


class CiScopeWorkflowsTest(CiScopeTestBase):
    def test_windows_check_ps1_passes_active_units_file_as_named_parameter(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("@extraArgs", workflow_text)
        self.assertNotIn('"-ActiveUnitsFile"', workflow_text)

        invocations = re.findall(
            r"(?:run: |^\s+)\./scripts/check\.ps1 .+$",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertGreaterEqual(len(invocations), 4, invocations)

        named = [line.strip() for line in invocations if "-ActiveUnitsFile" in line]
        self.assertEqual(
            len(named),
            7,
            f"expected seven Windows check.ps1 invocations across six compile jobs to pass -ActiveUnitsFile (including doctests in windows_static, E5 in windows_e5, PR core in windows_pr_core_build, and split secondary builds), got: {invocations}",
        )
        for line in named:
            self.assertIn(
                '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                line,
                f"Windows check.ps1 invocation must pass -ActiveUnitsFile as a named parameter: {line}",
            )

        compile_jobs = (
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_pr_core_build",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
        )
        for job_name in compile_jobs:
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                self.assertIn(
                    '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                    job_match.group(1),
                    f"{job_name} must pass -ActiveUnitsFile as a named parameter",
                )

    def test_check_workflow_scope_jobs_pass_push_env_inputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        top_permissions_match = re.search(
            r"^permissions:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(top_permissions_match, "missing top-level permissions in check.yml")
        assert top_permissions_match is not None
        top_perm_lines = {
            line.strip()
            for line in top_permissions_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(top_perm_lines, {"contents: read"})

        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}", "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: check.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh",
        )

        for job_name in ("scope",):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                perm_match = re.search(
                    r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(perm_match, f"missing permissions in {job_name}")
                assert perm_match is not None
                perm_lines = {
                    line.strip()
                    for line in perm_match.group(1).splitlines()
                    if line.strip()
                }
                self.assertEqual(perm_lines, {"actions: read", "contents: read", "pull-requests: read"})

                step_match = re.search(
                    r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(
                    step_match,
                    f"missing Classify changed paths step in {job_name}",
                )
                assert step_match is not None
                step_lines = {line.strip() for line in step_match.group(1).splitlines()}
                for expected in expected_lines:
                    self.assertIn(
                        expected,
                        step_lines,
                        f"{job_name} Classify changed paths step missing: {expected}",
                    )

    def test_check_workflow_gates_on_os_scoped_rust_outputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_block = self._extract_check_workflow_job_body(workflow_text, "scope")
        for out_name in ("linux_rust", "linux_rust_static", "cli_smoke", "windows_rust", "static_scripts", "conformance_static"):
            self.assertIn(f"{out_name}: ${{{{ steps.scope.outputs.{out_name} }}}}", scope_block)

        conformance_static_block = self._extract_check_workflow_job_body(workflow_text, "linux_conformance_static")
        for expected in (
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.conformance_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            "python3 docs/m4/gen_wire_table.py --check", "python3 docs/m7/gen_wire_table.py --check", "! -name 'test_qualification_cases.py'",
        ):
            self.assertIn(expected, conformance_static_block)
        boundary_if = "if: env.PQVCS_RUN_AWS_LC_INTEGRATION != '0' && steps.boundary_cache.outputs.cache-hit != 'true'"
        nightly_boundary = self._extract_check_workflow_job_body((CHECK_WORKFLOW.parent / "nightly.yml").read_text(encoding="utf-8"), "tier4_milestone_python")
        for job_body in (conformance_static_block, nightly_boundary):
            self.assertIn(f"      - name: Setup CI tools\n        {boundary_if}\n        uses: ./actions/setup-ci-tools\n", job_body)
            self.assertNotIn("save:", job_body.split("- name: Setup CI tools\n", 1)[1].split("\n      - ", 1)[0])
            self.assertIn("          CARGO_PROFILE_DEV_STRIP: symbols\n", job_body.split("- name: Prebuild aws_lc_primitive_boundary\n", 1)[1].split("\n      - ", 1)[0])

        for job_name in ("linux_build", "linux_shard"):
            with self.subTest(linux_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true'",
                    self._extract_check_workflow_job_body(workflow_text, job_name),
                )
        self.assertIn(
            "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cli_smoke == 'true' && ((needs.scope.outputs.linux_rust == 'true' && needs.linux_build.result == 'success') || needs.scope.outputs.linux_rust != 'true')\"",
            self._extract_check_workflow_job_body(workflow_text, "linux_cli_smoke"),
        )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_fault == 'true' || needs.scope.outputs.linux_no_default == 'true')",
            self._extract_check_workflow_job_body(workflow_text, "linux_secondary"),
        )
        self.assertIn(
            "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && ((needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.e5 == 'true' || needs.scope.outputs.binary_replay == 'true') && needs.linux_build.result == 'success') || (needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true'))\"",
            self._extract_check_workflow_job_body(workflow_text, "linux_e5"),
        )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true' || needs.scope.outputs.static_scripts == 'true')",
            self._extract_check_workflow_job_body(workflow_text, "linux_static"),
        )

        expected_windows_ifs = {
            "windows_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_static": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.windows_static == 'true'",
            "windows_e5": "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && (needs.windows_build.result == 'success' || needs.windows_build.result == 'skipped') && ((needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true') || needs.scope.outputs.binary_replay == 'true')\"",
            "windows_secondary_fault_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_secondary_fault_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_secondary_no_default_build": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_secondary_no_default_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            "windows_shard": "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
        }
        for job_name, expected_if in expected_windows_ifs.items():
            with self.subTest(windows_job=job_name):
                self.assertIn(
                    expected_if,
                    self._extract_check_workflow_job_body(workflow_text, job_name),
                )
        linux_static_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        self.assertIn("ORD_BUILD_COMMIT: static-check", linux_static_body)
        self.assertIn(
            "SCOPE_LINUX_RUST: ${{ (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && 'true' || 'false' }}",
            linux_static_body,
        )
        self.assertIn(
            'scripts/check.sh --ci-static --scope-linux-rust "${SCOPE_LINUX_RUST}" --scope-fault "${SCOPE_FAULT}" --scope-no-default "${SCOPE_NO_DEFAULT}" --scope-sign-https "${SCOPE_SIGN_HTTPS}" --scope-firewall-provenance "${SCOPE_FIREWALL_PROVENANCE}" --scope-clippy-packages "${SCOPE_CLIPPY_PACKAGES}"',
            linux_static_body,
        )
        rust_guarded_steps = (
            "Setup pinned Rust toolchain",
            "Setup CI tools",
            "Cache Cargo registry and tools",
            "Restore AWS-LC static prefix",
            "Restore target cache",
            "Restore source mtimes from target cache",
            "Prepare target cache pruning",
            "Restore cargo-deny advisory-db cache",
            "Run Linux doctests",
            "Prune stale target artifacts",
            "Save target cache",
            "Save cargo-deny advisory-db cache",
        )
        self.assertNotRegex(workflow_text, r"- name: Configure mold|CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold")
        for step_name in rust_guarded_steps:
            with self.subTest(linux_static_step=step_name):
                step_match = re.search(
                    rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
                    linux_static_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(step_match, f"missing step {step_name} in linux_static")
                assert step_match is not None
                if_line = next(
                    (
                        line.strip()
                        for line in step_match.group(1).splitlines()
                        if line.strip().startswith("if:")
                    ),
                    "",
                )
                expected_guard = (
                    "needs.scope.outputs.linux_rust == 'true'"
                    if step_name == "Run Linux doctests"
                    else "needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true'"
                )
                self.assertIn(
                    expected_guard,
                    if_line,
                    f"linux_static step {step_name!r} must be guarded by {expected_guard}, got: {if_line!r}",
                )
        windows_static_body = self._extract_check_workflow_job_body(workflow_text, "windows_static")
        self.assertIn("ORD_BUILD_COMMIT: static-check", windows_static_body)
        self.assertIn('./scripts/check.ps1 -CiStatic -ScopeFault "$env:SCOPE_FAULT" -ScopeNoDefault "$env:SCOPE_NO_DEFAULT" -ScopeSignHttps "$env:SCOPE_SIGN_HTTPS" -ScopeFirewallProvenance "$env:SCOPE_FIREWALL_PROVENANCE" -ScopeClippyPackages "$env:SCOPE_CLIPPY_PACKAGES"', windows_static_body)
        for job_name in ("linux_build", "linux_e5", "linux_cli_smoke", "linux_secondary", "linux_ord_tui", "linux_vscode_extension", "windows_build", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default_build", "windows_pr_core_build", "windows_ord_tui", "windows_vscode_extension", "macos_ord_tui", "macos_vscode_extension"):
            with self.subTest(ord_build_commit_job=job_name):
                self.assertIn("ORD_BUILD_COMMIT: ci-build", self._extract_check_workflow_job_body(workflow_text, job_name))
        self.assertIn("ORD_BUILD_COMMIT: ci-build", self._extract_check_workflow_job_body(CHECK_WORKFLOW.with_name("nightly.yml").read_text(encoding="utf-8"), "tier4_rust"))

        linux_gate = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn("SCOPE_LINUX_RUST: ${{ needs.scope.outputs.linux_rust }}", linux_gate)
        self.assertIn("SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}", linux_gate)
        self.assertIn("SCOPE_CONFORMANCE_STATIC: ${{ needs.scope.outputs.conformance_static }}", linux_gate)
        self.assertIn("LINUX_CONFORMANCE_STATIC_RESULT: ${{ needs.linux_conformance_static.result }}", linux_gate)
        assert_docs_static_workflow_contract(
            self, scope_block, conformance_static_block, self._extract_check_workflow_job_body(workflow_text, "linux_docs_static"), linux_gate
        )
        self.assertNotIn("needs.scope.outputs.rust", linux_gate)

        windows_gate = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "SCOPE_WINDOWS_RUST: ${{ needs.scope.outputs.windows_rust }}",
            windows_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            windows_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", windows_gate)

    def test_check_mode_gha_emits_automation_and_m8_lab_outputs(self) -> None:
        repo, base = self.init_repo()
        pr_cases = (
            ("docs-only-auto", "docs/architecture.md", "docs update\n", "false", "false"),
            ("auto-only", "scripts/automation/dummy.py", "# automation\n", "true", "false"),
            ("m8-lab-only", "scripts/m8_lab/m8_lab.py", "# m8 lab\n", "false", "true"),
        )
        last_head = base
        for branch, rel_path, content, exp_auto, exp_m8 in pr_cases:
            with self.subTest(branch=branch):
                git(repo, "checkout", "-B", branch, base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {rel_path}")
                last_head = git(repo, "rev-parse", "HEAD")
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": last_head},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["automation"], exp_auto)
                self.assertEqual(out["m8_lab"], exp_m8)
                self.assertEqual(out["linux_rust"], "false")

        for label, env_overrides in (
            ("workflow_dispatch", {"EVENT_NAME": "workflow_dispatch"}),
            ("zero_base_diff", {"EVENT_NAME": "pull_request", "BASE_SHA": ZERO_OID, "HEAD_SHA": last_head}),
        ):
            with self.subTest(fail_open=label):
                out = self.run_gha_mode(repo, env_overrides, mode="check", include_metadata=True)
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["automation_modules"], "all")
                self.assertEqual(out["m8_lab"], "true")
                self.assertEqual(out["linux_rust"], "true")

    def test_check_workflow_gates_linux_automation_on_scope_outputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIsNone(
            re.search(r"^  (linux_scope|windows_scope):\n", workflow_text, flags=re.MULTILINE),
            "check.yml should not define duplicate linux_scope or windows_scope jobs",
        )

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        for omitted_step in ("Test worker helpers", "Test M8 lab harness", "Check M4 review risks"):
            self.assertNotIn(omitted_step, scope_body, f"scope must not run {omitted_step!r}")
        self.assertIn("automation: ${{ steps.scope.outputs.automation }}", scope_body)
        self.assertIn("automation_modules: ${{ steps.scope.outputs.automation_modules }}", scope_body)
        self.assertIn("m8_lab: ${{ steps.scope.outputs.m8_lab }}", scope_body)
        for needle in ("fetch-depth: 0", "filter: blob:none", "sparse-checkout-cone-mode: false", "sparse-checkout: |", "scripts/", "Cargo.toml", "crates/*/Cargo.toml", "crates/*/src/lib.rs", ".github/workflows/check.yml"):
            self.assertIn(needle, scope_body)
        self.assertNotIn("fetch-depth: 1", scope_body)
        self.assertNotIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            scope_body,
        )

        auto_body = self._extract_check_workflow_job_body(workflow_text, "linux_automation")
        auto_lines = {line.strip() for line in auto_body.splitlines()}
        self.assertIn("name: check (linux automation)", auto_lines)
        self.assertIn("needs: [scope]", auto_lines)
        self.assertIn("runs-on: ubuntu-latest", auto_lines)
        self.assertIn("timeout-minutes: 5", auto_lines)
        self.assertIn("if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.automation == 'true' || needs.scope.outputs.m8_lab == 'true')", auto_lines)
        self.assertIn("fetch-depth: 1", auto_lines)
        self.assertNotIn("Check M4 review risks", auto_body)
        self.assertNotIn("review_check.py", auto_body)

        def auto_step_lines(step_name: str) -> set[str]:
            step_match = re.search(
                rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
                auto_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(step_match, f"missing {step_name} step in linux_automation")
            assert step_match is not None
            return {line.strip() for line in step_match.group(1).splitlines()}

        worker_lines = auto_step_lines("Test worker helpers")
        self.assertIn("if: needs.scope.outputs.automation == 'true'", worker_lines)
        self.assertIn("AUTOMATION_MODULES: ${{ needs.scope.outputs.automation_modules }}", worker_lines)
        self.assertIn('if [[ -n "${AUTOMATION_MODULES:-}" && "$AUTOMATION_MODULES" != "all" ]]; then', worker_lines)
        self.assertIn(
            'python3 scripts/automation/run_tests.py --modules "$AUTOMATION_MODULES"',
            worker_lines,
        )
        self.assertIn("python3 scripts/automation/run_tests.py", worker_lines)

        nightly_text = CHECK_WORKFLOW.with_name("nightly.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/automation/run_tests.py", nightly_text)

        m8_lab_lines = auto_step_lines("Test M8 lab harness")
        self.assertIn("if: needs.scope.outputs.m8_lab == 'true'", m8_lab_lines)
        self.assertIn(
            "run: python3 -m unittest discover -s scripts/m8_lab -p 'test_*.py'",
            m8_lab_lines,
        )

        prototype_audit_lines = auto_step_lines("Audit prototype content and CLI syntax")
        self.assertIn(
            "if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.prototype_browser == 'true' && needs.scope.outputs.docs_static != 'true' && needs.scope.outputs.conformance_static != 'true'",
            prototype_audit_lines,
        )
        self.assertIn("python3 docs/prototypes/prototype_audit.py", prototype_audit_lines)
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_audit.py", prototype_audit_lines)

        static_body = self._extract_check_workflow_job_body(workflow_text, "linux_static")
        static_lines = {line.strip() for line in static_body.splitlines()}
        self.assertIn("fetch-depth: ${{ github.event_name == 'pull_request' && needs.scope.outputs.linux_rust == 'true' && 2 || 1 }}", static_lines)
        review_match = re.search(r"^      - name: Check M4 review risks\n(.*?)(?=^      - |\Z)", static_body, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(review_match, "missing Check M4 review risks step in linux_static")
        assert review_match is not None
        review_lines = {line.strip() for line in review_match.group(1).splitlines()}
        self.assertIn("if: github.event_name == 'pull_request' && needs.scope.outputs.linux_rust == 'true'", review_lines)
        self.assertIn('python3 scripts/automation/review_check.py --base HEAD^1 --head HEAD >> "$GITHUB_STEP_SUMMARY"', review_lines)
        self.assertLess(static_body.index("- name: Check M4 review risks"), static_body.index("- name: Run Linux static checks"))

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("scope", needs_jobs)
        self.assertIn("linux_automation", needs_jobs)
        linux_lines = {line.strip() for line in linux_body.splitlines()}
        self.assertIn("SCOPE_AUTOMATION: ${{ needs.scope.outputs.automation }}", linux_lines)
        self.assertIn("SCOPE_M8_LAB: ${{ needs.scope.outputs.m8_lab }}", linux_lines)
        self.assertIn("LINUX_AUTOMATION_RESULT: ${{ needs.linux_automation.result }}", linux_lines)

        windows_body = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "needs: [scope, windows_build, windows_static, windows_e5, windows_pr_core_build, windows_pr_core_shard, windows_secondary_fault_build, windows_secondary_fault_shard, windows_secondary_no_default_build, windows_secondary_no_default_shard, windows_shard, windows_sentry_sidecar, windows_ord_tui, windows_vscode_extension]",
            windows_body,
        )

        gate_script = self.extract_linux_gate_script(linux_body)
        self.assertIn('if [[ "$SCOPE_AUTOMATION" == "true" || "$SCOPE_M8_LAB" == "true" ]]; then', gate_script)

        cases = [
            # (label, env_overrides, expected_rc, expected_verify)
            ("draft_pr_skips_automation_and_rust", self.linux_gate_non_rust_env(SCOPE_SKIP="true", SCOPE_LINUX_RUST="", SCOPE_ACTIONS="", SCOPE_AUTOMATION="", SCOPE_M8_LAB="", SCOPE_SIGN_ACTION="", SCOPE_VERIFY_PROOF_ACTION="", SCOPE_SENTRY_SIDECAR=""), 0, "verify=false"),
            ("docs_only_pr_passes_when_automation_skipped", self.linux_gate_non_rust_env(), 0, "verify=false"),
            ("non_rust_automation_pr_passes_when_automation_succeeds", self.linux_gate_non_rust_env(SCOPE_AUTOMATION="true", LINUX_AUTOMATION_RESULT="success"), 0, "verify=false"),
            ("non_rust_automation_pr_fails_when_automation_skipped", self.linux_gate_non_rust_env(SCOPE_AUTOMATION="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("non_rust_m8_lab_pr_passes_when_automation_succeeds", self.linux_gate_non_rust_env(SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="success"), 0, "verify=false"),
            ("non_rust_m8_lab_pr_fails_when_automation_skipped", self.linux_gate_non_rust_env(SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("non_rust_actions_only_pr_passes_when_smoke_jobs_skipped", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true"), 0, "verify=false"),
            ("non_rust_sign_action_pr_passes_when_sign_action_succeeds", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true", SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"), 0, "verify=false"),
            ("non_rust_sign_action_pr_fails_when_sign_action_skipped", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true", SCOPE_SIGN_ACTION="true"), 1, None),
            ("non_rust_verify_proof_action_pr_passes_when_succeeds", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success"), 0, "verify=false"),
            ("non_rust_verify_proof_action_pr_passes_when_cold_job_skipped", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success", LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="skipped"), 0, "verify=false"),
            ("non_rust_verify_proof_action_full_ci_pr_fails_when_cold_job_skipped", self.linux_gate_non_rust_env(FULL_CI="true", SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success", LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="skipped"), 1, None),
            ("non_rust_verify_proof_action_full_ci_pr_passes_when_cold_job_succeeds", self.linux_gate_non_rust_env(FULL_CI="true", SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success", LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="success"), 0, "verify=false"),
            ("non_rust_verify_proof_action_push_fails_when_cold_job_skipped", self.linux_gate_non_rust_env(EVENT_NAME="push", SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", SCOPE_ACTION_COLD="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success", LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="skipped"), 1, None),
            ("non_rust_verify_proof_action_push_passes_when_cold_job_succeeds", self.linux_gate_non_rust_env(EVENT_NAME="push", SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true", SCOPE_ACTION_COLD="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success", LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="success"), 0, "verify=false"),
            ("non_rust_verify_proof_action_pr_fails_when_skipped", self.linux_gate_non_rust_env(SCOPE_ACTIONS="true", SCOPE_VERIFY_PROOF_ACTION="true"), 1, None),
            ("non_rust_sign_action_pr_fails_when_sign_action_fails", self.linux_gate_non_rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="failure"), 1, None),
            ("non_rust_ready_pr_fails_when_automation_fails", self.linux_gate_non_rust_env(LINUX_AUTOMATION_RESULT="failure"), 1, None),
            ("non_rust_ready_pr_fails_when_automation_cancelled", self.linux_gate_non_rust_env(LINUX_AUTOMATION_RESULT="cancelled"), 1, None),
            ("rust_ready_pr_passes_when_all_succeed_and_sign_action_skipped", self.linux_gate_rust_env(), 0, "verify=true"),
            ("rust_ready_pr_passes_when_automation_skipped", self.linux_gate_rust_env(LINUX_AUTOMATION_RESULT="skipped"), 0, "verify=true"),
            ("rust_ready_pr_with_automation_fails_when_automation_skipped", self.linux_gate_rust_env(SCOPE_AUTOMATION="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("rust_ready_pr_with_m8_lab_fails_when_automation_skipped", self.linux_gate_rust_env(SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("rust_push_without_automation_passes_when_automation_skipped", self.linux_gate_rust_env(EVENT_NAME="push", LINUX_AUTOMATION_RESULT="skipped"), 0, "verify=true"),
            ("rust_push_with_m8_lab_fails_when_automation_skipped", self.linux_gate_rust_env(EVENT_NAME="push", SCOPE_M8_LAB="true", LINUX_AUTOMATION_RESULT="skipped"), 1, None),
            ("rust_and_sign_action_pr_passes_when_all_succeed", self.linux_gate_rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"), 0, "verify=true"),
            ("rust_and_sign_action_pr_fails_when_sign_action_fails", self.linux_gate_rust_env(SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="failure"), 1, None),
            ("rust_ready_pr_fails_when_automation_fails", self.linux_gate_rust_env(LINUX_AUTOMATION_RESULT="failure"), 1, None),
            ("rust_ready_pr_fails_when_cli_smoke_fails", self.linux_gate_rust_env(LINUX_CLI_SMOKE_RESULT="failure"), 1, None),
            ("rust_ready_pr_fails_when_cli_smoke_skipped", self.linux_gate_rust_env(LINUX_CLI_SMOKE_RESULT="skipped"), 1, None),
            ("non_rust_ready_pr_fails_when_cli_smoke_fails", self.linux_gate_non_rust_env(LINUX_CLI_SMOKE_RESULT="failure"), 1, None),
            ("linux_rust_static_passes_when_linux_static_succeeds", self.linux_gate_non_rust_env(SCOPE_LINUX_RUST_STATIC="true", LINUX_STATIC_RESULT="success"), 0, "verify=false"),
            ("linux_rust_static_fails_when_linux_static_skipped", self.linux_gate_non_rust_env(SCOPE_LINUX_RUST_STATIC="true", LINUX_STATIC_RESULT="skipped"), 1, None),
            ("cli_smoke_passes_when_linux_cli_smoke_succeeds", self.linux_gate_non_rust_env(SCOPE_CLI_SMOKE="true", LINUX_CLI_SMOKE_RESULT="success"), 0, "verify=false"),
            ("cli_smoke_fails_when_linux_cli_smoke_skipped", self.linux_gate_non_rust_env(SCOPE_CLI_SMOKE="true", LINUX_CLI_SMOKE_RESULT="skipped"), 1, None),
        ]

        self.run_gate_script_cases(gate_script, cases, base_env={**BASE_LINUX_GATE_ENV, **LINUX_GATE_BASE_ENV, "SCOPE_DOCTEST": "false"}, use_github_output=True, subtest_key="case")

    def test_check_workflow_linux_cli_smoke_parallel_job_contract(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        linux_build_body = self._extract_check_workflow_job_body(workflow_text, "linux_build")
        self.assertNotIn("cargo build --locked --release -p pqvcs-cli --bin ord", linux_build_body)
        self.assertNotIn("scripts/agent-workflows-doc-smoke.sh", linux_build_body)
        self.assertNotIn("docs/prototypes/prototype_audit.py", linux_build_body)
        upload_ord_match = re.search(r"      - name: Upload Linux build artifacts\n(.*?)(?=      - |\Z)", linux_build_body, flags=re.DOTALL)
        self.assertIsNotNone(upload_ord_match, "missing Upload Linux build artifacts step in linux_build")
        assert upload_ord_match is not None
        upload_ord_step = upload_ord_match.group(1)
        self.assertIn("uses: ./actions/batch-upload-artifacts", upload_ord_step)
        self.assertIn('"name": "linux-ord-binary"', upload_ord_step)
        self.assertIn('"paths": ["target/debug/ord"]', upload_ord_step)
        self.assertIn('"enabled": ${{ needs.scope.outputs.linux_test_packages == \'workspace\' || contains(format(\',{0},\', needs.scope.outputs.linux_test_packages), \',pqvcs-cli,\') || needs.scope.outputs.e5 == \'true\' || needs.scope.outputs.binary_replay == \'true\' || needs.scope.outputs.verify_proof_action == \'true\' || needs.scope.outputs.verify_provenance_action == \'true\' || needs.scope.outputs.ord_tui == \'true\' || needs.scope.outputs.ord_mcp == \'true\' || needs.scope.outputs.vscode_extension == \'true\' || needs.scope.outputs.neovim_plugin == \'true\' }}', upload_ord_step)

        cli_smoke_body = self._extract_check_workflow_job_body(workflow_text, "linux_cli_smoke")
        cli_smoke_lines = {line.strip() for line in cli_smoke_body.splitlines()}
        self.assertIn("name: check (linux cli smoke)", cli_smoke_lines)
        self.assertIn("needs: [scope, linux_build]", cli_smoke_lines)
        self.assertIn(
            "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cli_smoke == 'true' && ((needs.scope.outputs.linux_rust == 'true' && needs.linux_build.result == 'success') || needs.scope.outputs.linux_rust != 'true')\"",
            cli_smoke_lines,
        )
        cli_smoke_standalone = (
            "((needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.cli_smoke == 'true') || (needs.scope.outputs.linux_rust == 'true' && needs.scope.outputs.linux_test_packages != 'workspace' && !contains(format(',{0},', needs.scope.outputs.linux_test_packages), ',pqvcs-cli,')))")
        self.assertIn(
            "      - name: Setup pinned Rust toolchain (standalone cli smoke)\n"
            f"        if: {cli_smoke_standalone} && steps.ord_cache.outputs.cache-hit != 'true'\n"
            "        uses: ./actions/setup-rust-toolchain\n",
            cli_smoke_body,
        )
        for job_name, miss_prefix in (("linux_e5", "needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'"), ("linux_cli_smoke", f"{cli_smoke_standalone} && steps.ord_cache.outputs.cache-hit != 'true'")):
            with self.subTest(standalone_fallback_job=job_name):
                job_body = self._extract_check_workflow_job_body(workflow_text, job_name)
                env_header = job_body.split("    steps:\n", 1)[0]
                for env_line in (
                    "CARGO_INCREMENTAL: 0", "CARGO_PROFILE_DEV_DEBUG: 0",
                    "CARGO_PROFILE_TEST_DEBUG: 0", "CARGO_PROFILE_DEV_STRIP: symbols",
                    "CARGO_PROFILE_TEST_STRIP: symbols", "ORD_BUILD_COMMIT: ci-build",
                ):
                    self.assertIn(env_line, env_header)
                for expected in (
                    f"      - name: Setup CI tools\n        if: {miss_prefix}\n        uses: ./actions/setup-ci-tools\n",
                    f"      - name: Restore target cache\n        id: target_cache\n        if: {miss_prefix} && runner.environment == 'github-hosted'\n",
                    "key: rust-target-build-${{ runner.os }}-${{ runner.arch }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-${{ steps.zstd_prefix.outputs.valid == 'true' && 'zstd1' || 'zstd0' }}-strip1-",
                    f"      - name: Export GitHub Actions cache env\n        if: {miss_prefix} && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key == ''\n        continue-on-error: true\n        uses: ./actions/export-gha-cache-env\n",
                    f"      - name: Configure sccache\n        id: sccache\n        if: {miss_prefix} && (runner.environment != 'github-hosted' || steps.target_cache.outputs.cache-matched-key == '')\n",
                    "run: scripts/sccache-probe.sh",
                    f"      - name: Restore source mtimes from target cache\n        if: {miss_prefix} && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''\n        run: python3 scripts/prune-target-cache.py --restore-mtimes --target target\n",
                    "run: sccache --show-stats",
                ):
                    self.assertIn(expected, job_body)
                self.assertNotIn("- name: Save target cache", job_body)
        self.assertIn(
            "      - name: Build ord binary (standalone cli smoke)\n"
            f"        if: {cli_smoke_standalone} && steps.ord_cache.outputs.cache-hit != 'true'\n"
            "        run: cargo build --locked -q -p pqvcs-cli --bin ord\n",
            cli_smoke_body,
        )
        self.assertNotIn("cargo-nextest", cli_smoke_body)
        self.assertNotIn("linux-nextest-archive", cli_smoke_body)
        self.assertIn(
            "      - name: Download Linux ord binary\n"
            "        if: needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.linux_test_packages == 'workspace' || contains(format(',{0},', needs.scope.outputs.linux_test_packages), ',pqvcs-cli,'))\n",
            cli_smoke_body,
        )
        self.assertIn(
            "      - name: Verify downloaded ord binary\n"
            "        if: needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.linux_test_packages == 'workspace' || contains(format(',{0},', needs.scope.outputs.linux_test_packages), ',pqvcs-cli,'))\n",
            cli_smoke_body,
        )
        self.assertIn("name: linux-ord-binary", cli_smoke_body)
        self.assertIn("path: ${{ runner.temp }}/ord-bin", cli_smoke_body)
        self.assertIn('chmod +x "$ord_bin"', cli_smoke_body)
        self.assertIn('if [[ ! -x "$ord_bin" ]]; then', cli_smoke_body)
        self.assertIn('ORD_KEY_DIR="$canary_dir" bash scripts/agent-workflows-doc-smoke.sh --ord "$ORD_BIN"', cli_smoke_body)
        self.assertIn('ORD_KEY_DIR="$canary_dir" bash scripts/tutorial-doc-smoke.sh --ord "$ORD_BIN"', cli_smoke_body)
        self.assertIn('ORD_KEY_DIR="$canary_dir" bash examples/parallel-agents-demo/run.sh --ord "$ORD_BIN"', cli_smoke_body)
        self.assertIn('python3 docs/prototypes/prototype_audit.py --exec-ord-bin "$ORD_BIN"', cli_smoke_body)

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_cli_smoke", needs_jobs)
        self.assertIn("SCOPE_LINUX_RUST_STATIC: ${{ needs.scope.outputs.linux_rust_static }}", linux_body)
        self.assertIn("SCOPE_CLI_SMOKE: ${{ needs.scope.outputs.cli_smoke }}", linux_body)
        self.assertIn("LINUX_CLI_SMOKE_RESULT: ${{ needs.linux_cli_smoke.result }}", linux_body)
        self.assertIn('if [[ "$SCOPE_CLI_SMOKE" == "true" || "$EVENT_NAME" != "pull_request" || "$FULL_CI" == "true" ]]; then', linux_body)

    def test_check_workflow_ord_upload_guards_and_adapter_dedupe(self) -> None:
        assert_ord_upload_guards_and_adapter_dedupe(self)

    def test_check_workflow_linux_sign_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn("actions: ${{ steps.scope.outputs.actions }}", scope_body)
        self.assertIn("sign_action: ${{ steps.scope.outputs.sign_action }}", scope_body)
        self.assertIn("verify_proof_action: ${{ steps.scope.outputs.verify_proof_action }}", scope_body)

        sign_body = self._extract_check_workflow_job_body(workflow_text, "linux_sign_action")
        sign_lines = {line.strip() for line in sign_body.splitlines()}
        for line in ("runs-on: ubuntu-latest", "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.sign_action == 'true'", "CARGO_PROFILE_TEST_DEBUG: 0", "CARGO_PROFILE_DEV_STRIP: symbols", "CARGO_PROFILE_TEST_STRIP: symbols", "uses: ./actions/setup-rust-toolchain", "uses: ./actions/sign", "upload: none"):
            self.assertIn(line, sign_lines)
        self.assertNotIn("contents: write", sign_body)
        self.assertIn('echo "::add-mask::$key"', sign_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", sign_body)
        self.assertIn('"$pqvcs_sign_bin" keygen --profile default --out "$keygen_file"', sign_body)
        self.assertIn("PQVCS_SIGN_BIN: ${{ runner.temp }}/pqvcs-sign-target/release/pqvcs-sign", sign_body)
        self.assertIn("bash scripts/onramp-action-test.sh default", sign_body)
        self.assertIn("bash scripts/onramp-action-test.sh strict", sign_body)
        self.assertNotIn("cargo run", sign_body)
        self.assertNotIn("rust-target-build-", sign_body)
        self.assertNotIn("sign-action-cold-fixtures", sign_body)

        cold_body = self._extract_check_workflow_job_body(workflow_text, "linux_sign_action_cold")
        cold_lines = {line.strip() for line in cold_body.splitlines()}
        self.assertIn("needs: [scope]", cold_lines)
        self.assertNotIn("sign-action-cold-fixtures", cold_body)
        self.assertIn("crates/pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt", cold_body)
        self.assertIn('echo "::add-mask::$key"', cold_body)

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_sign_action", needs_jobs)
        self.assertIn("linux_sign_action_cold", needs_jobs)
        self.assertIn("linux_verify_proof_action", needs_jobs)
        self.assertIn("linux_verify_proof_action_cold", needs_jobs)

    def test_codeql_workflow_scope_job_passes_push_env_inputs(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        job_match = re.search(
            r"^  codeql_scope:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing job codeql_scope in codeql.yml")
        assert job_match is not None
        job_body = job_match.group(1)

        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match, "missing permissions in codeql_scope")
        assert perm_match is not None
        perm_lines = {
            line.strip()
            for line in perm_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(perm_lines, {"actions: read", "contents: read"})
        for needle in ("fetch-depth: 0", "filter: blob:none", "sparse-checkout-cone-mode: false", "sparse-checkout: |", "scripts/", "Cargo.toml", "crates/*/Cargo.toml", "crates/*/src/lib.rs", ".github/workflows/check.yml"):
            self.assertIn(needle, job_body)
        self.assertNotIn("fetch-depth: 1", job_body)

        step_match = re.search(
            r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Classify changed paths step in codeql_scope",
        )
        assert step_match is not None
        step_lines = {line.strip() for line in step_match.group(1).splitlines()}
        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: codeql.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh --mode codeql",
        )
        for expected in expected_lines:
            self.assertIn(
                expected,
                step_lines,
                f"codeql_scope Classify changed paths step missing: {expected}",
            )

    def test_codeql_workflow_rust_target_cache_key_is_toolchain_scoped(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        analyze_rust_body = self._extract_check_workflow_job_body(workflow_text, "analyze_rust")
        self.assertIn("ORD_BUILD_COMMIT: ci-build", analyze_rust_body.split("    steps:\n", 1)[0])
        step_match = re.search(
            r"^      - name: Restore CodeQL Rust extraction target cache\n(.*?)(?=^      - |\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Restore CodeQL Rust extraction target cache step in codeql.yml",
        )
        assert step_match is not None
        step_lines = [line.strip() for line in step_match.group(1).splitlines()]
        tc = "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}"
        lock = f"{tc}-${{{{ hashFiles('Cargo.lock', 'sidecars/sentry-telemetry/Cargo.lock') }}}}"
        prune = f"{lock}-${{{{ hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py') }}}}"
        bucket = f"{prune}-${{{{ steps.cache_bucket.outputs.date }}}}"
        self.assertIn(f"key: {bucket}-r${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}", step_lines)
        for prefix in (f"{bucket}-", f"{prune}-", f"{lock}-", f"{tc}-"):
            self.assertIn(prefix, step_lines)
        self.assertNotIn("codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-", step_lines)

    def test_codeql_config_excludes_non_production_ci_adapter_crates(self) -> None:
        config_lines = [
            line.strip()
            for line in CODEQL_CONFIG.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for expected in (
            "- crates/*/tests/**",
            "- crates/pqvcs-server-sim/**",
            "- crates/pqvcs-bench/**",
            "- crates/pqvcs-e5-test-adapter/**",
            "- crates/pqvcs-feature-qualification-adapter/**",
            "- crates/pqvcs-nextest-adapter-common/**",
            "- crates/pqvcs-evidence-gate-adapter/**",
        ):
            self.assertIn(expected, config_lines)

    def test_appliance_container_scope_and_workflow_contract(self) -> None:
        from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV

        for path in ("deploy/appliance/Dockerfile", "deploy/appliance/docker-compose.yml", "deploy/appliance/.env.example"):
            with self.subTest(appliance_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual((out["appliance_container"], out["automation"]), ("true", "true"))
                for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(out[key], "false")

                codeql_out = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(codeql_out[key], "false")

        readme_out = self.run_classify_stdin("deploy/appliance/README.md\n", mode="check", include_metadata=True)
        self.assertEqual((readme_out["appliance_container"], readme_out["automation"], readme_out["docs_static"]), ("false", "true", "true"))
        self.assertEqual([readme_out[k] for k in ("rust", "linux_rust", "windows_rust", "macos_rust")], ["false"] * 4)

        dockerignore_out = self.run_classify_stdin(".dockerignore\n", mode="check", include_metadata=True)
        self.assertEqual(dockerignore_out["appliance_container"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust", "deps"):
            self.assertEqual(dockerignore_out[key], "false")

        for trigger_path in (
            "rust-toolchain.toml",
            "Cargo.lock",
            ".github/workflows/check.yml",
            "scripts/build-appliance-binaries.sh",
            "crates/pqvcs-m8-production-service/src/lib.rs",
            "crates/pqvcs-hosted-service/src/main.rs",
            "crates/pqvcs-hosted-service/src/bin/pqvcs_appliance.rs",
        ):
            with self.subTest(trigger_path=trigger_path):
                out = self.run_classify_stdin(f"{trigger_path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["appliance_container"], "true")

        self.assertEqual(
            self.run_classify_stdin("rust-toolchain.toml\n", mode="check", include_metadata=True)["automation"],
            "true",
        )

        for mode in ("check", "codeql"):
            self.assertEqual(
                self.run_classify_stdin("", mode=mode, include_metadata=True)["appliance_container"],
                "true",
            )

        for unrelated_path in (
            "README.md",
            "docs/onramp/README.md",
            "crates/pqvcs-cli/src/main.rs",
            "scripts/check.sh",
            "infra/pulumi/index.ts",
        ):
            with self.subTest(unrelated_path=unrelated_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{unrelated_path}\n", mode="check", include_metadata=True)[
                        "appliance_container"
                    ],
                    "false",
                )

        repo, base = self.init_repo()
        appliance_df = repo / "deploy" / "appliance" / "Dockerfile"
        appliance_df.parent.mkdir(parents=True, exist_ok=True)
        appliance_df.write_text("# appliance smoke\n", encoding="utf-8")
        git(repo, "add", "deploy/appliance/Dockerfile")
        git(repo, "commit", "-m", "edit appliance dockerfile")
        gha_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": git(repo, "rev-parse", "HEAD")},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_out["appliance_container"], "true")
        self.assertEqual(gha_out["automation"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
            self.assertEqual(gha_out[key], "false")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIn(
            "appliance_container: ${{ steps.scope.outputs.appliance_container }}",
            self._extract_check_workflow_job_body(workflow_text, "scope"),
        )
        appliance_body = self._extract_check_workflow_job_body(
            workflow_text, "linux_appliance_container"
        )
        for snippet in (
            "name: check (linux appliance container)", "runs-on: ubuntu-latest",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.appliance_container == 'true'",
            "packages: write", "docker compose -f deploy/appliance/docker-compose.yml config --quiet",
            "uses: ./actions/cargo-registry-cache", "key: rust-target-appliance-${{ runner.os }}-${{ runner.arch }}-",
            "python3 scripts/prune-target-cache.py --restore-mtimes --target target-appliance",
            "name: Pull or build Bookworm builder-base image",
            "PUSH_BUILDER_BASE: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
            "bash scripts/ci-appliance-builder-image.sh", "bash /src/scripts/build-appliance-binaries.sh",
            "docker build -f deploy/appliance/Dockerfile --target runtime-prebuilt --build-context prebuilt=dist-appliance-ci -t ordinality-appliance:ci-smoke .",
            "/usr/local/bin/pqvcs-m8-production-service", "/usr/local/bin/pqvcs-hosted-service", "/usr/local/bin/pqvcs-appliance",
            "LicenseRef-Ordinality-Commercial", "org.opencontainers.image.licenses",
            "license.existingSecret=ci-vendor-license", "license.localEvaluationPilot=true",
            "ERR_LICENSE_MISSING", "--local-evaluation-pilot", "actions/cache/save@",
        ):
            self.assertIn(snippet, appliance_body)
        builder_script = (CHECK_WORKFLOW.parents[2] / "scripts" / "ci-appliance-builder-image.sh").read_text(encoding="utf-8")
        for s_snip in (
            "sha256sum deploy/appliance/Dockerfile",
            "ghcr.io/${owner}/ordinality-appliance-builder:linux-${arch}-${dockerfile_sha256}",
            'docker pull "$ghcr_ref"', "--target builder-base", "ordinality-appliance-builder:ci", 'docker push "$ghcr_ref"',
        ):
            self.assertIn(s_snip, builder_script)
        for forbidden in (
            "docker/setup-buildx-action", "docker/build-push-action", "type=gha", "apt-get",
            "appliance-builder-base", "appliance_builder_base_cache", "docker save", "zstd -T0 -3",
        ):
            self.assertNotIn(forbidden, appliance_body)

        dockerfile_text = (CHECK_WORKFLOW.parents[2] / "deploy" / "appliance" / "Dockerfile").read_text(
            encoding="utf-8"
        )
        for df_snippet in (
            "FROM ${RUST_IMAGE} AS builder-base",
            "FROM builder-base AS builder",
            "mold --version",
            "ld.mold --version",
        ):
            self.assertIn(df_snippet, dockerfile_text)

        linux_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match)
        assert needs_match is not None
        self.assertIn("linux_appliance_container", [item.strip() for item in needs_match.group(1).split(",")])
        self.assertIn("SCOPE_APPLIANCE_CONTAINER: ${{ needs.scope.outputs.appliance_container }}", linux_body)
        self.assertIn("LINUX_APPLIANCE_CONTAINER_RESULT: ${{ needs.linux_appliance_container.result }}", linux_body)

        gate_script = self.extract_linux_gate_script(linux_body)

        self.run_gate_script_cases(
            gate_script,
            [
                ("non_rust_appliance_pr_passes_when_appliance_succeeds", self.linux_gate_non_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="success"), 0, "verify=false"),
                ("non_rust_appliance_pr_fails_when_appliance_skipped", self.linux_gate_non_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="skipped"), 1, None),
                ("non_rust_appliance_pr_fails_when_appliance_fails", self.linux_gate_non_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="failure"), 1, None),
                ("rust_and_appliance_pr_passes_when_appliance_succeeds", self.linux_gate_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="success"), 0, "verify=true"),
                ("rust_and_appliance_pr_fails_when_appliance_fails", self.linux_gate_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="failure"), 1, None),
                ("rust_and_appliance_pr_fails_when_appliance_skipped", self.linux_gate_rust_env(SCOPE_APPLIANCE_CONTAINER="true", LINUX_APPLIANCE_CONTAINER_RESULT="skipped"), 1, None),
            ],
            base_env=LINUX_GATE_BASE_ENV, use_github_output=True, subtest_key="appliance_gate_case",
        )

    def test_windows_and_macos_ui_cache_and_sccache_parity(self) -> None:
        assert_windows_and_macos_ui_cache_and_sccache_parity(self)


if __name__ == "__main__":
    unittest.main()
