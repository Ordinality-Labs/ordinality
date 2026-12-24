import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_scope_test_support import (
    BASH,
    CHECK_WORKFLOW,
    CODEQL_CONFIG,
    CODEQL_WORKFLOW,
    CiScopeTestBase,
)


class CiScopeWorkflowsTest(CiScopeTestBase):
    def test_windows_check_ps1_passes_active_units_file_as_named_parameter(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("@extraArgs", workflow_text)
        self.assertNotIn('"-ActiveUnitsFile"', workflow_text)

        invocations = re.findall(
            r"run: \./scripts/check\.ps1 .+$",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertGreaterEqual(len(invocations), 4, invocations)

        named = [line.strip() for line in invocations if "-ActiveUnitsFile" in line]
        self.assertEqual(
            len(named),
            3,
            f"expected three Windows compile jobs to pass -ActiveUnitsFile, got: {invocations}",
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
            "windows_secondary",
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
            "GH_REPO: ${{ github.repository }}",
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
                self.assertEqual(perm_lines, {"actions: read", "contents: read"})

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

        def job_block(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        scope_block = job_block("scope")
        self.assertIn(
            "linux_rust: ${{ steps.scope.outputs.linux_rust }}",
            scope_block,
        )
        self.assertIn(
            "windows_rust: ${{ steps.scope.outputs.windows_rust }}",
            scope_block,
        )
        self.assertIn(
            "static_scripts: ${{ steps.scope.outputs.static_scripts }}",
            scope_block,
        )
        self.assertIn(
            "conformance_static: ${{ steps.scope.outputs.conformance_static }}",
            scope_block,
        )

        conformance_static_block = job_block("linux_conformance_static")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.conformance_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            conformance_static_block,
        )
        self.assertIn("python3 docs/m4/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("python3 docs/m7/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("! -name 'test_qualification_cases.py'", conformance_static_block)

        for job_name in ("linux_build", "linux_secondary", "linux_shard"):
            with self.subTest(linux_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true'",
                    job_block(job_name),
                )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.static_scripts == 'true')",
            job_block("linux_static"),
        )

        for job_name in (
            "windows_build",
            "windows_secondary",
            "windows_shard",
        ):
            with self.subTest(windows_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true'",
                    job_block(job_name),
                )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.windows_rust == 'true' || needs.scope.outputs.static_scripts == 'true')",
            job_block("windows_static"),
        )

        linux_gate = job_block("linux")
        self.assertIn(
            "SCOPE_LINUX_RUST: ${{ needs.scope.outputs.linux_rust }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_CONFORMANCE_STATIC: ${{ needs.scope.outputs.conformance_static }}",
            linux_gate,
        )
        self.assertIn(
            "LINUX_CONFORMANCE_STATIC_RESULT: ${{ needs.linux_conformance_static.result }}",
            linux_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", linux_gate)

        windows_gate = job_block("windows")
        self.assertIn(
            "SCOPE_WINDOWS_RUST: ${{ needs.scope.outputs.windows_rust }}",
            windows_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            windows_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", windows_gate)

    def test_check_workflow_runs_linux_automation_in_parallel_with_scope(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIsNone(
            re.search(r"^  (linux_scope|windows_scope):\n", workflow_text, flags=re.MULTILINE),
            "check.yml should not define duplicate linux_scope or windows_scope jobs",
        )

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        scope_body = job_body("scope")
        for omitted_step in (
            "Test worker helpers",
            "Test M8 lab harness",
            "Check M4 review risks",
        ):
            self.assertNotIn(
                omitted_step,
                scope_body,
                f"scope must not run {omitted_step!r}",
            )
        self.assertIn("fetch-depth: 1", scope_body)
        self.assertNotIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            scope_body,
        )

        auto_body = job_body("linux_automation")
        auto_lines = {line.strip() for line in auto_body.splitlines()}
        self.assertIn("name: check (linux automation)", auto_lines)
        self.assertIn("runs-on: ubuntu-latest", auto_lines)
        self.assertIn("timeout-minutes: 5", auto_lines)
        self.assertIn(
            "if: github.event_name != 'pull_request' || github.event.pull_request.draft != true",
            auto_lines,
        )
        self.assertIsNone(
            re.search(r"^    needs:", auto_body, flags=re.MULTILINE),
            "linux_automation must not declare needs so it runs in parallel with scope",
        )
        self.assertIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            auto_lines,
        )
        self.assertIn("- name: Test worker helpers", auto_lines)
        self.assertIn("run: python3 scripts/automation/run_tests.py", auto_lines)
        self.assertIn("- name: Test M8 lab harness", auto_lines)
        self.assertIn(
            "run: python3 -m unittest discover -s scripts/m8-lab -p 'test_*.py'",
            auto_lines,
        )

        review_step = re.search(
            r"^      - name: Check M4 review risks\n(.*?)(?=^      - |\Z)",
            auto_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(review_step, "missing Check M4 review risks step in linux_automation")
        assert review_step is not None
        review_lines = {line.strip() for line in review_step.group(1).splitlines()}
        self.assertIn("if: github.event_name == 'pull_request'", review_lines)
        self.assertIn(
            'python3 scripts/automation/review_check.py --base HEAD^1 --head HEAD >> "$GITHUB_STEP_SUMMARY"',
            review_lines,
        )

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("scope", needs_jobs)
        self.assertIn("linux_automation", needs_jobs)
        self.assertIn(
            "LINUX_AUTOMATION_RESULT: ${{ needs.linux_automation.result }}",
            {line.strip() for line in linux_body.splitlines()},
        )

        windows_body = job_body("windows")
        self.assertIn(
            "needs: [scope, windows_build, windows_static, windows_secondary, windows_shard]",
            windows_body,
        )

        gate_run_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_run_match, "missing Require Linux checks to pass run script")
        assert gate_run_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_run_match.group(1).splitlines()
        )

        cases = [
            # (label, env_overrides, expected_rc, expected_verify)
            (
                "draft_pr_skips_automation_and_rust",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "true",
                    "SCOPE_LINUX_RUST": "",
                    "SCOPE_ACTIONS": "",
                    "SCOPE_SIGN_ACTION": "",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_ready_pr_passes_when_automation_succeeds",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_sign_action_pr_passes_when_sign_action_succeeds",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "success",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_sign_action_pr_fails_when_sign_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "success",
                },
                1,
                None,
            ),
            (
                "non_rust_actions_pr_fails_when_verify_proof_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_sign_action_pr_fails_when_sign_action_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "failure",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_cancelled",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "cancelled",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "rust_ready_pr_passes_when_all_succeed_and_sign_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=true",
            ),
            (
                "rust_and_sign_action_pr_passes_when_all_succeed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=true",
            ),
            (
                "rust_and_sign_action_pr_fails_when_sign_action_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "failure",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "rust_ready_pr_fails_when_automation_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            for label, env_overrides, expected_rc, expected_verify in cases:
                with self.subTest(case=label):
                    gh_output = Path(tmp) / f"{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env["SCOPE_CONFORMANCE_STATIC"] = "false"
                    env["LINUX_CONFORMANCE_STATIC_RESULT"] = "skipped"
                    env.update(env_overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", gate_script],
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    output_text = gh_output.read_text(encoding="utf-8").strip()
                    if expected_verify is None:
                        self.assertEqual(output_text, "")
                    else:
                        self.assertEqual(output_text, expected_verify)

    def test_check_workflow_linux_sign_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        scope_body = job_body("scope")
        self.assertIn("actions: ${{ steps.scope.outputs.actions }}", scope_body)
        self.assertIn("sign_action: ${{ steps.scope.outputs.sign_action }}", scope_body)

        sign_body = job_body("linux_sign_action")
        sign_lines = {line.strip() for line in sign_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", sign_lines)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.actions == 'true' || needs.scope.outputs.sign_action == 'true')",
            sign_lines,
        )
        self.assertNotIn("contents: write", sign_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", sign_lines)
        self.assertIn("uses: ./actions/sign", sign_lines)
        self.assertIn("upload: none", sign_lines)
        self.assertIn('echo "::add-mask::$key"', sign_body)
        self.assertIn(
            'cargo run --locked -q -p pqvcs-sign -- keygen --profile default --out "$key_file"',
            sign_body,
        )

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_sign_action", needs_jobs)
        self.assertIn("linux_verify_proof_action", needs_jobs)

    def test_check_workflow_linux_verify_proof_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        verify_body = job_body("linux_verify_proof_action")
        verify_lines = {line.strip() for line in verify_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", verify_lines)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.actions == 'true'",
            verify_lines,
        )
        self.assertNotIn("contents: write", verify_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", verify_lines)
        self.assertIn("uses: ./actions/verify-proof", verify_lines)
        self.assertIn("pqvcs/proof-verify-result/v1", verify_body)
        self.assertIn("pqvcs/proof-refusal/v1", verify_body)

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
        self.assertIn(
            "key: codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock', 'sidecars/sentry-telemetry/Cargo.lock') }}-${{ hashFiles('scripts/prune-target-cache.py') }}",
            step_lines,
        )
        self.assertIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-",
            step_lines,
        )
        self.assertNotIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-",
            step_lines,
        )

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


if __name__ == "__main__":
    unittest.main()
