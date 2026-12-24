import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from ci_scope_test_support import (
    BASH,
    CHECK_WORKFLOW,
    CiScopeTestBase,
)


class CiScopeSecondaryLanesTest(CiScopeTestBase):
    def test_check_workflow_secondary_lane_gating_and_gate_contracts(self) -> None:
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
        for expected in (
            "fault: ${{ steps.scope.outputs.fault }}",
            "no_default: ${{ steps.scope.outputs.no_default }}",
            "e5: ${{ steps.scope.outputs.e5 }}",
            "linux_secondary_lanes: ${{ steps.scope.outputs.linux_secondary_lanes }}",
            "windows_secondary_lanes: ${{ steps.scope.outputs.windows_secondary_lanes }}",
        ):
            self.assertIn(expected, scope_body)

        linux_secondary = job_body("linux_secondary")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.fault == 'true' || needs.scope.outputs.no_default == 'true' || needs.scope.outputs.e5 == 'true')",
            linux_secondary,
        )
        self.assertIn(
            "lane: ${{ fromJSON(needs.scope.outputs.linux_secondary_lanes || '[]') }}",
            linux_secondary,
        )

        windows_build = job_body("windows_build")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            windows_build,
        )
        upload_archive_match = re.search(
            r"^      - name: Upload Windows nextest archive\n(.*?)(?=^      - |\Z)",
            windows_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            upload_archive_match,
            "missing Upload Windows nextest archive step in windows_build",
        )
        assert upload_archive_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            upload_archive_match.group(1),
        )

        windows_secondary = job_body("windows_secondary")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (needs.scope.outputs.fault == 'true' || needs.scope.outputs.no_default == 'true' || needs.scope.outputs.e5 == 'true')",
            windows_secondary,
        )
        self.assertIn(
            "lane: ${{ fromJSON(needs.scope.outputs.windows_secondary_lanes || '[]') }}",
            windows_secondary,
        )
        for removed_job in ("windows_fault_build", "windows_fault"):
            self.assertNotIn(f"\n  {removed_job}:\n", workflow_text)

        # Exercise check (linux) gate script with per-lane combinations.
        linux_gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            job_body("linux"),
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(linux_gate_match)
        assert linux_gate_match is not None
        linux_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in linux_gate_match.group(1).splitlines()
        )

        linux_cases = (
            (
                "all_secondary_disabled_and_skipped_passes_without_verify",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "e5_only_succeeds_without_four_lane_verify",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "e5_enabled_but_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "fault_and_no_default_enabled_verifies_evidence",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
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
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "LINUX_SECONDARY_LANES": "",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "static_scripts_only_with_linux_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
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
                "static_scripts_only_with_linux_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "failure",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "success",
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
                "conformance_static_only_with_job_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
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
                "conformance_static_only_with_job_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "failure",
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
        )

        with tempfile.TemporaryDirectory() as tmp:
            for label, env_overrides, expected_rc, expected_verify in linux_cases:
                with self.subTest(linux_gate_case=label):
                    gh_output = Path(tmp) / f"linux_{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env["SCOPE_CONFORMANCE_STATIC"] = "false"
                    env["LINUX_CONFORMANCE_STATIC_RESULT"] = "skipped"
                    env.update(env_overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", linux_gate_script],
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

        # Exercise check (windows) gate script with per-lane combinations.
        windows_gate_body = job_body("windows")
        self.assertIn(
            "SCOPE_CACHE_PRUNING: ${{ needs.scope.outputs.cache_pruning }}",
            windows_gate_body,
        )
        windows_gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            windows_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_gate_match)
        assert windows_gate_match is not None
        windows_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in windows_gate_match.group(1).splitlines()
        )

        windows_cases = (
            (
                "all_secondary_disabled_and_skipped_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_only_with_fault_disabled_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": '["E5"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_enabled_but_windows_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": '["E5"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "fault_only_enabled_and_windows_secondary_succeeded_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "fault_only_enabled_but_windows_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "all_secondary_disabled_but_windows_secondary_failed_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "failure",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "pr_without_full_ci_allows_skipped_windows_shard",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_or_cache_pruning_allows_skipped_windows_build",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_with_failed_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "failure",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "push_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "full_ci_pr_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_succeeded_windows_build_and_skipped_shard_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "push_with_skipped_windows_shard_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "WINDOWS_SECONDARY_LANES": "",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "static_scripts_only_with_windows_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "static_scripts_only_with_windows_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "static_scripts_only_with_windows_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "failure",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
        )

        for label, env_overrides, expected_rc in windows_cases:
            with self.subTest(windows_gate_case=label):
                env = os.environ.copy()
                env.update(env_overrides)
                proc = subprocess.run(
                    [BASH, "-e", "-c", windows_gate_script],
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


if __name__ == "__main__":
    unittest.main()
