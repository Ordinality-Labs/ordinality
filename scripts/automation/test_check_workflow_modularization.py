"""Contract tests for modularized check.yml, merge-queue fast-cancel, and Windows shard hardening."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from harness_helpers import extract_check_suite_job_body, read_check_workflow_suite_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_YML = ROOT / ".github" / "workflows" / "check.yml"
WINDOWS_CHECKS_YML = ROOT / ".github" / "workflows" / "windows-checks.yml"
MACOS_CHECKS_YML = ROOT / ".github" / "workflows" / "macos-checks.yml"
DOWNLOAD_RETRY_ACTION = ROOT / "actions" / "download-artifact-retry" / "action.yml"
DEFENDER_ACTION = ROOT / "actions" / "disable-windows-defender" / "action.yml"


class CheckWorkflowModularizationTest(unittest.TestCase):
    def test_check_yml_is_under_150kb_and_preserves_gate_names(self) -> None:
        raw_bytes = CHECK_YML.read_bytes()
        self.assertLess(
            len(raw_bytes),
            150_000,
            f".github/workflows/check.yml must be under 150,000 bytes (got {len(raw_bytes)})",
        )
        text = raw_bytes.decode("utf-8")
        for gate_name in (
            "name: check (linux)",
            "name: check (windows)",
            "name: check (macos apple silicon)",
        ):
            self.assertIn(gate_name, text)
        for reusable_ref in (
            "uses: ./.github/workflows/linux-action-tests.yml",
            "uses: ./.github/workflows/linux-satellites.yml",
            "uses: ./.github/workflows/windows-checks.yml",
            "uses: ./.github/workflows/macos-checks.yml",
        ):
            self.assertIn(reusable_ref, text)

    def test_cancel_failed_mq_batch_job_contract(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")
        job_body = extract_check_suite_job_body(ROOT, "cancel_failed_mq_batch")
        self.assertIn("needs: [linux]", job_body)
        self.assertIn("failure() &&", job_body)
        self.assertIn("needs.linux.result == 'failure'", job_body)
        self.assertIn("github.event_name == 'pull_request'", job_body)
        self.assertIn("startsWith(github.event.pull_request.head.ref, 'mergify/merge-queue/')", job_body)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            job_body,
        )
        self.assertIn("actions: write", job_body)
        self.assertIn("CURRENT_RUN_ID: ${{ github.run_id }}", job_body)
        self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}", job_body)
        self.assertIn("event=pull_request", job_body)
        self.assertIn("HTTP 409", job_body)
        # Ensure actions: write is not elevated to top-level permissions in check.yml.
        top_header = text.split("\njobs:\n", 1)[0]
        self.assertNotIn("actions: write", top_header)

    def test_windows_pr_core_runner_threads_and_junit_artifact(self) -> None:
        win_text = WINDOWS_CHECKS_YML.read_text(encoding="utf-8")
        pr_core_build = extract_check_suite_job_body(ROOT, "windows_pr_core_build")
        pr_core_shard = extract_check_suite_job_body(ROOT, "windows_pr_core_shard")
        self.assertIn('ORD_WINDOWS_SHARD_RUNNER_THREADS: "4"', pr_core_build)
        self.assertIn('ORD_WINDOWS_SHARD_RUNNER_THREADS: "4"', pr_core_shard)
        self.assertIn("-JunitOutput", pr_core_shard)
        self.assertIn("windows-pr-core-shard-junit-${{ matrix.shard }}", pr_core_shard)
        self.assertIn("actions/disable-windows-defender", win_text)
        self.assertTrue(DEFENDER_ACTION.is_file())

    def test_download_artifact_retry_action_contract(self) -> None:
        action_text = DOWNLOAD_RETRY_ACTION.read_text(encoding="utf-8")
        self.assertRegex(action_text, r"uses:\s*actions/download-artifact@[0-9a-f]{40}")
        self.assertIn("continue-on-error: true", action_text)
        self.assertIn("(attempt 1)", action_text)
        self.assertIn("(attempt 3)", action_text)
        win_text = WINDOWS_CHECKS_YML.read_text(encoding="utf-8")
        mac_text = MACOS_CHECKS_YML.read_text(encoding="utf-8")
        self.assertIn("uses: ./actions/download-artifact-retry", win_text)
        self.assertIn("uses: ./actions/download-artifact-retry", mac_text)
        self.assertNotIn("uses: actions/download-artifact@", win_text)
        self.assertNotIn("uses: actions/download-artifact@", mac_text)

    def test_merge_queue_pr_does_not_force_unconditional_workspace_in_linux_build(self) -> None:
        linux_build = extract_check_suite_job_body(ROOT, "linux_build")
        self.assertNotIn("mergify/merge-queue/", linux_build)
        suite_text = read_check_workflow_suite_text(ROOT)
        self.assertIn("cancel_failed_mq_batch", suite_text)


if __name__ == "__main__":
    unittest.main()
