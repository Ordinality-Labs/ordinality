"""Contract and behavioral tests for cancel-closed-pr-runs.yml and check.yml closed-PR gate."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.required_checks_support import (
        extract_job_property,
        extract_pull_request_trigger_block,
        extract_trigger_block,
        extract_trigger_types,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        extract_workflow_step_script,
    )
except ModuleNotFoundError:
    from required_checks_support import (
        extract_job_property,
        extract_pull_request_trigger_block,
        extract_trigger_block,
        extract_trigger_types,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        extract_workflow_step_script,
    )
    import test_workflow_concurrency as wf_concurrency
    import test_workflow_permissions as wf_permissions

ROOT = Path(__file__).resolve().parents[2]
CANCEL_WORKFLOW = ROOT / ".github" / "workflows" / "cancel-closed-pr-runs.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def _write_fake_gh(bin_dir: Path, script_body: str) -> Path:
    gh_path = bin_dir / "gh"
    gh_path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + script_body, encoding="utf-8")
    gh_path.chmod(gh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return gh_path


class CancelClosedPrRunsWorkflowContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(CANCEL_WORKFLOW.is_file(), "cancel-closed-pr-runs.yml must exist")
        self.text = CANCEL_WORKFLOW.read_text(encoding="utf-8")

    def test_triggers_cover_closed_prs_and_fast_guard_workflow_runs(self) -> None:
        triggers = wf_concurrency.extract_on_triggers(self.text)
        self.assertEqual(set(triggers.keys()), {"pull_request", "workflow_run"})
        self.assertNotIn("pull_request_target", self.text)

        pr_types = extract_trigger_types(extract_pull_request_trigger_block(self.text))
        self.assertEqual(pr_types, ["closed"])

        wf_run_block = extract_trigger_block(self.text, "workflow_run")
        self.assertEqual(extract_trigger_types(wf_run_block), ["completed"])
        wf_run_text = "\n".join(wf_run_block)
        self.assertIn("Privacy Guard", wf_run_text)
        self.assertIn("Gitleaks", wf_run_text)
        self.assertIn("Trunk Integrity Guard", wf_run_text)

    def test_permissions_are_read_only_top_level_and_actions_write_per_job(self) -> None:
        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions(CANCEL_WORKFLOW.name, self.text),
            [],
        )
        self.assertEqual(
            wf_permissions.check_workflow_no_secrets_in_if(CANCEL_WORKFLOW.name, self.text),
            [],
        )
        self.assertEqual(
            extract_workflow_job_ids(self.text),
            ["cancel_closed_pr", "cancel_failed_merge_queue_batch"],
        )
        for job_id in ("cancel_closed_pr", "cancel_failed_merge_queue_batch"):
            with self.subTest(job=job_id):
                self.assertEqual(
                    wf_permissions.extract_job_permissions(self.text, job_id),
                    {"actions: write"},
                )

    def test_concurrency_groups_per_pr_and_per_sha_without_cancelling_main_push(self) -> None:
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety(CANCEL_WORKFLOW.name, self.text),
            [],
        )
        configs = [
            c for c in wf_concurrency.extract_concurrency_configs(self.text) if c.scope == "workflow"
        ]
        self.assertEqual(len(configs), 1)
        cfg = configs[0]

        pr_6029_a = {
            "github.event_name": "pull_request",
            "github.event.pull_request.number": "6029",
            "github.event.workflow_run.head_sha": None,
            "github.run_id": "1001",
        }
        pr_6029_b = {**pr_6029_a, "github.run_id": "1002"}
        pr_6035 = {**pr_6029_a, "github.event.pull_request.number": "6035", "github.run_id": "1003"}
        wf_run_a = {
            "github.event_name": "workflow_run",
            "github.event.pull_request.number": None,
            "github.event.workflow_run.head_sha": "abcdef123456",
            "github.run_id": "2001",
        }
        wf_run_b = {**wf_run_a, "github.run_id": "2002"}
        wf_run_other = {**wf_run_a, "github.event.workflow_run.head_sha": "999999888888", "github.run_id": "2003"}

        self.assertFalse(wf_concurrency.eval_cancel_in_progress(cfg.cancel_in_progress, pr_6029_a))
        self.assertFalse(wf_concurrency.eval_cancel_in_progress(cfg.cancel_in_progress, wf_run_a))
        self.assertEqual(
            wf_concurrency.eval_group(cfg.group, pr_6029_a),
            "cancel-closed-pr-runs-6029",
        )
        self.assertEqual(
            wf_concurrency.eval_group(cfg.group, pr_6029_a),
            wf_concurrency.eval_group(cfg.group, pr_6029_b),
        )
        self.assertNotEqual(
            wf_concurrency.eval_group(cfg.group, pr_6029_a),
            wf_concurrency.eval_group(cfg.group, pr_6035),
        )
        self.assertEqual(
            wf_concurrency.eval_group(cfg.group, wf_run_a),
            "cancel-closed-pr-runs-abcdef123456",
        )
        self.assertEqual(
            wf_concurrency.eval_group(cfg.group, wf_run_a),
            wf_concurrency.eval_group(cfg.group, wf_run_b),
        )
        self.assertNotEqual(
            wf_concurrency.eval_group(cfg.group, wf_run_a),
            wf_concurrency.eval_group(cfg.group, wf_run_other),
        )

    def test_job_guards_and_lightweight_pull_request_filtering(self) -> None:
        self.assertNotIn("actions/checkout", self.text)

        closed_job = extract_workflow_job_block(self.text, "cancel_closed_pr")
        self.assertEqual(
            extract_job_property(closed_job, "if"),
            "github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository",
        )
        closed_text = "\n".join(closed_job)
        self.assertIn("event=pull_request&status=${status}", closed_text)

        batch_job = extract_workflow_job_block(self.text, "cancel_failed_merge_queue_batch")
        batch_text = "\n".join(batch_job)
        for expected_clause in (
            "github.event_name == 'workflow_run'",
            "github.event.workflow_run.event == 'pull_request'",
            "github.event.workflow_run.conclusion == 'failure'",
            "startsWith(github.event.workflow_run.head_branch, 'mergify/merge-queue/')",
            "github.event.workflow_run.head_repository.full_name == github.repository",
            "event=pull_request&status=${status}&head_sha=${HEAD_SHA}",
        ):
            self.assertIn(expected_clause, batch_text)

    def test_cancel_closed_pr_script_filters_runs_and_handles_409(self) -> None:
        job_text = "\n".join(extract_workflow_job_block(self.text, "cancel_closed_pr"))
        _, script = extract_workflow_step_script(
            job_text, "Cancel in-progress and queued pull_request runs"
        )

        in_progress_payload = json.dumps(
            {
                "workflow_runs": [
                    {"id": 101, "head_sha": "old-sha", "head_branch": "feat/x", "pull_requests": [{"number": 6029}]},
                    {"id": 102, "head_sha": "target-sha", "head_branch": "mergify/merge-queue/main/pr-6029", "pull_requests": []},
                    {"id": 999, "head_sha": "target-sha", "head_branch": "mergify/merge-queue/main/pr-6029", "pull_requests": [{"number": 6029}]},
                    {"id": 201, "head_sha": "other-sha", "head_branch": "feat/other", "pull_requests": [{"number": 6043}]},
                ]
            }
        )
        queued_payload = json.dumps(
            {
                "workflow_runs": [
                    {"id": 103, "head_sha": "target-sha", "head_branch": "mergify/merge-queue/main/pr-6029", "pull_requests": [{"number": 6029}]},
                    {"id": 102, "head_sha": "target-sha", "head_branch": "mergify/merge-queue/main/pr-6029", "pull_requests": []},
                ]
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_file = tmp_path / "calls.log"
            (tmp_path / "in_progress.json").write_text(in_progress_payload, encoding="utf-8")
            (tmp_path / "queued.json").write_text(queued_payload, encoding="utf-8")
            _write_fake_gh(
                tmp_path,
                textwrap.dedent(
                    f"""\
                    echo "$*" >> "{log_file}"
                    if [[ "$*" == *"status=in_progress"* ]]; then
                      cat "{tmp_path / 'in_progress.json'}"
                    elif [[ "$*" == *"status=queued"* ]]; then
                      cat "{tmp_path / 'queued.json'}"
                    elif [[ "$*" == *"runs/103/cancel"* ]]; then
                      echo "gh: Cannot cancel a workflow run that is completed. (HTTP 409)" >&2
                      exit 1
                    elif [[ "$*" == *"/cancel"* ]]; then
                      exit 0
                    else
                      echo "unexpected gh invocation: $*" >&2
                      exit 2
                    fi
                    """
                ),
            )
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "GH_TOKEN": "test-token",
                "GH_REPO": "Ordinality-Labs/ordinality",
                "PR_NUMBER": "6029",
                "HEAD_SHA": "target-sha",
                "HEAD_REF": "mergify/merge-queue/main/pr-6029",
                "CURRENT_RUN_ID": "999",
            }
            proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any("event=pull_request&status=in_progress" in c for c in calls))
            self.assertTrue(any("event=pull_request&status=queued" in c for c in calls))
            cancel_calls = [c for c in calls if "/cancel" in c]
            self.assertEqual(
                cancel_calls,
                [
                    "api --method POST repos/Ordinality-Labs/ordinality/actions/runs/101/cancel",
                    "api --method POST repos/Ordinality-Labs/ordinality/actions/runs/102/cancel",
                    "api --method POST repos/Ordinality-Labs/ordinality/actions/runs/103/cancel",
                ],
            )
            self.assertIn("HTTP 409", proc.stdout)

    def test_cancel_failed_merge_queue_batch_script_cancels_by_head_sha(self) -> None:
        job_text = "\n".join(extract_workflow_job_block(self.text, "cancel_failed_merge_queue_batch"))
        _, script = extract_workflow_step_script(
            job_text, "Cancel in-progress and queued pull_request runs for failed head SHA"
        )

        payload = json.dumps(
            {
                "workflow_runs": [
                    {"id": 301, "head_sha": "batch-sha"},
                    {"id": 302, "head_sha": "batch-sha"},
                    {"id": 888, "head_sha": "batch-sha"},
                    {"id": 303, "head_sha": "different-sha"},
                ]
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_file = tmp_path / "calls.log"
            (tmp_path / "runs.json").write_text(payload, encoding="utf-8")
            _write_fake_gh(
                tmp_path,
                textwrap.dedent(
                    f"""\
                    echo "$*" >> "{log_file}"
                    if [[ "$*" == *"status=in_progress"* ]]; then
                      cat "{tmp_path / 'runs.json'}"
                    elif [[ "$*" == *"status=queued"* ]]; then
                      echo '{{"workflow_runs": []}}'
                    elif [[ "$*" == *"runs/302/cancel"* ]]; then
                      echo "gh: Cannot cancel a workflow run that is completed. (HTTP 409)" >&2
                      exit 1
                    elif [[ "$*" == *"/cancel"* ]]; then
                      exit 0
                    else
                      exit 2
                    fi
                    """
                ),
            )
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "GH_TOKEN": "test-token",
                "GH_REPO": "Ordinality-Labs/ordinality",
                "HEAD_SHA": "batch-sha",
                "HEAD_BRANCH": "mergify/merge-queue/main/pr-6029",
                "CURRENT_RUN_ID": "888",
            }
            proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any("event=pull_request&status=in_progress&head_sha=batch-sha" in c for c in calls))
            cancel_calls = [c for c in calls if "/cancel" in c]
            self.assertEqual(
                cancel_calls,
                [
                    "api --method POST repos/Ordinality-Labs/ordinality/actions/runs/301/cancel",
                    "api --method POST repos/Ordinality-Labs/ordinality/actions/runs/302/cancel",
                ],
            )


class CheckScopeClosedPrGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

    def test_scope_job_has_pull_requests_read_permission(self) -> None:
        self.assertEqual(
            wf_permissions.extract_job_permissions(self.check_text, "scope"),
            {"actions: read", "contents: read", "pull-requests: read"},
        )

    def test_gate_step_skips_closed_prs_and_allows_open_or_api_error_prs(self) -> None:
        scope_text = "\n".join(extract_workflow_job_block(self.check_text, "scope"))
        step_header, script = extract_workflow_step_script(scope_text, "Draft PR fast-exit")
        self.assertIn("HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}", step_header)
        self.assertIn("PR_NUMBER: ${{ github.event.pull_request.number }}", step_header)
        self.assertIn("GH_REPO: ${{ github.repository }}", step_header)
        self.assertIn("GH_TOKEN: ${{ github.token }}", step_header)

        cases = (
            ("closed_mergify_draft", "true", "mergify/merge-queue/batch-1", "Ordinality-Labs/ordinality", "closed", 0, "skip=true"),
            ("closed_ready_pr", "false", "feature/x", "Ordinality-Labs/ordinality", "closed", 0, "skip=true"),
            ("open_mergify_draft", "true", "mergify/merge-queue/batch-1", "Ordinality-Labs/ordinality", "open", 0, "skip=false"),
            ("fork_mergify_draft_spoof", "true", "mergify/merge-queue/probe", "external-fork/ordinality", "open", 0, "skip=true"),
            ("open_ready_pr", "false", "feature/x", "Ordinality-Labs/ordinality", "open", 0, "skip=false"),
            ("api_error_fails_open", "false", "feature/x", "Ordinality-Labs/ordinality", "", 1, "skip=false"),
        )
        for label, is_draft, head_ref, head_repo, api_state, api_rc, expected in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    output = tmp_path / "out"
                    _write_fake_gh(
                        tmp_path,
                        f'if [[ "{api_rc}" -ne 0 ]]; then exit {api_rc}; fi\necho "{api_state}"\n',
                    )
                    env = {
                        **os.environ,
                        "PATH": f"{tmp_path}:{os.environ['PATH']}",
                        "EVENT_NAME": "pull_request",
                        "IS_DRAFT": is_draft,
                        "HEAD_REF": head_ref,
                        "HEAD_REPO": head_repo,
                        "PR_NUMBER": "6029",
                        "GH_REPO": "Ordinality-Labs/ordinality",
                        "GH_TOKEN": "test-token",
                        "GITHUB_OUTPUT": str(output),
                    }
                    proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(output.read_text(encoding="utf-8").strip(), expected)


if __name__ == "__main__":
    unittest.main()
