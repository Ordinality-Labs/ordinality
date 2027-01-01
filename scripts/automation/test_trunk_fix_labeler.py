from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

try:
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation import trunk_fix_labeler as labeler
    from scripts.automation.required_checks_support import (
        extract_job_property,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
    from scripts.automation.ruleset_sync import EXPECTED_REQUIRED_CHECKS
except ModuleNotFoundError:
    from required_checks_support import (  # type: ignore[no-redef]
        extract_job_property,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
    from ruleset_sync import EXPECTED_REQUIRED_CHECKS  # type: ignore[no-redef]
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]
    import trunk_fix_labeler as labeler  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "trunk-fix-labeler.yml"
CONTRIBUTING_PATH = ROOT / "CONTRIBUTING.md"


class FakeGitHubClient(labeler.GitHubClient):
    """In-memory fake GitHubClient for deterministic unit tests."""

    def __init__(
        self,
        *,
        workflow_runs: dict[str, list[dict[str, Any]]] | None = None,
        run_jobs: dict[int, list[dict[str, Any]]] | None = None,
        open_prs: list[dict[str, Any]] | None = None,
        check_runs_by_sha: dict[str, list[dict[str, Any]]] | None = None,
        files_by_pr: dict[int, list[dict[str, Any]]] | None = None,
        comments_by_pr: dict[int, list[dict[str, Any]]] | None = None,
    ) -> None:
        super().__init__(repo="Ordinality-Labs/ordinality", token="test-token")
        self._workflow_runs = workflow_runs or {}
        self._run_jobs = run_jobs or {}
        self._open_prs = open_prs or []
        self._check_runs_by_sha = check_runs_by_sha or {}
        self._files_by_pr = files_by_pr or {}
        self._comments_by_pr = comments_by_pr or {}
        self.added_labels: list[tuple[int, list[str]]] = []
        self.removed_labels: list[tuple[int, str]] = []
        self.created_comments: list[tuple[int, str]] = []
        self.updated_comments: list[tuple[int, str]] = []

    def list_workflow_runs(
        self,
        workflow_file: str,
        *,
        branch: str = labeler.DEFAULT_BRANCH,
        event: str = "push",
        per_page: int = 20,
    ) -> list[dict[str, Any]]:
        _ = (branch, event, per_page)
        return list(self._workflow_runs.get(workflow_file, []))

    def list_workflow_run_jobs(self, run_id: int) -> list[dict[str, Any]]:
        return list(self._run_jobs.get(run_id, []))

    def list_open_prs(self, *, base: str = labeler.DEFAULT_BRANCH) -> list[dict[str, Any]]:
        _ = base
        return list(self._open_prs)

    def list_check_runs_for_ref(self, ref: str) -> list[dict[str, Any]]:
        return list(self._check_runs_by_sha.get(ref, []))

    def list_pr_files(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self._files_by_pr.get(pr_number, []))

    def list_issue_comments(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self._comments_by_pr.get(pr_number, []))

    def add_labels(self, pr_number: int, labels: Any) -> None:
        self.added_labels.append((pr_number, list(labels)))

    def remove_label(self, pr_number: int, label: str) -> None:
        self.removed_labels.append((pr_number, label))

    def create_issue_comment(self, pr_number: int, body: str) -> None:
        self.created_comments.append((pr_number, body))

    def update_issue_comment(self, comment_id: int, body: str) -> None:
        self.updated_comments.append((comment_id, body))


def _green_check_runs(sha_seed: int = 1) -> list[dict[str, Any]]:
    return [
        {
            "id": sha_seed * 100 + idx,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "completed_at": "2026-12-31T08:00:00Z",
        }
        for idx, name in enumerate(EXPECTED_REQUIRED_CHECKS, start=1)
    ]


def _make_pr(
    number: int,
    *,
    created_at: str = "2026-12-31T07:00:00Z",
    draft: bool = False,
    labels: list[str] | None = None,
    author: str = "contributor",
    head_ref: str = "fix/repair",
    head_sha: str | None = None,
    head_repo: str | None = "Ordinality-Labs/ordinality",
    base_repo: str | None = "Ordinality-Labs/ordinality",
) -> dict[str, Any]:
    sha = head_sha or f"{number:040x}"
    head: dict[str, Any] = {"ref": head_ref, "sha": sha}
    if head_repo is not None:
        head["repo"] = {"full_name": head_repo}
    else:
        head["repo"] = None
    base: dict[str, Any] = {"ref": "main"}
    if base_repo is not None:
        base["repo"] = {"full_name": base_repo}
    return {
        "number": number,
        "title": f"PR #{number}",
        "html_url": f"https://github.com/Ordinality-Labs/ordinality/pull/{number}",
        "created_at": created_at,
        "draft": draft,
        "labels": [{"name": name} for name in (labels or [])],
        "user": {"login": author},
        "head": head,
        "base": base,
    }


def _main_runs_and_jobs(
    *,
    check_linux: str = "success",
    check_windows: str = "success",
    check_macos: str = "success",
    gitleaks: str = "success",
    privacy: str = "success",
    include_newer_cancelled_check: bool = False,
) -> tuple[dict[str, list[dict[str, Any]]], dict[int, list[dict[str, Any]]]]:
    check_runs = [
        {
            "id": 100,
            "run_number": 10,
            "status": "completed",
            "conclusion": "failure"
            if "failure" in (check_linux, check_windows, check_macos)
            else "success",
            "created_at": "2026-12-31T08:00:00Z",
            "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/100",
        }
    ]
    if include_newer_cancelled_check:
        check_runs.insert(
            0,
            {
                "id": 101,
                "run_number": 11,
                "status": "completed",
                "conclusion": "cancelled",
                "created_at": "2026-12-31T08:05:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/101",
            },
        )
    workflow_runs = {
        "check.yml": check_runs,
        "gitleaks.yml": [
            {
                "id": 200,
                "run_number": 20,
                "status": "completed",
                "conclusion": gitleaks,
                "created_at": "2026-12-31T08:00:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/200",
            }
        ],
        "privacy-guard.yml": [
            {
                "id": 300,
                "run_number": 30,
                "status": "completed",
                "conclusion": privacy,
                "created_at": "2026-12-31T08:00:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/300",
            }
        ],
    }
    run_jobs = {
        100: [
            {
                "id": 1001,
                "name": "check (linux)",
                "conclusion": check_linux,
                "completed_at": "2026-12-31T08:02:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/100/job/1001",
            },
            {
                "id": 1002,
                "name": "check (windows)",
                "conclusion": check_windows,
                "completed_at": "2026-12-31T08:02:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/100/job/1002",
            },
            {
                "id": 1003,
                "name": "check (macos apple silicon)",
                "conclusion": check_macos,
                "completed_at": "2026-12-31T08:02:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/100/job/1003",
            },
        ],
        200: [
            {
                "id": 2001,
                "name": "Gitleaks secret scan",
                "conclusion": gitleaks,
                "completed_at": "2026-12-31T08:01:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/200/job/2001",
            }
        ],
        300: [
            {
                "id": 3001,
                "name": "Privacy & hygiene guard",
                "conclusion": privacy,
                "completed_at": "2026-12-31T08:01:00Z",
                "html_url": "https://github.com/Ordinality-Labs/ordinality/actions/runs/300/job/3001",
            }
        ],
    }
    return workflow_runs, run_jobs


class TrunkFixLabelerLogicTest(unittest.TestCase):
    def test_detects_broken_main_ignoring_newer_cancelled_run(self) -> None:
        runs, jobs = _main_runs_and_jobs(
            check_linux="failure",
            include_newer_cancelled_check=True,
        )
        client = FakeGitHubClient(workflow_runs=runs, run_jobs=jobs)

        status = labeler.inspect_main_status(client)
        self.assertTrue(status.is_broken)
        self.assertFalse(status.all_green)
        self.assertEqual(status.state_label, "BROKEN")
        self.assertEqual(status.failing_checks, ["check (linux)"])
        self.assertEqual(status.checks["check (linux)"].run_id, 100)

    def test_detects_green_main_when_all_five_checks_succeed(self) -> None:
        runs, jobs = _main_runs_and_jobs()
        client = FakeGitHubClient(workflow_runs=runs, run_jobs=jobs)

        status = labeler.inspect_main_status(client)
        self.assertTrue(status.all_green)
        self.assertFalse(status.is_broken)
        self.assertEqual(status.state_label, "GREEN")

    def test_inconclusive_main_takes_no_action(self) -> None:
        runs, jobs = _main_runs_and_jobs()
        runs["privacy-guard.yml"] = []
        pr = _make_pr(10, labels=["trunk-fix"])
        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[pr],
            comments_by_pr={
                10: [
                    {
                        "id": 900,
                        "body": f"{labeler.COMMENT_MARKER}\n{labeler.STATE_APPLIED_MARKER}\n",
                    }
                ]
            },
        )

        result = labeler.reconcile_trunk_fix_labels(client)
        self.assertEqual(result.main_status.state_label, "INCONCLUSIVE")
        self.assertEqual(client.added_labels, [])
        self.assertEqual(client.removed_labels, [])

    def test_filters_draft_hold_mergify_oversized_non_overlapping_and_failing_prs(self) -> None:
        runs, jobs = _main_runs_and_jobs(check_linux="failure")
        pr_draft = _make_pr(1, draft=True, created_at="2026-12-31T01:00:00Z")
        pr_hold = _make_pr(2, labels=["hold"], created_at="2026-12-31T02:00:00Z")
        pr_mergify_bot = _make_pr(3, author="mergify[bot]", created_at="2026-12-31T03:00:00Z")
        pr_mergify_branch = _make_pr(
            4,
            author="someone",
            head_ref="mergify/merge-queue/batch-99",
            created_at="2026-12-31T04:00:00Z",
        )
        pr_failing_check = _make_pr(5, created_at="2026-12-31T05:00:00Z")
        pr_oversized = _make_pr(6, created_at="2026-12-31T06:00:00Z")
        pr_non_overlap = _make_pr(7, created_at="2026-12-31T07:00:00Z")
        pr_eligible = _make_pr(8, created_at="2026-12-31T08:00:00Z")

        failing_runs = _green_check_runs(5)
        failing_runs[0]["conclusion"] = "failure"

        check_runs_by_sha = {
            pr["head"]["sha"]: _green_check_runs(pr["number"])
            for pr in (pr_draft, pr_hold, pr_mergify_bot, pr_mergify_branch, pr_oversized, pr_non_overlap, pr_eligible)
        }
        check_runs_by_sha[pr_failing_check["head"]["sha"]] = failing_runs

        files_by_pr = {
            6: [{"filename": f"scripts/f{i}.py", "additions": 2, "deletions": 1} for i in range(30)],
            7: [{"filename": "README.md", "additions": 5, "deletions": 2}],
            8: [{"filename": "site/site_audit.py", "additions": 12, "deletions": 4}],
        }

        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[
                pr_eligible,
                pr_non_overlap,
                pr_oversized,
                pr_failing_check,
                pr_mergify_branch,
                pr_mergify_bot,
                pr_hold,
                pr_draft,
            ],
            check_runs_by_sha=check_runs_by_sha,
            files_by_pr=files_by_pr,
        )

        result = labeler.reconcile_trunk_fix_labels(
            client,
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/999",
            now_utc="2026-12-31 08:30 UTC",
        )

        self.assertEqual(result.labeled_prs, [8])
        self.assertEqual(client.added_labels, [(8, ["trunk-fix"])])
        self.assertEqual(len(client.created_comments), 1)
        comment_pr, comment_body = client.created_comments[0]
        self.assertEqual(comment_pr, 8)
        self.assertIn(labeler.COMMENT_MARKER, comment_body)
        self.assertIn(labeler.STATE_APPLIED_MARKER, comment_body)
        self.assertIn("check (linux)", comment_body)
        self.assertIn("actions/runs/999", comment_body)

        reasons = {d.number: (d.action, d.reason) for d in result.decisions}
        self.assertEqual(reasons[1][0], "skipped")
        self.assertIn("draft", reasons[1][1])
        self.assertEqual(reasons[2][0], "skipped")
        self.assertIn("hold", reasons[2][1])
        self.assertEqual(reasons[3][0], "skipped")
        self.assertIn("mergify", reasons[3][1])
        self.assertEqual(reasons[4][0], "skipped")
        self.assertIn("mergify", reasons[4][1])
        self.assertEqual(reasons[5][0], "skipped")
        self.assertIn("required checks not green", reasons[5][1])
        self.assertEqual(reasons[6][0], "skipped")
        self.assertIn("exceed cap", reasons[6][1])
        self.assertEqual(reasons[7][0], "skipped")
        self.assertIn("do not overlap", reasons[7][1])

    def test_enforces_concurrency_cap_oldest_first_and_counts_existing_labels(self) -> None:
        runs, jobs = _main_runs_and_jobs(privacy="failure")
        pr_existing = _make_pr(100, labels=["trunk-fix"], created_at="2026-12-31T01:00:00Z")
        pr_old_1 = _make_pr(101, created_at="2026-12-31T02:00:00Z")
        pr_old_2 = _make_pr(102, created_at="2026-12-31T03:00:00Z")
        pr_new_3 = _make_pr(103, created_at="2026-12-31T04:00:00Z")

        prs = [pr_new_3, pr_old_2, pr_existing, pr_old_1]
        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=prs,
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(pr["number"]) for pr in prs},
            files_by_pr={
                pr["number"]: [{"filename": "scripts/privacy-guard.py", "additions": 3, "deletions": 1}]
                for pr in prs
            },
        )

        result = labeler.reconcile_trunk_fix_labels(client, max_labeled=3)
        # 1 already labeled (#100) + 2 oldest eligible (#101, #102) = cap 3; #103 hits cap.
        self.assertEqual(result.labeled_prs, [101, 102])
        self.assertEqual(
            client.added_labels,
            [(101, ["trunk-fix"]), (102, ["trunk-fix"])],
        )
        actions = {d.number: d.action for d in result.decisions}
        self.assertEqual(actions[100], "already_labeled")
        self.assertEqual(actions[101], "labeled")
        self.assertEqual(actions[102], "labeled")
        self.assertEqual(actions[103], "cap_reached")

    def test_respects_maintainer_manual_removal_for_same_commit(self) -> None:
        runs, jobs = _main_runs_and_jobs(check_windows="failure")
        pr = _make_pr(55, head_sha="a" * 40)
        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(55)},
            files_by_pr={55: [{"filename": ".github/workflows/check.yml", "additions": 2, "deletions": 2}]},
            comments_by_pr={
                55: [
                    {
                        "id": 777,
                        "body": (
                            f"{labeler.COMMENT_MARKER}\n"
                            f"{labeler.STATE_APPLIED_MARKER}\n"
                            f"<!-- trunk-fix-sha: {'a' * 40} -->\n"
                        ),
                    }
                ]
            },
        )

        result = labeler.reconcile_trunk_fix_labels(client)
        self.assertEqual(result.labeled_prs, [])
        self.assertEqual(client.added_labels, [])
        self.assertEqual(result.decisions[0].action, "skipped")
        self.assertIn("manually removed", result.decisions[0].reason)

    def test_green_main_removes_automation_labels_and_preserves_manual_labels(self) -> None:
        runs, jobs = _main_runs_and_jobs()
        pr_auto = _make_pr(201, labels=["trunk-fix"])
        pr_manual = _make_pr(202, labels=["trunk-fix"])
        pr_unlabeled = _make_pr(203, labels=["queued"])

        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[pr_auto, pr_manual, pr_unlabeled],
            comments_by_pr={
                201: [
                    {
                        "id": 5001,
                        "body": (
                            f"{labeler.COMMENT_MARKER}\n"
                            f"{labeler.STATE_APPLIED_MARKER}\n"
                            "Applied earlier\n"
                        ),
                    }
                ],
                202: [{"id": 5002, "body": "Maintainer manually added trunk-fix"}],
            },
        )

        result = labeler.reconcile_trunk_fix_labels(
            client,
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/888",
            now_utc="2026-12-31 09:00 UTC",
        )

        self.assertEqual(result.removed_prs, [201])
        self.assertEqual(client.removed_labels, [(201, "trunk-fix")])
        self.assertEqual(client.created_comments, [])
        self.assertEqual(len(client.updated_comments), 1)
        updated_id, updated_body = client.updated_comments[0]
        self.assertEqual(updated_id, 5001)
        self.assertIn(labeler.COMMENT_MARKER, updated_body)
        self.assertIn(labeler.STATE_REMOVED_MARKER, updated_body)
        self.assertIn("returned to green", updated_body)

        actions = {d.number: d.action for d in result.decisions}
        self.assertEqual(actions[201], "removed")
        self.assertEqual(actions[202], "manual_preserved")
        self.assertNotIn(203, actions)

    def test_dry_run_reports_summary_without_mutating_labels_or_comments(self) -> None:
        runs, jobs = _main_runs_and_jobs(gitleaks="failure")
        pr = _make_pr(301)
        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(301)},
            files_by_pr={301: [{"filename": ".gitleaks.toml", "additions": 2, "deletions": 0}]},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stdout = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=True),
                mock.patch.object(labeler, "GitHubClient", return_value=client),
                redirect_stdout(stdout),
            ):
                exit_code = labeler.main(
                    ["--dry-run", "--step-summary", str(summary_path)]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(client.added_labels, [])
            self.assertEqual(client.removed_labels, [])
            self.assertEqual(client.created_comments, [])
            self.assertEqual(client.updated_comments, [])

            summary_text = summary_path.read_text(encoding="utf-8")
            self.assertIn("DRY RUN", summary_text)
            self.assertIn("BROKEN", summary_text)
            self.assertIn("Gitleaks secret scan", summary_text)
            self.assertIn("#301", summary_text)
            self.assertIn("`labeled` (dry-run)", summary_text)

    def test_is_mergify_pr_requires_same_repository_origin_for_branch_prefix(self) -> None:
        repo = "Ordinality-Labs/ordinality"
        same_repo_mergify = _make_pr(
            401,
            author="someone",
            head_ref="mergify/merge-queue/batch-1",
            head_repo=repo,
        )
        fork_spoof = _make_pr(
            402,
            author="external",
            head_ref="mergify/merge-queue/probe",
            head_repo="external-fork/ordinality",
        )
        deleted_fork_spoof = _make_pr(
            403,
            author="external",
            head_ref="mergify/merge-queue/probe",
            head_repo=None,
        )
        mergify_bot = _make_pr(404, author="mergify[bot]", head_ref="other-branch", head_repo=repo)

        self.assertTrue(labeler.is_mergify_pr(same_repo_mergify, repo=repo))
        self.assertFalse(labeler.is_mergify_pr(fork_spoof, repo=repo))
        self.assertFalse(labeler.is_mergify_pr(deleted_fork_spoof, repo=repo))
        self.assertTrue(labeler.is_mergify_pr(mergify_bot, repo=repo))

    def test_skips_cross_repository_fork_prs_even_when_checks_and_diff_pass(self) -> None:
        runs, jobs = _main_runs_and_jobs(check_linux="failure")
        fork_pr = _make_pr(
            410,
            created_at="2026-12-31T01:00:00Z",
            head_repo="external-fork/ordinality",
        )
        deleted_fork_pr = _make_pr(
            411,
            created_at="2026-12-31T01:30:00Z",
            head_repo=None,
        )
        internal_pr = _make_pr(
            412,
            created_at="2026-12-31T02:00:00Z",
            head_repo="Ordinality-Labs/ordinality",
        )
        client = FakeGitHubClient(
            workflow_runs=runs,
            run_jobs=jobs,
            open_prs=[fork_pr, deleted_fork_pr, internal_pr],
            check_runs_by_sha={
                pr["head"]["sha"]: _green_check_runs(pr["number"])
                for pr in (fork_pr, deleted_fork_pr, internal_pr)
            },
            files_by_pr={
                410: [{"filename": "site/site_audit.py", "additions": 4, "deletions": 2}],
                411: [{"filename": "site/site_audit.py", "additions": 4, "deletions": 2}],
                412: [{"filename": "site/site_audit.py", "additions": 4, "deletions": 2}],
            },
        )

        result = labeler.reconcile_trunk_fix_labels(client)
        self.assertEqual(result.labeled_prs, [412])
        self.assertEqual(client.added_labels, [(412, ["trunk-fix"])])
        decisions = {d.number: (d.action, d.reason) for d in result.decisions}
        self.assertEqual(decisions[410], ("skipped", "cross-repository fork PR"))
        self.assertEqual(decisions[411], ("skipped", "cross-repository fork PR"))
        self.assertEqual(decisions[412][0], "labeled")


class TrunkFixWorkflowContractTest(unittest.TestCase):
    def test_workflow_triggers_permissions_and_serialized_concurrency(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file(), "missing .github/workflows/trunk-fix-labeler.yml")
        text = WORKFLOW_PATH.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertEqual(set(triggers.keys()), {"workflow_run", "workflow_dispatch"})
        workflow_run_text = "\n".join(triggers["workflow_run"])
        for wf_name in ("check", "Privacy Guard", "Gitleaks"):
            self.assertIn(wf_name, workflow_run_text)
        self.assertIn("completed", workflow_run_text)

        branches: list[str] | None = None
        for idx, line in enumerate(triggers["workflow_run"]):
            inline_match = re.match(r"^\s+branches:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", line)
            if inline_match:
                branches = [
                    wf_concurrency.strip_yaml_scalar(item)
                    for item in inline_match.group("items").split(",")
                    if item.strip()
                ]
                break
            block_match = re.match(r"^(?P<indent>\s+)branches:\s*(?:#.*)?$", line)
            if block_match:
                branches_block = wf_concurrency.extract_indented_block(
                    triggers["workflow_run"], idx, len(block_match.group("indent"))
                )
                branches = [
                    wf_concurrency.strip_yaml_scalar(item_line.strip()[2:])
                    for item_line in branches_block
                    if item_line.strip().startswith("- ")
                ]
                break
        self.assertEqual(branches, ["main"])

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions(WORKFLOW_PATH.name, text),
            [],
        )
        self.assertEqual(
            wf_permissions.check_workflow_no_secrets_in_if(WORKFLOW_PATH.name, text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety(WORKFLOW_PATH.name, text),
            [],
        )

        wf_configs = [
            cfg
            for cfg in wf_concurrency.extract_concurrency_configs(text)
            if cfg.scope == "workflow"
        ]
        self.assertEqual(len(wf_configs), 1)
        self.assertEqual(wf_configs[0].group, "trunk-fix-labeler")
        self.assertEqual(wf_configs[0].cancel_in_progress, "false")

        self.assertEqual(extract_workflow_job_ids(text), ["label-trunk-fix"])
        self.assertEqual(
            wf_permissions.extract_job_permissions(text, "label-trunk-fix"),
            {"contents: read", "pull-requests: write", "checks: read", "actions: read"},
        )

        job_block = extract_workflow_job_block(text, "label-trunk-fix")
        job_if = extract_job_property(job_block, "if") or ""
        self.assertIn("github.event_name == 'workflow_dispatch'", job_if)
        self.assertIn("github.event.workflow_run.head_branch == 'main'", job_if)
        self.assertIn("github.event.workflow_run.conclusion != 'cancelled'", job_if)
        self.assertIn("github.event.workflow_run.head_repository.full_name == github.repository", job_if)
        job_text = "\n".join(job_block)
        self.assertIn("scripts/automation/trunk_fix_labeler.py", job_text)
        self.assertIn("--dry-run", job_text)
        self.assertIn("GITHUB_STEP_SUMMARY", job_text)

    def test_contributing_documents_automated_trunk_fix_labeler(self) -> None:
        text = CONTRIBUTING_PATH.read_text(encoding="utf-8")
        self.assertIn(".github/workflows/trunk-fix-labeler.yml", text)
        self.assertIn("scripts/automation/trunk_fix_labeler.py", text)
        self.assertIn("override", text)


if __name__ == "__main__":
    unittest.main()
