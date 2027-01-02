from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

try:
    from scripts.automation import mergify_requeue_reconciler as reconciler
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.required_checks_support import (
        extract_job_property,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
    from scripts.automation.ruleset_sync import EXPECTED_REQUIRED_CHECKS
except ModuleNotFoundError:
    import mergify_requeue_reconciler as reconciler  # type: ignore[no-redef]
    from required_checks_support import (  # type: ignore[no-redef]
        extract_job_property,
        extract_workflow_job_block,
        extract_workflow_job_ids,
    )
    from ruleset_sync import EXPECTED_REQUIRED_CHECKS  # type: ignore[no-redef]
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "mergify-requeue.yml"

NOW = datetime(2026, 12, 31, 14, 0, 0, tzinfo=timezone.utc)


class FakeGitHubClient(reconciler.GitHubClient):
    """In-memory fake GitHubClient for deterministic unit tests."""

    def __init__(
        self,
        *,
        open_prs: list[dict[str, Any]] | None = None,
        pr_details: dict[int, dict[str, Any]] | None = None,
        check_runs_by_sha: dict[str, list[dict[str, Any]]] | None = None,
        comments_by_pr: dict[int, list[dict[str, Any]]] | None = None,
        requeue_token: str | None = "test-requeue-cred",
        reject_requeue: bool = False,
    ) -> None:
        super().__init__(
            repo="Ordinality-Labs/ordinality",
            token="test-read-cred",
            requeue_token=requeue_token,
        )
        self._open_prs = open_prs or []
        self._pr_details = pr_details or {}
        self._check_runs_by_sha = check_runs_by_sha or {}
        self._comments_by_pr = comments_by_pr or {}
        self._reject_requeue = reject_requeue
        self.created_comments: list[tuple[int, str, bool]] = []
        self.updated_comments: list[tuple[int, str]] = []

    def list_open_prs(self, *, base: str = reconciler.DEFAULT_BRANCH) -> list[dict[str, Any]]:
        _ = base
        return list(self._open_prs)

    def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        return dict(self._pr_details.get(pr_number, {}))

    def list_check_runs_for_ref(self, ref: str) -> list[dict[str, Any]]:
        return list(self._check_runs_by_sha.get(ref, []))

    def list_issue_comments(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self._comments_by_pr.get(pr_number, []))

    def create_issue_comment(
        self, pr_number: int, body: str, *, use_requeue_token: bool = False
    ) -> None:
        if use_requeue_token and self._reject_requeue:
            raise reconciler.RequeueTokenAuthError(
                f"Requeue token rejected while posting @mergifyio queue on PR #{pr_number}: HTTP 403"
            )
        self.created_comments.append((pr_number, body, use_requeue_token))

    def update_issue_comment(self, comment_id: int, body: str) -> None:
        self.updated_comments.append((comment_id, body))


def _green_check_runs(sha_seed: int = 1) -> list[dict[str, Any]]:
    return [
        {
            "id": sha_seed * 100 + idx,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "completed_at": "2026-12-31T13:00:00Z",
        }
        for idx, name in enumerate(EXPECTED_REQUIRED_CHECKS, start=1)
    ]


def _make_pr(
    number: int,
    *,
    draft: bool = False,
    labels: list[str] | None = None,
    author: str = "contributor",
    head_ref: str = "feat/clean-pr",
    head_sha: str | None = None,
    head_repo: str | None = "Ordinality-Labs/ordinality",
    base_repo: str | None = "Ordinality-Labs/ordinality",
    merge_state_status: str | None = "CLEAN",
    mergeable_state: str | None = None,
) -> dict[str, Any]:
    sha = head_sha or f"{number:040x}"
    head: dict[str, Any] = {
        "ref": head_ref,
        "sha": sha,
        "repo": {"full_name": head_repo} if head_repo is not None else None,
    }
    base: dict[str, Any] = {"ref": "main"}
    if base_repo is not None:
        base["repo"] = {"full_name": base_repo}
    pr: dict[str, Any] = {
        "number": number,
        "title": f"PR #{number}",
        "html_url": f"https://github.com/Ordinality-Labs/ordinality/pull/{number}",
        "draft": draft,
        "labels": [{"name": name} for name in (labels if labels is not None else ["dequeued"])],
        "user": {"login": author},
        "head": head,
        "base": base,
    }
    if merge_state_status is not None:
        pr["mergeStateStatus"] = merge_state_status
    if mergeable_state is not None:
        pr["mergeable_state"] = mergeable_state
    return pr


def _make_mergify_comment(
    comment_id: int,
    *,
    state: str = "dequeued",
    left_at: str | None = "2026-12-31T13:00:00+00:00",
    code: str = "CHECKS_FAILED",
    unproven: bool = False,
    created_at: str = "2026-12-31T13:00:05Z",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "version": 1,
        "state": state,
        "queue_rule_name": "default",
        "left_at": left_at,
        "dequeue_reason": {
            "code": code,
            "label": "checks failed" if code == "CHECKS_FAILED" else "pull request dequeued",
            "message": "The checks failed",
        },
    }
    notes: list[dict[str, Any]] = []
    if unproven:
        notes.append(
            {
                "lines": [
                    "Not proven to be this pull request's failure. "
                    "It failed on top of the pull requests ahead of it, and was not tested alone."
                ]
            }
        )
    notes.append({"lines": ["The checks failed"], "title": "Reason"})
    report = {
        "schema": "mergify.report/2",
        "kind": "merge_queue.status",
        "state": state,
        "left_at": left_at,
        "dequeue_reason": payload["dequeue_reason"],
        "notes": notes,
    }
    body = (
        "<!---\nDO NOT EDIT\n-*- Mergify Payload -*-\n"
        f"{json.dumps(payload)}\n"
        "-*- Mergify Payload End -*-\n-->\n\n"
        f"<!-- mergify:report {json.dumps(report)} -->\n\n"
        "### Left the queue\n"
    )
    return {
        "id": comment_id,
        "created_at": created_at,
        "user": {"login": "mergify[bot]"},
        "body": body,
    }


def _make_tracker_comment(
    comment_id: int,
    *,
    head_sha: str,
    attempts: int,
    exhausted: bool = False,
    author: str | None = "github-actions[bot]",
) -> dict[str, Any]:
    lines = [
        reconciler.COMMENT_MARKER,
        f"<!-- mergify-requeue-sha: {head_sha} -->",
        f"<!-- mergify-requeue-attempts: {attempts} -->",
    ]
    if exhausted:
        lines.append(reconciler.EXHAUSTED_MARKER)
    lines.append("Tracker status")
    comment: dict[str, Any] = {"id": comment_id, "body": "\n".join(lines) + "\n"}
    if author is not None:
        comment["user"] = {"login": author}
    return comment


class MergifyPayloadParsingTest(unittest.TestCase):
    def test_parses_latest_mergify_comment_and_unproven_notice(self) -> None:
        older = _make_mergify_comment(
            100,
            left_at="2026-12-31T10:51:36+00:00",
            code="PR_DEQUEUED",
            unproven=False,
            created_at="2026-12-31T10:51:40Z",
        )
        newer = _make_mergify_comment(
            200,
            left_at="2026-12-31T12:49:12.821586+00:00",
            code="CHECKS_FAILED",
            unproven=True,
            created_at="2026-12-31T12:49:15Z",
        )
        non_mergify = {
            "id": 300,
            "created_at": "2026-12-31T13:10:00Z",
            "user": {"login": "contributor"},
            "body": "Looks good!",
        }

        parsed = reconciler.find_latest_mergify_status([older, non_mergify, newer])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.state, "dequeued")
        self.assertEqual(parsed.dequeue_reason_code, "CHECKS_FAILED")
        self.assertTrue(parsed.is_unproven_stacked_batch)
        self.assertEqual(parsed.comment_id, 200)
        self.assertEqual(
            parsed.left_at,
            datetime(2026, 12, 31, 12, 49, 12, 821586, tzinfo=timezone.utc),
        )

    def test_ignores_spoofed_payload_from_non_mergify_author(self) -> None:
        spoofed = _make_mergify_comment(999, unproven=True)
        spoofed["user"] = {"login": "random-user"}
        self.assertIsNone(reconciler.find_latest_mergify_status([spoofed]))


class MergifyRequeueReconcilerLogicTest(unittest.TestCase):
    def test_prioritizes_unproven_stacked_batch_ahead_of_other_dequeues_and_oldest_first(
        self,
    ) -> None:
        pr_other_oldest = _make_pr(101)
        pr_unproven_newer = _make_pr(102)
        pr_unproven_oldest = _make_pr(103)
        pr_other_newer = _make_pr(104)

        client = FakeGitHubClient(
            open_prs=[pr_other_oldest, pr_unproven_newer, pr_unproven_oldest, pr_other_newer],
            check_runs_by_sha={
                pr_other_oldest["head"]["sha"]: _green_check_runs(101),
                pr_unproven_newer["head"]["sha"]: _green_check_runs(102),
                pr_unproven_oldest["head"]["sha"]: _green_check_runs(103),
                pr_other_newer["head"]["sha"]: _green_check_runs(104),
            },
            comments_by_pr={
                101: [
                    _make_mergify_comment(
                        1, left_at="2026-12-31T11:00:00+00:00", code="PR_DEQUEUED", unproven=False
                    )
                ],
                102: [
                    _make_mergify_comment(
                        2, left_at="2026-12-31T13:20:00+00:00", code="CHECKS_FAILED", unproven=True
                    )
                ],
                103: [
                    _make_mergify_comment(
                        3, left_at="2026-12-31T12:30:00+00:00", code="CHECKS_FAILED", unproven=True
                    )
                ],
                104: [
                    _make_mergify_comment(
                        4, left_at="2026-12-31T12:00:00+00:00", code="CHECKS_FAILED", unproven=False
                    )
                ],
            },
        )

        result = reconciler.reconcile_mergify_requeues(
            client, max_requeues_per_run=3, now_utc=NOW
        )

        # Tier 0 (unproven): 103 (12:30), 102 (13:20); Tier 1 (other): 101 (11:00); 104 capped.
        self.assertEqual(result.requeued_prs, [103, 102, 101])
        actions = {d.number: d.action for d in result.decisions}
        self.assertEqual(actions[104], "run_cap_reached")

        requeue_posts = [(pr_num, body) for pr_num, body, used_rq in client.created_comments if used_rq]
        self.assertEqual(
            requeue_posts,
            [
                (103, reconciler.REQUEUE_COMMAND),
                (102, reconciler.REQUEUE_COMMAND),
                (101, reconciler.REQUEUE_COMMAND),
            ],
        )
        status_posts = [pr_num for pr_num, body, used_rq in client.created_comments if not used_rq and reconciler.COMMENT_MARKER in body]
        self.assertEqual(status_posts, [103, 102, 101])

    def test_enforces_cooldown_window_after_left_at(self) -> None:
        pr_too_recent = _make_pr(201)
        pr_ready = _make_pr(202)
        pr_missing_left_at = _make_pr(203)

        client = FakeGitHubClient(
            open_prs=[pr_too_recent, pr_ready, pr_missing_left_at],
            check_runs_by_sha={
                pr_too_recent["head"]["sha"]: _green_check_runs(201),
                pr_ready["head"]["sha"]: _green_check_runs(202),
                pr_missing_left_at["head"]["sha"]: _green_check_runs(203),
            },
            comments_by_pr={
                201: [
                    _make_mergify_comment(11, left_at="2026-12-31T13:54:00+00:00", unproven=True)
                ],
                202: [
                    _make_mergify_comment(12, left_at="2026-12-31T13:50:00+00:00", unproven=True)
                ],
                203: [_make_mergify_comment(13, left_at=None, unproven=True)],
            },
        )

        result = reconciler.reconcile_mergify_requeues(
            client, cooldown_minutes=10, now_utc=NOW
        )

        self.assertEqual(result.requeued_prs, [202])
        actions = {d.number: d.action for d in result.decisions}
        self.assertEqual(actions[201], "cooldown")
        self.assertEqual(actions[202], "requeued")
        self.assertEqual(actions[203], "skipped")

    def test_enforces_per_sha_caps_and_resets_on_new_commit_sha(self) -> None:
        pr_unproven_at_cap = _make_pr(301)
        pr_other_at_cap = _make_pr(302)
        pr_unproven_attempt_3 = _make_pr(303)
        pr_new_commit = _make_pr(304, head_sha="b" * 40)

        client = FakeGitHubClient(
            open_prs=[pr_unproven_at_cap, pr_other_at_cap, pr_unproven_attempt_3, pr_new_commit],
            check_runs_by_sha={
                pr_unproven_at_cap["head"]["sha"]: _green_check_runs(301),
                pr_other_at_cap["head"]["sha"]: _green_check_runs(302),
                pr_unproven_attempt_3["head"]["sha"]: _green_check_runs(303),
                pr_new_commit["head"]["sha"]: _green_check_runs(304),
            },
            comments_by_pr={
                301: [
                    _make_mergify_comment(21, unproven=True),
                    _make_tracker_comment(
                        501, head_sha=pr_unproven_at_cap["head"]["sha"], attempts=3, exhausted=False
                    ),
                ],
                302: [
                    _make_mergify_comment(22, unproven=False),
                    _make_tracker_comment(
                        502, head_sha=pr_other_at_cap["head"]["sha"], attempts=2, exhausted=True
                    ),
                ],
                303: [
                    _make_mergify_comment(23, unproven=True),
                    _make_tracker_comment(
                        503, head_sha=pr_unproven_attempt_3["head"]["sha"], attempts=2, exhausted=False
                    ),
                ],
                304: [
                    _make_mergify_comment(24, unproven=False),
                    _make_tracker_comment(504, head_sha="a" * 40, attempts=2, exhausted=True),
                ],
            },
        )

        result = reconciler.reconcile_mergify_requeues(client, now_utc=NOW)

        self.assertEqual(result.requeued_prs, [303, 304])
        self.assertEqual(result.exhausted_prs, [301, 302])
        # PR 301 gets updated once with exhausted notice; PR 302 was already exhausted (no extra edit).
        updated_ids = {cid: body for cid, body in client.updated_comments}
        self.assertIn(501, updated_ids)
        self.assertIn(reconciler.EXHAUSTED_MARKER, updated_ids[501])
        self.assertNotIn(502, updated_ids)
        self.assertIn("<!-- mergify-requeue-attempts: 3 -->", updated_ids[503])
        self.assertIn("<!-- mergify-requeue-attempts: 1 -->", updated_ids[504])
        self.assertIn(f"<!-- mergify-requeue-sha: {'b' * 40} -->", updated_ids[504])

    def test_excludes_hold_draft_mergify_batch_dirty_and_failing_checks(self) -> None:
        pr_draft = _make_pr(401, draft=True)
        pr_hold = _make_pr(402, labels=["dequeued", "hold"])
        pr_mergify_author = _make_pr(403, author="mergify[bot]")
        pr_mergify_branch = _make_pr(404, head_ref="mergify/merge-queue/main/pr-404")
        pr_no_dequeued = _make_pr(405, labels=["enhancement"])
        pr_dirty = _make_pr(406, merge_state_status=None)
        pr_missing_check = _make_pr(407)
        pr_full_ci_fail = _make_pr(408)
        pr_already_queued = _make_pr(409)

        failing_full_ci = _green_check_runs(408) + [
            {
                "id": 9999,
                "name": "full-ci / check (linux)",
                "status": "completed",
                "conclusion": "failure",
                "completed_at": "2026-12-31T13:10:00Z",
            }
        ]

        client = FakeGitHubClient(
            open_prs=[
                pr_draft,
                pr_hold,
                pr_mergify_author,
                pr_mergify_branch,
                pr_no_dequeued,
                pr_dirty,
                pr_missing_check,
                pr_full_ci_fail,
                pr_already_queued,
            ],
            pr_details={406: {"mergeable_state": "dirty"}},
            check_runs_by_sha={
                pr_missing_check["head"]["sha"]: _green_check_runs(407)[:-1],
                pr_full_ci_fail["head"]["sha"]: failing_full_ci,
                pr_already_queued["head"]["sha"]: _green_check_runs(409),
            },
            comments_by_pr={
                409: [_make_mergify_comment(31, state="queued", left_at=None)],
            },
        )

        result = reconciler.reconcile_mergify_requeues(client, now_utc=NOW)

        self.assertEqual(result.requeued_prs, [])
        self.assertEqual(client.created_comments, [])
        self.assertEqual(client.updated_comments, [])
        reasons = {d.number: d.reason for d in result.decisions}
        self.assertIn("draft", reasons[401])
        self.assertIn("hold", reasons[402])
        self.assertIn("Mergify", reasons[403])
        self.assertIn("Mergify", reasons[404])
        self.assertNotIn(405, reasons)
        self.assertIn("DIRTY", reasons[406])
        self.assertIn("required checks not green", reasons[407])
        self.assertIn("full-ci guard failed", reasons[408])
        self.assertIn("not dequeued", reasons[409])

    def test_dry_run_mode_reports_summary_without_mutating_prs(self) -> None:
        pr = _make_pr(501)
        client = FakeGitHubClient(
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(501)},
            comments_by_pr={501: [_make_mergify_comment(41, unproven=True)]},
            requeue_token=None,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stdout = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-read-cred"}, clear=True),
                mock.patch.object(reconciler, "GitHubClient", return_value=client),
                redirect_stdout(stdout),
            ):
                exit_code = reconciler.main(
                    ["--dry-run", "--step-summary", str(summary_path)]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(client.created_comments, [])
            self.assertEqual(client.updated_comments, [])
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("DRY RUN", summary)
            self.assertIn("#501", summary)
            self.assertIn("unproven_stacked_batch", summary)
            self.assertIn("`requeued` (dry-run)", summary)

    def test_live_mode_fails_closed_when_requeue_token_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stderr = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-read-cred"}, clear=True),
                redirect_stderr(stderr),
            ):
                exit_code = reconciler.main(["--step-summary", str(summary_path)])

            self.assertEqual(exit_code, 1)
            self.assertIn("MERGIFY_REQUEUE_TOKEN", stderr.getvalue())
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("FAILED_CLOSED", summary)
            self.assertIn("MERGIFY_REQUEUE_TOKEN", summary)

    def test_skip_if_unconfigured_exits_zero_with_summary_when_requeue_token_missing(self) -> None:
        for env in (
            {"GITHUB_TOKEN": "test-read-cred"},
            {"GITHUB_TOKEN": "test-read-cred", "MERGIFY_REQUEUE_TOKEN": "   "},
        ):
            with self.subTest(env=env), tempfile.TemporaryDirectory() as tmpdir:
                summary_path = Path(tmpdir) / "summary.md"
                stdout = io.StringIO()
                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    mock.patch.object(reconciler, "GitHubClient") as client_cls,
                    redirect_stdout(stdout),
                ):
                    exit_code = reconciler.main(
                        ["--skip-if-unconfigured", "--step-summary", str(summary_path)]
                    )

                self.assertEqual(exit_code, 0)
                client_cls.assert_not_called()
                summary = summary_path.read_text(encoding="utf-8")
                self.assertEqual(stdout.getvalue(), summary)
                self.assertIn("SKIPPED_UNCONFIGURED", summary)
                self.assertIn("MERGIFY_REQUEUE_APP_ID", summary)
                self.assertIn("MERGIFY_REQUEUE_APP_PRIVATE_KEY", summary)
                self.assertIn("MERGIFY_REQUEUE_TOKEN", summary)

    def test_skip_if_unconfigured_runs_live_when_requeue_token_configured(self) -> None:
        pr = _make_pr(551)
        client = FakeGitHubClient(
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(551)},
            comments_by_pr={551: [_make_mergify_comment(45, unproven=True)]},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stdout = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "test-read-cred",
                        "MERGIFY_REQUEUE_TOKEN": "test-requeue-cred",
                    },
                    clear=True,
                ),
                mock.patch.object(reconciler, "GitHubClient", return_value=client),
                redirect_stdout(stdout),
            ):
                exit_code = reconciler.main(
                    ["--skip-if-unconfigured", "--step-summary", str(summary_path)]
                )

            self.assertEqual(exit_code, 0)
            self.assertIn((551, reconciler.REQUEUE_COMMAND, True), client.created_comments)
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("**Mode:** LIVE", summary)
            self.assertNotIn("SKIPPED_UNCONFIGURED", summary)

    def test_skip_if_unconfigured_fails_closed_when_requeue_token_rejected(self) -> None:
        pr = _make_pr(552)
        client = FakeGitHubClient(
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(552)},
            comments_by_pr={552: [_make_mergify_comment(46, unproven=True)]},
            reject_requeue=True,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stderr = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "test-read-cred",
                        "MERGIFY_REQUEUE_TOKEN": "test-requeue-cred",
                    },
                    clear=True,
                ),
                mock.patch.object(reconciler, "GitHubClient", return_value=client),
                redirect_stderr(stderr),
            ):
                exit_code = reconciler.main(
                    ["--skip-if-unconfigured", "--step-summary", str(summary_path)]
                )

            self.assertEqual(exit_code, 1)
            self.assertIn("Requeue token rejected", stderr.getvalue())
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("FAILED_CLOSED", summary)

    def test_live_mode_fails_closed_when_requeue_token_rejected(self) -> None:
        pr = _make_pr(601)
        client = FakeGitHubClient(
            open_prs=[pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(601)},
            comments_by_pr={601: [_make_mergify_comment(51, unproven=True)]},
            reject_requeue=True,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = Path(tmpdir) / "summary.md"
            stderr = io.StringIO()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "GITHUB_TOKEN": "test-read-cred",
                        "MERGIFY_REQUEUE_TOKEN": "test-requeue-cred",
                    },
                    clear=True,
                ),
                mock.patch.object(reconciler, "GitHubClient", return_value=client),
                redirect_stderr(stderr),
            ):
                exit_code = reconciler.main(["--step-summary", str(summary_path)])

            self.assertEqual(exit_code, 1)
            self.assertIn("Requeue token rejected", stderr.getvalue())
            summary = summary_path.read_text(encoding="utf-8")
            self.assertIn("FAILED_CLOSED", summary)
            self.assertIn("Requeue token rejected", summary)

    def test_client_maps_http_403_on_requeue_comment_to_auth_error(self) -> None:
        def _failing_request(
            method: str,
            url: str,
            *,
            http_error_factory: Any = None,
            **kwargs: Any,
        ) -> Any:
            _ = (method, url, kwargs)
            exc = urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
            if http_error_factory is not None:
                raise http_error_factory(exc, "HTTP 403 Forbidden") from exc
            raise reconciler.MergifyRequeueError("HTTP 403 Forbidden") from exc

        client = reconciler.GitHubClient(
            repo="Ordinality-Labs/ordinality",
            token="test-read-cred",
            requeue_token="test-requeue-cred",
            request_fn=_failing_request,
        )
        with self.assertRaises(reconciler.RequeueTokenAuthError):
            client.create_issue_comment(701, reconciler.REQUEUE_COMMAND, use_requeue_token=True)

    def test_is_mergify_pr_requires_same_repo_origin_for_branch_prefix(self) -> None:
        repo = "Ordinality-Labs/ordinality"
        same_repo = _make_pr(710, author="someone", head_ref="mergify/merge-queue/batch-1", head_repo="ordinality-labs/ORDINALITY")
        fork_spoof = _make_pr(711, author="external", head_ref="mergify/merge-queue/probe", head_repo="external-fork/ordinality")
        deleted_fork = _make_pr(712, author="external", head_ref="mergify/merge-queue/probe", head_repo=None)
        mergify_bot = _make_pr(713, author="mergify[bot]", head_ref="other", head_repo=repo)
        self.assertTrue(reconciler.is_same_repo_pr(same_repo, repo=repo))
        self.assertFalse(reconciler.is_same_repo_pr(fork_spoof, repo=repo))
        self.assertFalse(reconciler.is_same_repo_pr(deleted_fork, repo=repo))
        self.assertTrue(reconciler.is_mergify_pr(same_repo, repo=repo))
        self.assertFalse(reconciler.is_mergify_pr(fork_spoof, repo=repo))
        self.assertFalse(reconciler.is_mergify_pr(deleted_fork, repo=repo))
        self.assertTrue(reconciler.is_mergify_pr(mergify_bot, repo=repo))

    def test_skips_cross_repository_and_deleted_fork_prs(self) -> None:
        fork_pr = _make_pr(720, head_repo="external-fork/ordinality")
        deleted_fork_pr = _make_pr(721, head_repo=None)
        internal_pr = _make_pr(722, head_repo="Ordinality-Labs/ordinality")
        client = FakeGitHubClient(
            open_prs=[fork_pr, deleted_fork_pr, internal_pr],
            check_runs_by_sha={pr["head"]["sha"]: _green_check_runs(pr["number"]) for pr in (fork_pr, deleted_fork_pr, internal_pr)},
            comments_by_pr={pr["number"]: [_make_mergify_comment(pr["number"], unproven=True)] for pr in (fork_pr, deleted_fork_pr, internal_pr)},
        )
        result = reconciler.reconcile_mergify_requeues(client, now_utc=NOW)
        self.assertEqual(result.requeued_prs, [722])
        decisions = {d.number: (d.action, d.reason) for d in result.decisions}
        self.assertEqual(decisions[720], ("skipped", "cross-repository fork PR"))
        self.assertEqual(decisions[721], ("skipped", "cross-repository fork PR"))
        self.assertEqual(decisions[722][0], "requeued")

    def test_ignores_spoofed_and_authorless_marker_comments(self) -> None:
        pr_capped = _make_pr(730)
        pr_only_spoof = _make_pr(731)
        legit = _make_tracker_comment(801, head_sha=pr_capped["head"]["sha"], attempts=3, exhausted=False, author="GitHub-Actions[bot]")
        spoof_reset = _make_tracker_comment(802, head_sha=pr_capped["head"]["sha"], attempts=0, author="attacker")
        missing_author = _make_tracker_comment(803, head_sha=pr_capped["head"]["sha"], attempts=0, author=None)
        empty_login = _make_tracker_comment(804, head_sha=pr_capped["head"]["sha"], attempts=0, author="")
        only_spoof = _make_tracker_comment(805, head_sha=pr_only_spoof["head"]["sha"], attempts=0, author="attacker")

        self.assertEqual(reconciler.find_marker_comment([legit, spoof_reset, missing_author, empty_login]), legit)
        self.assertIsNone(reconciler.find_marker_comment([spoof_reset, missing_author, empty_login]))

        client = FakeGitHubClient(
            open_prs=[pr_capped, pr_only_spoof],
            check_runs_by_sha={pr_capped["head"]["sha"]: _green_check_runs(730), pr_only_spoof["head"]["sha"]: _green_check_runs(731)},
            comments_by_pr={
                730: [_make_mergify_comment(730, unproven=True), legit, spoof_reset, missing_author, empty_login],
                731: [_make_mergify_comment(731, unproven=True), only_spoof],
            },
        )
        result = reconciler.reconcile_mergify_requeues(client, now_utc=NOW)
        self.assertEqual(result.exhausted_prs, [730])
        self.assertEqual(result.requeued_prs, [731])
        self.assertEqual([cid for cid, _ in client.updated_comments], [801])
        self.assertIn((731, reconciler.REQUEUE_COMMAND, True), client.created_comments)
        self.assertTrue(any(pr_num == 731 and not used_rq and reconciler.COMMENT_MARKER in body for pr_num, body, used_rq in client.created_comments))


class MergifyRequeueWorkflowContractTest(unittest.TestCase):
    def test_workflow_triggers_permissions_and_serialized_concurrency(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file(), "missing .github/workflows/mergify-requeue.yml")
        text = WORKFLOW_PATH.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertEqual(set(triggers.keys()), {"schedule", "workflow_dispatch"})
        self.assertIn("*/10 * * * *", "\n".join(triggers["schedule"]))

        dispatch_text = "\n".join(triggers["workflow_dispatch"])
        for input_name in ("dry_run", "max_requeues_per_run", "max_attempts_per_sha"):
            self.assertIn(input_name, dispatch_text)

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
        self.assertEqual(wf_configs[0].group, "mergify-requeue")
        self.assertEqual(wf_configs[0].cancel_in_progress, "false")

        self.assertEqual(extract_workflow_job_ids(text), ["requeue-stranded-prs"])
        self.assertEqual(
            wf_permissions.extract_job_permissions(text, "requeue-stranded-prs"),
            {
                "contents: read",
                "pull-requests: write",
                "issues: write",
                "checks: read",
                "actions: read",
            },
        )

        job_block = extract_workflow_job_block(text, "requeue-stranded-prs")
        self.assertEqual(
            extract_job_property(job_block, "if"),
            "github.event_name == 'workflow_dispatch' || vars.MERGIFY_REQUEUE_ENABLED == 'true'",
        )
        job_text = "\n".join(job_block)
        self.assertIn("scripts/automation/mergify_requeue_reconciler.py", job_text)
        self.assertIn("--dry-run", job_text)
        self.assertNotIn("--skip-if-unconfigured", job_text)
        self.assertNotIn("workflow_run", job_text)
        self.assertIn("MERGIFY_REQUEUE_TOKEN", job_text)
        self.assertIn("GITHUB_STEP_SUMMARY", job_text)

        dispatch_marker = 'if [ "${EVENT_NAME}" = "workflow_dispatch" ]; then'
        self.assertIn(dispatch_marker, job_text)


if __name__ == "__main__":
    unittest.main()
