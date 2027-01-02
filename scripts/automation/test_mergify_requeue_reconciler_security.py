"""Unit tests for fork-PR filtering and marker-comment author authentication in mergify_requeue_reconciler."""

from __future__ import annotations

import unittest

try:
    from scripts.automation import mergify_requeue_reconciler as reconciler
    from scripts.automation.test_mergify_requeue_reconciler import (
        NOW,
        FakeGitHubClient,
        _green_check_runs,
        _make_mergify_comment,
        _make_pr,
        _make_tracker_comment,
    )
except ModuleNotFoundError:
    import mergify_requeue_reconciler as reconciler  # type: ignore[no-redef]
    from test_mergify_requeue_reconciler import (  # type: ignore[no-redef]
        NOW,
        FakeGitHubClient,
        _green_check_runs,
        _make_mergify_comment,
        _make_pr,
        _make_tracker_comment,
    )


class MergifyRequeueReconcilerSecurityTest(unittest.TestCase):
    def test_is_mergify_pr_requires_same_repo_origin_for_branch_prefix(self) -> None:
        repo = "Ordinality-Labs/ordinality"
        same_repo = _make_pr(
            710,
            author="someone",
            head_ref="mergify/merge-queue/batch-1",
            head_repo="ordinality-labs/ORDINALITY",
        )
        fork_spoof = _make_pr(
            711,
            author="external",
            head_ref="mergify/merge-queue/probe",
            head_repo="external-fork/ordinality",
        )
        deleted_fork = _make_pr(
            712,
            author="external",
            head_ref="mergify/merge-queue/probe",
            head_repo=None,
        )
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
            check_runs_by_sha={
                pr["head"]["sha"]: _green_check_runs(pr["number"])
                for pr in (fork_pr, deleted_fork_pr, internal_pr)
            },
            comments_by_pr={
                pr["number"]: [_make_mergify_comment(pr["number"], unproven=True)]
                for pr in (fork_pr, deleted_fork_pr, internal_pr)
            },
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
        legit = _make_tracker_comment(
            801,
            head_sha=pr_capped["head"]["sha"],
            attempts=3,
            exhausted=False,
            author="GitHub-Actions[bot]",
        )
        spoof_reset = _make_tracker_comment(
            802, head_sha=pr_capped["head"]["sha"], attempts=0, author="attacker"
        )
        missing_author = _make_tracker_comment(
            803, head_sha=pr_capped["head"]["sha"], attempts=0, author=None
        )
        empty_login = _make_tracker_comment(
            804, head_sha=pr_capped["head"]["sha"], attempts=0, author=""
        )
        only_spoof = _make_tracker_comment(
            805, head_sha=pr_only_spoof["head"]["sha"], attempts=0, author="attacker"
        )

        self.assertEqual(
            reconciler.find_marker_comment([legit, spoof_reset, missing_author, empty_login]),
            legit,
        )
        self.assertIsNone(
            reconciler.find_marker_comment([spoof_reset, missing_author, empty_login])
        )

        client = FakeGitHubClient(
            open_prs=[pr_capped, pr_only_spoof],
            check_runs_by_sha={
                pr_capped["head"]["sha"]: _green_check_runs(730),
                pr_only_spoof["head"]["sha"]: _green_check_runs(731),
            },
            comments_by_pr={
                730: [
                    _make_mergify_comment(730, unproven=True),
                    legit,
                    spoof_reset,
                    missing_author,
                    empty_login,
                ],
                731: [_make_mergify_comment(731, unproven=True), only_spoof],
            },
        )
        result = reconciler.reconcile_mergify_requeues(client, now_utc=NOW)
        self.assertEqual(result.exhausted_prs, [730])
        self.assertEqual(result.requeued_prs, [731])
        self.assertEqual([cid for cid, _ in client.updated_comments], [801])
        self.assertIn((731, reconciler.REQUEUE_COMMAND, True), client.created_comments)
        self.assertTrue(
            any(
                pr_num == 731 and not used_rq and reconciler.COMMENT_MARKER in body
                for pr_num, body, used_rq in client.created_comments
            )
        )


if __name__ == "__main__":
    unittest.main()
