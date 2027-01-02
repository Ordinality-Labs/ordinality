"""Offline unit tests for scripts/automation/shard_weights_fallback_issue.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

try:
    from scripts.automation import shard_weights_fallback_issue as mod
except ModuleNotFoundError:
    import shard_weights_fallback_issue as mod  # type: ignore[no-redef]


class ShardWeightsFallbackIssueTest(unittest.TestCase):
    def test_creates_single_tracking_issue_ignoring_prs(self) -> None:
        requests: list[tuple[str, str, dict[str, Any] | None]] = []

        def fake_list(url: str, *, token: str) -> list[Any]:
            self.assertEqual(token, "tok")
            self.assertIn("/repos/Ordinality-Labs/ordinality/issues?state=open", url)
            return [
                {
                    "number": 10,
                    "state": "open",
                    "pull_request": {"url": "https://api.github.com/pulls/10"},
                    "body": mod.ISSUE_MARKER,
                },
                {
                    "number": 11,
                    "state": "open",
                    "body": "Unrelated issue",
                },
            ]

        def fake_request(
            method: str,
            url: str,
            *,
            token: str,
            payload: dict[str, Any] | None = None,
        ) -> Any:
            self.assertEqual(token, "tok")
            requests.append((method, url, payload))
            return {"number": 42}

        outcome = mod.reconcile_fallback_issue(
            fallback_artifacts=True,
            published=False,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            platforms=["windows", "linux", "macos"],
            max_delta_secs="38.874",
            artifact_name="shard-weights-refresh",
            branch="chore/refresh-shard-weights",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53307257970",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )
        self.assertEqual(outcome, mod.FallbackIssueAction(action="created", issue_numbers=(42,)))
        self.assertEqual(len(requests), 1)
        method, url, payload = requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://api.github.com/repos/Ordinality-Labs/ordinality/issues")
        assert payload is not None
        self.assertIn(mod.ISSUE_MARKER, payload["body"])
        for needle in (
            "`windows`, `linux`, `macos`",
            "`38.874s`",
            "`shard-weights-refresh`",
            "`chore/refresh-shard-weights`",
            "SHARD_WEIGHTS_APP_ID",
            "SHARD_WEIGHTS_APP_PRIVATE_KEY",
            "29454572",
            "53307257970",
        ):
            self.assertIn(needle, payload["body"])

    def test_updates_oldest_open_tracking_issue_in_place_without_duplicates(self) -> None:
        requests: list[tuple[str, str, dict[str, Any] | None]] = []

        def fake_list(url: str, *, token: str) -> list[Any]:
            _ = url, token
            return [
                {"number": 99, "state": "open", "body": f"{mod.ISSUE_MARKER}\nlater duplicate"},
                {"number": 50, "state": "open", "body": f"{mod.ISSUE_MARKER}\ncanonical tracker"},
            ]

        def fake_request(
            method: str,
            url: str,
            *,
            token: str,
            payload: dict[str, Any] | None = None,
        ) -> Any:
            _ = token
            requests.append((method, url, payload))
            return {}

        outcome = mod.reconcile_fallback_issue(
            fallback_artifacts=True,
            published=False,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            platforms=["windows"],
            max_delta_secs="12.500",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )
        self.assertEqual(outcome, mod.FallbackIssueAction(action="updated", issue_numbers=(50,)))
        self.assertEqual(len(requests), 1)
        method, url, payload = requests[0]
        self.assertEqual(method, "PATCH")
        self.assertEqual(url, "https://api.github.com/repos/Ordinality-Labs/ordinality/issues/50")
        assert payload is not None
        self.assertIn("`windows`", payload["body"])

    def test_closes_open_tracking_issues_when_pr_published(self) -> None:
        requests: list[tuple[str, str, dict[str, Any] | None]] = []

        def fake_list(url: str, *, token: str) -> list[Any]:
            _ = url, token
            return [
                {"number": 50, "state": "open", "body": f"{mod.ISSUE_MARKER}\nprevious fallback"},
            ]

        def fake_request(
            method: str,
            url: str,
            *,
            token: str,
            payload: dict[str, Any] | None = None,
        ) -> Any:
            _ = token
            requests.append((method, url, payload))
            return {}

        outcome = mod.reconcile_fallback_issue(
            fallback_artifacts=False,
            published=True,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            pr_url="https://github.com/Ordinality-Labs/ordinality/pull/7600",
            token_source="github_app",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53309999999",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )
        self.assertEqual(outcome, mod.FallbackIssueAction(action="closed", issue_numbers=(50,)))
        self.assertEqual(len(requests), 2)
        self.assertEqual(
            requests[0][0:2],
            ("POST", "https://api.github.com/repos/Ordinality-Labs/ordinality/issues/50/comments"),
        )
        assert requests[0][2] is not None
        self.assertIn("https://github.com/Ordinality-Labs/ordinality/pull/7600", requests[0][2]["body"])
        self.assertIn("`github_app`", requests[0][2]["body"])
        self.assertEqual(
            requests[1],
            (
                "PATCH",
                "https://api.github.com/repos/Ordinality-Labs/ordinality/issues/50",
                {"state": "closed", "state_reason": "completed"},
            ),
        )

    def test_noop_when_neither_fallback_nor_published(self) -> None:
        called = False

        def fail_list(url: str, *, token: str) -> list[Any]:
            nonlocal called
            called = True
            _ = url, token
            return []

        outcome = mod.reconcile_fallback_issue(
            fallback_artifacts=False,
            published=False,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            list_open_issues_fn=fail_list,
        )
        self.assertEqual(outcome, mod.FallbackIssueAction(action="noop", issue_numbers=()))
        self.assertFalse(called)

    def test_cli_main_writes_step_summary_and_handles_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            stdout_buf = io.StringIO()
            with (
                mock.patch.object(mod, "resolve_token", return_value="tok"),
                mock.patch.object(mod, "github_api_get_paginated", return_value=[]),
                mock.patch.object(mod, "github_api_request", return_value={"number": 77}),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc = mod.main(
                    [
                        "--fallback-artifacts",
                        "true",
                        "--published",
                        "false",
                        "--platforms",
                        "windows,macos",
                        "--max-delta-secs",
                        "18.250",
                        "--repo",
                        "Ordinality-Labs/ordinality",
                        "--step-summary",
                        str(summary_path),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("action=created", stdout_buf.getvalue())
            self.assertIn("#77", summary_path.read_text(encoding="utf-8"))

            noop_buf = io.StringIO()
            with contextlib.redirect_stdout(noop_buf):
                rc_noop = mod.main(["--fallback-artifacts", "false", "--published", "false"])
            self.assertEqual(rc_noop, 0)
            self.assertIn("action=noop", noop_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
