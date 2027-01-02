"""Unit tests for scripts/automation/storefront_drift_issue.py."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_drift_issue
    from scripts.automation import storefront_sync
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]
    import storefront_drift_issue  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]


def make_audit_result(drift: list[str]) -> dict:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "passed": not drift,
        "drift": drift,
        "branch_count": 12 if not drift else 1523,
        "max_branches": 50,
        "open_bot_pr_count": 2,
        "max_open_bot_prs": 25,
    }


class StorefrontDriftIssueTests(unittest.TestCase):
    def test_creates_single_tracking_issue_when_drift_detected_and_none_open(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str | None, max_pages: int = 50):
            return [
                {"number": 10, "state": "open", "title": "Unrelated bug", "body": "Something else"},
                {
                    "number": 11,
                    "state": "open",
                    "title": "PR mentioning marker",
                    "body": storefront_drift_issue.ISSUE_MARKER,
                    "pull_request": {"url": "https://api.github.com/repos/Ordinality-Labs/ordinality/pulls/11"},
                },
            ]

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {"number": 42}

        outcome = storefront_drift_issue.reconcile_drift_issue(
            make_audit_result(["has_pages: expected True, got False", "topics: empty"]),
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="test-tok",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/999",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "created")
        self.assertEqual(outcome.issue_numbers, (42,))
        self.assertEqual(outcome.finding_count, 2)
        self.assertEqual(len(calls), 1)
        method, url, payload = calls[0]
        self.assertEqual(method, "POST")
        self.assertTrue(url.endswith("/repos/Ordinality-Labs/ordinality/issues"))
        assert payload is not None
        self.assertIn(storefront_drift_issue.ISSUE_MARKER, payload["body"])
        self.assertIn("has_pages: expected True, got False", payload["body"])
        self.assertIn("actions/runs/999", payload["body"])
        self.assertIn("storefront_sync.py --apply", payload["body"])
        self.assertIn("storefront-sync.yml", payload["body"])

    def test_updates_existing_tracking_issue_in_place_without_duplicates(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str | None, max_pages: int = 50):
            return [
                {
                    "number": 55,
                    "state": "open",
                    "title": "Storefront drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{storefront_drift_issue.ISSUE_MARKER}\nold body",
                },
                {
                    "number": 21,
                    "state": "open",
                    "title": "Storefront drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{storefront_drift_issue.ISSUE_MARKER}\nearlier tracker",
                },
            ]

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {"number": 21}

        outcome = storefront_drift_issue.reconcile_drift_issue(
            make_audit_result(["branches: 1523 remote branches exceeds threshold of 50"]),
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="test-tok",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "updated")
        self.assertEqual(outcome.issue_numbers, (21,))
        self.assertEqual(outcome.finding_count, 1)
        self.assertEqual(len(calls), 1)
        method, url, payload = calls[0]
        self.assertEqual(method, "PATCH")
        self.assertTrue(url.endswith("/repos/Ordinality-Labs/ordinality/issues/21"))
        assert payload is not None
        self.assertIn("branches: 1523 remote branches exceeds threshold of 50", payload["body"])

    def test_closes_open_tracking_issue_automatically_when_drift_returns_to_zero(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str | None, max_pages: int = 50):
            return [
                {
                    "number": 21,
                    "state": "open",
                    "title": "Storefront drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{storefront_drift_issue.ISSUE_MARKER}\nprevious findings",
                }
            ]

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        outcome = storefront_drift_issue.reconcile_drift_issue(
            make_audit_result([]),
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="test-tok",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/1000",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "closed")
        self.assertEqual(outcome.issue_numbers, (21,))
        self.assertEqual(outcome.finding_count, 0)
        self.assertEqual(
            [(m, u.split("/repos/Ordinality-Labs/ordinality")[1]) for m, u, _ in calls],
            [
                ("POST", "/issues/21/comments"),
                ("PATCH", "/issues/21"),
            ],
        )
        self.assertIn("**0** findings", calls[0][2]["body"])
        self.assertEqual(calls[1][2], {"state": "closed", "state_reason": "completed"})

    def test_noop_when_drift_is_zero_and_no_tracking_issue_is_open(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str | None, max_pages: int = 50):
            return [{"number": 5, "state": "open", "title": "Other", "body": "no marker"}]

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        outcome = storefront_drift_issue.reconcile_drift_issue(
            make_audit_result([]),
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="test-tok",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "noop")
        self.assertEqual(outcome.issue_numbers, ())
        self.assertEqual(calls, [])

    def test_cli_allow_missing_skips_cleanly_when_audit_json_absent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_path = Path(tmp) / "audit-result.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = storefront_drift_issue.main(
                    ["--audit-json", str(missing_path), "--allow-missing"]
                )
            self.assertEqual(rc, 0)
            self.assertIn("skipping drift tracking issue reconciliation", stdout_buf.getvalue())
            self.assertEqual(stderr_buf.getvalue(), "")

    def test_cli_end_to_end_writes_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            audit_json = Path(tmp) / "audit-result.json"
            step_summary = Path(tmp) / "summary.md"
            audit_json.write_text(
                json.dumps(make_audit_result(["has_discussions: expected True, got False"])),
                encoding="utf-8",
            )
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
                mock.patch.object(storefront_audit, "github_api_get_paginated", return_value=[]),
                mock.patch.object(storefront_sync, "github_api_request", return_value={"number": 77}),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = storefront_drift_issue.main(
                    [
                        "--audit-json",
                        str(audit_json),
                        "--step-summary",
                        str(step_summary),
                    ]
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertIn("action=created", stdout_buf.getvalue())
            self.assertIn("#77", step_summary.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
