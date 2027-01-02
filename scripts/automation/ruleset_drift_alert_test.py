"""Unit tests for ruleset_sync.py --json-report and ruleset_drift_issue.py.

Mixed into RulesetSyncContractTest in scripts/automation/test_required_checks.py
so `python3 -m unittest scripts/automation/test_required_checks.py` executes the
full ruleset drift-alert suite while keeping test_required_checks.py within the
file-size ratchet.
"""

from __future__ import annotations

import io
import json
import os
import re
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import ruleset_drift_issue
    from scripts.automation import ruleset_sync
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.required_checks_support import (
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_paths,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        sample_compliant_ruleset as _sample_compliant_ruleset,
    )
except ModuleNotFoundError:
    from required_checks_support import (
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_paths,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        sample_compliant_ruleset as _sample_compliant_ruleset,
    )
    import ruleset_drift_issue  # type: ignore[no-redef]
    import ruleset_sync  # type: ignore[no-redef]
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
RULESET_DRIFT_WORKFLOW = ROOT / ".github" / "workflows" / "ruleset-drift.yml"


def _make_ruleset_audit_result(drift: list[str]) -> dict:
    return {
        "repo": ruleset_sync.DEFAULT_REPO,
        "ruleset_id": ruleset_sync.DEFAULT_RULESET_ID,
        "passed": not drift,
        "drift": drift,
        "expected_required_checks": ruleset_sync.expected_status_checks(),
        "strict_required_status_checks_policy": (
            ruleset_sync.EXPECTED_STRICT_REQUIRED_STATUS_CHECKS_POLICY
        ),
    }


class RulesetDriftAlertTestMixin:
    def test_cli_verify_json_report_writes_drift_findings_and_preserves_exit_code(
        self,
    ) -> None:
        drifted = _sample_compliant_ruleset()
        drifted["rules"][2]["parameters"]["required_status_checks"] = [
            entry
            for entry in drifted["rules"][2]["parameters"]["required_status_checks"]
            if entry["context"] != "check (macos apple silicon)"
        ]
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "nested" / "audit-result.json"
            with (
                mock.patch.dict(
                    os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True
                ),
                mock.patch.object(
                    ruleset_sync, "github_ruleset_request", return_value=drifted
                ),
                redirect_stderr(stderr),
            ):
                exit_code = ruleset_sync.main(
                    [
                        "--verify",
                        "--token-env",
                        "RULESET_AUDIT_TOKEN",
                        "--json-report",
                        str(report_path),
                    ]
                )

            self.assertEqual(exit_code, 1)
            self.assertTrue(report_path.is_file())
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["repo"], ruleset_sync.DEFAULT_REPO)
            self.assertEqual(payload["ruleset_id"], ruleset_sync.DEFAULT_RULESET_ID)
            self.assertFalse(payload["passed"])
            self.assertEqual(len(payload["drift"]), 1)
            self.assertIn("check (macos apple silicon)", payload["drift"][0])
            self.assertEqual(
                payload["expected_required_checks"],
                ruleset_sync.expected_status_checks(),
            )
            self.assertIs(payload["strict_required_status_checks_policy"], False)

    def test_cli_verify_json_report_writes_clean_result_and_preserves_exit_code(
        self,
    ) -> None:
        compliant = _sample_compliant_ruleset()
        stdout = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "audit-result.json"
            with (
                mock.patch.dict(
                    os.environ, {"RULESET_AUDIT_TOKEN": "test-token"}, clear=True
                ),
                mock.patch.object(
                    ruleset_sync, "github_ruleset_request", return_value=compliant
                ),
                redirect_stdout(stdout),
            ):
                exit_code = ruleset_sync.main(
                    [
                        "--verify",
                        "--token-env",
                        "RULESET_AUDIT_TOKEN",
                        "--json-report",
                        str(report_path),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertTrue(report_path.is_file())
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["drift"], [])
            self.assertEqual(payload["ruleset_id"], ruleset_sync.DEFAULT_RULESET_ID)

    def test_cli_verify_json_report_not_written_on_api_error(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "audit-result.json"
            with (
                mock.patch.dict(os.environ, {}, clear=True),
                redirect_stderr(stderr),
            ):
                exit_code = ruleset_sync.main(
                    [
                        "--verify",
                        "--token-env",
                        "RULESET_AUDIT_TOKEN",
                        "--json-report",
                        str(report_path),
                    ]
                )

            self.assertEqual(exit_code, 1)
            self.assertFalse(report_path.exists())

    def test_ruleset_drift_workflow_is_read_only_and_uses_audit_token(self) -> None:
        text = RULESET_DRIFT_WORKFLOW.read_text(encoding="utf-8")
        push_block = extract_trigger_block(text, "push")
        self.assertEqual(extract_trigger_branches(push_block), ["main"])
        self.assertEqual(
            extract_trigger_paths(push_block),
            [
                "scripts/automation/ruleset_sync.py",
                "scripts/automation/ruleset_drift_issue.py",
                ".github/workflows/ruleset-drift.yml",
                ".mergify.yml",
                ".github/workflows/check.yml",
                ".github/workflows/gitleaks.yml",
                ".github/workflows/privacy-guard.yml",
                ".github/workflows/trunk-integrity-guard.yml",
            ],
        )
        self.assertIn("schedule:", text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("contents: read", text)
        audit_job_text = "\n".join(extract_workflow_job_block(text, "ruleset-drift"))
        self.assertIsNone(
            re.search(r":\s*write\b", audit_job_text),
            "ruleset-drift verification job must remain strictly read-only",
        )
        self.assertNotIn("administration: write", text)
        self.assertNotIn("--apply", text)
        self.assertIn("secrets.RULESET_AUDIT_TOKEN", audit_job_text)
        self.assertIn("python3 scripts/automation/ruleset_sync.py", audit_job_text)
        self.assertIn("--verify", audit_job_text)
        self.assertIn("--token-env RULESET_AUDIT_TOKEN", audit_job_text)
        self.assertIn("--json-report ruleset-audit-result/audit-result.json", audit_job_text)
        self.assertIn("actions/upload-artifact@", audit_job_text)
        self.assertIn("if: failure() && steps.verify-ruleset.outcome == 'failure'", audit_job_text)
        self.assertIn("GITHUB_STEP_SUMMARY", audit_job_text)
        self.assertIn("Ruleset Sync Remediation", audit_job_text)
        self.assertIn(".github/workflows/ruleset-sync.yml", audit_job_text)
        self.assertIn("ruleset-remediation", audit_job_text)
        self.assertIn("docs/github-storefront-and-branch-hygiene.md", audit_job_text)

    def test_ruleset_drift_workflow_drift_alert_job_is_least_privilege(self) -> None:
        text = RULESET_DRIFT_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions(
                "ruleset-drift.yml", text
            ),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("ruleset-drift.yml", text),
            [],
        )
        self.assertEqual(extract_workflow_job_ids(text), ["ruleset-drift", "drift-alert"])
        self.assertIsNone(
            wf_permissions.extract_job_permissions(text, "ruleset-drift"),
            "ruleset-drift verification job must remain strictly read-only",
        )
        self.assertEqual(
            wf_permissions.extract_job_permissions(text, "drift-alert"),
            {"contents: read", "issues: write"},
            "drift-alert job must scope write permissions strictly to issues: write",
        )

        drift_alert_text = "\n".join(extract_workflow_job_block(text, "drift-alert"))
        self.assertIn("needs: ruleset-drift", drift_alert_text)
        self.assertIn(
            "if: always() && (needs.ruleset-drift.result == 'success' || needs.ruleset-drift.result == 'failure')",
            drift_alert_text,
        )
        self.assertIn("actions/download-artifact@", drift_alert_text)
        self.assertIn("ruleset-drift-audit-result", drift_alert_text)
        self.assertIn("scripts/automation/ruleset_drift_issue.py", drift_alert_text)
        self.assertIn("--allow-missing", drift_alert_text)
        self.assertNotIn("RULESET_AUDIT_TOKEN", drift_alert_text)
        self.assertNotIn("RULESET_SYNC_TOKEN", drift_alert_text)
        self.assertNotIn("--apply", drift_alert_text)
        self.assertIsNone(
            re.search(r"administration:\s*write\b", drift_alert_text),
            "drift-alert job must never request administration: write",
        )

    def test_ruleset_drift_issue_creates_single_tracking_issue_ignoring_prs(
        self,
    ) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str, max_pages: int = 50):
            return [
                {
                    "number": 10,
                    "state": "open",
                    "title": "Unrelated bug",
                    "body": "Something else",
                },
                {
                    "number": 11,
                    "state": "open",
                    "title": "PR mentioning marker",
                    "body": ruleset_drift_issue.ISSUE_MARKER,
                    "pull_request": {
                        "url": "https://api.github.com/repos/Ordinality-Labs/ordinality/pulls/11"
                    },
                },
            ]

        def fake_request(
            method: str, url: str, *, token: str, payload=None, timeout: int = 30
        ):
            calls.append((method, url, payload))
            return {"number": 88}

        finding = (
            "required_status_checks: missing check 'check (macos apple silicon)' "
            "(expected integration_id=15368)"
        )
        outcome = ruleset_drift_issue.reconcile_drift_issue(
            _make_ruleset_audit_result([finding]),
            api_url="https://api.github.com",
            repo=ruleset_sync.DEFAULT_REPO,
            token="test-tok",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/52652047086",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "created")
        self.assertEqual(outcome.issue_numbers, (88,))
        self.assertEqual(outcome.finding_count, 1)
        self.assertEqual(len(calls), 1)
        method, url, payload = calls[0]
        self.assertEqual(method, "POST")
        self.assertTrue(url.endswith("/repos/Ordinality-Labs/ordinality/issues"))
        assert payload is not None
        self.assertIn("29454572", payload["title"])
        self.assertIn(ruleset_drift_issue.ISSUE_MARKER, payload["body"])
        self.assertIn(finding, payload["body"])
        self.assertIn("actions/runs/52652047086", payload["body"])
        self.assertIn("ruleset-sync.yml", payload["body"])
        self.assertIn("python3 scripts/automation/ruleset_sync.py --apply", payload["body"])

    def test_ruleset_drift_issue_updates_existing_in_place_without_duplicates(
        self,
    ) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str, max_pages: int = 50):
            return [
                {
                    "number": 55,
                    "state": "open",
                    "title": "Ruleset 29454572 drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{ruleset_drift_issue.ISSUE_MARKER}\nlater duplicate",
                },
                {
                    "number": 21,
                    "state": "open",
                    "title": "Ruleset 29454572 drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{ruleset_drift_issue.ISSUE_MARKER}\ncanonical tracker",
                },
            ]

        def fake_request(
            method: str, url: str, *, token: str, payload=None, timeout: int = 30
        ):
            calls.append((method, url, payload))
            return {"number": 21}

        outcome = ruleset_drift_issue.reconcile_drift_issue(
            _make_ruleset_audit_result(["enforcement: expected 'active', got 'evaluate'"]),
            api_url="https://api.github.com",
            repo=ruleset_sync.DEFAULT_REPO,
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
        self.assertIn("enforcement: expected 'active', got 'evaluate'", payload["body"])

    def test_ruleset_drift_issue_closes_open_tracker_on_zero_drift(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str, max_pages: int = 50):
            return [
                {
                    "number": 21,
                    "state": "open",
                    "title": "Ruleset 29454572 drift detected (Ordinality-Labs/ordinality)",
                    "body": f"{ruleset_drift_issue.ISSUE_MARKER}\nprevious findings",
                }
            ]

        def fake_request(
            method: str, url: str, *, token: str, payload=None, timeout: int = 30
        ):
            calls.append((method, url, payload))
            return {}

        outcome = ruleset_drift_issue.reconcile_drift_issue(
            _make_ruleset_audit_result([]),
            api_url="https://api.github.com",
            repo=ruleset_sync.DEFAULT_REPO,
            token="test-tok",
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/52652099999",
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
        assert calls[0][2] is not None
        self.assertIn("**0** findings", calls[0][2]["body"])
        self.assertIn("actions/runs/52652099999", calls[0][2]["body"])
        self.assertEqual(calls[1][2], {"state": "closed", "state_reason": "completed"})

    def test_ruleset_drift_issue_noop_when_zero_drift_and_no_tracker_open(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_list(url: str, *, token: str, max_pages: int = 50):
            return [{"number": 5, "state": "open", "title": "Other", "body": "no marker"}]

        def fake_request(
            method: str, url: str, *, token: str, payload=None, timeout: int = 30
        ):
            calls.append((method, url, payload))
            return {}

        outcome = ruleset_drift_issue.reconcile_drift_issue(
            _make_ruleset_audit_result([]),
            api_url="https://api.github.com",
            repo=ruleset_sync.DEFAULT_REPO,
            token="test-tok",
            list_open_issues_fn=fake_list,
            request_fn=fake_request,
        )

        self.assertEqual(outcome.action, "noop")
        self.assertEqual(outcome.issue_numbers, ())
        self.assertEqual(calls, [])

    def test_ruleset_drift_issue_cli_allow_missing_and_step_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_path = Path(tmp) / "missing.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = ruleset_drift_issue.main(
                    ["--audit-json", str(missing_path), "--allow-missing"]
                )
            self.assertEqual(rc, 0)
            self.assertIn("skipping ruleset drift tracking issue", stdout_buf.getvalue())
            self.assertEqual(stderr_buf.getvalue(), "")

            audit_json = Path(tmp) / "audit-result.json"
            step_summary = Path(tmp) / "summary.md"
            audit_json.write_text(
                json.dumps(
                    _make_ruleset_audit_result(
                        ["required_status_checks: missing check 'check (macos apple silicon)'"]
                    )
                ),
                encoding="utf-8",
            )
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
                mock.patch.object(
                    ruleset_drift_issue, "github_api_get_paginated", return_value=[]
                ),
                mock.patch.object(
                    ruleset_drift_issue,
                    "github_api_request",
                    return_value={"number": 91},
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = ruleset_drift_issue.main(
                    [
                        "--audit-json",
                        str(audit_json),
                        "--step-summary",
                        str(step_summary),
                    ]
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertIn("action=created", stdout_buf.getvalue())
            self.assertIn("#91", step_summary.read_text(encoding="utf-8"))
