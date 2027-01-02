"""Unit tests for token-source tracking and scope diagnostics in storefront_audit.py."""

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
except ModuleNotFoundError:
    import storefront_audit  # type: ignore[no-redef]


def _clean_repo_data() -> dict:
    return {
        "default_branch": "main",
        "description": (
            "Local-first version control beside Git for parallel coding agents "
            "with signed operation history, offline proof receipts, and "
            "one-command rollback (early preview)."
        ),
        "homepage": storefront_audit.DEFAULT_HOMEPAGE_URL,
        "has_pages": True,
        "has_discussions": True,
        "delete_branch_on_merge": True,
        "topics": list(storefront_audit.EXPECTED_CURATED_TOPICS)
        + ["coding-agents", "ai-agents"],
    }


def _clean_profile_data() -> dict:
    return {
        "health_percentage": 100,
        "files": {
            "code_of_conduct": {
                "key": "contributor_covenant",
                "name": "Contributor Covenant",
            }
        },
    }


class StorefrontAuditTokenDiagnosticsTests(unittest.TestCase):
    def test_resolve_token_records_supplying_env_var_and_fallbacks(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "STOREFRONT_AUDIT_TOKEN": "audit-tok",
                "GH_TOKEN": "gh-tok",
                "GITHUB_TOKEN": "github-tok",
            },
            clear=True,
        ):
            token, source = storefront_audit.resolve_token_with_source()
            self.assertEqual((token, source), ("audit-tok", "STOREFRONT_AUDIT_TOKEN"))
            self.assertEqual(storefront_audit.LAST_TOKEN_SOURCE, "STOREFRONT_AUDIT_TOKEN")

            self.assertEqual(storefront_audit.resolve_token("GH_TOKEN"), "gh-tok")
            self.assertEqual(storefront_audit.LAST_TOKEN_SOURCE, "GH_TOKEN")

        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "github-tok"}, clear=True):
            token, source = storefront_audit.resolve_token_with_source()
            self.assertEqual((token, source), ("github-tok", "GITHUB_TOKEN"))
            self.assertEqual(storefront_audit.LAST_TOKEN_SOURCE, "GITHUB_TOKEN")

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("subprocess.check_output", return_value=b"cli-tok\n"),
        ):
            token, source = storefront_audit.resolve_token_with_source()
            self.assertEqual((token, source), ("cli-tok", "gh_cli"))

        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("subprocess.check_output", side_effect=OSError("no gh")),
        ):
            token, source = storefront_audit.resolve_token_with_source(allow_anonymous=True)
            self.assertEqual((token, source), (None, "anonymous"))

    def test_find_repo_settings_drift_separates_token_scope_from_false_setting(self) -> None:
        # delete_branch_on_merge is None under GITHUB_TOKEN -> token_scope_errors only.
        unreadable_repo = _clean_repo_data()
        unreadable_repo["delete_branch_on_merge"] = None
        scope_errors: list[str] = []
        drift = storefront_audit.find_repo_settings_drift(
            unreadable_repo,
            homepage_checker=lambda _: (True, "HTTP 200"),
            walkthrough_checker=lambda _: (True, "HTTP 200"),
            token_source="GITHUB_TOKEN",
            token_scope_errors=scope_errors,
        )
        self.assertEqual(drift, [])
        self.assertEqual(len(scope_errors), 1)
        self.assertIn("GITHUB_TOKEN", scope_errors[0])
        self.assertIn("STOREFRONT_AUDIT_TOKEN", scope_errors[0])
        self.assertIn("delete_branch_on_merge", scope_errors[0])

        # delete_branch_on_merge is None even under STOREFRONT_AUDIT_TOKEN -> hints scope grant.
        audit_scope_errors: list[str] = []
        storefront_audit.find_repo_settings_drift(
            unreadable_repo,
            homepage_checker=lambda _: (True, "HTTP 200"),
            walkthrough_checker=lambda _: (True, "HTTP 200"),
            token_source="STOREFRONT_AUDIT_TOKEN",
            token_scope_errors=audit_scope_errors,
        )
        self.assertEqual(len(audit_scope_errors), 1)
        self.assertIn("STOREFRONT_AUDIT_TOKEN cannot read delete_branch_on_merge", audit_scope_errors[0])

        # delete_branch_on_merge is False -> genuine configuration drift, zero token scope errors.
        disabled_repo = _clean_repo_data()
        disabled_repo["delete_branch_on_merge"] = False
        disabled_scope_errors: list[str] = []
        disabled_drift = storefront_audit.find_repo_settings_drift(
            disabled_repo,
            homepage_checker=lambda _: (True, "HTTP 200"),
            walkthrough_checker=lambda _: (True, "HTTP 200"),
            token_source="STOREFRONT_AUDIT_TOKEN",
            token_scope_errors=disabled_scope_errors,
        )
        self.assertEqual(disabled_scope_errors, [])
        self.assertEqual(disabled_drift, ["delete_branch_on_merge: expected True, got False"])

    def test_cli_separates_token_scope_errors_in_json_and_step_summary(self) -> None:
        repo_data = _clean_repo_data()
        repo_data["delete_branch_on_merge"] = None
        repo_data["has_pages"] = False

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            if url.endswith("/repos/Ordinality-Labs/ordinality"):
                return repo_data, {}
            if url.endswith("/community/profile"):
                return _clean_profile_data(), {}
            if "/actions/workflows/" in url:
                return {"workflow_runs": [{"id": 7, "conclusion": "success"}]}, {}
            raise AssertionError(f"unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "summary.md"
            json_path = Path(tmp) / "audit-result.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "fallback-tok"}, clear=True),
                mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
                mock.patch.object(
                    storefront_audit,
                    "github_api_get_paginated",
                    side_effect=lambda url, *, token, max_pages=50: [],
                ),
                mock.patch.object(
                    storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")
                ),
                mock.patch.object(
                    storefront_audit, "check_walkthrough_url", return_value=(True, "HTTP 200")
                ),
                mock.patch.object(
                    storefront_audit,
                    "check_domain_mx_records",
                    return_value=(True, "3 MX record(s)"),
                ),
                mock.patch.object(
                    storefront_audit.site_audit,
                    "find_site_drift",
                    return_value=[],
                ),
                mock.patch.object(
                    storefront_audit.production_site_env,
                    "find_production_site_env_drift",
                    return_value=[],
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = storefront_audit.main(
                    [
                        "--step-summary",
                        str(summary_path),
                        "--json-report",
                        str(json_path),
                    ]
                )

            self.assertEqual(rc, 1)
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["token_source"], "GITHUB_TOKEN")
            self.assertEqual(len(payload["token_scope_errors"]), 1)
            self.assertIn("STOREFRONT_AUDIT_TOKEN", payload["token_scope_errors"][0])
            self.assertEqual(payload["drift"], ["has_pages: expected True, got False"])

            summary_text = summary_path.read_text(encoding="utf-8")
            self.assertIn("Active token source: `GITHUB_TOKEN`", summary_text)
            self.assertIn("### Token Scope Errors (1)", summary_text)
            self.assertIn("### Configuration Drift (1 finding(s))", summary_text)
            self.assertIn("has_pages: expected True, got False", summary_text)

            stderr_text = stderr_buf.getvalue()
            self.assertIn("Active token source: GITHUB_TOKEN", stderr_text)
            self.assertIn("Storefront token-scope errors", stderr_text)
            self.assertIn("Storefront drift detected", stderr_text)


if __name__ == "__main__":
    unittest.main()
