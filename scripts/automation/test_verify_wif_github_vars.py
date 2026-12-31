"""Unit tests for scripts/automation/verify_wif_github_vars.py."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from scripts.automation import verify_wif_github_vars as mod

VALID_VARS = {
    "GCP_WIF_PROVIDER": (
        "projects/123456789012/locations/global/"
        "workloadIdentityPools/github-actions/providers/ordinality"
    ),
    "GCP_WIF_SERVICE_ACCOUNT": "spannercg-reader@ordinality-spannercg.iam.gserviceaccount.com",
    "GCP_WIF_INDEX_SERVICE_ACCOUNT": (
        "spannercg-index-writer@ordinality-spannercg.iam.gserviceaccount.com"
    ),
    "STITCH_API_URL": "https://stitch.ordinality.dev/v1/snapshots",
}


class VerifyWifGithubVarsTest(unittest.TestCase):
    def test_evaluate_variables_all_valid(self) -> None:
        results = mod.evaluate_variables(VALID_VARS)
        self.assertEqual(len(results), 4)
        for item in results:
            self.assertTrue(item.present, item)
            self.assertTrue(item.valid, item)
            self.assertIsNone(item.reason, item)

    def test_evaluate_variables_detects_missing_vars(self) -> None:
        partial = {
            "GCP_WIF_PROVIDER": VALID_VARS["GCP_WIF_PROVIDER"],
            "GCP_WIF_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
        }
        results = {r.name: r for r in mod.evaluate_variables(partial)}
        self.assertTrue(results["GCP_WIF_PROVIDER"].valid)
        self.assertTrue(results["GCP_WIF_SERVICE_ACCOUNT"].valid)
        self.assertFalse(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].present)
        self.assertFalse(results["STITCH_API_URL"].present)

    def test_evaluate_variables_enforces_read_write_sa_separation(self) -> None:
        same_sa = {
            **VALID_VARS,
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": VALID_VARS["GCP_WIF_SERVICE_ACCOUNT"],
        }
        results = {r.name: r for r in mod.evaluate_variables(same_sa)}
        self.assertTrue(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].present)
        self.assertFalse(results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].valid)
        self.assertIn("distinct", results["GCP_WIF_INDEX_SERVICE_ACCOUNT"].reason or "")

    def test_evaluate_variables_rejects_malformed_and_placeholder_values(self) -> None:
        bad = {
            "GCP_WIF_PROVIDER": "not-a-wif-provider",
            "GCP_WIF_SERVICE_ACCOUNT": "reader@example.com",
            "GCP_WIF_INDEX_SERVICE_ACCOUNT": "writer@example.com",
            "STITCH_API_URL": "https://stitch.example/v1/snapshots",
        }
        results = {r.name: r for r in mod.evaluate_variables(bad)}
        for name in mod.REQUIRED_VARIABLES:
            self.assertTrue(results[name].present)
            self.assertFalse(results[name].valid, f"{name} should fail validation")

        http_url = {**VALID_VARS, "STITCH_API_URL": "http://stitch.ordinality.dev/v1/snapshots"}
        http_results = {r.name: r for r in mod.evaluate_variables(http_url)}
        self.assertFalse(http_results["STITCH_API_URL"].valid)

    def test_fetch_repo_actions_variables_handles_pagination(self) -> None:
        page1 = (
            {
                "total_count": 2,
                "variables": [
                    {"name": "GCP_WIF_PROVIDER", "value": VALID_VARS["GCP_WIF_PROVIDER"]},
                ],
            },
            {"link": '<https://api.github.com/repos/Ordinality-Labs/ordinality/actions/variables?page=2>; rel="next"'},
        )
        page2 = (
            {
                "total_count": 2,
                "variables": [
                    {"name": "STITCH_API_URL", "value": VALID_VARS["STITCH_API_URL"]},
                ],
            },
            {},
        )
        with mock.patch.object(mod, "github_api_get_json", side_effect=[page1, page2]) as get_mock:
            fetched = mod.fetch_repo_actions_variables(
                "Ordinality-Labs/ordinality",
                token="fake-token",
            )
        self.assertEqual(get_mock.call_count, 2)
        self.assertEqual(fetched["GCP_WIF_PROVIDER"], VALID_VARS["GCP_WIF_PROVIDER"])
        self.assertEqual(fetched["STITCH_API_URL"], VALID_VARS["STITCH_API_URL"])

    def test_main_returns_zero_when_all_valid_and_supports_json(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", return_value="fake-token"),
            mock.patch.object(mod, "fetch_repo_actions_variables", return_value=VALID_VARS),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = mod.main(["--repo", "Ordinality-Labs/ordinality", "--json"])
        self.assertEqual(rc, 0, stderr.getvalue())
        parsed = json.loads(stdout.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(parsed["variables"]), 4)

    def test_main_returns_nonzero_when_missing_or_api_error(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", return_value="fake-token"),
            mock.patch.object(mod, "fetch_repo_actions_variables", return_value={}),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            rc = mod.main(["--repo", "Ordinality-Labs/ordinality"])
        self.assertEqual(rc, 1)
        self.assertIn("GCP_WIF_INDEX_SERVICE_ACCOUNT", stdout.getvalue())
        self.assertIn("infra/pulumi/README.md", stderr.getvalue())

        stdout2 = io.StringIO()
        stderr2 = io.StringIO()
        with (
            mock.patch.object(mod, "resolve_token", side_effect=mod.VerifyWifVarsError("no token")),
            redirect_stdout(stdout2),
            redirect_stderr(stderr2),
        ):
            rc2 = mod.main(["--repo", "Ordinality-Labs/ordinality"])
        self.assertEqual(rc2, 1)
        self.assertIn("no token", stderr2.getvalue())


if __name__ == "__main__":
    unittest.main()
