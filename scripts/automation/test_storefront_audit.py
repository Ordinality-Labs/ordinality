"""Unit tests for scripts/automation/storefront_audit.py and storefront contracts."""

from __future__ import annotations

import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_workflow_runs
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
except ModuleNotFoundError:
    import storefront_audit
    import storefront_workflow_runs
    import test_workflow_concurrency as wf_concurrency
    import test_workflow_permissions as wf_permissions

ROOT = Path(__file__).resolve().parents[2]
STOREFRONT_WORKFLOW = ROOT / ".github" / "workflows" / "storefront-drift.yml"
REPRO_WORKFLOW = ROOT / ".github" / "workflows" / "repro.yml"
CODE_OF_CONDUCT = ROOT / "CODE_OF_CONDUCT.md"


def make_clean_repo_data() -> dict:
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


def make_clean_profile_data() -> dict:
    return {
        "health_percentage": 100,
        "files": {
            "code_of_conduct": {
                "key": "contributor_covenant",
                "name": "Contributor Covenant",
            }
        },
    }


def make_clean_workflow_runs() -> dict[str, list[dict]]:
    return {
        "check.yml": [{"id": 101, "status": "completed", "conclusion": "success"}],
        "codeql.yml": [{"id": 102, "status": "completed", "conclusion": "success"}],
        "repro.yml": [{"id": 103, "status": "completed", "conclusion": "success"}],
    }


class StorefrontAuditLogicTests(unittest.TestCase):
    def test_clean_storefront_has_zero_drift(self) -> None:
        repo_data = make_clean_repo_data()
        profile_data = make_clean_profile_data()
        workflow_runs = make_clean_workflow_runs()
        branches = [
            {"name": "main", "protected": True},
            {"name": "stitch/pr-assets", "protected": False},
        ]

        drift: list[str] = []
        drift.extend(
            storefront_audit.find_repo_settings_drift(
                repo_data,
                homepage_checker=lambda url: (True, "HTTP 200"),
                walkthrough_checker=lambda url: (True, "HTTP 200"),
            )
        )
        drift.extend(storefront_audit.find_community_health_drift(profile_data))
        drift.extend(storefront_audit.find_workflow_badge_drift(workflow_runs))
        drift.extend(storefront_audit.find_branch_count_drift(branches, max_branches=50))
        drift.extend(
            storefront_audit.find_bot_pr_backlog_drift([], max_open_bot_prs=25)
        )
        self.assertEqual(drift, [])

    def test_bot_pr_backlog_drift_counts_only_configured_bot_author(self) -> None:
        open_prs = [
            {"number": 1, "user": {"login": "google-labs-stitch[bot]"}},
            {"number": 2, "user": {"login": "Google-Labs-Stitch[bot]"}},
            {"number": 3, "user": {"login": "human-contributor"}},
            {"number": 4, "user": {"login": "dependabot[bot]"}},
        ]
        self.assertEqual(storefront_audit.count_open_bot_prs(open_prs), 2)
        self.assertEqual(
            storefront_audit.find_bot_pr_backlog_drift(open_prs, max_open_bot_prs=2),
            [],
        )
        drift = storefront_audit.find_bot_pr_backlog_drift(open_prs, max_open_bot_prs=1)
        self.assertEqual(len(drift), 1)
        self.assertIn("2 open google-labs-stitch[bot] pull requests exceeds threshold of 1", drift[0])

    def test_topic_drift_detects_empty_missing_and_dishonest_topics(self) -> None:
        self.assertTrue(storefront_audit.find_topic_drift([]))
        missing = storefront_audit.find_topic_drift(["rust", "local-first"])
        self.assertEqual(len(missing), 1)
        self.assertIn("missing curated", missing[0])

        dishonest = storefront_audit.find_topic_drift(
            list(storefront_audit.EXPECTED_CURATED_TOPICS) + ["fips-140", "cnsa-2"]
        )
        self.assertEqual(len(dishonest), 2)
        self.assertTrue(all("preview-honesty violation" in item for item in dishonest))

    def test_description_drift_enforces_agent_first_and_preview_honesty(self) -> None:
        self.assertTrue(storefront_audit.find_description_drift(""))
        crypto_only = storefront_audit.find_description_drift(
            "Ordinality: local-first, post-quantum signed version control with Git colocation"
        )
        self.assertEqual(len(crypto_only), 1)
        self.assertIn("agent-first", crypto_only[0])

        dishonest = storefront_audit.find_description_drift(
            "Parallel coding agents on Git with FIPS 140-3 validated CNSA 2.0 compliance and frozen file formats."
        )
        self.assertGreaterEqual(len(dishonest), 3)

        factual_std = storefront_audit.find_description_drift(
            "Local-first version control beside Git for parallel coding agents using ML-DSA (FIPS 204)."
        )
        self.assertEqual(factual_std, [])

    def test_homepage_reachability_and_flags(self) -> None:
        repo_data = make_clean_repo_data()
        repo_data["homepage"] = "https://ordinality-projectview.vercel.app"
        repo_data["has_discussions"] = False
        repo_data["delete_branch_on_merge"] = None

        drift = storefront_audit.find_repo_settings_drift(
            repo_data,
            homepage_checker=lambda url: (False, "HTTP 404"),
            walkthrough_checker=lambda url: (True, "HTTP 200"),
        )
        joined = "\n".join(drift)
        self.assertIn("expected 'https://ordinality.dev/'", joined)
        self.assertIn("HTTP 404", joined)
        self.assertIn("has_discussions", joined)
        self.assertIn("delete_branch_on_merge", joined)

        ok_repo = make_clean_repo_data()
        ok_repo["homepage"] = "https://ordinality.dev"
        self.assertEqual(
            storefront_audit.find_repo_settings_drift(
                ok_repo,
                homepage_checker=lambda url: (True, "HTTP 200"),
                walkthrough_checker=lambda url: (True, "HTTP 200"),
            ),
            [],
        )

    def test_has_pages_and_walkthrough_url_drift(self) -> None:
        self.assertIsNone(storefront_audit.extract_readme_walkthrough_url())
        self.assertTrue(storefront_audit.has_offline_walkthrough_fallback())
        # Offline README fallback still probes DEFAULT_WALKTHROUGH_URL until Pages is enabled.
        self.assertEqual(storefront_audit.DEFAULT_WALKTHROUGH_URL, "https://ordinality-labs.github.io/ordinality/")

        probed_urls: list[str] = []

        def failing_walkthrough(url: str) -> tuple[bool, str]:
            probed_urls.append(url)
            return False, "HTTP 404"

        repo_data = make_clean_repo_data()
        repo_data["has_pages"] = False
        drift = storefront_audit.find_repo_settings_drift(
            repo_data,
            homepage_checker=lambda url: (True, "HTTP 200"),
            walkthrough_checker=failing_walkthrough,
        )
        self.assertEqual(probed_urls, ["https://ordinality-labs.github.io/ordinality/"])
        joined = "\n".join(drift)
        self.assertIn("has_pages: expected True, got False", joined)
        self.assertIn(
            "walkthrough_url: 'https://ordinality-labs.github.io/ordinality/' is unreachable (HTTP 404)",
            joined,
        )

        missing_pages_repo = make_clean_repo_data()
        missing_pages_repo.pop("has_pages")
        missing_drift = storefront_audit.find_repo_settings_drift(
            missing_pages_repo,
            homepage_checker=lambda url: (True, "HTTP 200"),
            walkthrough_checker=lambda url: (True, "HTTP 200"),
        )
        self.assertEqual(missing_drift, ["has_pages: expected True, got None"])

        with tempfile.TemporaryDirectory() as tmp:
            empty_readme = Path(tmp) / "README.md"
            empty_readme.write_text("# Ordinality\nNo walkthrough link here.\n", encoding="utf-8")
            self.assertIsNone(storefront_audit.extract_readme_walkthrough_url(empty_readme))
            readme_drift = storefront_audit.find_repo_settings_drift(
                make_clean_repo_data(),
                homepage_checker=lambda url: (True, "HTTP 200"),
                readme_path=empty_readme,
            )
            self.assertEqual(
                readme_drift,
                ["walkthrough_url: hosted walkthrough URL not found in README.md"],
            )

    def test_check_walkthrough_url_requires_http_200_and_handles_failures(self) -> None:
        class DummyResponse:
            def __init__(self, status: int) -> None:
                self.status = status

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        calls: list[str] = []

        def fake_head_405_get_200(req, timeout=15):
            calls.append(req.get_method())
            if req.get_method() == "HEAD":
                raise urllib.error.HTTPError(
                    req.full_url, 405, "Method Not Allowed", {}, None
                )
            return DummyResponse(200)

        with mock.patch("urllib.request.urlopen", side_effect=fake_head_405_get_200):
            ok, detail = storefront_audit.check_walkthrough_url(
                "https://ordinality-labs.github.io/ordinality/"
            )
        self.assertTrue(ok)
        self.assertEqual(detail, "HTTP 200")
        self.assertEqual(calls, ["HEAD", "GET"])

        with mock.patch("urllib.request.urlopen", return_value=DummyResponse(204)):
            ok_204, detail_204 = storefront_audit.check_walkthrough_url(
                "https://ordinality-labs.github.io/ordinality/"
            )
        self.assertFalse(ok_204)
        self.assertEqual(detail_204, "HTTP 204")

        def fake_404(req, timeout=15):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

        with mock.patch("urllib.request.urlopen", side_effect=fake_404):
            ok_404, detail_404 = storefront_audit.check_walkthrough_url(
                "https://ordinality-labs.github.io/ordinality/"
            )
        self.assertFalse(ok_404)
        self.assertEqual(detail_404, "HTTP 404")

        def fake_net_err(req, timeout=15):
            raise urllib.error.URLError("connection refused")

        with mock.patch("urllib.request.urlopen", side_effect=fake_net_err):
            ok_err, detail_err = storefront_audit.check_walkthrough_url(
                "https://ordinality-labs.github.io/ordinality/"
            )
        self.assertFalse(ok_err)
        self.assertIn("network error", detail_err)

        bad_ok, bad_detail = storefront_audit.check_walkthrough_url("ftp://example.org")
        self.assertFalse(bad_ok)
        self.assertIn("invalid walkthrough URL", bad_detail)

    def test_check_homepage_url_head_fallback_to_get(self) -> None:
        class DummyResponse:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        calls: list[str] = []

        def fake_urlopen(req, timeout=15):
            calls.append(req.get_method())
            if req.get_method() == "HEAD":
                raise urllib.error.HTTPError(
                    req.full_url, 405, "Method Not Allowed", {}, None
                )
            return DummyResponse()

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            ok, detail = storefront_audit.check_homepage_url("https://example.org")
        self.assertTrue(ok)
        self.assertEqual(detail, "HTTP 200")
        self.assertEqual(calls, ["HEAD", "GET"])

        bad_ok, bad_detail = storefront_audit.check_homepage_url("ftp://example.org")
        self.assertFalse(bad_ok)
        self.assertIn("invalid homepage URL", bad_detail)

    def test_community_health_and_workflow_badge_drift(self) -> None:
        profile_drift = storefront_audit.find_community_health_drift(
            {"health_percentage": 75, "files": {"code_of_conduct": None}}
        )
        self.assertEqual(len(profile_drift), 2)

        missing_template_drift = storefront_audit.find_community_health_drift(
            {
                "health_percentage": 87,
                "files": {
                    "code_of_conduct": {"key": "other", "name": "Other"},
                    "issue_template": None,
                },
            }
        )
        self.assertEqual(len(missing_template_drift), 2)
        self.assertTrue(
            any("issue_template is null" in item for item in missing_template_drift),
            missing_template_drift,
        )

        complete_profile_drift = storefront_audit.find_community_health_drift(
            {
                "health_percentage": 100,
                "files": {
                    "code_of_conduct": {"key": "other", "name": "Other"},
                    "issue_template": {
                        "html_url": "https://github.com/Ordinality-Labs/ordinality/blob/main/.github/ISSUE_TEMPLATE/documentation.md"
                    },
                },
            }
        )
        self.assertEqual(complete_profile_drift, [])

        runs = make_clean_workflow_runs()
        runs["repro.yml"] = [
            {"id": 51397033708, "status": "completed", "conclusion": "cancelled"}
        ]
        runs["codeql.yml"] = []
        wf_drift = storefront_audit.find_workflow_badge_drift(runs)
        self.assertEqual(len(wf_drift), 2)
        self.assertIn("51397033708", wf_drift[1])
        self.assertIn("cancelled", wf_drift[1])

    def test_cli_fetches_main_run_history_to_recognize_superseded_runs(self) -> None:
        requested: list[str] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            requested.append(url)
            if url.endswith("/repos/Ordinality-Labs/ordinality"):
                return make_clean_repo_data(), {}
            if url.endswith("/community/profile"):
                return make_clean_profile_data(), {}
            if "/actions/workflows/" in url:
                return {
                    "workflow_runs": [
                        {
                            "id": 3,
                            "status": "in_progress",
                            "conclusion": None,
                            "created_at": "2026-12-29T03:30:00Z",
                        },
                        {
                            "id": 2,
                            "status": "completed",
                            "conclusion": "cancelled",
                            "created_at": "2026-12-29T03:20:00Z",
                        },
                    ]
                }, {}
            raise AssertionError(f"unexpected URL: {url}")

        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(
                storefront_audit,
                "github_api_get_paginated",
                side_effect=lambda url, *, token, max_pages=50: [],
            ),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_walkthrough_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_domain_mx_records", return_value=(True, "3 MX record(s)")),
            mock.patch.object(storefront_audit.site_audit, "find_site_drift", return_value=[]),
            mock.patch.object(
                storefront_audit.production_site_env,
                "find_production_site_env_drift",
                return_value=[],
            ),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            rc = storefront_audit.main([])

        self.assertEqual(rc, 0)
        runs_urls = [url for url in requested if "/actions/workflows/" in url]
        self.assertEqual(len(runs_urls), len(storefront_audit.REQUIRED_MAIN_WORKFLOWS))
        self.assertGreater(storefront_workflow_runs.WORKFLOW_RUN_HISTORY, 1)
        for url in runs_urls:
            self.assertIn("?branch=main&", url)
            self.assertNotIn("status=completed", url)
            self.assertIn("direction=desc", url)
            self.assertIn(f"per_page={storefront_workflow_runs.WORKFLOW_RUN_HISTORY}", url)

    def test_branch_classification_preserves_all_mandatory_exclusions(self) -> None:
        branches = [
            {"name": "main", "protected": True},
            {"name": "release-protected", "protected": True},
            {"name": "stitch/pr-assets", "protected": False},
            {"name": "gh-pages", "protected": False},
            {"name": "entire/checkpoints/v1", "protected": False},
            {"name": "stitch/open-pr-branch", "protected": False},
            {"name": "stitch/merged-pr-branch", "protected": False},
            {"name": "m4-task-closed-pr", "protected": False},
            {"name": "stitch/unmerged-stale", "protected": False},
            {"name": "feature/wip-unmerged", "protected": False},
        ]

        result = storefront_audit.classify_remote_branches(
            branches,
            open_pr_refs={"stitch/open-pr-branch", "main"},
            merged_pr_refs={"stitch/merged-pr-branch", "stitch/open-pr-branch"},
            closed_pr_refs={"m4-task-closed-pr", "feature/wip-unmerged"},
        )

        excluded_set = set(result.excluded)
        candidate_names = {name for name, _ in result.candidates}
        manual_names = {name for name, _ in result.manual_review}

        self.assertEqual(
            excluded_set,
            {
                "main",
                "release-protected",
                "stitch/pr-assets",
                "gh-pages",
                "entire/checkpoints/v1",
                "stitch/open-pr-branch",
            },
        )
        self.assertEqual(
            set(result.candidates),
            {
                ("stitch/merged-pr-branch", "merged-pr"),
                ("m4-task-closed-pr", "closed-pr-stale-prefix"),
            },
        )
        self.assertEqual(
            set(result.manual_review),
            {
                ("stitch/unmerged-stale", "unmerged-stale-prefix-needs-review"),
                ("feature/wip-unmerged", "unmerged-other-needs-review"),
            },
        )
        self.assertEqual(excluded_set & candidate_names, set())
        self.assertEqual(excluded_set & manual_names, set())

        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp) / "branch-report"
            summary_path = storefront_audit.write_branch_report(
                report_dir,
                repo="Ordinality-Labs/ordinality",
                total_branches=len(branches),
                max_branches=5,
                result=result,
            )
            self.assertTrue(summary_path.is_file())
            self.assertIn("stitch/pr-assets", (report_dir / "excluded.txt").read_text(encoding="utf-8"))
            self.assertIn(
                "stitch/merged-pr-branch\tmerged-pr",
                (report_dir / "candidates.txt").read_text(encoding="utf-8"),
            )
            self.assertIn(
                "No remote branches were deleted",
                summary_path.read_text(encoding="utf-8"),
            )

    def test_cli_main_passing_and_failing_with_dry_run_report(self) -> None:
        clean_repo = make_clean_repo_data()
        clean_profile = make_clean_profile_data()

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            if url.endswith("/repos/Ordinality-Labs/ordinality"):
                return clean_repo, {}
            if url.endswith("/community/profile"):
                return clean_profile, {}
            if "/actions/workflows/" in url:
                return {"workflow_runs": [{"id": 7, "conclusion": "success"}]}, {}
            raise AssertionError(f"unexpected URL: {url}")

        def fake_paginated(url: str, *, token: str | None, max_pages: int = 50):
            if "/branches?" in url:
                return [{"name": "main", "protected": True}]
            return []

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(
                storefront_audit, "github_api_get_paginated", side_effect=fake_paginated
            ),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_walkthrough_url", return_value=(True, "HTTP 200")),
            mock.patch.object(storefront_audit, "check_domain_mx_records", return_value=(True, "3 MX record(s)")),
            mock.patch.object(storefront_audit.site_audit, "find_site_drift", return_value=[]),
            mock.patch.object(
                storefront_audit.production_site_env,
                "find_production_site_env_drift",
                return_value=[],
            ),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = storefront_audit.main(["--max-branches", "5"])
        self.assertEqual(rc, 0)
        self.assertIn("0 drift findings", stdout_buf.getvalue())
        self.assertEqual(stderr_buf.getvalue(), "")

        # Now test failing case with branch count > max_branches and report generation.
        def fake_paginated_many(url: str, *, token: str | None, max_pages: int = 50):
            if "/branches?" in url:
                return [
                    {"name": "main", "protected": True},
                    {"name": "stitch/old-1", "protected": False},
                    {"name": "stitch/old-2", "protected": False},
                ]
            if "state=open" in url:
                return []
            if "state=closed" in url:
                return [
                    {"head": {"ref": "stitch/old-1"}, "merged_at": "2026-12-01T00:00:00Z"},
                    {"head": {"ref": "stitch/old-2"}, "merged_at": None},
                ]
            return []

        with tempfile.TemporaryDirectory() as tmp:
            report_dir = Path(tmp) / "report"
            step_summary = Path(tmp) / "summary.md"
            json_report = Path(tmp) / "audit-result.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False),
                mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
                mock.patch.object(
                    storefront_audit,
                    "github_api_get_paginated",
                    side_effect=fake_paginated_many,
                ),
                mock.patch.object(storefront_audit, "check_homepage_url", return_value=(True, "HTTP 200")),
                mock.patch.object(storefront_audit, "check_walkthrough_url", return_value=(True, "HTTP 200")),
                mock.patch.object(storefront_audit, "check_domain_mx_records", return_value=(True, "3 MX record(s)")),
                mock.patch.object(storefront_audit.site_audit, "find_site_drift", return_value=[]),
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
                        "--max-branches",
                        "2",
                        "--branch-report-dir",
                        str(report_dir),
                        "--step-summary",
                        str(step_summary),
                        "--json-report",
                        str(json_report),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("3 remote branches exceeds threshold of 2", stderr_buf.getvalue())
            self.assertTrue((report_dir / "summary.md").is_file())
            self.assertTrue(step_summary.is_file())
            self.assertIn("Storefront Drift Audit", step_summary.read_text(encoding="utf-8"))
            self.assertTrue(json_report.is_file())
            parsed = json.loads(json_report.read_text(encoding="utf-8"))
            self.assertFalse(parsed["passed"])
            self.assertEqual(parsed["branch_count"], 3)
            self.assertTrue(any("3 remote branches" in item for item in parsed["drift"]))

    def test_contact_email_mx_extraction_and_drift_detection(self) -> None:
        extracted = storefront_audit.extract_contact_email_domains()
        self.assertEqual(list(extracted.keys()), ["ordinality.dev"])
        self.assertEqual(
            extracted["ordinality.dev"],
            ("SUPPORT.md", "deploy/appliance/README.md", "LICENSE-COMMERCIAL"),
        )

        self.assertEqual(
            storefront_audit.find_contact_email_mx_drift(
                mx_checker=lambda domain: (True, "3 MX record(s)")
            ),
            [],
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_support = root / "SUPPORT.md"
            bad_support.write_text(
                "Contact `enterprise@ordinality-labs.org`.\n"
                "```sh\n--subject alice@example.com\n```\n",
                encoding="utf-8",
            )
            bad_license = root / "LICENSE-COMMERCIAL"
            bad_license.write_text(
                "Issued by Ordinality Labs (`enterprise@ordinality.dev`).\n",
                encoding="utf-8",
            )
            probed: list[str] = []

            def fake_mx(domain: str) -> tuple[bool, str]:
                probed.append(domain)
                if domain == "ordinality.dev":
                    return True, "3 MX record(s)"
                return False, "DNS NXDOMAIN (no MX records)"

            drift = storefront_audit.find_contact_email_mx_drift(
                doc_paths=(bad_support, bad_license),
                mx_checker=fake_mx,
            )
            self.assertEqual(probed, ["ordinality-labs.org", "ordinality.dev"])
            self.assertEqual(len(drift), 1, drift)
            self.assertIn("contact_email_mx(ordinality-labs.org)", drift[0])
            self.assertIn("NXDOMAIN", drift[0])
            self.assertIn("SUPPORT.md", drift[0])

    def test_check_domain_mx_records_parses_doh_responses(self) -> None:
        class DummyResponse:
            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        active_payload = {
            "Status": 0,
            "Answer": [
                {"name": "ordinality.dev.", "type": 15, "data": "82 route1.mx.cloudflare.net."},
                {"name": "ordinality.dev.", "type": 15, "data": "44 route3.mx.cloudflare.net."},
            ],
        }
        with mock.patch("urllib.request.urlopen", return_value=DummyResponse(active_payload)):
            ok, detail = storefront_audit.check_domain_mx_records("ordinality.dev")
        self.assertTrue(ok)
        self.assertIn("2 MX record(s)", detail)

        nxdomain_payload = {"Status": 3}
        with mock.patch("urllib.request.urlopen", return_value=DummyResponse(nxdomain_payload)):
            ok_nx, detail_nx = storefront_audit.check_domain_mx_records("ordinality-labs.org")
        self.assertFalse(ok_nx)
        self.assertIn("NXDOMAIN", detail_nx)

        null_mx_payload = {"Status": 0, "Answer": [{"name": "example.com.", "type": 15, "data": "0 ."}]}
        with mock.patch("urllib.request.urlopen", return_value=DummyResponse(null_mx_payload)):
            ok_null, detail_null = storefront_audit.check_domain_mx_records("example.com")
        self.assertFalse(ok_null)
        self.assertIn("no active MX records", detail_null)

        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("dns timeout")):
            ok_err, detail_err = storefront_audit.check_domain_mx_records("ordinality.dev")
        self.assertFalse(ok_err)
        self.assertIn("network error", detail_err)


class StorefrontRepositoryContractTests(unittest.TestCase):
    def test_storefront_audit_script_is_strictly_read_only(self) -> None:
        source = (AUTOMATION_DIR / "storefront_audit.py").read_text(encoding="utf-8")
        for forbidden_method in ('method="DELETE"', 'method="PATCH"', 'method="PUT"', 'method="POST"'):
            self.assertNotIn(forbidden_method, source)

    def test_storefront_drift_workflow_is_read_only_and_scheduled(self) -> None:
        self.assertTrue(STOREFRONT_WORKFLOW.is_file())
        text = STOREFRONT_WORKFLOW.read_text(encoding="utf-8")
        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertIn("contents: read", text)
        for contact_doc in ("SUPPORT.md", "deploy/appliance/README.md", "LICENSE-COMMERCIAL"):
            self.assertIn(
                f"'{contact_doc}'",
                text,
                f"storefront-drift.yml push.paths must include {contact_doc}",
            )
        self.assertIn("--max-open-bot-prs", text)
        self.assertIn("--json-report", text)
        self.assertIn("storefront_drift_issue.py", text)
        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("storefront-drift.yml", text),
            [],
        )
        self.assertIsNone(
            wf_permissions.extract_job_permissions(text, "storefront-drift"),
            "storefront-drift audit job must remain strictly read-only",
        )
        self.assertEqual(
            wf_permissions.extract_job_permissions(text, "drift-alert"),
            {"contents: read", "issues: write"},
            "drift-alert job must scope write permissions strictly to issues: write",
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("storefront-drift.yml", text),
            [],
        )
        audit_block, alert_block = text.split("  drift-alert:\n", 1)
        self.assertIn("fetch-depth: 0", audit_block)
        self.assertIn("filter: blob:none", audit_block)
        self.assertIn("fetch-depth: 1", alert_block)
        self.assertNotIn("fetch-depth: 0", alert_block)

    def test_issue_templates_preserve_yaml_forms_and_include_markdown_template(self) -> None:
        template_dir = ROOT / ".github" / "ISSUE_TEMPLATE"
        self.assertTrue((template_dir / "config.yml").is_file())
        self.assertTrue((template_dir / "bug_report.yml").is_file())
        self.assertTrue((template_dir / "feature_request.yml").is_file())

        root_md_template = ROOT / ".github" / "ISSUE_TEMPLATE.md"
        self.assertTrue(root_md_template.is_file(), ".github/ISSUE_TEMPLATE.md is required for /community/profile")
        root_md_text = root_md_template.read_text(encoding="utf-8")
        self.assertIn("Ordinality-Labs/ordinality/security/advisories/new", root_md_text)
        self.assertIn("Ordinality-Labs/ordinality/issues/new/choose", root_md_text)
        self.assertNotIn("Ordinality-Labs/ordinality/discussions", root_md_text)
        self.assertNotIn("ordinality-labs.github.io/ordinality", storefront_audit.DEFAULT_README_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("Ordinality-Labs/ordinality/discussions", storefront_audit.DEFAULT_CONTACT_DOC_PATHS[0].read_text(encoding="utf-8"))

        md_templates = sorted(template_dir.glob("*.md"))
        self.assertTrue(
            md_templates,
            "At least one Markdown issue template is required in .github/ISSUE_TEMPLATE/ for GitHub community/profile parity",
        )
        for md_path in md_templates:
            text = md_path.read_text(encoding="utf-8")
            self.assertTrue(
                text.startswith("---\n"),
                f"{md_path.name} must start with YAML frontmatter",
            )
            self.assertRegex(text, r"(?m)^name:\s+\S+")
            self.assertRegex(text, r"(?m)^about:\s+\S+")

    def test_repro_workflow_disables_cancel_in_progress_for_main_push_and_dispatch(self) -> None:
        text = REPRO_WORKFLOW.read_text(encoding="utf-8")
        configs = [
            c for c in wf_concurrency.extract_concurrency_configs(text) if c.scope == "workflow"
        ]
        self.assertEqual(len(configs), 1)
        config = configs[0]
        for event_name, expected_a, expected_b in (
            ("push", "repro-5001", "repro-5002"),
            ("workflow_dispatch", "repro-5001", "repro-5002"),
        ):
            with self.subTest(event_name=event_name):
                ctx_a = {
                    "github.event_name": event_name,
                    "github.ref": "refs/heads/main",
                    "github.run_id": "5001",
                }
                ctx_b = {
                    "github.event_name": event_name,
                    "github.ref": "refs/heads/main",
                    "github.run_id": "5002",
                }
                self.assertFalse(wf_concurrency.eval_cancel_in_progress(config.cancel_in_progress, ctx_a))
                self.assertFalse(wf_concurrency.eval_cancel_in_progress(config.cancel_in_progress, ctx_b))
                self.assertEqual(wf_concurrency.eval_group(config.group, ctx_a), expected_a)
                self.assertEqual(wf_concurrency.eval_group(config.group, ctx_b), expected_b)


if __name__ == "__main__":
    unittest.main()
