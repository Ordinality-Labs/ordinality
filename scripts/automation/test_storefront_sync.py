"""Unit tests for scripts/automation/storefront_sync.py and storefront-sync.yml contracts."""

from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import check_pages_enabled
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_sync
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
except ModuleNotFoundError:
    import check_pages_enabled  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
SYNC_WORKFLOW = ROOT / ".github" / "workflows" / "storefront-sync.yml"
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


def make_drifted_repo_data() -> dict:
    return {
        "default_branch": "main",
        "description": "Ordinality: post-quantum version control",
        "homepage": "https://ordinality-projectview.vercel.app",
        "has_pages": False,
        "has_discussions": False,
        "delete_branch_on_merge": False,
        "topics": [],
    }


def make_synced_repo_data() -> dict:
    return {
        "default_branch": "main",
        "description": storefront_sync.DESIRED_DESCRIPTION,
        "homepage": storefront_sync.DEFAULT_WALKTHROUGH_URL,
        "has_pages": True,
        "has_discussions": True,
        "delete_branch_on_merge": True,
        "topics": list(storefront_sync.DESIRED_TOPICS),
    }


class StorefrontSyncSettingsTests(unittest.TestCase):
    def test_desired_metadata_passes_preview_honesty_validation(self) -> None:
        storefront_sync.validate_desired_metadata()
        with self.assertRaises(storefront_sync.StorefrontSyncError):
            storefront_sync.validate_desired_metadata(
                description="Parallel coding agents on Git with FIPS 140-3 validated CNSA 2.0 compliance.",
                topics=storefront_sync.DESIRED_TOPICS,
            )
        with self.assertRaises(storefront_sync.StorefrontSyncError):
            storefront_sync.validate_desired_metadata(
                description=storefront_sync.DESIRED_DESCRIPTION,
                topics=storefront_sync.DESIRED_TOPICS + ("cnsa-2",),
            )

    def test_plan_storefront_settings_is_idempotent_when_already_synced(self) -> None:
        plan = storefront_sync.plan_storefront_settings(
            make_synced_repo_data(),
            {"build_type": "workflow"},
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (True, "HTTP 200"),
            homepage_checker=lambda url: (True, "HTTP 200"),
        )
        self.assertIsNone(plan.enable_pages_method)
        self.assertFalse(plan.dispatch_pages_workflow)
        self.assertIsNone(plan.topics_to_set)
        self.assertEqual(plan.repo_patch, {})
        self.assertFalse(plan.pending_homepage_after_pages)

    def test_plan_defers_homepage_until_pages_http_200_confirmed(self) -> None:
        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=lambda url: (False, "HTTP 404"),
        )
        self.assertEqual(plan.enable_pages_method, "POST")
        self.assertTrue(plan.dispatch_pages_workflow)
        self.assertTrue(plan.pending_homepage_after_pages)
        self.assertEqual(plan.topics_to_set, storefront_sync.DESIRED_TOPICS)
        # Must NOT plan setting homepage to walkthrough_url before HTTP 200!
        self.assertNotEqual(
            plan.repo_patch.get("homepage"),
            storefront_sync.DEFAULT_WALKTHROUGH_URL,
        )
        self.assertEqual(plan.repo_patch.get("homepage"), "")
        self.assertTrue(plan.repo_patch.get("has_discussions"))
        self.assertTrue(plan.repo_patch.get("delete_branch_on_merge"))

    def test_apply_storefront_settings_enables_pages_waits_for_200_then_sets_homepage(self) -> None:
        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=lambda url: (False, "HTTP 404"),
        )
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            if method == "POST" and url.endswith("/pages"):
                # Simulate 409 Conflict fallback to PUT.
                raise storefront_sync.StorefrontSyncError("already exists", status_code=409)
            return {}

        probe_results = iter([(False, "HTTP 404"), (True, "HTTP 200"), (True, "HTTP 200")])
        now_t = [0.0]

        def fake_sleep(dt: float) -> None:
            now_t[0] += dt

        result = storefront_sync.apply_storefront_settings(
            plan,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="secret-token",
            wait_seconds=30,
            poll_interval=5,
            request_fn=fake_request,
            walkthrough_checker=lambda url: next(probe_results),
            sleep_fn=fake_sleep,
            monotonic_fn=lambda: now_t[0],
        )
        self.assertEqual(result["warnings"], [])
        self.assertTrue(result["walkthrough_live"])
        methods_and_paths = [(m, u.split("/repos/Ordinality-Labs/ordinality", 1)[1]) for m, u, _ in calls]
        self.assertEqual(
            methods_and_paths,
            [
                ("POST", "/pages"),
                ("PUT", "/pages"),
                ("POST", "/actions/workflows/pages.yml/dispatches"),
                ("PUT", "/topics"),
                ("PATCH", ""),
            ],
        )
        patch_payload = calls[-1][2]
        assert isinstance(patch_payload, dict)
        self.assertEqual(patch_payload["homepage"], storefront_sync.DEFAULT_WALKTHROUGH_URL)
        self.assertTrue(patch_payload["has_discussions"])
        self.assertTrue(patch_payload["delete_branch_on_merge"])

    def test_apply_refuses_to_set_homepage_when_pages_never_returns_200(self) -> None:
        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=lambda url: (False, "HTTP 404"),
        )
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url, payload))
            return {}

        result = storefront_sync.apply_storefront_settings(
            plan,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="secret-token",
            wait_seconds=0,
            poll_interval=1,
            request_fn=fake_request,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            sleep_fn=lambda _: None,
            monotonic_fn=lambda: 0.0,
        )
        self.assertFalse(result["walkthrough_live"])
        self.assertTrue(any("refused to set homepage" in w for w in result["warnings"]))
        patch_calls = [p for m, _, p in calls if m == "PATCH"]
        self.assertEqual(len(patch_calls), 1)
        assert isinstance(patch_calls[0], dict)
        self.assertEqual(patch_calls[0]["homepage"], "")


class StorefrontSyncBranchPruningTests(unittest.TestCase):
    def _sample_classification(self) -> storefront_audit.BranchAuditResult:
        branches = [
            {"name": "main", "protected": True},
            {"name": "release/v1", "protected": True},
            {"name": "stitch/pr-assets", "protected": False},
            {"name": "gh-pages", "protected": False},
            {"name": "entire/checkpoints/v1", "protected": False},
            {"name": "stitch/open-pr", "protected": False},
            {"name": "stitch/merged-1", "protected": False},
            {"name": "m4-task-closed-2", "protected": False},
            {"name": "stitch/unmerged-wip", "protected": False},
        ]
        return storefront_audit.classify_remote_branches(
            branches,
            open_pr_refs={"stitch/open-pr", "main"},
            merged_pr_refs={"stitch/merged-1"},
            closed_pr_refs={"m4-task-closed-2"},
        )

    def test_assert_branch_deletable_blocks_all_mandatory_exclusions_and_manual_review(self) -> None:
        classification = self._sample_classification()
        excluded = set(classification.excluded)
        candidates = {name for name, _ in classification.candidates}

        for forbidden in (
            "main",
            "release/v1",
            "stitch/pr-assets",
            "gh-pages",
            "entire/checkpoints/v1",
            "stitch/open-pr",
            "stitch/unmerged-wip",
        ):
            with self.subTest(branch=forbidden):
                with self.assertRaises(storefront_sync.StorefrontSyncError):
                    storefront_sync.assert_branch_deletable(
                        forbidden,
                        excluded=excluded,
                        candidate_names=candidates,
                    )

        # Safe candidates pass.
        storefront_sync.assert_branch_deletable(
            "stitch/merged-1", excluded=excluded, candidate_names=candidates
        )
        storefront_sync.assert_branch_deletable(
            "m4-task-closed-2", excluded=excluded, candidate_names=candidates
        )

    def test_resolve_approved_branches_rejects_excluded_in_file_and_supports_cap(self) -> None:
        classification = self._sample_classification()
        self.assertIsNone(storefront_sync.resolve_approved_branches(classification))

        approved_all = storefront_sync.resolve_approved_branches(
            classification, approve_candidates=True
        )
        self.assertEqual(approved_all, ["m4-task-closed-2", "stitch/merged-1"])

        approved_capped = storefront_sync.resolve_approved_branches(
            classification, approve_candidates=True, max_deletions=1
        )
        self.assertEqual(approved_capped, ["m4-task-closed-2"])

        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "approved.txt"
            bad_file.write_text("stitch/merged-1\nstitch/pr-assets\n", encoding="utf-8")
            with self.assertRaises(storefront_sync.StorefrontSyncError):
                storefront_sync.resolve_approved_branches(
                    classification, approved_file=bad_file
                )

            good_file = Path(tmp) / "good.txt"
            good_file.write_text("# comment\nstitch/merged-1\n", encoding="utf-8")
            self.assertEqual(
                storefront_sync.resolve_approved_branches(
                    classification, approved_file=good_file
                ),
                ["stitch/merged-1"],
            )

    def test_apply_branch_pruning_only_deletes_approved_candidates(self) -> None:
        classification = self._sample_classification()
        deleted_urls: list[str] = []

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            self.assertEqual(method, "DELETE")
            deleted_urls.append(url)
            return None

        deleted = storefront_sync.apply_branch_pruning(
            ["stitch/merged-1"],
            classification,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            request_fn=fake_request,
        )
        self.assertEqual(deleted, ["stitch/merged-1"])
        self.assertEqual(
            deleted_urls,
            ["https://api.github.com/repos/Ordinality-Labs/ordinality/git/refs/heads/stitch/merged-1"],
        )


class StorefrontSyncBotPrTriageTests(unittest.TestCase):
    def test_classify_bot_pull_requests_identifies_superseded_stale_and_active(self) -> None:
        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        open_prs = [
            # Human PR: untouched
            {
                "number": 100,
                "user": {"login": "maintainer"},
                "head": {"ref": "feat/human-work"},
                "title": "Human feature",
                "updated_at": "2026-11-01T00:00:00Z",
                "labels": [],
            },
            # Superseded by #202 (same stitch stem)
            {
                "number": 201,
                "user": {"login": "google-labs-stitch[bot]"},
                "head": {"ref": "stitch/fix-storefront-jm0-11111111-1111-1111-1111-111111111111"},
                "title": "Fix storefront drift",
                "updated_at": "2026-12-26T10:00:00Z",
                "labels": [],
            },
            # Newest active PR for that stem -> keep open
            {
                "number": 202,
                "user": {"login": "google-labs-stitch[bot]"},
                "head": {"ref": "stitch/fix-storefront-jm1-22222222-2222-2222-2222-222222222222"},
                "title": "Fix storefront drift (v2)",
                "updated_at": "2026-12-27T08:00:00Z",
                "labels": [],
            },
            # Stale bot PR (> 7 days inactive) -> close
            {
                "number": 195,
                "user": {"login": "google-labs-stitch[bot]"},
                "head": {"ref": "stitch/old-cleanup-jm0-33333333-3333-3333-3333-333333333333"},
                "title": "Old cleanup",
                "updated_at": "2026-12-15T00:00:00Z",
                "labels": [],
            },
            # Old bot PR with keep-open label -> keep open
            {
                "number": 196,
                "user": {"login": "google-labs-stitch[bot]"},
                "head": {"ref": "stitch/pinned-work-jm0-44444444-4444-4444-4444-444444444444"},
                "title": "Pinned work",
                "updated_at": "2026-12-01T00:00:00Z",
                "labels": [{"name": "keep-open"}],
            },
        ]

        triage = storefront_sync.classify_bot_pull_requests(
            open_prs, stale_days=7, now=now
        )
        self.assertEqual(triage.skipped_non_bot, 1)
        close_map = {d.number: d.reason for d in triage.close_candidates}
        keep_map = {d.number: d.reason for d in triage.keep_open}
        self.assertEqual(close_map, {195: "stale", 201: "superseded"})
        self.assertEqual(keep_map, {196: "protected-label", 202: "active-recent"})

        calls: list[tuple[str, str]] = []

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            calls.append((method, url))
            return {}

        closed = storefront_sync.apply_bot_pr_triage(
            triage,
            api_url="https://api.github.com",
            repo="Ordinality-Labs/ordinality",
            token="tok",
            max_closures=1,
            request_fn=fake_request,
        )
        self.assertEqual(closed, [195])
        self.assertEqual(
            [m for m, _ in calls],
            ["POST", "PATCH"],
        )


class StorefrontSyncCliAndWorkflowContractTests(unittest.TestCase):
    def test_cli_default_dry_run_makes_zero_write_requests(self) -> None:
        write_calls: list[str] = []

        def fake_get_json(url: str, *, token: str | None, timeout: int = 30):
            if url.endswith("/repos/Ordinality-Labs/ordinality"):
                return make_drifted_repo_data(), {}
            raise AssertionError(f"unexpected GET: {url}")

        def fake_paginated(url: str, *, token: str | None, max_pages: int = 50):
            if "/branches?" in url:
                return [
                    {"name": "main", "protected": True},
                    {"name": "stitch/old", "protected": False},
                ]
            if "state=open" in url:
                return []
            if "state=closed" in url:
                return [{"head": {"ref": "stitch/old"}, "merged_at": "2026-12-01T00:00:00Z"}]
            return []

        def fake_request(method: str, url: str, *, token: str | None, payload=None, timeout=30):
            if method != "GET":
                write_calls.append(f"{method} {url}")
            raise storefront_sync.StorefrontSyncError("not found", status_code=404)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
            mock.patch.object(storefront_audit, "github_api_get_json", side_effect=fake_get_json),
            mock.patch.object(storefront_audit, "github_api_get_paginated", side_effect=fake_paginated),
            mock.patch.object(storefront_sync, "github_api_request", side_effect=fake_request),
            mock.patch.object(storefront_audit, "check_walkthrough_url", return_value=(False, "HTTP 404")),
            mock.patch.object(storefront_audit, "check_homepage_url", return_value=(False, "HTTP 404")),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = storefront_sync.main([])
        self.assertEqual(rc, 0, stderr_buf.getvalue())
        self.assertEqual(write_calls, [])
        self.assertIn("dry-run", stdout_buf.getvalue())
        self.assertIn("only after HTTP 200 probe succeeds", stdout_buf.getvalue())

    def test_storefront_sync_workflow_is_dispatch_only_read_only_top_level_and_environment_gated(
        self,
    ) -> None:
        self.assertTrue(SYNC_WORKFLOW.is_file())
        text = SYNC_WORKFLOW.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertEqual(set(triggers.keys()), {"workflow_dispatch"})

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("storefront-sync.yml", text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("storefront-sync.yml", text),
            [],
        )
        self.assertIn("name: storefront-remediation", text)
        self.assertIn("if: ${{ inputs.apply == true }}", text)
        self.assertIn("needs: plan", text)
        self.assertIsNone(
            re.search(r":\s*write\b", text),
            "storefront-sync.yml should keep least-privilege read-only permissions and use environment-gated secret",
        )

    def test_pages_workflow_keeps_pages_write_scoped_strictly_to_deploy_job(self) -> None:
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("pages.yml", text),
            [],
        )
        self.assertIsNone(wf_permissions.extract_job_permissions(text, "build"))
        self.assertEqual(
            wf_permissions.extract_job_permissions(text, "deploy"),
            {"pages: write", "id-token: write"},
        )
        guard_pos = text.find("check_pages_enabled.py")
        configure_pos = text.find("actions/configure-pages@")
        self.assertGreater(guard_pos, 0, "pages.yml must invoke check_pages_enabled.py")
        self.assertGreater(configure_pos, guard_pos, "Pages check must run before actions/configure-pages")
        self.assertIn("if: steps.pages_check.outputs.pages_enabled == 'true'", text)
        self.assertIn("if: needs.build.outputs.pages_enabled == 'true'", text)

    def test_check_pages_enabled_is_strictly_read_only_and_handles_disabled_pages(self) -> None:
        source = (ROOT / "scripts" / "automation" / "check_pages_enabled.py").read_text(
            encoding="utf-8"
        )
        for forbidden_method in ('method="DELETE"', 'method="PATCH"', 'method="PUT"', 'method="POST"'):
            self.assertNotIn(forbidden_method, source)

        with tempfile.TemporaryDirectory() as tmp:
            gh_output = Path(tmp) / "github_output.txt"
            summary = Path(tmp) / "summary.md"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
                mock.patch.object(
                    storefront_audit,
                    "github_api_get_json",
                    return_value=({"has_pages": False}, {}),
                ),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = check_pages_enabled.main(
                    [
                        "--github-output",
                        str(gh_output),
                        "--step-summary",
                        str(summary),
                    ]
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(gh_output.read_text(encoding="utf-8").strip(), "pages_enabled=false")
            self.assertIn("GitHub Pages deployment skipped", summary.read_text(encoding="utf-8"))
            self.assertIn("skipping Pages configuration", stdout_buf.getvalue())

            gh_output_enabled = Path(tmp) / "github_output_enabled.txt"
            summary_enabled = Path(tmp) / "summary_enabled.md"
            stdout_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
                mock.patch.object(
                    storefront_audit,
                    "github_api_get_json",
                    return_value=({"has_pages": True}, {}),
                ),
                redirect_stdout(stdout_buf),
            ):
                rc_enabled = check_pages_enabled.main(
                    [
                        "--github-output",
                        str(gh_output_enabled),
                        "--step-summary",
                        str(summary_enabled),
                    ]
                )
            self.assertEqual(rc_enabled, 0)
            self.assertEqual(
                gh_output_enabled.read_text(encoding="utf-8").strip(), "pages_enabled=true"
            )
            self.assertFalse(summary_enabled.exists())


if __name__ == "__main__":
    unittest.main()
