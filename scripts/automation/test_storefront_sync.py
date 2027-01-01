"""Unit tests for scripts/automation/storefront_sync.py and storefront-sync.yml contracts."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import check_pages_enabled
    from scripts.automation import storefront_audit
    from scripts.automation import storefront_sync
    from scripts.automation.test_storefront_sync_homepage import StorefrontSyncHomepageOnlyTests
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.harness_helpers import serve_http_server
except ModuleNotFoundError:
    import check_pages_enabled  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]
    from test_storefront_sync_homepage import StorefrontSyncHomepageOnlyTests  # type: ignore[no-redef]
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]
    from harness_helpers import serve_http_server  # type: ignore[no-redef]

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
        "homepage": storefront_sync.DEFAULT_HOMEPAGE_URL,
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

    def test_plan_sets_ordinality_dev_homepage_without_overwriting_with_pages_url(self) -> None:
        def fake_homepage_checker(url: str) -> tuple[bool, str]:
            if url.rstrip("/") == "https://ordinality.dev":
                return True, "HTTP 200"
            return False, "HTTP 404"

        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=fake_homepage_checker,
        )
        self.assertEqual(plan.enable_pages_method, "POST")
        self.assertTrue(plan.dispatch_pages_workflow)
        self.assertFalse(plan.pending_homepage_after_pages)
        self.assertEqual(plan.desired_homepage, storefront_sync.DEFAULT_HOMEPAGE_URL)
        self.assertTrue(plan.desired_homepage_live_before)
        self.assertEqual(plan.topics_to_set, storefront_sync.DESIRED_TOPICS)
        self.assertEqual(plan.repo_patch.get("homepage"), storefront_sync.DEFAULT_HOMEPAGE_URL)
        self.assertTrue(plan.repo_patch.get("has_discussions"))
        self.assertTrue(plan.repo_patch.get("delete_branch_on_merge"))

    def test_plan_defers_homepage_when_explicitly_targeting_walkthrough_url(self) -> None:
        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            desired_homepage=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=lambda url: (False, "HTTP 404"),
        )
        self.assertEqual(plan.enable_pages_method, "POST")
        self.assertTrue(plan.dispatch_pages_workflow)
        self.assertTrue(plan.pending_homepage_after_pages)
        self.assertEqual(plan.topics_to_set, storefront_sync.DESIRED_TOPICS)
        self.assertNotEqual(
            plan.repo_patch.get("homepage"),
            storefront_sync.DEFAULT_WALKTHROUGH_URL,
        )
        self.assertEqual(plan.repo_patch.get("homepage"), "")
        self.assertTrue(plan.repo_patch.get("has_discussions"))
        self.assertTrue(plan.repo_patch.get("delete_branch_on_merge"))

    def test_apply_storefront_settings_enables_pages_and_sets_ordinality_dev_homepage(self) -> None:
        def fake_homepage_checker(url: str) -> tuple[bool, str]:
            if url.rstrip("/") == "https://ordinality.dev":
                return True, "HTTP 200"
            return False, "HTTP 404"

        plan = storefront_sync.plan_storefront_settings(
            make_drifted_repo_data(),
            None,
            walkthrough_url=storefront_sync.DEFAULT_WALKTHROUGH_URL,
            walkthrough_checker=lambda url: (False, "HTTP 404"),
            homepage_checker=fake_homepage_checker,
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
        self.assertEqual(patch_payload["homepage"], storefront_sync.DEFAULT_HOMEPAGE_URL)
        self.assertTrue(patch_payload["has_discussions"])
        self.assertTrue(patch_payload["delete_branch_on_merge"])

    def test_apply_refuses_to_set_homepage_when_target_never_returns_200(self) -> None:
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
        now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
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
        self.assertIn("Homepage target: `https://ordinality.dev/`", stdout_buf.getvalue())

    def test_storefront_sync_workflow_supports_schedule_and_dispatch_with_environment_gate(
        self,
    ) -> None:
        self.assertTrue(SYNC_WORKFLOW.is_file())
        text = SYNC_WORKFLOW.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertEqual(set(triggers.keys()), {"schedule", "workflow_dispatch"})

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions("storefront-sync.yml", text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety("storefront-sync.yml", text),
            [],
        )
        self.assertIn("name: storefront-remediation", text)
        self.assertIn("if: ${{ github.event_name == 'schedule' || inputs.apply == true }}", text)
        self.assertIn("needs: plan", text)
        self.assertIn("MAX_BRANCH_DELETIONS: ${{ github.event_name == 'schedule' && '50'", text)
        self.assertIn("MAX_PR_CLOSURES: ${{ github.event_name == 'schedule' && '25'", text)
        self.assertIn("if: steps.token_check.outputs.token_configured == 'true'", text)
        self.assertIn("scripts/automation/storefront_audit.py", text)
        self.assertIsNone(
            re.search(r":\s*write\b", text),
            "storefront-sync.yml should keep least-privilege read-only permissions and use environment-gated secret",
        )

    def test_storefront_sync_workflow_preflight_checks_missing_token_with_setup_guidance(
        self,
    ) -> None:
        text = SYNC_WORKFLOW.read_text(encoding="utf-8")
        plan_match = re.search(r"^  plan:\n(.*?)(?=^  apply:\n)", text, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(plan_match, "missing plan job in storefront-sync.yml")
        assert plan_match is not None
        plan_block = plan_match.group(1)
        self.assertIn("drift_detected: ${{ steps.drift_check.outputs.drift_detected }}", plan_block)
        self.assertIn("scripts/automation/storefront_audit.py --repo", plan_block)

        apply_match = re.search(r"^  apply:\n(.*)\Z", text, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(apply_match, "missing apply job in storefront-sync.yml")
        assert apply_match is not None
        apply_block = apply_match.group(1)
        for job_name, block in (("plan", plan_block), ("apply", apply_block)):
            self.assertIn("fetch-depth: 0", block, f"storefront-sync.yml:{job_name} must set fetch-depth: 0")
            self.assertIn("filter: blob:none", block, f"storefront-sync.yml:{job_name} must set filter: blob:none")

        preflight_pos = apply_block.find("Verify STOREFRONT_SYNC_TOKEN is configured")
        reconcile_pos = apply_block.find("Reconcile storefront settings and approved hygiene actions")
        self.assertGreater(preflight_pos, 0, "apply job must include STOREFRONT_SYNC_TOKEN pre-flight step")
        self.assertGreater(reconcile_pos, preflight_pos, "pre-flight token check must run before reconcile step")

        step_match = re.search(
            r"^      - name: Verify STOREFRONT_SYNC_TOKEN is configured\n"
            r"(.*?)"
            r"^        run: \|\n"
            r"(.*?)"
            r"(?=^      - name: |\Z)",
            apply_block,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(step_match, "could not extract pre-flight run script from storefront-sync.yml")
        assert step_match is not None
        step_header, run_block = step_match.group(1), step_match.group(2)
        self.assertIn("STOREFRONT_SYNC_TOKEN: ${{ secrets.STOREFRONT_SYNC_TOKEN }}", step_header)
        self.assertIn("DRIFT_DETECTED: ${{ needs.plan.outputs.drift_detected }}", step_header)

        script = "\n".join(line[10:] if line.startswith(" " * 10) else line for line in run_block.splitlines()) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            def run_preflight_bash(label: str, token_val: str, event_name: str, drift_detected: str | None = None) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
                summary_file, out_file = Path(tmp) / f"summary-{label}.md", Path(tmp) / f"out-{label}.txt"
                env = {**os.environ, "STOREFRONT_SYNC_TOKEN": token_val, "EVENT_NAME": event_name, "GITHUB_OUTPUT": str(out_file), "GITHUB_STEP_SUMMARY": str(summary_file)}
                env.pop("DRIFT_DETECTED", None) if drift_detected is None else env.__setitem__("DRIFT_DETECTED", drift_detected)
                return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False), out_file, summary_file

            for label, token_val, event_name, drift in (
                ("dispatch-empty", "", "workflow_dispatch", None),
                ("dispatch-ws", "   \t  ", "workflow_dispatch", "false"),
                ("sched-drift", "", "schedule", "true"),
                ("sched-unset", "", "schedule", None),
            ):
                with self.subTest(case=label):
                    proc, out_file, summary_file = run_preflight_bash(label, token_val, event_name, drift)
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(out_file.read_text(encoding="utf-8").strip(), "token_configured=false")
                    self.assertIn("::error::", proc.stderr)
                    for expected in ("STOREFRONT_SYNC_TOKEN", "storefront-remediation", "Required reviewers", "docs/github-storefront-and-branch-hygiene.md"):
                        self.assertIn(expected, proc.stderr)
                        self.assertIn(expected, summary_file.read_text(encoding="utf-8"))

            proc_sched, sched_out, sched_summary = run_preflight_bash("sched-clean", "", "schedule", "false")
            self.assertEqual(proc_sched.returncode, 0, proc_sched.stderr)
            self.assertEqual(sched_out.read_text(encoding="utf-8").strip(), "token_configured=false")
            self.assertIn("::warning::", proc_sched.stdout)
            self.assertIn("STOREFRONT_SYNC_TOKEN", sched_summary.read_text(encoding="utf-8"))

            secret_value = "test-storefront-sync-token-value"
            proc_ok, out_ok, summary_ok = run_preflight_bash("ok", secret_value, "schedule", "true")
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(out_ok.read_text(encoding="utf-8").strip(), "token_configured=true")
            self.assertNotIn(secret_value, proc_ok.stdout)
            self.assertNotIn(secret_value, proc_ok.stderr)
            self.assertFalse(summary_ok.exists())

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

        build_match = re.search(
            r"^  build:\n(.*?)(?=^  deploy:\n)",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(build_match, "missing build job in pages.yml")
        assert build_match is not None
        build_block = build_match.group(1)

        self.assertRegex(
            build_block,
            r"(?m)^    outputs:\n      pages_enabled: \$\{\{ steps\.pages_check\.outputs\.pages_enabled \}\}$",
        )

        audit_step_match = re.search(
            r"^      - name: Run prototype audit and unit tests\n(.*?)(?=^      - name: |\Z)",
            build_block,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(audit_step_match, "missing prototype audit step in pages.yml")
        assert audit_step_match is not None
        audit_step = audit_step_match.group(1)
        self.assertNotRegex(
            audit_step,
            r"(?m)^        if:",
            "prototype audit step must remain unconditional",
        )
        self.assertIn("python3 docs/prototypes/prototype_audit.py", audit_step)
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_audit.py", audit_step)

        for step_name, action_prefix in (
            ("Configure GitHub Pages", "actions/configure-pages@"),
            ("Upload prototype artifact", "actions/upload-pages-artifact@"),
        ):
            with self.subTest(step=step_name):
                step_match = re.search(
                    rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - name: |\Z)",
                    build_block,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(step_match, f"missing step {step_name} in pages.yml")
                assert step_match is not None
                step_block = step_match.group(1)
                self.assertIn(action_prefix, step_block)
                self.assertRegex(
                    step_block,
                    r"(?m)^        if: steps\.pages_check\.outputs\.pages_enabled == 'true'$",
                )

        deploy_match = re.search(
            r"^  deploy:\n(.*)\Z",
            text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(deploy_match, "missing deploy job in pages.yml")
        assert deploy_match is not None
        deploy_block = deploy_match.group(1)
        self.assertRegex(deploy_block, r"(?m)^    needs: build$")
        self.assertRegex(
            deploy_block,
            r"(?m)^    if: needs\.build\.outputs\.pages_enabled == 'true'$",
        )

    def test_pages_workflow_validates_docs_before_pages_availability_check(self) -> None:
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        expected_steps = [
            "Checkout repository",
            "Run prototype audit and unit tests",
            "Build mdBook documentation and stage prototypes",
            "Verify built book local links",
            "Check GitHub Pages availability",
            "Configure GitHub Pages",
            "Upload prototype artifact",
        ]
        step_names = re.findall(r"^      - name: (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(step_names[:7], expected_steps)

        build_match = re.search(r"^  build:\n(.*?)(?=^  deploy:\n)", text, flags=re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(build_match, "missing build job in pages.yml")
        assert build_match is not None
        build_block = build_match.group(1)
        for step_name in expected_steps[1:4]:
            with self.subTest(unconditional_step=step_name):
                match = re.search(
                    rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - name: |\Z)",
                    build_block,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(match, f"missing step {step_name} in pages.yml")
                assert match is not None
                self.assertNotRegex(match.group(1), r"(?m)^        if:", f"{step_name} must remain unconditional")

    def test_check_pages_enabled_is_strictly_read_only_and_handles_disabled_pages(self) -> None:
        source = (ROOT / "scripts" / "automation" / "check_pages_enabled.py").read_text(encoding="utf-8")
        for forbidden_method in ('method="DELETE"', 'method="PATCH"', 'method="PUT"', 'method="POST"'):
            self.assertNotIn(forbidden_method, source)

        with tempfile.TemporaryDirectory() as tmp:
            def invoke(name: str, event_name: str, has_pages: bool) -> tuple[int, Path, Path, str, str]:
                gh_out, summary = Path(tmp) / f"out_{name}.txt", Path(tmp) / f"sum_{name}.md"
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with (
                    mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-tok"}, clear=False),
                    mock.patch.object(storefront_audit, "github_api_get_json", return_value=({"has_pages": has_pages}, {})),
                    redirect_stdout(out_buf),
                    redirect_stderr(err_buf),
                ):
                    rc = check_pages_enabled.main(
                        ["--event-name", event_name, "--github-output", str(gh_out), "--step-summary", str(summary)]
                    )
                return rc, gh_out, summary, out_buf.getvalue(), err_buf.getvalue()

            # Disabled on push -> fail closed (exit 1), write pages_enabled=false & summary
            rc, gh_out, summary, stdout, stderr = invoke("push", "push", False)
            self.assertEqual(rc, 1)
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "pages_enabled=false")
            self.assertIn("GitHub Pages deployment blocked", summary.read_text(encoding="utf-8"))
            self.assertIn("ERROR: GitHub Pages is disabled", stderr)
            self.assertIn("storefront_sync.py --apply", stderr)
            self.assertEqual(stdout, "")

            # Disabled on workflow_dispatch -> fail closed (exit 1)
            rc, gh_out, summary, _, stderr = invoke("dispatch", "workflow_dispatch", False)
            self.assertEqual(rc, 1)
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "pages_enabled=false")
            self.assertIn("GitHub Pages deployment blocked", summary.read_text(encoding="utf-8"))
            self.assertIn("ERROR: GitHub Pages is disabled", stderr)
            self.assertIn("storefront_sync.py --apply", stderr)

            # Enabled -> pages_enabled=true, exit 0, no summary
            rc, gh_out, summary, _, _ = invoke("enabled", "push", True)
            self.assertEqual(rc, 0)
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "pages_enabled=true")
            self.assertFalse(summary.exists())

    def test_pages_workflow_preflight_script_handles_enabled_disabled_and_errors(self) -> None:
        script_path = ROOT / "scripts" / "automation" / "check_pages_enabled.py"
        self.assertTrue(script_path.is_file())
        text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/automation/check_pages_enabled.py", text)
        self.assertIn('--event-name "${EVENT_NAME}"', text)

        response_state: dict[str, object] = {"status": 200, "body": {"has_pages": True}}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                status = int(response_state["status"])
                body = response_state["body"]
                raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else str(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        with serve_http_server(HTTPServer(("127.0.0.1", 0), Handler)) as server:
            api_url = f"http://127.0.0.1:{server.server_port}"

            def run_preflight(event_name: str) -> tuple[subprocess.CompletedProcess[str], str, str]:
                with tempfile.TemporaryDirectory() as tmpdir:
                    out_file, summary_file = Path(tmpdir) / "github_output", Path(tmpdir) / "step_summary"
                    env = {
                        **os.environ,
                        "GITHUB_API_URL": api_url,
                        "GITHUB_REPOSITORY": "Ordinality-Labs/ordinality",
                        "GITHUB_TOKEN": "test-token",
                        "EVENT_NAME": event_name,
                    }
                    proc = subprocess.run(
                        [
                            sys.executable, str(script_path), "--repo", "Ordinality-Labs/ordinality",
                            "--event-name", event_name, "--github-output", str(out_file), "--step-summary", str(summary_file),
                        ],
                        env=env, capture_output=True, text=True, check=False,
                    )
                    output_text = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
                    summary_text = summary_file.read_text(encoding="utf-8") if summary_file.exists() else ""
                    return proc, output_text, summary_text

            # 1. Pages enabled -> pages_enabled=true, exit 0
            response_state.update({"status": 200, "body": {"has_pages": True}})
            proc, out_text, _ = run_preflight("push")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("pages_enabled=true", out_text)

            # 2. Pages disabled on push -> pages_enabled=false, fail closed (exit 1) + remediation
            response_state.update({"status": 200, "body": {"has_pages": False}})
            proc, out_text, summary_text = run_preflight("push")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("pages_enabled=false", out_text)
            self.assertIn("ERROR: GitHub Pages is disabled", proc.stderr)
            self.assertIn("storefront_sync.py --apply", proc.stderr)
            self.assertIn("storefront_sync.py --apply", summary_text)

            # 3. Pages disabled on workflow_dispatch -> pages_enabled=false, fail closed
            response_state.update({"status": 200, "body": {"has_pages": False}})
            proc, out_text, summary_text = run_preflight("workflow_dispatch")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("pages_enabled=false", out_text)
            self.assertIn("storefront_sync.py --apply", proc.stderr)
            self.assertIn("storefront_sync.py --apply", summary_text)

            # 4. API error (500) and invalid payload -> fail closed even on push
            for bad_resp in ({"status": 500, "body": {"message": "internal error"}}, {"status": 200, "body": {"has_pages": "false"}}):
                response_state.update(bad_resp)
                proc, out_text, _ = run_preflight("push")
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(out_text, "")


if __name__ == "__main__":
    unittest.main()
