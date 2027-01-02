"""Regression tests for sub-job `scope` and platform gate diff scoping."""

from __future__ import annotations

import subprocess
import sys

from ci_scope_test_support import CHECK_WORKFLOW, ROOT, git, parse_kv
from scripts import ci_scope_workflow_diff as wf_diff
from scripts.automation import path_maps


class CiScopeWorkflowDiffGateMixin:
    def test_pr_3930_single_lane_site_addition_scopes_narrowly(self) -> None:
        repo, _orig_sha, shas = self.get_check_workflow_shared_repo()
        base_sha = shas["pre_site_base"]
        head_sha = shas["pre_site_head"]

        diff_res = wf_diff.classify_git_workflow_diff(
            repo,
            base_sha,
            head_sha,
            diff_mode="two-dot",
        )
        self.assertFalse(diff_res.fail_closed, diff_res.reason)
        self.assertEqual(
            diff_res.flags,
            frozenset({"actions", "action_pins", "automation", "site"}),
        )

        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["site"], "true")
        self.assertEqual(out["actions"], "true")
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["automation_modules"], expected_check_modules)
        self.assertNotEqual(out["automation_modules"], "all")
        for false_key in (
            "rust",
            "linux_rust",
            "windows_rust",
            "macos_rust",
            "pulumi",
            "sentry_sidecar",
            "prototype_browser",
            "appliance_container",
            "action_cold",
            "fault",
            "no_default",
            "e5",
            "doctest",
        ):
            self.assertEqual(out[false_key], "false", f"{false_key} should stay false for site lane addition")

        # Also replay real PR #3930 commits when full git history is available locally.
        base_chk = subprocess.run(
            ["git", "rev-parse", "--verify", "-q", "1bb220bd6^{commit}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        head_chk = subprocess.run(
            ["git", "rev-parse", "--verify", "-q", "c490565da^{commit}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if base_chk.returncode == 0 and head_chk.returncode == 0:
            live_res = wf_diff.classify_git_workflow_diff(
                ROOT,
                base_chk.stdout.strip(),
                head_chk.stdout.strip(),
                diff_mode="two-dot",
            )
            self.assertFalse(live_res.fail_closed, live_res.reason)
            self.assertEqual(
                live_res.flags,
                frozenset({"actions", "action_pins", "automation", "site"}),
            )

    def test_scope_outputs_allowlisted_and_non_outputs_fail_closed(self) -> None:
        repo, base_sha, shas = self.get_check_workflow_shared_repo()
        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))

        # Removing an allowlisted scope output line scopes narrowly to that flag.
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["scope_output_pulumi"]},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["pulumi"], "true")
        self.assertEqual(out["actions"], "true")
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["automation_modules"], expected_check_modules)
        for false_key in ("rust", "linux_rust", "windows_rust", "macos_rust", "site", "sentry_sidecar"):
            self.assertEqual(out[false_key], "false", f"{false_key} should be false")

        # Edits to scope steps, permissions, skip output, or mismatched output key fail closed globally.
        for label in ("fc_scope_steps", "fc_scope_permissions", "fc_scope_skip_output", "fc_scope_mismatched_key"):
            with self.subTest(scope_fail_closed=label):
                res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas[label], "pull_request")
                self.assertTrue(res.fail_closed, f"{label} must fail closed globally")

    def test_gate_job_wiring_and_per_platform_fail_closed(self) -> None:
        repo, base_sha, shas = self.get_check_workflow_shared_repo()
        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))

        # Isolated lane wiring edit in linux gate job scopes strictly to sentry_sidecar.
        lin_wire_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["lin_sentry_wire"]},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(lin_wire_out["sentry_sidecar"], "true")
        self.assertEqual(lin_wire_out["automation_modules"], expected_check_modules)
        for false_key in ("rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "site"):
            self.assertEqual(lin_wire_out[false_key], "false", f"{false_key} should be false")

        # Unrecognized edit in windows gate job fails closed only for Windows (in-process matrix check).
        win_fc_res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas["fc_win_gate"], "pull_request")
        self.assertFalse(win_fc_res.fail_closed, win_fc_res.reason)
        for key in (
            "windows_rust",
            "windows_fault",
            "windows_no_default",
            "e5",
            "doctest",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
        ):
            self.assertIn(key, win_fc_res.flags, f"windows gate fallback must enable {key}")
        for key in (
            "automation_all",
            "linux_rust",
            "linux_fault",
            "linux_no_default",
            "macos_rust",
            "macos_specific",
            "macos_fault",
            "macos_no_default",
            "pulumi",
            "site",
            "prototype_browser",
            "appliance_container",
            "action_cold",
        ):
            self.assertNotIn(key, win_fc_res.flags, f"windows gate fallback must omit {key}")

        # Unrecognized edit in macos gate job fails closed only for macOS (in-process matrix check).
        mac_fc_res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas["fc_mac_gate"], "pull_request")
        self.assertFalse(mac_fc_res.fail_closed, mac_fc_res.reason)
        for key in (
            "macos_rust",
            "macos_specific",
            "macos_fault",
            "macos_no_default",
            "ord_tui",
            "vscode_extension",
        ):
            self.assertIn(key, mac_fc_res.flags, f"macos gate fallback must enable {key}")
        for key in (
            "automation_all",
            "linux_rust",
            "linux_fault",
            "linux_no_default",
            "windows_rust",
            "windows_fault",
            "windows_no_default",
            "pulumi",
            "site",
            "sentry_sidecar",
            "prototype_browser",
            "appliance_container",
            "action_cold",
        ):
            self.assertNotIn(key, mac_fc_res.flags, f"macos gate fallback must omit {key}")

        # Unrecognized edit in linux gate job fails closed only for Linux (shell integration check).
        lin_fc_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["fc_lin_gate"]},
            mode="check",
            include_metadata=True,
        )
        for key in (
            "rust",
            "linux_rust",
            "linux_fault",
            "linux_no_default",
            "pulumi",
            "site",
            "prototype_browser",
            "appliance_container",
            "sentry_sidecar",
            "action_cold",
        ):
            self.assertEqual(lin_fc_out[key], "true", f"linux gate fallback must enable {key}")
        self.assertEqual(lin_fc_out["automation_modules"], "all")
        for key in (
            "windows_rust",
            "windows_fault",
            "windows_no_default",
            "macos_rust",
            "macos_specific",
            "macos_fault",
            "macos_no_default",
        ):
            self.assertEqual(lin_fc_out[key], "false", f"linux gate fallback must keep {key}=false")

    def test_staged_workflow_diff_respects_git_index_file_and_fails_closed_safely(self) -> None:
        import os
        import shutil

        # Initial commit without HEAD fails closed.
        empty_repo = self.tmp_root / "initial_no_head"
        empty_repo.mkdir()
        git(empty_repo, "init")
        wf_empty = empty_repo / ".github" / "workflows" / "check.yml"
        wf_empty.parent.mkdir(parents=True, exist_ok=True)
        wf_empty.write_text(CHECK_WORKFLOW.read_text(encoding="utf-8"), encoding="utf-8")
        git(empty_repo, "add", ".github/workflows/check.yml")
        no_head_res = wf_diff.classify_staged_workflow_diff(empty_repo)
        self.assertTrue(no_head_res.fail_closed)

        repo, _base_sha, workflow_text = self._init_check_workflow_workspace_repo()
        wf_path = repo / ".github" / "workflows" / "check.yml"

        # Stage linux_pulumi edit, then overwrite worktree with unstaged fail-closed header edit.
        wf_path.write_text(self._inject_comment_in_job(workflow_text, "linux_pulumi"), encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        wf_path.write_text(workflow_text.replace("  push:\n", "  push: # unstaged\n", 1), encoding="utf-8")

        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "ci_scope_workflow_diff.py"),
                "--repo-root",
                str(repo),
                "--staged",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            parse_kv(cli_proc.stdout),
            {
                "fail_closed": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
                "pulumi": "true",
            },
        )

        # Verify GIT_INDEX_FILE preservation for partial index commits.
        alt_index = self.tmp_root / "alt.index"
        shutil.copy2(repo / ".git" / "index", alt_index)
        alt_env = dict(os.environ, GIT_INDEX_FILE=str(alt_index))
        wf_path.write_text(self._inject_comment_in_job(workflow_text, "macos_checks"), encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml", env=alt_env)
        # Put malformed YAML in default index.
        wf_path.write_text("jobs:\n\tlinux_pulumi:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")

        alt_out = self.run_classify_stdin(
            ".github/workflows/check.yml\n",
            mode="check",
            include_metadata=True,
            use_subprocess=True,
            cwd=repo,
            extra_args=("--staged",),
            env_overrides={"GIT_INDEX_FILE": str(alt_index)},
        )
        self.assertEqual(alt_out["check_workflow_scoped"], "true")
        self.assertEqual(alt_out["macos_rust"], "true")
        self.assertEqual(alt_out["macos_specific"], "true")
        self.assertEqual(alt_out["linux_rust"], "false")
        self.assertEqual(alt_out["windows_rust"], "false")
        self.assertEqual(alt_out["rust_workspace"], "true")
        self.assertEqual(alt_out["local_rust"], "false")
        self.assertEqual(alt_out["local_rust_workspace"], "false")
        self.assertEqual(alt_out["rust_compile"], "true")
        self.assertEqual(alt_out["deps"], "false")
        self.assertEqual(alt_out["pulumi"], "false")

        # Default index with malformed YAML fails closed for CI flags while keeping local_rust=false.
        bad_out = self.run_classify_stdin(
            ".github/workflows/check.yml\n",
            mode="check",
            include_metadata=True,
            use_subprocess=True,
            cwd=repo,
            extra_args=("--staged",),
        )
        self.assertEqual(bad_out["check_workflow_scoped"], "false")
        self.assertEqual(bad_out["deps"], "true")
        self.assertEqual(bad_out["rust"], "true")
        self.assertEqual(bad_out["rust_workspace"], "true")
        self.assertEqual(bad_out["local_rust"], "false")
        self.assertEqual(bad_out["local_rust_workspace"], "false")

    def test_parser_space_then_tab_and_helper_span_cache_and_clone_isolation(self) -> None:
        from unittest import mock
        from ci_scope_test_support import _SHARED_FIXTURES
        from scripts import ci_scope_helper as helper_mod

        with self.assertRaises(wf_diff.WorkflowParseError):
            wf_diff.parse_workflow_job_spans("jobs:\n  \tlinux_pulumi:\n    a: 1\n")
        tab_blank = "jobs:\n  \t  \n  linux_pulumi:\n    runs-on: ubuntu-latest\n"
        self.assertEqual(
            [(s.job_id, s.start_line, s.end_line) for s in wf_diff.parse_workflow_job_spans(tab_blank)],
            [("linux_pulumi", 3, 4)],
        )

        cache = helper_mod.WorkflowSpanCache(max_entries=2)
        s1 = (wf_diff.JobSpan("a", 1, 2),)
        s2 = (wf_diff.JobSpan("b", 1, 2),)
        s3 = (wf_diff.JobSpan("c", 1, 2),)
        cache["k1"] = s1
        cache["k2"] = s2
        self.assertEqual(cache["k1"], s1)
        cache["k3"] = s3
        self.assertEqual(list(cache.keys()), ["k1", "k3"])

        repo, base_sha, shas = self.get_check_workflow_shared_repo()
        dispatcher = helper_mod.HelperDispatcher()
        parse_calls = 0
        orig_parse = wf_diff.parse_workflow_job_spans

        def _counting_parse(text: str) -> tuple[wf_diff.JobSpan, ...]:
            nonlocal parse_calls
            parse_calls += 1
            return orig_parse(text)

        req_pulumi = {
            "op": "workflow_diff",
            "repo_root": str(repo),
            "base_sha": base_sha,
            "head_sha": shas["pulumi"],
            "event_name": "pull_request",
        }
        req_satellites = {
            "op": "workflow_diff",
            "repo_root": str(repo),
            "base_sha": base_sha,
            "head_sha": shas["satellites"],
            "event_name": "pull_request",
        }
        with mock.patch.object(wf_diff, "parse_workflow_job_spans", side_effect=_counting_parse):
            resp1 = dispatcher.handle_request(req_pulumi)
            self.assertEqual(parse_calls, 2)
            resp2 = dispatcher.handle_request(req_pulumi)
            self.assertEqual(parse_calls, 2)
            resp3 = dispatcher.handle_request(req_satellites)
            self.assertEqual(parse_calls, 3)

        self.assertEqual(resp1, resp2)
        uncached_pulumi = wf_diff.classify_git_workflow_diff(repo, base_sha, shas["pulumi"], "pull_request")
        uncached_satellites = wf_diff.classify_git_workflow_diff(repo, base_sha, shas["satellites"], "pull_request")
        self.assertEqual(resp1, {"ok": True, "fail_closed": False, **{f: True for f in uncached_pulumi.flags}})
        self.assertEqual(resp3, {"ok": True, "fail_closed": False, **{f: True for f in uncached_satellites.flags}})

        template_repo, template_head = _SHARED_FIXTURES.get_template_repo()
        template_readme = (template_repo / "README.md").read_text(encoding="utf-8")
        iso_repo, head_sha = self.init_repo()
        self.assertEqual(head_sha, template_head)
        self.assertTrue((iso_repo / ".git" / "objects" / "info" / "alternates").is_file())
        (iso_repo / "README.md").write_text("mutated in test\n", encoding="utf-8")
        git(iso_repo, "add", "README.md")
        git(iso_repo, "commit", "-m", "isolated commit")
        self.assertNotEqual(git(iso_repo, "rev-parse", "HEAD"), template_head)
        self.assertEqual(git(template_repo, "rev-parse", "HEAD"), template_head)
        self.assertEqual((template_repo / "README.md").read_text(encoding="utf-8"), template_readme)
