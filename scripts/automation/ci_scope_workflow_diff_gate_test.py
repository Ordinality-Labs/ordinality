"""Regression tests for sub-job `scope` and platform gate diff scoping."""

from __future__ import annotations

import subprocess
import sys

from ci_scope_test_support import ROOT, git, parse_kv
from scripts import ci_scope_workflow_diff as wf_diff
from scripts.automation import path_maps


class CiScopeWorkflowDiffGateMixin:
    def _remove_site_wiring_from_check_yml(self, workflow_text: str) -> str:
        """Build a pre-PR-#3930 workflow by removing `site` / `linux_site` wiring."""
        lines = workflow_text.splitlines(keepends=True)
        out: list[str] = []
        skip_linux_site_job = False
        skip_need_block = 0
        skip_fail_block = 0
        for line in lines:
            if skip_need_block > 0:
                skip_need_block -= 1
                continue
            if skip_fail_block > 0:
                skip_fail_block -= 1
                continue
            if line == "  linux_site:\n":
                skip_linux_site_job = True
                continue
            if skip_linux_site_job:
                if line.startswith("  linux_appliance_container:\n"):
                    skip_linux_site_job = False
                else:
                    continue
            stripped = line.strip()
            if stripped == "need_linux_site=false":
                skip_need_block = 13
                continue
            if stripped == 'if [[ "$linux_site_ok" != "true" ]]; then':
                # 3-line block in non-Rust branch (indent 12) or 4-line block in Rust branch (indent 10).
                skip_fail_block = 2 if len(line) - len(line.lstrip(" ")) >= 12 else 3
                continue
            if stripped in (
                "site: ${{ steps.scope.outputs.site }}",
                "SCOPE_SITE: ${{ needs.scope.outputs.site }}",
                "LINUX_SITE_RESULT: ${{ needs.linux_site.result }}",
                'SCOPE_SITE="${SCOPE_SITE:-false}"',
                'LINUX_SITE_RESULT="${LINUX_SITE_RESULT:-skipped}"',
                'echo "linux_site result: $LINUX_SITE_RESULT"',
                '( "$LINUX_SITE_RESULT" == "skipped" || "$LINUX_SITE_RESULT" == "success" ) &&',
                '"$linux_site_ok" == "true" &&',
            ):
                continue
            if "linux_site, " in line and line.lstrip().startswith("needs:"):
                line = line.replace("linux_site, ", "", 1)
            if ", site=$SCOPE_SITE," in line:
                line = line.replace(", site=$SCOPE_SITE,", ",", 1)
            out.append(line)
        return "".join(out)

    def test_pr_3930_single_lane_site_addition_scopes_narrowly(self) -> None:
        repo, _orig_sha, current_workflow = self._init_check_workflow_workspace_repo()
        pre_site_workflow = self._remove_site_wiring_from_check_yml(current_workflow)
        self.assertNotEqual(pre_site_workflow, current_workflow)
        base_sha = self._commit_workflow_edit(repo, "main", "base-pre-site", pre_site_workflow)
        head_sha = self._commit_workflow_edit(repo, base_sha, "pr-add-site", current_workflow)

        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "ci_scope_workflow_diff.py"),
                "--repo-root",
                str(repo),
                "--base-sha",
                base_sha,
                "--head-sha",
                head_sha,
                "--diff-mode",
                "two-dot",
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
                "site": "true",
            },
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
        repo, base_sha, workflow_text = self._init_check_workflow_workspace_repo()
        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))

        # Removing an allowlisted scope output line scopes narrowly to that flag.
        scoped_text = workflow_text.replace("      pulumi: ${{ steps.scope.outputs.pulumi }}\n", "", 1)
        head_scoped = self._commit_workflow_edit(repo, base_sha, "pr-scope-output", scoped_text)
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_scoped},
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
        global_fail_cases = (
            (
                "scope_steps",
                workflow_text.replace(
                    "      - name: Draft PR fast-exit\n",
                    "      - name: Draft PR fast-exit # edited\n",
                    1,
                ),
            ),
            (
                "scope_permissions",
                workflow_text.replace("      actions: read\n", "      actions: read # edited\n", 1),
            ),
            (
                "scope_skip_output",
                workflow_text.replace(
                    "      skip: ${{ steps.gate.outputs.skip }}\n",
                    "      skip: ${{ steps.gate.outputs.skip }} # edited\n",
                    1,
                ),
            ),
            (
                "scope_mismatched_key",
                workflow_text.replace(
                    "      pulumi: ${{ steps.scope.outputs.pulumi }}\n",
                    "      pulumi: ${{ steps.scope.outputs.rust }}\n",
                    1,
                ),
            ),
        )
        for label, edited in global_fail_cases:
            with self.subTest(scope_fail_closed=label):
                h_sha = self._commit_workflow_edit(repo, base_sha, f"fc-{label}", edited)
                res = wf_diff.classify_git_workflow_diff(repo, base_sha, h_sha, "pull_request")
                self.assertTrue(res.fail_closed, f"{label} must fail closed globally")

    def test_gate_job_wiring_and_per_platform_fail_closed(self) -> None:
        repo, base_sha, workflow_text = self._init_check_workflow_workspace_repo()
        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))

        # Isolated lane wiring edit in windows gate job scopes strictly to sentry_sidecar.
        win_wiring_text = workflow_text.replace(
            "          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n",
            "",
            1,
        )
        # Ensure we touched windows (second occurrence) rather than linux (first occurrence).
        first_idx = workflow_text.index("          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n")
        second_idx = workflow_text.index(
            "          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n",
            first_idx + 1,
        )
        win_wiring_text = (
            workflow_text[:second_idx]
            + workflow_text[
                second_idx + len("          SCOPE_SENTRY_SIDECAR: ${{ needs.scope.outputs.sentry_sidecar }}\n") :
            ]
        )
        win_wire_sha = self._commit_workflow_edit(repo, base_sha, "pr-win-sentry-wire", win_wiring_text)
        win_wire_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": win_wire_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(win_wire_out["sentry_sidecar"], "true")
        self.assertEqual(win_wire_out["automation_modules"], expected_check_modules)
        for false_key in ("rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "site"):
            self.assertEqual(win_wire_out[false_key], "false", f"{false_key} should be false")

        # Unrecognized edit in windows gate job fails closed only for Windows.
        win_fc_sha = self._commit_workflow_edit(
            repo, base_sha, "fc-win-gate", self._inject_comment_in_job(workflow_text, "windows")
        )
        win_fc_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": win_fc_sha},
            mode="check",
            include_metadata=True,
        )
        for key in (
            "rust",
            "windows_rust",
            "windows_fault",
            "windows_no_default",
            "e5",
            "doctest",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
        ):
            self.assertEqual(win_fc_out[key], "true", f"windows gate fallback must enable {key}")
        self.assertEqual(win_fc_out["automation_modules"], expected_check_modules)
        for key in (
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
            self.assertEqual(win_fc_out[key], "false", f"windows gate fallback must keep {key}=false")

        # Unrecognized edit in macos gate job fails closed only for macOS.
        mac_fc_sha = self._commit_workflow_edit(
            repo, base_sha, "fc-mac-gate", self._inject_comment_in_job(workflow_text, "macos")
        )
        mac_fc_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": mac_fc_sha},
            mode="check",
            include_metadata=True,
        )
        for key in (
            "rust",
            "macos_rust",
            "macos_specific",
            "macos_fault",
            "macos_no_default",
            "ord_tui",
            "vscode_extension",
        ):
            self.assertEqual(mac_fc_out[key], "true", f"macos gate fallback must enable {key}")
        self.assertEqual(mac_fc_out["automation_modules"], expected_check_modules)
        for key in (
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
            self.assertEqual(mac_fc_out[key], "false", f"macos gate fallback must keep {key}=false")

        # Unrecognized edit in linux gate job fails closed only for Linux (not Windows/macOS).
        lin_fc_sha = self._commit_workflow_edit(
            repo, base_sha, "fc-lin-gate", self._inject_comment_in_job(workflow_text, "linux")
        )
        lin_fc_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": lin_fc_sha},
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
