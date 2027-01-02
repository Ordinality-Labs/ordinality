"""Contract tests for the Stitch Loop sync workflow."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import stitch_loop_sync as SYNC
from scripts.automation import test_workflow_concurrency as wf_concurrency
from scripts.automation import workflow_npm_pins_support as npm_pins
from scripts.automation.harness_helpers import extract_indented_block, strip_yaml_scalar

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "stitch_loop_sync.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "stitch-loop-sync.yml"
SCIP_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"


def _extract_trigger_list_field(trigger_block: list[str], key: str) -> list[str]:
    """Extract an inline or block YAML list under a trigger section."""
    inline_re = re.compile(rf"^\s+{re.escape(key)}:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$")
    block_re = re.compile(rf"^(?P<indent>\s+){re.escape(key)}:\s*(?:#.*)?$")
    for idx, line in enumerate(trigger_block):
        inline_match = inline_re.match(line)
        if inline_match:
            return [
                strip_yaml_scalar(item)
                for item in inline_match.group("items").split(",")
                if item.strip()
            ]
        block_match = block_re.match(line)
        if block_match:
            items_block = extract_indented_block(
                trigger_block, idx, len(block_match.group("indent"))
            )
            return [
                strip_yaml_scalar(item_line.strip()[2:])
                for item_line in items_block
                if item_line.strip().startswith("- ")
            ]
    return []


class StitchLoopSyncWorkflowTest(unittest.TestCase):
    def test_workflow_triggers_permissions_and_concurrency_contract(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file(), "missing .github/workflows/stitch-loop-sync.yml")
        text = WORKFLOW_PATH.read_text(encoding="utf-8")

        triggers = wf_concurrency.extract_on_triggers(text)
        self.assertIn("push", triggers)
        self.assertTrue(wf_concurrency.trigger_targets_main(triggers["push"]))
        self.assertIn("workflow_run", triggers)
        self.assertEqual(
            _extract_trigger_list_field(triggers["workflow_run"], "workflows"),
            ["SpannerCG SCIP Index"],
        )
        self.assertEqual(
            _extract_trigger_list_field(triggers["workflow_run"], "types"),
            ["completed"],
        )
        self.assertEqual(
            _extract_trigger_list_field(triggers["workflow_run"], "branches"),
            ["main"],
        )
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("pull_request", triggers)

        # push.paths-ignore must mirror spannercg-scip-index.yml push.paths exactly.
        scip_triggers = wf_concurrency.extract_on_triggers(
            SCIP_WORKFLOW_PATH.read_text(encoding="utf-8")
        )
        scip_paths = _extract_trigger_list_field(scip_triggers["push"], "paths")
        sync_paths_ignore = _extract_trigger_list_field(triggers["push"], "paths-ignore")
        self.assertTrue(scip_paths, "expected non-empty push.paths in spannercg-scip-index.yml")
        self.assertEqual(sync_paths_ignore, scip_paths)

        # Fallback and workflow-loaded indexed code paths in stitch_loop_sync_support must match push.paths.
        support_mod = SYNC._import_support()
        self.assertEqual(list(support_mod.DEFAULT_INDEXED_CODE_PATHS), scip_paths)
        self.assertEqual(list(support_mod.load_indexed_code_paths(ROOT)), scip_paths)

        # Ancestor parity flag must only be enabled on push events (never unconditionally or on workflow_run).
        self.assertIn('if [[ "$EVENT_NAME" == "push" ]]; then\n            extra_args+=(--allow-ancestor-commit)\n          fi', text)
        self.assertEqual(text.count("--allow-ancestor-commit"), 1)

        # Must pass repository main-push concurrency safety contract.
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety(WORKFLOW_PATH.name, text),
            [],
        )

        # Guard sync job on workflow_run success and check out + sync workflow_run.head_sha.
        self.assertIn(
            "if: github.event_name != 'workflow_run' || github.event.workflow_run.conclusion == 'success'",
            text,
        )
        self.assertIn(
            "ref: ${{ github.event_name == 'workflow_run' && github.event.workflow_run.head_sha || github.sha }}",
            text,
        )
        self.assertIn(
            "TARGET_COMMIT_SHA: ${{ github.event_name == 'workflow_run' && github.event.workflow_run.head_sha || github.sha }}",
            text,
        )
        self.assertIn('--commit-sha "$TARGET_COMMIT_SHA"', text)

        # Single consolidated job with one checkout (fetch-depth: 5) and offline preflight before live sync.
        self.assertEqual(text.count("uses: actions/checkout@"), 1)
        self.assertIn("fetch-depth: 5", text)
        self.assertIn("--skip-doc-drift-check", text)
        self.assertIn("--wait-for-index-seconds", text)
        self.assertIn("--poll-interval-seconds", text)
        preflight_pos = text.find("python3 scripts/automation/stitch_snapshot.py check")
        live_sync_pos = text.find("python3 scripts/stitch_loop_sync.py")
        self.assertNotEqual(preflight_pos, -1, "expected offline stitch_snapshot.py check step")
        self.assertNotEqual(live_sync_pos, -1, "expected live stitch_loop_sync.py step")
        self.assertLess(preflight_pos, live_sync_pos)

        # Job-level concurrency coalesces idempotent main updates with cancel-in-progress: true.
        configs = wf_concurrency.extract_concurrency_configs(text)
        job_configs = [c for c in configs if c.scope.startswith("job:")]
        self.assertEqual(len(job_configs), 1, "expected single job-level concurrency block")
        self.assertEqual(job_configs[0].cancel_in_progress, "true")
        self.assertEqual(job_configs[0].group, "stitch-loop-sync-${{ github.ref }}")

        # Top-level least-privilege permission, job-level OIDC permission, and fork gate.
        self.assertIn("permissions:\n  contents: read\n", text)
        self.assertIn("id-token: write", text)
        self.assertIn("github.repository == 'Ordinality-Labs/ordinality'", text)
        self.assertIn("scripts/stitch_loop_sync.py", text)
        self.assertEqual(
            text.count("SPANNERCG_IGNORE_FILE: ${{ vars.SPANNERCG_IGNORE_FILE || '.spannercgignore' }}"),
            1,
            "live sync job must forward SPANNERCG_IGNORE_FILE",
        )

        # Unified SPANNERCG_API_URL & STITCH_API_URL lookup (secrets || vars) and no hardcoded default URL.
        self.assertIn("secrets.SPANNERCG_API_URL != '' || vars.SPANNERCG_API_URL != ''", text)
        self.assertIn("secrets.SPANNERCG_API_URL || vars.SPANNERCG_API_URL", text)
        self.assertIn("secrets.STITCH_API_URL != '' || vars.STITCH_API_URL != ''", text)
        self.assertIn("secrets.STITCH_API_URL || vars.STITCH_API_URL", text)
        self.assertNotIn("https://stitch.googleapis.com/v1/snapshots", SCRIPT_PATH.read_text(encoding="utf-8"))
        self.assertFalse(hasattr(SYNC, "DEFAULT_STITCH_API_URL"))
        self.assertIn("::warning::", text)
        self.assertIn("$GITHUB_STEP_SUMMARY", text)

    def test_workflow_supports_keyless_wif_spannercg_cli_fallback(self) -> None:
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertEqual(wf_text.count("google-github-actions/auth@"), 1)
        self.assertIn("actions/cache@", wf_text)
        self.assertIn("save-always: true", wf_text)
        self.assertIn("hashFiles('.github/npm-tools/package-lock.json')", wf_text)
        self.assertIn("npm --prefix .github/npm-tools ci --ignore-scripts", wf_text)
        self.assertIn('status_source="cli"', wf_text)
        self.assertNotIn("GCP_WIF_INDEX_SERVICE_ACCOUNT", wf_text)
        self.assertNotIn("spannercg sync", wf_text)
        self.assertNotIn("sync --no-local-state", wf_text)
        self.assertNotIn("spannercg_index_enabled", wf_text)
        self.assertIn("vars.GCP_WIF_SERVICE_ACCOUNT", wf_text)
        self.assertIn("steps.gate.outputs.spannercg_status_enabled == 'true'", wf_text)
        self.assertIn("STITCH_PUBLISH_ENABLED: ${{ steps.gate.outputs.stitch_publish_enabled }}", wf_text)
        self.assertIn('if [[ "$STITCH_PUBLISH_ENABLED" == "true" ]]; then', wf_text)
        self.assertIn('trap \'rm -f "${GOOGLE_GHA_CREDS_PATH:-}"\' EXIT', wf_text)
        self.assertIn("SPANNER_DISABLE_BUILTIN_METRICS: 'true'", wf_text)
        self.assertIn("steps.spannercg_cli_cache.outputs.cache-hit != 'true'", wf_text)
        self.assertIn(".github/npm-tools/node_modules/.bin/spannercg", wf_text)
        self.assertNotIn("npx --yes", wf_text)
        self.assertNotIn("npm install", wf_text)
        install_pos = wf_text.find("Install SpannerCG CLI")
        auth_pos = wf_text.find("google-github-actions/auth@")
        status_pos = wf_text.find("Query SpannerCG status via CLI")
        self.assertNotEqual(install_pos, -1)
        self.assertNotEqual(auth_pos, -1)
        self.assertNotEqual(status_pos, -1)
        self.assertLess(install_pos, auth_pos)
        self.assertLess(auth_pos, status_pos)

    def test_all_workflows_forbid_unpinned_npm_cli_installs(self) -> None:
        npm_pins.assert_workflows_forbid_unpinned_npm_installs(
            self, ROOT / ".github" / "workflows"
        )
        npm_pins.assert_npm_tools_lockfile_pins(self, ROOT)
        # Verify the contract guard catches regressions and permits locked invocations.
        self.assertTrue(
            npm_pins.find_unpinned_workflow_npm_violations(
                "regression.yml", "          npx --yes ovsx@0.10.10 publish\n"
            )
        )
        self.assertTrue(
            npm_pins.find_unpinned_workflow_npm_violations(
                "regression.yml", "          npx -y @google-cloud/spannercg@0.1.19 status\n"
            )
        )
        self.assertTrue(
            npm_pins.find_unpinned_workflow_npm_violations(
                "regression.yml", "          npm install --prefix ~/.cache/cli foo@1.0.0\n"
            )
        )
        self.assertEqual(
            npm_pins.find_unpinned_workflow_npm_violations(
                "ok.yml",
                "          npm --prefix .github/npm-tools ci --ignore-scripts\n"
                "          npx --no-install ovsx publish\n",
            ),
            [],
        )

    @staticmethod
    def _extract_step_bash_script(step_name: str) -> str:
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        lines = wf_text.splitlines()
        in_step = False
        in_run = False
        script_lines: list[str] = []
        run_indent = 0
        for line in lines:
            if not in_step:
                if line.strip() == f"- name: {step_name}":
                    in_step = True
                continue
            if not in_run:
                if line.strip() == "run: |":
                    in_run = True
                    run_indent = len(line) - len(line.lstrip())
                continue
            if line.strip() == "":
                script_lines.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= run_indent:
                break
            script_lines.append(line[run_indent + 2 :])
        assert script_lines, f"failed to extract {step_name} bash script"
        return "\n".join(script_lines) + "\n"

    @classmethod
    def _extract_gate_bash_script(cls) -> str:
        return cls._extract_step_bash_script("Check live sync credentials")

    def test_workflow_gate_splits_spannercg_and_stitch_capabilities_and_fails_closed(self) -> None:
        if os.name == "nt":
            self.skipTest("bash workflow gate execution test is POSIX-only")
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("HAS_SPANNERCG_TOKEN: ${{ secrets.SPANNERCG_ACCESS_TOKEN != '' }}", wf_text)
        self.assertNotIn("HAS_WIF_INDEX_SA", wf_text)
        self.assertIn("WORKFLOW_RUN_BRANCH: ${{ github.event.workflow_run.head_branch || '' }}", wf_text)
        self.assertIn("ENFORCE_PUSH: ${{ vars.STITCH_SYNC_ENFORCE_PUSH || '' }}", wf_text)
        self.assertIn("DISPATCH_MODE: ${{ inputs.mode || '' }}", wf_text)
        self.assertIn("HAS_STITCH_URL: ${{ secrets.STITCH_API_URL != '' || vars.STITCH_API_URL != '' }}", wf_text)
        self.assertIn("STITCH_API_URL: ${{ secrets.STITCH_API_URL || vars.STITCH_API_URL }}", wf_text)

        gate_script = self._extract_gate_bash_script()
        cases = (
            (
                "schedule_missing_all_secrets_fails_closed",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=false", "stitch_publish_enabled=false"),
                ("SPANNERCG_API_URL", "SPANNERCG_ACCESS_TOKEN"),
                None,
            ),
            (
                "workflow_dispatch_missing_spannercg_token_in_secrets_mode",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_MODE": "dry-run",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=false", "stitch_publish_enabled=false"),
                ("SPANNERCG_ACCESS_TOKEN",),
                None,
            ),
            (
                "push_missing_spannercg_credentials_fails_closed_even_without_enforce_push",
                {
                    "EVENT_NAME": "push",
                    "REF_NAME": "refs/heads/main",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "true",
                },
                1,
                ("spannercg_status_enabled=false", "stitch_publish_enabled=true"),
                ("SPANNERCG_ACCESS_TOKEN",),
                None,
            ),
            (
                "push_oidc_missing_read_sa_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "REF_NAME": "refs/heads/main",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=false", "stitch_publish_enabled=false"),
                ("GCP_WIF_SERVICE_ACCOUNT",),
                None,
            ),
            (
                "secrets_mode_schedule_succeeds_without_stitch_credentials",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_SA": "false",
                    "HAS_SPANNERCG_URL": "true",
                    "HAS_SPANNERCG_TOKEN": "true",
                    "HAS_STITCH_KEY": "false",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                (),
                None,
            ),
            (
                "oidc_mode_schedule_succeeds_with_read_sa_only",
                {
                    "EVENT_NAME": "schedule",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                (),
                None,
            ),
            (
                "push_without_stitch_url_runs_status_and_dry_run_fallback",
                {
                    "EVENT_NAME": "push",
                    "REF_NAME": "refs/heads/main",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                ("STITCH_API_URL",),
                "::warning::",
            ),
            (
                "push_enforced_missing_stitch_url_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "REF_NAME": "refs/heads/main",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                ("STITCH_API_URL",),
                "::error::",
            ),
            (
                "workflow_dispatch_update_missing_stitch_url_fails_closed",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_MODE": "update",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                ("STITCH_API_URL",),
                "::error::",
            ),
            (
                "workflow_dispatch_dry_run_without_stitch_url_succeeds",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_MODE": "dry-run",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                (),
                None,
            ),
            (
                "push_with_all_credentials_enables_status_and_stitch_publish",
                {
                    "EVENT_NAME": "push",
                    "REF_NAME": "refs/heads/main",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "true",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=true"),
                (),
                None,
            ),
            (
                "workflow_run_main_with_all_credentials_enables_status_and_stitch_publish",
                {
                    "EVENT_NAME": "workflow_run",
                    "REF_NAME": "refs/heads/main",
                    "WORKFLOW_RUN_BRANCH": "main",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "true",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=true"),
                (),
                None,
            ),
            (
                "workflow_run_main_without_stitch_url_runs_dry_run_fallback",
                {
                    "EVENT_NAME": "workflow_run",
                    "REF_NAME": "refs/heads/main",
                    "WORKFLOW_RUN_BRANCH": "main",
                    "ENFORCE_PUSH": "",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                ("STITCH_API_URL",),
                "::warning::",
            ),
            (
                "workflow_run_main_enforced_missing_stitch_url_fails_closed",
                {
                    "EVENT_NAME": "workflow_run",
                    "REF_NAME": "refs/heads/main",
                    "WORKFLOW_RUN_BRANCH": "main",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "true",
                    "HAS_STITCH_URL": "false",
                },
                1,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                ("STITCH_API_URL",),
                "::error::",
            ),
            (
                "workflow_run_non_main_branch_does_not_publish",
                {
                    "EVENT_NAME": "workflow_run",
                    "REF_NAME": "refs/heads/main",
                    "WORKFLOW_RUN_BRANCH": "feature/other",
                    "ENFORCE_PUSH": "true",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_SA": "true",
                    "HAS_SPANNERCG_URL": "false",
                    "HAS_SPANNERCG_TOKEN": "false",
                    "HAS_STITCH_KEY": "false",
                    "HAS_STITCH_URL": "false",
                },
                0,
                ("spannercg_status_enabled=true", "stitch_publish_enabled=false"),
                (),
                None,
            ),
        )
        for label, extra_env, expected_rc, expected_outputs, expected_missing, expected_annotation in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                gh_out = Path(tmp) / "github_output.txt"
                gh_sum = Path(tmp) / "github_summary.md"
                gh_out.write_text("", encoding="utf-8")
                gh_sum.write_text("", encoding="utf-8")
                proc = subprocess.run(
                    ["bash", "-c", gate_script],
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "GITHUB_OUTPUT": str(gh_out),
                        "GITHUB_STEP_SUMMARY": str(gh_sum),
                        **extra_env,
                    },
                    check=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(proc.returncode, expected_rc, proc.stdout + proc.stderr)
                out_text = gh_out.read_text(encoding="utf-8")
                sum_text = gh_sum.read_text(encoding="utf-8")
                self.assertNotIn("spannercg_index_enabled", out_text)
                for expected_output in expected_outputs:
                    self.assertIn(expected_output, out_text)
                for key in expected_missing:
                    self.assertIn(key, sum_text)
                if expected_rc != 0:
                    self.assertIn("::error::", proc.stdout)
                if expected_annotation is not None:
                    self.assertIn(expected_annotation, proc.stdout)

    def test_workflow_push_diff_gate_ordering_cache_save_always_and_behavior(self) -> None:
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")

        preflight_pos = wf_text.find("- name: Run offline snapshot and doc-drift checks")
        push_gate_pos = wf_text.find("- name: Gate push sync on indexed code path diffs")
        cred_gate_pos = wf_text.find("- name: Check live sync credentials")
        node_pos = wf_text.find("- name: Set up Node.js for SpannerCG CLI")
        cache_pos = wf_text.find("- name: Cache SpannerCG CLI")
        auth_pos = wf_text.find("- name: Authenticate to Google Cloud for SpannerCG CLI")
        sync_pos = wf_text.find("- name: Run Stitch Loop sync")
        self.assertGreater(push_gate_pos, preflight_pos)
        self.assertLess(push_gate_pos, cred_gate_pos)
        self.assertLess(cred_gate_pos, node_pos)
        self.assertLess(node_pos, cache_pos)
        self.assertLess(cache_pos, auth_pos)
        self.assertLess(auth_pos, sync_pos)

        self.assertIn("id: push_diff_gate", wf_text)
        self.assertIn("if: github.event_name == 'push'", wf_text)
        self.assertGreaterEqual(
            wf_text.count("steps.push_diff_gate.outputs.skip_for_scip != 'true'"),
            7,
            "all downstream steps after push_diff_gate must honor skip_for_scip",
        )
        # Ensure save-always: true is attached specifically to Cache SpannerCG CLI.
        cache_block = wf_text[cache_pos:wf_text.find("- name: Install SpannerCG CLI")]
        self.assertIn("save-always: true", cache_block)

        if os.name == "nt":
            self.skipTest("bash push-diff gate execution test is POSIX-only")

        gate_script = self._extract_step_bash_script("Gate push sync on indexed code path diffs")
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Bot",
            "GIT_AUTHOR_EMAIL": "test-bot@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "Test Bot",
            "GIT_COMMITTER_EMAIL": "test-bot@users.noreply.github.com",
        }

        def _commit_files(repo_dir: Path, files: dict[str, str], msg: str) -> str:
            for rel, content in files.items():
                path = repo_dir / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            subprocess.run(["git", "commit", "-m", msg], cwd=str(repo_dir), env=git_env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            base_sha = _commit_files(repo, {"README.md": "# Initial\n"}, "chore: init")
            docs_sha = _commit_files(repo, {"README.md": "# Docs only\n", ".github/workflows/other.yml": "name: other\n"}, "docs: update readme")
            mixed_sha = _commit_files(
                repo,
                {"scripts/automation/sample.py": "x = 1\n", ".github/workflows/other.yml": "name: mixed\n"},
                "feat: mixed commit",
            )

            cases = (
                ("non_code_push_proceeds", "push", base_sha, docs_sha, "skip_for_scip=false", False),
                ("mixed_push_skips_for_scip", "push", docs_sha, mixed_sha, "skip_for_scip=true", True),
                ("shallow_or_forced_fallback_uses_head_parent", "push", "a" * 40, mixed_sha, "skip_for_scip=true", True),
                ("workflow_run_never_skips", "workflow_run", docs_sha, mixed_sha, "skip_for_scip=false", False),
                ("schedule_never_skips", "schedule", docs_sha, mixed_sha, "skip_for_scip=false", False),
                ("workflow_dispatch_never_skips", "workflow_dispatch", docs_sha, mixed_sha, "skip_for_scip=false", False),
            )
            for label, event_name, before_sha, head_sha, expected_out, expect_summary in cases:
                with self.subTest(case=label):
                    subprocess.run(["git", "checkout", "--quiet", head_sha], cwd=str(repo), check=True)
                    gh_out = tmp_path / f"out-{label}.txt"
                    gh_sum = tmp_path / f"sum-{label}.md"
                    gh_out.write_text("", encoding="utf-8")
                    gh_sum.write_text("", encoding="utf-8")
                    proc = subprocess.run(
                        ["bash", "-c", gate_script],
                        cwd=str(repo),
                        env={
                            "PATH": os.environ.get("PATH", ""),
                            "PYTHONPATH": str(ROOT),
                            "GITHUB_OUTPUT": str(gh_out),
                            "GITHUB_STEP_SUMMARY": str(gh_sum),
                            "EVENT_NAME": event_name,
                            "BEFORE_SHA": before_sha,
                            "HEAD_SHA": head_sha,
                        },
                        check=False,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn(expected_out, gh_out.read_text(encoding="utf-8"))
                    summary_text = gh_sum.read_text(encoding="utf-8")
                    if expect_summary:
                        self.assertIn("SKIPPED", summary_text)
                        self.assertIn("scripts/automation/sample.py", summary_text)
                    else:
                        self.assertEqual(summary_text, "")


if __name__ == "__main__":
    unittest.main()
