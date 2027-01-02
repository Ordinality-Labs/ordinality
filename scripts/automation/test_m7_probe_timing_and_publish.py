"""Unit tests for M7 probe timing sidecar aggregation and PR publish reporting."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

from scripts import update_windows_shard_weights as weights_mod
from scripts.automation import publish_shard_weights_pr as publish_mod

ROOT = Path(__file__).resolve().parents[2]
UPDATE_SCRIPT = ROOT / "scripts" / "update-windows-shard-weights.py"
HELPERS_PS1 = ROOT / "scripts" / "check_ps1" / "helpers.ps1"
SHARDING_PS1 = ROOT / "scripts" / "check_ps1" / "sharding.ps1"
CHECK_YML = ROOT / ".github" / "workflows" / "check.yml"
REFRESH_YML = ROOT / ".github" / "workflows" / "refresh-windows-shard-weights.yml"


def _completed(
    cmd: Sequence[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=list(cmd),
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class M7ProbeTimingAggregationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _write_junit(self, rel_path: str) -> Path:
        path = self.tmp_root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            textwrap.dedent(
                """
                <?xml version="1.0" encoding="UTF-8"?>
                <testsuites name="nextest-run" tests="1" failures="0" errors="0" time="10.0">
                  <testsuite name="pqvcs-cli::cli_core_integration" tests="1">
                    <testcase name="prop_verify::case_0" classname="pqvcs-cli::cli_core_integration" time="10.0" />
                  </testsuite>
                </testsuites>
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )
        return path

    def _write_sidecar(self, rel_path: str, payload: object) -> Path:
        path = self.tmp_root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, str):
            path.write_text(payload, encoding="utf-8")
        else:
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
        return path

    def _run_update(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(UPDATE_SCRIPT), *args],
            capture_output=True,
            text=True,
        )

    def test_aggregates_median_m7_probe_timings_from_directory_sidecars(self) -> None:
        junit_dir = self.tmp_root / "junits"
        self._write_junit("junits/run-1/windows-shard-junit-8/windows-shard-8-junit.xml")
        self._write_junit("junits/run-2/windows-shard-junit-8/windows-shard-8-junit.xml")
        self._write_junit("junits/run-3/windows-shard-junit-8/windows-shard-8-junit.xml")
        self._write_sidecar(
            "junits/run-1/windows-shard-junit-8/windows-shard-8-m7-probe-timing.json",
            {"schema_version": 1, "m7_probe_elapsed_secs": 8.42, "shard": 8},
        )
        self._write_sidecar(
            "junits/run-2/windows-shard-junit-8/windows-shard-8-m7-probe-timing.json",
            {"schema_version": 1, "m7_probe_elapsed_secs": 9.15, "shard": 8},
        )
        self._write_sidecar(
            "junits/run-3/windows-shard-junit-8/windows-shard-8-m7-probe-timing.json",
            {"schema_version": 1, "m7_probe_elapsed_secs": 8.78, "shard": 8},
        )

        out_path = self.tmp_root / "windows-shard-weights.json"
        out_path.write_text(
            json.dumps({"schema_version": 1, "m7_probe_overhead_secs": 5.0}),
            encoding="utf-8",
        )
        proc = self._run_update(str(junit_dir), "--output", str(out_path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        # Median of [8.42, 8.78, 9.15] is 8.78.
        self.assertEqual(manifest["m7_probe_overhead_secs"], 8.78)

        # Explicit --m7-probe-overhead overrides sidecar aggregation.
        proc_override = self._run_update(
            str(junit_dir), "--output", str(out_path), "--m7-probe-overhead", "11.25"
        )
        self.assertEqual(proc_override.returncode, 0, proc_override.stdout + proc_override.stderr)
        manifest_override = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest_override["m7_probe_overhead_secs"], 11.25)

    def test_preserves_existing_m7_probe_overhead_when_sidecars_absent_or_invalid(self) -> None:
        junit_dir = self.tmp_root / "invalid_sidecars"
        self._write_junit("invalid_sidecars/run-1/windows-shard-8-junit.xml")
        self._write_sidecar("invalid_sidecars/run-1/bad-m7-probe-timing.json", "{not-json")
        self._write_sidecar(
            "invalid_sidecars/run-1/neg-m7-probe-timing.json",
            {"m7_probe_elapsed_secs": -1.0},
        )
        self._write_sidecar(
            "invalid_sidecars/run-1/bool-m7-probe-timing.json",
            {"m7_probe_elapsed_secs": True},
        )

        out_path = self.tmp_root / "existing-weights.json"
        out_path.write_text(
            json.dumps({"schema_version": 1, "m7_probe_overhead_secs": 9.25}),
            encoding="utf-8",
        )
        proc = self._run_update(str(junit_dir), "--output", str(out_path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["m7_probe_overhead_secs"], 9.25)

    def test_sibling_xml_sidecar_and_linux_macos_omission(self) -> None:
        xml_path = self._write_junit("single/windows-shard-8-junit.xml")
        self._write_sidecar(
            "single/windows-shard-8-m7-probe-timing.json",
            {"schema_version": 1, "m7_probe_elapsed_secs": 9.333},
        )
        discovered = weights_mod.discover_m7_probe_timing_files([xml_path])
        self.assertEqual(len(discovered), 1)
        self.assertEqual(weights_mod.aggregate_m7_probe_timings(discovered), 9.333)

        # Linux and macOS runs remain compatible and omit m7_probe_overhead_secs.
        for platform in ("linux", "macos"):
            out_path = self.tmp_root / f"{platform}-weights.json"
            proc = self._run_update(
                str(xml_path.parent),
                "--platform",
                platform,
                "--output",
                str(out_path),
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            manifest = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertNotIn("m7_probe_overhead_secs", manifest)

    def test_explicit_m7_probe_timing_flag_and_missing_file_error(self) -> None:
        xml_path = self._write_junit("explicit/junit.xml")
        sidecar = self._write_sidecar(
            "sidecars/run-a-m7-probe-timing.json",
            {"elapsed_secs": 10.125},
        )
        out_path = self.tmp_root / "explicit-out.json"
        proc = self._run_update(
            str(xml_path),
            "--m7-probe-timing",
            str(sidecar),
            "--output",
            str(out_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["m7_probe_overhead_secs"], 10.125)

        proc_missing = self._run_update(
            str(xml_path),
            "--m7-probe-timing",
            str(self.tmp_root / "does-not-exist.json"),
            "--output",
            str(out_path),
        )
        self.assertEqual(proc_missing.returncode, 1)
        self.assertIn("M7 probe timing input not found", proc_missing.stderr)

    def test_powershell_and_workflow_m7_timing_contracts(self) -> None:
        helpers_text = HELPERS_PS1.read_text(encoding="utf-8")
        sharding_text = SHARDING_PS1.read_text(encoding="utf-8")
        check_yml_text = CHECK_YML.read_text(encoding="utf-8")
        refresh_yml_text = REFRESH_YML.read_text(encoding="utf-8")

        self.assertIn("function Get-M7ProbeTimingPath", helpers_text)
        self.assertIn('[string]$TimingOutputPath = ""', helpers_text)
        self.assertIn("[System.Diagnostics.Stopwatch]::StartNew()", helpers_text)
        self.assertIn("m7_probe_elapsed_secs = $elapsedSecs", helpers_text)

        self.assertIn("$m7ProbeOverheadMs = [long]9000", sharding_text)
        self.assertIn(
            "Invoke-M7OfflinePreflightProbe -TimingOutputPath (Get-M7ProbeTimingPath $JunitOutput)",
            sharding_text,
        )
        self.assertIn(
            "${{ runner.temp }}/windows-shard-${{ matrix.shard }}-m7-probe-timing.json",
            check_yml_text,
        )
        self.assertIn("Calibrated `m7_probe_overhead_secs`", refresh_yml_text)


class PublishShardWeightsReportingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.gh_output = self.tmp_root / "github_output.txt"
        self.gh_summary = self.tmp_root / "github_summary.md"

    def _parse_outputs(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for line in self.gh_output.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                result[key] = value
        return result

    def test_github_token_create_logs_pr_url_check_trigger_status_and_summary(self) -> None:
        pr_url = "https://github.com/Ordinality-Labs/ordinality/pull/7123"

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"] or cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "create"]:
                return _completed(cmd, stdout=f"{pr_url}\n")
            return _completed(cmd)

        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            action = publish_mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 26.751s)",
                pr_body="Automated refresh body",
                repo="Ordinality-Labs/ordinality",
                app_token="",
                github_token="ghs_job_token",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                runner=runner,
                base_env={},
            )

        self.assertEqual(action, "created")
        self.assertEqual(
            self._parse_outputs(),
            {
                "published": "true",
                "fallback_artifacts": "false",
                "pr_action": "created",
                "token_source": "github_token",
                "checks_auto_triggered": "false",
                "pr_url": pr_url,
                "pr_number": "7123",
            },
        )
        stdout_text = stdout_buf.getvalue()
        self.assertIn(pr_url, stdout_text)
        self.assertIn("checks_auto_triggered=false", stdout_text)
        self.assertIn("::warning title=Shard weights PR requires manual check trigger::", stdout_text)
        self.assertNotIn("Stale shard weights refresh PR", stdout_text)

        summary = self.gh_summary.read_text(encoding="utf-8")
        self.assertIn("### Shard Weights PR Published", summary)
        self.assertIn(f"[#7123]({pr_url})", summary)
        self.assertIn("`github_token`", summary)
        self.assertIn("Close and reopen this PR", summary)
        self.assertIn("29454572", summary)

    def test_github_token_update_emits_stale_pr_warning(self) -> None:
        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="deadbeef\trefs/heads/chore/refresh-windows-shard-weights\n")
            if cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="7123\n")
            return _completed(cmd)

        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            action = publish_mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 26.751s)",
                pr_body="Automated refresh body",
                repo="Ordinality-Labs/ordinality",
                app_token="",
                github_token="ghs_job_token",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                runner=runner,
                base_env={},
            )

        self.assertEqual(action, "updated")
        stdout_text = stdout_buf.getvalue()
        expected_url = "https://github.com/Ordinality-Labs/ordinality/pull/7123"
        self.assertIn(expected_url, stdout_text)
        self.assertIn("::warning title=Stale shard weights refresh PR::", stdout_text)
        outputs = self._parse_outputs()
        self.assertEqual(outputs["pr_url"], expected_url)
        self.assertEqual(outputs["pr_number"], "7123")
        self.assertEqual(outputs["checks_auto_triggered"], "false")

    def test_github_app_create_reports_auto_triggered_checks_without_warning(self) -> None:
        pr_url = "https://github.com/Ordinality-Labs/ordinality/pull/7124"

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"] or cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "create"]:
                return _completed(cmd, stdout=f"{pr_url}\n")
            return _completed(cmd)

        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            action = publish_mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 26.751s)",
                pr_body="Automated refresh body",
                repo="Ordinality-Labs/ordinality",
                app_token="ghs_app_minted",
                github_token="ghs_job_token",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                runner=runner,
                base_env={},
            )

        self.assertEqual(action, "created")
        stdout_text = stdout_buf.getvalue()
        self.assertIn(pr_url, stdout_text)
        self.assertIn("checks_auto_triggered=true", stdout_text)
        self.assertNotIn("::warning", stdout_text)
        summary = self.gh_summary.read_text(encoding="utf-8")
        self.assertIn("`github_app`", summary)
        self.assertIn("`true`", summary)
        self.assertNotIn("Close and reopen", summary)

    def test_pr_create_403_preserves_branch_and_creates_deduplicated_tracking_issue(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            cmd_list = list(cmd)
            calls.append(cmd_list)
            if cmd_list[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd_list[:2] == ["git", "ls-remote"] or cmd_list[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd_list[:3] == ["gh", "pr", "create"]:
                return _completed(
                    cmd,
                    returncode=1,
                    stderr="HTTP 403: GitHub Actions is not permitted to create or approve pull requests.",
                )
            if cmd_list[:3] == ["gh", "issue", "list"]:
                return _completed(cmd, stdout="[]")
            if cmd_list[:3] == ["gh", "issue", "create"]:
                return _completed(
                    cmd,
                    stdout="https://github.com/Ordinality-Labs/ordinality/issues/8101\n",
                )
            return _completed(cmd)

        with contextlib.redirect_stdout(io.StringIO()):
            action = publish_mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 38.874s)",
                pr_body="Automated refresh summary",
                repo="Ordinality-Labs/ordinality",
                github_token="ghs_job_token",
                drift_report="/tmp/windows-shard-weights-drift.json",
                artifact_name="windows-shard-weights-refresh",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                preserve_branch_on_pr_403=True,
                create_fallback_issue=True,
                run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53307257970",
                runner=runner,
                base_env={},
            )

        self.assertEqual(action, "artifact_fallback")
        self.assertFalse(any("--delete" in cmd for cmd in calls))
        outputs = self._parse_outputs()
        self.assertEqual(outputs["fallback_artifacts"], "true")
        self.assertEqual(outputs["branch_preserved"], "true")
        self.assertEqual(
            outputs["compare_url"],
            "https://github.com/Ordinality-Labs/ordinality/compare/main...chore/refresh-windows-shard-weights?expand=1",
        )
        self.assertEqual(outputs["issue_action"], "created")
        self.assertEqual(
            outputs["issue_url"],
            "https://github.com/Ordinality-Labs/ordinality/issues/8101",
        )
        self.assertEqual(outputs["issue_number"], "8101")

        issue_create_cmd = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "create"]][0]
        issue_body = issue_create_cmd[issue_create_cmd.index("--body") + 1]
        for needle in (
            "<!-- ordinality-shard-weights-drift:chore/refresh-windows-shard-weights -->",
            "compare/main...chore/refresh-windows-shard-weights?expand=1",
            "windows-shard-weights-refresh",
            "53307257970",
            "SHARD_WEIGHTS_TOKEN",
        ):
            self.assertIn(needle, issue_body)

        summary = self.gh_summary.read_text(encoding="utf-8")
        self.assertIn("Preserved pushed remote branch", summary)
        self.assertIn("[#8101](https://github.com/Ordinality-Labs/ordinality/issues/8101)", summary)

    def test_pr_create_403_updates_existing_deduplicated_tracking_issue(self) -> None:
        calls: list[list[str]] = []
        marker = "<!-- ordinality-shard-weights-drift:chore/refresh-windows-shard-weights -->"

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            cmd_list = list(cmd)
            calls.append(cmd_list)
            if cmd_list[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd_list[:2] == ["git", "ls-remote"] or cmd_list[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd_list[:3] == ["gh", "pr", "create"]:
                return _completed(
                    cmd,
                    returncode=1,
                    stderr="HTTP 403: GitHub Actions is not permitted to create or approve pull requests.",
                )
            if cmd_list[:3] == ["gh", "issue", "list"]:
                return _completed(
                    cmd,
                    stdout=json.dumps(
                        [
                            {"number": 900, "body": "unrelated issue", "url": "https://github.com/Ordinality-Labs/ordinality/issues/900"},
                            {"number": 8105, "body": f"{marker}\nnewer dup", "url": "https://github.com/Ordinality-Labs/ordinality/issues/8105"},
                            {"number": 8101, "body": f"{marker}\nexisting tracker", "url": "https://github.com/Ordinality-Labs/ordinality/issues/8101"},
                        ]
                    ),
                )
            return _completed(cmd)

        with contextlib.redirect_stdout(io.StringIO()):
            action = publish_mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 38.874s)",
                pr_body="Updated refresh summary",
                repo="Ordinality-Labs/ordinality",
                github_token="ghs_job_token",
                artifact_name="windows-shard-weights-refresh",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                preserve_branch_on_pr_403=True,
                create_fallback_issue=True,
                runner=runner,
                base_env={},
            )

        self.assertEqual(action, "artifact_fallback")
        self.assertFalse(any(cmd[:3] == ["gh", "issue", "create"] for cmd in calls))
        edit_cmds = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "edit"]]
        self.assertEqual(len(edit_cmds), 1)
        self.assertEqual(edit_cmds[0][3], "8101")
        outputs = self._parse_outputs()
        self.assertEqual(outputs["issue_action"], "updated")
        self.assertEqual(outputs["issue_number"], "8101")
        self.assertEqual(
            outputs["issue_url"],
            "https://github.com/Ordinality-Labs/ordinality/issues/8101",
        )


if __name__ == "__main__":
    unittest.main()
