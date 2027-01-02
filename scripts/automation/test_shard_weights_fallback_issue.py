"""Offline unit tests for scripts/automation/shard_weights_fallback_issue.py."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

try:
    from scripts.automation import shard_weights_fallback_issue as mod
except ModuleNotFoundError:
    import shard_weights_fallback_issue as mod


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


class ShardWeightsFallbackIssueTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.gh_output = self.tmp_root / "github_output.txt"
        self.gh_summary = self.tmp_root / "github_summary.md"

    def test_build_compare_url_quotes_branches_and_handles_empty_inputs(self) -> None:
        url = mod.build_compare_url(
            server_url="https://github.com/",
            repo="Ordinality-Labs/ordinality",
            base_branch="main",
            branch="chore/refresh-windows-shard-weights",
        )
        self.assertEqual(
            url,
            "https://github.com/Ordinality-Labs/ordinality/compare/main...chore/refresh-windows-shard-weights?expand=1",
        )
        self.assertEqual(
            mod.build_compare_url(server_url="https://github.com", repo="", base_branch="main", branch="b"),
            "",
        )

    def test_creates_tracking_issue_when_none_open(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), dict(env) if env is not None else None))
            if cmd[:3] == ["gh", "issue", "list"]:
                return _completed(cmd, stdout="[]")
            if cmd[:3] == ["gh", "issue", "create"]:
                return _completed(
                    cmd,
                    stdout="https://github.com/Ordinality-Labs/ordinality/issues/8101\n",
                )
            return _completed(cmd)

        compare_url = (
            "https://github.com/Ordinality-Labs/ordinality/compare/"
            "main...chore/refresh-windows-shard-weights?expand=1"
        )
        res = mod.reconcile_fallback_issue(
            platform="windows",
            repo="Ordinality-Labs/ordinality",
            max_drift_secs="38.874",
            changed_keys="2511",
            artifact_name="windows-shard-weights-refresh",
            branch="chore/refresh-windows-shard-weights",
            compare_url=compare_url,
            run_url="https://github.com/Ordinality-Labs/ordinality/actions/runs/53307257970",
            drift_threshold_secs="5.0",
            token="ghs_issues_write",
            github_output=self.gh_output,
            github_step_summary=self.gh_summary,
            runner=runner,
            base_env={},
        )
        self.assertEqual(res.action, "created")
        self.assertEqual(res.issue_number, "8101")
        self.assertEqual(
            res.issue_url,
            "https://github.com/Ordinality-Labs/ordinality/issues/8101",
        )
        create_cmd, create_env = calls[-1]
        self.assertEqual(create_cmd[:3], ["gh", "issue", "create"])
        self.assertEqual((create_env or {}).get("GH_TOKEN"), "ghs_issues_write")
        body = create_cmd[create_cmd.index("--body") + 1]
        for needle in (
            "<!-- ordinality-shard-weights-fallback:windows -->",
            "38.874s",
            "2511",
            "windows-shard-weights-refresh",
            compare_url,
            "SHARD_WEIGHTS_APP_ID",
        ):
            self.assertIn(needle, body)
        self.assertIn("issue_action=created", self.gh_output.read_text(encoding="utf-8"))
        self.assertIn("#8101", self.gh_summary.read_text(encoding="utf-8"))

    def test_updates_existing_open_tracking_issue_without_duplicating(self) -> None:
        calls: list[list[str]] = []
        existing_issues = [
            {
                "number": 9002,
                "title": "[ci] Shard weights PR publication fallback (macOS)",
                "body": "<!-- ordinality-shard-weights-fallback:macos -->\nolder body",
            },
            {
                "number": 9001,
                "title": "[ci] Shard weights PR publication fallback (Linux)",
                "body": "other platform",
            },
        ]

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["gh", "issue", "list"]:
                return _completed(cmd, stdout=json.dumps(existing_issues))
            if cmd[:3] == ["gh", "issue", "edit"]:
                return _completed(cmd, stdout="")
            return _completed(cmd)

        res = mod.reconcile_fallback_issue(
            platform="macos",
            repo="Ordinality-Labs/ordinality",
            max_drift_secs="6.334",
            changed_keys="2713",
            artifact_name="macos-shard-weights-refresh",
            branch="chore/refresh-macos-shard-weights",
            compare_url="",
            token="ghs_issues_write",
            github_output=self.gh_output,
            github_step_summary=self.gh_summary,
            runner=runner,
            base_env={},
        )
        self.assertEqual(res.action, "updated")
        self.assertEqual(res.issue_number, "9002")
        self.assertEqual(calls[-1][:4], ["gh", "issue", "edit", "9002"])
        self.assertFalse(any(cmd[:3] == ["gh", "issue", "create"] for cmd in calls))
        body = calls[-1][calls[-1].index("--body") + 1]
        self.assertIn("Branch could not be pushed", body)

    def test_cli_main_invokes_reconcile_and_handles_runtime_error(self) -> None:
        original = mod.reconcile_fallback_issue

        def fake_ok(**kwargs: object) -> mod.FallbackIssueResult:
            self.assertEqual(kwargs["platform"], "linux")
            self.assertEqual(kwargs["max_drift_secs"], "7.853")
            return mod.FallbackIssueResult(
                action="created",
                issue_number="77",
                issue_url="https://github.com/Ordinality-Labs/ordinality/issues/77",
            )

        mod.reconcile_fallback_issue = fake_ok  # type: ignore[assignment]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = mod.main(
                    [
                        "--platform", "linux",
                        "--repo", "Ordinality-Labs/ordinality",
                        "--max-drift", "7.853",
                        "--changed-keys", "851",
                        "--artifact-name", "linux-shard-weights-refresh",
                        "--branch", "chore/refresh-linux-shard-weights",
                    ]
                )
        finally:
            mod.reconcile_fallback_issue = original
        self.assertEqual(rc, 0)

    def test_workflow_app_credential_health_guardrail_runs_unconditionally_and_warns_on_dispatch(
        self,
    ) -> None:
        workflow_path = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "refresh-windows-shard-weights.yml"
        )
        text = workflow_path.read_text(encoding="utf-8")
        parts = text.split("id: app_credentials")
        self.assertEqual(len(parts), 4)
        for job_idx, part in enumerate(parts[1:], start=1):
            step_block = part.split("- name: Mint GitHub App token", 1)[0]
            self.assertNotIn("if:", step_block.split("shell: bash", 1)[0])
            script = step_block.split("run: |\n", 1)[1]
            lines = [line[10:] if line.startswith("          ") else line for line in script.splitlines()]
            bash_script = "\n".join(lines).strip() + "\n"

            out_file = self.tmp_root / f"out_{job_idx}.txt"
            summary_file = self.tmp_root / f"summary_{job_idx}.md"
            proc = subprocess.run(
                ["bash", "-c", bash_script],
                env={
                    "PATH": "/usr/bin:/bin",
                    "HAS_APP_ID": "false",
                    "HAS_APP_PRIVATE_KEY": "false",
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(out_file.read_text(encoding="utf-8").strip(), "has_app_credentials=false")
            self.assertIn("::warning title=", proc.stdout)
            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("### GitHub App Credential Health", summary)
            self.assertIn("`SHARD_WEIGHTS_APP_ID`: **missing**", summary)
            self.assertIn("`SHARD_WEIGHTS_APP_PRIVATE_KEY`: **missing**", summary)


if __name__ == "__main__":
    unittest.main()
