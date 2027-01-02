"""Offline unit tests for scripts/automation/publish_shard_weights_pr.py."""

from __future__ import annotations

import base64
import contextlib
import io
import subprocess
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

try:
    from scripts.automation import publish_shard_weights_pr as mod
except ModuleNotFoundError:
    import publish_shard_weights_pr as mod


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


class PublishShardWeightsPrTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.gh_output = self.tmp_root / "github_output.txt"
        self.gh_summary = self.tmp_root / "github_summary.md"

    def _parse_outputs(self) -> dict[str, str]:
        if not self.gh_output.is_file():
            return {}
        result: dict[str, str] = {}
        for line in self.gh_output.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                result[key] = value
        return result

    def test_preflight_allows_publish_when_app_token_present(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            return _completed(cmd)

        res = mod.preflight_pr_permission(
            repo="Ordinality-Labs/ordinality",
            app_token="ghs_app_token_123",
            github_token="ghs_default_token",
            runner=runner,
        )
        self.assertTrue(res.can_publish)
        self.assertEqual(res.token, "ghs_app_token_123")
        self.assertEqual(res.token_source, "github_app")
        self.assertEqual(calls, [])

    def test_preflight_allows_github_token_without_admin_workflow_permissions_probe(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            return _completed(cmd)

        res = mod.preflight_pr_permission(
            repo="Ordinality-Labs/ordinality",
            app_token="",
            github_token="ghs_default_token",
            runner=runner,
        )
        self.assertTrue(res.can_publish)
        self.assertEqual(res.token, "ghs_default_token")
        self.assertEqual(res.token_source, "github_token")
        self.assertEqual(calls, [])

    def test_preflight_fails_closed_when_tokens_or_repo_missing(self) -> None:
        empty_tokens = mod.preflight_pr_permission(
            repo="Ordinality-Labs/ordinality",
            app_token="",
            github_token="",
        )
        self.assertFalse(empty_tokens.can_publish)
        self.assertEqual(empty_tokens.token, "")
        self.assertEqual(empty_tokens.token_source, "none")

        empty_repo = mod.preflight_pr_permission(
            repo="",
            app_token="",
            github_token="ghs_default_token",
        )
        self.assertFalse(empty_repo.can_publish)
        self.assertEqual(empty_repo.token, "")
        self.assertEqual(empty_repo.token_source, "github_token")

    def test_build_git_auth_env_preserves_existing_git_config_entries(self) -> None:
        base_env = {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "false",
        }
        env = mod.build_git_auth_env(
            "ghs_secret_token",
            base_env=base_env,
            server_url="https://github.com/",
        )
        self.assertEqual(env["GIT_CONFIG_COUNT"], "3")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "core.fsmonitor")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "false")
        self.assertEqual(env["GIT_CONFIG_KEY_1"], "http.https://github.com/.extraheader")
        self.assertEqual(env["GIT_CONFIG_VALUE_1"], "")
        self.assertEqual(env["GIT_CONFIG_KEY_2"], "http.https://github.com/.extraheader")
        expected_b64 = base64.b64encode(b"x-access-token:ghs_secret_token").decode("ascii")
        self.assertEqual(env["GIT_CONFIG_VALUE_2"], f"AUTHORIZATION: basic {expected_b64}")

    def test_no_diff_skips_preflight_push_and_artifact_fallback(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            return _completed(cmd, returncode=0)

        action = mod.publish_shard_weights_pr(
            manifest=".config/windows-shard-weights.json",
            branch="chore/refresh-windows-shard-weights",
            commit_message="chore(ci): refresh windows shard weights",
            pr_title="chore(ci): refresh Windows shard weights (max drift 12.0s)",
            pr_body="body",
            repo="Ordinality-Labs/ordinality",
            app_token="",
            github_token="ghs_default",
            github_output=self.gh_output,
            github_step_summary=self.gh_summary,
            runner=runner,
        )
        self.assertEqual(action, "no_diff")
        self.assertEqual(calls, [["git", "diff", "--quiet", "--", ".config/windows-shard-weights.json"]])
        self.assertEqual(
            self._parse_outputs(),
            {"published": "false", "fallback_artifacts": "false", "pr_action": "no_diff"},
        )
        self.assertFalse(self.gh_summary.exists())

    def test_artifact_fallback_skips_git_push_when_no_token_available(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            raise AssertionError(f"Unexpected command during fallback: {cmd}")

        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            action = mod.publish_shard_weights_pr(
                manifest=".config/windows-shard-weights.json",
                branch="chore/refresh-windows-shard-weights",
                commit_message="chore(ci): refresh windows shard weights",
                pr_title="chore(ci): refresh Windows shard weights (max drift 63.735s)",
                pr_body="body",
                repo="Ordinality-Labs/ordinality",
                app_token="",
                github_token="",
                drift_report="/tmp/windows-shard-weights-drift.json",
                artifact_name="windows-shard-weights-refresh",
                github_output=self.gh_output,
                github_step_summary=self.gh_summary,
                runner=runner,
            )
        self.assertEqual(action, "artifact_fallback")
        self.assertIn("::warning title=Shard weights PR publication fallback::", stdout_buf.getvalue())
        self.assertFalse(any(cmd[:2] == ["git", "push"] for cmd in calls))
        self.assertFalse(any(cmd[:2] == ["git", "commit"] for cmd in calls))
        self.assertEqual(
            self._parse_outputs(),
            {"published": "false", "fallback_artifacts": "true", "pr_action": "artifact_fallback"},
        )
        summary = self.gh_summary.read_text(encoding="utf-8")
        self.assertIn("SHARD_WEIGHTS_APP_ID", summary)
        self.assertIn("SHARD_WEIGHTS_APP_PRIVATE_KEY", summary)
        self.assertIn("contents: write", summary)
        self.assertIn("pull-requests: write", summary)
        self.assertIn("windows-shard-weights-refresh", summary)
        self.assertIn("chore/refresh-windows-shard-weights", summary)

    def _call_publish(
        self,
        runner: mod.CommandRunner,
        *,
        manifest: str = ".config/windows-shard-weights.json",
        branch: str = "chore/refresh-windows-shard-weights",
        pr_body: str = "Automated refresh body",
        app_token: str = "",
        github_token: str = "ghs_job_scoped_token",
        drift_report: str | None = None,
        artifact_name: str | None = None,
        preserve_branch_on_pr_403: bool = False,
    ) -> str:
        return mod.publish_shard_weights_pr(
            manifest=manifest, branch=branch, commit_message="chore(ci): refresh shard weights",
            pr_title="chore(ci): refresh shard weights", pr_body=pr_body,
            repo="Ordinality-Labs/ordinality", app_token=app_token, github_token=github_token,
            drift_report=drift_report, artifact_name=artifact_name,
            github_output=self.gh_output, github_step_summary=self.gh_summary,
            preserve_branch_on_pr_403=preserve_branch_on_pr_403, runner=runner, base_env={},
        )

    def test_github_token_pushes_branch_creates_pr_and_appends_retrigger_note(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), dict(env) if env is not None else None))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"] or cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            return _completed(cmd, returncode=0)

        action = self._call_publish(runner)
        self.assertEqual(action, "created")
        self.assertEqual(
            self._parse_outputs(),
            {"published": "true", "fallback_artifacts": "false", "pr_action": "created", "token_source": "github_token", "checks_auto_triggered": "false"},
        )
        self.assertFalse(any(cmd[:2] == ["gh", "api"] for cmd, _ in calls))
        pr_create_cmd, pr_create_env = calls[-1]
        self.assertEqual(pr_create_cmd[:3], ["gh", "pr", "create"])
        self.assertEqual((pr_create_env or {}).get("GH_TOKEN"), "ghs_job_scoped_token")
        pr_body = pr_create_cmd[pr_create_cmd.index("--body") + 1]
        self.assertTrue(pr_body.startswith("Automated refresh body\n\n"))
        for needle in ("GITHUB_TOKEN", "pull_request", "close and reopen", "29454572"):
            self.assertIn(needle, pr_body)

    def test_pr_create_403_deletes_newly_pushed_branch_and_falls_back(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"] or cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "create"]:
                return _completed(
                    cmd,
                    returncode=1,
                    stderr="pull request create failed: HTTP 403: GitHub Actions is not permitted to create or approve pull requests.",
                )
            return _completed(cmd, returncode=0)

        with contextlib.redirect_stdout(io.StringIO()):
            action = self._call_publish(
                runner,
                drift_report="/tmp/windows-shard-weights-drift.json",
                artifact_name="windows-shard-weights-refresh",
            )
        self.assertEqual(action, "artifact_fallback")
        self.assertEqual(
            self._parse_outputs(),
            {"published": "false", "fallback_artifacts": "true", "pr_action": "artifact_fallback"},
        )
        self.assertIn(
            ["git", "push", "origin", "--delete", "chore/refresh-windows-shard-weights"],
            calls,
        )
        summary = self.gh_summary.read_text(encoding="utf-8")
        for needle in (
            "Deleted newly pushed remote branch",
            "Allow GitHub Actions to create and approve pull requests",
            "SHARD_WEIGHTS_APP_ID",
            "windows-shard-weights-refresh",
        ):
            self.assertIn(needle, summary)

    def test_pr_create_403_preserves_preexisting_remote_branch(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="deadbeef1234567890abcdef1234567890abcdef\trefs/heads/chore/refresh-linux-shard-weights\n")
            if cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "create"]:
                return _completed(
                    cmd,
                    returncode=1,
                    stderr="GraphQL: GitHub Actions is not permitted to create or approve pull requests.",
                )
            return _completed(cmd, returncode=0)

        with contextlib.redirect_stdout(io.StringIO()):
            action = self._call_publish(
                runner,
                manifest=".config/linux-shard-weights.json",
                branch="chore/refresh-linux-shard-weights",
            )
        self.assertEqual(action, "artifact_fallback")
        self.assertFalse(any("--delete" in cmd for cmd in calls))
        self.assertEqual(self._parse_outputs()["fallback_artifacts"], "true")

    def test_git_push_403_falls_back_cleanly_for_read_only_callers(self) -> None:
        calls: list[list[str]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="")
            if cmd[:2] == ["git", "push"]:
                return _completed(
                    cmd,
                    returncode=1,
                    stderr="remote: Permission to Ordinality-Labs/ordinality.git denied.\nfatal: The requested URL returned error: 403",
                )
            return _completed(cmd, returncode=0)

        with contextlib.redirect_stdout(io.StringIO()):
            action = self._call_publish(
                runner,
                manifest="scripts/file-size-ratchet-baseline.json",
                branch="chore/compact-ratchet-baselines",
                github_token="ghs_read_only_token",
                artifact_name="ratchet-baselines-compaction",
            )
        self.assertEqual(action, "artifact_fallback")
        self.assertFalse(any(cmd[:2] == ["gh", "pr"] for cmd in calls))
        self.assertEqual(self._parse_outputs()["fallback_artifacts"], "true")

    def test_pr_create_non_403_error_raises_runtime_error(self) -> None:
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
                return _completed(cmd, returncode=1, stderr="HTTP 500: Internal Server Error")
            return _completed(cmd, returncode=0)

        with self.assertRaises(RuntimeError):
            self._call_publish(runner)

    def test_app_token_pushes_branch_and_creates_pr(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), dict(env) if env is not None else None))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            return _completed(cmd, returncode=0)

        action = mod.publish_shard_weights_pr(
            manifest=".config/windows-shard-weights.json",
            branch="chore/refresh-windows-shard-weights",
            commit_message="chore(ci): refresh windows shard weights from recent main JUnit runs",
            pr_title="chore(ci): refresh Windows shard weights (max drift 12.5s)",
            pr_body="Automated refresh body",
            repo="Ordinality-Labs/ordinality",
            app_token="ghs_app_minted",
            github_token="ghs_read_only",
            github_output=self.gh_output,
            github_step_summary=self.gh_summary,
            runner=runner,
            base_env={},
        )
        self.assertEqual(action, "created")
        self.assertEqual(
            self._parse_outputs(),
            {"published": "true", "fallback_artifacts": "false", "pr_action": "created", "token_source": "github_app", "checks_auto_triggered": "true"},
        )

        cmds = [cmd for cmd, _ in calls]
        self.assertEqual(
            cmds,
            [
                ["git", "diff", "--quiet", "--", ".config/windows-shard-weights.json"],
                ["git", "config", "user.name", mod.BOT_GIT_NAME],
                ["git", "config", "user.email", mod.BOT_GIT_EMAIL],
                ["git", "checkout", "-B", "chore/refresh-windows-shard-weights"],
                ["git", "add", ".config/windows-shard-weights.json"],
                ["git", "commit", "-m", "chore(ci): refresh windows shard weights from recent main JUnit runs"],
                ["git", "ls-remote", "--heads", "origin", "chore/refresh-windows-shard-weights"],
                ["git", "push", "origin", "HEAD:refs/heads/chore/refresh-windows-shard-weights"],
                ["gh", "pr", "list", "--repo", "Ordinality-Labs/ordinality", "--head", "chore/refresh-windows-shard-weights", "--state", "open", "--json", "number", "--jq", '.[0].number // ""'],
                ["gh", "pr", "create", "--repo", "Ordinality-Labs/ordinality", "--base", "main", "--head", "chore/refresh-windows-shard-weights", "--title", "chore(ci): refresh Windows shard weights (max drift 12.5s)", "--body", "Automated refresh body"],
            ],
        )

        ls_remote_env = calls[6][1]
        self.assertIsNotNone(ls_remote_env)
        assert ls_remote_env is not None
        self.assertEqual(ls_remote_env["GIT_CONFIG_COUNT"], "2")

        push_env = calls[7][1]
        self.assertIsNotNone(push_env)
        assert push_env is not None
        self.assertEqual(push_env["GIT_CONFIG_COUNT"], "2")
        self.assertEqual(push_env["GIT_CONFIG_KEY_1"], "http.https://github.com/.extraheader")

        pr_create_env = calls[9][1]
        self.assertIsNotNone(pr_create_env)
        assert pr_create_env is not None
        self.assertEqual(pr_create_env["GH_TOKEN"], "ghs_app_minted")

    def test_app_token_pushes_branch_and_edits_existing_pr(self) -> None:
        calls: list[tuple[list[str], dict[str, str] | None]] = []

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(cmd), dict(env) if env is not None else None))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(
                    cmd,
                    stdout="deadbeef1234567890abcdef1234567890abcdef\trefs/heads/chore/refresh-linux-shard-weights\n",
                )
            if cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="412\n")
            return _completed(cmd, returncode=0)

        action = mod.publish_shard_weights_pr(
            manifest=".config/linux-shard-weights.json",
            branch="chore/refresh-linux-shard-weights",
            commit_message="chore(ci): refresh linux shard weights from recent main JUnit runs",
            pr_title="chore(ci): refresh Linux shard weights (max drift 8.2s)",
            pr_body="Automated Linux refresh body",
            repo="Ordinality-Labs/ordinality",
            app_token="ghs_app_linux",
            github_token="ghs_read_only",
            github_output=self.gh_output,
            github_step_summary=self.gh_summary,
            runner=runner,
            base_env={},
        )
        self.assertEqual(action, "updated")
        self.assertEqual(
            self._parse_outputs(),
            {"published": "true", "fallback_artifacts": "false", "pr_action": "updated", "token_source": "github_app", "checks_auto_triggered": "true", "pr_url": "https://github.com/Ordinality-Labs/ordinality/pull/412", "pr_number": "412"},
        )
        self.assertIn(
            ["git", "push", "--force-with-lease=refs/heads/chore/refresh-linux-shard-weights:deadbeef1234567890abcdef1234567890abcdef", "origin", "HEAD:refs/heads/chore/refresh-linux-shard-weights"],
            [cmd for cmd, _ in calls],
        )
        self.assertEqual(
            calls[-1][0],
            ["gh", "pr", "edit", "412", "--repo", "Ordinality-Labs/ordinality", "--title", "chore(ci): refresh Linux shard weights (max drift 8.2s)", "--body", "Automated Linux refresh body"],
        )
        self.assertEqual((calls[-1][1] or {}).get("GH_TOKEN"), "ghs_app_linux")

    def test_cli_main_reads_pr_body_file_and_returns_zero_on_fallback(self) -> None:
        body_file = self.tmp_root / "pr-body.md"
        body_file.write_text("Automated body from file\n", encoding="utf-8")

        def fake_publish(**kwargs: object) -> str:
            self.assertEqual(kwargs["manifest"], ".config/windows-shard-weights.json")
            self.assertEqual(kwargs["branch"], "chore/refresh-windows-shard-weights")
            self.assertEqual(kwargs["pr_body"], "Automated body from file\n")
            self.assertEqual(kwargs["artifact_name"], "windows-shard-weights-refresh")
            return "artifact_fallback"

        original = mod.publish_shard_weights_pr
        mod.publish_shard_weights_pr = fake_publish  # type: ignore[assignment]
        try:
            rc = mod.main(
                [
                    "--manifest", ".config/windows-shard-weights.json",
                    "--branch", "chore/refresh-windows-shard-weights",
                    "--commit-message", "chore(ci): refresh windows shard weights",
                    "--pr-title", "chore(ci): refresh Windows shard weights",
                    "--pr-body-file", str(body_file),
                    "--repo", "Ordinality-Labs/ordinality",
                    "--artifact-name", "windows-shard-weights-refresh",
                    "--github-output", str(self.gh_output),
                    "--github-step-summary", str(self.gh_summary),
                ]
            )
        finally:
            mod.publish_shard_weights_pr = original
        self.assertEqual(rc, 0)

    def test_cli_main_fail_on_fallback_returns_nonzero(self) -> None:
        def fake_publish(**kwargs: object) -> str:
            _ = kwargs
            return "artifact_fallback"

        original = mod.publish_shard_weights_pr
        mod.publish_shard_weights_pr = fake_publish  # type: ignore[assignment]
        stderr_buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(stderr_buf):
                rc = mod.main(
                    [
                        "--manifest", ".config/windows-shard-weights.json",
                        "--branch", "chore/refresh-windows-shard-weights",
                        "--commit-message", "chore(ci): refresh windows shard weights",
                        "--pr-title", "chore(ci): refresh Windows shard weights",
                        "--pr-body", "body",
                        "--repo", "Ordinality-Labs/ordinality",
                        "--fail-on-fallback",
                    ]
                )
        finally:
            mod.publish_shard_weights_pr = original
        self.assertEqual(rc, 1)
        self.assertIn("::error title=Shard weights PR publication fallback::", stderr_buf.getvalue())

    def test_workflow_gates_app_token_via_env_step_output_without_secrets_in_if(self) -> None:
        workflow_path = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "refresh-windows-shard-weights.yml"
        )
        text = workflow_path.read_text(encoding="utf-8")

        self.assertEqual(text.count("id: app_credentials"), 3)
        self.assertEqual(
            text.count("HAS_APP_ID: ${{ secrets.SHARD_WEIGHTS_APP_ID != '' }}"),
            3,
        )
        self.assertEqual(
            text.count(
                "HAS_APP_PRIVATE_KEY: ${{ secrets.SHARD_WEIGHTS_APP_PRIVATE_KEY != '' }}"
            ),
            3,
        )
        self.assertEqual(
            text.count("steps.app_credentials.outputs.has_app_credentials == 'true'"),
            3,
        )
        self.assertEqual(
            text.count("steps.publish.outputs.fallback_artifacts == 'true'"),
            6,
        )
        self.assertIn("Alert and fail on Windows PR publication fallback", text)
        self.assertIn("Alert and fail on Linux PR publication fallback", text)
        self.assertIn("Alert and fail on macOS PR publication fallback", text)

        # Execute the embedded bash gate snippet for all 4 credential combinations.
        parts = text.split("id: app_credentials")
        self.assertEqual(len(parts), 4)
        for job_idx, part in enumerate(parts[1:], start=1):
            step_block = part.split("- name: Mint GitHub App token", 1)[0]
            script = step_block.split("run: |\n", 1)[1]
            # Dedent the 10-space YAML block body.
            lines = [line[10:] if line.startswith("          ") else line for line in script.splitlines()]
            bash_script = "\n".join(lines).strip() + "\n"

            for has_id, has_key, expected in (
                ("true", "true", "has_app_credentials=true"),
                ("true", "false", "has_app_credentials=false"),
                ("false", "true", "has_app_credentials=false"),
                ("false", "false", "has_app_credentials=false"),
            ):
                with self.subTest(job=job_idx, has_id=has_id, has_key=has_key):
                    out_file = self.tmp_root / f"cred_out_{job_idx}_{has_id}_{has_key}.txt"
                    proc = subprocess.run(
                        ["bash", "-c", bash_script],
                        env={
                            "PATH": "/usr/bin:/bin",
                            "HAS_APP_ID": has_id,
                            "HAS_APP_PRIVATE_KEY": has_key,
                            "GITHUB_OUTPUT": str(out_file),
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(
                        out_file.read_text(encoding="utf-8").strip(),
                        expected,
                    )

    def test_publish_supports_multiple_manifests_in_single_pr(self) -> None:
        calls: list[list[str]] = []
        manifests = [
            "scripts/file-size-ratchet-baseline.json",
            "scripts/wildcard-ratchet-baseline.json",
            "scripts/visibility-ratchet-baseline.json",
        ]

        def runner(
            cmd: Sequence[str],
            env: Mapping[str, str] | None,
        ) -> subprocess.CompletedProcess[str]:
            _ = env
            cmd_list = list(cmd)
            calls.append(cmd_list)
            if cmd_list[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd_list[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="")
            if cmd_list[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            return _completed(cmd)

        action = mod.publish_shard_weights_pr(
            manifest=manifests,
            branch="chore/compact-ratchet-baselines",
            commit_message="chore(ci): compact ratchet baselines",
            pr_title="chore(ci): compact ratchet baselines",
            pr_body="Automated compaction",
            repo="Ordinality-Labs/ordinality",
            app_token="ghs_app_token_123",
            github_output=self.gh_output,
            runner=runner,
        )
        self.assertEqual(action, "created")
        self.assertIn(["git", "diff", "--quiet", "--", *manifests], calls)
        self.assertIn(["git", "add", *manifests], calls)
        self.assertEqual(self._parse_outputs()["pr_action"], "created")

    def test_compact_ratchet_baselines_workflow_contract(self) -> None:
        workflow_path = (
            Path(__file__).resolve().parents[2]
            / ".github"
            / "workflows"
            / "compact-ratchet-baselines.yml"
        )
        text = workflow_path.read_text(encoding="utf-8")
        for expected in (
            "schedule:",
            "workflow_dispatch:",
            "python3 scripts/check-file-size-ratchet.py --tighten-baseline",
            "python3 scripts/check-wildcard-reexports.py --tighten-baseline",
            "python3 scripts/check-visibility-ratchet.py --tighten-baseline",
            "scripts/automation/publish_shard_weights_pr.py",
            "--manifest scripts/file-size-ratchet-baseline.json",
            "--manifest scripts/wildcard-ratchet-baseline.json",
            "--manifest scripts/visibility-ratchet-baseline.json",
            "--branch chore/compact-ratchet-baselines",
            "id: app_credentials",
            "steps.app_credentials.outputs.has_app_credentials == 'true'",
        ):
            self.assertIn(expected, text)

    def test_pr_create_403_preserves_branch_records_compare_url_and_emits_issue_alert(self) -> None:
        calls: list[list[str]] = []

        def runner(cmd: Sequence[str], env: Mapping[str, str] | None) -> subprocess.CompletedProcess[str]:
            _ = env
            calls.append(list(cmd))
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"] or cmd[:3] == ["gh", "pr", "list"]:
                return _completed(cmd, stdout="")
            if cmd[:3] == ["gh", "pr", "create"]:
                return _completed(
                    cmd, returncode=1,
                    stderr="GraphQL: GitHub Actions is not permitted to create or approve pull requests (createPullRequest)",
                )
            return _completed(cmd, returncode=0)

        with contextlib.redirect_stdout(io.StringIO()):
            action = self._call_publish(
                runner, drift_report="/tmp/windows-shard-weights-drift.json",
                artifact_name="windows-shard-weights-refresh", preserve_branch_on_pr_403=True,
            )
        expected_compare = "https://github.com/Ordinality-Labs/ordinality/compare/main...chore/refresh-windows-shard-weights?expand=1"
        self.assertEqual(action, "artifact_fallback")
        self.assertFalse(any("--delete" in cmd for cmd in calls))
        self.assertEqual(
            self._parse_outputs(),
            {
                "published": "false", "fallback_artifacts": "true", "pr_action": "artifact_fallback",
                "branch_preserved": "true", "issue_alert": "true",
                "branch": "chore/refresh-windows-shard-weights", "compare_url": expected_compare,
            },
        )
        summary = self.gh_summary.read_text(encoding="utf-8")
        self.assertIn("Preserved pushed remote branch", summary)
        self.assertIn(expected_compare, summary)

    def test_git_push_403_with_preserve_mode_emits_issue_alert_without_compare_url(self) -> None:
        def runner(cmd: Sequence[str], env: Mapping[str, str] | None) -> subprocess.CompletedProcess[str]:
            _ = env
            if cmd[:3] == ["git", "diff", "--quiet"]:
                return _completed(cmd, returncode=1)
            if cmd[:2] == ["git", "ls-remote"]:
                return _completed(cmd, stdout="")
            if cmd[:2] == ["git", "push"]:
                return _completed(cmd, returncode=1, stderr="The requested URL returned error: 403")
            return _completed(cmd, returncode=0)

        with contextlib.redirect_stdout(io.StringIO()):
            action = self._call_publish(
                runner, manifest=".config/linux-shard-weights.json",
                branch="chore/refresh-linux-shard-weights", github_token="ghs_read_only",
                preserve_branch_on_pr_403=True,
            )
        self.assertEqual(action, "artifact_fallback")
        outputs = self._parse_outputs()
        self.assertEqual(outputs["branch_preserved"], "false")
        self.assertEqual(outputs["issue_alert"], "true")
        self.assertNotIn("compare_url", outputs)

    def test_cli_main_forwards_preserve_branch_on_pr_403_and_workflow_wires_alert_steps(self) -> None:
        captured: dict[str, object] = {}

        def fake_publish(**kwargs: object) -> str:
            captured.update(kwargs)
            return "artifact_fallback"

        original = mod.publish_shard_weights_pr
        mod.publish_shard_weights_pr = fake_publish  # type: ignore[assignment]
        try:
            rc = mod.main([
                "--manifest", ".config/macos-shard-weights.json", "--branch", "chore/refresh-macos-shard-weights",
                "--commit-message", "chore(ci): refresh macos shard weights", "--pr-title", "chore(ci): refresh macOS shard weights",
                "--pr-body", "body", "--repo", "Ordinality-Labs/ordinality", "--preserve-branch-on-pr-403",
            ])
        finally:
            mod.publish_shard_weights_pr = original
        self.assertEqual(rc, 0)
        self.assertTrue(captured.get("preserve_branch_on_pr_403"))

        workflow_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "refresh-windows-shard-weights.yml"
        text = workflow_path.read_text(encoding="utf-8")
        self.assertEqual(text.count("--preserve-branch-on-pr-403"), 3)
        self.assertEqual(text.count("id: fallback_issue"), 3)
        self.assertEqual(text.count("steps.publish.outputs.issue_alert == 'true'"), 3)
        self.assertEqual(text.count("scripts/automation/shard_weights_fallback_issue.py"), 3)


if __name__ == "__main__":
    unittest.main()
