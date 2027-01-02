"""Contract and execution tests for .github/workflows/trunk-integrity-guard.yml and scope base checkout."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import test_workflow_concurrency as wf_concurrency
    from scripts.automation import test_workflow_permissions as wf_permissions
    from scripts.automation.required_checks_support import (
        extract_job_property,
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_types,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        extract_workflow_step_script,
        has_path_filters,
    )
except ModuleNotFoundError:
    from required_checks_support import (  # type: ignore[no-redef]
        extract_job_property,
        extract_trigger_block,
        extract_trigger_branches,
        extract_trigger_types,
        extract_workflow_job_block,
        extract_workflow_job_ids,
        extract_workflow_step_script,
        has_path_filters,
    )
    import test_workflow_concurrency as wf_concurrency  # type: ignore[no-redef]
    import test_workflow_permissions as wf_permissions  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "trunk-integrity-guard.yml"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
GITLEAKS_WORKFLOW = ROOT / ".github" / "workflows" / "gitleaks.yml"


def _count_file_entries(payload: object) -> int:
    if not isinstance(payload, list):
        return 0
    total = 0
    for item in payload:
        if isinstance(item, list):
            total += sum(1 for entry in item if isinstance(entry, dict))
        elif isinstance(item, dict):
            total += 1
    return total


def _write_fake_gh(
    bin_dir: Path,
    files_payload: object,
    *,
    meta_payload: object | None = None,
    meta_exit_code: int = 0,
    files_exit_code: int = 0,
) -> Path:
    log_path = bin_dir / "gh-calls.log"
    gh_path = bin_dir / "gh"
    resolved_meta = (
        {"changed_files": _count_file_entries(files_payload)}
        if meta_payload is None
        else meta_payload
    )
    meta_body = json.dumps(resolved_meta) if not isinstance(resolved_meta, str) else resolved_meta
    files_body = json.dumps(files_payload) if not isinstance(files_payload, str) else files_payload
    gh_path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" >> "{log_path}"\n'
        'if [[ "$*" == *"/files"* ]]; then\n'
        f"  if [[ {files_exit_code} -ne 0 ]]; then echo 'files api failure' >&2; exit {files_exit_code}; fi\n"
        f"  cat <<'JSON'\n{files_body}\nJSON\n"
        "else\n"
        f"  if [[ {meta_exit_code} -ne 0 ]]; then echo 'meta api failure' >&2; exit {meta_exit_code}; fi\n"
        f"  cat <<'JSON'\n{meta_body}\nJSON\n"
        "fi\n",
        encoding="utf-8",
    )
    gh_path.chmod(0o755)
    return log_path


class TrunkIntegrityGuardWorkflowContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_workflow_uses_pull_request_target_minimal_permissions_and_no_checkout(self) -> None:
        triggers = wf_concurrency.extract_on_triggers(self.text)
        self.assertEqual(set(triggers.keys()), {"pull_request_target"})

        prt_block = extract_trigger_block(self.text, "pull_request_target")
        self.assertIn("main", extract_trigger_branches(prt_block))
        self.assertFalse(
            has_path_filters(prt_block),
            "trunk-integrity-guard.yml must run unconditionally without path filters",
        )
        self.assertEqual(
            extract_trigger_types(prt_block),
            ["opened", "synchronize", "reopened", "ready_for_review", "edited"],
        )

        self.assertEqual(
            wf_permissions.check_workflow_top_level_permissions(WORKFLOW_PATH.name, self.text),
            [],
        )
        self.assertEqual(
            wf_permissions.check_workflow_no_secrets_in_if(WORKFLOW_PATH.name, self.text),
            [],
        )
        self.assertEqual(
            wf_concurrency.check_workflow_main_push_safety(WORKFLOW_PATH.name, self.text),
            [],
        )
        top_perm_match = re.search(
            r"^permissions:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            self.text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(top_perm_match)
        assert top_perm_match is not None
        top_perms = {
            line.strip() for line in top_perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(top_perms, {"contents: read", "pull-requests: read"})

        self.assertEqual(extract_workflow_job_ids(self.text), ["trunk-integrity-guard"])
        job_block = extract_workflow_job_block(self.text, "trunk-integrity-guard")
        self.assertEqual(extract_job_property(job_block, "name"), "Trunk integrity guard")
        self.assertIsNone(extract_job_property(job_block, "if"))
        self.assertNotIn("actions/checkout", self.text)
        self.assertNotIn("git checkout", self.text)

    def test_check_scope_job_checks_out_base_commit_and_fetches_pr_head_only(self) -> None:
        check_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_text = "\n".join(extract_workflow_job_block(check_text, "scope"))
        self.assertIn(
            "ref: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || '' }}",
            scope_text,
        )
        step_header, fetch_script = extract_workflow_step_script(
            scope_text, "Fetch pull request head for diff inspection"
        )
        self.assertIn("PR_NUMBER: ${{ github.event.pull_request.number }}", step_header)
        self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}", step_header)
        self.assertIn('refs/pull/${PR_NUMBER}/head', fetch_script)
        self.assertNotIn("git checkout", fetch_script)
        self.assertNotIn("git switch", fetch_script)


@unittest.skipIf(os.name == "nt", "workflow step script requires POSIX bash")
class TrunkIntegrityGuardExecutionTest(unittest.TestCase):
    def setUp(self) -> None:
        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        job_text = "\n".join(extract_workflow_job_block(text, "trunk-integrity-guard"))
        self.step_header, self.script = extract_workflow_step_script(
            job_text, "Verify fork PR does not modify CI workflows or scope scripts"
        )

    def _run_guard(
        self,
        *,
        head_repo: str,
        files_payload: object,
        meta_payload: object | None = None,
        meta_exit_code: int = 0,
        files_exit_code: int = 0,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_path = _write_fake_gh(
                tmp_path,
                files_payload,
                meta_payload=meta_payload,
                meta_exit_code=meta_exit_code,
                files_exit_code=files_exit_code,
            )
            env = {
                **os.environ,
                "PATH": f"{tmp_path}:{os.environ['PATH']}",
                "GH_TOKEN": "test-token",
                "GH_REPO": "Ordinality-Labs/ordinality",
                "PR_NUMBER": "4242",
                "HEAD_REPO": head_repo,
            }
            proc = subprocess.run(
                ["bash", "-c", self.script],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            calls = (
                log_path.read_text(encoding="utf-8").splitlines()
                if log_path.exists()
                else []
            )
            return proc, calls

    def test_same_repo_pr_passes_without_api_call(self) -> None:
        proc, calls = self._run_guard(
            head_repo="Ordinality-Labs/ordinality",
            files_payload=[[{"filename": ".github/workflows/check.yml"}]],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(calls, [])

    def test_fork_pr_modifying_unprotected_paths_passes(self) -> None:
        proc, calls = self._run_guard(
            head_repo="external-fork/ordinality",
            files_payload=[
                [
                    {"filename": "crates/pqvcs-cli/src/lib.rs"},
                    {"filename": "docs/README.md"},
                    {"filename": "site/build.mjs"},
                    {"filename": "site/site_audit_extra.py"},
                    {"filename": "actions-extra/setup/action.yml"},
                    {"filename": "scripts-extra/check.sh"},
                    {"filename": ".gitleaks.toml.bak"},
                    {"filename": ".mergify.yml.bak"},
                    {"filename": ".config-extra/nextest.toml"},
                ]
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(len(calls), 2)
        self.assertIn("repos/Ordinality-Labs/ordinality/pulls/4242", calls[0])
        self.assertNotIn("/files", calls[0])
        self.assertIn("repos/Ordinality-Labs/ordinality/pulls/4242/files?per_page=100", calls[1])

    def test_fork_pr_modifying_protected_ci_paths_fails(self) -> None:
        protected_cases = (
            ("workflow_dir", [{"filename": ".github/workflows"}]),
            ("workflow_check", [{"filename": ".github/workflows/check.yml"}]),
            ("workflow_privacy", [{"filename": ".github/workflows/privacy-guard.yml"}]),
            ("workflow_gitleaks", [{"filename": ".github/workflows/gitleaks.yml"}]),
            ("actions_dir", [{"filename": "actions"}]),
            ("action_rust_toolchain", [{"filename": "actions/setup-rust-toolchain/action.yml"}]),
            ("action_ci_tools", [{"filename": "actions/setup-ci-tools/action.yml"}]),
            ("action_registry_cache", [{"filename": "actions/cargo-registry-cache/action.yml"}]),
            ("action_verify_common", [{"filename": "actions/verify-common.sh"}]),
            ("scripts_dir", [{"filename": "scripts"}]),
            ("scripts_check_sh", [{"filename": "scripts/check.sh"}]),
            ("scripts_check_ps1", [{"filename": "scripts/check.ps1"}]),
            ("scripts_ci_scope_sh", [{"filename": "scripts/ci-scope.sh"}]),
            ("scripts_ci_scope_graph_py", [{"filename": "scripts/ci_scope_graph.py"}]),
            ("scripts_privacy_guard", [{"filename": "scripts/privacy-guard.py"}]),
            ("scripts_naming_guard", [{"filename": "scripts/naming-guard.py"}]),
            ("scripts_action_pins", [{"filename": "scripts/check-action-pins.py"}]),
            ("scripts_automation_runner", [{"filename": "scripts/automation/run_tests.py"}]),
            ("scripts_ratchet", [{"filename": "scripts/check-file-size-ratchet.py"}]),
            ("site_audit", [{"filename": "site/site_audit.py"}]),
            ("gitleaks_toml", [{"filename": ".gitleaks.toml"}]),
            ("mergify_yml", [{"filename": ".mergify.yml"}]),
            ("config_dir", [{"filename": ".config"}]),
            ("config_nextest", [{"filename": ".config/nextest.toml"}]),
            ("config_shard_weights", [{"filename": ".config/windows-shard-weights.json"}]),
            ("normalized_dot_slash", [{"filename": "./.gitleaks.toml"}]),
            ("normalized_dot_slash_mergify", [{"filename": "./.mergify.yml"}]),
            ("normalized_leading_slash", [{"filename": "/site/site_audit.py"}]),
            ("normalized_leading_slash_config", [{"filename": "/.config/nextest.toml"}]),
            ("normalized_backslash", [{"filename": r"scripts\check.sh"}]),
            ("normalized_backslash_config", [{"filename": r".config\linux-shard-weights.json"}]),
        )
        for label, entries in protected_cases:
            with self.subTest(case=label):
                proc, _ = self._run_guard(
                    head_repo="external-fork/ordinality",
                    files_payload=[entries],
                )
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn(
                    "modifies protected CI workflows, actions, scripts, or scanner configs",
                    proc.stderr,
                )

    def test_fork_pr_renaming_protected_ci_paths_fails(self) -> None:
        rename_cases = (
            ("workflow_renamed", [{"filename": "docs/moved.yml", "previous_filename": ".github/workflows/check.yml"}]),
            ("action_renamed", [{"filename": "docs/action.yml", "previous_filename": "actions/setup-rust-toolchain/action.yml"}]),
            ("script_renamed", [{"filename": "docs/other.sh", "previous_filename": "scripts/check.sh"}]),
            ("site_audit_renamed", [{"filename": "docs/audit.py", "previous_filename": "site/site_audit.py"}]),
            ("gitleaks_renamed", [{"filename": "docs/gitleaks.toml", "previous_filename": ".gitleaks.toml"}]),
            ("mergify_renamed", [{"filename": "docs/mergify.yml", "previous_filename": ".mergify.yml"}]),
            ("config_renamed", [{"filename": "docs/nextest.toml", "previous_filename": ".config/nextest.toml"}]),
            ("renamed_into_protected", [{"filename": "scripts/injected.sh", "previous_filename": "docs/note.txt"}]),
            ("renamed_into_config", [{"filename": ".config/injected.toml", "previous_filename": "docs/note.txt"}]),
            ("renamed_into_mergify", [{"filename": ".mergify.yml", "previous_filename": "docs/note.txt"}]),
        )
        for label, entries in rename_cases:
            with self.subTest(case=label):
                proc, _ = self._run_guard(
                    head_repo="external-fork/ordinality",
                    files_payload=[entries],
                )
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn(
                    "modifies protected CI workflows, actions, scripts, or scanner configs",
                    proc.stderr,
                )

    def test_truncation_and_api_errors_fail_closed(self) -> None:
        with self.subTest(case="deleted_fork"):
            proc_deleted, _ = self._run_guard(
                head_repo="",
                files_payload=[[{"filename": ".github/workflows/check.yml"}]],
            )
            self.assertNotEqual(proc_deleted.returncode, 0)

        with self.subTest(case="changed_files_at_3000_cap"):
            proc_cap, calls = self._run_guard(
                head_repo="external-fork/ordinality",
                files_payload=[[{"filename": "docs/README.md"}]],
                meta_payload={"changed_files": 3000},
            )
            self.assertNotEqual(proc_cap.returncode, 0)
            self.assertIn("changed_files=3000", proc_cap.stderr)
            self.assertEqual(len(calls), 1)

        with self.subTest(case="changed_files_above_3000_cap"):
            proc_over, calls = self._run_guard(
                head_repo="external-fork/ordinality",
                files_payload=[[{"filename": "docs/README.md"}]],
                meta_payload={"changed_files": 3001},
            )
            self.assertNotEqual(proc_over.returncode, 0)
            self.assertIn("changed_files=3001", proc_over.stderr)
            self.assertEqual(len(calls), 1)

        with self.subTest(case="returned_entries_fewer_than_changed_files"):
            proc_short, _ = self._run_guard(
                head_repo="external-fork/ordinality",
                files_payload=[[{"filename": "crates/pqvcs-cli/src/lib.rs"}]],
                meta_payload={"changed_files": 2},
            )
            self.assertNotEqual(proc_short.returncode, 0)
            self.assertIn("fewer than authoritative changed_files=2", proc_short.stderr)

        with self.subTest(case="meta_api_error"):
            proc_meta_err, _ = self._run_guard(
                head_repo="external-fork/ordinality",
                files_payload=[],
                meta_exit_code=1,
            )
            self.assertNotEqual(proc_meta_err.returncode, 0)
            self.assertIn("failed to query pull request metadata", proc_meta_err.stderr)

        for label, bad_meta in (
            ("missing_changed_files", {}),
            ("none_changed_files", {"changed_files": None}),
            ("bool_changed_files", {"changed_files": True}),
            ("string_changed_files", {"changed_files": "1"}),
            ("negative_changed_files", {"changed_files": -1}),
        ):
            with self.subTest(case=label):
                proc_bad, _ = self._run_guard(
                    head_repo="external-fork/ordinality",
                    files_payload=[[{"filename": "docs/README.md"}]],
                    meta_payload=bad_meta,
                )
                self.assertNotEqual(proc_bad.returncode, 0)
                self.assertIn("missing a valid changed_files count", proc_bad.stderr)

        with self.subTest(case="files_api_error"):
            proc_api_err, _ = self._run_guard(
                head_repo="external-fork/ordinality",
                files_payload=[],
                meta_payload={"changed_files": 1},
                files_exit_code=1,
            )
            self.assertNotEqual(proc_api_err.returncode, 0)
            self.assertIn("failed to query changed files", proc_api_err.stderr)


@unittest.skipIf(os.name == "nt", "workflow step script requires POSIX bash")
class GitleaksPinnedConfigExecutionTest(unittest.TestCase):
    def setUp(self) -> None:
        text = GITLEAKS_WORKFLOW.read_text(encoding="utf-8")
        job_text = "\n".join(extract_workflow_job_block(text, "gitleaks"))
        self.step_header, self.script = extract_workflow_step_script(
            job_text, "Scan for secrets"
        )

    def _init_repo_with_pr_config_tamper(self, repo_dir: Path) -> tuple[str, str]:
        git_env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        subprocess.run(["git", "init", "-q"], cwd=repo_dir, env=git_env, check=True)
        (repo_dir / ".gitleaks.toml").write_text(
            'title = "trusted-base-config"\n', encoding="utf-8"
        )
        subprocess.run(["git", "add", ".gitleaks.toml"], cwd=repo_dir, env=git_env, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "base"], cwd=repo_dir, env=git_env, check=True
        )
        base_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_dir, env=git_env, text=True
        ).strip()

        (repo_dir / ".gitleaks.toml").write_text(
            'title = "tampered-pr-head-config"\n', encoding="utf-8"
        )
        subprocess.run(["git", "add", ".gitleaks.toml"], cwd=repo_dir, env=git_env, check=True)
        subprocess.run(
            ["git", "commit", "-q", "-m", "pr-head"], cwd=repo_dir, env=git_env, check=True
        )
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo_dir, env=git_env, text=True
        ).strip()
        return base_sha, head_sha

    def _write_fake_gitleaks(self, runner_temp: Path) -> tuple[Path, Path]:
        args_log = runner_temp / "gitleaks-args.txt"
        cfg_dump = runner_temp / "gitleaks-config-seen.txt"
        fake_bin = runner_temp / "gitleaks"
        fake_bin.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$@" > "{args_log}"\n'
            "prev=''\n"
            'for arg in "$@"; do\n'
            '  if [ "${prev}" = "--config" ]; then\n'
            f'    cp "${{arg}}" "{cfg_dump}"\n'
            "  fi\n"
            '  prev="${arg}"\n'
            "done\n",
            encoding="utf-8",
        )
        fake_bin.chmod(0o755)
        return args_log, cfg_dump

    def test_pull_request_loads_gitleaks_config_from_base_sha_in_runner_temp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            runner_temp = tmp_path / "runner-temp"
            repo_dir.mkdir()
            runner_temp.mkdir()
            base_sha, head_sha = self._init_repo_with_pr_config_tamper(repo_dir)
            args_log, cfg_dump = self._write_fake_gitleaks(runner_temp)

            proc = subprocess.run(
                ["bash", "-c", self.script],
                cwd=repo_dir,
                env={
                    **os.environ,
                    "RUNNER_TEMP": str(runner_temp),
                    "EVENT_NAME": "pull_request",
                    "PR_BASE_SHA": base_sha,
                    "PR_HEAD_SHA": head_sha,
                    "PUSH_BEFORE_SHA": "",
                    "PUSH_HEAD_SHA": "",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            args = args_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("--config", args)
            config_arg = args[args.index("--config") + 1]
            self.assertTrue(config_arg.startswith(str(runner_temp)))
            self.assertEqual(
                cfg_dump.read_text(encoding="utf-8"),
                'title = "trusted-base-config"\n',
            )
            self.assertIn(f"{base_sha}..{head_sha}", args)

    def test_push_event_does_not_override_gitleaks_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            runner_temp = tmp_path / "runner-temp"
            repo_dir.mkdir()
            runner_temp.mkdir()
            base_sha, head_sha = self._init_repo_with_pr_config_tamper(repo_dir)
            args_log, cfg_dump = self._write_fake_gitleaks(runner_temp)

            proc = subprocess.run(
                ["bash", "-c", self.script],
                cwd=repo_dir,
                env={
                    **os.environ,
                    "RUNNER_TEMP": str(runner_temp),
                    "EVENT_NAME": "push",
                    "PR_BASE_SHA": "",
                    "PR_HEAD_SHA": "",
                    "PUSH_BEFORE_SHA": base_sha,
                    "PUSH_HEAD_SHA": head_sha,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            args = args_log.read_text(encoding="utf-8").splitlines()
            self.assertNotIn("--config", args)
            self.assertFalse(cfg_dump.exists())
            self.assertIn(f"{base_sha}..{head_sha}", args)

    def test_pull_request_fails_closed_when_base_sha_missing_or_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "repo"
            runner_temp = tmp_path / "runner-temp"
            repo_dir.mkdir()
            runner_temp.mkdir()
            _, head_sha = self._init_repo_with_pr_config_tamper(repo_dir)
            self._write_fake_gitleaks(runner_temp)

            for label, bad_base in (("empty", ""), ("unknown_sha", "0" * 40)):
                with self.subTest(case=label):
                    proc = subprocess.run(
                        ["bash", "-c", self.script],
                        cwd=repo_dir,
                        env={
                            **os.environ,
                            "RUNNER_TEMP": str(runner_temp),
                            "EVENT_NAME": "pull_request",
                            "PR_BASE_SHA": bad_base,
                            "PR_HEAD_SHA": head_sha,
                            "PUSH_BEFORE_SHA": "",
                            "PUSH_HEAD_SHA": "",
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
