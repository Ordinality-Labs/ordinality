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


def _write_fake_gh(bin_dir: Path, payload: object, *, exit_code: int = 0) -> Path:
    log_path = bin_dir / "gh-calls.log"
    gh_path = bin_dir / "gh"
    body = json.dumps(payload) if not isinstance(payload, str) else payload
    gh_path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" >> "{log_path}"\n'
        f"if [[ {exit_code} -ne 0 ]]; then echo 'api failure' >&2; exit {exit_code}; fi\n"
        f"cat <<'JSON'\n{body}\nJSON\n",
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
            ["opened", "synchronize", "reopened", "ready_for_review"],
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
        gh_exit_code: int = 0,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_path = _write_fake_gh(tmp_path, files_payload, exit_code=gh_exit_code)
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

    def test_fork_pr_modifying_application_crate_passes(self) -> None:
        proc, calls = self._run_guard(
            head_repo="external-fork/ordinality",
            files_payload=[
                [
                    {"filename": "crates/pqvcs-cli/src/lib.rs"},
                    {"filename": "docs/README.md"},
                ]
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("repos/Ordinality-Labs/ordinality/pulls/4242/files?per_page=100", calls[0])

    def test_fork_pr_modifying_workflows_or_ci_scope_fails(self) -> None:
        protected_cases = (
            ("workflow_check", [{"filename": ".github/workflows/check.yml"}]),
            ("ci_scope_sh", [{"filename": "scripts/ci-scope.sh"}]),
            ("ci_scope_graph_py", [{"filename": "scripts/ci_scope_graph.py"}]),
            ("ci_scope_renamed", [{"filename": "scripts/other.sh", "previous_filename": "scripts/ci-scope.sh"}]),
            ("workflow_renamed", [{"filename": "docs/moved.yml", "previous_filename": ".github/workflows/check.yml"}]),
        )
        for label, entries in protected_cases:
            with self.subTest(case=label):
                proc, _ = self._run_guard(
                    head_repo="external-fork/ordinality",
                    files_payload=[entries],
                )
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("modifies protected CI workflow or scoping files", proc.stderr)

    def test_deleted_fork_and_api_errors_fail_closed(self) -> None:
        proc_deleted, _ = self._run_guard(
            head_repo="",
            files_payload=[[{"filename": ".github/workflows/check.yml"}]],
        )
        self.assertNotEqual(proc_deleted.returncode, 0)

        proc_api_err, _ = self._run_guard(
            head_repo="external-fork/ordinality",
            files_payload=[],
            gh_exit_code=1,
        )
        self.assertNotEqual(proc_api_err.returncode, 0)
        self.assertIn("failed to query changed files", proc_api_err.stderr)


if __name__ == "__main__":
    unittest.main()
