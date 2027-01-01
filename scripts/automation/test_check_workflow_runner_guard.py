#!/usr/bin/env python3
"""Contract tests for the self-hosted runner guard in .github/workflows/check.yml."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"

LINUX_SELF_HOSTED_JOBS = (
    "linux_build",
    "linux_static",
    "linux_secondary",
    "linux_shard",
    "linux_e5",
    "linux_cli_smoke",
    "linux",
)

EXPECTED_RUNS_ON = (
    "${{ github.event.repository.private == true "
    "&& (github.event_name != 'pull_request' "
    "|| github.event.pull_request.head.repo.full_name == github.repository) "
    "&& (github.event_name != 'workflow_dispatch' "
    "|| ((github.ref == 'refs/heads/main' || github.ref_protected == true) "
    "&& contains(fromJSON('[\"ord-local\"]'), inputs.runner || vars.ORD_RUNNER))) "
    "&& (inputs.runner || vars.ORD_RUNNER) || 'ubuntu-latest' }}"
)


def extract_job_runs_on(workflow_text: str, job_name: str) -> str:
    pattern = re.compile(
        rf"^  {re.escape(job_name)}:\n(?P<body>(?:^(?:    .*|\s*)\n)+)",
        re.MULTILINE,
    )
    match = pattern.search(workflow_text)
    if match is None:
        raise AssertionError(f"missing job {job_name!r} in {CHECK_WORKFLOW}")
    runs_on_match = re.search(
        r"^    runs-on:\s*(?P<expr>.+)$", match.group("body"), re.MULTILINE
    )
    if runs_on_match is None:
        raise AssertionError(f"missing runs-on for job {job_name!r}")
    return runs_on_match.group("expr").strip()


def eval_check_runs_on(
    *,
    private: bool,
    event_name: str,
    repository: str,
    pr_head_repo: str | None,
    ref: str,
    ref_protected: bool,
    input_runner: str,
    var_ord_runner: str,
) -> str:
    """Evaluate the hardened check.yml runs-on expression with GitHub Actions semantics."""
    allowlist = json.loads('["ord-local"]')
    chosen = input_runner or var_ord_runner
    pr_ok = event_name != "pull_request" or pr_head_repo == repository
    dispatch_ok = event_name != "workflow_dispatch" or (
        (ref == "refs/heads/main" or ref_protected) and chosen in allowlist
    )
    if private and pr_ok and dispatch_ok and chosen:
        return chosen
    return "ubuntu-latest"


class TestCheckWorkflowRunnerGuard(unittest.TestCase):
    def test_all_seven_linux_jobs_have_hardened_runs_on_guard(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in LINUX_SELF_HOSTED_JOBS:
            with self.subTest(job=job_name):
                self.assertEqual(
                    extract_job_runs_on(workflow_text, job_name),
                    EXPECTED_RUNS_ON,
                )

    def test_untrusted_workflow_dispatch_falls_back_to_ubuntu_latest(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in LINUX_SELF_HOSTED_JOBS:
            self.assertEqual(
                extract_job_runs_on(workflow_text, job_name),
                EXPECTED_RUNS_ON,
            )
            # Untrusted branch ref with inputs.runner set must fall back to ubuntu-latest.
            self.assertEqual(
                eval_check_runs_on(
                    private=True,
                    event_name="workflow_dispatch",
                    repository="Ordinality-Labs/ordinality",
                    pr_head_repo=None,
                    ref="refs/heads/untrusted-pr-branch",
                    ref_protected=False,
                    input_runner="ord-local",
                    var_ord_runner="ord-local",
                ),
                "ubuntu-latest",
            )
            # Trusted ref with non-allowlisted inputs.runner must fall back to ubuntu-latest.
            self.assertEqual(
                eval_check_runs_on(
                    private=True,
                    event_name="workflow_dispatch",
                    repository="Ordinality-Labs/ordinality",
                    pr_head_repo=None,
                    ref="refs/heads/main",
                    ref_protected=True,
                    input_runner="self-hosted-arbitrary",
                    var_ord_runner="",
                ),
                "ubuntu-latest",
            )

    def test_trusted_workflow_dispatch_and_same_repo_pr_allow_ord_local(self) -> None:
        self.assertEqual(
            eval_check_runs_on(
                private=True,
                event_name="workflow_dispatch",
                repository="Ordinality-Labs/ordinality",
                pr_head_repo=None,
                ref="refs/heads/main",
                ref_protected=False,
                input_runner="ord-local",
                var_ord_runner="",
            ),
            "ord-local",
        )
        self.assertEqual(
            eval_check_runs_on(
                private=True,
                event_name="workflow_dispatch",
                repository="Ordinality-Labs/ordinality",
                pr_head_repo=None,
                ref="refs/heads/release-1",
                ref_protected=True,
                input_runner="ord-local",
                var_ord_runner="",
            ),
            "ord-local",
        )
        self.assertEqual(
            eval_check_runs_on(
                private=True,
                event_name="pull_request",
                repository="Ordinality-Labs/ordinality",
                pr_head_repo="attacker/ordinality",
                ref="refs/pull/42/merge",
                ref_protected=False,
                input_runner="",
                var_ord_runner="ord-local",
            ),
            "ubuntu-latest",
        )
        self.assertEqual(
            eval_check_runs_on(
                private=False,
                event_name="workflow_dispatch",
                repository="Ordinality-Labs/ordinality",
                pr_head_repo=None,
                ref="refs/heads/main",
                ref_protected=True,
                input_runner="ord-local",
                var_ord_runner="ord-local",
            ),
            "ubuntu-latest",
        )


if __name__ == "__main__":
    unittest.main()
