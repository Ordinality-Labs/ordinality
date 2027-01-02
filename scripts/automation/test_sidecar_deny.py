"""Automation contract tests for unified sidecar cargo-deny auditing."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    from scripts.automation.ci_scope_test_support import CHECK_WORKFLOW, CiScopeTestBase
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        git,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from scripts.automation.harness_helpers import extract_workflow_job_body
    from scripts.test_check_sidecar_deny import CheckSidecarDenyUnitTests
except ModuleNotFoundError:
    from ci_scope_test_support import CHECK_WORKFLOW, CiScopeTestBase
    from githooks_test_support import (
        GitHooksTestBase,
        git,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from harness_helpers import extract_workflow_job_body
    from scripts.test_check_sidecar_deny import CheckSidecarDenyUnitTests  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]


class SidecarDenyCiAndWiringTest(CiScopeTestBase):
    def test_ci_scope_triggers_all_three_sidecars_on_policy_or_script_changes(self) -> None:
        for path in (
            "deny.toml",
            "scripts/check-sidecar-deny.py",
            "scripts/check_sidecar_deny.py",
        ):
            with self.subTest(path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["sentry_sidecar"], "true")
                self.assertEqual(out["ord_tui"], "true")
                self.assertEqual(out["ord_mcp"], "true")
                self.assertEqual(out["rust"], "false")

        sentry_policy = self.run_classify_stdin(
            "sidecars/sentry-telemetry/deny.toml\n", mode="check", include_metadata=True
        )
        self.assertEqual(sentry_policy["sentry_sidecar"], "true")
        self.assertEqual(sentry_policy["ord_tui"], "false")
        self.assertEqual(sentry_policy["ord_mcp"], "false")
        self.assertEqual(sentry_policy["rust"], "false")

        tui_policy = self.run_classify_stdin(
            "sidecars/ord-tui/deny.toml\n", mode="check", include_metadata=True
        )
        self.assertEqual(tui_policy["ord_tui"], "true")
        self.assertEqual(tui_policy["sentry_sidecar"], "false")
        self.assertEqual(tui_policy["ord_mcp"], "false")
        self.assertEqual(tui_policy["rust"], "false")

    def test_check_workflow_linux_sidecars_restore_advisory_db_and_run_audit(self) -> None:
        workflow_text = (CHECK_WORKFLOW.parent / "linux-satellites.yml").read_text(encoding="utf-8")
        for job_name, sidecar in (
            ("linux_sentry_sidecar", "sentry-telemetry"),
            ("linux_ord_tui", "ord-tui"),
            ("linux_ord_mcp", "ord-mcp"),
        ):
            with self.subTest(job=job_name):
                body = extract_workflow_job_body(workflow_text, job_name)
                self.assertIn("- name: Restore cargo-deny advisory-db cache", body)
                self.assertIn("path: ~/.cargo/advisory-dbs", body)
                self.assertIn(
                    "key: cargo-deny-advisory-db-${{ runner.os }}-${{ runner.arch }}-${{ inputs.cache_bucket }}",
                    body,
                )
                self.assertIn(f"python3 scripts/check-sidecar-deny.py --sidecar {sidecar}", body)
                self.assertIn(f"cargo fmt --manifest-path sidecars/{sidecar}/Cargo.toml -- --check", body)
                self.assertIn(
                    f"cargo clippy --locked --manifest-path sidecars/{sidecar}/Cargo.toml --all-targets -- -D warnings",
                    body,
                )
                self.assertIn(f"cargo nextest run --locked --manifest-path sidecars/{sidecar}/Cargo.toml", body)

    def test_local_runners_and_docs_wire_sidecar_deny_script(self) -> None:
        local_run = (ROOT / "scripts" / "check_sh" / "local_run.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/check-sidecar-deny.py --all", local_run)
        self.assertIn('flush_bg_step "sidecar cargo deny check"', local_run)

        ps1_worker = (ROOT / "scripts" / "check_ps1" / "worker_and_static.ps1").read_text(encoding="utf-8")
        self.assertIn('"scripts/check-sidecar-deny.py", "--all"', ps1_worker)
        self.assertIn("sidecar cargo deny check", ps1_worker)

        conventions = (ROOT / "docs" / "agent-context" / "conventions.md").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/check-sidecar-deny.py --sidecar sentry-telemetry", conventions)
        self.assertIn("python3 scripts/check-sidecar-deny.py --sidecar ord-tui", conventions)
        self.assertIn("python3 scripts/check-sidecar-deny.py --sidecar ord-mcp", conventions)


class SidecarDenyGitHooksTest(GitHooksTestBase):
    def test_pre_commit_runs_sidecar_deny_and_fails_closed_on_violation(self) -> None:
        self.init_hook_repo()
        self.copy_hook_support(real_sidecar_deny=True)
        write_text(self.repo / "deny.toml", "[graph]\nall-features = true\n")
        write_text(
            self.repo / "sidecars" / "ord-mcp" / "Cargo.toml",
            '[package]\nname = "ord-mcp"\nversion = "0.1.0"\n\n[workspace]\n',
        )
        write_text(self.repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() {}\n")
        git(self.repo, "add", "deny.toml", "sidecars/ord-mcp/Cargo.toml", "sidecars/ord-mcp/src/main.rs")
        git(self.repo, "commit", "-m", "add ord-mcp")

        write_text(self.repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "sidecars/ord-mcp/src/main.rs")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        # Override cargo stub to also support simulated cargo deny failure.
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            'printf \'%s\\n\' "$*" >> "$HOOK_TEST_CARGO_LOG"\n'
            'if [ "${1:-}" = "deny" ] && [ "${HOOK_TEST_DENY_FAIL:-0}" = "1" ]; then\n'
            "  printf 'error[banned]: simulated banned crate\\n' >&2\n"
            "  exit 1\n"
            "fi\n"
            "exit 0\n",
        )
        cargo_log = self.tmp_root / "sidecar_deny_cargo.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log),
            self.repo,
        )

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("ord-mcp cargo deny check", passed.stdout)
        self.assertIn("deny --manifest-path", cargo_log.read_text(encoding="utf-8"))

        # Simulate a cargo-deny policy violation; hook must fail closed.
        fail_env = dict(env, HOOK_TEST_DENY_FAIL="1")
        # Speed up retry loop in test by replacing script's default sleep? No, use a stub script wrapper or test direct non-zero.
        write_executable(
            self.repo / "scripts" / "check-sidecar-deny.py",
            "#!/usr/bin/env python3\nimport sys\nsys.stderr.write('simulated deny failure\\n')\nraise SystemExit(1)\n",
        )
        failed = self.run_hook(".githooks/pre-commit", fail_env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: ord-mcp cargo deny check", failed.stderr)


class SidecarDenyPolicyParityDelegatedTest(CheckSidecarDenyUnitTests):
    """Run check-sidecar-deny unit & parity tests under scripts/automation/run_tests.py."""


if __name__ == "__main__":
    unittest.main()
