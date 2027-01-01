"""Pre-commit and pre-push hook regression tests for local `.github/workflows/check.yml` diff scoping."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        PINNED_SHA,
        ROOT,
        fast_import_branches,
        git,
        read_ref_sha,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        PINNED_SHA,
        ROOT,
        fast_import_branches,
        git,
        read_ref_sha,
        write_executable,
        write_text,
    )

_CHECK_WORKFLOW_FIXTURE = (
    "name: check\n"
    "on:\n"
    "  push:\n"
    "jobs:\n"
    "  scope:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{PINNED_SHA}\n"
    "  linux_pulumi:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{PINNED_SHA}\n"
    "  linux_appliance_container:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{PINNED_SHA}\n"
    "  linux_build:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{PINNED_SHA}\n"
    "  macos_build:\n"
    "    runs-on: macos-15\n"
    "    steps:\n"
    f"      - uses: actions/checkout@{PINNED_SHA}\n"
)


def _inject_job_comment(workflow_text: str, job_id: str, comment: str = "    # hook-diff-test") -> str:
    needle = f"\n  {job_id}:\n"
    if needle not in workflow_text:
        raise AssertionError(f"missing job {job_id} in fixture")
    return workflow_text.replace(needle, f"{needle}{comment}\n", 1)


def _setup_check_workflow_and_cli_crate(repo: Path) -> str:
    write_text(repo / ".github" / "workflows" / "check.yml", _CHECK_WORKFLOW_FIXTURE)
    write_text(
        repo / "Cargo.toml",
        '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n',
    )
    write_text(
        repo / "crates" / "pqvcs-cli" / "Cargo.toml",
        '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n',
    )
    write_text(repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
    git(repo, "add", ".github/workflows/check.yml", "Cargo.toml", "crates/pqvcs-cli")
    git(repo, "commit", "-m", "add check.yml and pqvcs-cli")
    return read_ref_sha(repo)


class PreCommitWorkflowDiffHooksMixin:
    def test_pre_commit_scopes_non_rust_check_workflow_edits_and_preserves_git_index_file(self):
        self.init_hook_repo(cargo_env_fails=True)
        _setup_check_workflow_and_cli_crate(self.repo)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # 1. Stage a non-Rust job edit (linux_appliance_container) while leaving an unstaged
        #    fail-closed top-level edit in the worktree -> pre-commit inspects the index and skips Cargo.
        write_text(
            self.repo / ".github" / "workflows" / "check.yml",
            _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_appliance_container"),
        )
        git(self.repo, "add", ".github/workflows/check.yml")
        write_text(
            self.repo / ".github" / "workflows" / "check.yml",
            _CHECK_WORKFLOW_FIXTURE.replace("  push:\n", "  push: # unstaged-header-edit\n", 1),
        )
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("automation unit tests", res.stdout)
        self.assertFalse(cargo_log.exists(), "scoped non-Rust check.yml edit must skip Cargo")

        # 2. Partial commit with alternate GIT_INDEX_FILE: default index has a fail-closed
        #    scope-job edit, while GIT_INDEX_FILE has only a scoped macos_build edit (non-Linux).
        alt_index = self.tmp_root / "partial.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        alt_env = dict(env, GIT_INDEX_FILE=str(alt_index))
        write_text(
            self.repo / ".github" / "workflows" / "check.yml",
            _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "macos_build"),
        )
        git(self.repo, "add", ".github/workflows/check.yml", env=alt_env)
        # Put fail-closed edit into default index.
        write_text(
            self.repo / ".github" / "workflows" / "check.yml",
            _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "scope"),
        )
        git(self.repo, "add", ".github/workflows/check.yml")
        res_partial = self.run_hook(".githooks/pre-commit", alt_env)
        self.assertEqual(res_partial.returncode, 0, res_partial.stdout + res_partial.stderr)
        self.assertIn("GitHub Actions SHA pinning", res_partial.stdout)
        self.assertFalse(cargo_log.exists(), "partial commit via GIT_INDEX_FILE must skip Cargo")

        # 3. Scoped Rust job edit (linux_build) in check.yml also skips local Cargo in pre-commit.
        write_text(
            self.repo / ".github" / "workflows" / "check.yml",
            _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_build"),
        )
        git(self.repo, "add", ".github/workflows/check.yml", env=alt_env)
        res_rust_job = self.run_hook(".githooks/pre-commit", alt_env)
        self.assertEqual(res_rust_job.returncode, 0, res_rust_job.stdout + res_rust_job.stderr)
        self.assertIn("GitHub Actions SHA pinning", res_rust_job.stdout)
        self.assertIn("automation unit tests", res_rust_job.stdout)
        self.assertFalse(cargo_log.exists(), "scoped Rust check.yml job edit must skip local Cargo")

        # 4. Running against the default index (which has the fail-closed scope-job edit)
        #    skips local Clippy while still running deps policy checks (cargo deny).
        write_executable(self.repo / "scripts" / "cargo-env.sh", "#!/bin/sh\nreturn 0 2>/dev/null || exit 0\n")
        res_fc = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_fc.returncode, 0, res_fc.stdout + res_fc.stderr)
        self.assertTrue(cargo_log.exists(), "fail-closed check.yml edit must still invoke deps checks")
        cargo_calls = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("clippy", cargo_calls)
        self.assertIn("deny", cargo_calls)


class PrePushWorkflowDiffHooksMixin:
    def test_pre_push_scopes_check_workflow_only_mixed_and_multi_ref_pushes(self):
        self.init_hook_repo()
        base_sha = _setup_check_workflow_and_cli_crate(self.repo)

        worker_env_log = self.tmp_root / "worker_env.log"
        worker_recorder = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf \'ARGS=%s\\n\' "$*" > "$HOOK_TEST_WORKER_ENV_LOG"\n'
            'printf \'NEEDS_DEPS=%s\\n\' "${ORD_WORKER_NEEDS_DEPS-<unset>}" >> "$HOOK_TEST_WORKER_ENV_LOG"\n'
            'printf \'CHECK_WF_SCOPED=%s\\n\' "${ORD_WORKER_CHECK_WORKFLOW_SCOPED-<unset>}" >> "$HOOK_TEST_WORKER_ENV_LOG"\n'
            'if [ -n "${ORD_WORKER_CHANGED_FILES_FILE:-}" ] && [ -f "$ORD_WORKER_CHANGED_FILES_FILE" ]; then\n'
            '  cat "$ORD_WORKER_CHANGED_FILES_FILE" >> "$HOOK_TEST_WORKER_ENV_LOG"\n'
            "fi\n"
        )
        write_executable(self.repo / "scripts" / "check.sh", worker_recorder)
        bin_dir = self.make_cargo_stubs()
        write_executable(bin_dir / "pwsh", worker_recorder)
        env = self.hook_env(bin_dir, HOOK_TEST_WORKER_ENV_LOG=worker_env_log)

        branches = fast_import_branches(
            self.repo,
            [
                (
                    "wf-only",
                    base_sha,
                    {".github/workflows/check.yml": _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_appliance_container")},
                    "branch wf-only",
                ),
                (
                    "mixed-cli-wf",
                    base_sha,
                    {
                        ".github/workflows/check.yml": _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_appliance_container"),
                        "crates/pqvcs-cli/src/main.rs": "fn main() { println!(\"ok\"); }\n",
                    },
                    "branch mixed-cli-wf",
                ),
                (
                    "wf-fail-closed",
                    base_sha,
                    {".github/workflows/check.yml": _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "scope")},
                    "branch wf-fail-closed",
                ),
                (
                    "wf-linux-build",
                    base_sha,
                    {".github/workflows/check.yml": _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_build")},
                    "branch wf-linux-build",
                ),
            ],
        )

        # 1. Scoped non-Rust workflow-only push skips check.sh/check.ps1 completely.
        wf_only_sha = branches["wf-only"]
        res_wf = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/wf-only {wf_only_sha} refs/heads/wf-only {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_wf.returncode, 0, res_wf.stdout + res_wf.stderr)
        self.assertIn("GitHub Actions SHA pinning", res_wf.stdout)
        self.assertIn("skipping full check suite", res_wf.stdout)
        self.assertFalse(worker_env_log.exists())

        # 2. Mixed crate + unrelated workflow job push stays scoped to pqvcs-cli and exports
        #    ORD_WORKER_CHECK_WORKFLOW_SCOPED=1.
        mixed_sha = branches["mixed-cli-wf"]
        res_mixed = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/mixed-cli-wf {mixed_sha} refs/heads/mixed-cli-wf {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        mixed_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli", mixed_log)
        self.assertIn("NEEDS_DEPS=0\n", mixed_log)
        self.assertIn("CHECK_WF_SCOPED=1\n", mixed_log)
        worker_env_log.unlink()

        # 3. Multi-ref push where both refs touching check.yml are cleanly scoped without
        #    workspace Rust expansion keeps ORD_WORKER_CHECK_WORKFLOW_SCOPED=1.
        res_multi_ok = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/mixed-cli-wf {mixed_sha} refs/heads/mixed-cli-wf {base_sha}\n"
                f"refs/heads/wf-only {wf_only_sha} refs/heads/wf-only {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_ok.returncode, 0, res_multi_ok.stdout + res_multi_ok.stderr)
        multi_ok_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli", multi_ok_log)
        self.assertIn("CHECK_WF_SCOPED=1\n", multi_ok_log)
        worker_env_log.unlink()

        # 4. Multi-ref push where a second ref touches a fail-closed job (scope) clears
        #    ORD_WORKER_CHECK_WORKFLOW_SCOPED=0 and sets NEEDS_DEPS=1 while keeping local crate scope.
        fc_sha = branches["wf-fail-closed"]
        res_multi_fc = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/mixed-cli-wf {mixed_sha} refs/heads/mixed-cli-wf {base_sha}\n"
                f"refs/heads/wf-fail-closed {fc_sha} refs/heads/wf-fail-closed {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_fc.returncode, 0, res_multi_fc.stdout + res_multi_fc.stderr)
        multi_fc_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli", multi_fc_log)
        self.assertIn("CHECK_WF_SCOPED=0\n", multi_fc_log)
        self.assertIn("NEEDS_DEPS=1\n", multi_fc_log)
        worker_env_log.unlink()

        # 5. Scoped Rust job workflow-only push (linux_build) skips check.sh/check.ps1 completely.
        linux_rust_sha = branches["wf-linux-build"]
        res_wf_rust = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/wf-linux-build {linux_rust_sha} refs/heads/wf-linux-build {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_wf_rust.returncode, 0, res_wf_rust.stdout + res_wf_rust.stderr)
        self.assertIn("GitHub Actions SHA pinning", res_wf_rust.stdout)
        self.assertIn("skipping full check suite", res_wf_rust.stdout)
        self.assertFalse(worker_env_log.exists())

        # 6. Multi-ref push where a second ref touches a scoped Rust job (linux_build)
        #    keeps --package pqvcs-cli and ORD_WORKER_CHECK_WORKFLOW_SCOPED=1.
        res_multi_rust = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/mixed-cli-wf {mixed_sha} refs/heads/mixed-cli-wf {base_sha}\n"
                f"refs/heads/wf-linux-build {linux_rust_sha} refs/heads/wf-linux-build {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_rust.returncode, 0, res_multi_rust.stdout + res_multi_rust.stderr)
        multi_rust_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli", multi_rust_log)
        self.assertNotIn("--workspace", multi_rust_log)
        self.assertIn("CHECK_WF_SCOPED=1\n", multi_rust_log)
        _ = os.name

    def test_pre_push_propagates_cargo_lock_scope_env_vars(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-cli", "crates/pqvcs-server-sim", "crates/pqvcs-bench"]\n',
        )
        for crate in ("pqvcs-cli", "pqvcs-server-sim", "pqvcs-bench"):
            write_text(
                self.repo / "crates" / crate / "Cargo.toml",
                f'[package]\nname = "{crate}"\nversion = "0.1.0"\n',
            )
            write_text(self.repo / "crates" / crate / "src" / "lib.rs", "pub fn ok() {}\n")
        base_lock = (
            "version = 4\n\n"
            "[[package]]\n"
            'name = "pqvcs-cli"\n'
            'version = "0.1.0"\n'
            'dependencies = [\n'
            ' "serde",\n'
            ']\n\n'
            "[[package]]\n"
            'name = "pqvcs-server-sim"\n'
            'version = "0.1.0"\n'
            'dependencies = [\n'
            ' "serde",\n'
            ']\n\n'
            "[[package]]\n"
            'name = "pqvcs-bench"\n'
            'version = "0.1.0"\n\n'
            "[[package]]\n"
            'name = "serde"\n'
            'version = "1.0.200"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n'
        )
        write_text(self.repo / "Cargo.lock", base_lock)
        worker_env_log = self.tmp_root / "cargo_lock_worker_env.log"
        worker_recorder = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf \'ARGS=%s\\n\' "$*" > "$HOOK_TEST_WORKER_ENV_LOG"\n'
            'printf \'LOCK_INTERNAL=%s\\n\' "${ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY-<unset>}" >> "$HOOK_TEST_WORKER_ENV_LOG"\n'
            'printf \'LOCK_CRATES=%s\\n\' "${ORD_WORKER_CARGO_LOCK_CRATES-<unset>}" >> "$HOOK_TEST_WORKER_ENV_LOG"\n'
        )
        write_executable(self.repo / "scripts" / "check.sh", worker_recorder)
        git(self.repo, "add", "Cargo.toml", "Cargo.lock", "crates", "scripts/check.sh")
        git(self.repo, "commit", "-m", "add workspace and Cargo.lock")
        base_sha = read_ref_sha(self.repo)

        bin_dir = self.make_cargo_stubs()
        write_executable(bin_dir / "pwsh", worker_recorder)
        env = self.hook_env(bin_dir, HOOK_TEST_WORKER_ENV_LOG=worker_env_log)

        def internal_lock_for(pkg: str) -> str:
            return base_lock.replace(
                f'name = "{pkg}"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]',
                f'name = "{pkg}"\nversion = "0.1.0"\ndependencies = [\n "pqvcs-bench",\n "serde",\n]',
            )

        branches = fast_import_branches(
            self.repo,
            [
                (
                    "lock-sim",
                    base_sha,
                    {
                        "Cargo.lock": internal_lock_for("pqvcs-server-sim"),
                        "crates/pqvcs-server-sim/src/lib.rs": "pub fn ok() { let _ = 1; }\n",
                    },
                    "branch lock-sim",
                ),
                ("lock-cli", base_sha, {"Cargo.lock": internal_lock_for("pqvcs-cli")}, "branch lock-cli"),
                ("lock-ext", base_sha, {"Cargo.lock": base_lock.replace("a" * 64, "b" * 64)}, "branch lock-ext"),
                (
                    "ws-root",
                    base_sha,
                    {
                        "Cargo.toml": '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-cli", "crates/pqvcs-server-sim", "crates/pqvcs-bench"]\n'
                    },
                    "branch ws-root",
                ),
                ("crate-only", base_sha, {"crates/pqvcs-cli/src/lib.rs": "pub fn ok() { let _ = 2; }\n"}, "branch crate-only"),
            ],
        )

        # 1. Single-ref internal-only Cargo.lock + crate edit exports =1 and crate name.
        sim_sha = branches["lock-sim"]
        res_single = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/lock-sim {sim_sha} refs/heads/lock-sim {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_single.returncode, 0, res_single.stdout + res_single.stderr)
        single_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-server-sim", single_log)
        self.assertIn("LOCK_INTERNAL=1\n", single_log)
        self.assertIn("LOCK_CRATES=pqvcs-server-sim\n", single_log)
        worker_env_log.unlink()

        # 2. Multi-ref internal-only Cargo.lock pushes deduplicate and sort crates.
        cli_sha = branches["lock-cli"]
        res_multi_ok = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/lock-sim {sim_sha} refs/heads/lock-sim {base_sha}\n"
                f"refs/heads/lock-cli {cli_sha} refs/heads/lock-cli {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_ok.returncode, 0, res_multi_ok.stdout + res_multi_ok.stderr)
        multi_ok_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli --package pqvcs-server-sim", multi_ok_log)
        self.assertIn("LOCK_INTERNAL=1\n", multi_ok_log)
        self.assertIn("LOCK_CRATES=pqvcs-cli,pqvcs-server-sim\n", multi_ok_log)
        worker_env_log.unlink()

        # 3. Multi-ref push mixing internal-only and external Cargo.lock edit fails closed.
        ext_sha = branches["lock-ext"]
        res_multi_ext = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/lock-sim {sim_sha} refs/heads/lock-sim {base_sha}\n"
                f"refs/heads/lock-ext {ext_sha} refs/heads/lock-ext {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_ext.returncode, 0, res_multi_ext.stdout + res_multi_ext.stderr)
        multi_ext_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--workspace", multi_ext_log)
        self.assertIn("LOCK_INTERNAL=0\n", multi_ext_log)
        self.assertIn("LOCK_CRATES=\n", multi_ext_log)
        worker_env_log.unlink()

        # 4. Multi-ref push mixing internal-only Cargo.lock and workspace Rust expansion fails closed.
        ws_sha = branches["ws-root"]
        res_multi_ws = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/lock-sim {sim_sha} refs/heads/lock-sim {base_sha}\n"
                f"refs/heads/ws-root {ws_sha} refs/heads/ws-root {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(res_multi_ws.returncode, 0, res_multi_ws.stdout + res_multi_ws.stderr)
        multi_ws_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--workspace", multi_ws_log)
        self.assertIn("LOCK_INTERNAL=0\n", multi_ws_log)
        self.assertIn("LOCK_CRATES=\n", multi_ws_log)
        worker_env_log.unlink()

        # 5. Crate-only push without Cargo.lock exports =0 and empty crates.
        crate_only_sha = branches["crate-only"]
        res_crate = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/crate-only {crate_only_sha} refs/heads/crate-only {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_crate.returncode, 0, res_crate.stdout + res_crate.stderr)
        crate_log = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli", crate_log)
        self.assertIn("LOCK_INTERNAL=0\n", crate_log)
        self.assertIn("LOCK_CRATES=\n", crate_log)

    def test_pre_push_multi_ref_invokes_ci_scope_once(self):
        self.init_hook_repo()
        base_sha = _setup_check_workflow_and_cli_crate(self.repo)
        scope_calls_log = self.tmp_root / "ci_scope_calls.log"
        orig_scope = self.repo / "scripts" / "ci-scope.sh"
        real_scope = self.repo / "scripts" / "ci-scope-real.sh"
        orig_scope.rename(real_scope)
        write_executable(
            orig_scope,
            "#!/usr/bin/env bash\n"
            'printf \'%s\\n\' "$*" >> "$HOOK_TEST_CI_SCOPE_LOG"\n'
            'exec bash "$(dirname "$0")/ci-scope-real.sh" "$@"\n',
        )
        worker_env_log = self.tmp_root / "batch_worker_env.log"
        worker_recorder = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf \'ARGS=%s\\n\' "$*" > "$HOOK_TEST_WORKER_ENV_LOG"\n'
        )
        write_executable(self.repo / "scripts" / "check.sh", worker_recorder)
        bin_dir = self.make_cargo_stubs()
        write_executable(bin_dir / "pwsh", worker_recorder)
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CI_SCOPE_LOG=scope_calls_log,
            HOOK_TEST_WORKER_ENV_LOG=worker_env_log,
        )
        branches = fast_import_branches(
            self.repo,
            [
                ("b-docs", base_sha, {"docs/batch-a.md": "doc a\n"}, "doc a"),
                ("b-cli", base_sha, {"crates/pqvcs-cli/src/main.rs": "fn main() { let _ = 1; }\n"}, "cli edit"),
                (
                    "b-wf",
                    base_sha,
                    {".github/workflows/check.yml": _inject_job_comment(_CHECK_WORKFLOW_FIXTURE, "linux_appliance_container")},
                    "scoped wf edit",
                ),
            ],
        )
        stdin_text = (
            f"refs/heads/b-docs {branches['b-docs']} refs/heads/b-docs {base_sha}\n"
            f"refs/heads/b-cli {branches['b-cli']} refs/heads/b-cli {base_sha}\n"
            f"refs/heads/b-wf {branches['b-wf']} refs/heads/b-wf {base_sha}\n"
        )
        res = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        calls = scope_calls_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls, ["--classify-stdin-batch"], f"expected single batched ci-scope.sh call, got: {calls}")
        self.assertIn("--package pqvcs-cli", worker_env_log.read_text(encoding="utf-8"))
        self.assertIn("GitHub Actions SHA pinning", res.stdout)