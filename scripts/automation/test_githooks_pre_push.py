"""Pre-push hook regression tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_binary_replay_test import PrePushBinaryReplayHooksMixin
    from scripts.automation.githooks_parallel_test import ParallelPrePushHooksMixin
    from scripts.automation.githooks_python_imports_test import PrePushPythonImportsHooksMixin
    from scripts.automation.githooks_visual_tools_test import PrePushVisualToolsHooksMixin
    from scripts.automation.githooks_workflow_diff_test import PrePushWorkflowDiffHooksMixin
    from scripts.automation.githooks_test_support import (
        BAD_EMAIL, BAD_LINUX_HOME, GitHooksTestBase, NOOP_UNITTEST_FAIL_STUB, NOOP_UNITTEST_STUB,
        NOREPLY_EMAIL, PINNED_SHA, ROOT, ZERO_OID, git, make_standalone_minimal_path,
        posix_arg_log_stub, posix_exit_stub, setup_standalone_packages, shell_path,
        with_hook_git_env, write_executable, write_npm_stub, write_sidecar_cargo_stub, write_text,
    )
except ModuleNotFoundError:
    from githooks_binary_replay_test import PrePushBinaryReplayHooksMixin
    from githooks_parallel_test import ParallelPrePushHooksMixin
    from githooks_python_imports_test import PrePushPythonImportsHooksMixin
    from githooks_visual_tools_test import PrePushVisualToolsHooksMixin
    from githooks_workflow_diff_test import PrePushWorkflowDiffHooksMixin
    from githooks_test_support import (
        BAD_EMAIL, BAD_LINUX_HOME, GitHooksTestBase, NOOP_UNITTEST_FAIL_STUB, NOOP_UNITTEST_STUB,
        NOREPLY_EMAIL, PINNED_SHA, ROOT, ZERO_OID, git, make_standalone_minimal_path,
        posix_arg_log_stub, posix_exit_stub, setup_standalone_packages, shell_path,
        with_hook_git_env, write_executable, write_npm_stub, write_sidecar_cargo_stub, write_text,
    )


class PrePushHooksTest(
    PrePushBinaryReplayHooksMixin,
    ParallelPrePushHooksMixin,
    PrePushVisualToolsHooksMixin,
    PrePushPythonImportsHooksMixin, PrePushWorkflowDiffHooksMixin,
    GitHooksTestBase,
):
    def test_pre_push_classifies_the_source_path_of_a_rename_for_an_existing_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        self.assert_rename_probe(f"{old_sha}...{new_sha}")
        self.run_pre_push_policy_only(f"refs/heads/main {new_sha} refs/heads/main {old_sha}\n")

    def test_pre_push_classifies_the_source_path_of_a_rename_for_a_new_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        git(self.repo, "update-ref", "refs/remotes/origin/main", old_sha)
        self.assert_rename_probe(f"{old_sha}..{new_sha}")
        self.run_pre_push_policy_only(f"refs/heads/docs-only {new_sha} refs/heads/docs-only {ZERO_OID}\n")

    def test_pre_push_standalone_workflow_and_automation_diffs(self):
        base_sha = self.init_hook_repo()
        write_text(
            self.repo / "scripts" / "check-action-pins.py",
            posix_exit_stub(exit_env="HOOK_TEST_ACTION_PINS_RC"),
        )
        write_text(
            self.repo / "scripts" / "automation" / "run_tests.py",
            posix_exit_stub(exit_env="HOOK_TEST_AUTOMATION_RC"),
        )
        bin_dir = self.tmp_root / "push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        def commit(rel, content, msg):
            write_text(self.repo / rel, content)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def push(head_sha, prev_sha, **extra_env):
            run_env = {**env, **extra_env} if extra_env else env
            return self.run_hook(".githooks/pre-push", run_env, f"refs/heads/main {head_sha} refs/heads/main {prev_sha}\n")

        pinned_wf = f"name: wf-pinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n"
        auto_ok = f"{NOOP_UNITTEST_STUB}\n"
        auto_fail = f"{NOOP_UNITTEST_FAIL_STUB}\n"
        m8_ok = f"{NOOP_UNITTEST_STUB}\n"
        m8_fail = NOOP_UNITTEST_FAIL_STUB

        # Standalone pinned workflow push runs action-pin check and skips check.sh.
        wf_sha = commit(".github/workflows/sample.yml", pinned_wf, "update pinned workflow")
        res = push(wf_sha, base_sha)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        # Standalone unpinned workflow push fails and skips check.sh.
        bad_wf_sha = commit(".github/workflows/sample.yml", "name: wf-unpinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n", "unpin workflow")
        res_bad_wf = push(bad_wf_sha, wf_sha, HOOK_TEST_ACTION_PINS_RC="1")
        self.assertNotEqual(res_bad_wf.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", res_bad_wf.stderr)
        self.assertFalse(check_log.exists())

        # Restore valid workflow and test standalone automation-only push.
        clean_sha = commit(".github/workflows/sample.yml", pinned_wf, "restore pinned workflow")
        auto_sha = commit("scripts/automation/test_sample.py", auto_ok, "update automation test")
        res_auto = push(auto_sha, clean_sha)
        self.assertEqual(res_auto.returncode, 0, res_auto.stdout + res_auto.stderr)
        self.assertIn("automation unit tests", res_auto.stdout)
        self.assertNotIn("M8 lab unit tests", res_auto.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res_auto.stdout)
        self.assertIn("skipping full check suite", res_auto.stdout)
        self.assertFalse(check_log.exists())

        # Failing automation test fails pre-push without invoking check.sh.
        bad_auto_sha = commit("scripts/automation/test_sample.py", auto_fail, "break automation test")
        res_bad_auto = push(bad_auto_sha, auto_sha, HOOK_TEST_AUTOMATION_RC="1")
        self.assertNotEqual(res_bad_auto.returncode, 0)
        self.assertIn("FAILED [pre-push]: automation unit tests", res_bad_auto.stderr)
        self.assertFalse(check_log.exists())

        # Restore automation test and verify standalone m8-lab-only push passes and fails without check.sh.
        restored_sha = commit("scripts/automation/test_sample.py", auto_ok, "restore automation test")
        m8_lab_sha = commit("scripts/m8_lab/test_sample.py", m8_ok, "update m8-lab test")
        res_m8_lab = push(m8_lab_sha, restored_sha)
        self.assertEqual(res_m8_lab.returncode, 0, res_m8_lab.stdout + res_m8_lab.stderr)
        self.assertNotIn("automation unit tests", res_m8_lab.stdout)
        self.assertIn("M8 lab unit tests", res_m8_lab.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res_m8_lab.stdout)
        self.assertIn("skipping full check suite", res_m8_lab.stdout)
        self.assertFalse(check_log.exists())

        bad_m8_lab_sha = commit("scripts/m8_lab/test_sample.py", m8_fail, "break m8-lab test")
        res_bad_m8_lab = push(bad_m8_lab_sha, m8_lab_sha)
        self.assertNotEqual(res_bad_m8_lab.returncode, 0)
        self.assertIn("FAILED [pre-push]: M8 lab unit tests", res_bad_m8_lab.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_ci_runner_only_runs_automation_tests_without_check_sh(self):
        base_sha = self.init_hook_repo()
        write_text(
            self.repo / "scripts" / "automation" / "run_tests.py",
            posix_exit_stub(exit_env="HOOK_TEST_AUTOMATION_RC"),
        )
        bin_dir = self.tmp_root / "ci_runner_push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        write_text(self.repo / "scripts" / "ci-runner" / "runner_staleness.py", "# runner staleness push\n")
        git(self.repo, "add", "scripts/ci-runner/runner_staleness.py")
        git(self.repo, "commit", "-m", "update ci-runner script")
        runner_sha = git(self.repo, "rev-parse", "HEAD")

        res = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {runner_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("automation unit tests", res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        # Failing automation test fails pre-push on a ci-runner-only push without invoking check.sh.
        res_fail = self.run_hook(".githooks/pre-push", dict(env, HOOK_TEST_AUTOMATION_RC="1"), f"refs/heads/main {runner_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: automation unit tests", res_fail.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_mixed_and_multi_ref_runs_python_checks_before_check_sh(self):
        base_sha = self.init_hook_repo()
        write_text(self.repo / "scripts" / "check-action-pins.py", posix_exit_stub(exit_env="HOOK_TEST_ACTION_PINS_RC"))
        bin_dir = self.tmp_root / "mixed_bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Branch 1: Rust-only change.
        git(self.repo, "checkout", "-b", "rust-branch")
        write_text(self.repo / "src" / "lib.rs", "pub fn ok() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "rust change")
        rust_sha = git(self.repo, "rev-parse", "HEAD")

        # Branch 2: Workflow + automation change (initially unpinned).
        git(self.repo, "checkout", "-b", "ops-branch", base_sha)
        write_text(self.repo / ".github" / "workflows" / "sample.yml", "name: bad\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n")
        write_text(self.repo / "scripts" / "automation" / "test_sample.py", f"{NOOP_UNITTEST_STUB}\n")
        git(self.repo, "add", ".github/workflows/sample.yml", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "unpinned workflow and automation")
        bad_ops_sha = git(self.repo, "rev-parse", "HEAD")

        # Multi-ref push with Rust ref first and broken workflow ref second overlaps worker mode
        # with background Python checks and still fails with the action-pin diagnostic.
        multi_fail = self.run_hook(
            ".githooks/pre-push",
            dict(env, HOOK_TEST_ACTION_PINS_RC="1"),
            f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\nrefs/heads/ops-branch {bad_ops_sha} refs/heads/ops-branch {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(multi_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", multi_fail.stderr)
        if check_log.exists():
            check_log.unlink()

        # Fix the workflow pin; now all three checks (action pins, automation tests, check.sh) run.
        write_text(self.repo / ".github" / "workflows" / "sample.yml", f"name: good\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n")
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "pin workflow")
        good_ops_sha = git(self.repo, "rev-parse", "HEAD")

        multi_pass = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\nrefs/heads/ops-branch {good_ops_sha} refs/heads/ops-branch {base_sha}\n",
            "origin",
        )
        self.assertEqual(multi_pass.returncode, 0, multi_pass.stdout + multi_pass.stderr)
        self.assertIn("GitHub Actions SHA pinning", multi_pass.stdout)
        self.assertIn("automation unit tests", multi_pass.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

    def test_pre_push_fail_open_runs_python_checks_and_check_sh(self):
        self.init_hook_repo()
        bin_dir = self.tmp_root / "failopen_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Empty stdin fails open and runs action-pin check, automation tests, and check.sh.
        res = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("privacy and hygiene guard", res.stdout)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("automation unit tests", res.stdout)
        self.assertIn("M8 lab unit tests", res.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

    def test_pre_push_targets_owning_automation_module_and_fails_open(self):
        self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_CHECK_LOG=check_log)

        ok_stubs = (
            ("test_required_checks.py", "RequiredChecksStub"),
            ("test_workflow_concurrency.py", "WorkflowConcurrencyStub"),
            ("test_ci_scope_workflows.py", "CiScopeStub"),
        )
        for filename, cls_name in ok_stubs:
            write_text(
                self.repo / "scripts" / "automation" / filename,
                f"import unittest\n\n\nclass {cls_name}(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            )
        write_text(
            self.repo / "scripts" / "automation" / "test_other.py",
            "import unittest\n\n\nclass OtherStub(unittest.TestCase):\n    def test_fails_when_run(self):\n        self.fail('should not run for targeted push')\n",
        )
        git(
            self.repo,
            "add",
            *(f"scripts/automation/{name}" for name, _ in ok_stubs),
            "scripts/automation/test_other.py",
        )
        git(self.repo, "commit", "-m", "add targeted and failing stubs")
        stubs_sha = git(self.repo, "rev-parse", "HEAD")

        def commit_branch(branch, rel, body, msg):
            git(self.repo, "checkout", "-b", branch, stubs_sha)
            write_text(self.repo / rel, body)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def assert_targeted(stdin_text, expected_tests, check_no_m8=False):
            res = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("GitHub Actions SHA pinning", res.stdout)
            self.assertIn("automation unit tests", res.stdout)
            self.assertRegex(res.stderr, rf"Ran {expected_tests} tests in [\d.]+s \(\d+ workers?\)")
            self.assertIn("OK", res.stderr)
            self.assertNotIn("test_other", res.stderr)
            if check_no_m8:
                self.assertNotIn("M8 lab unit tests", res.stdout)
            self.assertFalse(cargo_log.exists())
            self.assertFalse(check_log.exists())

        def assert_fail_open(stdin_text, run_env=env, *, expect_no_worker=True):
            if check_log.exists():
                check_log.unlink()
            res = self.run_hook(".githooks/pre-push", run_env, stdin_text, "origin")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("FAIL: test_fails_when_run", res.stderr)
            self.assertIn("FAILED [pre-push]: automation unit tests", res.stderr)
            if expect_no_worker:
                self.assertFalse(check_log.exists())
            elif check_log.exists():
                check_log.unlink()

        # Targeted workflow push runs only owning modules (not test_other) and passes (real run_tests.py).
        workflow_sha = commit_branch(
            "workflow-branch",
            ".github/workflows/privacy-guard.yml",
            f"name: privacy-guard\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            "update privacy-guard workflow",
        )
        wf_ref = f"refs/heads/workflow-branch {workflow_sha} refs/heads/workflow-branch {stubs_sha}\n"
        assert_targeted(wf_ref, 2, check_no_m8=True)

        # Multi-ref push accumulates paths across pushed refs and runs all owning modules (real run_tests.py).
        scope_sha = commit_branch("scope-branch", ".github/codeql/codeql-config.yml", "name: test-codeql\n", "update codeql-config")
        assert_targeted(f"{wf_ref}refs/heads/scope-branch {scope_sha} refs/heads/scope-branch {stubs_sha}\n", 3)

        # Unmapped automation file fails open to the full suite (real run_tests.py).
        unknown_sha = commit_branch("unknown-branch", "scripts/automation/unknown_helper.py", "VALUE = 1\n", "add unknown automation helper")
        assert_fail_open(f"refs/heads/unknown-branch {unknown_sha} refs/heads/unknown-branch {stubs_sha}\n")

        # Remaining routing cases (ORD_FULL_PREPUSH=1, empty stdin, detached HEAD)
        # verify the exact arguments (--paths-stdin vs []) passed to run_tests.py via POSIX arg-log stub.
        args_log = self.tmp_root / "automation_args.log"
        arg_stub = posix_arg_log_stub("HOOK_TEST_AUTOMATION_ARGS_LOG")
        write_text(self.repo / "scripts" / "automation" / "run_tests.py", arg_stub)
        arg_env = dict(env, HOOK_TEST_AUTOMATION_ARGS_LOG=shell_path(args_log))

        def run_logged_args(stdin_text, run_env=arg_env, *, expect_no_worker=True):
            args_log.unlink(missing_ok=True)
            check_log.unlink(missing_ok=True)
            res = self.run_hook(".githooks/pre-push", run_env, stdin_text, "origin")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("automation unit tests", res.stdout)
            if expect_no_worker:
                self.assertFalse(check_log.exists())
            return [json.loads(line) for line in args_log.read_text(encoding="utf-8").splitlines()]

        self.assertEqual(run_logged_args(wf_ref, run_env=dict(arg_env, ORD_FULL_PREPUSH="1")), [[]])
        self.assertEqual(run_logged_args("", expect_no_worker=False), [[]])
        git(self.repo, "checkout", "--detach", workflow_sha)
        write_text(self.repo / "scripts" / "automation" / "run_tests.py", arg_stub)
        self.assertEqual(run_logged_args(wf_ref), [["--paths-stdin"]])

    def test_pre_push_advances_base_for_rebased_and_merged_docs_branch(self):
        base_sha = self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        privacy_args_log = self.tmp_root / "privacy_args.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_PRIVACY_ARGS_LOG=privacy_args_log,
        )

        # Install arg-capturing privacy-guard stub on base commit.
        privacy_stub = posix_arg_log_stub("HOOK_TEST_PRIVACY_ARGS_LOG")
        write_text(self.repo / "scripts" / "privacy-guard.py", privacy_stub)
        write_text(
            self.repo / "crates" / "pqvcs-kernel" / "Cargo.toml",
            '[package]\nname = "pqvcs-kernel"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn base() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "setup crate and privacy arg stub")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Create docs-only feature branch and simulate an existing remote push.
        git(self.repo, "checkout", "-b", "docs-sync", fork_sha)
        write_text(self.repo / "docs" / "sync-probe.md", "docs branch change\n")
        git(self.repo, "add", "docs/sync-probe.md")
        git(self.repo, "commit", "-m", "docs sync probe")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Advance main with Rust, workflow, automation, and dependency changes,
        # plus a non-noreply author email commit that must not be rescanned on branch sync.
        git(self.repo, "checkout", "main")
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn main_change() {}\n")
        write_text(self.repo / "deny.toml", "[graph]\nall-features = true\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: main-wf\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2, 2)\n",
        )
        git(self.repo, "add", "crates/pqvcs-kernel/src/lib.rs", "deny.toml", ".github/workflows/sample.yml", "scripts/automation/test_sample.py")
        bad_author_env = env.copy()
        bad_author_env["GIT_AUTHOR_EMAIL"] = BAD_EMAIL
        bad_author_env["GIT_COMMITTER_EMAIL"] = BAD_EMAIL
        subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "main touches rust, deps, workflow, automation"],
            check=True,
            capture_output=True,
            env=bad_author_env,
        )
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # 1. Rebase docs-sync onto origin/main.
        git(self.repo, "checkout", "docs-sync")
        git(self.repo, "rebase", "origin/main")
        rebased_sha = git(self.repo, "rev-parse", "HEAD")

        rebase_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-sync {rebased_sha} refs/heads/docs-sync {remote_sha}\n",
            "origin",
        )
        self.assertEqual(rebase_res.returncode, 0, rebase_res.stdout + rebase_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", rebase_res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", rebase_res.stdout)
        self.assertNotIn("automation unit tests", rebase_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{main_tip}..{rebased_sha}"]'],
        )
        privacy_args_log.unlink()

        # 2. Merge origin/main into an existing docs-only branch.
        git(self.repo, "checkout", "-b", "docs-merge", remote_sha)
        git(self.repo, "merge", "--no-edit", "origin/main")
        merged_sha = git(self.repo, "rev-parse", "HEAD")

        merge_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {merged_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertEqual(merge_res.returncode, 0, merge_res.stdout + merge_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", merge_res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", merge_res.stdout)
        self.assertNotIn("automation unit tests", merge_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{main_tip}..{merged_sha}"]'],
        )

        # 3. Real privacy-guard.py passes on merged branch (ignores main's BAD_EMAIL commit)
        #    and catches a privacy leak introduced on the branch itself.
        self.install_real_privacy_guard()
        real_merge_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {merged_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertEqual(real_merge_res.returncode, 0, real_merge_res.stdout + real_merge_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", real_merge_res.stdout)

        write_text(self.repo / "docs" / "sync-probe.md", f"leaked path: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/sync-probe.md")
        git(self.repo, "commit", "-m", "leak on synced branch")
        leaked_sha = git(self.repo, "rev-parse", "HEAD")
        leak_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {leaked_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertNotEqual(leak_res.returncode, 0)
        self.assertIn("local home path in docs/sync-probe.md:", leak_res.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", leak_res.stderr)

    def test_pre_push_merge_conflict_edit_runs_matching_checks_and_excludes_unrelated_main_crates(self):
        self.init_hook_repo()
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        for crate in ("crate-a", "crate-b"):
            write_text(
                self.repo / "crates" / crate / "Cargo.toml",
                f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            write_text(self.repo / "crates" / crate / "src" / "lib.rs", "pub fn val() -> u32 { 1 }\n")
        git(self.repo, "add", "crates", "scripts/check.sh")
        git(self.repo, "commit", "-m", "add two crates")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Feature branch modifies crate-a and docs.
        git(self.repo, "checkout", "-b", "conflict-branch", fork_sha)
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 2 }\n")
        write_text(self.repo / "docs" / "branch.md", "branch doc\n")
        git(self.repo, "add", "crates/crate-a/src/lib.rs", "docs/branch.md")
        git(self.repo, "commit", "-m", "branch edit crate-a")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Main modifies crate-a (conflicting) and crate-b (unrelated).
        git(self.repo, "checkout", "main")
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 3 }\n")
        write_text(self.repo / "crates" / "crate-b" / "src" / "lib.rs", "pub fn val() -> u32 { 99 }\n")
        git(self.repo, "add", "crates/crate-a/src/lib.rs", "crates/crate-b/src/lib.rs")
        git(self.repo, "commit", "-m", "main edits crate-a and crate-b")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # Merge origin/main into conflict-branch, resolve conflict in crate-a,
        # and also edit a workflow file during conflict resolution.
        git(self.repo, "checkout", "conflict-branch")
        merge_proc = subprocess.run(
            ["git", "-C", str(self.repo), "merge", "origin/main"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(merge_proc.returncode, 0, "expected merge conflict in crate-a")
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 23 }\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: resolved\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", "crates/crate-a/src/lib.rs", ".github/workflows/sample.yml")
        git(self.repo, "commit", "--no-edit")
        merged_sha = git(self.repo, "rev-parse", "HEAD")

        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/conflict-branch {merged_sha} refs/heads/conflict-branch {remote_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        check_args = check_log.read_text(encoding="utf-8")
        self.assertIn("--package crate-a", check_args)
        self.assertNotIn("crate-b", check_args)

    def test_pre_push_handles_branch_reset_to_origin_main_without_fail_open(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_CHECK_LOG=check_log)
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Feature branch had a commit pushed previously.
        git(self.repo, "checkout", "-b", "reset-branch", fork_sha)
        write_text(self.repo / "docs" / "temp.md", "temporary branch doc\n")
        git(self.repo, "add", "docs/temp.md")
        git(self.repo, "commit", "-m", "temp branch commit")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Main advances with a Rust change.
        git(self.repo, "checkout", "main")
        write_text(self.repo / "src" / "lib.rs", "pub fn main_only() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "main rust change")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # Reset reset-branch directly to origin/main (effective_base == local_sha).
        git(self.repo, "checkout", "reset-branch")
        git(self.repo, "reset", "--hard", "origin/main")

        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/reset-branch {main_tip} refs/heads/reset-branch {remote_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("no new commits or file changes in pushed refs; skipping checks", res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res.stdout)
        self.assertNotIn("automation unit tests", res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())

    def test_pre_push_skips_upstream_advancement_for_default_branch_non_sync_and_missing_remote_ref(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        privacy_args_log = self.tmp_root / "privacy_args.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_PRIVACY_ARGS_LOG=privacy_args_log,
        )

        privacy_stub = posix_arg_log_stub("HOOK_TEST_PRIVACY_ARGS_LOG")
        write_text(self.repo / "scripts" / "privacy-guard.py", privacy_stub)
        git(self.repo, "add", "scripts/privacy-guard.py")
        git(self.repo, "commit", "-m", "install privacy arg stub")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Advance main with a Rust change.
        write_text(self.repo / "src" / "lib.rs", "pub fn on_main() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "rust on main")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # 1. Direct push to refs/heads/main keeps remote_sha..local_sha and runs check.sh.
        main_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {main_tip} refs/heads/main {fork_sha}\n",
            "origin",
        )
        self.assertEqual(main_res.returncode, 0, main_res.stdout + main_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 2. Direct push to refs/heads/master keeps remote_sha..local_sha and runs check.sh.
        master_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/master {main_tip} refs/heads/master {fork_sha}\n",
            "origin",
        )
        self.assertEqual(master_res.returncode, 0, master_res.stdout + master_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 3. Direct push to custom default branch via refs/remotes/origin/HEAD keeps remote_sha..local_sha.
        git(self.repo, "update-ref", "refs/remotes/origin/trunk", main_tip)
        git(self.repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
        trunk_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/trunk {main_tip} refs/heads/trunk {fork_sha}\n",
            "origin",
        )
        self.assertEqual(trunk_res.returncode, 0, trunk_res.stdout + trunk_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 4. Non-sync force push (amended commit still based on fork_sha) keeps remote_sha..local_sha.
        git(self.repo, "checkout", "-b", "non-sync-branch", fork_sha)
        write_text(self.repo / "docs" / "note.md", "v1\n")
        git(self.repo, "add", "docs/note.md")
        git(self.repo, "commit", "-m", "v1")
        old_branch_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "note.md", "v2\n")
        git(self.repo, "add", "docs/note.md")
        git(self.repo, "commit", "--amend", "-m", "v2")
        amended_sha = git(self.repo, "rev-parse", "HEAD")

        non_sync_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/non-sync-branch {amended_sha} refs/heads/non-sync-branch {old_branch_sha}\n",
            "origin",
        )
        self.assertEqual(non_sync_res.returncode, 0, non_sync_res.stdout + non_sync_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", non_sync_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{old_branch_sha}..{amended_sha}"]'],
        )
        privacy_args_log.unlink()

        # 5. Missing remote tracking refs keep remote_sha...local_sha even for a rebased branch.
        git(self.repo, "rebase", "origin/main")
        rebased_without_tracking_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/trunk")

        missing_ref_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/non-sync-branch {rebased_without_tracking_sha} refs/heads/non-sync-branch {old_branch_sha}\n",
            "origin",
        )
        self.assertEqual(missing_ref_res.returncode, 0, missing_ref_res.stdout + missing_ref_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{old_branch_sha}..{rebased_without_tracking_sha}"]'],
        )

    def test_pre_push_sentry_sidecar_only_runs_all_four_checks_with_nextest_and_test_fallback(self):
        self.init_hook_repo()
        setup_standalone_packages(self.repo, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 42; }\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs")
        git(self.repo, "commit", "-m", "edit sentry sidecar")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "sidecar_pre_push_cargo.log"
        npm_log = self.tmp_root / "sidecar_pre_push_npm.log"
        check_log = self.tmp_root / "sidecar_pre_push_check.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log),
            self.repo,
        )
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        # 1. With cargo-nextest on PATH, runs fmt, clippy, nextest (no redundant cargo check); skips Pulumi and check.sh.
        res_nextest = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res_nextest.returncode, 0, res_nextest.stdout + res_nextest.stderr)
        self.assertFalse(npm_log.exists())
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
            ],
        )

        # 2. Without cargo-nextest on PATH, falls back to cargo test --locked.
        no_nextest_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_no_nextest", include_cargo=True)
        cargo_log_fallback = self.tmp_root / "sidecar_pre_push_fallback_cargo.log"
        env_fallback = dict(os.environ, PATH=str(no_nextest_bin), HOOK_TEST_CARGO_LOG=shell_path(cargo_log_fallback), HOOK_TEST_CHECK_LOG=shell_path(check_log))
        env_fallback.pop("OS", None)
        if os.name == "nt":
            env_fallback["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_fallback = self.run_hook(".githooks/pre-push", env_fallback, push_stdin, "origin")
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stdout + res_fallback.stderr)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log_fallback.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
                "test --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
            ],
        )

        # 3. Failure in sidecar clippy fails pre-push.
        res_fail = self.run_hook(".githooks/pre-push", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"), push_stdin, "origin")
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: Sentry sidecar cargo clippy", res_fail.stderr)

    def test_pre_push_pulumi_only_runs_both_packages_and_fails_closed_on_missing_deps(self):
        self.init_hook_repo(cargo_env_fails=True)
        setup_standalone_packages(self.repo, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const ok = 99;\n")
        git(self.repo, "add", "infra/pulumi/index.ts")
        git(self.repo, "commit", "-m", "edit pulumi infra")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_npm_stub(bin_dir)
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "pulumi_pre_push_cargo.log"
        npm_log = self.tmp_root / "pulumi_pre_push_npm.log"
        check_log = self.tmp_root / "pulumi_pre_push_check.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log),
            self.repo,
        )
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        # 1. Runs typecheck and build in BOTH infra/pulumi and infra/pulumi/policy, skips Cargo and check.sh.
        res = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(check_log.exists())
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 4, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/infra/pulumi|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[1].replace("\\", "/").endswith("/infra/pulumi|run build"), npm_lines)
        self.assertTrue(npm_lines[2].replace("\\", "/").endswith("/infra/pulumi/policy|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[3].replace("\\", "/").endswith("/infra/pulumi/policy|run build"), npm_lines)

        # 2. Missing policy node_modules fails closed with npm ci instructions.
        shutil.rmtree(self.repo / "infra" / "pulumi" / "policy" / "node_modules")
        res_missing = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("infra/pulumi/policy/node_modules is missing", res_missing.stderr)
        self.assertIn("npm ci", res_missing.stderr)

        # 3. Missing npm on PATH fails closed with actionable npm ci instructions.
        write_text(self.repo / "infra" / "pulumi" / "policy" / "node_modules" / ".keep", "")
        no_npm_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_no_npm", include_npm=False)
        env_no_npm = dict(os.environ, PATH=str(no_npm_bin))
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-push", env_no_npm, push_stdin, "origin")
        self.assertNotEqual(res_no_npm.returncode, 0)
        self.assertIn("npm is required for Pulumi TypeScript checks", res_no_npm.stderr)
        self.assertIn("npm ci", res_no_npm.stderr)

    def test_pre_push_full_prepush_mixed_fail_open_and_core_only_standalone_packages(self):
        self.init_hook_repo()
        setup_standalone_packages(self.repo, include_workspace=True, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "matrix_pre_push_cargo.log"
        npm_log = self.tmp_root / "matrix_pre_push_npm.log"
        check_log = self.tmp_root / "matrix_pre_push_check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log)

        # 1. Core crate-only push skips Sentry sidecar and Pulumi checks.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(self.repo, "commit", "-m", "core crate edit")
        core_sha = git(self.repo, "rev-parse", "HEAD")

        res_core = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {core_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_core.returncode, 0, res_core.stdout + res_core.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 2. Core crate-only push WITH ORD_FULL_PREPUSH=1 runs Pulumi, Sentry sidecar, and full check.sh.
        check_log.unlink()
        res_full = self.run_hook(".githooks/pre-push", dict(env, ORD_FULL_PREPUSH="1"), f"refs/heads/main {core_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 3)
        self.assertIn("ORD_FULL_PREPUSH=1", res_full.stdout)
        self.assertTrue(check_log.exists())

        # 3. Sidecar-only push WITH ORD_FULL_PREPUSH=1 runs both Pulumi and Sentry sidecar checks.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 7; }\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs")
        git(self.repo, "commit", "-m", "sidecar edit for full prepush")
        sidecar_sha = git(self.repo, "rev-parse", "HEAD")

        res_sidecar_full = self.run_hook(".githooks/pre-push", dict(env, ORD_FULL_PREPUSH="1"), f"refs/heads/main {sidecar_sha} refs/heads/main {core_sha}\n", "origin")
        self.assertEqual(res_sidecar_full.returncode, 0, res_sidecar_full.stdout + res_sidecar_full.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 3)
        self.assertFalse(check_log.exists())

        # 4. Mixed push (core + sidecar + Pulumi) runs all three.
        cargo_log.unlink()
        npm_log.unlink()
        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const mixed = 1;\n")
        git(self.repo, "add", "infra/pulumi/index.ts")
        git(self.repo, "commit", "-m", "pulumi edit for mixed push")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")

        res_mixed = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {mixed_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 3)
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 5. Fail-open (empty stdin) runs Pulumi, Sentry sidecar, and check.sh.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        res_fail_open = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 3)
        self.assertTrue(check_log.exists())

    def test_pre_push_mixed_crate_fixture_and_global_workspace_fallback(self):
        self.init_hook_repo()
        for crate in ("pqvcs-cli", "pqvcs-server-sim"):
            write_text(self.repo / "crates" / crate / "Cargo.toml", f'[package]\nname = "{crate}"\nversion = "0.1.0"\n')
            write_text(self.repo / "crates" / crate / "src" / "lib.rs", "pub fn ok() {}\n")
        write_executable(self.repo / "scripts" / "check.sh", '#!/bin/sh\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        git(self.repo, "add", "crates", "scripts/check.sh")
        git(self.repo, "commit", "-m", "add stub crates and check.sh")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.tmp_root / "mixed_push_bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        check_log = self.tmp_root / "mixed_push_check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Mixed crate + fixture passes --package for both owning crates.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
        write_text(self.repo / "docs" / "m4" / "approved-wire-table.json", "{}\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs", "docs/m4/approved-wire-table.json")
        git(self.repo, "commit", "-m", "mixed crate and fixture")
        fixture_sha = git(self.repo, "rev-parse", "HEAD")
        res_fixture = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {fixture_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_fixture.returncode, 0, res_fixture.stdout + res_fixture.stderr)
        fixture_out = check_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-cli --package pqvcs-server-sim", fixture_out)
        self.assertNotIn("--workspace", fixture_out)

        # Mixed crate + scripts/check.sh falls back to --workspace.
        check_log.unlink()
        write_text(self.repo / "scripts" / "check.sh", '#!/bin/sh\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\n# touched\nexit 0\n')
        git(self.repo, "add", "scripts/check.sh")
        git(self.repo, "commit", "-m", "touch scripts/check.sh")
        global_sha = git(self.repo, "rev-parse", "HEAD")
        res_global = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {global_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_global.returncode, 0, res_global.stdout + res_global.stderr)
        global_out = check_log.read_text(encoding="utf-8")
        self.assertIn("--workspace", global_out)
        self.assertNotIn("--package pqvcs-cli", global_out)


if __name__ == "__main__":
    unittest.main()
