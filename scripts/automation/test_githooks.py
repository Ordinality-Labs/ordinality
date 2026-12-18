import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZERO_OID = "0" * 40
PINNED_SHA = "a" * 40


def write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def shell_path(path):
    return str(path).replace("\\", "/")


def git(repo, *args):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook regression tests need git, sh, and bash",
)
class GitHooksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        self.repo.mkdir()
        self.sh = shutil.which("sh")

    def init_rename_repo(self):
        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", "hook-test@example.invalid")
        git(self.repo, "config", "commit.gpgsign", "false")
        git(self.repo, "config", "diff.renames", "true")
        with open(self.repo / "deny.toml", "w", encoding="utf-8", newline="\n") as handle:
            handle.write("[graph]\nall-features = true\n")
        git(self.repo, "add", "deny.toml")
        git(self.repo, "commit", "-m", "initial policy")
        old_sha = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "docs").mkdir()
        git(self.repo, "mv", "deny.toml", "docs/deny.md")
        return old_sha

    def copy_hook_support(self):
        for relative in (
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
            "scripts/cargo-env.sh",
        ):
            source = ROOT / relative
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def make_cargo_stubs(self):
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\nexit 0\n",
        )
        write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
        return bin_dir

    def hook_env(self, bin_dir, **values):
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        for key, value in values.items():
            env[key] = shell_path(value)
        return env

    def run_hook(self, hook, env, input_text="", *hook_args):
        return subprocess.run(
            [self.sh, hook, *hook_args],
            cwd=self.repo,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
        )

    def assert_rename_probe(self, *args):
        renamed = git(self.repo, "diff", *args, "--name-only")
        self.assertEqual(renamed, "docs/deny.md")
        expanded = git(self.repo, "diff", *args, "--name-only", "--no-renames")
        self.assertEqual(set(expanded.splitlines()), {"deny.toml", "docs/deny.md"})

    def test_pre_commit_classifies_the_source_path_of_a_staged_rename(self):
        self.init_rename_repo()
        self.copy_hook_support()
        self.assert_rename_probe("--cached")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        result = self.run_hook(".githooks/pre-commit", env)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("skipping Cargo checks", result.stdout)
        self.assertIn(
            "run -q --locked -p pqvcs-build-firewall",
            cargo_log.read_text(encoding="utf-8"),
        )

    def test_pre_commit_runs_script_lint_for_non_rust_script_and_workflow_edits(self):
        for staged_rel in ("scripts/ci-runner/run.sh", ".github/workflows/repro.yml"):
            with self.subTest(path=staged_rel):
                sub_tmp = tempfile.TemporaryDirectory()
                self.addCleanup(sub_tmp.cleanup)
                self.repo = Path(sub_tmp.name) / "repo"
                self.repo.mkdir()
                git(self.repo, "init")
                git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
                git(self.repo, "config", "user.name", "Hook Test")
                git(self.repo, "config", "user.email", "hook-test@example.invalid")
                git(self.repo, "config", "commit.gpgsign", "false")
                (self.repo / "README.md").write_text("init\n", encoding="utf-8")
                git(self.repo, "add", "README.md")
                git(self.repo, "commit", "-m", "initial")

                self.copy_hook_support()
                shutil.copy2(
                    ROOT / "scripts" / "check-action-pins.py",
                    self.repo / "scripts" / "check-action-pins.py",
                )
                lint_log = Path(sub_tmp.name) / "lint.log"
                write_executable(
                    self.repo / "scripts" / "lint-shell-and-workflows.sh",
                    "#!/usr/bin/env bash\nprintf 'linted\\n' >> \"$HOOK_TEST_LINT_LOG\"\n",
                )

                target = self.repo / staged_rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# changed\n", encoding="utf-8")
                git(self.repo, "add", staged_rel)

                bin_dir = Path(sub_tmp.name) / "bin"
                bin_dir.mkdir()
                env = self.hook_env(bin_dir, HOOK_TEST_LINT_LOG=lint_log)
                result = self.run_hook(".githooks/pre-commit", env)

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(lint_log.read_text(encoding="utf-8").strip(), "linted")
                self.assertIn("skipping Cargo checks", result.stdout)

    def commit_staged_rename(self):
        old_sha = self.init_rename_repo()
        git(self.repo, "commit", "-m", "move policy into docs")
        new_sha = git(self.repo, "rev-parse", "HEAD")
        self.copy_hook_support()
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        return old_sha, new_sha

    def run_pre_push(self, input_line):
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        result = self.run_hook(".githooks/pre-push", env, input_line, "origin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("skipping full check suite", result.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

    def test_pre_push_classifies_the_source_path_of_a_rename_for_an_existing_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        self.assert_rename_probe(f"{old_sha}...{new_sha}")
        self.run_pre_push(f"refs/heads/main {new_sha} refs/heads/main {old_sha}\n")

    def test_pre_push_classifies_the_source_path_of_a_rename_for_a_new_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        git(self.repo, "update-ref", "refs/remotes/origin/main", old_sha)
        self.assert_rename_probe(f"{old_sha}..{new_sha}")
        self.run_pre_push(f"refs/heads/docs-only {new_sha} refs/heads/docs-only {ZERO_OID}\n")

    def init_hook_repo(self, cargo_env_fails=False):
        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", "hook-test@example.invalid")
        git(self.repo, "config", "commit.gpgsign", "false")
        self.copy_hook_support()
        shutil.copy2(
            ROOT / "scripts" / "check-action-pins.py",
            self.repo / "scripts" / "check-action-pins.py",
        )
        if cargo_env_fails:
            write_executable(
                self.repo / "scripts" / "cargo-env.sh",
                "#!/bin/sh\necho 'cargo-env should not be sourced' >&2\nexit 99\n",
            )
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        write_executable(
            self.repo / "scripts" / "lint-shell-and-workflows.sh",
            "#!/usr/bin/env bash\nexit 0\n",
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "initial")
        return git(self.repo, "rev-parse", "HEAD")

    def make_minimal_path_without_python3(self, include_python=False):
        bin_dir = self.tmp_root / ("minbin_py" if include_python else "minbin_nopy")
        bin_dir.mkdir(exist_ok=True)
        for tool in ("git", "bash", "sh", "tr", "cat", "uname"):
            found = shutil.which(tool)
            self.assertIsNotNone(found, f"missing required tool {tool}")
            link = bin_dir / tool
            if not link.exists():
                os.symlink(found, link)
        if include_python:
            write_executable(
                bin_dir / "python",
                f"#!/bin/sh\nexec \"{sys.executable}\" \"$@\"\n",
            )
        return bin_dir

    def test_ci_scope_emits_action_pins_and_automation_flags(self):
        def classify(text):
            res = subprocess.run(
                ["bash", str(ROOT / "scripts" / "ci-scope.sh"), "--classify-stdin"],
                input=text,
                capture_output=True,
                text=True,
                check=True,
            )
            return dict(
                line.split("=", 1)
                for line in res.stdout.splitlines()
                if "=" in line
            )

        self.assertEqual(
            classify(".github/workflows/privacy-guard.yml\n"),
            {
                "rust": "false",
                "deps": "false",
                "actions": "true",
                "scripts": "false",
                "action_pins": "true",
                "automation": "false",
            },
        )
        self.assertEqual(
            classify("actions/sign/action.yaml\n")["action_pins"],
            "true",
        )
        self.assertEqual(
            classify("scripts/check-action-pins.py\n")["action_pins"],
            "true",
        )
        self.assertEqual(
            classify("scripts/automation/test_githooks.py\n"),
            {
                "rust": "false",
                "deps": "false",
                "actions": "false",
                "scripts": "false",
                "action_pins": "false",
                "automation": "true",
            },
        )
        self.assertEqual(
            classify(".githooks/pre-commit\n")["automation"],
            "true",
        )
        self.assertEqual(
            classify("scripts/ci-scope.sh\n")["automation"],
            "true",
        )
        self.assertEqual(
            classify(""),
            {
                "rust": "true",
                "deps": "true",
                "actions": "true",
                "scripts": "true",
                "action_pins": "true",
                "automation": "true",
            },
        )

    def test_pre_commit_workflow_only_passes_pinned_and_fails_unpinned_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Pinned workflow edit passes and skips cargo-env.sh and Cargo.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-updated\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertNotIn("automation unit tests", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Unpinned workflow edit fails pre-commit before Cargo.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            "name: sample-unpinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unpinned external action", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_automation_only_passes_and_fails_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Passing automation test passes and skips Cargo.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("automation unit tests", passed.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Failing automation test fails pre-commit and skips Cargo.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_broken_automation_case(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: automation unit tests", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_python_fallback_and_missing_python_failure(self):
        self.init_hook_repo(cargo_env_fails=True)
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-py\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")

        # Without python3 or python on PATH, pre-commit fails with an explicit message.
        no_py_bin = self.make_minimal_path_without_python3(include_python=False)
        env_no_py = os.environ.copy()
        env_no_py["PATH"] = str(no_py_bin)
        missing = self.run_hook(".githooks/pre-commit", env_no_py)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("Python (python3 or python) is required", missing.stderr)

        # Without python3 but with python on PATH, pre-commit falls back to python and passes.
        py_bin = self.make_minimal_path_without_python3(include_python=True)
        env_py = os.environ.copy()
        env_py["PATH"] = str(py_bin)
        fallback = self.run_hook(".githooks/pre-commit", env_py)
        self.assertEqual(fallback.returncode, 0, fallback.stdout + fallback.stderr)
        self.assertIn("GitHub Actions SHA pinning", fallback.stdout)

    def test_pre_push_standalone_workflow_and_automation_diffs(self):
        base_sha = self.init_hook_repo()
        bin_dir = self.tmp_root / "push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Standalone pinned workflow push runs action-pin check and skips check.sh.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: wf-pinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "update pinned workflow")
        wf_sha = git(self.repo, "rev-parse", "HEAD")
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {wf_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        # Standalone unpinned workflow push fails and skips check.sh.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            "name: wf-unpinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "unpin workflow")
        bad_wf_sha = git(self.repo, "rev-parse", "HEAD")
        res_bad_wf = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {bad_wf_sha} refs/heads/main {wf_sha}\n",
        )
        self.assertNotEqual(res_bad_wf.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", res_bad_wf.stderr)
        self.assertFalse(check_log.exists())

        # Restore valid workflow and test standalone automation-only push.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: wf-pinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "restore pinned workflow")
        clean_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "update automation test")
        auto_sha = git(self.repo, "rev-parse", "HEAD")
        res_auto = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {auto_sha} refs/heads/main {clean_sha}\n",
        )
        self.assertEqual(res_auto.returncode, 0, res_auto.stdout + res_auto.stderr)
        self.assertIn("automation unit tests", res_auto.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res_auto.stdout)
        self.assertIn("skipping full check suite", res_auto.stdout)
        self.assertFalse(check_log.exists())

        # Failing automation test fails pre-push without invoking check.sh.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertTrue(False)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "break automation test")
        bad_auto_sha = git(self.repo, "rev-parse", "HEAD")
        res_bad_auto = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {bad_auto_sha} refs/heads/main {auto_sha}\n",
        )
        self.assertNotEqual(res_bad_auto.returncode, 0)
        self.assertIn("FAILED [pre-push]: automation unit tests", res_bad_auto.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_mixed_and_multi_ref_runs_python_checks_before_check_sh(self):
        base_sha = self.init_hook_repo()
        bin_dir = self.tmp_root / "mixed_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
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
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            "name: bad\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok_updated(self):\n        self.assertEqual(3, 3)\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "unpinned workflow and automation")
        bad_ops_sha = git(self.repo, "rev-parse", "HEAD")

        # Multi-ref push with Rust ref first and broken workflow ref second must fail BEFORE check.sh.
        multi_fail = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\n"
                f"refs/heads/ops-branch {bad_ops_sha} refs/heads/ops-branch {base_sha}\n"
            ),
            "origin",
        )
        self.assertNotEqual(multi_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", multi_fail.stderr)
        self.assertFalse(check_log.exists())

        # Fix the workflow pin; now all three checks (action pins, automation tests, check.sh) run.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: good\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "pin workflow")
        good_ops_sha = git(self.repo, "rev-parse", "HEAD")

        multi_pass = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\n"
                f"refs/heads/ops-branch {good_ops_sha} refs/heads/ops-branch {base_sha}\n"
            ),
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
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("automation unit tests", res.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

