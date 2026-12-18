import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZERO_OID = "0" * 40


def write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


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

    def run_hook(self, hook, env, input_text=""):
        return subprocess.run(
            [self.sh, hook],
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
        result = self.run_hook(".githooks/pre-push", env, input_line)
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
