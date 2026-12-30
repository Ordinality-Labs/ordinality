"""Pre-commit and pre-push hook regression tests for site/ build and smoke checks."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        git,
        make_standalone_minimal_path,
        with_hook_git_env,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        git,
        make_standalone_minimal_path,
        with_hook_git_env,
        write_executable,
        write_text,
    )


def _setup_site_files(repo: Path) -> None:
    write_text(repo / "site" / "build.mjs", "console.log('built');\n")
    write_text(repo / "site" / "smoke.mjs", "console.log('smoked');\n")
    git(repo, "add", "site/build.mjs", "site/smoke.mjs")
    git(repo, "commit", "-m", "add site scripts")


def _write_node_stub(bin_dir: Path) -> None:
    write_executable(
        bin_dir / "node",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into node\\n' >&2\n"
        "  exit 97\n"
        "fi\n"
        'printf \'%s\\n\' "$*" >> "$HOOK_TEST_NODE_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_NODE_ARG:-}" ] && [ "${1:-}" = "$HOOK_TEST_FAIL_NODE_ARG" ]; then\n'
        '  printf \'simulated node failure: %s\\n\' "$1" >&2\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )


class SiteGitHooksTest(GitHooksTestBase):
    def test_pre_commit_site_runs_build_only_and_skips_rust(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo)
        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")

        bin_dir = self.make_cargo_stubs()
        _write_node_stub(bin_dir)
        node_log = self.tmp_root / "node.log"
        cargo_log = self.tmp_root / "cargo.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_NODE_LOG=node_log, HOOK_TEST_CARGO_LOG=cargo_log),
            self.repo,
        )
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(node_log.read_text(encoding="utf-8").splitlines(), ["site/build.mjs"])
        self.assertFalse(cargo_log.exists(), "site-only pre-commit should not invoke cargo")

    @unittest.skipIf(os.name == "nt", "POSIX minimal PATH test requires POSIX sh")
    def test_pre_commit_site_fails_closed_when_node_missing(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo)
        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")

        minimal_dir = make_standalone_minimal_path(self.tmp_root, "minimal-bin")
        env = with_hook_git_env({"PATH": str(minimal_dir)}, self.repo)
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(res.returncode, 0, "expected failure when node is missing")
        combined = res.stderr + res.stdout
        self.assertIn("node", combined.lower())
        self.assertIn("site/build.mjs", combined)

    def test_pre_push_site_runs_build_and_smoke_and_skips_rust(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")
        git(self.repo, "commit", "-m", "update site build")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_node_stub(bin_dir)
        node_log = self.tmp_root / "node.log"
        cargo_log = self.tmp_root / "cargo.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_NODE_LOG=node_log, HOOK_TEST_CARGO_LOG=cargo_log),
            self.repo,
        )
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(
            node_log.read_text(encoding="utf-8").splitlines(),
            ["site/build.mjs", "site/smoke.mjs"],
        )
        self.assertFalse(cargo_log.exists(), "site-only pre-push should not invoke cargo")

    @unittest.skipIf(os.name == "nt", "POSIX minimal PATH test requires POSIX sh")
    def test_pre_push_site_fails_closed_when_node_missing(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")
        git(self.repo, "commit", "-m", "update site build")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        minimal_dir = make_standalone_minimal_path(self.tmp_root, "minimal-bin")
        env = with_hook_git_env({"PATH": str(minimal_dir)}, self.repo)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n",
        )
        self.assertNotEqual(res.returncode, 0, "expected pre-push failure when node is missing")
        combined = res.stderr + res.stdout
        self.assertIn("node", combined.lower())
        self.assertIn("site/smoke.mjs", combined)


if __name__ == "__main__":
    unittest.main()
