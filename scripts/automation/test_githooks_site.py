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


def _setup_site_files(repo: Path, *, with_parity_scripts: bool = False) -> None:
    write_text(repo / "site" / "build.mjs", "console.log('built');\n")
    write_text(repo / "site" / "smoke.mjs", "console.log('smoked');\n")
    paths = ["site/build.mjs", "site/smoke.mjs"]
    if with_parity_scripts:
        write_text(
            repo / "site" / "site_audit.py",
            "import os, sys\n"
            "args = ' '.join(sys.argv[1:])\n"
            "key = 'site_audit_json' if '--json' in sys.argv[1:] else 'site_audit'\n"
            "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write(key + '\\n')\n"
            "if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == key:\n"
            "    sys.stderr.write(f'simulated failure: {key}\\n')\n"
            "    sys.exit(1)\n"
            "if '--json' in sys.argv[1:]:\n"
            "    print('{\"ok\": true}')\n",
        )
        write_text(
            repo / "site" / "test_site_audit.py",
            "import os, unittest\n\n"
            "class SiteStubTest(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
            "            f.write('site_unittest\\n')\n"
            "        if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'site_unittest':\n"
            "            self.fail('simulated site_unittest failure')\n",
        )
        write_text(
            repo / "docs" / "prototypes" / "prototype_audit.py",
            "import os, sys\n"
            "args = ' '.join(sys.argv[1:])\n"
            "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write('prototype_audit' + (':' + args if args else '') + '\\n')\n"
            "if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'prototype_audit':\n"
            "    sys.stderr.write('simulated failure: prototype_audit\\n')\n"
            "    sys.exit(1)\n",
        )
        write_text(
            repo / "docs" / "prototypes" / "test_prototype_site_audit.py",
            "import os, unittest\n\n"
            "class PrototypeSiteStubTest(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
            "            f.write('prototype_site_unittest\\n')\n"
            "        if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'prototype_site_unittest':\n"
            "            self.fail('simulated prototype_site_unittest failure')\n",
        )
        paths.extend(
            [
                "site/site_audit.py",
                "site/test_site_audit.py",
                "docs/prototypes/prototype_audit.py",
                "docs/prototypes/test_prototype_site_audit.py",
            ]
        )
    git(repo, "add", *paths)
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


EXPECTED_PARITY_STEPS = [
    "site_audit",
    "site_audit_json",
    "site_unittest",
    "prototype_audit",
    "prototype_site_unittest",
]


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

    def test_pre_commit_runs_five_parity_checks_on_expanded_paths_and_fails_closed(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo, with_parity_scripts=True)
        write_text(self.repo / "docs" / "prototypes" / "tokens.css", ":root { --bg: #000; }\n")
        git(self.repo, "add", "docs/prototypes/tokens.css")

        bin_dir = self.make_cargo_stubs()
        _write_node_stub(bin_dir)
        node_log = self.tmp_root / "node.log"
        cargo_log = self.tmp_root / "cargo.log"
        py_log = self.tmp_root / "site_py.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_NODE_LOG=node_log,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_SITE_PY_LOG=py_log,
            ),
            self.repo,
        )
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(node_log.read_text(encoding="utf-8").splitlines(), ["site/build.mjs"])
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), EXPECTED_PARITY_STEPS)
        self.assertFalse(cargo_log.exists(), "tokens.css pre-commit should not invoke cargo")

        for fail_key in EXPECTED_PARITY_STEPS:
            with self.subTest(pre_commit_fail_step=fail_key):
                py_log.unlink(missing_ok=True)
                fail_env = env.copy()
                fail_env["HOOK_TEST_FAIL_SITE_PY"] = fail_key
                fail_res = self.run_hook(".githooks/pre-commit", fail_env)
                self.assertNotEqual(fail_res.returncode, 0, f"expected pre-commit failure on {fail_key}")
                self.assertIn("FAILED [pre-commit]:", fail_res.stderr)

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

    def test_pre_push_runs_five_parity_checks_on_expanded_paths_and_fails_closed(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo, with_parity_scripts=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "SUMMARY.md", "# Summary\n")
        git(self.repo, "add", "docs/SUMMARY.md")
        git(self.repo, "commit", "-m", "update docs summary")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_node_stub(bin_dir)
        node_log = self.tmp_root / "node.log"
        cargo_log = self.tmp_root / "cargo.log"
        py_log = self.tmp_root / "site_py.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_NODE_LOG=node_log,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_SITE_PY_LOG=py_log,
            ),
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
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), EXPECTED_PARITY_STEPS)
        self.assertFalse(cargo_log.exists(), "docs/SUMMARY.md pre-push should not invoke cargo")

        for fail_key in EXPECTED_PARITY_STEPS:
            with self.subTest(pre_push_fail_step=fail_key):
                py_log.unlink(missing_ok=True)
                fail_env = env.copy()
                fail_env["HOOK_TEST_FAIL_SITE_PY"] = fail_key
                fail_res = self.run_hook(
                    ".githooks/pre-push",
                    fail_env,
                    f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n",
                )
                self.assertNotEqual(fail_res.returncode, 0, f"expected pre-push failure on {fail_key}")
                self.assertIn("FAILED [pre-push]:", fail_res.stderr)

    def test_pre_push_full_mode_runs_site_parity_checks_on_unrelated_change(self) -> None:
        self.init_hook_repo()
        _setup_site_files(self.repo, with_parity_scripts=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "notes.md", "# Notes\n")
        git(self.repo, "add", "docs/notes.md")
        git(self.repo, "commit", "-m", "unrelated doc edit")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_node_stub(bin_dir)
        node_log = self.tmp_root / "node.log"
        py_log = self.tmp_root / "site_py.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_NODE_LOG=node_log,
                HOOK_TEST_SITE_PY_LOG=py_log,
                ORD_FULL_PREPUSH="1",
            ),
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
        ran_steps = py_log.read_text(encoding="utf-8").splitlines()
        for expected in EXPECTED_PARITY_STEPS:
            self.assertIn(expected, ran_steps)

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
