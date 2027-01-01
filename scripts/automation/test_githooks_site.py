"""Pre-commit and pre-push hook regression tests for site/ build, smoke, and parity checks."""

from __future__ import annotations

import os
import shutil
import tempfile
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
    write_text(
        repo / "site" / "site_audit.py",
        "import os, sys\n"
        "args = ' '.join(sys.argv[1:])\n"
        "key = 'site_audit_json' if '--json' in sys.argv[1:] else ('site_audit:' + args if args else 'site_audit')\n"
        "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write(key + '\\n')\n"
        "fail_target = os.environ.get('HOOK_TEST_FAIL_SITE_PY', '')\n"
        "if fail_target in (key, 'site_audit'):\n"
        "    sys.stderr.write(f'simulated failure: {key}\\n')\n"
        "    sys.exit(1)\n"
        "if '--json' in sys.argv[1:]:\n"
        "    print('{\"ok\": true}')\n",
    )
    write_text(
        repo / "site" / "run_tests.py",
        "import os, sys\n"
        "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write('site_run_tests\\n')\n"
        "if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'site_run_tests':\n"
        "    sys.stderr.write('simulated failure: site_run_tests\\n')\n"
        "    sys.exit(1)\n",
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
        "key = 'prototype_audit' + (':' + args if args else '')\n"
        "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write(key + '\\n')\n"
        "fail_target = os.environ.get('HOOK_TEST_FAIL_SITE_PY', '')\n"
        "if fail_target in (key, 'prototype_audit'):\n"
        "    sys.stderr.write(f'simulated failure: {key}\\n')\n"
        "    sys.exit(1)\n",
    )
    write_text(
        repo / "scripts" / "cli_contract_audit.py",
        "import os, sys\n"
        "with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
        "    f.write('cli_contract_audit\\n')\n"
        "if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'cli_contract_audit':\n"
        "    sys.stderr.write('simulated failure: cli_contract_audit\\n')\n"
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
    write_text(
        repo / "docs" / "prototypes" / "test_prototype_css_audit.py",
        "import os, unittest\n\n"
        "class PrototypeCssStubTest(unittest.TestCase):\n"
        "    def test_ok(self):\n"
        "        with open(os.environ['HOOK_TEST_SITE_PY_LOG'], 'a', encoding='utf-8') as f:\n"
        "            f.write('prototype_css_unittest\\n')\n"
        "        if os.environ.get('HOOK_TEST_FAIL_SITE_PY') == 'prototype_css_unittest':\n"
        "            self.fail('simulated prototype_css_unittest failure')\n",
    )
    git(
        repo,
        "add",
        "site/build.mjs",
        "site/smoke.mjs",
        "site/site_audit.py",
        "site/run_tests.py",
        "site/test_site_audit.py",
        "scripts/cli_contract_audit.py",
        "docs/prototypes/prototype_audit.py",
        "docs/prototypes/test_prototype_site_audit.py",
        "docs/prototypes/test_prototype_css_audit.py",
    )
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
    _site_cache_tmp: tempfile.TemporaryDirectory[str] | None = None
    _parity_template_repo: Path | None = None
    _parity_template_head: str | None = None
    _shared_bin_dir: Path | None = None
    _shared_minimal_bin: Path | None = None

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._site_cache_tmp is not None:
            cls._site_cache_tmp.cleanup()
            cls._site_cache_tmp = None
            cls._parity_template_repo = None
            cls._parity_template_head = None
            cls._shared_bin_dir = None
            cls._shared_minimal_bin = None
        super().tearDownClass()

    @classmethod
    def _ensure_cache_root(cls) -> Path:
        if cls._site_cache_tmp is None:
            cls._site_cache_tmp = tempfile.TemporaryDirectory()
        return Path(cls._site_cache_tmp.name)

    def _use_site_template(self) -> str:
        cls = type(self)
        if cls._parity_template_repo is None:
            cache_root = cls._ensure_cache_root()
            repo = cache_root / "parity_repo"
            shutil.copytree(cls._template_hook_repo, repo)
            _setup_site_files(repo)
            cls._parity_template_repo = repo
            cls._parity_template_head = git(repo, "rev-parse", "HEAD")
        shutil.copytree(cls._parity_template_repo, self.repo, dirs_exist_ok=True)
        assert cls._parity_template_head is not None
        return cls._parity_template_head

    def _get_shared_minimal_bin(self) -> Path:
        cls = type(self)
        if cls._shared_minimal_bin is None:
            cls._shared_minimal_bin = make_standalone_minimal_path(cls._ensure_cache_root(), "minimal-bin")
        return cls._shared_minimal_bin

    def _make_site_env(self, **extra: object) -> tuple[dict[str, str], Path, Path, Path]:
        cls = type(self)
        if cls._shared_bin_dir is None:
            orig_tmp = self.tmp_root
            self.tmp_root = cls._ensure_cache_root()
            try:
                bin_dir = self.make_cargo_stubs()
            finally:
                self.tmp_root = orig_tmp
            _write_node_stub(bin_dir)
            cls._shared_bin_dir = bin_dir
        node_log = self.tmp_root / "node.log"
        cargo_log = self.tmp_root / "cargo.log"
        py_log = self.tmp_root / "site_py.log"
        env = with_hook_git_env(
            self.hook_env(
                cls._shared_bin_dir,
                HOOK_TEST_NODE_LOG=node_log,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_SITE_PY_LOG=py_log,
                **extra,
            ),
            self.repo,
        )
        return env, node_log, cargo_log, py_log

    def test_pre_commit_docs_only_fast_path_and_fail_closed(self) -> None:
        self._use_site_template()
        write_text(self.repo / "README.md", "# Ordinality\n\nUpdated docs.\n")
        git(self.repo, "add", "README.md")

        env, node_log, cargo_log, py_log = self._make_site_env()
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertFalse(node_log.exists(), "docs-only pre-commit should not run node site/build.mjs")
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["site_audit:--skip-build"])
        self.assertFalse(cargo_log.exists(), "docs-only pre-commit should not invoke cargo")

        py_log.unlink(missing_ok=True)
        fail_env = env.copy()
        fail_env["HOOK_TEST_FAIL_SITE_PY"] = "site_audit"
        fail_res = self.run_hook(".githooks/pre-commit", fail_env)
        self.assertNotEqual(fail_res.returncode, 0, "expected pre-commit failure when site_audit fails")
        self.assertIn("FAILED [pre-commit]:", fail_res.stderr)

    def test_pre_commit_site_path_runs_scoped_parity_and_fails_closed(self) -> None:
        self._use_site_template()
        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")

        env, node_log, cargo_log, py_log = self._make_site_env()
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(node_log.read_text(encoding="utf-8").splitlines(), ["site/build.mjs"])
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            ["cli_contract_audit", "site_audit:--reuse-build", "site_run_tests", "prototype_audit:--site-only"],
        )
        self.assertFalse(cargo_log.exists(), "site-only pre-commit should not invoke cargo")

        for fail_target in ("cli_contract_audit", "site_audit:--reuse-build", "site_run_tests", "prototype_audit"):
            py_log.unlink(missing_ok=True)
            fail_env = env.copy()
            fail_env["HOOK_TEST_FAIL_SITE_PY"] = fail_target
            fail_res = self.run_hook(".githooks/pre-commit", fail_env)
            self.assertNotEqual(fail_res.returncode, 0, f"expected pre-commit failure on {fail_target}")
            self.assertIn("FAILED [pre-commit]:", fail_res.stderr)

        if os.name != "nt":
            missing_node_env = with_hook_git_env({"PATH": str(self._get_shared_minimal_bin())}, self.repo)
            missing_res = self.run_hook(".githooks/pre-commit", missing_node_env)
            self.assertNotEqual(missing_res.returncode, 0, "expected failure when node is missing")
            combined = missing_res.stderr + missing_res.stdout
            self.assertIn("node", combined.lower())
            self.assertIn("site/build.mjs", combined)

    def test_pre_commit_prototype_tokens_runs_scoped_parity_and_fails_closed(self) -> None:
        self._use_site_template()
        write_text(self.repo / "docs" / "prototypes" / "tokens.css", ":root { --bg: #000; }\n")
        git(self.repo, "add", "docs/prototypes/tokens.css")

        env, node_log, cargo_log, py_log = self._make_site_env()
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(node_log.read_text(encoding="utf-8").splitlines(), ["site/build.mjs"])
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            [
                "cli_contract_audit",
                "site_audit:--reuse-build",
                "prototype_audit:--site-only",
                "prototype_site_unittest",
                "prototype_css_unittest",
            ],
        )
        self.assertFalse(cargo_log.exists(), "tokens.css pre-commit should not invoke cargo")

        for fail_target in ("prototype_site_unittest", "prototype_css_unittest"):
            py_log.unlink(missing_ok=True)
            fail_env = env.copy()
            fail_env["HOOK_TEST_FAIL_SITE_PY"] = fail_target
            fail_res = self.run_hook(".githooks/pre-commit", fail_env)
            self.assertNotEqual(fail_res.returncode, 0, f"expected pre-commit failure on {fail_target}")
            self.assertIn("FAILED [pre-commit]:", fail_res.stderr)

    def test_pre_push_docs_only_fast_path_and_fail_closed(self) -> None:
        base_sha = self._use_site_template()
        write_text(self.repo / "README.md", "# Ordinality\n\nDocs update.\n")
        git(self.repo, "add", "README.md")
        git(self.repo, "commit", "-m", "update README")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        env, node_log, cargo_log, py_log = self._make_site_env()
        push_input = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"
        res = self.run_hook(".githooks/pre-push", env, push_input)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertFalse(node_log.exists(), "README.md pre-push should not run node build/smoke")
        ran_steps = sorted(py_log.read_text(encoding="utf-8").splitlines())
        self.assertEqual(
            ran_steps,
            ["prototype_audit:--readme-anchors-only", "site_audit:--skip-build"],
        )
        self.assertFalse(cargo_log.exists(), "README.md pre-push should not invoke cargo")

        py_log.unlink(missing_ok=True)
        fail_env = env.copy()
        fail_env["HOOK_TEST_FAIL_SITE_PY"] = "site_audit"
        fail_res = self.run_hook(".githooks/pre-push", fail_env, push_input)
        self.assertNotEqual(fail_res.returncode, 0, "expected pre-push failure when site_audit fails")
        self.assertIn("FAILED [pre-push]:", fail_res.stderr)

    def test_pre_push_site_path_runs_build_smoke_and_scoped_parity(self) -> None:
        base_sha = self._use_site_template()
        write_text(self.repo / "site" / "build.mjs", "console.log('built v2');\n")
        git(self.repo, "add", "site/build.mjs")
        git(self.repo, "commit", "-m", "update site build")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        env, node_log, cargo_log, py_log = self._make_site_env()
        push_input = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"
        res = self.run_hook(".githooks/pre-push", env, push_input)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(
            node_log.read_text(encoding="utf-8").splitlines(),
            ["site/build.mjs", "site/smoke.mjs"],
        )
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            ["cli_contract_audit", "site_audit:--reuse-build", "site_run_tests", "prototype_audit:--site-only"],
        )
        self.assertFalse(cargo_log.exists(), "site-only pre-push should not invoke cargo")

        for fail_target in ("cli_contract_audit", "site_audit:--reuse-build", "site_run_tests"):
            py_log.unlink(missing_ok=True)
            fail_env = env.copy()
            fail_env["HOOK_TEST_FAIL_SITE_PY"] = fail_target
            fail_res = self.run_hook(".githooks/pre-push", fail_env, push_input)
            self.assertNotEqual(fail_res.returncode, 0, f"expected pre-push failure on {fail_target}")
            self.assertIn("FAILED [pre-push]:", fail_res.stderr)

        if os.name != "nt":
            missing_node_env = with_hook_git_env({"PATH": str(self._get_shared_minimal_bin())}, self.repo)
            missing_res = self.run_hook(".githooks/pre-push", missing_node_env, push_input)
            self.assertNotEqual(missing_res.returncode, 0, "expected pre-push failure when node is missing")
            combined = missing_res.stderr + missing_res.stdout
            self.assertIn("node", combined.lower())
            self.assertIn("site/smoke.mjs", combined)

    def test_pre_push_full_mode_runs_site_parity_checks_on_unrelated_change(self) -> None:
        base_sha = self._use_site_template()
        write_text(self.repo / "docs" / "notes.md", "# Notes\n")
        git(self.repo, "add", "docs/notes.md")
        git(self.repo, "commit", "-m", "unrelated doc edit")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        env, node_log, _, py_log = self._make_site_env(ORD_FULL_PREPUSH="1")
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
        for expected in (
            "cli_contract_audit",
            "site_audit:--reuse-build",
            "site_run_tests",
            "prototype_audit",
            "prototype_site_unittest",
            "prototype_css_unittest",
        ):
            self.assertIn(expected, ran_steps)
        self.assertEqual(ran_steps.count("cli_contract_audit"), 1, ran_steps)
        self.assertEqual(ran_steps.count("prototype_css_unittest"), 1, ran_steps)
        self.assertNotIn("site_audit_json", ran_steps)

    def test_hooks_fall_back_to_unittest_discover_when_run_tests_missing(self) -> None:
        base_sha = self._use_site_template()
        (self.repo / "site" / "run_tests.py").unlink()
        write_text(self.repo / "site" / "build.mjs", "console.log('built fallback');\n")
        git(self.repo, "add", "-A", "site")

        env, node_log, _, py_log = self._make_site_env()
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(node_log.read_text(encoding="utf-8").splitlines(), ["site/build.mjs"])
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            ["cli_contract_audit", "site_audit:--reuse-build", "site_unittest", "prototype_audit:--site-only"],
        )

        git(self.repo, "commit", "-m", "remove site/run_tests.py")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        node_log.unlink(missing_ok=True)
        py_log.unlink(missing_ok=True)
        push_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(push_res.returncode, 0, push_res.stderr + push_res.stdout)
        self.assertEqual(
            node_log.read_text(encoding="utf-8").splitlines(),
            ["site/build.mjs", "site/smoke.mjs"],
        )
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            ["cli_contract_audit", "site_audit:--reuse-build", "site_unittest", "prototype_audit:--site-only"],
        )

    def test_hooks_scope_cli_contract_and_prototype_css_audits(self) -> None:
        base_sha = self._use_site_template()
        write_executable(self.repo / "scripts" / "check.sh", "#!/usr/bin/env bash\nexit 0\n")
        git(self.repo, "add", "scripts/check.sh")
        git(self.repo, "commit", "-m", "stub check.sh")
        stub_base = git(self.repo, "rev-parse", "HEAD")

        # 1. Prototype HTML edit triggers both cli_contract_audit and prototype_css_unittest.
        write_text(self.repo / "docs" / "prototypes" / "index.html", "<!doctype html><title>p</title>\n")
        git(self.repo, "add", "docs/prototypes/index.html")
        env, _, _, py_log = self._make_site_env()
        pre_commit_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(pre_commit_res.returncode, 0, pre_commit_res.stderr + pre_commit_res.stdout)
        self.assertEqual(
            py_log.read_text(encoding="utf-8").splitlines(),
            ["cli_contract_audit", "prototype_css_unittest"],
        )

        git(self.repo, "commit", "-m", "edit prototype html")
        proto_sha = git(self.repo, "rev-parse", "HEAD")
        py_log.unlink(missing_ok=True)
        pre_push_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {proto_sha} refs/heads/main {stub_base}\n",
        )
        self.assertEqual(pre_push_res.returncode, 0, pre_push_res.stderr + pre_push_res.stdout)
        ran_push = set(py_log.read_text(encoding="utf-8").splitlines())
        self.assertIn("cli_contract_audit", ran_push)
        self.assertIn("prototype_css_unittest", ran_push)

        # 2. CLI source edit triggers cli_contract_audit without paying prototype_css_unittest.
        git(self.repo, "checkout", "-b", "cli-edit", stub_base)
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "cli.rs", "pub fn cli() {}\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/cli.rs")
        py_log.unlink(missing_ok=True)
        cli_commit_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(cli_commit_res.returncode, 0, cli_commit_res.stderr + cli_commit_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["cli_contract_audit"])

        git(self.repo, "commit", "-m", "edit cli.rs")
        cli_sha = git(self.repo, "rev-parse", "HEAD")
        py_log.unlink(missing_ok=True)
        cli_push_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/cli-edit {cli_sha} refs/heads/cli-edit {stub_base}\n",
        )
        self.assertEqual(cli_push_res.returncode, 0, cli_push_res.stderr + cli_push_res.stdout)
        ran_cli_push = set(py_log.read_text(encoding="utf-8").splitlines())
        self.assertIn("cli_contract_audit", ran_cli_push)
        self.assertNotIn("prototype_css_unittest", ran_cli_push)

        # 3. Unrelated Rust edit skips both audits.
        git(self.repo, "checkout", "-b", "kernel-edit", stub_base)
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn k() {}\n")
        git(self.repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        py_log.unlink(missing_ok=True)
        kernel_commit_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(kernel_commit_res.returncode, 0, kernel_commit_res.stderr + kernel_commit_res.stdout)
        self.assertFalse(py_log.exists(), "unrelated Rust commit should not run CLI/CSS audits")


if __name__ == "__main__":
    unittest.main()
