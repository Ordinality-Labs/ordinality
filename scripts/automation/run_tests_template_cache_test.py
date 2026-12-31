"""Worker template cache tests imported by scripts/automation/test_run_tests.py."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import (
        githooks_test_support,
        prune_target_cache_clippy_test,
        test_prune_target_cache,
    )
except ModuleNotFoundError:
    import githooks_test_support
    import prune_target_cache_clippy_test
    import test_prune_target_cache


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook template cache tests need git, sh, and bash",
)
class GitHooksTemplateCacheTest(unittest.TestCase):
    def test_template_cache_reused_across_setupclass_and_remains_unmodified(self) -> None:
        githooks_test_support.GitHooksTestBase.setUpClass()
        first_rename = githooks_test_support.GitHooksTestBase._template_rename_repo
        first_hook = githooks_test_support.GitHooksTestBase._template_hook_repo
        self.assertTrue(first_rename.is_dir())
        self.assertTrue(first_hook.is_dir())

        # Second setUpClass in the same worker process reuses the exact same template dirs.
        githooks_test_support.GitHooksTestBase.tearDownClass()
        githooks_test_support.GitHooksTestBase.setUpClass()
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_rename_repo, first_rename)
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_hook_repo, first_hook)

        # Copying into a per-test directory and mutating it never touches the template repos.
        case = githooks_test_support.GitHooksTestBase("setUp")
        case.setUp()
        try:
            case.init_rename_repo()
            (case.repo / "mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_rename / "mutated.txt").exists())
            case.init_hook_repo()
            (case.repo / "hook_mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_hook / "hook_mutated.txt").exists())
        finally:
            case.doCleanups()

    def test_cleanup_template_cache_tolerates_missing_directory(self) -> None:
        fixture = githooks_test_support.get_default_template_fixture()
        tmp_dir = Path(fixture[0].name)
        self.assertTrue(tmp_dir.exists())

        # Simulate directory already removed before atexit cleanup runs.
        shutil.rmtree(tmp_dir)
        self.assertFalse(tmp_dir.exists())
        githooks_test_support.cleanup_template_cache()
        self.assertIsNone(githooks_test_support._TEMPLATE_CACHE)

        # Subsequent call re-initializes cleanly.
        rebuilt = githooks_test_support.get_default_template_fixture()
        self.assertTrue(rebuilt[1].exists())
        self.assertTrue(rebuilt[3].exists())

    @unittest.skipIf(os.name == "nt", "POSIX python3 no-op shim targets POSIX sh")
    def test_python3_noop_shim_short_circuits_stubs_and_forwards_real_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shim = tmp_root / "python3"
            githooks_test_support.write_executable(
                shim, githooks_test_support.python3_noop_shim_script()
            )
            stub = tmp_root / "stub.py"
            stub.write_text("# no-op test stub\n", encoding="utf-8")
            real = tmp_root / "real.py"
            real.write_text("import sys; print('real:' + ','.join(sys.argv[1:]))\n", encoding="utf-8")
            stub_with_code = tmp_root / "stub_with_code.py"
            stub_with_code.write_text("# no-op test stub\nprint('not-noop')\n", encoding="utf-8")

            res_stub = subprocess.run([str(shim), str(stub), "--staged"], capture_output=True, text=True, check=False)
            self.assertEqual(res_stub.returncode, 0, res_stub.stderr)
            self.assertEqual(res_stub.stdout, "")

            res_real = subprocess.run([str(shim), str(real), "a", "b"], capture_output=True, text=True, check=False)
            self.assertEqual(res_real.returncode, 0, res_real.stderr)
            self.assertEqual(res_real.stdout.strip(), "real:a,b")

            res_code = subprocess.run([str(shim), str(stub_with_code)], capture_output=True, text=True, check=False)
            self.assertEqual(res_code.returncode, 0, res_code.stderr)
            self.assertEqual(res_code.stdout.strip(), "not-noop")

            res_c = subprocess.run([str(shim), "-c", "print('from-c')"], capture_output=True, text=True, check=False)
            self.assertEqual(res_c.returncode, 0, res_c.stderr)
            self.assertEqual(res_c.stdout.strip(), "from-c")

            res_m = subprocess.run([str(shim), "-m", "json.tool"], input='{"a":1}\n', capture_output=True, text=True, check=False)
            self.assertEqual(res_m.returncode, 0, res_m.stderr)
            self.assertIn('"a": 1', res_m.stdout)

            res_stdin = subprocess.run([str(shim), "-"], input="print('from-stdin')\n", capture_output=True, text=True, check=False)
            self.assertEqual(res_stdin.returncode, 0, res_stdin.stderr)
            self.assertEqual(res_stdin.stdout.strip(), "from-stdin")


class PruneTargetCacheTemplateCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        prune_target_cache_clippy_test.cleanup_template_cache()
        self.addCleanup(prune_target_cache_clippy_test.cleanup_template_cache)

    def test_non_cargo_batch_invokes_zero_cargo_commands(self) -> None:
        real_run = subprocess.run
        cargo_calls: list[object] = []

        def guard_run(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and cmd and "cargo" in Path(str(cmd[0])).name.lower():
                cargo_calls.append(cmd)
                raise AssertionError(f"unexpected cargo command: {cmd!r}")
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(subprocess, "run", side_effect=guard_run):
            suite = unittest.TestSuite(
                [test_prune_target_cache.PruneTargetCacheTest("test_missing_target_dir_exits_zero")]
            )
            result = unittest.TestResult()
            suite.run(result)

        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])
        self.assertEqual(cargo_calls, [])
        self.assertIsNone(prune_target_cache_clippy_test._TEMPLATE_CACHE)

    def test_templates_built_once_per_pid_and_restored_to_fixed_paths(self) -> None:
        mod = prune_target_cache_clippy_test
        cls = test_prune_target_cache.PruneTargetCacheTest

        def fake_git(root: Path) -> Path:
            git_dir = root / "git-template"
            (git_dir / ".git").mkdir(parents=True)
            (git_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            return git_dir

        def fake_single(root: Path) -> tuple[Path, Path]:
            ws = root / "single-crate-ws"
            snap = root / "single-crate-snapshot"
            snap.mkdir(parents=True)
            (snap / "Cargo.toml").write_text('[package]\nname = "sample"\n', encoding="utf-8")
            return ws, snap

        def fake_workspace(root: Path, git_template: Path) -> tuple[Path, Path, str, str]:
            self.assertTrue((git_template / ".git").is_dir())
            ws = root / "cargo-workspace-ws"
            snap = root / "cargo-workspace-snapshot"
            snap.mkdir(parents=True)
            (snap / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            return ws, snap, "Checking crate_a", "Checking crate_a"

        with (
            mock.patch.object(shutil, "which", return_value="/usr/bin/fake"),
            mock.patch.object(mod, "_init_git_template", side_effect=fake_git) as git_mock,
            mock.patch.object(mod, "_build_single_crate_template", side_effect=fake_single) as single_mock,
            mock.patch.object(mod, "_build_workspace_template", side_effect=fake_workspace) as ws_mock,
        ):
            cls.setUpClass()
            first_single = cls.restore_single_crate_workspace()
            first_ws = cls.restore_workspace_template()
            cls.tearDownClass()

            # Second batch in the same worker PID reuses cached templates and exact workspace paths.
            cls.setUpClass()
            second_single = cls.restore_single_crate_workspace()
            second_ws = cls.restore_workspace_template()
            with tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                cls.init_git_repo(repo)
                self.assertTrue((repo / ".git" / "HEAD").is_file())
            cls.tearDownClass()

        self.assertEqual(git_mock.call_count, 1)
        self.assertEqual(single_mock.call_count, 1)
        self.assertEqual(ws_mock.call_count, 1)
        self.assertEqual(first_single, second_single)
        self.assertEqual(first_ws, second_ws)
        self.assertEqual(cls._workspace_cold_check_stderr, "Checking crate_a")
        self.assertEqual(cls._workspace_cold_clippy_stderr, "Checking crate_a")

    def test_pid_isolation_and_cleanup_tolerates_missing_directory(self) -> None:
        mod = prune_target_cache_clippy_test
        real_pid = os.getpid()
        child_pid = real_pid + 10000

        def fake_git(root: Path) -> Path:
            git_dir = root / "git-template"
            (git_dir / ".git").mkdir(parents=True)
            return git_dir

        with mock.patch.object(mod, "_init_git_template", side_effect=fake_git):
            parent_git = mod.get_git_template()
            parent_root = mod._TEMPLATE_CACHE.root
            self.assertTrue(parent_root.is_dir())

            # A different PID must not delete the parent's cache dir on cleanup.
            with mock.patch.object(os, "getpid", return_value=child_pid):
                mod.cleanup_template_cache()
                self.assertTrue(parent_root.is_dir())
                self.assertIsNotNone(mod._TEMPLATE_CACHE)

                # Initializing in the child PID creates a separate directory.
                child_git = mod.get_git_template()
                child_root = mod._TEMPLATE_CACHE.root
                self.assertNotEqual(child_root, parent_root)
                self.assertNotEqual(child_git, parent_git)
                self.assertTrue(parent_root.is_dir())
                self.assertTrue(child_root.is_dir())

                # Child cleanup removes only the child's directory.
                mod.cleanup_template_cache()
                self.assertFalse(child_root.exists())
                self.assertTrue(parent_root.is_dir())

            # Simulate parent cache already deleted before atexit runs.
            shutil.rmtree(parent_root)
            mod._TEMPLATE_CACHE = mod._WorkerTemplateCache(root=parent_root)
            mod._TEMPLATE_CACHE_PID = real_pid
            mod.cleanup_template_cache()
            self.assertIsNone(mod._TEMPLATE_CACHE)
            self.assertIsNone(mod._TEMPLATE_CACHE_PID)
