"""Prune target cache worker template tests imported by scripts/automation/test_run_tests.py."""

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
        prune_target_cache_clippy_test,
        test_prune_target_cache,
    )
except ModuleNotFoundError:
    import prune_target_cache_clippy_test
    import test_prune_target_cache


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
