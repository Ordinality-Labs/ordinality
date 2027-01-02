"""Parity, concurrency, and class-fixture caching tests for automation precomputation."""

from __future__ import annotations

import contextlib
import io
import multiprocessing
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import (
        ci_scope_fast_classify,
        ci_scope_shared_fixtures,
        githooks_template_cache,
        githooks_test_support,
        run_tests,
        test_ci_scope_treeless_fallback,
        test_naming_guard,
    )
except ModuleNotFoundError:
    import ci_scope_fast_classify
    import ci_scope_shared_fixtures
    import githooks_template_cache
    import githooks_test_support
    import run_tests
    import test_ci_scope_treeless_fallback
    import test_naming_guard

from scripts import ci_scope_graph as _ci_scope_graph
from scripts.ci_scope_graph_cache import CI_SCOPE_GRAPH_CACHE_ENV
from scripts.ci_scope_helper import WorkerPlanTcpHelper as _WorkerPlanTcpHelper


def _probe_githooks_shared_template() -> dict[str, object]:
    cls = githooks_test_support.GitHooksTestBase
    cls.setUpClass()
    return {
        "handle_type": type(cls._template_tmp).__name__,
        "handle_name": cls._template_tmp.name,
        "rename_repo": str(cls._template_rename_repo),
        "rename_sha": cls._template_rename_old_sha,
        "hook_repo": str(cls._template_hook_repo),
        "hook_sha": cls._template_hook_head_sha,
    }


class FastClassifyParityTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "requires git and bash")
    def test_fast_classifier_matches_ci_scope_sh_for_all_tracked_non_crate_files(self) -> None:
        tracked = [
            p
            for p in ci_scope_shared_fixtures.git(ci_scope_shared_fixtures.ROOT, "ls-files").splitlines()
            if p and not p.startswith("crates/")
        ]
        self.assertGreater(len(tracked), 1000)
        items = [f"{p}\n" for p in tracked]

        fast = ci_scope_fast_classify.classify_items_fast(
            items, mode="check", include_metadata=True, script_path=ci_scope_shared_fixtures.SCRIPT
        )
        self.assertIsNotNone(fast, "fast classifier must parse scripts/ci-scope.sh without fallback")
        assert fast is not None

        bash = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
            items, mode="check", include_metadata=True, workers=4
        )
        self.assertEqual(len(fast), len(bash))
        mismatches = [
            (path, {k: (a[k], b[k]) for k in a if a[k] != b[k]})
            for path, a, b in zip(tracked, fast, bash, strict=True)
            if a != b
        ]
        self.assertEqual(mismatches, [], f"fast classifier diverged from ci-scope.sh: {mismatches[:5]}")

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_fast_classifier_matches_ci_scope_sh_edge_cases_and_codeql_mode(self) -> None:
        edge_items = [
            "",
            "   \n\t\n",
            "README.md\r\n",
            "crates/pqvcs-kernel/src/lib.rs\n",
            "crates/pqvcs-cli/tests/smoke.rs\n",
            "crates/pqvcs-bench/src/lib.rs\ncrates/pqvcs-cli/src/main.rs\n",
            "docs/m2/format.md\nscripts/ci-scope.sh\n",
            "sidecars/sentry-telemetry/src/main.rs\n",
            ".github/workflows/codeql.yml\n",
            "unknown/brand-new-file.xyz\n",
        ]
        for mode in ("check", "codeql"):
            with self.subTest(mode=mode):
                fast = ci_scope_fast_classify.classify_items_fast(
                    edge_items, mode=mode, include_metadata=True, script_path=ci_scope_shared_fixtures.SCRIPT
                )
                self.assertIsNotNone(fast)
                bash = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
                    edge_items, mode=mode, include_metadata=True, workers=1
                )
                self.assertEqual(fast, bash)


class FixtureCacheTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git") and shutil.which("sh") and shutil.which("bash"), "requires git, sh, bash")
    def test_githooks_shared_template_reused_across_fork_and_spawn(self) -> None:
        shared_dir = githooks_template_cache.precompute_shared_githooks_template()
        self.assertIsNotNone(shared_dir)
        assert shared_dir is not None
        try:
            self.assertTrue(githooks_template_cache.is_valid_githooks_template_dir(shared_dir))
            methods = [m for m in ("fork", "spawn") if m in multiprocessing.get_all_start_methods()]
            with mock.patch.dict(os.environ, {githooks_template_cache.GITHOOKS_TEMPLATE_ENV_VAR: str(shared_dir)}):
                for method in methods:
                    with self.subTest(start_method=method):
                        ctx = multiprocessing.get_context(method)
                        with ctx.Pool(processes=1) as pool:
                            probe = pool.apply(_probe_githooks_shared_template)
                        self.assertEqual(probe["handle_type"], "SharedDirHandle")
                        self.assertEqual(probe["handle_name"], str(shared_dir))
                        self.assertEqual(probe["rename_repo"], str(shared_dir / "rename_repo"))
                        self.assertEqual(probe["hook_repo"], str(shared_dir / "hook_repo"))
                        self.assertTrue(shared_dir.is_dir())
        finally:
            shutil.rmtree(shared_dir, ignore_errors=True)

    def test_worker_hooks_reuses_parent_workspace_graph_cache_and_caches_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared_dir = Path(tmp)
            shared_graph = shared_dir / "workspace_graph_cache.json"
            shared_graph.write_text('{"version":1}\n', encoding="utf-8")

            prev_cache = githooks_template_cache._WORKER_SCOPE_CACHE
            githooks_template_cache._WORKER_SCOPE_CACHE = None
            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "ORD_AUTOMATION_CI_SCOPE_FIXTURES_DIR": str(shared_dir),
                        CI_SCOPE_GRAPH_CACHE_ENV: "",
                    },
                    clear=False,
                ):
                    def _fail_serialize(*_args, **_kwargs):
                        raise AssertionError("must reuse parent workspace_graph_cache.json")

                    first_path, first_addr, _ = githooks_template_cache.get_or_init_worker_scope_cache(
                        ci_scope_shared_fixtures.ROOT,
                        _ci_scope_graph,
                        _fail_serialize,
                        _WorkerPlanTcpHelper,
                        CI_SCOPE_GRAPH_CACHE_ENV,
                    )
                    second_path, second_addr, _ = githooks_template_cache.get_or_init_worker_scope_cache(
                        ci_scope_shared_fixtures.ROOT,
                        _ci_scope_graph,
                        _fail_serialize,
                        _WorkerPlanTcpHelper,
                        CI_SCOPE_GRAPH_CACHE_ENV,
                    )
                    self.assertEqual(first_path, shared_graph)
                    self.assertEqual(second_path, shared_graph)
                    self.assertEqual(second_addr, first_addr)
            finally:
                githooks_template_cache._cleanup_worker_scope_cache()
                githooks_template_cache._WORKER_SCOPE_CACHE = prev_cache

    @unittest.skipUnless(shutil.which("git"), "requires git")
    def test_naming_guard_and_treeless_fallback_cache_setup_class_per_process(self) -> None:
        test_naming_guard.NamingGuardRepoIntegrationTest.setUpClass()
        first_repo = test_naming_guard.NamingGuardRepoIntegrationTest._template_repo
        test_naming_guard.NamingGuardRepoIntegrationTest.setUpClass()
        self.assertEqual(test_naming_guard.NamingGuardRepoIntegrationTest._template_repo, first_repo)

        test_ci_scope_treeless_fallback.CiScopeTreelessFallbackTest.setUpClass()
        first_url = test_ci_scope_treeless_fallback.CiScopeTreelessFallbackTest._remote_url
        test_ci_scope_treeless_fallback.CiScopeTreelessFallbackTest.setUpClass()
        self.assertEqual(test_ci_scope_treeless_fallback.CiScopeTreelessFallbackTest._remote_url, first_url)


if __name__ == "__main__":
    unittest.main()
