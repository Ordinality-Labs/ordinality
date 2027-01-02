"""Unit tests for shared CI-scope fixture precomputation in scripts/automation/run_tests.py."""

from __future__ import annotations

import contextlib
import io
import json
import multiprocessing
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import ci_scope_shared_fixtures, run_tests
except ModuleNotFoundError:
    import ci_scope_shared_fixtures
    import run_tests


def _write_fake_shared_ci_scope_fixtures_dir(
    fixtures_dir: Path, *, include_tracked_scopes: bool = True, include_referenced_repo_paths: bool = True
) -> None:
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    for repo_name in ("repo", "workspace_repo", "check_workflow_repo", "workspace_docs_repo"):
        (fixtures_dir / repo_name / ".git").mkdir(parents=True, exist_ok=True)
    (fixtures_dir / "workspace_graph_cache.json").write_text('{"version":1}\n', encoding="utf-8")
    if include_tracked_scopes:
        (fixtures_dir / "tracked_non_crate_check_scopes.json").write_text(
            json.dumps({"README.md": {"rust": "false", "tier": "0"}}), encoding="utf-8"
        )
    if include_referenced_repo_paths:
        (fixtures_dir / ci_scope_shared_fixtures.REFERENCED_REPO_PATHS_FILENAME).write_text(
            json.dumps({"scripts/automation/test_sample.py": ["scripts/ci-scope.sh"]}), encoding="utf-8"
        )
    manifest = {
        "version": ci_scope_shared_fixtures.SHARED_FIXTURES_MANIFEST_VERSION,
        "template_head_sha": "1" * 40,
        "workspace_base_sha": "2" * 40,
        "workspace_pr_shas": {"sim_tests_only": "3" * 40},
        "check_workflow_base_sha": "4" * 40,
        "check_workflow_text": "name: check\n",
        "check_workflow_pr_shas": {"pulumi": "5" * 40},
        "workspace_docs_failed_sha": "6" * 40,
        "workspace_docs_head_sha": "7" * 40,
    }
    (fixtures_dir / ci_scope_shared_fixtures.SHARED_FIXTURES_MANIFEST_FILENAME).write_text(
        json.dumps(manifest), encoding="utf-8"
    )


def _worker_probe_shared_fixtures(expected_dir: str) -> dict[str, object]:
    fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
    try:
        tpl_repo, tpl_sha = fixtures.get_template_repo()
        ws_repo, ws_sha = fixtures.get_workspace_template_repo()
        ws_pr = fixtures.get_workspace_pr_shas()
        wf_repo, wf_sha, wf_text = fixtures.get_check_workflow_template_repo()
        wf_pr = fixtures.get_check_workflow_pr_shas()
        docs_repo, docs_failed, docs_head = fixtures.get_workspace_docs_template_repo()
        graph_cache = fixtures.get_graph_cache_path()
        tracked = fixtures.get_tracked_non_crate_check_scopes()
        ref_paths = {str(k): sorted(v) for k, v in fixtures.get_referenced_repo_paths_cache().items()}
        return {
            "env": os.environ.get(ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR),
            "expected_dir": expected_dir,
            "tmp_is_none": fixtures._tmp is None,
            "tpl_repo": str(tpl_repo),
            "tpl_sha": tpl_sha,
            "ws_repo": str(ws_repo),
            "ws_sha": ws_sha,
            "ws_pr": ws_pr,
            "wf_repo": str(wf_repo),
            "wf_sha": wf_sha,
            "wf_text": wf_text,
            "wf_pr": wf_pr,
            "docs_repo": str(docs_repo),
            "docs_failed": docs_failed,
            "docs_head": docs_head,
            "graph_cache": str(graph_cache),
            "tracked": tracked,
            "ref_paths": ref_paths,
        }
    finally:
        fixtures.cleanup()


class CiScopeSharedFixturesTest(unittest.TestCase):
    def test_needs_ci_scope_fixtures_handles_bare_prefixed_and_empty_batches(self) -> None:
        self.assertFalse(run_tests._needs_ci_scope_fixtures([]))
        self.assertFalse(run_tests._needs_ci_scope_fixtures([[]]))
        self.assertFalse(
            run_tests._needs_ci_scope_fixtures([["scripts.automation.test_run_tests.T.test_a"]])
        )
        for consumer in ("test_ci_scope", "test_ci_scope_workflow_contracts", "test_ci_scope_push_doctest"):
            self.assertTrue(run_tests._needs_ci_scope_fixtures([[f"{consumer}.Suite.test_a"]]))
            self.assertTrue(
                run_tests._needs_ci_scope_fixtures([[f"scripts.automation.{consumer}.Suite.test_a"]])
            )

    def test_ensure_pid_preserves_read_only_caches_and_resets_process_local_state(self) -> None:
        fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
        fixtures._workspace_graph = {"graph": True}
        fixtures._root_cargo_bytes = b"[workspace]\n"
        fixtures._tracked_non_crate_check_scopes = {"README.md": {"rust": "false"}}
        sample_ref = {ci_scope_shared_fixtures.ROOT / "scripts/automation/test_sample.py": frozenset({"scripts/ci-scope.sh"})}
        fixtures._referenced_repo_paths_cache = sample_ref
        fixtures._tmp = mock.MagicMock()
        fixtures._classify_worker = mock.MagicMock()
        fixtures._helper_worker = mock.MagicMock()
        fixtures._helper_addr = "127.0.0.1:9999"
        fixtures._helper_token = "tok"
        fixtures._owner_pid = os.getpid() + 1

        fixtures._ensure_pid()

        self.assertEqual(fixtures._owner_pid, os.getpid())
        self.assertEqual(fixtures._workspace_graph, {"graph": True})
        self.assertEqual(fixtures._root_cargo_bytes, b"[workspace]\n")
        self.assertEqual(fixtures._tracked_non_crate_check_scopes, {"README.md": {"rust": "false"}})
        self.assertEqual(fixtures._referenced_repo_paths_cache, sample_ref)
        self.assertIsNone(fixtures._tmp)
        self.assertIsNone(fixtures._classify_worker)
        self.assertIsNone(fixtures._helper_worker)
        self.assertIsNone(fixtures._helper_addr)
        self.assertIsNone(fixtures._helper_token)

    def test_workers_reuse_parent_shared_dir_under_fork_and_spawn_without_deleting_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_shared_") as tmp:
            shared_dir = Path(tmp)
            _write_fake_shared_ci_scope_fixtures_dir(shared_dir)
            methods = [m for m in ("fork", "spawn") if m in multiprocessing.get_all_start_methods()]
            with mock.patch.dict(
                os.environ, {ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR: str(shared_dir)}
            ):
                for method in methods:
                    with self.subTest(start_method=method):
                        ctx = multiprocessing.get_context(method)
                        with ctx.Pool(processes=1) as pool:
                            probe = pool.apply(_worker_probe_shared_fixtures, (str(shared_dir),))
                        self.assertEqual(probe["env"], str(shared_dir))
                        self.assertTrue(probe["tmp_is_none"])
                        self.assertEqual(probe["tpl_repo"], str(shared_dir / "repo"))
                        self.assertEqual(probe["tpl_sha"], "1" * 40)
                        self.assertEqual(probe["ws_repo"], str(shared_dir / "workspace_repo"))
                        self.assertEqual(probe["ws_sha"], "2" * 40)
                        self.assertEqual(probe["ws_pr"], {"sim_tests_only": "3" * 40})
                        self.assertEqual(probe["wf_repo"], str(shared_dir / "check_workflow_repo"))
                        self.assertEqual(probe["wf_sha"], "4" * 40)
                        self.assertEqual(probe["wf_text"], "name: check\n")
                        self.assertEqual(probe["wf_pr"], {"pulumi": "5" * 40})
                        self.assertEqual(probe["docs_repo"], str(shared_dir / "workspace_docs_repo"))
                        self.assertEqual(probe["docs_failed"], "6" * 40)
                        self.assertEqual(probe["docs_head"], "7" * 40)
                        self.assertEqual(
                            probe["graph_cache"], str(shared_dir / "workspace_graph_cache.json")
                        )
                        self.assertEqual(probe["tracked"], {"README.md": {"rust": "false", "tier": "0"}})
                        self.assertEqual(
                            probe["ref_paths"],
                            {str(ci_scope_shared_fixtures.ROOT / "scripts/automation/test_sample.py"): ["scripts/ci-scope.sh"]},
                        )
                        self.assertTrue(shared_dir.is_dir())
                        self.assertTrue((shared_dir / "manifest.json").is_file())

    def test_shared_fixtures_fallback_when_env_absent_or_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = Path(tmp) / "corrupt_shared"
            bad_dir.mkdir()
            (bad_dir / "manifest.json").write_text("{not-json", encoding="utf-8")
            missing_dir = Path(tmp) / "does_not_exist"

            for env_val in (None, str(missing_dir), str(bad_dir)):
                with self.subTest(env_val=env_val):
                    fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
                    try:
                        with mock.patch.dict(os.environ, {}, clear=False):
                            if env_val is None:
                                os.environ.pop(ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR, None)
                            else:
                                os.environ[ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR] = env_val
                            cache_path = fixtures.get_graph_cache_path()
                            self.assertIsNotNone(fixtures._tmp)
                            self.assertEqual(cache_path.parent, Path(fixtures._tmp.name))
                            self.assertTrue(cache_path.is_file())
                    finally:
                        fixtures.cleanup()

    def test_main_gates_exports_and_cleans_up_shared_ci_scope_fixtures(self) -> None:
        for should_fail in (False, True):
            with self.subTest(should_fail=should_fail):
                with tempfile.TemporaryDirectory() as tmp:
                    suite_dir = Path(tmp)
                    observed_file = suite_dir / "observed.txt"
                    created_dir = Path(tempfile.mkdtemp(prefix="ci_scope_shared_"))
                    _write_fake_shared_ci_scope_fixtures_dir(created_dir)

                    assertion = "self.assertEqual(1, 2)" if should_fail else "self.assertTrue(True)"
                    mod_name = "test_ci_scope_fail_stub" if should_fail else "test_ci_scope_pass_stub"
                    (suite_dir / f"{mod_name}.py").write_text(
                        "import os\nimport unittest\nfrom pathlib import Path\n\n\n"
                        "class StubTest(unittest.TestCase):\n"
                        "    def test_env_visible(self):\n"
                        f"        val = os.environ.get({run_tests.CI_SCOPE_FIXTURES_ENV_VAR!r}, '')\n"
                        "        self.assertTrue(val and Path(val).is_dir(), val)\n"
                        f"        Path({str(observed_file)!r}).write_text(val, encoding='utf-8')\n"
                        f"        {assertion}\n",
                        encoding="utf-8",
                    )

                    prev_env = os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)
                    try:
                        # Non-consumer module skips parent precomputation even with -j 2.
                        with (
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()

                        # Single worker (-j 1) skips parent precomputation.
                        with (
                            mock.patch.object(
                                run_tests, "CI_SCOPE_FIXTURE_MODULES", run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "1"])
                        pre_mock.assert_not_called()

                        # Pre-populated valid shared dir bypasses precomputation and is not deleted.
                        os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = str(created_dir)
                        with (
                            mock.patch.object(
                                run_tests, "CI_SCOPE_FIXTURE_MODULES", run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                            ) as pre_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()
                        self.assertTrue(created_dir.is_dir())
                        os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)

                        # Missing ci_scope_shared_fixtures.py in start_dir skips precomputation even with -j 2.
                        ci_mods = run_tests.CI_SCOPE_FIXTURE_MODULES | {mod_name}
                        with mock.patch.object(run_tests, "CI_SCOPE_FIXTURE_MODULES", ci_mods), mock.patch.object(
                            run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                        ) as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                            run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        pre_mock.assert_not_called()

                        # Multi-worker (-j 2) with ci_scope_shared_fixtures.py present precomputes, exports, and cleans up even on failure.
                        (suite_dir / "ci_scope_shared_fixtures.py").write_text("", encoding="utf-8")
                        with mock.patch.object(run_tests, "CI_SCOPE_FIXTURE_MODULES", ci_mods), mock.patch.object(
                            run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir
                        ) as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                            rc = run_tests.main(["-s", str(suite_dir), "-j", "2"])
                        self.assertEqual(rc, 1 if should_fail else 0)
                        pre_mock.assert_called_once_with(
                            suite_dir.resolve(),
                            workers=2,
                            include_tracked_non_crate_scopes=False,
                            include_referenced_repo_paths=False,
                        )
                        self.assertEqual(observed_file.read_text(encoding="utf-8"), str(created_dir))
                        self.assertFalse(created_dir.exists())
                        self.assertNotIn(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, os.environ)
                    finally:
                        sys.modules.pop(mod_name, None)
                        shutil.rmtree(created_dir, ignore_errors=True)
                        if prev_env is not None:
                            os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = prev_env

    def test_precompute_ci_scope_fixtures_requires_helper_in_start_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            self.assertIsNone(run_tests._precompute_ci_scope_fixtures(temp_dir, workers=2))
            (temp_dir / "test_ci_scope_workflows.py").write_text(
                "import unittest\nclass StubTest(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            prev_env = os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)
            try:
                with mock.patch.object(run_tests, "_precompute_ci_scope_fixtures") as pre_mock, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(run_tests.main(["-s", str(temp_dir), "-j", "2"]), 0)
                pre_mock.assert_not_called()
                created_dir = Path(tempfile.mkdtemp(prefix="ci_scope_real_dir_"))
                try:
                    _write_fake_shared_ci_scope_fixtures_dir(created_dir)
                    fake_batch = [{"tests_run": 1, "passed": ["test_ok"], "failures": [], "errors": [], "skipped": [], "expected_failures": [], "unexpected_successes": []}]
                    with mock.patch.object(run_tests, "_precompute_ci_scope_fixtures", return_value=created_dir) as pre_mock, mock.patch.object(run_tests, "_run_batches", return_value=iter(fake_batch)), contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(run_tests.main(["-s", str(run_tests.AUTOMATION_DIR), "--modules", "test_ci_scope_workflows", "-j", "2"]), 0)
                    pre_mock.assert_called_once_with(
                        run_tests.AUTOMATION_DIR.resolve(),
                        workers=2,
                        include_tracked_non_crate_scopes=False,
                        include_referenced_repo_paths=False,
                    )
                finally:
                    shutil.rmtree(created_dir, ignore_errors=True)
            finally:
                sys.modules.pop("test_ci_scope_workflows", None)
                if prev_env is not None:
                    os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = prev_env

    def test_needs_tracked_non_crate_scopes_gates_only_actual_consumers(self) -> None:
        self.assertFalse(run_tests._needs_tracked_non_crate_scopes([]))
        self.assertFalse(run_tests._needs_tracked_non_crate_scopes([[]]))
        for non_consumer in (
            "test_run_tests",
            "test_ci_scope_push_doctest",
            "test_ci_scope_workflow_diff",
            "test_ci_scope_sentry_sidecar",
            "test_windows_secondary_sharding",
        ):
            self.assertFalse(run_tests._needs_tracked_non_crate_scopes([[f"{non_consumer}.S.test_a"]]))
            self.assertFalse(
                run_tests._needs_tracked_non_crate_scopes([[f"scripts.automation.{non_consumer}.S.test_a"]])
            )
        for consumer in ("test_ci_scope", "test_ci_scope_workflow_contracts"):
            self.assertTrue(run_tests._needs_tracked_non_crate_scopes([[f"{consumer}.S.test_a"]]))
            self.assertTrue(
                run_tests._needs_tracked_non_crate_scopes([[f"scripts.automation.{consumer}.S.test_a"]])
            )
        self.assertFalse(run_tests._needs_referenced_repo_paths([]))
        self.assertFalse(run_tests._needs_referenced_repo_paths([["test_ci_scope.S.test_a"]]))
        self.assertTrue(run_tests._needs_referenced_repo_paths([["test_ci_scope_automation_runner.S.test_a"]]))
        self.assertTrue(
            run_tests._needs_referenced_repo_paths([["scripts.automation.test_ci_scope_automation_runner.S.test_a"]])
        )

    def test_manifest_valid_without_tracked_scopes_and_falls_back_on_demand(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_shared_") as tmp:
            shared_dir = Path(tmp)
            _write_fake_shared_ci_scope_fixtures_dir(
                shared_dir, include_tracked_scopes=False, include_referenced_repo_paths=False
            )
            self.assertFalse((shared_dir / "tracked_non_crate_check_scopes.json").exists())
            self.assertFalse((shared_dir / ci_scope_shared_fixtures.REFERENCED_REPO_PATHS_FILENAME).exists())
            self.assertIsNotNone(ci_scope_shared_fixtures.load_shared_ci_scope_fixtures_manifest(shared_dir))

            fixtures = ci_scope_shared_fixtures._SharedCiScopeFixtures()
            try:
                fake_results = [{"rust": "false", "tier": "0"}, {"rust": "true", "tier": "3"}]
                with (
                    mock.patch.dict(os.environ, {ci_scope_shared_fixtures.CI_SCOPE_FIXTURES_ENV_VAR: str(shared_dir)}),
                    mock.patch.object(
                        ci_scope_shared_fixtures,
                        "git",
                        return_value="README.md\ncrates/pqvcs-kernel/src/lib.rs\nscripts/ci-scope.sh\n",
                    ),
                    mock.patch.object(fixtures, "run_classify_stdin_batch", return_value=fake_results) as batch_mock,
                ):
                    self.assertEqual(fixtures.get_graph_cache_path(), shared_dir / "workspace_graph_cache.json")
                    self.assertEqual(fixtures.get_referenced_repo_paths_cache(), {})
                    (shared_dir / ci_scope_shared_fixtures.REFERENCED_REPO_PATHS_FILENAME).write_text("{bad", encoding="utf-8")
                    self.assertEqual(fixtures.get_referenced_repo_paths_cache(), {})
                    scopes = fixtures.get_tracked_non_crate_check_scopes()
                    self.assertEqual(scopes, {"README.md": fake_results[0], "scripts/ci-scope.sh": fake_results[1]})
                    batch_mock.assert_called_once_with(
                        ["README.md\n", "scripts/ci-scope.sh\n"], mode="check", include_metadata=True
                    )
                    self.assertIs(fixtures.get_tracked_non_crate_check_scopes(), scopes)
                    self.assertEqual(batch_mock.call_count, 1)
            finally:
                fixtures.cleanup()

    def test_build_workspace_pr_shas_fast_import_parity_and_keeps_main(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci_scope_ws_pr_") as tmp:
            tmp_path = Path(tmp)
            root_cargo_bytes = (ci_scope_shared_fixtures.ROOT / "Cargo.toml").read_bytes()
            base_repo, _ = ci_scope_shared_fixtures._build_template_repo(tmp_path / "repo")
            ws_repo, base_sha = ci_scope_shared_fixtures._build_workspace_template_repo(
                base_repo, tmp_path / "workspace_repo", root_cargo_bytes
            )
            pr_shas = ci_scope_shared_fixtures._build_workspace_pr_shas(ws_repo, base_sha, root_cargo_bytes)

            self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", "--abbrev-ref", "HEAD"), "main")
            self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", "HEAD"), base_sha)
            self.assertEqual(
                list(pr_shas.keys()), [label for label, _ in ci_scope_shared_fixtures._WORKSPACE_PR_FIXTURES]
            )
            root_cargo_text = root_cargo_bytes.decode("utf-8")
            for label, files in ci_scope_shared_fixtures._WORKSPACE_PR_FIXTURES:
                sha = pr_shas[label]
                self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", f"refs/heads/pr-{label}"), sha)
                self.assertEqual(ci_scope_shared_fixtures.git(ws_repo, "rev-parse", f"{sha}^"), base_sha)
                expected_files = (
                    {"Cargo.toml": root_cargo_text + "\n# touch\n"} if label == "root_cargo_toml" else files
                )
                changed = ci_scope_shared_fixtures.git(ws_repo, "diff", "--name-only", base_sha, sha).splitlines()
                self.assertEqual(sorted(changed), sorted(expected_files.keys()))
                for rel_path, expected_content in expected_files.items():
                    self.assertEqual(
                        ci_scope_shared_fixtures.git(ws_repo, "show", f"{sha}:{rel_path}") + "\n",
                        expected_content,
                    )

    def test_sharded_classification_matches_single_worker_output(self) -> None:
        sample_paths = [
            "README.md\n", "Cargo.toml\n", "scripts/ci-scope.sh\n", ".github/workflows/check.yml\n",
            "docs/agent-context/architecture.md\n", "site/build.mjs\n", "sidecars/sentry-telemetry/Cargo.toml\n",
            "scripts/file-size-ratchet-baseline.json\n", "scripts/automation/run_tests.py\n",
            "editors/vscode/package.json\n", "infra/pulumi/Pulumi.yaml\n", ".github/actions/sign/action.yml\n",
        ]
        single = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
            sample_paths, mode="check", include_metadata=True, workers=1
        )
        sharded = ci_scope_shared_fixtures._classify_stdin_batch_sharded(
            sample_paths, mode="check", include_metadata=True, workers=4
        )
        self.assertEqual(len(sharded), len(sample_paths))
        self.assertEqual(sharded, single)
