"""Cargo metadata precomputation tests mixed into test_run_tests.py."""

from __future__ import annotations

import ast
import contextlib
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests


def _extract_imported_stems(source: str, filename: str, all_stems: set[str]) -> set[str]:
    tree = ast.parse(source, filename=filename)
    imported_stems: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                leaf = alias.name.rsplit(".", 1)[-1]
                if leaf in all_stems:
                    imported_stems.add(leaf)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                leaf = node.module.rsplit(".", 1)[-1]
                if leaf in all_stems:
                    imported_stems.add(leaf)
            for alias in node.names:
                if alias.name in all_stems:
                    imported_stems.add(alias.name)
    return imported_stems


def _discover_cargo_metadata_consumers(
    automation_dir: Path,
    markers: tuple[str, ...],
    excluded_test_modules: frozenset[str] = frozenset({"test_run_tests"}),
) -> tuple[set[str], list[str]]:
    py_files = sorted(automation_dir.glob("*.py"))
    paths_by_stem: dict[str, Path] = {}
    sources_by_stem: dict[str, str] = {}
    for path in py_files:
        stem = path.stem
        paths_by_stem[stem] = path
        sources_by_stem[stem] = path.read_text(encoding="utf-8")

    all_stems = set(sources_by_stem)
    discovered_consumers: set[str] = set()
    seed_helpers: list[str] = []
    for stem, source in sources_by_stem.items():
        if stem == "run_tests" or stem in excluded_test_modules:
            continue
        if not any(marker in source for marker in markers):
            continue
        if stem.startswith("test_"):
            discovered_consumers.add(stem)
        else:
            seed_helpers.append(stem)

    imported_stems_cache: dict[str, set[str]] = {}

    def get_imported_stems(stem: str) -> set[str]:
        cached = imported_stems_cache.get(stem)
        if cached is not None:
            return cached
        extracted = _extract_imported_stems(
            sources_by_stem[stem],
            str(paths_by_stem[stem]),
            all_stems,
        )
        imported_stems_cache[stem] = extracted
        return extracted

    orphan_helpers: list[str] = []
    for helper_stem in seed_helpers:
        stack = [helper_stem]
        visited: set[str] = set()
        helper_test_consumers: set[str] = set()
        while stack:
            current = stack.pop()
            if current in visited:
                continue
            visited.add(current)
            for candidate_stem, candidate_source in sources_by_stem.items():
                if (
                    candidate_stem == "run_tests"
                    or candidate_stem in excluded_test_modules
                    or candidate_stem in visited
                    or candidate_stem in helper_test_consumers
                ):
                    continue
                if current not in candidate_source:
                    continue
                if current not in get_imported_stems(candidate_stem):
                    continue
                if candidate_stem.startswith("test_"):
                    helper_test_consumers.add(candidate_stem)
                else:
                    stack.append(candidate_stem)
        if not helper_test_consumers:
            orphan_helpers.append(paths_by_stem[helper_stem].name)
        else:
            discovered_consumers.update(helper_test_consumers)

    return discovered_consumers, orphan_helpers


class CargoMetadataPrecomputeMixin:
    def test_precompute_cargo_metadata_offline_first_fallback_and_failure_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            (fake_root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")

            # 1. Offline succeeds on first attempt with pinned preinstalled toolchain.
            offline_ok = subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"packages":[]}\n', stderr=""
            )
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value="stable-mock",
                ),
                mock.patch.object(run_tests.subprocess, "run", return_value=offline_ok) as run_mock,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("RUSTUP_TOOLCHAIN", None)
                meta_path = run_tests._precompute_cargo_metadata(fake_root)
                self.assertIsNotNone(meta_path)
                try:
                    self.assertTrue(meta_path.is_file())
                    self.assertEqual(meta_path.read_text(encoding="utf-8"), '{"packages":[]}\n')
                    self.assertEqual(run_mock.call_count, 1)
                    called_cmd = run_mock.call_args.args[0]
                    self.assertIn("--offline", called_cmd)
                    self.assertEqual(run_mock.call_args.kwargs["env"]["RUSTUP_TOOLCHAIN"], "stable-mock")
                finally:
                    meta_path.unlink(missing_ok=True)

            # 2. Offline fails -> falls back to online invocation without --offline.
            offline_fail = subprocess.CompletedProcess(args=[], returncode=101, stdout="", stderr="offline")
            online_ok = subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"packages":["online"]}\n', stderr=""
            )
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value="stable-mock",
                ),
                mock.patch.object(
                    run_tests.subprocess, "run", side_effect=[offline_fail, online_ok]
                ) as run_mock,
            ):
                meta_path = run_tests._precompute_cargo_metadata(fake_root)
                self.assertIsNotNone(meta_path)
                try:
                    self.assertEqual(
                        meta_path.read_text(encoding="utf-8"), '{"packages":["online"]}\n'
                    )
                    self.assertEqual(run_mock.call_count, 2)
                    self.assertIn("--offline", run_mock.call_args_list[0].args[0])
                    self.assertNotIn("--offline", run_mock.call_args_list[1].args[0])
                finally:
                    meta_path.unlink(missing_ok=True)

            # 3. Missing cargo or failed metadata returns None without raising.
            with mock.patch.object(run_tests.shutil, "which", return_value=None):
                self.assertIsNone(run_tests._precompute_cargo_metadata(fake_root))
            with (
                mock.patch.object(run_tests.shutil, "which", return_value="/usr/bin/cargo"),
                mock.patch.object(
                    run_tests,
                    "_resolve_preinstalled_rustup_toolchain",
                    return_value=None,
                ),
                mock.patch.object(
                    run_tests.subprocess, "run", side_effect=[offline_fail, offline_fail]
                ),
            ):
                self.assertIsNone(run_tests._precompute_cargo_metadata(fake_root))

    def test_main_exports_and_cleans_up_shared_cargo_metadata_on_pass_and_fail(self) -> None:
        for should_fail in (False, True):
            with self.subTest(should_fail=should_fail):
                with tempfile.TemporaryDirectory() as tmp:
                    suite_dir = Path(tmp)
                    observed_file = suite_dir / "observed.txt"
                    created_meta = suite_dir / "precomputed-meta.json"
                    created_meta.write_text('{"packages":[]}\n', encoding="utf-8")

                    assertion = "self.assertEqual(1, 2)" if should_fail else "self.assertTrue(True)"
                    mod_name = "test_meta_check_fail" if should_fail else "test_meta_check_pass"
                    (suite_dir / f"{mod_name}.py").write_text(
                        "import os\n"
                        "import unittest\n"
                        "from pathlib import Path\n\n\n"
                        "class MetaCheckTest(unittest.TestCase):\n"
                        "    def test_env_visible(self):\n"
                        f"        path = os.environ.get({run_tests.CARGO_METADATA_ENV_VAR!r}, '')\n"
                        "        self.assertTrue(path and Path(path).is_file(), path)\n"
                        f"        Path({str(observed_file)!r}).write_text(path, encoding='utf-8')\n"
                        f"        {assertion}\n",
                        encoding="utf-8",
                    )

                    prev_env = os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
                    try:
                        with (
                            mock.patch.object(
                                run_tests,
                                "CARGO_METADATA_MODULES",
                                run_tests.CARGO_METADATA_MODULES | {mod_name},
                            ),
                            mock.patch.object(
                                run_tests, "_precompute_cargo_metadata", return_value=created_meta
                            ) as precompute_mock,
                            contextlib.redirect_stderr(io.StringIO()),
                        ):
                            rc = run_tests.main(["-s", str(suite_dir), "-j", "1"])
                        self.assertEqual(rc, 1 if should_fail else 0)
                        precompute_mock.assert_called_once()
                        self.assertEqual(
                            observed_file.read_text(encoding="utf-8"), str(created_meta)
                        )
                        self.assertFalse(created_meta.exists())
                        self.assertNotIn(run_tests.CARGO_METADATA_ENV_VAR, os.environ)
                    finally:
                        sys.modules.pop(mod_name, None)
                        if prev_env is not None:
                            os.environ[run_tests.CARGO_METADATA_ENV_VAR] = prev_env

    def test_needs_cargo_metadata_handles_bare_prefixed_and_empty_batches(self) -> None:
        self.assertFalse(run_tests._needs_cargo_metadata([]))
        self.assertFalse(run_tests._needs_cargo_metadata([[]]))
        self.assertFalse(
            run_tests._needs_cargo_metadata(
                [
                    ["test_fast_alpha.FastAlphaTest.test_a"],
                    ["scripts.automation.test_run_tests.WeightedLptBatchingTest.test_a"],
                ]
            )
        )
        for consumer in sorted(run_tests.CARGO_METADATA_MODULES):
            with self.subTest(consumer=consumer):
                self.assertTrue(
                    run_tests._needs_cargo_metadata([[f"{consumer}.SomeTest.test_case"]])
                )
                self.assertTrue(
                    run_tests._needs_cargo_metadata(
                        [
                            ["scripts.automation.test_fast_alpha.FastAlphaTest.test_a"],
                            [f"scripts.automation.{consumer}.SomeTest.test_case"],
                        ]
                    )
                )

    def test_main_gates_cargo_metadata_precomputation_by_selected_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            (suite_dir / "test_non_consumer_mod.py").write_text(
                "import os\n"
                "import unittest\n\n\n"
                "class NonConsumerTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                f"        self.assertNotIn({run_tests.CARGO_METADATA_ENV_VAR!r}, os.environ)\n",
                encoding="utf-8",
            )
            (suite_dir / "test_consumer_mod.py").write_text(
                "import unittest\n\n\n"
                "class ConsumerTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            existing_meta = suite_dir / "existing-meta.json"
            existing_meta.write_text('{"packages":[]}\n', encoding="utf-8")

            prev_env = os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
            try:
                # 1. Non-consumer module skips _precompute_cargo_metadata.
                with (
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_non_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_not_called()

                # 2. Registered consumer module invokes _precompute_cargo_metadata.
                with (
                    mock.patch.object(
                        run_tests,
                        "CARGO_METADATA_MODULES",
                        run_tests.CARGO_METADATA_MODULES | {"test_consumer_mod"},
                    ),
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_called_once()

                # 3. Pre-populated readable metadata file still bypasses precomputation.
                os.environ[run_tests.CARGO_METADATA_ENV_VAR] = str(existing_meta)
                with (
                    mock.patch.object(
                        run_tests,
                        "CARGO_METADATA_MODULES",
                        run_tests.CARGO_METADATA_MODULES | {"test_consumer_mod"},
                    ),
                    mock.patch.object(
                        run_tests, "_precompute_cargo_metadata", return_value=None
                    ) as precompute_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(
                        ["-s", str(suite_dir), "-p", "test_consumer_mod.py", "-j", "1"]
                    )
                self.assertEqual(rc, 0)
                precompute_mock.assert_not_called()
            finally:
                sys.modules.pop("test_non_consumer_mod", None)
                sys.modules.pop("test_consumer_mod", None)
                if prev_env is None:
                    os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
                else:
                    os.environ[run_tests.CARGO_METADATA_ENV_VAR] = prev_env

    def test_main_runs_cargo_metadata_and_ci_scope_precompute_concurrently(self) -> None:
        import threading

        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            (suite_dir / "test_both_stub.py").write_text(
                "import unittest\n\n\n"
                "class BothStub(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (suite_dir / "ci_scope_shared_fixtures.py").write_text("", encoding="utf-8")
            barrier = threading.Barrier(2, timeout=5.0)
            thread_ids: list[int] = []

            def fake_cargo(_root: Path) -> Path | None:
                thread_ids.append(threading.get_ident())
                barrier.wait()
                return None

            def fake_ci_scope(
                _start_dir: Path | None = None,
                *,
                workers: int = 1,
                include_tracked_non_crate_scopes: bool = True,
                include_referenced_repo_paths: bool = True,
            ) -> Path | None:
                _ = _start_dir, workers, include_tracked_non_crate_scopes, include_referenced_repo_paths
                thread_ids.append(threading.get_ident())
                barrier.wait()
                return None

            prev_meta = os.environ.pop(run_tests.CARGO_METADATA_ENV_VAR, None)
            prev_ci = os.environ.pop(run_tests.CI_SCOPE_FIXTURES_ENV_VAR, None)
            try:
                with (
                    mock.patch.object(
                        run_tests, "CARGO_METADATA_MODULES", run_tests.CARGO_METADATA_MODULES | {"test_both_stub"}
                    ),
                    mock.patch.object(
                        run_tests, "CI_SCOPE_FIXTURE_MODULES", run_tests.CI_SCOPE_FIXTURE_MODULES | {"test_both_stub"}
                    ),
                    mock.patch.object(run_tests, "_precompute_cargo_metadata", side_effect=fake_cargo) as cargo_mock,
                    mock.patch.object(
                        run_tests, "_precompute_ci_scope_fixtures", side_effect=fake_ci_scope
                    ) as ci_mock,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc = run_tests.main(["-s", str(suite_dir), "-j", "2"])
                self.assertEqual(rc, 0)
                cargo_mock.assert_called_once()
                ci_mock.assert_called_once()
                self.assertEqual(len(set(thread_ids)), 2, "precompute tasks must run concurrently")
            finally:
                sys.modules.pop("test_both_stub", None)
                if prev_meta is not None:
                    os.environ[run_tests.CARGO_METADATA_ENV_VAR] = prev_meta
                if prev_ci is not None:
                    os.environ[run_tests.CI_SCOPE_FIXTURES_ENV_VAR] = prev_ci

    def test_cargo_metadata_modules_registry_matches_automation_consumers(self) -> None:
        markers = (run_tests.CARGO_METADATA_ENV_VAR, "CARGO_METADATA_ENV_VAR")
        discovered_consumers, orphan_helpers = _discover_cargo_metadata_consumers(
            AUTOMATION_DIR,
            markers,
            excluded_test_modules=frozenset({"test_run_tests", "run_tests_cargo_metadata_test"}),
        )
        for helper_name in orphan_helpers:
            self.fail(
                f"Helper {helper_name} references cargo metadata env var but no test_*.py imports it"
            )
        self.assertEqual(discovered_consumers, set(run_tests.CARGO_METADATA_MODULES))

    def test_discover_cargo_metadata_consumers_prefilter_and_ast_parity(self) -> None:
        markers = (run_tests.CARGO_METADATA_ENV_VAR, "CARGO_METADATA_ENV_VAR")
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            # Direct test consumer (no helper traversal needed).
            (suite_dir / "test_direct.py").write_text(
                "import os\nVAL = os.environ.get('CARGO_METADATA_ENV_VAR')\n",
                encoding="utf-8",
            )
            # Leaf helper referencing the marker.
            (suite_dir / "leaf_helper.py").write_text(
                f"MARKER = {run_tests.CARGO_METADATA_ENV_VAR!r}\n",
                encoding="utf-8",
            )
            # Intermediate helper importing leaf_helper via multiline parenthesized relative import.
            (suite_dir / "mid_helper.py").write_text(
                "from . import (\n    leaf_helper as _leaf,\n)\n",
                encoding="utf-8",
            )
            # Transitive consumer importing mid_helper inside a nested function.
            (suite_dir / "test_transitive_nested.py").write_text(
                "def load():\n    import scripts.automation.mid_helper as mh\n    return mh\n",
                encoding="utf-8",
            )
            # Direct helper consumer using multiline from-import.
            (suite_dir / "test_multiline_import.py").write_text(
                "from scripts.automation.leaf_helper import (\n    MARKER,\n)\n",
                encoding="utf-8",
            )
            # False-positive text matches in comments and string literals only.
            (suite_dir / "test_false_positive_text.py").write_text(
                "# mentions leaf_helper and mid_helper in a comment\n"
                "DOC = 'leaf_helper mid_helper'\n",
                encoding="utf-8",
            )
            # Unrelated file that never mentions any helper stem (must be skipped by prefilter).
            (suite_dir / "test_unrelated.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    pass\n",
                encoding="utf-8",
            )

            parsed_files: list[str] = []
            real_parse = ast.parse

            def tracking_parse(source: str, filename: str = "<unknown>", *args, **kwargs):
                parsed_files.append(Path(filename).name)
                return real_parse(source, filename=filename, *args, **kwargs)

            with mock.patch.object(ast, "parse", side_effect=tracking_parse):
                consumers, orphans = _discover_cargo_metadata_consumers(suite_dir, markers)

            self.assertEqual(orphans, [])
            self.assertEqual(
                consumers,
                {"test_direct", "test_transitive_nested", "test_multiline_import"},
            )
            # Unrelated and direct-only files were never AST-parsed.
            self.assertNotIn("test_unrelated.py", parsed_files)
            self.assertNotIn("test_direct.py", parsed_files)
            # False-positive candidate matched both helper stems in text, but was parsed only once.
            self.assertEqual(parsed_files.count("test_false_positive_text.py"), 1)

    def test_discover_cargo_metadata_consumers_reports_orphan_helper(self) -> None:
        markers = (run_tests.CARGO_METADATA_ENV_VAR, "CARGO_METADATA_ENV_VAR")
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            (suite_dir / "orphan_helper.py").write_text(
                "X = 'CARGO_METADATA_ENV_VAR'\n",
                encoding="utf-8",
            )
            (suite_dir / "test_comment_only.py").write_text(
                "# orphan_helper is only mentioned in a comment\n",
                encoding="utf-8",
            )
            consumers, orphans = _discover_cargo_metadata_consumers(suite_dir, markers)
            self.assertEqual(consumers, set())
            self.assertEqual(orphans, ["orphan_helper.py"])
