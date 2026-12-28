#!/usr/bin/env python3
"""Unit tests for scripts/check-python-imports.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-python-imports.py"

ENV_PYTHON_IMPORTS_RECEIPT = "ORD_PYTHON_IMPORTS_RECEIPT"
ENV_PYTHON_IMPORTS_RC_PATH = "ORD_PYTHON_IMPORTS_RC_PATH"
RECEIPT_WAIT_TIMEOUT_SECS = 120.0
RECEIPT_POLL_INTERVAL_SECS = 0.05


def _env_path(var_name: str) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    return Path(raw) if raw else None


def _wait_for_receipt(
    receipt_path: Path,
    rc_path: Path | None,
    timeout_secs: float = RECEIPT_WAIT_TIMEOUT_SECS,
) -> None:
    """Wait for the standalone python_imports step to write its receipt or `.rc` file."""
    if receipt_path.is_file() or rc_path is None:
        return
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if receipt_path.is_file() or rc_path.is_file():
            return
        time.sleep(RECEIPT_POLL_INTERVAL_SECS)


from scripts import check_python_imports as CHECKER


class CheckPythonImportsTests(unittest.TestCase):
    def _validate_receipt(
        self,
        receipt_path: Path,
        *,
        workspace_root: Path = ROOT,
        expected_file_count: int | None = None,
    ) -> None:
        self.assertTrue(
            receipt_path.is_file(),
            msg=(
                f"CI python-imports receipt missing at {receipt_path}; "
                "refusing to skip full-repo sys.path mutation check"
            ),
        )
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.fail(f"failed to parse CI python-imports receipt {receipt_path}: {exc}")

        self.assertIsInstance(receipt, dict, "CI python-imports receipt must be a JSON object")
        self.assertEqual(receipt.get("schema_version"), CHECKER.RECEIPT_SCHEMA_VERSION)
        self.assertEqual(receipt.get("status"), "ok")
        raw_root = receipt.get("workspace_root")
        self.assertIsInstance(raw_root, str)
        self.assertEqual(Path(raw_root).resolve(), workspace_root.resolve())
        scanned_count = receipt.get("scanned_file_count")
        self.assertIsInstance(scanned_count, int)
        self.assertNotIsInstance(scanned_count, bool)
        self.assertGreater(scanned_count, 0)
        if expected_file_count is not None:
            self.assertEqual(scanned_count, expected_file_count)

    def test_clean_package_imports_pass(self) -> None:
        source = (
            "import sys\n"
            "from pathlib import Path\n"
            "from scripts import qualify_common\n"
            "from docs.m8 import manifest_common\n"
            "# sys.path.insert(0, 'comment-only')\n"
            "DOC = \"sys.path.append('string-literal-only')\"\n"
        )
        self.assertEqual(CHECKER.find_violations_in_source(source, "clean.py"), [])

    def test_parses_all_python_files_for_static_imports(self) -> None:
        source = (
            "import sys\n"
            "from pathlib import Path\n"
            "import jsonschema\n"
            "from playwright.sync_api import sync_playwright\n"
            "def main() -> int:\n"
            "    items = []\n"
            "    items.append(Path('foo'))\n"
            "    return len(sys.argv)\n"
        )
        with mock.patch.object(
            CHECKER.ast,
            "parse",
            wraps=CHECKER.ast.parse,
        ) as parse_mock:
            self.assertEqual(CHECKER.find_violations_in_source(source, "clean.py"), [])
        self.assertEqual(parse_mock.call_count, 1)

    def test_rejects_bare_local_imports_outside_and_inside_try_except(self) -> None:
        source = (
            "import qualify_common\n"
            "from automation import stitch_snapshot\n"
            "try:\n"
            "    from scripts.automation import stitch_snapshot as ok_snap\n"
            "except ModuleNotFoundError:\n"
            "    import stitch_snapshot\n"
            "    from prototype_docs_audit import README_MD\n"
        )
        violations = CHECKER.find_violations_in_source(source, "scripts/example.py")
        self.assertEqual([line for line, _ in violations], [1, 2, 6, 7])
        for _, msg in violations:
            self.assertIn("disallowed bare non-root local import", msg)

    def test_rejects_script_local_sibling_module_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "sibling_helper.py").write_text("X = 1\n", encoding="utf-8")
            caller = tmp_dir / "caller.py"
            caller.write_text(
                "import sibling_helper\n"
                "from sibling_helper import X\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(caller, display_path="tmp/caller.py")
            self.assertEqual([line for line, _ in violations], [1, 2])
            self.assertIn("sibling_helper", violations[0][1])
            self.assertIn("sibling_helper", violations[1][1])

    def test_rejects_missing_init_py_in_python_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_scripts = Path(tmp) / "scripts"
            sub_pkg = tmp_scripts / "missing_pkg"
            sub_pkg.mkdir(parents=True)
            (tmp_scripts / "__init__.py").write_text("", encoding="utf-8")
            tool = sub_pkg / "tool.py"
            tool.write_text("import sys\n", encoding="utf-8")

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "DEFAULT_SCAN_ROOTS", (tmp_scripts,)),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_missing = CHECKER.main([])
            self.assertEqual(rc_missing, 1)
            self.assertIn("missing_pkg/__init__.py", stderr_buf.getvalue())

            (sub_pkg / "__init__.py").write_text("", encoding="utf-8")
            stdout_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "DEFAULT_SCAN_ROOTS", (tmp_scripts,)),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc_ok = CHECKER.main([])
            self.assertEqual(rc_ok, 0)

    def test_prefilter_parity_across_aliases_multiline_and_comments(self) -> None:
        samples = [
            ("clean", "import os\nfrom pathlib import Path\n"),
            ("sys_without_path_call", "import sys\npaths = []\npaths.append('a')\n"),
            ("direct_insert", "import sys\nsys.path.insert(0, '/tmp')\n"),
            ("direct_append", "import sys\nsys.path.append('/tmp')\n"),
            ("aliased_sys", "import sys as s\ns.path.insert(0, 'a')\n"),
            ("aliased_path", "from sys import path as sp\nsp.append('b')\n"),
            (
                "multiline_from_sys_import",
                "from sys import (  # comment\n    path as sp,\n)\nsp.insert(0, 'c')\n",
            ),
            (
                "line_continuation_from_sys",
                "from \\\n  sys \\\n  import path\npath.append('d')\n",
            ),
            (
                "multiline_attr_and_comment",
                "import sys\n(\n    sys.path  # keep\n    .insert(0, 'e')\n)\n",
            ),
            (
                "line_continuation_attr",
                "import sys\nsys.path \\\n    .append('f')\n",
            ),
            (
                "parenthesized_sys_path",
                "import sys\n(sys.path).insert(0, 'g')\n",
            ),
            (
                "comment_and_string_only",
                "# sys.path.insert(0, 'x')\nS = \"from sys import path; path.append('y')\"\n",
            ),
        ]
        for name, source in samples:
            with self.subTest(case=name):
                with_prefilter = CHECKER.find_violations_in_source(source, f"{name}.py")
                with mock.patch.object(
                    CHECKER, "has_sys_path_mutation_candidate", return_value=True
                ):
                    without_prefilter = CHECKER.find_violations_in_source(
                        source, f"{name}.py"
                    )
                self.assertEqual(with_prefilter, without_prefilter)

    def test_rejects_sys_path_insert_and_append(self) -> None:
        source = (
            "import sys\n"
            "sys.path.insert(0, '/tmp')\n"
            "sys.path.append('/var/tmp')\n"
        )
        violations = CHECKER.find_violations_in_source(source, "bad.py")
        self.assertEqual([line for line, _ in violations], [2, 3])
        self.assertIn("insert", violations[0][1])
        self.assertIn("append", violations[1][1])

    def test_rejects_aliased_sys_and_from_sys_import_path(self) -> None:
        source = (
            "import sys as s\n"
            "from sys import path as sp\n"
            "s.path.insert(0, 'a')\n"
            "sp.append('b')\n"
        )
        violations = CHECKER.find_violations_in_source(source, "aliased.py")
        self.assertEqual([line for line, _ in violations], [3, 4])

    def test_rejects_all_banned_dynamic_loaders_direct_and_aliased(self) -> None:
        cases = [
            (
                "spec_from_file_location_direct",
                "import importlib.util\nimportlib.util.spec_from_file_location('m', 'm.py')\n",
                2,
                "importlib.util.spec_from_file_location",
            ),
            (
                "spec_from_file_location_aliased_module",
                "import importlib.util as iu\niu.spec_from_file_location('m', 'm.py')\n",
                2,
                "importlib.util.spec_from_file_location",
            ),
            (
                "spec_from_file_location_aliased_root",
                "import importlib as il\nil.util.spec_from_file_location('m', 'm.py')\n",
                2,
                "importlib.util.spec_from_file_location",
            ),
            (
                "spec_from_file_location_from_importlib",
                "from importlib import util as u\nu.spec_from_file_location('m', 'm.py')\n",
                2,
                "importlib.util.spec_from_file_location",
            ),
            (
                "spec_from_file_location_from_util",
                "from importlib.util import spec_from_file_location as sfl\nsfl('m', 'm.py')\n",
                2,
                "importlib.util.spec_from_file_location",
            ),
            (
                "import_module_direct",
                "import importlib\nimportlib.import_module('scripts.qualify_common')\n",
                2,
                "importlib.import_module",
            ),
            (
                "import_module_aliased",
                "from importlib import import_module as im\nim('scripts.qualify_common')\n",
                2,
                "importlib.import_module",
            ),
            (
                "source_file_loader_direct",
                "import importlib.machinery\nimportlib.machinery.SourceFileLoader('m', 'm.py')\n",
                2,
                "importlib.machinery.SourceFileLoader",
            ),
            (
                "source_file_loader_aliased",
                "from importlib.machinery import SourceFileLoader as SFL\nSFL('m', 'm.py')\n",
                2,
                "importlib.machinery.SourceFileLoader",
            ),
            (
                "runpy_run_path_direct",
                "import runpy\nrunpy.run_path('scripts/m7_qualify.py')\n",
                2,
                "runpy.run_path",
            ),
            (
                "runpy_run_path_aliased",
                "from runpy import run_path as rp\nrp('scripts/m7_qualify.py')\n",
                2,
                "runpy.run_path",
            ),
            (
                "runpy_run_module_direct",
                "import runpy as r\nr.run_module('scripts.m7_qualify')\n",
                2,
                "runpy.run_module",
            ),
            (
                "runpy_run_module_from",
                "from runpy import run_module as rm\nrm('scripts.m7_qualify')\n",
                2,
                "runpy.run_module",
            ),
            (
                "dunder_import_direct",
                "__import__('scripts.qualify_common')\n",
                1,
                "__import__",
            ),
            (
                "dunder_import_builtins_aliased",
                "import builtins as b\nb.__import__('scripts.qualify_common')\n",
                2,
                "__import__",
            ),
            (
                "dunder_import_from_builtins",
                "from builtins import __import__ as dyn_imp\ndyn_imp('scripts.qualify_common')\n",
                2,
                "__import__",
            ),
        ]
        for name, source, expected_line, expected_substr in cases:
            with self.subTest(case=name):
                violations = CHECKER.find_violations_in_source(source, f"{name}.py")
                self.assertEqual([line for line, _ in violations], [expected_line])
                self.assertIn(expected_substr, violations[0][1])

    def test_allows_string_literal_assertions_mentioning_dynamic_loaders(self) -> None:
        source = (
            "def test_check_scripts(self) -> None:\n"
            "    text = ''\n"
            "    self.assertNotIn('spec_from_file_location(\"ci_scope_graph\"', text)\n"
            "    # importlib.import_module('x') runpy.run_path('y') __import__('z')\n"
            "    doc = \"importlib.machinery.SourceFileLoader and runpy.run_module\"\n"
        )
        self.assertEqual(CHECKER.find_violations_in_source(source, "string_only.py"), [])

    def test_rejects_deprecated_typing_aliases_with_replacements(self) -> None:
        cases = [
            ("builtin_dict", "from typing import Dict\n", 1, "typing.Dict", "`dict`"),
            ("builtin_list", "from typing import List\n", 1, "typing.List", "`list`"),
            ("builtin_tuple", "from typing import Tuple\n", 1, "typing.Tuple", "`tuple`"),
            ("pep604_optional", "from typing import Optional\n", 1, "typing.Optional", "`T | None`"),
            ("pep604_union", "from typing import Union\n", 1, "typing.Union", "`A | B`"),
            ("abc_callable", "from typing import Callable\n", 1, "typing.Callable", "`collections.abc.Callable`"),
            ("abc_iterable", "from typing import Iterable\n", 1, "typing.Iterable", "`collections.abc.Iterable`"),
            ("abc_iterator", "from typing import Iterator\n", 1, "typing.Iterator", "`collections.abc.Iterator`"),
            ("abc_mapping", "from typing import Mapping\n", 1, "typing.Mapping", "`collections.abc.Mapping`"),
            (
                "abc_mutable_mapping",
                "from typing import MutableMapping\n",
                1,
                "typing.MutableMapping",
                "`collections.abc.MutableMapping`",
            ),
            ("abc_sequence", "from typing import Sequence\n", 1, "typing.Sequence", "`collections.abc.Sequence`"),
            ("aliased_deprecated", "from typing import List as L\n", 1, "typing.List", "`list`"),
            (
                "multiline_with_comment",
                "from typing import (  # comment\n    Any,\n    Mapping,\n)\n",
                1,
                "typing.Mapping",
                "`collections.abc.Mapping`",
            ),
            (
                "line_continuation",
                "from \\\n  typing \\\n  import Optional\n",
                1,
                "typing.Optional",
                "`T | None`",
            ),
            (
                "type_checking_block",
                "TYPE_CHECKING = False\nif TYPE_CHECKING:\n    from typing import Any, Sequence\n",
                3,
                "typing.Sequence",
                "`collections.abc.Sequence`",
            ),
        ]
        for name, source, expected_line, expected_alias, expected_replacement in cases:
            with self.subTest(case=name):
                violations = CHECKER.find_violations_in_source(source, f"{name}.py")
                self.assertEqual([line for line, _ in violations], [expected_line])
                self.assertIn(expected_alias, violations[0][1])
                self.assertIn(expected_replacement, violations[0][1])

    def test_allows_collections_abc_and_valid_non_deprecated_typing_imports(self) -> None:
        source = (
            "from __future__ import annotations\n"
            "from collections.abc import (\n"
            "    Callable,\n"
            "    Iterable,\n"
            "    Iterator,\n"
            "    Mapping,\n"
            "    MutableMapping,\n"
            "    Sequence,\n"
            ")\n"
            "from typing import Any, Final, Literal, Protocol, TYPE_CHECKING, TypeVar, TypedDict, cast\n"
            "# from typing import List, Dict, Optional\n"
            "DOC = 'from typing import Mapping, Sequence'\n"
        )
        self.assertEqual(CHECKER.find_violations_in_source(source, "modern_typing.py"), [])

    def test_deprecated_typing_prefilter_rejects_valid_only_typing_imports(self) -> None:
        source = (
            "from __future__ import annotations\n"
            "from typing import Any, Literal\n"
            "def f(x: dict[str, Any]) -> list[str] | None:\n"
            "    return list(x.keys())\n"
        )
        self.assertFalse(CHECKER.has_deprecated_typing_candidate(source))
        self.assertEqual(CHECKER.find_violations_in_source(source, "valid_typing.py"), [])

    def test_cli_returns_nonzero_on_deprecated_typing_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "deprecated_typing.py"
            bad.write_text("from typing import Any, Optional, Mapping\n", encoding="utf-8")
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc = CHECKER.main([str(bad)])
            self.assertEqual(rc, 1)
            output = stderr_buf.getvalue()
            self.assertIn("deprecated_typing.py:1", output)
            self.assertIn("typing.Optional", output)
            self.assertIn("T | None", output)
            self.assertIn("typing.Mapping", output)
            self.assertIn("collections.abc.Mapping", output)

    def test_single_pass_ast_walk_and_deferred_import_aliases(self) -> None:
        source = (
            "def caller_a() -> None:\n"
            "    s.path.insert(0, 'a')\n"
            "def caller_b() -> None:\n"
            "    sp.append('b')\n"
            "def register() -> None:\n"
            "    import sys as s\n"
            "    from sys import path as sp\n"
        )
        with mock.patch.object(
            CHECKER.ast, "walk", wraps=CHECKER.ast.walk
        ) as walk_mock:
            violations = CHECKER.find_violations_in_source(source, "deferred.py")
        self.assertEqual(walk_mock.call_count, 1)
        self.assertEqual([line for line, _ in violations], [2, 4])

    def test_syntax_error_reported_for_any_python_file(self) -> None:
        candidate_broken = "import sys\nsys.path.insert(0, '/tmp'\n"
        violations = CHECKER.find_violations_in_source(candidate_broken, "broken_candidate.py")
        self.assertEqual(len(violations), 1)
        self.assertIn("failed to parse Python file", violations[0][1])

        non_candidate_broken = "def broken(:\n    pass\n"
        non_cand_violations = CHECKER.find_violations_in_source(
            non_candidate_broken, "broken_non_candidate.py"
        )
        self.assertEqual(len(non_cand_violations), 1)
        self.assertIn("failed to parse Python file", non_cand_violations[0][1])

    def test_check_file_reuses_display_path_without_duplicate_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.py"
            sample.write_text("import sys\nsys.path.insert(0, '.')\n", encoding="utf-8")

            with mock.patch.object(
                Path, "resolve", side_effect=AssertionError("resolve() should not be called")
            ):
                violations = CHECKER.check_file(sample, display_path="custom/sample.py")
            self.assertEqual([line for line, _ in violations], [2])

            orig_resolve = Path.resolve
            resolve_calls: list[Path] = []

            def tracking_resolve(self_path: Path, *args: object, **kwargs: object) -> Path:
                resolve_calls.append(self_path)
                return orig_resolve(self_path, *args, **kwargs)

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_python_files", return_value=[sample]),
                mock.patch.object(Path, "resolve", new=tracking_resolve),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = CHECKER.main([])
            self.assertEqual(rc, 1)
            self.assertEqual(resolve_calls, [sample])

    def test_cli_returns_nonzero_on_violation_and_zero_on_clean_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.py"
            bad.write_text("import sys\nsys.path.insert(0, '.')\n", encoding="utf-8")
            good = Path(tmp) / "good.py"
            good.write_text("from scripts import qualify_common\n", encoding="utf-8")

            self.assertEqual(CHECKER.main([str(bad)]), 1)
            self.assertEqual(CHECKER.main([str(good)]), 0)

    def test_cli_receipt_path_writes_on_success_and_clears_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt = tmp_dir / "python-imports.json"
            good = tmp_dir / "good.py"
            good.write_text("from scripts import qualify_common\n", encoding="utf-8")
            bad = tmp_dir / "bad.py"
            bad.write_text("import sys\nsys.path.insert(0, '.')\n", encoding="utf-8")

            # --receipt-path cannot be combined with explicit paths.
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_combined = CHECKER.main(["--receipt-path", str(receipt), str(good)])
            self.assertEqual(rc_combined, 2)
            self.assertFalse(receipt.exists())

            # Full-repo clean scan writes a valid receipt.
            stdout_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_python_files", return_value=[good]),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc_ok = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_ok, 0)
            self._validate_receipt(receipt, expected_file_count=1)

            # Failing scan unlinks any stale receipt and writes no new receipt.
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_python_files", return_value=[bad]),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_bad = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(receipt.exists())

    def test_ci_receipt_reuse_and_fail_closed_validation(self) -> None:
        expected_count = len(CHECKER.iter_python_files([]))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            valid = tmp_dir / "valid.json"
            valid.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            missing = tmp_dir / "missing.json"
            bad_status = tmp_dir / "bad-status.json"
            bad_status.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "error",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            bad_count = tmp_dir / "bad-count.json"
            bad_count.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": 0,
                    }
                ),
                encoding="utf-8",
            )

            # Valid CI receipt skips re-invoking CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_PYTHON_IMPORTS_RECEIPT: str(valid),
                        ENV_PYTHON_IMPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(
                    CHECKER,
                    "main",
                    side_effect=AssertionError("CHECKER.main should not run with valid CI receipt"),
                ),
            ):
                self.test_repo_tree_has_zero_sys_path_mutations()

            # Missing or invalid receipts fail closed.
            for bad_receipt in (missing, bad_status, bad_count):
                with self.subTest(receipt=bad_receipt.name):
                    with mock.patch.dict(
                        os.environ,
                        {
                            ENV_PYTHON_IMPORTS_RECEIPT: str(bad_receipt),
                            ENV_PYTHON_IMPORTS_RC_PATH: "",
                        },
                    ):
                        with self.assertRaises(AssertionError):
                            self.test_repo_tree_has_zero_sys_path_mutations()

            # Standalone run (no CI receipt env var) still invokes CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_PYTHON_IMPORTS_RECEIPT: "",
                        ENV_PYTHON_IMPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(CHECKER, "main", return_value=0) as main_mock,
            ):
                self.test_repo_tree_has_zero_sys_path_mutations()
                main_mock.assert_called_once_with([])

    def test_repo_tree_has_zero_sys_path_mutations(self) -> None:
        receipt_path = _env_path(ENV_PYTHON_IMPORTS_RECEIPT)
        if receipt_path is not None:
            rc_path = _env_path(ENV_PYTHON_IMPORTS_RC_PATH)
            _wait_for_receipt(receipt_path, rc_path)
            self._validate_receipt(
                receipt_path,
                expected_file_count=len(CHECKER.iter_python_files([])),
            )
            return
        self.assertEqual(CHECKER.main([]), 0)


if __name__ == "__main__":
    unittest.main()
