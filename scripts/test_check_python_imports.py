#!/usr/bin/env python3
"""Unit tests for scripts/check-python-imports.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-python-imports.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_python_imports", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = _load_checker()


class CheckPythonImportsTests(unittest.TestCase):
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

    def test_cli_returns_nonzero_on_violation_and_zero_on_clean_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.py"
            bad.write_text("import sys\nsys.path.insert(0, '.')\n", encoding="utf-8")
            good = Path(tmp) / "good.py"
            good.write_text("from scripts import qualify_common\n", encoding="utf-8")

            self.assertEqual(CHECKER.main([str(bad)]), 1)
            self.assertEqual(CHECKER.main([str(good)]), 0)

    def test_repo_tree_has_zero_sys_path_mutations(self) -> None:
        self.assertEqual(CHECKER.main([]), 0)


if __name__ == "__main__":
    unittest.main()
