#!/usr/bin/env python3
"""Unit tests for scripts/check-wildcard-reexports.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-wildcard-reexports.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_wildcard_reexports", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = _load_checker()


class CheckWildcardReexportsTests(unittest.TestCase):
    def test_rejects_production_pub_use_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "lib.rs"
            path.parent.mkdir(parents=True)
            path.write_text("pub use crate::inner::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pub use crate::inner::*;", violations[0])

    def test_rejects_test_target_cross_module_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "tests" / "integration.rs"
            path.parent.mkdir(parents=True)
            path.write_text("use pqvcs_cli::ops::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pqvcs_cli::ops::*", violations[0])

    def test_rejects_cfg_test_cross_module_wildcard_but_allows_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "foo.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    use proptest::prelude::*;\n"
                "    use super::super::*;\n"
                "}\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":5:", violations[0])
            self.assertIn("super::super::*", violations[0])

    def test_allows_super_and_proptest_in_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "tests.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "use super::*;\n"
                "use proptest::prelude::*;\n",
                encoding="utf-8",
            )
            self.assertEqual(CHECKER.check_file(path), [])

    def test_repo_tree_passes_wildcard_check(self) -> None:
        self.assertEqual(CHECKER.main([]), 0)


if __name__ == "__main__":
    unittest.main()
