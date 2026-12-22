"""Unit tests for scripts/check-cli-docs-coverage.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "check-cli-docs-coverage.py"


def load_module():
    spec = importlib.util.spec_from_file_location("check_cli_docs_coverage", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CliDocsCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_module()

    def test_repo_passes_with_full_coverage(self) -> None:
        cli_commands, documented, errors = self.mod.check_coverage()
        self.assertEqual(errors, [], f"unexpected coverage errors: {errors}")
        self.assertGreaterEqual(len(cli_commands), 21)
        self.assertIn("tag", cli_commands)
        for cmd in cli_commands:
            self.assertIn(cmd, documented)

    def test_fails_when_documented_heading_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\nCreates a repo.\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text("- [Guide](guide.md)\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord status", errors[0])
            self.assertIn("guide.md", errors[0])

    def test_fails_when_new_undocumented_command_added(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init(InitArgs),\n"
                "    /// Brand new command\n"
                "    FutureFeature(FutureArgs),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text("- [Guide](guide.md)\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord future-feature", errors[0])

    def test_fails_when_guide_not_linked_from_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text("# Readme without link\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("guide.md", errors[0])
            self.assertIn("README.md", errors[0])


if __name__ == "__main__":
    unittest.main()
