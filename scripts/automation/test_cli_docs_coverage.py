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
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n"
                "| `ord status` | Show status. |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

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
            readme.write_text(
                "## Command reference\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("ord future-feature" in e and "guide.md" in e for e in errors))
            self.assertTrue(any("ord future-feature" in e and "README.md" in e for e in errors))

    def test_fails_when_guide_not_linked_from_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                "# Readme without link\n\n"
                "## Command reference\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("guide.md", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_command_table_entry_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Diff(DiffArgs),\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord diff", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_command_count_is_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Diff(DiffArgs),\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 1 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n"
                "| `ord diff` | Show diffs. |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("1", errors[0])
            self.assertIn("2", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_public_action_readme_not_linked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            action_dir = tmp_root / "actions" / "verify-proof"
            action_dir.mkdir(parents=True)
            (action_dir / "README.md").write_text("# Verify Proof\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord init` | Create repo. |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("actions/verify-proof/README.md", errors[0])
            self.assertIn("README.md", errors[0])


if __name__ == "__main__":
    unittest.main()
