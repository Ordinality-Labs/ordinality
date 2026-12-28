"""Unit tests for top-level docs/README.md and README.md drift checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import check_cli_docs_coverage as coverage
from scripts import cli_docs_drift as drift

ROOT = Path(__file__).resolve().parents[2]


def _write_minimal_fixture(
    root: Path,
    *,
    docs_readme_text: str,
    readme_text: str,
    hosted_hidden: bool = False,
) -> tuple[Path, Path, Path, Path, Path]:
    cli_rs = root / "crates" / "pqvcs-cli" / "src" / "cli.rs"
    cli_rs.parent.mkdir(parents=True, exist_ok=True)
    hosted_attr = '#[command(hide = true)]\n    ' if hosted_hidden else ""
    cli_rs.write_text(
        "enum Command {\n"
        "    Status,\n"
        f"    {hosted_attr}Hosted,\n"
        "}\n",
        encoding="utf-8",
    )

    guide = root / "docs" / "m2" / "README.md"
    guide.parent.mkdir(parents=True, exist_ok=True)
    guide.write_text(
        "# Guide\n\n### `ord status`\n\nStatus.\n\n### `ord hosted`\n\nHosted.\n",
        encoding="utf-8",
    )

    cmd_ref = root / "docs" / "reference" / "cli-commands.md"
    cmd_ref.parent.mkdir(parents=True, exist_ok=True)
    visible_rows = ["| `ord status` | Show status. |"]
    if not hosted_hidden:
        visible_rows.append("| `ord hosted` | Manage hosted controls. |")
    cmd_ref.write_text(
        "# Ref\n\n## Command reference\n\n"
        f"The `ord` CLI ships {len(visible_rows)} local commands.\n\n"
        "| Command | Description |\n"
        "| --- | --- |\n"
        + "\n".join(visible_rows)
        + "\n",
        encoding="utf-8",
    )

    docs_readme = root / "docs" / "README.md"
    docs_readme.write_text(docs_readme_text, encoding="utf-8")

    readme = root / "README.md"
    readme.write_text(readme_text, encoding="utf-8")
    return cli_rs, guide, cmd_ref, docs_readme, readme


class CliDocsDriftTests(unittest.TestCase):
    def test_repo_docs_readme_and_readme_pass_drift_checks(self) -> None:
        result = coverage.check_coverage_details()
        self.assertEqual(result.errors, [], f"unexpected errors: {result.errors}")
        self.assertEqual(len(result.visible_surface), 51)

    def test_fails_when_docs_readme_has_stale_command_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_rs, guide, cmd_ref, docs_readme, readme = _write_minimal_fixture(
                root,
                docs_readme_text=(
                    "# Docs\n\n"
                    "- [CLI command reference](reference/cli-commands.md) — "
                    "complete index of all 48\n  visible `ord` commands.\n"
                ),
                readme_text=(
                    "# Repo\n\n"
                    "## Command overview\n\n"
                    "The `ord` CLI ships 2 visible commands.\n\n"
                    "- [Ref](docs/reference/cli-commands.md)\n"
                    "- [Guide](docs/m2/README.md)\n"
                ),
            )
            result = coverage.check_coverage_details(
                main_rs=cli_rs,
                guides=(guide,),
                readme=readme,
                root=root,
                action_readmes=(),
                command_reference=cmd_ref,
                docs_readme=docs_readme,
            )
            self.assertTrue(
                any("docs/README.md states 48 visible `ord` commands" in e for e in result.errors),
                f"expected stale docs/README.md count error, got: {result.errors}",
            )

    def test_fails_when_readme_labels_visible_command_as_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_rs, guide, cmd_ref, docs_readme, readme = _write_minimal_fixture(
                root,
                docs_readme_text=(
                    "# Docs\n\n"
                    "- [CLI command reference](reference/cli-commands.md) — "
                    "complete index of all 2 visible `ord` commands.\n"
                ),
                readme_text=(
                    "# Repo\n\n"
                    "## Command overview\n\n"
                    "The `ord` CLI ships 2 visible commands.\n\n"
                    "> **Experimental preview command (hidden from default `ord --help`):**\n"
                    "> `ord hosted` remains available for opted-in evaluation.\n\n"
                    "- [Ref](docs/reference/cli-commands.md)\n"
                    "- [Guide](docs/m2/README.md)\n"
                ),
            )
            result = coverage.check_coverage_details(
                main_rs=cli_rs,
                guides=(guide,),
                readme=readme,
                root=root,
                action_readmes=(),
                command_reference=cmd_ref,
                docs_readme=docs_readme,
            )
            self.assertTrue(
                any("describes visible command `ord hosted` as hidden" in e for e in result.errors),
                f"expected false hidden-command error, got: {result.errors}",
            )

    def test_allows_hidden_note_when_command_is_actually_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli_rs, guide, cmd_ref, docs_readme, readme = _write_minimal_fixture(
                root,
                hosted_hidden=True,
                docs_readme_text=(
                    "# Docs\n\n"
                    "- [CLI command reference](reference/cli-commands.md) — "
                    "complete index of all 1 visible `ord` commands.\n"
                ),
                readme_text=(
                    "# Repo\n\n"
                    "## Command overview\n\n"
                    "The `ord` CLI ships 1 visible commands.\n\n"
                    "> **Experimental preview command (hidden from default `ord --help`):**\n"
                    "> `ord hosted` remains available for opted-in evaluation.\n\n"
                    "- [Ref](docs/reference/cli-commands.md)\n"
                    "- [Guide](docs/m2/README.md)\n"
                ),
            )
            result = coverage.check_coverage_details(
                main_rs=cli_rs,
                guides=(guide,),
                readme=readme,
                root=root,
                action_readmes=(),
                command_reference=cmd_ref,
                docs_readme=docs_readme,
            )
            self.assertEqual(result.errors, [], f"unexpected errors: {result.errors}")

    def test_fails_when_readme_command_overview_count_is_stale(self) -> None:
        errors = drift.check_readme_command_count_and_visibility(
            "## Command overview\n\nThe `ord` CLI ships 48 visible commands.\n",
            visible_commands={"status", "hosted"},
            hidden_commands=set(),
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("states 48 commands", errors[0])


if __name__ == "__main__":
    unittest.main()
