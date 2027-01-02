"""Unit tests for scripts/check-cli-docs-coverage.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import check_cli_docs_coverage as _check_cli_docs_coverage

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "check-cli-docs-coverage.py"


def load_module():
    return _check_cli_docs_coverage


def make_readme(
    *,
    commands: tuple[str, ...],
    count: int | None = None,
    guide_links: tuple[str, ...] = ("guide.md",),
) -> str:
    stated = len(commands) if count is None else count
    lines = [
        "# Readme",
        "",
        "## Command reference",
        "",
        f"The `ord` CLI ships {stated} local commands.",
        "",
        "| Command | Description |",
        "| --- | --- |",
    ]
    for cmd in commands:
        lines.append(f"| `ord {cmd}` | Description for {cmd}. |")
    lines.append("")
    for link in guide_links:
        lines.append(f"- [Guide]({link})")
    lines.append("")
    return "\n".join(lines)


class CliDocsCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_module()

    def test_repo_passes_with_full_coverage(self) -> None:
        (
            cli_commands,
            documented,
            visible_surface,
            hidden_commands,
            errors,
        ) = self.mod.check_coverage_details()
        self.assertEqual(errors, [], f"unexpected coverage errors: {errors}")
        self.assertGreater(len(cli_commands), 0)
        self.assertEqual(set(visible_surface) | hidden_commands, set(cli_commands))
        self.assertIn("bundle", cli_commands)
        self.assertIn("fix", cli_commands)
        self.assertTrue(set(visible_surface).isdisjoint(hidden_commands))
        self.assertEqual(
            len(visible_surface),
            len(cli_commands) - len(hidden_commands),
        )
        self.assertEqual(hidden_commands, {"hosted", "sparse"})
        self.assertNotIn("hosted", visible_surface)
        self.assertNotIn("sparse", visible_surface)
        self.assertIn("rehearse", visible_surface)
        for cmd in visible_surface:
            self.assertIn(cmd, documented)

        for cmd, subcommands in visible_surface.items():
            self.assertIsInstance(subcommands, list, f"{cmd} subcommands must be a list")
            self.assertEqual(
                len(subcommands),
                len(set(subcommands)),
                f"{cmd} has duplicate subcommands: {subcommands}",
            )
            self.assertTrue(
                all(isinstance(sub, str) and sub for sub in subcommands),
                f"{cmd} has invalid subcommand entries: {subcommands}",
            )

        for multi_subcommand_cmd in (
            "branch",
            "stash",
            "shelve",
            "op",
            "agent",
            "git",
            "file",
        ):
            self.assertIn(multi_subcommand_cmd, visible_surface)
            self.assertGreater(
                len(visible_surface[multi_subcommand_cmd]),
                0,
                f"expected non-empty subcommands for `ord {multi_subcommand_cmd}`",
            )
        self.assertIn("sparse", visible_surface["git"])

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
                make_readme(commands=("init", "status")),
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
                make_readme(commands=("init",), count=2),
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
                make_readme(commands=("init",), guide_links=()),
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

    def test_validates_separate_cli_commands_reference_and_readme_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init(InitArgs),\n    Status,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n\n### `ord status`\n", encoding="utf-8")
            cmd_ref = tmp_root / "docs" / "reference" / "cli-commands.md"
            cmd_ref.parent.mkdir(parents=True)
            cmd_ref.write_text(make_readme(commands=("init", "status"), guide_links=()), encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text("# Readme\n\n- [Guide](guide.md)\n- [CLI](docs/reference/cli-commands.md)\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(main_rs=main_rs, guides=(guide,), readme=readme, root=tmp_root, command_reference=cmd_ref)
            self.assertEqual(errors, [])

            readme.write_text("# Readme\n\n- [Guide](guide.md)\n", encoding="utf-8")
            _, _, missing_link_errors = self.mod.check_coverage(main_rs=main_rs, guides=(guide,), readme=readme, root=tmp_root, command_reference=cmd_ref)
            self.assertEqual(len(missing_link_errors), 1)
            self.assertIn("docs/reference/cli-commands.md", missing_link_errors[0])

            readme.write_text("# Readme\n\n- [Guide](guide.md)\n- [CLI](docs/reference/cli-commands.md)\n", encoding="utf-8")
            cmd_ref.write_text(make_readme(commands=("init",), count=1, guide_links=()), encoding="utf-8")
            _, _, drift_errors = self.mod.check_coverage(main_rs=main_rs, guides=(guide,), readme=readme, root=tmp_root, command_reference=cmd_ref)
            self.assertEqual(len(drift_errors), 2)
            self.assertTrue(any("docs/reference/cli-commands.md" in e and "states 1 local commands" in e for e in drift_errors))
            self.assertTrue(any("docs/reference/cli-commands.md" in e and "ord status" in e for e in drift_errors))

    def test_fails_when_readme_omits_visible_command_or_has_stale_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init,\n    Diff,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("states 1 local commands" in e for e in errors))
            self.assertTrue(any("ord diff" in e and "missing" in e for e in errors))

    def test_fails_when_readme_command_table_entry_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord status`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), count=2),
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
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_stale_command_entry_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "removed-cmd"), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("ord removed-cmd", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_command_count_is_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Init(InitArgs),\n    Status,\n}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord status`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "status"), count=5),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("5", errors[0])
            self.assertIn("2", errors[0])
            self.assertIn("README.md", errors[0])

    def test_fails_when_readme_lists_hidden_or_removed_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init,\n"
                "    #[command(subcommand, hide = true)]\n"
                "    Hosted(Box<HostedCommand>),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord hosted`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init", "hosted", "legacy"), count=1),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 2)
            self.assertTrue(any("Hidden preview command `ord hosted`" in e for e in errors))
            self.assertTrue(any("removed or unknown command `ord legacy`" in e for e in errors))

    def test_fails_when_readme_missing_command_reference_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text("# Readme\n\n- [Guide](guide.md)\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 1)
            self.assertIn("Command reference", errors[0])

    def test_fails_when_readme_subcommands_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    #[command(subcommand)]\n"
                "    Git(GitCommand),\n"
                "    Agent(AgentArgs),\n"
                "}\n"
                "enum GitCommand {\n"
                "    Sync,\n"
                "    Fetch(FetchArgs),\n"
                "}\n"
                "struct AgentArgs {\n"
                "    #[command(subcommand)]\n"
                "    pub subcommand: Option<AgentCommand>,\n"
                "}\n"
                "enum AgentCommand {\n"
                "    List,\n"
                "    Diff,\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord git <sync | fetch>`\n\n### `ord agent <list | diff>`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord git` | Git bridge (`sync`, `bogus`). |\n"
                "| `ord agent` | Agent runs (`list`). |\n\n"
                "## Docs\n\n- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("ord git fetch" in e and "missing" in e for e in errors))
            self.assertTrue(any("ord git bogus" in e and "unknown" in e for e in errors))
            self.assertTrue(any("ord agent diff" in e and "missing" in e for e in errors))

    def test_readme_parser_tolerates_spacing_and_backticked_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n"
                "    Init(InitArgs),\n"
                '    #[command(name = "range-diff")]\n'
                "    RangeDiff(RangeDiffArgs),\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord init`\n\n### `ord range-diff`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "# Readme\n\n"
                "## Command reference\n\n"
                "The `ord` CLI ships 2 local commands.\n\n"
                "### Group A\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "|   `ord init [DIR]`   | Create a repo. |\n"
                "|  `ord range-diff <A> <B>` | Compare ranges. |\n\n"
                "## Docs\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertEqual(errors, [])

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
                make_readme(commands=("init",)),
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

    def test_strip_rust_comments_preserves_strings_newlines_and_nested_blocks(self) -> None:
        source = (
            'const A: &str = "keep // and /* inside */ \\"quote\\""; // line comment\n'
            "/* outer /* nested\n"
            "   comment */ still outer\n"
            "*/\n"
            'const B: &str = "slash\\\\"; // trailing\n'
            "enum Command { Init }\n"
        )
        stripped = self.mod.strip_rust_comments(source)
        self.assertEqual(
            stripped,
            'const A: &str = "keep // and /* inside */ \\"quote\\""; \n'
            "\n"
            "\n"
            "\n"
            'const B: &str = "slash\\\\"; \n'
            "enum Command { Init }\n",
        )
        self.assertEqual(stripped.count("\n"), source.count("\n"))

    def test_strip_rust_comments_fast_path_and_block_fallback(self) -> None:
        plain = 'const URL: &str = "https://example.com";\nfn main() {}\n'
        self.assertEqual(self.mod.strip_rust_comments(plain), plain)

        no_comments = "struct Args { pub verbose: bool }\n"
        self.assertEqual(self.mod.strip_rust_comments(no_comments), no_comments)

        line_comments = (
            'let url = "https://example.com/a//b"; // trailing comment\n'
            'let escaped = "quote \\" // still string \\\\"; // real comment\n'
            "/// doc comment\n"
            "fn ok() {}\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(line_comments),
            (
                'let url = "https://example.com/a//b"; \n'
                'let escaped = "quote \\" // still string \\\\"; \n'
                "\n"
                "fn ok() {}\n"
            ),
        )

        nested_block = (
            "enum Command {\n"
            "    /* outer comment\n"
            "       /* nested block\n"
            "          comment */\n"
            "       still outer */\n"
            '    /* trailing */ Init, // keep newline\n'
            '    Status, // "/* not a block"\n'
            "}\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(nested_block),
            (
                "enum Command {\n"
                "    \n"
                "\n"
                "\n"
                "\n"
                "     Init, \n"
                "    Status, \n"
                "}\n"
            ),
        )

        block_token_in_string = (
            'let glob = "crates/*/*.rs"; // trailing\n'
            "let x = 1;\n"
        )
        self.assertEqual(
            self.mod.strip_rust_comments(block_token_in_string),
            'let glob = "crates/*/*.rs"; \nlet x = 1;\n',
        )

    def test_extract_visible_cli_surface_indexes_multi_file_structs_and_enums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            commands_dir = Path(tmp) / "commands"
            commands_dir.mkdir()

            main_rs_text = (
                "enum Command {\n"
                "    Branch(BranchArgs),\n"
                "    #[command(subcommand)]\n"
                "    Git(GitCommand),\n"
                "    #[command(hide = true)]\n"
                "    Internal(InternalArgs),\n"
                "}\n"
                "enum GitCommand {\n"
                "    Sync,\n"
                "    #[command(hide = true)]\n"
                "    Debug,\n"
                "}\n"
            )
            # Earlier sorted file contains a helper struct with the same name
            # (without #[command(subcommand)]) and a shadowing GitCommand enum.
            (commands_dir / "a_helper.rs").write_text(
                "struct BranchArgs {\n"
                "    pub dry_run: bool,\n"
                "}\n"
                "enum GitCommand {\n"
                "    WrongShadow,\n"
                "}\n"
                "enum BranchCommand {\n"
                "    List,\n"
                "    Create,\n"
                "}\n",
                encoding="utf-8",
            )
            # Later sorted file contains the real args struct with #[command(subcommand)]
            # and a later duplicate BranchCommand enum that must not override a_helper.rs.
            (commands_dir / "z_branch.rs").write_text(
                "struct BranchArgs {\n"
                "    #[command(subcommand)]\n"
                "    pub command: BranchCommand,\n"
                "}\n"
                "enum BranchCommand {\n"
                "    Shadowed,\n"
                "}\n",
                encoding="utf-8",
            )

            visible_surface, hidden_commands = self.mod.extract_visible_cli_surface(
                main_rs_text,
                commands_dir=commands_dir,
            )
            self.assertEqual(hidden_commands, {"internal"})
            self.assertEqual(
                visible_surface,
                {
                    "branch": ["list", "create"],
                    "git": ["sync"],
                },
            )

    def test_fails_on_duplicate_command_headings_within_or_across_guides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "enum Command {\n    Branch,\n    Switch,\n}\n",
                encoding="utf-8",
            )
            guide1 = tmp_root / "guide1.md"
            guide1.write_text(
                "# Guide 1\n\n### `ord branch <list>`\n\n### `ord branch <set>`\n\n### `ord switch <target>`\n",
                encoding="utf-8",
            )
            guide2 = tmp_root / "guide2.md"
            guide2.write_text(
                "# Guide 2\n\n### `ord switch <target>`\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("branch", "switch"), guide_links=("guide1.md", "guide2.md")),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide1, guide2),
                readme=readme,
                root=tmp_root,
            )
            self.assertTrue(any("Duplicate command heading `ord branch`" in e for e in errors), errors)
            self.assertTrue(any("Duplicate command heading `ord switch`" in e for e in errors), errors)

    def test_fails_on_missing_guide_subcommand_and_unknown_guide_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text(
                "struct Cli {\n    #[arg(long)]\n    pub json: bool,\n}\n"
                "enum Command {\n"
                "    #[command(subcommand)]\n"
                "    Op(OpCommand),\n"
                "}\n"
                "enum OpCommand {\n"
                "    Log(OpLogArgs),\n"
                "    Restore,\n"
                "}\n"
                "struct OpLogArgs {\n"
                "    #[arg(short = 'n')]\n"
                "    pub count: Option<u64>,\n"
                "}\n",
                encoding="utf-8",
            )
            guide = tmp_root / "guide.md"
            guide.write_text(
                "# Guide\n\n### `ord op <log>`\n\nRun `ord op log --bogus`.\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                "## Command reference\n\n"
                "The `ord` CLI ships 1 local commands.\n\n"
                "| Command | Description |\n"
                "| --- | --- |\n"
                "| `ord op` | Operations (`log`, `restore`). |\n\n"
                "- [Guide](guide.md)\n",
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertTrue(any("ord op restore" in e and "missing" in e for e in errors), errors)
            self.assertTrue(any("unknown flag `--bogus`" in e for e in errors), errors)

    def test_fails_on_pqvcs_sign_drift_and_extra_cli_doc_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            readme = tmp_root / "README.md"
            readme.write_text(make_readme(commands=("init",)), encoding="utf-8")

            sign_rs = tmp_root / "pqvcs_sign_main.rs"
            sign_rs.write_text(
                "enum Command {\n    Sign(SignArgs),\n    Verify,\n}\n"
                "struct SignArgs {\n    #[arg(long)]\n    pub tag: Option<String>,\n}\n",
                encoding="utf-8",
            )
            onramp = tmp_root / "onramp.md"
            onramp.write_text(
                "# Onramp\n\n#### `pqvcs-sign sign`\n\nRun `pqvcs-sign sign --unknown-opt file.bin`.\n",
                encoding="utf-8",
            )
            agents = tmp_root / "AGENTS.md"
            agents.write_text("Run `ord init --nonexistent`.\n", encoding="utf-8")

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
                pqvcs_sign_src=sign_rs,
                onramp_readme=onramp,
                extra_cli_docs=(agents,),
            )
            self.assertTrue(any("pqvcs-sign verify" in e for e in errors), errors)
            self.assertTrue(any("--unknown-opt" in e for e in errors), errors)
            self.assertTrue(any("AGENTS.md:1:" in e and "--nonexistent" in e for e in errors), errors)

    def test_fails_on_action_manifest_input_and_output_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            main_rs = tmp_root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = tmp_root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            action_dir = tmp_root / "actions" / "demo"
            action_dir.mkdir(parents=True)
            (action_dir / "action.yml").write_text(
                "name: demo\n"
                "inputs:\n"
                "  files:\n"
                "    description: Files\n"
                "  missing-in-doc:\n"
                "    description: Extra\n"
                "outputs:\n"
                "  result:\n"
                "    description: Result\n",
                encoding="utf-8",
            )
            (action_dir / "README.md").write_text(
                "# Demo\n\n## Inputs\n\n| Input | Meaning |\n| --- | --- |\n"
                "| `files` | Files |\n| `removed-in-yml` | Gone |\n\n"
                "## Outputs\n\n| Output | Meaning |\n| --- | --- |\n",
                encoding="utf-8",
            )
            readme = tmp_root / "README.md"
            readme.write_text(
                make_readme(commands=("init",), guide_links=("guide.md", "actions/demo/README.md")),
                encoding="utf-8",
            )

            _, _, errors = self.mod.check_coverage(
                main_rs=main_rs,
                guides=(guide,),
                readme=readme,
                root=tmp_root,
            )
            self.assertTrue(any("Action input `missing-in-doc`" in e for e in errors), errors)
            self.assertTrue(any("removed input `removed-in-yml`" in e for e in errors), errors)
            self.assertTrue(any("Action output `result`" in e for e in errors), errors)

    def test_onramp_and_actions_parity_passes_at_head(self) -> None:
        errors = self.mod.check_onramp_and_actions_parity()
        self.assertEqual(errors, [], f"unexpected onramp/actions parity errors: {errors}")

        global_longs, global_shorts, cmd_flags = self.mod.extract_pqvcs_sign_surface(
            ROOT / "crates" / "pqvcs-sign" / "src"
        )
        self.assertIn("--color", global_longs)
        self.assertIn("--json", global_longs)
        self.assertIn("--quiet", global_longs)
        self.assertIn("-q", global_shorts)
        self.assertIn("-V", global_shorts)
        for cmd in (
            "sign",
            "verify",
            "inspect",
            "key",
            "key rotate",
            "key revoke",
            "key attest-oidc",
            "setup-ci",
            "keygen",
            "git-signer",
        ):
            self.assertIn(cmd, cmd_flags)

    def test_extract_action_yaml_io_parses_inputs_and_outputs(self) -> None:
        inputs, outputs = self.mod.extract_action_yaml_io(
            "name: Test Action\n"
            "inputs:\n"
            "  files:\n"
            "    description: >-\n"
            "      Files to sign.\n"
            "    required: true\n"
            "  key:\n"
            "    required: false\n"
            "  profile:\n"
            "    default: default\n"
            "outputs:\n"
            "  bundle:\n"
            "    description: Bundle path\n"
            "  attestations:\n"
            "    description: Attestation paths\n"
            "runs:\n"
            "  using: composite\n"
        )
        self.assertEqual(inputs, ["files", "key", "profile"])
        self.assertEqual(outputs, ["bundle", "attestations"])

    def _build_synthetic_onramp_repo(self, tmp_root: Path) -> None:
        sign_src = tmp_root / "crates" / "pqvcs-sign" / "src"
        (sign_src / "cli").mkdir(parents=True)
        (sign_src / "cli" / "mod.rs").write_text(
            "struct GlobalArgs {\n"
            '    #[arg(long = "color")]\n'
            "    pub color: String,\n"
            "}\n"
            "struct Cli {\n"
            "    #[arg(short = 'V', long)]\n"
            "    pub version: bool,\n"
            "}\n"
            "enum Command {\n"
            "    Sign(SignArgs),\n"
            "    GitSigner(GitSignerArgs),\n"
            "}\n",
            encoding="utf-8",
        )
        (sign_src / "sign.rs").write_text(
            "pub struct SignArgs {\n"
            "    #[arg(short = 'f', long)]\n"
            "    pub force: bool,\n"
            '    #[arg(long = "tlog-url")]\n'
            "    pub tlog_url: Option<String>,\n"
            "}\n",
            encoding="utf-8",
        )
        (sign_src / "git_signer.rs").write_text(
            "pub struct GitSignerArgs {\n"
            '    #[arg(long = "verify")]\n'
            "    pub verify: bool,\n"
            "}\n",
            encoding="utf-8",
        )
        onramp = tmp_root / "docs" / "onramp" / "README.md"
        onramp.parent.mkdir(parents=True)
        onramp.write_text(
            "### Global flags and output modes\n\n"
            "| Flag | Effect |\n| --- | --- |\n"
            "| `--color <WHEN>` | Color |\n"
            "| `-V`, `--version` | Version |\n\n"
            "#### `pqvcs-sign sign [OPTIONS]`\n\n"
            "- `-f`, `--force`: Force.\n"
            "- `--tlog-url <URL>`: Tlog.\n\n"
            "#### `pqvcs-sign git-signer [OPTIONS]`\n\n"
            "- `--verify`: Verify.\n",
            encoding="utf-8",
        )
        for action_name in ("sign", "verify-proof", "verify-provenance"):
            action_dir = tmp_root / "actions" / action_name
            action_dir.mkdir(parents=True)
            (action_dir / "action.yml").write_text(
                "name: test\n"
                "inputs:\n"
                "  files:\n"
                "    required: true\n"
                "  profile:\n"
                "    default: default\n"
                "outputs:\n"
                "  attestations:\n"
                "    value: x\n"
                "runs:\n"
                "  steps:\n"
                "    - run: cargo build --profile release-dist --locked\n",
                encoding="utf-8",
            )
            (action_dir / "README.md").write_text(
                "# Action\n\n"
                "## Inputs\n\n"
                "| Input | Default | Meaning |\n| --- | --- | --- |\n"
                "| `files` | (required) | Files |\n"
                "| `profile` | `default` | Profile |\n\n"
                "## Outputs\n\n"
                "| Output | Meaning |\n| --- | --- |\n"
                "| `attestations` | Attestations |\n",
                encoding="utf-8",
            )

    def test_onramp_parity_fails_when_command_flag_input_or_output_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            self._build_synthetic_onramp_repo(tmp_root)
            self.assertEqual(self.mod.check_onramp_and_actions_parity(root=tmp_root), [])

            # Remove a documented CLI flag and command.
            onramp = tmp_root / "docs" / "onramp" / "README.md"
            text = onramp.read_text(encoding="utf-8")
            onramp.write_text(
                text.replace("- `--tlog-url <URL>`: Tlog.\n", "").replace(
                    "#### `pqvcs-sign git-signer [OPTIONS]`\n\n- `--verify`: Verify.\n", ""
                ),
                encoding="utf-8",
            )
            # Remove a documented Action input, output, and inject stale --release claim.
            sign_readme = tmp_root / "actions" / "sign" / "README.md"
            sign_readme.write_text(
                sign_readme.read_text(encoding="utf-8")
                .replace("| `profile` | `default` | Profile |\n", "")
                .replace("| `attestations` | Attestations |\n", "")
                + "\nUses `cargo build --release --locked`.\n",
                encoding="utf-8",
            )
            prov_readme = tmp_root / "actions" / "verify-provenance" / "README.md"
            prov_readme.write_text(prov_readme.read_text(encoding="utf-8").replace("| `profile` | `default` | Profile |\n", ""), encoding="utf-8")

            errors = self.mod.check_onramp_and_actions_parity(root=tmp_root)
            for needle in ("--tlog-url", "git-signer", "input `profile`", "output `attestations`", "cargo build --release --locked", "actions/verify-provenance"):
                self.assertTrue(any(needle in e for e in errors), (needle, errors))

    def test_agent_checkpoint_and_mcp_parity_catches_omissions(self) -> None:
        from scripts import cli_docs_parity as parity

        cp_subs = {
            name: parity.CommandFlagsSpec(name, False, {}, {})
            for name in ("list", "show", "diff")
        }
        commands = {
            "agent": parity.CommandFlagsSpec(
                "agent",
                False,
                {},
                {"checkpoint": parity.CommandFlagsSpec("checkpoint", False, {}, cp_subs)},
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            m2 = tmp_root / "docs" / "m2" / "README.md"
            aw = tmp_root / "docs" / "guides" / "agent-workflows.md"
            ts = tmp_root / "sidecars" / "ord-mcp" / "src" / "toolsets.rs"
            for p in (m2, aw, ts):
                p.parent.mkdir(parents=True, exist_ok=True)

            good_m2 = (
                "`ord agent checkpoint list`, `ord agent checkpoint show`, "
                "`ord agent checkpoint diff`\n"
            )
            good_aw = (
                "`ord agent checkpoint list`, `ord agent checkpoint show`, "
                "`ord agent checkpoint diff`\n"
                "`ord_agent_checkpoint_list`, `ord_agent_checkpoint_show`, "
                "`ord_agent_checkpoint_diff`\n"
            )
            ts.write_text(
                'pub const AGENT_TOOLS: &[&str] = &[\n'
                '    "ord_agent_checkpoint_list",\n'
                '    "ord_agent_checkpoint_show",\n'
                '    "ord_agent_checkpoint_diff",\n'
                '];\n',
                encoding="utf-8",
            )
            m2.write_text(good_m2, encoding="utf-8")
            aw.write_text(good_aw, encoding="utf-8")

            self.assertEqual(
                self.mod.check_agent_checkpoint_and_mcp_parity(root=tmp_root, commands=commands),
                [],
            )

            m2.write_text(good_m2.replace("`ord agent checkpoint show`", ""), encoding="utf-8")
            aw.write_text(
                good_aw.replace("`ord agent checkpoint diff`", "")
                .replace("`ord_agent_checkpoint_show`", "")
                .replace("`ord_agent_checkpoint_diff`", ""),
                encoding="utf-8",
            )
            errors = self.mod.check_agent_checkpoint_and_mcp_parity(root=tmp_root, commands=commands)
            self.assertTrue(any("ord agent checkpoint show" in e and "docs/m2/README.md" in e for e in errors), errors)
            self.assertTrue(any("ord agent checkpoint diff" in e and "docs/guides/agent-workflows.md" in e for e in errors), errors)
            self.assertTrue(any("ord_agent_checkpoint_show" in e for e in errors), errors)
            self.assertTrue(any("ord_agent_checkpoint_diff" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
