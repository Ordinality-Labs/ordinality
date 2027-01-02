"""Unit tests for top-level docs/README.md and README.md drift checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import check_cli_docs_coverage as coverage
from scripts import cli_docs_drift as drift
from scripts import cli_docs_parity as parity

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
        self.assertGreater(len(result.visible_surface), 0)
        self.assertGreater(len(result.cli_commands), 0)
        self.assertEqual(
            set(result.visible_surface) | result.hidden_commands,
            set(result.cli_commands),
        )
        self.assertEqual(
            len(result.visible_surface),
            len(result.cli_commands) - len(result.hidden_commands),
        )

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

    def test_fails_when_docs_index_has_stale_command_count(self) -> None:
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
                    "- [Ref](docs/reference/cli-commands.md)\n"
                    "- [Guide](docs/m2/README.md)\n"
                ),
            )
            docs_index = root / "docs" / "index.md"
            docs_index.write_text(
                "# Docs\n\n"
                "- [CLI command reference](reference/cli-commands.md) — "
                "complete index of all 52\n  visible `ord` commands.\n",
                encoding="utf-8",
            )
            result = coverage.check_coverage_details(
                main_rs=cli_rs,
                guides=(guide,),
                readme=readme,
                root=root,
                action_readmes=(),
                command_reference=cmd_ref,
                docs_readme=docs_readme,
                docs_index=docs_index,
                changed_files=["docs/index.md"],
            )
            self.assertTrue(
                any("docs/index.md states 52 visible `ord` commands" in e for e in result.errors),
                f"expected stale docs/index.md count error, got: {result.errors}",
            )
            scope = drift.plan_cli_docs_scope(["docs/index.md"])
            self.assertTrue(scope.load_ord_top_level)
            self.assertTrue(scope.check_docs_readme)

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

    def test_readme_command_overview_table_exact_parity_passes(self) -> None:
        readme = (
            "## Command overview\n\n"
            "The `ord` CLI ships 3 visible commands:\n\n"
            "| Workflow group | Key commands |\n"
            "| --- | --- |\n"
            "| **Workflow** | `ord status`, `ord tag`, `ord apply` |\n"
        )
        errors = drift.check_readme_command_count_and_visibility(
            readme,
            visible_commands={"status", "tag", "apply"},
            hidden_commands={"secret"},
        )
        self.assertEqual(errors, [])

    def test_fails_when_readme_command_overview_table_misses_visible_command(self) -> None:
        readme = (
            "## Command overview\n\n"
            "The `ord` CLI ships 3 visible commands:\n\n"
            "| Workflow group | Key commands |\n"
            "| --- | --- |\n"
            "| **Workflow** | `ord status`, `ord tag` |\n"
        )
        errors = drift.check_readme_command_count_and_visibility(
            readme,
            visible_commands={"status", "tag", "apply"},
            hidden_commands=set(),
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("missing visible command `ord apply`", errors[0])

    def test_fails_when_readme_command_overview_table_lists_hidden_or_unknown_command(self) -> None:
        readme = (
            "## Command overview\n\n"
            "The `ord` CLI ships 2 visible commands:\n\n"
            "| Workflow group | Key commands |\n"
            "| --- | --- |\n"
            "| **Workflow** | `ord status`, `ord hosted`, `ord secret`, `ord bogus` |\n"
        )
        errors = drift.check_readme_command_count_and_visibility(
            readme,
            visible_commands={"status", "hosted"},
            hidden_commands={"secret"},
        )
        self.assertEqual(len(errors), 2)
        self.assertTrue(
            any("must not list hidden preview command `ord secret`" in e for e in errors),
            errors,
        )
        self.assertTrue(
            any("lists removed or unknown command `ord bogus`" in e for e in errors),
            errors,
        )


def _make_cmd_spec(name: str, subs: tuple[str, ...] = ()) -> parity.CommandFlagsSpec:
    return parity.CommandFlagsSpec(
        name=name,
        hidden=False,
        flags={},
        subcommands={
            s: parity.CommandFlagsSpec(name=s, hidden=False, flags={}, subcommands={})
            for s in subs
        },
    )


class GuideDetailParityTests(unittest.TestCase):
    def test_repo_passes_guide_detail_parity(self) -> None:
        _, commands = parity.load_clap_cli_schema(
            (coverage.CLI_MAIN,), coverage.discover_cli_command_dirs(ROOT)
        )
        errors = parity.check_guide_detail_parity(ROOT, commands=commands)
        self.assertEqual(errors, [], f"unexpected parity errors: {errors}")

    def test_json_exclusions_parity_passes_and_catches_drift(self) -> None:
        metadata_rs_body = """
pub(super) fn supports_json(command: &Command) -> bool {
    match command {
        Command::Split(_) | Command::Abandon(_) => false,
        Command::Git(GitCommand::Lfs(_)) => false,
        Command::Stash(args) => matches!(
            args.subcommand,
            None | Some(StashCommand::List(_) | StashCommand::Show(_))
        ),
        Command::Hosted(cmd) => match &**cmd {
            HostedCommand::Status(_) => true,
            #[cfg(feature = "hosted-client")]
            HostedCommand::Login(_) => true,
            HostedCommand::Enroll(_) => false,
        },
        Command::Tag(_) => true,
        Command::Key(cmd) => matches!(cmd, KeyCommand::List(_)),
        _ => true,
    }
}
"""
        commands = {
            "git": _make_cmd_spec("git", ("colocate", "lfs", "setup-signing")),
            "stash": _make_cmd_spec("stash", ("push", "list", "show")),
            "key": _make_cmd_spec("key", ("list", "export", "rotate")),
        }
        good_m2 = """
### `ordinality.cli.v1` envelope commands

The only commands excluded from `--json` support are:

- `ord split` and `ord abandon`;
- `ord git lfs` (`ord git <colocate|setup-signing>` support `--json`);
- `ord stash push` (`ord stash [list]` and `ord stash show` support `--json`);
- `ord hosted enroll` (`ord hosted status`, plus `login` when built with `hosted-client`, support `--json`);
- `ord key <export|rotate>` (`ord key list` supports `--json`).
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / "metadata.rs"
            m2 = root / "README.md"
            meta.write_text(metadata_rs_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")

            self.assertEqual(
                parity.check_json_exclusions_parity(meta, m2, commands=commands),
                [],
            )

            # Wrongly excluding a command that supports --json (ord describe / ord tag set)
            m2.write_text(
                good_m2.replace(
                    "- `ord split` and `ord abandon`;",
                    "- `ord describe`, `ord split`, and `ord abandon`;\n- `ord tag set`;",
                ),
                encoding="utf-8",
            )
            errs = parity.check_json_exclusions_parity(meta, m2, commands=commands)
            self.assertTrue(any("wrongly excludes `ord describe`" in e for e in errs), errs)
            self.assertTrue(any("wrongly excludes `ord tag set`" in e for e in errs), errs)

            # Missing an excluded subcommand (ord key rotate) and omitting a supported one (setup-signing, login, show)
            m2.write_text(
                good_m2.replace("`ord key <export|rotate>`", "`ord key export`")
                .replace("`ord git <colocate|setup-signing>`", "`ord git colocate`")
                .replace("and `ord stash show` ", "")
                .replace("plus `login` ", ""),
                encoding="utf-8",
            )
            errs = parity.check_json_exclusions_parity(meta, m2, commands=commands)
            self.assertTrue(any("missing `ord key rotate`" in e for e in errs), errs)
            self.assertTrue(any("`ord git` omits `setup-signing`" in e for e in errs), errs)
            self.assertTrue(any("`ord stash` omits `show`" in e for e in errs), errs)
            self.assertTrue(any("`ord hosted` omits `login`" in e for e in errs), errs)

    def test_config_and_pref_keys_parity_passes_and_catches_drift(self) -> None:
        config_rs_body = """
const ALL_STORAGE_KEYS: [ConfigKey; 3] = [
    ConfigKey::Format,
    ConfigKey::Mergetool,
    ConfigKey::HookTimeoutSeconds,
];
impl ConfigKey {
    fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Mergetool => "mergetool",
            Self::HookTimeoutSeconds => "hook_timeout_seconds",
        }
    }
    fn is_mutable(self) -> bool {
        matches!(self, Self::Mergetool | Self::HookTimeoutSeconds)
    }
}
"""
        prefs_rs_body = """
impl AgentProfileField {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Ttl => "ttl",
        }
    }
}
impl PrefKey {
    pub const KNOWN_KEYS: &'static [(&'static str, &'static str)] = &[
        ("core.editor", "editor"),
        ("ui.color", "color"),
    ];
}
"""
        good_m2 = """
### `ord config <list | get <key> | set <key> <value> | unset <key> | path>`

`.ord/config` defines 3 repository storage keys (1 immutable and 2 mutable):
- Immutable: `format`.
- Mutable: `mergetool`, `hook_timeout_seconds`.

Preferences: `core.editor`, `ui.color`, `agent.profile.<name>.<name|ttl>`, `alias.<name>`, `revset-alias.<name>`.
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.rs"
            prefs = root / "prefs.rs"
            m2 = root / "README.md"
            cfg.write_text(config_rs_body, encoding="utf-8")
            prefs.write_text(prefs_rs_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")

            self.assertEqual(parity.check_config_and_pref_keys_parity(cfg, prefs, m2), [])

            # Stale count, missing storage key, missing pref key, missing profile field
            bad_m2 = (
                good_m2.replace("3 repository storage keys", "2 repository storage keys")
                .replace("2 mutable", "1 mutable")
                .replace(", `hook_timeout_seconds`", "")
                .replace("`ui.color`, ", "")
                .replace("<name|ttl>", "<name>")
            )
            m2.write_text(bad_m2, encoding="utf-8")
            errs = parity.check_config_and_pref_keys_parity(cfg, prefs, m2)
            self.assertTrue(any("states 2 `.ord/config` keys" in e for e in errs), errs)
            self.assertTrue(any("states 1 mutable keys" in e for e in errs), errs)
            self.assertTrue(any("missing `.ord/config` storage key `hook_timeout_seconds`" in e for e in errs), errs)
            self.assertTrue(any("missing preference key `ui.color`" in e for e in errs), errs)
            self.assertTrue(any("omits field `ttl`" in e for e in errs), errs)

    def test_revsets_help_paths_passes_and_catches_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "crates" / "pqvcs-cli-engine" / "src" / "revset.rs"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("// revset\n", encoding="utf-8")

            help_rs = root / "crates" / "pqvcs-cli" / "src" / "cli" / "help.rs"
            help_rs.parent.mkdir(parents=True, exist_ok=True)
            help_rs.write_text(
                'pub(super) const REVSETS_HELP: &str = "\\\n'
                "EXAMPLES\n"
                "  ord log -r 'after(7d) & files(crates/pqvcs-cli-engine/src/revset.rs)'\n"
                '";\n',
                encoding="utf-8",
            )
            self.assertEqual(parity.check_revsets_help_paths(help_rs, root), [])

            help_rs.write_text(
                'pub(super) const REVSETS_HELP: &str = "\\\n'
                "EXAMPLES\n"
                "  ord log -r 'after(7d) & files(crates/pqvcs-cli/src/revset.rs)'\n"
                '";\n',
                encoding="utf-8",
            )
            errs = parity.check_revsets_help_paths(help_rs, root)
            self.assertEqual(len(errs), 1)
            self.assertIn("crates/pqvcs-cli/src/revset.rs", errs[0])

    def test_reverse_primary_flag_parity_for_doctor_merge_and_agent(self) -> None:
        doctor_spec = parity.CommandFlagsSpec(
            name="doctor",
            hidden=False,
            flags={"--strict": False, "--fix": False, "--dry-run": False, "--yes": False},
            subcommands={},
            primary_longs=("--strict", "--fix", "--dry-run", "--yes"),
        )
        merge_spec = parity.CommandFlagsSpec(
            name="merge",
            hidden=False,
            flags={
                "--from-rehearsal": True,
                "--wave": True,
                "--strict-all-candidates": False,
                "--dry-run": False,
            },
            subcommands={},
            primary_longs=("--from-rehearsal", "--wave", "--strict-all-candidates", "--dry-run"),
        )
        agent_spec = parity.CommandFlagsSpec(
            name="agent",
            hidden=False,
            flags={
                "--ttl": True,
                "--timeout": True,
                "--on-scope-violation": True,
                "--allow-expired-exit": False,
            },
            subcommands={},
            primary_longs=("--ttl", "--timeout", "--on-scope-violation", "--allow-expired-exit"),
        )
        commands = {"doctor": doctor_spec, "merge": merge_spec, "agent": agent_spec}
        good_guide = (
            "### `ord doctor [--strict] [--fix [--dry-run] [--yes]]`\n\n"
            "Flags: `--strict`, `--fix`, `--dry-run`, `--yes`.\n\n"
            "### `ord merge <rev>... | --from-rehearsal <PATH> --wave <N> [--strict-all-candidates] [--dry-run]`\n\n"
            "Flags: `--from-rehearsal`, `--wave`, `--strict-all-candidates`, `--dry-run`.\n\n"
            "### `ord agent [--ttl <d>] [--timeout <d>] [--on-scope-violation <m>] [--allow-expired-exit] -- <cmd>...`\n\n"
            "Flags: `--ttl`, `--timeout`, `--on-scope-violation`, `--allow-expired-exit`.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            guide = root / "guide.md"
            guide.write_text(good_guide, encoding="utf-8")

            errs = parity.check_guide_subcommands_and_flags(
                (guide,), root, {}, commands, {"doctor": [], "merge": [], "agent": []}
            )
            self.assertEqual(errs, [], errs)

            for omitted in ("--fix", "--from-rehearsal", "--strict-all-candidates", "--allow-expired-exit"):
                guide.write_text(good_guide.replace(omitted, ""), encoding="utf-8")
                missing_errs = parity.check_guide_subcommands_and_flags(
                    (guide,), root, {}, commands, {"doctor": [], "merge": [], "agent": []}
                )
                self.assertTrue(
                    any(f"Primary flag `{omitted}`" in e for e in missing_errs),
                    f"expected missing flag error for {omitted}, got: {missing_errs}",
                )

    def test_agent_exit_status_subcommands_catches_omitted_subcommand(self) -> None:
        all_subs = {
            "list", "show", "diff", "policy", "close",
            "watch", "review", "checkpoint", "rollback",
        }
        good_m2 = (
            "### Exit statuses\n\n"
            "Before the child launches, and for "
            "`ord agent <list|show|diff|policy|close|watch|review|checkpoint|rollback>`, "
            "`ord agent` uses the standard `0`/`1`/`2` rules.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            m2 = Path(tmp) / "README.md"
            m2.write_text(good_m2, encoding="utf-8")
            self.assertEqual(drift.check_agent_exit_status_subcommands(m2, all_subs), [])

            m2.write_text(good_m2.replace("|rollback", ""), encoding="utf-8")
            errs = drift.check_agent_exit_status_subcommands(m2, all_subs)
            self.assertEqual(len(errs), 1)
            self.assertIn("`rollback`", errs[0])

    def test_agent_scope_violation_modes_catches_omitted_mode(self) -> None:
        args_rs_body = (
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]\n"
            "pub enum OnScopeViolation {\n"
            "    Revert,\n"
            "    Keep,\n"
            "    Prompt,\n"
            "}\n"
        )
        good_guide = (
            "### Shipped `ord agent` flags\n\n"
            "- `--on-scope-violation <mode>`: action when the run ends with out-of-scope\n"
            "  edits (`revert`, `keep`, or `prompt`; defaults to `revert`).\n"
            "- `--scope <glob>`: allowed glob.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args_rs = root / "args.rs"
            guide = root / "agent-workflows.md"
            args_rs.write_text(args_rs_body, encoding="utf-8")
            guide.write_text(good_guide, encoding="utf-8")

            self.assertEqual(drift.check_agent_scope_violation_modes(args_rs, guide), [])

            guide.write_text(
                good_guide.replace("`revert`, `keep`, or `prompt`", "`revert` or `keep`"),
                encoding="utf-8",
            )
            errs = drift.check_agent_scope_violation_modes(args_rs, guide)
            self.assertEqual(len(errs), 1)
            self.assertIn("`prompt`", errs[0])

    def test_load_clap_cli_schema_lazy_fallback_resolves_non_clap_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            src_dir.mkdir()
            entry = src_dir / "cli.rs"
            entry.write_text(
                "enum Command { Run(RunArgs) }\n"
                "struct RunArgs { #[command(flatten)] pub shared: SharedFlags }\n",
                encoding="utf-8",
            )
            # Plain struct without clap/Args/Parser/Subcommand/#[derive markers:
            (src_dir / "helper.rs").write_text(
                "pub struct SharedFlags {\n    #[arg(long)]\n    pub dry_run: bool,\n}\n",
                encoding="utf-8",
            )
            # Plain enum without any clap attributes referenced by subcommand:
            (src_dir / "plain_sub.rs").write_text(
                "pub enum PlainSub { Alpha, Beta }\n",
                encoding="utf-8",
            )
            (src_dir / "sub_entry.rs").write_text(
                "enum Command { #[command(subcommand)] Group(PlainSub) }\n",
                encoding="utf-8",
            )
            _, cmds = parity.load_clap_cli_schema((entry,), (src_dir,))
            self.assertIn("--dry-run", cmds["run"].flags)
            _, sub_cmds = parity.load_clap_cli_schema((src_dir / "sub_entry.rs",), (src_dir,))
            self.assertEqual(set(sub_cmds["group"].subcommands), {"alpha", "beta"})

    def test_plan_cli_docs_scope_and_changed_files_drift_detection(self) -> None:
        readme_scope = drift.plan_cli_docs_scope(["README.md"])
        self.assertTrue(readme_scope.load_ord_top_level)
        self.assertFalse(readme_scope.load_ord_full)
        self.assertTrue(readme_scope.check_readme)
        self.assertFalse(readme_scope.check_pqvcs_sign)
        self.assertFalse(readme_scope.check_guides)

        docs_scope = drift.plan_cli_docs_scope(["docs/README.md"])
        self.assertTrue(docs_scope.load_ord_top_level)
        self.assertFalse(docs_scope.load_ord_full)
        self.assertTrue(docs_scope.check_docs_readme)
        self.assertFalse(docs_scope.check_readme)

        sign_scope = drift.plan_cli_docs_scope(["docs/onramp/README.md"])
        self.assertFalse(sign_scope.load_ord_top_level)
        self.assertFalse(sign_scope.load_ord_full)
        self.assertTrue(sign_scope.check_pqvcs_sign)

        full_scope = drift.plan_cli_docs_scope(["scripts/cli_docs_parity.py"])
        self.assertTrue(full_scope.load_ord_full and full_scope.check_pqvcs_sign and full_scope.check_actions)

        fail_open = drift.plan_cli_docs_scope(["CONTRIBUTING.md"])
        self.assertTrue(fail_open.load_ord_full and fail_open.check_pqvcs_sign)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            cli_rs, guide, cmd_ref, docs_readme, readme = _write_minimal_fixture(
                tmp_root,
                docs_readme_text="Ships 99 visible `ord` commands.\n",
                readme_text=(
                    "# Ord\n\n## Command overview\n\nThe `ord` CLI ships 99 commands.\n\n"
                    "- [Guide](docs/m2/README.md)\n- [CLI](docs/reference/cli-commands.md)\n"
                ),
            )
            r1 = coverage.check_coverage_details(
                main_rs=cli_rs, guides=(guide,), readme=readme, root=tmp_root,
                command_reference=cmd_ref, docs_readme=docs_readme, changed_files=("README.md",),
            )
            self.assertTrue(any("99 commands" in e for e in r1.errors), r1.errors)
            self.assertFalse(any("docs/README.md" in e for e in r1.errors), r1.errors)

            r2 = coverage.check_coverage_details(
                main_rs=cli_rs, guides=(guide,), readme=readme, root=tmp_root,
                command_reference=cmd_ref, docs_readme=docs_readme, changed_files=("docs/README.md",),
            )
            self.assertTrue(any("docs/README.md states 99" in e for e in r2.errors), r2.errors)
            self.assertFalse(any("README.md `## Command overview`" in e for e in r2.errors), r2.errors)
            self.assertEqual(coverage.main(["--changed-files", "README.md"]), 0)
            self.assertEqual(coverage.main(["--changed-files", "docs/README.md"]), 0)

    def test_reverse_primary_flags_covers_rebase_next_prev_and_edit(self) -> None:
        for cmd in ("rebase", "next", "prev", "edit"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)

        _, commands = parity.load_clap_cli_schema(
            (ROOT / "crates" / "pqvcs-cli" / "src" / "cli.rs",),
            coverage._resolve_command_source_dirs(ROOT / "crates" / "pqvcs-cli" / "src" / "commands"),
        )
        for cmd, sample_flag in (
            ("rebase", "--interactive"),
            ("rebase", "--insert-after"),
            ("next", "--edit"),
            ("prev", "--edit"),
            ("edit", "--carry"),
        ):
            with self.subTest(cmd=cmd, sample_flag=sample_flag):
                self.assertIn(sample_flag, commands[cmd].primary_longs)
                errs = drift.check_reverse_primary_flags(
                    {cmd: [f"### `ord {cmd}`\n\nNo flags documented here.\n"]},
                    commands,
                    checked_commands=(cmd,),
                )
                self.assertTrue(
                    any(sample_flag in e for e in errs),
                    f"Expected missing `{sample_flag}` error for `ord {cmd}`, got: {errs}",
                )

    def test_reverse_primary_flags_covers_restore_squash_and_split(self) -> None:
        for cmd in ("restore", "squash", "split"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)
        _, commands = parity.load_clap_cli_schema(
            (ROOT / "crates/pqvcs-cli/src/cli.rs",),
            coverage._resolve_command_source_dirs(ROOT / "crates/pqvcs-cli/src/commands"),
        )
        for cmd, sample_flag in (
            ("restore", "--patch"), ("restore", "--hunk"), ("restore", "--expected-tree"), ("restore", "--dry-run"),
            ("squash", "--patch"), ("squash", "--hunk"), ("squash", "--expected-tree"),
            ("split", "--patch"), ("split", "--hunk"), ("split", "--expected-tree"),
        ):
            with self.subTest(cmd=cmd, sample_flag=sample_flag):
                self.assertIn(sample_flag, commands[cmd].primary_longs)
                errs = drift.check_reverse_primary_flags({cmd: [f"### `ord {cmd}`\n\nNo flags.\n"]}, commands, checked_commands=(cmd,))
                self.assertTrue(any(sample_flag in e for e in errs), f"Expected missing `{sample_flag}` for `ord {cmd}`: {errs}")

    def test_reverse_primary_flags_covers_op_undo_blame_and_resolve(self) -> None:
        for cmd in ("op log", "op restore", "undo", "blame", "file annotate", "resolve"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)
        _, commands = parity.load_clap_cli_schema(
            (ROOT / "crates/pqvcs-cli/src/cli.rs",),
            coverage._resolve_command_source_dirs(ROOT / "crates/pqvcs-cli/src/commands"),
        )
        for cmd, top, sample_flag in (
            ("op log", "op", "--op-type"), ("op log", "op", "--format"), ("op restore", "op", "--interactive"),
            ("op restore", "op", "--yes"), ("undo", "undo", "--interactive"), ("blame", "blame", "--syntax"),
            ("file annotate", "file", "--find-renames"), ("resolve", "resolve", "--hunk"),
        ):
            with self.subTest(cmd=cmd, sample_flag=sample_flag):
                errs = drift.check_reverse_primary_flags({top: [f"### `ord {top}`\n\n- `ord {cmd}`: no flags.\n"]}, commands, checked_commands=(cmd,))
                self.assertTrue(any(sample_flag in e for e in errs), f"Expected missing `{sample_flag}` for `ord {cmd}`: {errs}")

    def test_ord_tui_cli_flags_coverage_and_scope_planning(self) -> None:
        tui_cli, tui_readme = ROOT / "sidecars/ord-tui/src/cli.rs", ROOT / "sidecars/ord-tui/README.md"
        flags = drift.extract_ord_tui_cli_flags(tui_cli)
        for expected in ("--repo", "--ord-bin", "--lock-timeout", "--proof", "--config", "--no-mouse", "--version", "--json"):
            self.assertIn(expected, flags)
        self.assertEqual(drift.check_ord_tui_cli_flags(tui_cli, tui_readme), [])
        for changed in (
            "sidecars/ord-tui/src/cli.rs", "sidecars/ord-tui/src/keymap.rs",
            "sidecars/ord-tui/src/keymap_meta.rs", "sidecars/ord-tui/README.md",
        ):
            scope = drift.plan_cli_docs_scope([changed])
            self.assertTrue(scope.check_ord_tui, changed)
            self.assertFalse(scope.load_ord_full, changed)
            self.assertFalse(scope.check_guides, changed)
            self.assertEqual(coverage.main(["--changed-files", changed]), 0)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            tmp_cli, tmp_readme = tmp_root / "sidecars/ord-tui/src/cli.rs", tmp_root / "sidecars/ord-tui/README.md"
            tmp_cli.parent.mkdir(parents=True, exist_ok=True)
            tmp_cli.write_text(tui_cli.read_text(encoding="utf-8"), encoding="utf-8")
            tmp_readme.write_text(tui_readme.read_text(encoding="utf-8").replace("--config", ""), encoding="utf-8")
            errs = drift.check_ord_tui_cli_flags(tmp_cli, tmp_readme)
            self.assertTrue(any("`--config`" in e for e in errs), f"Expected missing `--config`: {errs}")
            scoped = coverage.check_coverage_details(root=tmp_root, changed_files=["sidecars/ord-tui/README.md"])
            self.assertTrue(any("`--config`" in e for e in scoped.errors), f"Expected scoped `--config`: {scoped.errors}")

    def test_plan_cli_docs_scope_routes_editor_and_helm_readmes(self) -> None:
        expected_new_docs = (
            "deploy/helm/ordinality-appliance/README.md",
            "editors/vscode/README.md",
            "editors/neovim/README.md",
        )
        coverage_rel_paths = {
            p.relative_to(ROOT).as_posix() for p in coverage.EXTRA_CLI_DOCS
        }
        self.assertEqual(coverage_rel_paths, set(drift._EXTRA_CLI_DOC_REL_PATHS))
        for rel in expected_new_docs:
            with self.subTest(path=rel):
                self.assertIn(rel, coverage_rel_paths)
                self.assertIn(rel, drift._EXTRA_CLI_DOC_REL_PATHS)
                scope = drift.plan_cli_docs_scope([rel])
                self.assertTrue(scope.load_ord_full)
                self.assertTrue(scope.load_ord_top_level)
                self.assertEqual(scope.check_extra_docs, (rel,))
                self.assertFalse(scope.check_guides)
                self.assertFalse(scope.check_readme)
                self.assertFalse(scope.check_pqvcs_sign)


if __name__ == "__main__":
    unittest.main()
