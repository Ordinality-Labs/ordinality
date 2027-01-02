"""Unit tests for M2/M3/agent guide detail drift checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts import cli_docs_drift as drift
from scripts import cli_docs_parity as parity


def _make_cmd_spec(name: str) -> parity.CommandFlagsSpec:
    return parity.CommandFlagsSpec(name, False, {}, {})


class CliDocsGuideChecksTests(unittest.TestCase):
    def test_reverse_primary_flag_parity_for_next_prev_and_push(self) -> None:
        self.assertIn("next", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("prev", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("push", drift.REVERSE_FLAG_PARITY_COMMANDS)
        step_flags = {"--conflict": False, "--edit": False, "--carry": False}
        push_flags = {"--stack": False, "--tags": False, "--delete": True, "-d": True}
        commands = {
            "next": parity.CommandFlagsSpec("next", False, step_flags, {}, primary_longs=("--conflict", "--edit", "--carry")),
            "prev": parity.CommandFlagsSpec("prev", False, step_flags, {}, primary_longs=("--conflict", "--edit", "--carry")),
            "push": parity.CommandFlagsSpec("push", False, push_flags, {}, primary_longs=("--stack", "--tags", "--delete"), primary_shorts=("-d",)),
        }
        good_guide = (
            "### `ord next [--conflict] [--edit] [--carry]`\n\nFlags: `--conflict`, `--edit`, `--carry`.\n\n"
            "### `ord prev [--conflict] [--edit] [--carry]`\n\nFlags: `--conflict`, `--edit`, `--carry`.\n\n"
            "### `ord push [--stack | --tags | -d | --delete <ref>]`\n\nFlags: `--stack`, `--tags`, `-d`, `--delete`.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            guide = root / "guide.md"
            guide.write_text(good_guide, encoding="utf-8")
            self.assertEqual(
                parity.check_guide_subcommands_and_flags((guide,), root, {}, commands, {"next": [], "prev": [], "push": []}),
                [],
            )
            for omitted in ("--edit", "--tags", "--delete"):
                guide.write_text(good_guide.replace(omitted, ""), encoding="utf-8")
                errs = parity.check_guide_subcommands_and_flags((guide,), root, {}, commands, {"next": [], "prev": [], "push": []})
                self.assertTrue(any(f"Primary flag `{omitted}`" in e for e in errs), errs)

    def test_m3_git_surface_and_push_flags_catches_omissions(self) -> None:
        push_spec = parity.CommandFlagsSpec(
            "push", False, {"--stack": False, "--tags": False, "--delete": True, "-d": True}, {},
            primary_longs=("--stack", "--tags", "--delete"), primary_shorts=("-d",),
        )
        git_spec = parity.CommandFlagsSpec(
            "git", False, {},
            {
                "sync": _make_cmd_spec("sync"),
                "push": push_spec,
                "sparse": _make_cmd_spec("sparse"),
            },
        )
        good_m3 = (
            "### `ord git <sync | push | sparse>`\n\n"
            "- `ord git sync`: sync.\n"
            "- `ord git push [--stack | --tags | -d | --delete <ref>]`: push.\n"
            "- `ord git sparse <init | set>`: sparse.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            m3 = Path(tmp) / "README.md"
            m3.write_text(good_m3, encoding="utf-8")
            self.assertEqual(drift.check_m3_git_surface_and_push_flags(m3, {"git": git_spec}), [])

            bad_m3 = (
                good_m3.replace(" | sparse", "")
                .replace("- `ord git sparse <init | set>`: sparse.\n", "")
                .replace(" | --tags | -d | --delete <ref>", "")
            )
            m3.write_text(bad_m3, encoding="utf-8")
            errs = drift.check_m3_git_surface_and_push_flags(m3, {"git": git_spec})
            self.assertTrue(any("heading omits visible subcommand `sparse`" in e for e in errs), errs)
            self.assertTrue(any("section omits visible subcommand `sparse`" in e for e in errs), errs)
            self.assertTrue(any("omits primary flag `--tags`" in e for e in errs), errs)
            self.assertTrue(any("omits primary flag `--delete`" in e for e in errs), errs)
            self.assertTrue(any("omits short flag `-d`" in e for e in errs), errs)

    def test_agent_workflows_shipped_flags_catches_omissions(self) -> None:
        agent_spec = parity.CommandFlagsSpec(
            "agent", False, {"--isolated": False, "--workspace": True, "--base": True}, {},
            primary_longs=("--isolated", "--workspace", "--base"),
        )
        good_md = (
            "### Shipped `ord agent` flags\n\n"
            "- `--isolated`: isolated.\n"
            "- `--workspace <name>`: workspace.\n"
            "- `--base <rev>`: base.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "agent-workflows.md"
            md.write_text(good_md, encoding="utf-8")
            self.assertEqual(drift.check_agent_workflows_shipped_flags(md, {"agent": agent_spec}), [])

            md.write_text("### Shipped `ord agent` flags\n\n- `--isolated`: isolated.\n", encoding="utf-8")
            errs = drift.check_agent_workflows_shipped_flags(md, {"agent": agent_spec})
            self.assertTrue(any("`--workspace`" in e for e in errs), errs)
            self.assertTrue(any("`--base`" in e for e in errs), errs)

    def test_context_min_max_bytes_and_agent_base_and_lock_checks(self) -> None:
        context_rs_body = "const MIN_MAX_BYTES: usize = 512;\n"
        args_rs_body = (
            "pub struct AgentArgs {\n"
            "    /// Base revision for the isolated workspace (defaults to `@-`, or the initial root).\n"
            '    #[arg(long = "base", value_name = "REV", requires = "isolated")]\n'
            "    pub base: Option<String>,\n"
            "}\n"
        )
        write_rs_body = "fn run() { let _ = ctx.open_repo(LockMode::Write); }\n"
        good_m2 = (
            "Read-only commands take a shared read lock, do not snapshot, and record no operations. These are:\n\n"
            "- `ord agent list` and `ord agent show`;\n"
            "- `ord agent review --dry-run`.\n\n"
            "### `ord context [--max-bytes <bytes>]`\n\n"
            "- `--max-bytes <bytes>`: cap size (default `65536`, minimum `512`).\n\n"
            "### `ord agent [--base <rev>] -- <command>...`\n\n"
            "- `--base <rev>`: base revision (requires `--isolated`; defaults to `@-`, or the initial root).\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ctx_rs = root / "context.rs"
            args_rs = root / "args.rs"
            close_rs = root / "close.rs"
            review_rs = root / "review.rs"
            m2 = root / "README.md"
            ctx_rs.write_text(context_rs_body, encoding="utf-8")
            args_rs.write_text(args_rs_body, encoding="utf-8")
            close_rs.write_text(write_rs_body, encoding="utf-8")
            review_rs.write_text(write_rs_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")

            self.assertEqual(drift.check_context_min_max_bytes(ctx_rs, m2), [])
            self.assertEqual(drift.check_agent_base_default(args_rs, m2), [])
            self.assertEqual(drift.check_agent_readonly_lock_classification(m2, close_rs, review_rs), [])

            bad_m2 = (
                good_m2.replace("minimum `512`", "minimum `1024`")
                .replace("defaults to `@-`, or the initial root", "defaults to `@`")
                .replace("`ord agent show`;", "`ord agent show`, `ord agent close`, and `ord agent review`;")
            )
            m2.write_text(bad_m2, encoding="utf-8")
            self.assertTrue(any("minimum `1024`" in e for e in drift.check_context_min_max_bytes(ctx_rs, m2)))
            base_errs = drift.check_agent_base_default(args_rs, m2)
            self.assertTrue(any("default `@`" in e for e in base_errs), base_errs)
            self.assertTrue(any("initial-root" in e for e in base_errs), base_errs)
            lock_errs = drift.check_agent_readonly_lock_classification(m2, close_rs, review_rs)
            self.assertTrue(any("`ord agent close`" in e for e in lock_errs), lock_errs)
            self.assertTrue(any("`ord agent review`" in e for e in lock_errs), lock_errs)

    def test_sidecar_readme_links_and_release_archive_prefixes_parity(self) -> None:
        from scripts import check_cli_docs_coverage as cov
        from scripts import cli_docs_guide_checks as gc

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "sidecars/ord-tui",
                "sidecars/ord-mcp",
                "sidecars/sentry-telemetry",
                "docs",
                ".github/workflows",
            ):
                (root / rel).mkdir(parents=True)
            for sc in ("ord-tui", "ord-mcp", "sentry-telemetry"):
                (root / "sidecars" / sc / "README.md").write_text(f"# {sc}\n", encoding="utf-8")

            main_rs = root / "main.rs"
            main_rs.write_text("enum Command {\n    Init,\n}\n", encoding="utf-8")
            guide = root / "guide.md"
            guide.write_text("# Guide\n\n### `ord init`\n", encoding="utf-8")
            (root / ".github/workflows/release.yml").write_text(
                'tar -czf "dist/ord-${TAG}-${TARGET}.tar.gz" ord\n'
                'tar -czf "dist/pqvcs-sign-${TAG}-${TARGET}.tar.gz" pqvcs-sign\n'
                'tar -czf "dist/pqvcs-sign-offline-${TAG}-${TARGET}.tar.gz" pqvcs-sign\n'
                'tar -czf "dist/ord-tui-${TAG}-${TARGET}.tar.gz" ord-tui\n'
                'tar -czf "dist/ord-mcp-${TAG}-${TARGET}.tar.gz" ord-mcp\n',
                encoding="utf-8",
            )
            (root / ".github/workflows/preview-release.yml").write_text(
                'tar -czf "dist/ord-${TAG}-${TARGET}.tar.gz" ord\n'
                'tar -czf "dist/pqvcs-sign-${TAG}-${TARGET}.tar.gz" pqvcs-sign\n'
                'tar -czf "dist/ord-tui-${TAG}-${TARGET}.tar.gz" ord-tui\n'
                'tar -czf "dist/ord-mcp-${TAG}-${TARGET}.tar.gz" ord-mcp\n',
                encoding="utf-8",
            )
            self.assertEqual(
                gc.extract_shipped_release_archive_prefixes((root / ".github/workflows/release.yml").read_text(encoding="utf-8")),
                {"ord", "pqvcs-sign", "ord-tui", "ord-mcp"},
            )

            good_readme = (
                "# Readme\n\n"
                "Publishes `ord-<tag>-<target>`, `pqvcs-sign-<tag>-<target>`, "
                "`ord-tui-<tag>-<target>`, and `ord-mcp-<tag>-<target>`.\n\n"
                "## Command reference\n\nThe `ord` CLI ships 1 local commands.\n\n"
                "| Command | Description |\n| --- | --- |\n| `ord init` | Init. |\n\n"
                "- [Guide](guide.md)\n"
                "- [TUI](sidecars/ord-tui/README.md)\n"
                "- [MCP](sidecars/ord-mcp/README.md)\n"
                "- [Sentry](sidecars/sentry-telemetry/README.md)\n"
            )
            good_docs_readme = (
                "# Docs\n\n1 visible `ord` commands.\n\n"
                "- [TUI](../sidecars/ord-tui/README.md)\n"
                "- [MCP](../sidecars/ord-mcp/README.md)\n"
                "- [Sentry](../sidecars/sentry-telemetry/README.md)\n"
            )
            good_docs_index = (
                "# Index\n\n1 visible `ord` commands.\n\n"
                "- [TUI](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/ord-tui/README.md)\n"
                "- [MCP](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/ord-mcp/README.md)\n"
                "- [Sentry](https://github.com/Ordinality-Labs/ordinality/blob/main/sidecars/sentry-telemetry/README.md)\n"
            )
            readme = root / "README.md"
            docs_readme = root / "docs" / "README.md"
            docs_index = root / "docs" / "index.md"
            readme.write_text(good_readme, encoding="utf-8")
            docs_readme.write_text(good_docs_readme, encoding="utf-8")
            docs_index.write_text(good_docs_index, encoding="utf-8")

            res = cov.check_coverage_details(
                main_rs=main_rs, guides=(guide,), readme=readme, root=root,
                docs_readme=docs_readme, docs_index=docs_index, include_onramp_and_actions=False,
            )
            self.assertEqual(res.errors, [], res.errors)

            # Removing sidecars/ord-mcp/README.md from each doc and archive prefix from README must fail.
            readme.write_text(
                good_readme.replace("sidecars/ord-mcp/README.md", "sidecars/other/README.md").replace("ord-mcp-<tag>-<target>", ""),
                encoding="utf-8",
            )
            docs_readme.write_text(good_docs_readme.replace("sidecars/ord-mcp/README.md", "sidecars/other/README.md"), encoding="utf-8")
            docs_index.write_text(good_docs_index.replace("sidecars/ord-mcp/README.md", "sidecars/other/README.md"), encoding="utf-8")
            bad_res = cov.check_coverage_details(
                main_rs=main_rs, guides=(guide,), readme=readme, root=root,
                docs_readme=docs_readme, docs_index=docs_index, include_onramp_and_actions=False,
            )
            self.assertTrue(any("sidecars/ord-mcp/README.md" in e and "README.md" in e for e in bad_res.errors), bad_res.errors)
            self.assertTrue(any("sidecars/ord-mcp/README.md" in e and "docs/README.md" in e for e in bad_res.errors), bad_res.errors)
            self.assertTrue(any("sidecars/ord-mcp/README.md" in e and "docs/index.md" in e for e in bad_res.errors), bad_res.errors)
            self.assertTrue(any("ord-mcp-<tag>-<target>" in e for e in bad_res.errors), bad_res.errors)

    def test_reverse_primary_flag_parity_for_apply_verify_and_key_import(self) -> None:
        for cmd in ("apply", "verify", "key import"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)
        apply_spec = parity.CommandFlagsSpec(
            "apply", False, {"--include": True, "--exclude": True, "--directory": True}, {},
            primary_longs=("--include", "--exclude", "--directory"),
        )
        verify_spec = parity.CommandFlagsSpec(
            "verify", False, {"--trusted-only": False, "--fail-on-revoked": False}, {},
            primary_longs=("--trusted-only", "--fail-on-revoked"),
        )
        key_import_spec = parity.CommandFlagsSpec(
            "import", False, {"--check": False, "--prune": False}, {},
            primary_longs=("--check", "--prune"),
        )
        key_spec = parity.CommandFlagsSpec("key", False, {}, {"import": key_import_spec})
        commands = {"apply": apply_spec, "verify": verify_spec, "key": key_spec}
        sections = {
            "apply": ["### `ord apply`", "- `--include <glob>`", "- `--exclude <glob>`", "- `--directory <root>`"],
            "verify": ["### `ord verify`", "- `--trusted-only`", "- `--fail-on-revoked`"],
            "key": ["### `ord key`", "- `ord key import <MANIFEST> [--check] [--prune]`: import."],
        }
        self.assertEqual(
            drift.check_reverse_primary_flags(sections, commands, checked_commands=("apply", "verify", "key import")),
            [],
        )
        for cmd, key_name, flag in (
            ("apply", "apply", "--include"),
            ("apply", "apply", "--exclude"),
            ("apply", "apply", "--directory"),
            ("verify", "verify", "--fail-on-revoked"),
            ("key import", "key", "--check"),
            ("key import", "key", "--prune"),
        ):
            mutated = {k: list(v) for k, v in sections.items()}
            mutated[key_name] = [line.replace(flag, "") for line in mutated[key_name]]
            errs = drift.check_reverse_primary_flags(mutated, commands, checked_commands=(cmd,))
            self.assertTrue(any(f"Primary flag `{flag}` for `ord {cmd}`" in e for e in errs), errs)

    def test_agent_pref_keys_ord_mcp_and_editor_links_parity_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefs_rs = root / "prefs.rs"
            agent_rs = root / "agent.rs"
            mcp_main_rs = root / "main.rs"
            mcp_res_rs = root / "resources.rs"
            guide_md = root / "agent-workflows.md"
            index_md = root / "index.md"
            readme_md = root / "README.md"

            prefs_rs.write_text(
                'pub const KNOWN_KEYS: &[(&str, &str)] = &[\n'
                '    ("agent.default_name", "name"),\n'
                '    ("agent.default_ttl", "ttl"),\n'
                '];\n',
                encoding="utf-8",
            )
            agent_rs.write_text(
                'impl AgentProfileField {\n'
                '    pub fn as_str(self) -> &\'static str {\n'
                '        match self {\n'
                '            Self::Name => "name",\n'
                '            Self::Ttl => "ttl",\n'
                '        }\n'
                '    }\n'
                '}\n',
                encoding="utf-8",
            )
            mcp_main_rs.write_text(
                'struct Args {\n'
                '    #[arg(long = "read-only")]\n'
                '    read_only: bool,\n'
                '    #[arg(long = "local-only")]\n'
                '    local_only: bool,\n'
                '}\n',
                encoding="utf-8",
            )
            mcp_res_rs.write_text(
                'pub const TEMPLATE_CONTEXT: &str = "ord://workspace/{workspace}/context";\n'
                'pub const TEMPLATE_STATUS: &str = "ord://workspace/{workspace}/status";\n',
                encoding="utf-8",
            )
            good_guide = (
                "### Preference keys and resolution order\n\n"
                "- Base: `agent.default_name`, `agent.default_ttl`.\n"
                "- Profile: `agent.profile.<name>.name`, `agent.profile.<name>.ttl`.\n\n"
                "## 5. Connecting MCP clients (`ord-mcp` stdio sidecar)\n\n"
                "- `--read-only`, `--local-only`\n"
                "- `ord://workspace/{workspace}/context`, `ord://workspace/{workspace}/status`\n"
            )
            guide_md.write_text(good_guide, encoding="utf-8")
            index_md.write_text(
                "- [VS Code](https://github.com/Ordinality-Labs/ordinality/blob/main/editors/vscode/README.md)\n"
                "- [Neovim](https://github.com/Ordinality-Labs/ordinality/blob/main/editors/neovim/README.md)\n",
                encoding="utf-8",
            )
            readme_md.write_text(
                "- [VS Code](../editors/vscode/README.md)\n"
                "- [Neovim](../editors/neovim/README.md)\n",
                encoding="utf-8",
            )

            self.assertEqual(drift.check_agent_workflows_pref_keys(prefs_rs, agent_rs, guide_md), [])
            self.assertEqual(drift.check_ord_mcp_guide_parity(mcp_main_rs, mcp_res_rs, guide_md), [])
            self.assertEqual(drift.check_docs_editor_links_parity(index_md, readme_md), [])

            guide_md.write_text(good_guide.replace("`agent.default_ttl`", "").replace("`agent.profile.<name>.ttl`", ""), encoding="utf-8")
            pref_errs = drift.check_agent_workflows_pref_keys(prefs_rs, agent_rs, guide_md)
            self.assertTrue(any("agent.default_ttl" in e for e in pref_errs), pref_errs)
            self.assertTrue(any("agent.profile.<name>.ttl" in e for e in pref_errs), pref_errs)

            guide_md.write_text(good_guide.replace("--local-only", "").replace("ord://workspace/{workspace}/status", ""), encoding="utf-8")
            mcp_errs = drift.check_ord_mcp_guide_parity(mcp_main_rs, mcp_res_rs, guide_md)
            self.assertTrue(any("--local-only" in e for e in mcp_errs), mcp_errs)
            self.assertTrue(any("ord://workspace/{workspace}/status" in e for e in mcp_errs), mcp_errs)

            readme_md.write_text("- [VS Code](../editors/vscode/README.md)\n", encoding="utf-8")
            ed_errs = drift.check_docs_editor_links_parity(index_md, readme_md)
            self.assertTrue(any("../editors/neovim/README.md" in e for e in ed_errs), ed_errs)

    def test_reverse_primary_flag_parity_for_who_and_pr_subcommands(self) -> None:
        for cmd in ("who", "pr check", "pr create", "pr checkout"):
            self.assertIn(cmd, drift.REVERSE_FLAG_PARITY_COMMANDS)
        who_spec = parity.CommandFlagsSpec(
            "who", False, {"--revision": True, "--owners": False}, {},
            primary_longs=("--revision", "--owners"),
        )
        pr_check_spec = parity.CommandFlagsSpec(
            "check", False, {"--require-owners": False}, {},
            primary_longs=("--require-owners",),
        )
        pr_create_spec = parity.CommandFlagsSpec(
            "create", False,
            {
                "--reviewer": True, "--auto-reviewers": False, "--assignee": True,
                "--label": True, "--milestone": True, "--web": False,
            },
            {},
            primary_longs=("--reviewer", "--auto-reviewers", "--assignee", "--label", "--milestone", "--web"),
        )
        pr_checkout_spec = parity.CommandFlagsSpec(
            "checkout", False,
            {"--workspace": True, "--isolated": False, "--force": False, "--dry-run": False},
            {},
            primary_longs=("--workspace", "--isolated", "--force", "--dry-run"),
        )
        pr_spec = parity.CommandFlagsSpec(
            "pr", False, {},
            {"check": pr_check_spec, "create": pr_create_spec, "checkout": pr_checkout_spec},
        )
        commands = {"who": who_spec, "pr": pr_spec}
        sections = {
            "who": ["### `ord who`", "Supports `--revision` and `--owners`."],
            "pr": [
                "### `ord pr <check | create | checkout>`",
                "- `ord pr check [--require-owners]`: check.",
                "- `ord pr create [--reviewer <U>] [--auto-reviewers] [--assignee <U>] [--label <L>] [--milestone <M>] [--web]`: create.",
                "- `ord pr checkout <N> [--workspace <P> | --isolated] [--force] [--dry-run]`: checkout.",
            ],
        }
        self.assertEqual(
            drift.check_reverse_primary_flags(
                sections, commands, checked_commands=("who", "pr check", "pr create", "pr checkout"),
            ),
            [],
        )
        for cmd, key_name, line_idx, flag in (
            ("who", "who", 1, "--owners"),
            ("pr check", "pr", 1, "--require-owners"),
            ("pr create", "pr", 2, "--reviewer"),
            ("pr create", "pr", 2, "--auto-reviewers"),
            ("pr create", "pr", 2, "--assignee"),
            ("pr create", "pr", 2, "--label"),
            ("pr create", "pr", 2, "--milestone"),
            ("pr create", "pr", 2, "--web"),
            ("pr checkout", "pr", 3, "--workspace"),
            ("pr checkout", "pr", 3, "--isolated"),
            ("pr checkout", "pr", 3, "--force"),
        ):
            with self.subTest(cmd=cmd, flag=flag):
                mutated = {k: list(v) for k, v in sections.items()}
                mutated[key_name][line_idx] = mutated[key_name][line_idx].replace(flag, "")
                errs = drift.check_reverse_primary_flags(mutated, commands, checked_commands=(cmd,))
                self.assertTrue(any(f"Primary flag `{flag}` for `ord {cmd}`" in e for e in errs), errs)

    def test_plan_cli_docs_scope_triggers_guide_detail_for_ord_mcp_src(self) -> None:
        scope = drift.plan_cli_docs_scope(["sidecars/ord-mcp/src/main.rs"])
        self.assertTrue(scope.check_guide_detail)
        self.assertTrue(scope.load_ord_full)
        self.assertFalse(scope.check_pqvcs_sign)
        self.assertFalse(scope.check_actions)
        self.assertFalse(scope.check_readme)

    def test_reverse_primary_flag_parity_for_agent_promote(self) -> None:
        self.assertIn("agent promote", drift.REVERSE_FLAG_PARITY_COMMANDS)
        promote_spec = parity.CommandFlagsSpec(
            "promote",
            False,
            {
                "--save": False,
                "--message": True,
                "--discard": True,
                "--dry-run": False,
                "--keep-workspaces": False,
                "--force": False,
            },
            {},
            primary_longs=("--save", "--message", "--discard", "--dry-run", "--keep-workspaces", "--force"),
        )
        commands = {"agent": parity.CommandFlagsSpec("agent", False, {}, {"promote": promote_spec})}
        good_line = (
            "- `ord agent promote <Run_ID prefix> [--save] [-m | --message <text>] "
            "[--discard <Run_ID prefix>...] [--keep-workspaces] [-n | --dry-run] [-f | --force]`: promotes a run."
        )
        sections = {"agent": ["### `ord agent` subcommands", good_line]}
        self.assertEqual(
            drift.check_reverse_primary_flags(sections, commands, checked_commands=("agent promote",)),
            [],
        )
        for omitted in ("--save", "--message", "--discard", "--dry-run", "--keep-workspaces", "--force"):
            mutated = {"agent": ["### `ord agent` subcommands", good_line.replace(omitted, "")]}
            errs = drift.check_reverse_primary_flags(mutated, commands, checked_commands=("agent promote",))
            self.assertTrue(
                any(f"Primary flag `{omitted}` for `ord agent promote`" in e for e in errs),
                f"expected missing `{omitted}` error, got: {errs}",
            )

    def test_agent_promote_drift_merge_docs_catches_omissions(self) -> None:
        good_m2 = (
            "### `ord agent` subcommands\n\n"
            "- `ord agent promote <Run_ID prefix> [--save] [-f | --force]`: runs a deterministic "
            "3-way tree merge on drift, records `pqvcs/conflict/v1` conflict entries resolvable with "
            "`ord resolve`, refuses `--save` when conflicts remain, and bypasses merge with `--force`.\n"
        )
        good_workflows = (
            "### Comparing competing runs and promoting a winner\n\n"
            "When drifted, `ord agent promote` runs a 3-way tree merge, records conflict entries "
            "resolvable with `ord resolve`, refuses `--save` on unresolved conflicts, and overwrites "
            "drifted edits only when `--force` is passed.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            m2 = root / "README.md"
            wf = root / "agent-workflows.md"
            m2.write_text(good_m2, encoding="utf-8")
            wf.write_text(good_workflows, encoding="utf-8")
            self.assertEqual(drift.check_agent_promote_drift_merge_docs(m2, wf), [])

            for label, target, good_text in (
                ("docs/m2/README.md", m2, good_m2),
                ("docs/guides/agent-workflows.md", wf, good_workflows),
            ):
                for needle, expected in (
                    ("3-way tree merge", "3-way drift merge"),
                    ("`ord resolve`", "conflict resolution (`ord resolve`)"),
                    ("refuses `--save`", "`--save` conflict refusal"),
                    ("bypasses merge with `--force`", "`--force` merge bypass"),
                    ("overwrites drifted edits only when `--force` is passed", "`--force` merge bypass"),
                ):
                    if needle not in good_text:
                        continue
                    m2.write_text(good_m2, encoding="utf-8")
                    wf.write_text(good_workflows, encoding="utf-8")
                    target.write_text(good_text.replace(needle, ""), encoding="utf-8")
                    errs = drift.check_agent_promote_drift_merge_docs(m2, wf)
                    self.assertTrue(
                        any(label in e and expected in e for e in errs),
                        f"expected {label} error mentioning {expected}, got: {errs}",
                    )

    def test_m2_global_flags_and_op_subcommands_parity_catches_omissions(self) -> None:
        top_level_body = (
            'macro_rules! long_options_plain {\n'
            '    () => {\n'
            '        "\\nOptions:\n'
            '  -C <PATH>\n'
            '          Run in PATH\n\n'
            '      --json\n'
            '          JSON output\n\n'
            '      --non-interactive\n'
            '          Disable prompts\n\n'
            '  -q, --quiet\n'
            '          Quiet\n\n'
            '  -h, --help\n'
            '          Help\n\n'
            '  -V, --version\n'
            '          Version\n\n'
            'Additional help topics:\n'
            '  ord help revsets"\n'
            '    };\n'
            '}\n'
        )
        op_spec = parity.CommandFlagsSpec(
            "op", False, {},
            {
                "log": _make_cmd_spec("log"),
                "show": _make_cmd_spec("show"),
                "diff": _make_cmd_spec("diff"),
                "restore": _make_cmd_spec("restore"),
                "abandon": _make_cmd_spec("abandon"),
            },
        )
        good_m2 = (
            "### Global flags\n\n"
            "- `-C <path>`: dir.\n"
            "- `--json`: json.\n"
            "- `--non-interactive`: disable prompts.\n"
            "- `-q` / `--quiet`: quiet.\n\n"
            "### `ord op <log | show | diff | restore | abandon>`\n\n"
            "- `ord op log`: list.\n"
            "- `ord op show <op>`: show.\n"
            "- `ord op diff --from <op1>`: diff.\n"
            "- `ord op restore <op>`: restore.\n"
            "- `ord op abandon (<range> | --before <date> | --keep <count>)`: abandon.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            top_level_rs = root / "top_level.rs"
            m2 = root / "README.md"
            top_level_rs.write_text(top_level_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")

            self.assertEqual(drift.check_m2_global_flags_parity(top_level_rs, m2), [])
            self.assertEqual(drift.check_m2_op_subcommands_parity(m2, {"op": op_spec}), [])

            bad_m2 = (
                good_m2.replace("- `--non-interactive`: disable prompts.\n", "")
                .replace(" | abandon", "")
                .replace("- `ord op abandon (<range> | --before <date> | --keep <count>)`: abandon.\n", "")
            )
            m2.write_text(bad_m2, encoding="utf-8")
            flag_errs = drift.check_m2_global_flags_parity(top_level_rs, m2)
            self.assertTrue(any("--non-interactive" in e for e in flag_errs), flag_errs)
            op_errs = drift.check_m2_op_subcommands_parity(m2, {"op": op_spec})
            self.assertTrue(any("heading omits visible subcommand `abandon`" in e for e in op_errs), op_errs)
            self.assertTrue(any("section omits visible subcommand `ord op abandon`" in e for e in op_errs), op_errs)

    def test_reverse_primary_flag_parity_for_diff_and_log(self) -> None:
        self.assertIn("diff", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("log", drift.REVERSE_FLAG_PARITY_COMMANDS)
        diff_spec = parity.CommandFlagsSpec(
            "diff",
            False,
            {"--exit-code": False, "--check": False, "--side-by-side": False, "--name-only": False},
            {},
            primary_longs=("--exit-code", "--check", "--side-by-side", "--name-only"),
        )
        log_spec = parity.CommandFlagsSpec(
            "log",
            False,
            {"--format": True, "--shortlog": False, "--follow": False, "--no-patch": False},
            {},
            primary_longs=("--format", "--shortlog", "--follow", "--no-patch"),
        )
        commands = {"diff": diff_spec, "log": log_spec}
        sections = {
            "diff": ["### `ord diff`", "- `--exit-code`", "- `--check`", "- `--side-by-side`", "- `--name-only`"],
            "log": ["### `ord log`", "- `--format <text|dot|mermaid|html>`", "- `--shortlog`", "- `--follow`", "- `--no-patch`"],
        }
        self.assertEqual(
            drift.check_reverse_primary_flags(sections, commands, checked_commands=("diff", "log")),
            [],
        )
        for cmd, flag in (("diff", "--check"), ("diff", "--side-by-side"), ("log", "--shortlog"), ("log", "--follow")):
            mutated = {k: list(v) for k, v in sections.items()}
            mutated[cmd] = [line.replace(flag, "") for line in mutated[cmd]]
            errs = drift.check_reverse_primary_flags(mutated, commands, checked_commands=(cmd,))
            self.assertTrue(any(f"Primary flag `{flag}` for `ord {cmd}`" in e for e in errs), errs)

    def test_log_format_variants_and_diff_exit_codes_checks(self) -> None:
        log_format_src = (
            "pub enum LogFormat {\n"
            "    #[default]\n"
            "    Text,\n"
            "    Dot,\n"
            "    Mermaid,\n"
            "    Html,\n"
            "}\n"
        )
        diff_src = (
            "fn diff_exit_result(args: &DiffArgs, has_changes: bool, has_issues: bool) -> Result<(), CliError> {\n"
            "    if args.check && has_issues {\n"
            "        Err(CliError::DiffExit { exit_code: 2 })\n"
            "    } else if args.exit_code && has_changes {\n"
            "        Err(CliError::DiffExit { exit_code: 1 })\n"
            "    } else {\n"
            "        Ok(())\n"
            "    }\n"
            "}\n"
        )
        good_m2 = (
            "### Exit statuses\n\n"
            "- `0`: success;\n"
            "- `1`: command failed, or effective differences were detected by `ord diff --exit-code`;\n"
            "- `2` / `64`: usage error, or `2` when `ord diff --check` reports findings;\n\n"
            "### `ord log [--format <text|dot|mermaid|html>]`\n\n"
            "- `--format <text|dot|mermaid|html>`: output format (default `text`).\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fmt_rs = root / "format.rs"
            diff_rs = root / "diff.rs"
            m2 = root / "README.md"
            fmt_rs.write_text(log_format_src, encoding="utf-8")
            diff_rs.write_text(diff_src, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")

            self.assertEqual(drift.check_log_format_variants(fmt_rs, m2), [])
            self.assertEqual(drift.check_diff_exit_codes(diff_rs, m2), [])

            # Removing `html` from `--format` must fail.
            m2.write_text(good_m2.replace("|html", ""), encoding="utf-8")
            fmt_errs = drift.check_log_format_variants(fmt_rs, m2)
            self.assertTrue(any("`html`" in e for e in fmt_errs), fmt_errs)

            # Removing exit code notes must fail.
            m2.write_text(
                good_m2.replace("`ord diff --exit-code`", "diff").replace("`ord diff --check`", "check"),
                encoding="utf-8",
            )
            exit_errs = drift.check_diff_exit_codes(diff_rs, m2)
            self.assertTrue(any("`1`" in e and "`ord diff --exit-code`" in e for e in exit_errs), exit_errs)
            self.assertTrue(any("`2`" in e and "`ord diff --check`" in e for e in exit_errs), exit_errs)

            # Swapping exit codes between 1 and 2 must also fail.
            swapped_m2 = (
                "### Exit statuses\n\n"
                "- `1`: `ord diff --check` findings;\n"
                "- `2`: `ord diff --exit-code` differences;\n"
            )
            m2.write_text(swapped_m2, encoding="utf-8")
            swapped_errs = drift.check_diff_exit_codes(diff_rs, m2)
            self.assertTrue(any("`1`" in e and "`ord diff --exit-code`" in e for e in swapped_errs), swapped_errs)
            self.assertTrue(any("`2`" in e and "`ord diff --check`" in e for e in swapped_errs), swapped_errs)

    def test_proof_reverse_flags_standalone_flags_and_agent_policy_precedence(self) -> None:
        self.assertIn("proof create", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("proof verify", drift.REVERSE_FLAG_PARITY_COMMANDS)
        for changed in ("crates/pqvcs-cli-core/src/agent_policy.rs", "crates/pqvcs-cli-proof/src/commands/proof_verify.rs"):
            scope = drift.plan_cli_docs_scope([changed])
            self.assertTrue(scope.check_guides and scope.check_guide_detail, (changed, scope))

        proof_spec = parity.CommandFlagsSpec(
            "proof", False, {},
            {
                "create": parity.CommandFlagsSpec("create", False, {"--revision": True, "--run": True, "--output": True}, {}, primary_longs=("--revision", "--run", "--output")),
                "warrant": parity.CommandFlagsSpec("warrant", False, {"--run": True, "--output": True}, {}, primary_longs=("--run", "--output")),
                "verify": parity.CommandFlagsSpec("verify", False, {"--repo": True, "--no-auto-repo": False}, {}, primary_longs=("--repo", "--no-auto-repo")),
            },
        )
        good_proof_md = (
            "### `ord proof <create | warrant | verify>`\n\n"
            "#### `ord proof create [--revision <rev> | --run <id>] [--output <path>]`\n"
            "- `--revision <rev>`: rev.\n- `--run <id>`: run.\n- `--output <path>`: out.\n\n"
            "#### `ord proof warrant --run <id> --output <path>`\n- `--run <id>`: run.\n\n"
            "#### `ord proof verify <path> [--repo <path>] [--no-auto-repo]`\n"
            "- `--repo <path>`: repo.\n- `--no-auto-repo`: disable auto discovery.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            g = root / "proofs.md"
            g.write_text(good_proof_md, encoding="utf-8")
            self.assertEqual(parity.check_guide_subcommands_and_flags((g,), root, {}, {"proof": proof_spec}, {"proof": ["create", "warrant", "verify"]}), [])
            # Omitting `--run` from `proof create` must fail even though `proof warrant` has `--run`.
            g.write_text(good_proof_md.replace(" | --run <id>", "").replace("- `--run <id>`: run.\n", "", 1), encoding="utf-8")
            errs = parity.check_guide_subcommands_and_flags((g,), root, {}, {"proof": proof_spec}, {"proof": ["create", "warrant", "verify"]})
            self.assertTrue(any("Primary flag `--run` for `ord proof create`" in e for e in errs), errs)
            # Omitting `--no-auto-repo` from `proof verify` or adding an unknown standalone flag must fail.
            g.write_text(good_proof_md.replace(" [--no-auto-repo]", "").replace("- `--no-auto-repo`: disable auto discovery.\n", "- `--bogus-flag`: nope.\n"), encoding="utf-8")
            errs = parity.check_guide_subcommands_and_flags((g,), root, {}, {"proof": proof_spec}, {"proof": ["create", "warrant", "verify"]})
            self.assertTrue(any("Primary flag `--no-auto-repo` for `ord proof verify`" in e for e in errs), errs)
            self.assertTrue(any("unknown standalone flag `--bogus-flag`" in e for e in errs), errs)

        agent_policy_src = (
            "let _ = resolve_layered_field(layered, profile, &PrefKey::AgentRemoteActions, "
            "AgentProfileField::RemoteActions, RemoteActionsPolicy::DEFAULT, RemoteActionsPolicy::parse_pref)?;\n"
        )
        agent_prefs_src = "impl RemoteActionsPolicy { pub const DEFAULT: Self = Self::Prompt; }\n"
        agent_spec = parity.CommandFlagsSpec(
            "agent", False,
            {f: True for f in ("--name", "--sandbox", "--network", "--allow-host", "--allow-read", "--allow-write", "--allow-env")},
            {},
        )
        good_agent_md = (
            "### Shipped `ord agent` flags\n\n- `--name <name>`: name.\n\n"
            "### Preference keys and resolution order\n\n"
            "Resolution precedence for `name`, `remote_actions`, `sandbox`, `network`, `network_allowlist`, `allow_read`, `allow_write`, `allow_env` is:\n\n"
            "1. Built-in defaults (`remote_actions`: `prompt`, `sandbox`: `workspace`, `network`: `off`)\n"
            "6. Explicit CLI flags (`--name`, `--sandbox`, `--network`, `--allow-host`, `--allow-read`, `--allow-write`, `--allow-env`).\n\n"
            "## 4. Wrapping coding tools\n`--yes` `--message`\n## 5. Connecting MCP clients\n`--read-only` `--toolset`\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_rs, a_rs, md = root / "agent_policy.rs", root / "agent.rs", root / "agent-workflows.md"
            p_rs.write_text(agent_policy_src, encoding="utf-8")
            a_rs.write_text(agent_prefs_src, encoding="utf-8")
            md.write_text(good_agent_md, encoding="utf-8")
            self.assertEqual(drift.check_agent_workflows_policy_precedence(p_rs, a_rs, md, commands={"agent": agent_spec}), [])
            md.write_text(good_agent_md.replace("`remote_actions`: `prompt`", "`remote_actions`: `deny`").replace("`--name`", "`--name`, `--remote-actions`"), encoding="utf-8")
            bad_errs = drift.check_agent_workflows_policy_precedence(p_rs, a_rs, md, commands={"agent": agent_spec})
            self.assertTrue(any("`--remote-actions`" in e for e in bad_errs), bad_errs)
            self.assertTrue(any("`remote_actions` default `deny`" in e for e in bad_errs), bad_errs)

    def test_op_log_format_variants_and_ord_tui_keymap_coverage(self) -> None:
        from scripts import check_cli_docs_coverage as cov

        root_repo = Path(__file__).resolve().parents[2]
        meta_rs = root_repo / "sidecars/ord-tui/src/keymap_meta.rs"
        km_rs = root_repo / "sidecars/ord-tui/src/keymap.rs"
        tui_readme = root_repo / "sidecars/ord-tui/README.md"
        all_actions, bindings = drift.extract_ord_tui_keymap(meta_rs, km_rs)
        for act in ("LogCompare", "ToggleDiffLayout", "OpDiff", "OpCompare", "ConflictResolveHunk"):
            self.assertIn(act, all_actions)
            self.assertIn(act, bindings)
        self.assertEqual(drift.check_ord_tui_keymap_coverage(meta_rs, km_rs, tui_readme), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fmt_rs, m2 = root / "format.rs", root / "README.md"
            fmt_rs.write_text("pub enum LogFormat {\n    #[default]\n    Text,\n    Dot,\n    Mermaid,\n    Html,\n}\n", encoding="utf-8")
            good_m2 = "### `ord op <log | restore>`\n\n- `ord op log [--format <text|dot|mermaid|html>]`: list ops.\n"
            m2.write_text(good_m2, encoding="utf-8")
            self.assertEqual(drift.check_op_log_format_variants(fmt_rs, m2), [])
            m2.write_text(good_m2.replace("|html", ""), encoding="utf-8")
            self.assertTrue(any("`html`" in e for e in drift.check_op_log_format_variants(fmt_rs, m2)))

            # Undocumented new Action in keymap_meta.rs + keymap.rs and removed Action in README must fail.
            t_meta = root / "sidecars/ord-tui/src/keymap_meta.rs"
            t_km = root / "sidecars/ord-tui/src/keymap.rs"
            t_cli = root / "sidecars/ord-tui/src/cli.rs"
            t_rm = root / "sidecars/ord-tui/README.md"
            t_meta.parent.mkdir(parents=True, exist_ok=True)
            t_cli.write_text("struct Args {}\n", encoding="utf-8")
            t_meta.write_text("pub const ALL: &'static [Self] = &[Self::LogCompare, Self::NewWidget];\n", encoding="utf-8")
            t_km.write_text("let defaults: &[(Action, &[KeyBinding])] = &[(Action::LogCompare, &[KeyBinding::char('m')]), (Action::NewWidget, &[KeyBinding::char('Z')])];\n", encoding="utf-8")
            t_rm.write_text("## Keybindings\n\n| `m` | Compare (`LogCompare`) |\n", encoding="utf-8")
            errs = drift.check_ord_tui_keymap_coverage(t_meta, t_km, t_rm)
            self.assertTrue(any("`NewWidget`" in e for e in errs), errs)
            scoped = cov.check_coverage_details(root=root, changed_files=["sidecars/ord-tui/src/keymap.rs"])
            self.assertTrue(any("`NewWidget`" in e for e in scoped.errors), scoped.errors)
            t_rm.write_text("## Keybindings\n\n| `m` | Compare |\n", encoding="utf-8")
            self.assertTrue(any("`LogCompare`" in e for e in drift.check_ord_tui_keymap_coverage(t_meta, t_km, t_rm)))


if __name__ == "__main__":
    unittest.main()
