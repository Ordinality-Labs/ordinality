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

    def test_reverse_primary_flag_parity_for_hosted_unenroll_and_logout(self) -> None:
        self.assertIn("hosted unenroll", drift.REVERSE_FLAG_PARITY_COMMANDS)
        self.assertIn("hosted logout", drift.REVERSE_FLAG_PARITY_COMMANDS)
        unenroll_spec = parity.CommandFlagsSpec(
            "unenroll",
            False,
            {"--yes": False, "-y": False, "--confirm-digest": True, "--keep-credentials": False},
            {},
            primary_longs=("--yes", "--confirm-digest", "--keep-credentials"),
            primary_shorts=("-y",),
        )
        logout_spec = parity.CommandFlagsSpec("logout", False, {}, {})
        hosted_spec = parity.CommandFlagsSpec(
            "hosted", True, {}, {"unenroll": unenroll_spec, "logout": logout_spec}
        )
        commands = {"hosted": hosted_spec}
        sections = {
            "hosted": [
                "### `ord hosted <unenroll | logout>`",
                "- `ord hosted unenroll (--yes | --confirm-digest <hex48>) [--keep-credentials] [--json]`: removes pin.",
                "- `ord hosted logout [--json]`: removes local hosted credentials.",
            ]
        }
        self.assertEqual(
            drift.check_reverse_primary_flags(
                sections, commands, checked_commands=("hosted unenroll", "hosted logout")
            ),
            [],
        )
        mutated = {
            "hosted": [line.replace("--keep-credentials", "") for line in sections["hosted"]]
        }
        errs = drift.check_reverse_primary_flags(
            mutated, commands, checked_commands=("hosted unenroll",)
        )
        self.assertTrue(
            any("Primary flag `--keep-credentials` for `ord hosted unenroll`" in e for e in errs),
            errs,
        )

    def test_hosted_guide_subcommands_and_lock_parity_catches_omissions(self) -> None:
        hosted_spec = parity.CommandFlagsSpec(
            "hosted",
            True,
            {},
            {
                "preview": _make_cmd_spec("preview"),
                "enroll": _make_cmd_spec("enroll"),
                "unenroll": _make_cmd_spec("unenroll"),
                "logout": _make_cmd_spec("logout"),
                "login": _make_cmd_spec("login"),
            },
        )
        hosted_rs_body = (
            "pub fn hosted(command: &HostedCommand, ctx: &RunContext) {\n"
            "    let mode = match command {\n"
            "        HostedCommand::Preview(_) => LockMode::Read,\n"
            "        HostedCommand::Enroll(_)\n"
            "        | HostedCommand::Unenroll(_)\n"
            "        | HostedCommand::Logout(_) => LockMode::Write,\n"
            '        #[cfg(feature = "hosted-client")]\n'
            "        HostedCommand::Login(_) => LockMode::Write,\n"
            "    };\n"
            "}\n"
        )
        good_hosted_md = (
            "### `ord hosted <preview | enroll | unenroll | logout | login>`\n\n"
            "#### Lock modes\n\n"
            "- Shared read lock: `preview`.\n"
            "- Exclusive write lock (no working-copy snapshot): `enroll`, `unenroll`, `logout`, "
            "and (with `--features hosted-client`) `login`.\n\n"
            "- `ord hosted preview`: preview.\n"
            "- `ord hosted enroll`: enroll.\n"
            "- `ord hosted unenroll`: unenroll.\n"
            "- `ord hosted logout [--json]`: logout.\n"
            "- `ord hosted login`: login.\n"
        )
        good_m2 = (
            "Note that mutating `ord hosted` subcommands (`enroll`, `unenroll`, `logout`) "
            "also take an exclusive write lock.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosted_md = root / "proofs-and-hosted.md"
            m2 = root / "m2.md"
            hosted_rs = root / "hosted.rs"
            hosted_md.write_text(good_hosted_md, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")
            hosted_rs.write_text(hosted_rs_body, encoding="utf-8")

            self.assertEqual(
                drift.check_hosted_guide_subcommands_parity(
                    hosted_md, m2, hosted_rs, {"hosted": hosted_spec}
                ),
                [],
            )

            hosted_md.write_text(
                good_hosted_md.replace(" | logout", "")
                .replace(", `logout`", "")
                .replace("- `ord hosted logout [--json]`: logout.\n", ""),
                encoding="utf-8",
            )
            m2.write_text(good_m2.replace(", `logout`", ""), encoding="utf-8")
            errs = drift.check_hosted_guide_subcommands_parity(
                hosted_md, m2, hosted_rs, {"hosted": hosted_spec}
            )
            self.assertTrue(any("heading omits subcommand `logout`" in e for e in errs), errs)
            self.assertTrue(any("omits subcommand entry `ord hosted logout`" in e for e in errs), errs)
            self.assertTrue(any("Exclusive write lock" in e and "`logout`" in e for e in errs), errs)
            self.assertTrue(any("docs/m2/README.md" in e and "`logout`" in e for e in errs), errs)

    def test_hosted_diagnostics_docs_parity_catches_omissions(self) -> None:
        doctor_rs_body = (
            'checks.push(DoctorCheck { name: "hosted_enrollment", status: CheckStatus::Ok, message: String::new() });\n'
            'checks.push(DoctorCheck { name: "hosted_transport", status: CheckStatus::Ok, message: String::new() });\n'
            'checks.push(DoctorCheck { name: "hosted_credentials", status: CheckStatus::Ok, message: String::new() });\n'
        )
        bugreport_rs_body = (
            'obj.field_bool("pin_present", self.pin_present);\n'
            'obj.field_bool("credentials_valid", self.credentials_valid);\n'
            'obj.field_opt_str("identity", self.identity.as_deref());\n'
            'let _ = writeln!(out, "## Hosted State (Redacted, Local-Only)");\n'
        )
        good_m2 = (
            "### `ord doctor [--json]`\n\n"
            "- Hosted state checks: `hosted_enrollment`, `hosted_transport`, and `hosted_credentials`.\n"
        )
        good_m3 = (
            "### `ord bugreport [--output <PATH>] [--json]`\n\n"
            "Emits `## Hosted State (Redacted, Local-Only)` and JSON fields "
            "`pin_present`, `credentials_valid`, and `identity`.\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doctor_rs = root / "doctor_hosted.rs"
            bugreport_rs = root / "bugreport_hosted.rs"
            m2 = root / "m2.md"
            m3 = root / "m3.md"
            doctor_rs.write_text(doctor_rs_body, encoding="utf-8")
            bugreport_rs.write_text(bugreport_rs_body, encoding="utf-8")
            m2.write_text(good_m2, encoding="utf-8")
            m3.write_text(good_m3, encoding="utf-8")

            self.assertEqual(
                drift.check_hosted_diagnostics_docs_parity(doctor_rs, bugreport_rs, m2, m3),
                [],
            )

            m2.write_text(good_m2.replace("`hosted_credentials`", ""), encoding="utf-8")
            m3.write_text(
                good_m3.replace("## Hosted State (Redacted, Local-Only)", "").replace(
                    "`credentials_valid`", ""
                ),
                encoding="utf-8",
            )
            errs = drift.check_hosted_diagnostics_docs_parity(doctor_rs, bugreport_rs, m2, m3)
            self.assertTrue(any("`hosted_credentials`" in e for e in errs), errs)
            self.assertTrue(any("## Hosted State (Redacted, Local-Only)" in e for e in errs), errs)
            self.assertTrue(any("`credentials_valid`" in e for e in errs), errs)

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


if __name__ == "__main__":
    unittest.main()
