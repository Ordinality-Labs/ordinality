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


if __name__ == "__main__":
    unittest.main()
