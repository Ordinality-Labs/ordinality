"""Unit tests for scripts/automation/mdbook_link_rewriter.py and book.toml registration."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

try:
    from scripts.automation import mdbook_link_rewriter as rewriter
except ModuleNotFoundError:
    import mdbook_link_rewriter as rewriter  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "automation" / "mdbook_link_rewriter.py"
BOOK_TOML = ROOT / "book.toml"
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


class MdbookLinkRewriterUnitTest(unittest.TestCase):
    def _touch(self, root: Path, rel: str, content: str = "ok\n") -> Path:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _make_repo(self, tmpdir: str) -> tuple[Path, rewriter.RewriteConfig, set[str]]:
        repo = Path(tmpdir)
        self._touch(repo, "README.md", "# Repo\n")
        self._touch(repo, "deploy/appliance/README.md", "# Appliance\n")
        self._touch(repo, "crates/pqvcs-kernel/src/git.rs", "pub fn git() {}\n")
        self._touch(repo, "crates/pqvcs-kernel/vectors/git/links.txt", "vec\n")
        self._touch(repo, "docs/index.md", "# Index\n")
        self._touch(repo, "docs/guides/tutorial.md", "# Tutorial\n")
        self._touch(repo, "docs/m2/README.md", "# M2\n")
        self._touch(repo, "docs/m3/format.md", "# M3 Format\n")
        self._touch(repo, "docs/m4/operations-guide.md", "# M4 Ops\n")
        self._touch(repo, "docs/m9/design.md", "# M9 Design\n")
        self._touch(repo, "docs/agent-context/architecture.md", "# Arch\n")
        self._touch(repo, "docs/prototypes/README.md", "# Prototypes\n")
        self._touch(repo, "docs/prototypes/index.html", "<html></html>\n")
        self._touch(repo, "docs/unlisted/extra.md", "# Unlisted\n")
        self._touch(repo, "docs/onramp/schemas/sig.json", "{}\n")

        config = rewriter.RewriteConfig(repo_root=repo)
        listed = {"index.md", "guides/tutorial.md", "m2/README.md", "m3/format.md", "prototypes/README.md"}
        return repo, config, listed

    def test_rewrites_out_of_docs_files_and_dirs_preserving_fragments_and_queries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, config, listed = self._make_repo(td)
            md = (
                "See [README](../README.md#install), "
                "[appliance](../deploy/appliance/README.md?plain=1#setup), "
                "[git.rs](../../crates/pqvcs-kernel/src/git.rs#L843), and "
                "[vectors](../../crates/pqvcs-kernel/vectors/git/).\n"
            )
            out_root = rewriter.rewrite_markdown_content(md, "README.md", config, listed)
            self.assertIn(
                "[README](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md#install)",
                out_root,
            )
            self.assertIn(
                "[appliance](https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/appliance/README.md?plain=1#setup)",
                out_root,
            )

            out_nested = rewriter.rewrite_markdown_content(md, "m3/format.md", config, listed)
            self.assertIn(
                "[git.rs](https://github.com/Ordinality-Labs/ordinality/blob/main/crates/pqvcs-kernel/src/git.rs#L843)",
                out_nested,
            )
            self.assertIn(
                "[vectors](https://github.com/Ordinality-Labs/ordinality/tree/main/crates/pqvcs-kernel/vectors/git)",
                out_nested,
            )

    def test_rewrites_stripped_dirs_unlisted_md_and_prototypes_readme(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, config, listed = self._make_repo(td)
            md = (
                "- [M4 Ops](m4/operations-guide.md#runbook)\n"
                "- [M9 Design](m9/design.md)\n"
                "- [Arch](agent-context/architecture.md#layers)\n"
                "- [Prototypes README](prototypes/README.md)\n"
                "- [Unlisted](unlisted/extra.md)\n"
                "- [Schemas dir](onramp/schemas/)\n"
                "- [Tutorial](guides/tutorial.md#step-1)\n"
                "- [M2](m2/README.md)\n"
                "- [Prototypes Dir](prototypes/)\n"
            )
            out = rewriter.rewrite_markdown_content(md, "README.md", config, listed)
            self.assertIn(
                "[M4 Ops](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/m4/operations-guide.md#runbook)",
                out,
            )
            self.assertIn(
                "[M9 Design](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/m9/design.md)",
                out,
            )
            self.assertIn(
                "[Arch](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/agent-context/architecture.md#layers)",
                out,
            )
            self.assertIn(
                "[Prototypes README](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/prototypes/README.md)",
                out,
            )
            self.assertIn(
                "[Unlisted](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/unlisted/extra.md)",
                out,
            )
            self.assertIn(
                "[Schemas dir](https://github.com/Ordinality-Labs/ordinality/tree/main/docs/onramp/schemas)",
                out,
            )
            # Listed chapters and static prototype index dir must remain internal.
            self.assertIn("[Tutorial](guides/tutorial.md#step-1)", out)
            self.assertIn("[M2](m2/README.md)", out)
            self.assertIn("[Prototypes Dir](prototypes/)", out)

    def test_preserves_fenced_code_blocks_and_inline_code_spans_but_rewrites_code_styled_labels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, config, listed = self._make_repo(td)
            md = (
                "Outside: [`README.md`](../README.md) and inline code `[keep](../README.md)` "
                "and double ``[keep2](m4/operations-guide.md)``.\n"
                "\n"
                "```markdown\n"
                "[in backtick fence](../README.md)\n"
                "[in backtick fence 2](m4/operations-guide.md)\n"
                "```\n"
                "\n"
                "~~~\n"
                "[in tilde fence](../README.md)\n"
                "~~~\n"
                "\n"
                "[ref-link]: ../deploy/appliance/README.md#deploy\n"
            )
            out = rewriter.rewrite_markdown_content(md, "README.md", config, listed)
            self.assertIn(
                "[`README.md`](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md)",
                out,
            )
            self.assertIn("`[keep](../README.md)`", out)
            self.assertIn("``[keep2](m4/operations-guide.md)``", out)
            self.assertIn("[in backtick fence](../README.md)", out)
            self.assertIn("[in backtick fence 2](m4/operations-guide.md)", out)
            self.assertIn("[in tilde fence](../README.md)", out)
            self.assertIn(
                "[ref-link]: https://github.com/Ordinality-Labs/ordinality/blob/main/deploy/appliance/README.md#deploy",
                out,
            )

    def test_missing_targets_are_left_untouched_to_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, config, listed = self._make_repo(td)
            md = "[Missing](../does-not-exist.md) and [Missing M4](m4/missing.md)\n"
            out = rewriter.rewrite_markdown_content(md, "README.md", config, listed)
            self.assertEqual(out, md)

    def test_landing_page_pattern_rewrites_all_out_of_docs_and_stripped_links(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, config, listed = self._make_repo(td)
            self._touch(repo, "docs/m5/demo-contract.md", "# M5\n")
            self._touch(repo, "docs/m6/local-baseline-contract.md", "# M6\n")
            self._touch(repo, "docs/m7/design.md", "# M7\n")
            self._touch(repo, "docs/m8/README.md", "# M8\n")
            self._touch(repo, "docs/onramp/README.md", "# Onramp\n")
            self._touch(repo, "docs/onramp/format.md", "# Onramp Format\n")
            self._touch(repo, "docs/format-spec/README.md", "# Format Spec\n")
            self._touch(repo, "docs/m2/format.md", "# M2 Format\n")
            listed = listed | {
                "onramp/README.md",
                "onramp/format.md",
                "format-spec/README.md",
                "m2/format.md",
            }
            content = (
                "Start with [overview](../README.md) and [`deploy/appliance/README.md`](../deploy/appliance/README.md).\n"
                "- [Tutorial](guides/tutorial.md)\n"
                "- [Onramp](onramp/README.md)\n"
                "- [Format Spec](format-spec/README.md)\n"
                "- [M2 Format](m2/format.md)\n"
                "- [M3 Format](m3/format.md)\n"
                "- [Onramp Format](onramp/format.md)\n"
                "- [Prototypes](prototypes/README.md)\n"
                "- [M4](m4/operations-guide.md)\n"
                "- [M5](m5/demo-contract.md)\n"
                "- [M6](m6/local-baseline-contract.md)\n"
                "- [M7](m7/design.md)\n"
                "- [M8](m8/README.md)\n"
                "- [M9](m9/design.md)\n"
                "- [Agent Context](agent-context/architecture.md)\n"
            )
            rewritten = rewriter.rewrite_markdown_content(content, "README.md", config, listed)

            self.assertNotIn("](../", rewritten)
            for stripped in ("m4/", "m5/", "m6/", "m7/", "m8/", "m9/", "agent-context/"):
                self.assertNotIn(f"]({stripped}", rewritten)
            self.assertNotIn("](prototypes/README.md)", rewritten)

            self.assertIn(
                "](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md)",
                rewritten,
            )
            self.assertIn(
                "](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/m4/operations-guide.md)",
                rewritten,
            )
            self.assertIn(
                "](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/agent-context/architecture.md)",
                rewritten,
            )
            self.assertIn(
                "](https://github.com/Ordinality-Labs/ordinality/blob/main/docs/prototypes/README.md)",
                rewritten,
            )

            self.assertIn("](guides/tutorial.md)", rewritten)
            self.assertIn("](onramp/README.md)", rewritten)
            self.assertIn("](format-spec/README.md)", rewritten)
            self.assertIn("](m2/format.md)", rewritten)
            self.assertIn("](m3/format.md)", rewritten)
            self.assertIn("](onramp/format.md)", rewritten)

    def test_cli_supports_and_json_protocol_round_trip(self) -> None:
        proc_ok = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "supports", "html"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)

        proc_no = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "supports", "pdf"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_no.returncode, 0)

        with tempfile.TemporaryDirectory() as td:
            repo, _, _ = self._make_repo(td)
            payload = [
                {
                    "root": str(repo),
                    "config": {
                        "book": {"src": "docs"},
                        "output": {
                            "html": {
                                "git-repository-url": "https://github.com/Ordinality-Labs/ordinality"
                            }
                        },
                    },
                },
                {
                    "items": [
                        {
                            "Chapter": {
                                "name": "Git Bridge Formats",
                                "content": "See [git.rs](../../crates/pqvcs-kernel/src/git.rs#L843).",
                                "path": "m3/format.md",
                                "source_path": "m3/format.md",
                                "sub_items": [],
                            }
                        }
                    ]
                },
            ]
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            result = json.loads(proc.stdout)
            chapter_content = result["items"][0]["Chapter"]["content"]
            self.assertEqual(
                chapter_content,
                "See [git.rs](https://github.com/Ordinality-Labs/ordinality/blob/main/crates/pqvcs-kernel/src/git.rs#L843).",
            )

    def test_book_toml_registers_link_rewriter_and_pages_workflow_tracks_it(self) -> None:
        cfg = tomllib.loads(BOOK_TOML.read_text(encoding="utf-8"))
        preproc = cfg.get("preprocessor", {}).get("link-rewriter", {})
        self.assertEqual(
            preproc.get("command"),
            "python3 scripts/automation/mdbook_link_rewriter.py",
        )
        self.assertEqual(preproc.get("renderer"), ["html"])

        pages_text = PAGES_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/automation/mdbook_link_rewriter.py", pages_text)


if __name__ == "__main__":
    unittest.main()
