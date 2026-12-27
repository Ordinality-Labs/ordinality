"""Synthetic parity tests for prototype command extraction and distribution honesty."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_audit import (
        audit_live_prototype_execution,
        audit_readme_anchors,
        audit_walkthrough_pages,
        github_heading_slugs,
    )
    from docs.prototypes.prototype_content_audit import (
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )
except ModuleNotFoundError:
    from prototype_audit import (  # type: ignore[import-not-found,no-redef]
        audit_live_prototype_execution,
        audit_readme_anchors,
        audit_walkthrough_pages,
        github_heading_slugs,
    )
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )


PROTOTYPES_DIR = Path(__file__).resolve().parent


class PrototypeAuditParityTest(unittest.TestCase):
    def test_extracts_html_quick_cmd_placeholder_and_code_chip(self) -> None:
        html = (
            '<button data-quick-cmd="ord status --json">Status</button>\n'
            '<input placeholder="e.g. ord log --limit 5, ord proof verify bundle.ocp" />\n'
            '<span class="ord-pill code-chip">ord op log --limit 10</span>\n'
            '<span class="code-chip">$ ord bogus-chip-cmd --bad-flag</span>\n'
        )
        extracted = [cmd for _, cmd in extract_ord_commands_from_text(Path("sample.html"), html)]
        self.assertIn("ord status --json", extracted)
        self.assertIn("ord log --limit 5", extracted)
        self.assertIn("ord proof verify bundle.ocp", extracted)
        self.assertIn("ord op log --limit 10", extracted)
        self.assertIn("ord bogus-chip-cmd --bad-flag", extracted)

        with tempfile.TemporaryDirectory() as tmp:
            proto_dir = Path(tmp)
            (proto_dir / "sample.html").write_text(html, encoding="utf-8")
            report = audit_cli_commands(proto_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("bogus-chip-cmd" in str(err["command"]) for err in report["errors"]),
                report,
            )

    def test_extracts_js_dollar_and_prose_commands_while_excluding_english(self) -> None:
        js = (
            "const a = '$ ord status --json';\n"
            "const b = 'Run ord git sync to align refs with .git.';\n"
            "const c = 'Applied: ord git sync completed (0 errors).';\n"
            "const d = 'ord is a local-first binary for snapshots.';\n"
            "const e = 'Try ord nonexistent-subcmd --bogus for details.';\n"
            "const f = 'Hint: $ ord diff --bogus-flag';\n"
        )
        extracted = [cmd for _, cmd in extract_ord_commands_from_text(Path("sample.js"), js)]
        self.assertIn("ord status --json", extracted)
        self.assertIn("ord git sync", extracted)
        self.assertIn("ord nonexistent-subcmd --bogus", extracted)
        self.assertIn("ord diff --bogus-flag", extracted)
        self.assertFalse(any("ord is" in cmd for cmd in extracted), extracted)
        self.assertFalse(any("completed" in cmd for cmd in extracted), extracted)

        with tempfile.TemporaryDirectory() as tmp:
            proto_dir = Path(tmp)
            (proto_dir / "sample.js").write_text(js, encoding="utf-8")
            report = audit_cli_commands(proto_dir)
            self.assertFalse(report["passed"])
            err_cmds = [str(err["command"]) for err in report["errors"]]
            self.assertTrue(any("nonexistent-subcmd" in cmd for cmd in err_cmds), report)
            self.assertTrue(any("--bogus-flag" in cmd for cmd in err_cmds), report)

    def test_distribution_honesty_flags_stale_source_only_claims_when_release_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp)
            proto_dir = repo_root / "docs" / "prototypes"
            proto_dir.mkdir(parents=True)
            stale_html = (
                "<span class='ord-eyebrow'>TRY ORDINALITY · SOURCE PREVIEW</span>\n"
                "<p>Ordinality is a source-only developer preview.</p>\n"
            )
            (proto_dir / "TryIt.html").write_text(stale_html, encoding="utf-8")

            # Without release distribution files, source-only claims are allowed.
            self.assertEqual(audit_distribution_honesty(proto_dir, repo_root=repo_root), [])

            # Once release workflow & Homebrew formula template exist, stale claims must fail.
            (repo_root / ".github" / "workflows").mkdir(parents=True)
            (repo_root / ".github" / "workflows" / "release.yml").write_text("name: release\n", encoding="utf-8")
            (repo_root / "packaging" / "homebrew").mkdir(parents=True)
            (repo_root / "packaging" / "homebrew" / "ordinality.rb.tmpl").write_text("class Ordinality\n", encoding="utf-8")

            hits = audit_distribution_honesty(proto_dir, repo_root=repo_root)
            self.assertEqual(len(hits), 2, hits)
            self.assertTrue(all(h["rule"] == "stale_source_only_claim" for h in hits), hits)

            # Updating to accurate preview release copy clears all hits.
            (proto_dir / "TryIt.html").write_text(
                "<span class='ord-eyebrow'>TRY ORDINALITY · PREVIEW RELEASE</span>\n"
                "<p>Download prebuilt preview binaries or build from source.</p>\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_distribution_honesty(proto_dir, repo_root=repo_root), [])

    def test_walkthrough_chrome_compact_home_repo_and_deduplicated_onboarding_nav(self) -> None:
        home_html = (PROTOTYPES_DIR / "Home.html").read_text(encoding="utf-8")
        self.assertIn('url=index.html#working-copy', home_html)
        self.assertNotIn("ord-walkthrough-nav", home_html)

        for name in ("HowItWorks.html", "TryIt.html"):
            with self.subTest(page=name):
                html = (PROTOTYPES_DIR / name).read_text(encoding="utf-8")
                self.assertNotIn("ord-walkthrough-nav", html)
                self.assertNotIn("ord-walkthrough-bar", html)
                self.assertIn('data-prototype-disclosure="static-preview"', html)
                header_right = html.split('class="ord-header-right"', 1)[1].split("</div>", 1)[0]
                self.assertIn("https://github.com/Ordinality-Labs/ordinality", header_right)

        chrome_css = (PROTOTYPES_DIR / "walkthrough-chrome.css").read_text(encoding="utf-8")
        self.assertIn(".ord-preview-banner:last-child", chrome_css)

    def test_walkthrough_audit_rejects_cdn_missing_nav_and_missing_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            valid_top = (
                '<div data-prototype-disclosure="static-preview">Static prototype using simulated fixtures</div>'
                '<a href="index.html#working-copy">Home</a>'
                '<a href="HowItWorks.html">How It Works</a>'
                '<a href="index.html">Unified Shell</a>'
                '<a href="index.html#action-log">Action Log</a>'
                '<a href="TryIt.html">Try It</a>'
                '<a href="https://github.com/Ordinality-Labs/ordinality">GitHub</a>'
            )
            (tmp / "HowItWorks.html").write_text(
                '<script src="https://cdn.tailwindcss.com"></script>' + valid_top,
                encoding="utf-8",
            )
            (tmp / "TryIt.html").write_text(
                '<a href="index.html#working-copy">Home</a>',
                encoding="utf-8",
            )
            (tmp / "index.html").write_text(valid_top, encoding="utf-8")

            report = audit_walkthrough_pages(tmp)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["external_cdn_count"], 1)
            self.assertGreaterEqual(report["nav_error_count"], 1)
            self.assertGreaterEqual(report["disclosure_error_count"], 1)

    def test_extracts_quick_cmd_placeholder_and_multiline_script_commands(self) -> None:
        html = (
            '<button data-quick-cmd="ord log --actor agent">Bad</button>\n'
            '<button data-quick-cmd="ord proof verify --offline">Bad2</button>\n'
            '<input placeholder="Run ord command (e.g. ord status, ord undo op_91f4c2)...">\n'
            "<script>\n"
            "var qsData = {\n"
            "  cli: '<div class=\"ord-cmd-line\"><span>$</span>ord log --bogus</div>',\n"
            "  raw: 'ord init\\nord proof verify --offline bundle.ocp'\n"
            "};\n"
            "var tmpl = `ord status\nord undo --bogus-flag`;\n"
            "</script>\n"
        )
        extracted = extract_ord_commands_from_text(Path("sample.html"), html)
        cmds = [cmd for _, cmd in extracted]
        self.assertIn("ord log --actor agent", cmds)
        self.assertIn("ord proof verify --offline", cmds)
        self.assertIn("ord status", cmds)
        self.assertIn("ord undo op_91f4c2", cmds)
        self.assertIn("ord log --bogus", cmds)
        self.assertIn("ord proof verify --offline bundle.ocp", cmds)
        self.assertIn("ord undo --bogus-flag", cmds)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "bad.html").write_text(html, encoding="utf-8")
            report = audit_cli_commands(tmp)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["error_count"], 5)
            err_lines = {(e["file"], e["line"]) for e in report["errors"]}
            self.assertIn(("bad.html", 1), err_lines)
            self.assertIn(("bad.html", 3), err_lines)

    def test_readme_anchor_audit_accepts_valid_and_rejects_dead_anchors(self) -> None:
        slugs = github_heading_slugs("# Ordinality\n\n## Build from source\n\n```md\n## Ignored Heading\n```\n")
        self.assertIn("build-from-source", slugs)
        self.assertNotIn("ignored-heading", slugs)

        shipped = audit_readme_anchors()
        self.assertTrue(shipped["passed"], shipped)
        self.assertGreaterEqual(shipped["checked_anchor_count"], 1)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            readme = tmp / "README.md"
            readme.write_text("# Ordinality\n\n## Build from source\n", encoding="utf-8")
            (tmp / "TryIt.html").write_text(
                '<a href="https://github.com/Ordinality-Labs/ordinality#build-from-source">OK</a>\n'
                '<a href="https://github.com/Ordinality-Labs/ordinality#building-from-source">Dead</a>\n',
                encoding="utf-8",
            )
            report = audit_readme_anchors(tmp, readme)
            self.assertFalse(report["passed"])
            self.assertEqual(report["checked_anchor_count"], 2)
            self.assertEqual(report["error_count"], 1)
            self.assertEqual(report["errors"][0]["file"], "TryIt.html")
            self.assertEqual(report["errors"][0]["line"], 2)
            self.assertEqual(report["errors"][0]["anchor"], "building-from-source")

    def test_live_execution_runner_isolated_pass_and_failure_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo_root = tmp / "repo"
            scripts_dir = repo_root / "scripts"
            proto_dir = tmp / "prototypes"
            scripts_dir.mkdir(parents=True)
            proto_dir.mkdir()

            stub_ord = tmp / "fake-ord"
            stub_ord.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [ "${1-}" = "version" ]; then echo \'{"schema":"ordinality.cli.v1"}\'; exit 0; fi\n'
                'if [ "${1-}" = "init" ]; then touch .ord_inited; exit 0; fi\n'
                'if [ "${1-}" = "save" ]; then touch .ord_saved; exit 0; fi\n'
                'if [ "${1-}" = "agent" ] && [ "${2-}" = "list" ]; then echo "deadbeef  ended  now"; exit 0; fi\n'
                'if [ "${1-}" = "agent" ]; then exit 0; fi\n'
                'if [ "${1-}" = "undo" ] || [ "${1-}" = "git" ] || [ "${1-}" = "status" ]; then exit 0; fi\n'
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "create" ]; then\n'
                '  if [ -f .ord_saved ]; then echo "ord: nothing to save" >&2; exit 1; fi\n'
                "  exit 0\n"
                "fi\n"
                'if [ "${1-}" = "proof" ] && [ "${2-}" = "verify" ]; then exit 0; fi\n'
                "exit 2\n",
                encoding="utf-8",
            )
            stub_ord.chmod(0o755)

            stub_installer = scripts_dir / "install-ord.sh"
            stub_installer.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'prefix=""\n'
                'bin_path=""\n'
                'while [ "$#" -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    --prefix) prefix="$2"; shift ;;\n'
                '    --bin) bin_path="$2"; shift ;;\n'
                "  esac\n"
                "  shift\n"
                "done\n"
                '[ -n "$prefix" ] || { echo "missing --prefix" >&2; exit 1; }\n'
                '[ -n "$bin_path" ] || { echo "missing --bin" >&2; exit 1; }\n'
                'cp "$bin_path" "$prefix/ordinality"\n'
                'chmod +x "$prefix/ordinality"\n',
                encoding="utf-8",
            )
            stub_installer.chmod(0o755)

            good_tryit = (
                "<pre>scripts/install-ord.sh --bin target/release/ord --alias-only &amp;&amp; ordinality version --json</pre>\n"
                "<script>\n"
                "var qsRaw = {\n"
                "  install: 'git clone https://example.invalid/repo.git\\ncargo build --release\\n./target/release/ord version --json',\n"
                "  cli: 'ord init\\nord agent --name coder -- sh -c \\'true\\'\\nord agent list && ord undo --run <run-prefix> --dry-run',\n"
                "  proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create -m \"checkpoint\" --output bundle.ocp\\nord proof verify --trust-anchors .ord/signers bundle.ocp'\n"
                "};\n"
                "</script>\n"
            )
            (proto_dir / "TryIt.html").write_text(good_tryit, encoding="utf-8")
            pass_report = audit_live_prototype_execution(stub_ord, prototype_dir=proto_dir, repo_root=repo_root)
            self.assertTrue(pass_report["passed"], pass_report)
            self.assertGreaterEqual(pass_report["executed_step_count"], 7)

            bad_tryit = good_tryit.replace(
                "proof: 'ord init\\nprintf \"hi\\\\n\" > NOTES.md && ord proof create",
                "proof: 'ord init\\nord save -m \"checkpoint\"\\nord proof create",
            )
            (proto_dir / "TryIt.html").write_text(bad_tryit, encoding="utf-8")
            fail_report = audit_cli_commands(proto_dir, exec_ord_bin=stub_ord, repo_root=repo_root)
            self.assertFalse(fail_report["passed"])
            self.assertTrue(
                any("nothing to save" in str(e["error"]) and e["file"] == "TryIt.html" for e in fail_report["errors"]),
                fail_report,
            )


if __name__ == "__main__":
    unittest.main()
