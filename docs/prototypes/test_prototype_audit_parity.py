"""Synthetic parity tests for prototype command extraction and distribution honesty."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_audit import SUITE_CLUTTER_PATTERNS, audit_walkthrough_pages
    from docs.prototypes.prototype_dag_viewer_audit import audit_html_dag_viewer
    from docs.prototypes.prototype_content_audit import (
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )
except ModuleNotFoundError:
    from prototype_audit import SUITE_CLUTTER_PATTERNS, audit_walkthrough_pages  # type: ignore[import-not-found,no-redef]
    from prototype_dag_viewer_audit import audit_html_dag_viewer  # type: ignore[import-not-found,no-redef]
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

    def test_html_dag_viewer_audit_passes_shipped_sources_and_rejects_regressions(self) -> None:
        shipped = audit_html_dag_viewer(SUITE_CLUTTER_PATTERNS)
        self.assertTrue(shipped["passed"], shipped)
        self.assertEqual(shipped["clutter_count"], 0)
        self.assertEqual(shipped["rgba_count"], 0)
        self.assertEqual(shipped["focus_error_count"], 0)
        self.assertEqual(shipped["contrast_error_count"], 0)
        self.assertEqual(shipped["token_error_count"], 0)
        self.assertEqual(shipped["a11y_error_count"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_assets = tmp / "assets.rs"
            bad_html = tmp / "log_export_html.rs"
            bad_assets.write_text(
                'pub(super) const CSS: &str = r#"\n'
                ":root { --accent: #4f46e5; --legend-bg: rgba(255,255,255,0.9); }\n"
                ".viewport { background: radial-gradient(#cbd5e1 1px, transparent 1px); }\n"
                ".legend { box-shadow: 0 1px 3px #000; }\n"
                ".dag-node { outline: none; }\n"
                '"#;\n'
                'pub(super) const JS: &str = r#"function noop() {}"#;\n',
                encoding="utf-8",
            )
            bad_html.write_text('const BAD: &str = "#4f46e5";\n', encoding="utf-8")
            bad_report = audit_html_dag_viewer(
                SUITE_CLUTTER_PATTERNS, assets_rs=bad_assets, html_rs=bad_html
            )
            self.assertFalse(bad_report["passed"])
            self.assertGreaterEqual(bad_report["clutter_count"], 2)
            self.assertGreaterEqual(bad_report["rgba_count"], 1)
            self.assertGreaterEqual(bad_report["focus_error_count"], 1)
            self.assertGreaterEqual(bad_report["token_error_count"], 2)
            self.assertGreaterEqual(bad_report["a11y_error_count"], 1)


if __name__ == "__main__":
    unittest.main()
