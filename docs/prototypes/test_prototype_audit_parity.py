"""Synthetic parity tests for prototype command extraction and distribution honesty."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_audit import (
        SUITE_CLUTTER_PATTERNS,
        audit_control_border_contrast,
        audit_target_size_rules,
        audit_token_contrast,
        audit_walkthrough_pages,
        contrast_ratio,
        discover_prototype_files,
        is_core_view_covered,
    )
    from docs.prototypes.prototype_dag_viewer_audit import (
        audit_html_dag_viewer,
        audit_html_op_timeline_viewer,
        audit_html_rehearse_viewer,
        audit_html_shared_viewer,
    )
    from docs.prototypes.prototype_content_audit import (
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )
except ModuleNotFoundError:
    from prototype_audit import (  # type: ignore[import-not-found,no-redef]
        SUITE_CLUTTER_PATTERNS,
        audit_control_border_contrast,
        audit_target_size_rules,
        audit_token_contrast,
        audit_walkthrough_pages,
        contrast_ratio,
        discover_prototype_files,
        is_core_view_covered,
    )
    from prototype_dag_viewer_audit import (  # type: ignore[import-not-found,no-redef]
        audit_html_dag_viewer,
        audit_html_op_timeline_viewer,
        audit_html_rehearse_viewer,
        audit_html_shared_viewer,
    )
    from prototype_content_audit import (  # type: ignore[import-not-found,no-redef]
        audit_cli_commands,
        audit_distribution_honesty,
        extract_ord_commands_from_text,
    )

try:
    from docs.prototypes.test_prototype_site_audit import PrototypeSiteAuditTest  # noqa: F401
except ModuleNotFoundError:
    from test_prototype_site_audit import PrototypeSiteAuditTest  # type: ignore[import-not-found,no-redef]  # noqa: F401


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

    def test_distribution_honesty_flags_unqualified_homebrew_and_bare_brew_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo_root = Path(tmp)
            proto_dir = repo_root / "docs" / "prototypes"
            proto_dir.mkdir(parents=True)
            (repo_root / ".github" / "workflows").mkdir(parents=True)
            (repo_root / ".github" / "workflows" / "release.yml").write_text(
                "name: release\njobs:\n  publish:\n    steps:\n"
                "      - name: Update Homebrew tap repository\n"
                "        if: needs.package.outputs.publish == 'true' && needs.package.outputs.is_prerelease != 'true'\n"
                "        run: echo ok\n",
                encoding="utf-8",
            )
            (repo_root / ".github" / "workflows" / "preview-release.yml").write_text(
                "name: preview-release\njobs:\n  publish:\n    steps:\n      - name: Publish\n        run: echo ok\n",
                encoding="utf-8",
            )
            (proto_dir / "TryIt.html").write_text(
                "<p>Early developer preview: install via Homebrew.</p>\n"
                "<pre>brew install ordinality</pre>\n",
                encoding="utf-8",
            )
            hits = audit_distribution_honesty(proto_dir, repo_root=repo_root)
            rules = {(h["line"], h["rule"]) for h in hits}
            self.assertIn((1, "unqualified_homebrew_claim"), rules)
            self.assertIn((2, "bare_homebrew_install"), rules)
            self.assertIn((2, "unqualified_homebrew_claim"), rules)

            # Stable-only caveat matching site/try.html:L76 and README.md:L107-L109 passes cleanly.
            (proto_dir / "TryIt.html").write_text(
                "<p><strong>Homebrew note:</strong> <code>brew tap Ordinality-Labs/tap</code> "
                "applies only to numbered stable releases published via <code>.github/workflows/release.yml</code> "
                "and is not populated for <code>v0.1.0-preview.N</code> prereleases.</p>\n"
                "<p>Homebrew installation via <code>Ordinality-Labs/tap</code> "
                "(<code>brew tap Ordinality-Labs/tap &amp;&amp; brew install ordinality</code>) "
                "is reserved for numbered stable releases.</p>\n",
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
                self.assertIn('<header class="masthead sticky">', html)
                self.assertIn('data-prototype-disclosure="static-preview"', html)
                self.assertIn("https://github.com/Ordinality-Labs/ordinality", html)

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
        self.assertEqual(shipped["aria_error_count"], 0)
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

    def test_html_dag_viewer_rejects_svg_dark_contrast_and_role_img_interactive_children(self) -> None:
        shipped_assets = (
            PROTOTYPES_DIR.parents[1]
            / "crates"
            / "pqvcs-cli-inspect"
            / "src"
            / "commands"
            / "log_export_html"
            / "assets.rs"
        )
        base_assets_text = shipped_assets.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_assets = tmp / "assets.rs"
            bad_assets.write_text(
                base_assets_text.replace("--lane-color-0: #38bdf8;", "--lane-color-0: #1e293b;")
                .replace("--run-accent-0: #93c5fd;", "--run-accent-0: #1e293b;")
                .replace("--run-pill-bg-0: #2151da;", "--run-pill-bg-0: #facc15;"),
                encoding="utf-8",
            )
            bad_html = tmp / "log_export_html.rs"
            bad_html.write_text(
                'let s = "<svg id=\\"dag-svg\\" role=\\"img\\" aria-label=\\"DAG\\">";\n'
                'let n = "<g class=\\"dag-node\\" tabindex=\\"0\\" role=\\"button\\">";\n',
                encoding="utf-8",
            )
            report = audit_html_dag_viewer(
                SUITE_CLUTTER_PATTERNS, assets_rs=bad_assets, html_rs=bad_html
            )
            self.assertFalse(report["passed"])
            # Dark --lane-color-0 and --run-accent-0 fail --bg; light --run-pill-bg-0 fails --run-pill-fg.
            self.assertGreaterEqual(report["contrast_error_count"], 3, report["contrast_errors"])
            joined_contrast = "\n".join(report["contrast_errors"])  # type: ignore[arg-type]
            self.assertIn("--lane-color-0", joined_contrast)
            self.assertIn("--run-accent-0", joined_contrast)
            self.assertIn("--run-pill-bg-0", joined_contrast)
            self.assertEqual(report["aria_error_count"], 1, report["aria_errors"])
            self.assertIn('role="img"', report["aria_errors"][0])  # type: ignore[index]
            joined_a11y = "\n".join(report["a11y_errors"])  # type: ignore[arg-type]
            self.assertIn("Ordinality Evolution DAG Viewer", joined_a11y)
            self.assertIn(".run-cluster-pill", joined_a11y)

    def test_html_dag_viewer_rejects_low_opacity_dimming_and_clipped_narrow_reflow(self) -> None:
        shipped_assets = (
            PROTOTYPES_DIR.parents[1]
            / "crates"
            / "pqvcs-cli-inspect"
            / "src"
            / "commands"
            / "log_export_html"
            / "assets.rs"
        )
        shipped_html = (
            PROTOTYPES_DIR.parents[1]
            / "crates"
            / "pqvcs-cli-inspect"
            / "src"
            / "commands"
            / "log_export_html.rs"
        )
        base_assets_text = shipped_assets.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            regressed_assets = tmp / "assets.rs"
            regressed_text = base_assets_text.replace(
                ".dag-edge.lineage-dimmed { opacity: 0.22; }",
                ".dag-node.lineage-dimmed, .dag-edge.lineage-dimmed { opacity: 0.22; }",
            ).replace(
                ".dag-edge.dimmed, .run-cluster.dimmed { opacity: 0.14; }",
                ".dag-node.dimmed, .dag-edge.dimmed, .run-cluster.dimmed { opacity: 0.14; }",
            ).replace(
                "max-height: calc(100% - 28px); overflow-y: auto;",
                "",
            ).replace(
                "grid-template-rows: minmax(280px, auto) auto; height: auto; min-height: 100%; overflow: visible;",
                "grid-template-rows: 1fr 260px;",
            )
            regressed_assets.write_text(regressed_text, encoding="utf-8")
            report = audit_html_dag_viewer(
                SUITE_CLUTTER_PATTERNS, assets_rs=regressed_assets, html_rs=shipped_html
            )
            self.assertFalse(report["passed"])
            joined_a11y = "\n".join(report["a11y_errors"])  # type: ignore[arg-type]
            self.assertIn("opacity: 0.22", joined_a11y)
            self.assertIn("opacity: 0.14", joined_a11y)
            self.assertIn(".shortcut-guide must declare max-height and overflow-y: auto", joined_a11y)
            self.assertIn("grid-template-rows: 1fr 260px", joined_a11y)
            self.assertIn("overflow: visible", joined_a11y)

    def test_html_rehearse_viewer_audit_passes_shipped_sources_and_rejects_regressions(self) -> None:
        shipped = audit_html_rehearse_viewer(SUITE_CLUTTER_PATTERNS)
        self.assertTrue(shipped["passed"], shipped)
        self.assertEqual(shipped["clutter_count"], 0)
        self.assertEqual(shipped["rgba_count"], 0)
        self.assertEqual(shipped["focus_error_count"], 0)
        self.assertEqual(shipped["contrast_error_count"], 0)
        self.assertEqual(shipped["token_error_count"], 0)
        self.assertEqual(shipped["aria_error_count"], 0)
        self.assertEqual(shipped["a11y_error_count"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_styles = tmp / "styles.rs"
            bad_views = tmp / "script_views.rs"
            bad_core = tmp / "script_core.rs"
            bad_html = tmp / "html_export.rs"
            bad_styles.write_text(
                'pub(super) const CSS: &str = r#"\n'
                ":root { --accent: #004ac6; --accent-container: #2563eb; --border: #c3c6d7; --accent-soft: rgba(219, 225, 255, 0.45); }\n"
                ".topbar { overflow: hidden; }\n"
                ".mode-tab { transition: color 0.12s; }\n"
                ".shortcut-guide { box-shadow: 0 8px 24px rgba(0, 0, 0, 0.16); }\n"
                ".g-node.dimmed { opacity: 0.22; }\n"
                '"#;\n',
                encoding="utf-8",
            )
            bad_views.write_text(
                'pub(super) const JS_VIEWS: &str = r##"\n'
                'const s = \'<svg id="rehearsal-svg" role="img" aria-label="Conflict graph">\';\n'
                '"##;\n',
                encoding="utf-8",
            )
            bad_core.write_text(
                'pub(super) const JS_CORE: &str = r#"\nfunction noop() {}\n"#;\n',
                encoding="utf-8",
            )
            bad_html.write_text('pub(crate) fn render_html() -> String { String::new() }\n', encoding="utf-8")
            bad_report = audit_html_rehearse_viewer(
                SUITE_CLUTTER_PATTERNS,
                styles_rs=bad_styles,
                views_rs=bad_views,
                core_rs=bad_core,
                html_rs=bad_html,
            )
            self.assertFalse(bad_report["passed"])
            self.assertGreaterEqual(bad_report["clutter_count"], 2)
            self.assertGreaterEqual(bad_report["rgba_count"], 2)
            self.assertGreaterEqual(bad_report["token_error_count"], 2)
            self.assertGreaterEqual(bad_report["aria_error_count"], 1)
            self.assertGreaterEqual(bad_report["a11y_error_count"], 4)

    def test_html_rehearse_viewer_audit_rejects_target_size_topbar_and_token_drift(self) -> None:
        rehearse_dir = (
            PROTOTYPES_DIR.parents[1]
            / "crates"
            / "pqvcs-cli-rehearse"
            / "src"
            / "rehearse"
        )
        base_styles = (rehearse_dir / "html_export" / "styles.rs").read_text(encoding="utf-8")
        regressed_styles = (
            base_styles.replace("--bg: #f8fafc;", "--bg: #f8f9ff;", 1)
            .replace("--surface-subtle: #f2f4f6;", "--surface-subtle: #eff4ff;", 1)
            .replace("--text: #0f172a;", "--text: #0b1c30;", 1)
            .replace("--radius-sm: 2px;", "--radius-sm: 4px;", 1)
            .replace("--radius-md: 4px;", "--radius-md: 8px;", 1)
            .replace(
                "min-height: var(--target-size-min); min-width: var(--target-size-min);\n  padding: 0 6px;",
                "min-height: 20px; padding: 0 6px;",
                1,
            )
            .replace(
                "min-height: var(--target-size-min); min-width: var(--target-size-min);\n  padding: 3px 8px;",
                "padding: 3px 8px;",
                1,
            )
            .replace("@media (min-width: 1240px)", "@media (min-width: 1400px)", 1)
            .replace("width: 2px; height: 32px; border-radius: var(--radius-sm);", "width: 2px; height: 32px; border-radius: 999px;", 1)
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_styles = Path(tmpdir) / "styles.rs"
            bad_styles.write_text(regressed_styles, encoding="utf-8")
            report = audit_html_rehearse_viewer(
                SUITE_CLUTTER_PATTERNS,
                styles_rs=bad_styles,
                views_rs=rehearse_dir / "html_export" / "script_views.rs",
                core_rs=rehearse_dir / "html_export" / "script_core.rs",
                html_rs=rehearse_dir / "html_export.rs",
            )
            self.assertFalse(report["passed"])
            joined_tokens = "\n".join(report["token_errors"])  # type: ignore[arg-type]
            for expected in ("--bg", "--surface-subtle", "--text", "--radius-sm", "--radius-md", ".splitter::after"):
                self.assertIn(expected, joined_tokens)
            joined_a11y = "\n".join(report["a11y_errors"])  # type: ignore[arg-type]
            for expected in (".deferred-clear-btn", ".copy-btn", "min-width: 1240px"):
                self.assertIn(expected, joined_a11y)

    def test_html_op_timeline_viewer_audit_passes_shipped_sources_and_rejects_regressions(self) -> None:
        shipped = audit_html_op_timeline_viewer(SUITE_CLUTTER_PATTERNS)
        self.assertTrue(shipped["passed"], shipped)
        self.assertEqual(shipped["clutter_count"], 0)
        self.assertEqual(shipped["rgba_count"], 0)
        self.assertEqual(shipped["focus_error_count"], 0)
        self.assertEqual(shipped["contrast_error_count"], 0)
        self.assertEqual(shipped["token_error_count"], 0)
        self.assertEqual(shipped["aria_error_count"], 0)
        self.assertEqual(shipped["a11y_error_count"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_styles = tmp / "styles.rs"
            bad_script = tmp / "script.rs"
            bad_html = tmp / "op_export_html.rs"
            bad_styles.write_text(
                'pub(super) const CSS: &str = r#"\n'
                ":root { --accent: #4f46e5; --bg: rgba(255,255,255,0.9); }\n"
                ".op-row { box-shadow: 0 2px 4px #000; outline: none; transition: color 0.1s; }\n"
                '"#;\n',
                encoding="utf-8",
            )
            bad_script.write_text('pub(super) const JS: &str = r#"function noop() {}"#;\n', encoding="utf-8")
            bad_html.write_text('let s = "<svg id=\\"op-rail-svg\\" role=\\"img\\">";\n', encoding="utf-8")
            bad_report = audit_html_op_timeline_viewer(
                SUITE_CLUTTER_PATTERNS, styles_rs=bad_styles, script_rs=bad_script, html_rs=bad_html
            )
            self.assertFalse(bad_report["passed"])
            self.assertGreaterEqual(bad_report["clutter_count"], 2)
            self.assertGreaterEqual(bad_report["rgba_count"], 1)
            self.assertGreaterEqual(bad_report["focus_error_count"], 2)
            self.assertGreaterEqual(bad_report["token_error_count"], 2)
            self.assertGreaterEqual(bad_report["aria_error_count"], 1)
            self.assertGreaterEqual(bad_report["a11y_error_count"], 2)

    def test_html_shared_viewer_audit_passes_shipped_sources_and_rejects_regressions(self) -> None:
        report = audit_html_shared_viewer(SUITE_CLUTTER_PATTERNS)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["clutter_count"], 0)
        self.assertEqual(report["rgba_count"], 0)
        self.assertEqual(report["focus_error_count"], 0)
        self.assertEqual(report["contrast_error_count"], 0)
        self.assertEqual(report["token_error_count"], 0)
        self.assertEqual(report["aria_error_count"], 0)
        self.assertEqual(report["a11y_error_count"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_styles = tmp / "styles.rs"
            bad_script = tmp / "script.rs"
            bad_html = tmp / "html_viewer.rs"
            bad_styles.write_text(
                'pub(crate) const BASE_CSS: &str = r#"\n'
                ":root { --accent: #4f46e5; --bg: rgba(255,255,255,0.9); }\n"
                ".btn { box-shadow: 0 2px 4px #000; outline: none; transition: color 0.1s; }\n"
                '"#;\n',
                encoding="utf-8",
            )
            bad_script.write_text('pub(crate) const BASE_JS: &str = r#"function noop() {}"#;\n', encoding="utf-8")
            bad_html.write_text('let s = "<div>bad</div>";\n', encoding="utf-8")
            bad_report = audit_html_shared_viewer(
                SUITE_CLUTTER_PATTERNS, styles_rs=bad_styles, script_rs=bad_script, html_rs=bad_html
            )
            self.assertFalse(bad_report["passed"])
            self.assertGreaterEqual(bad_report["clutter_count"], 2)
            self.assertGreaterEqual(bad_report["rgba_count"], 1)
            self.assertGreaterEqual(bad_report["focus_error_count"], 2)
            self.assertGreaterEqual(bad_report["token_error_count"], 2)
            self.assertGreaterEqual(bad_report["a11y_error_count"], 2)

    def test_auto_discovery_passive_panel_and_checkbox_target_size_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "b.css").write_text("", encoding="utf-8")
            (tmp / "a.css").write_text("", encoding="utf-8")
            (tmp / "z.js").write_text("", encoding="utf-8")
            (tmp / "m.js").write_text("", encoding="utf-8")
            self.assertEqual(discover_prototype_files(tmp, "*.css"), ("a.css", "b.css"))
            self.assertEqual(discover_prototype_files(tmp, "*.js"), ("m.js", "z.js"))

        good_tokens = ":root { --target-size-min: 24px; }\n"
        base_styles = (
            ".code-line-picker { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
            ".json-field-btn { min-height: var(--target-size-min); }\n"
            ".meta-value-btn { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
            ".meta-link { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
        )
        shrunk_checkbox_css = (
            base_styles
            + '.pr-option-label input[type="checkbox"] { width: 15px; height: 15px; }\n'
            + ".hunk-select-checkbox { width: 14px; height: 14px; }\n"
        )
        errors = audit_target_size_rules(good_tokens, shrunk_checkbox_css)
        joined = "\n".join(errors)
        self.assertEqual(len(errors), 4, errors)
        self.assertIn('.pr-option-label input[type="checkbox"]', joined)
        self.assertIn(".hunk-select-checkbox", joined)

        fixed_checkbox_css = (
            base_styles
            + '.pr-option-label input[type="checkbox"] { width: var(--target-size-min, 24px); height: var(--target-size-min, 24px); }\n'
            + ".hunk-select-checkbox { width: var(--target-size-min, 24px); height: var(--target-size-min, 24px); }\n"
        )
        self.assertEqual(audit_target_size_rules(good_tokens, fixed_checkbox_css), [])

        # Scoped and compound selector overrides below 24px must be rejected regardless of order.
        override_css = (
            "#view-offline-proofs .json-field-btn { min-height: 20px; }\n"
            + base_styles
            + ".meta-link.meta-link-secondary { height: 18px; }\n"
            + "#proof-detail-meta .meta-value-btn { min-width: 16px; }\n"
            + ".meta-link svg { width: 12px; height: 12px; }\n"
        )
        override_errors = audit_target_size_rules(good_tokens, override_css)
        joined_overrides = "\n".join(override_errors)
        self.assertEqual(len(override_errors), 3, override_errors)
        self.assertIn("#view-offline-proofs .json-field-btn", joined_overrides)
        self.assertIn("20px", joined_overrides)
        self.assertIn(".meta-link.meta-link-secondary", joined_overrides)
        self.assertIn("18px", joined_overrides)
        self.assertIn("#proof-detail-meta .meta-value-btn", joined_overrides)
        self.assertIn("16px", joined_overrides)

        # Missing metadata rules must be rejected.
        missing_meta_css = (
            ".code-line-picker { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
            ".json-field-btn { min-height: var(--target-size-min); }\n"
        )
        missing_meta_errors = audit_target_size_rules(good_tokens, missing_meta_css)
        joined_missing = "\n".join(missing_meta_errors)
        self.assertIn(".meta-value-btn", joined_missing)
        self.assertIn(".meta-link", joined_missing)

        # Passive data-view-panel without interactive controls or JS binding must fail.
        passive_panel = '<section data-view-panel="pr-workbench"><div id="pr-workbench-root"></div></section>'
        self.assertFalse(is_core_view_covered("pr-workbench", 'data-view-panel="pr-workbench"', passive_panel, ""))
        self.assertFalse(
            is_core_view_covered(
                "pr-workbench",
                'data-view-panel="pr-workbench"',
                passive_panel,
                "var el = document.getElementById('pr-workbench-root'); el.textContent = 'static';",
            )
        )
        self.assertTrue(
            is_core_view_covered(
                "pr-workbench",
                'data-view-panel="pr-workbench"',
                passive_panel,
                "var el = document.getElementById('pr-workbench-root'); el.innerHTML = '<button>Merge</button>';",
            )
        )

    def test_workbench_control_border_contrast_audit_and_regressions(self) -> None:
        tokens_path = PROTOTYPES_DIR / "tokens.css"
        tokens_text = tokens_path.read_text(encoding="utf-8")
        style_sources = {
            "workbench-extensions.css": (PROTOTYPES_DIR / "workbench-extensions.css").read_text(encoding="utf-8"),
            "pr-workbench-readouts.css": (PROTOTYPES_DIR / "pr-workbench-readouts.css").read_text(encoding="utf-8"),
        }

        # --control-border meets WCAG 2.2 SC 1.4.11 (>= 3.0:1) on light surfaces.
        token_report = audit_token_contrast(
            tokens_path,
            pairs=(
                ("--control-border", "--surface", 3.0),
                ("--control-border", "--panel", 3.0),
                ("--control-border", "--canvas", 3.0),
            ),
        )
        self.assertTrue(token_report["passed"], token_report)
        self.assertEqual(token_report["error_count"], 0)
        self.assertAlmostEqual(contrast_ratio("#64748B", "#F7F9FB"), 4.51, places=2)
        self.assertAlmostEqual(contrast_ratio("#64748B", "#FFFFFF"), 4.76, places=2)
        self.assertAlmostEqual(contrast_ratio("#64748B", "#F8FAFC"), 4.55, places=2)

        # Shipped workbench-extensions.css and pr-workbench-readouts.css pass
        # control border contrast checks and do not flag static containers using var(--border).
        self.assertEqual(audit_control_border_contrast(tokens_text, style_sources), [])

        # Reverting any of the three interactive selectors to var(--border-strong) must fail.
        for stylesheet, selector in (
            ("pr-workbench-readouts.css", ".pr-comments-input"),
            ("workbench-extensions.css", ".wc-ref-input"),
            ("workbench-extensions.css", ".wc-history-popover"),
        ):
            source_css = style_sources[stylesheet]
            block_start = source_css.index(f"{selector} {{")
            block_end = source_css.index("}", block_start)
            bad_block = source_css[block_start:block_end].replace(
                "var(--control-border)", "var(--border-strong)", 1
            )
            regressed_sources = dict(style_sources)
            regressed_sources[stylesheet] = source_css[:block_start] + bad_block + source_css[block_end:]
            errors = audit_control_border_contrast(tokens_text, regressed_sources)
            self.assertGreaterEqual(len(errors), 3, f"expected contrast failure for {selector}: {errors}")
            self.assertTrue(all(selector in err for err in errors), errors)
            self.assertTrue(all("--border-strong" in err for err in errors), errors)

        # Static containers on var(--border) must never be flagged.
        static_only = (
            ".pr-comments-panel { border: 1px solid var(--border); }\n"
            ".rehearsal-plan-box { border: 1px solid var(--border); }\n"
            ".pr-comments-input { border: 1px solid var(--control-border); }\n"
            ".wc-ref-input { border: 1px solid var(--control-border); }\n"
            ".wc-history-popover { border: 1px solid var(--control-border); }\n"
        )
        self.assertEqual(audit_control_border_contrast(tokens_text, static_only), [])


if __name__ == "__main__":
    unittest.main()
