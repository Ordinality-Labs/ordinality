#!/usr/bin/env python3
"""Unit tests for docs/prototypes/prototype_audit.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROTOTYPES_DIR = Path(__file__).resolve().parent
_LEGACY_TOKEN = "s" + "or"

from docs.prototypes.prototype_audit import (
    APP_SCRIPT_FILES,
    APP_STYLE_FILES,
    read_prototype_sources,
    ASSET_FILES,
    StructuralA11yParser,
    audit,
    audit_cli_commands,
    audit_core_suite_structure,
    audit_forbidden_crypto,
    audit_home_workbench,
    audit_html_icon_and_wordmark_a11y,
    audit_html_text,
    audit_inline_styles,
    audit_page_structural_a11y,
    audit_prototype_html_a11y,
    audit_readme_anchors,
    audit_target_size_rules,
    audit_token_contrast,
    audit_walkthrough_chrome_css,
    audit_walkthrough_pages,
    audit_walkthrough_structural_a11y,
    collect_css_files,
    collect_html_files,
    contrast_ratio,
    github_heading_slugs,
    is_core_view_covered,
    load_ord_cli_schema,
    main,
    run_audit,
    validate_ord_command,
)
from docs.prototypes.prototype_audit_a11y import (
    audit_html_label_in_name,
    audit_html_prohibited_generic_aria,
    audit_js_prohibited_generic_aria,
)
from docs.prototypes.test_prototype_cli_audit import TestPrototypeCliAuditRegressions  # noqa: F401
from docs.prototypes.test_pr_workbench_and_cli_coverage import TestPrWorkbenchAndCliCoverage  # noqa: F401


class PrototypeAuditTest(unittest.TestCase):
    _shipped_audit_report: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls._shipped_audit_report = audit()

    def test_shipped_1280px_prototypes_have_zero_clutter_and_zero_legacy_naming(self) -> None:
        results, total_clutter, total_legacy_naming, total_unshipped = run_audit([PROTOTYPES_DIR])
        rel_paths = [res.path.relative_to(PROTOTYPES_DIR).as_posix() for res in results]
        self.assertEqual(
            rel_paths,
            [
                "Home.html",
                "HowItWorks.html",
                "TryIt.html",
                "index.html",
            ],
        )
        self.assertEqual(total_clutter, 0)
        self.assertEqual(total_legacy_naming, 0)
        self.assertEqual(total_unshipped, 0)
        with patch("docs.prototypes.prototype_audit.audit", return_value=self._shipped_audit_report):
            self.assertEqual(main([str(PROTOTYPES_DIR)]), 0)

    def test_core_workflow_prototype_suite_passes_audit(self) -> None:
        report = self._shipped_audit_report
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["core_view_prototype_coverage"]["covered"], 12)
        self.assertEqual(report["core_view_prototype_coverage"]["total"], 12)
        self.assertEqual(report["core_view_prototype_coverage"]["percent"], 100.0)
        for expected_view in (
            "working-copy",
            "pr-workbench",
            "rehearsal-matrix",
            "agent-guardrails",
            "op-diff-evolog",
            "key-trust-blame",
            "hosted-policy-gates",
        ):
            self.assertIn(expected_view, report["core_view_prototype_coverage"]["views"])
        self.assertEqual(report["legacy_naming_count"], 0)
        self.assertEqual(report["honesty_violation_count"], 0)
        self.assertEqual(report["decorative_clutter_count"], 0)
        self.assertEqual(report["a11y_error_count"], 0)
        self.assertEqual(report["contrast_error_count"], 0)
        self.assertEqual(report["crypto_violation_count"], 0)
        self.assertEqual(report["cli_error_count"], 0)
        self.assertEqual(report["staging_violation_count"], 0)
        self.assertGreater(report["cli_commands"]["checked_command_count"], 0)
        self.assertIn("tokens.css", ASSET_FILES)
        self.assertTrue({"pr-workbench.css", "workbench-controls.css"}.issubset(APP_STYLE_FILES))
        self.assertTrue({"pr-workbench.js", "hunk-selection.js"}.issubset(APP_SCRIPT_FILES))
        with patch("docs.prototypes.prototype_audit.audit", return_value=self._shipped_audit_report):
            self.assertEqual(main(["--json"]), 0)

    def test_cli_command_drawer_coverage_requires_interactive_controls(self) -> None:
        passive_html = '<aside id="cli-drawer"><button id="close-cli-btn">Close</button></aside>'
        self.assertFalse(
            is_core_view_covered("cli-command-drawer", 'id="cli-drawer"', passive_html, "")
        )
        interactive_html = (
            '<aside id="cli-drawer">'
            '<button id="cli-filter-btn">Filter</button>'
            '<button id="cli-clear-btn">Clear</button>'
            '<div id="cli-quick-chips"></div>'
            '<input id="cli-command-input">'
            '<button id="cli-run-btn">Run</button>'
            "</aside>"
        )
        interactive_js = "var cls = 'cli-replay-btn cli-copy-btn';"
        self.assertTrue(
            is_core_view_covered(
                "cli-command-drawer", 'id="cli-drawer"', interactive_html, interactive_js
            )
        )
        self.assertFalse(
            is_core_view_covered("cli-command-drawer", 'id="cli-drawer"', interactive_html, "")
        )
        self.assertFalse(is_core_view_covered("demo", 'data-view-panel="demo"', '<section data-view-panel="demo"><p>Static</p></section>', ""))
        self.assertTrue(is_core_view_covered("demo", 'data-view-panel="demo"', '<section data-view-panel="demo"><button>Go</button></section>', ""))

    def test_rejects_each_decorative_clutter_class(self) -> None:
        cases = [
            ("backdrop-blur", '<header class="bg-white/80 backdrop-blur-xl"></header>'),
            ("animate-pulse-dot", '<span class="animate-pulse-dot"></span>'),
            ("bg-hero-aura", '<section class="bg-hero-aura"></section>'),
            ("shadow-2xl", '<div class="shadow-2xl"></div>'),
        ]
        for key, snippet in cases:
            with self.subTest(clutter=key):
                res = audit_html_text(Path("sample.html"), snippet)
                self.assertEqual(res.clutter_counts[key], 1)
                self.assertEqual(res.clutter_total, 1)

    def test_rejects_legacy_naming_and_unshipped_claims(self) -> None:
        snippet = f"""
        <code>{_LEGACY_TOKEN} init</code>
        <code>{_LEGACY_TOKEN} forge --port 8080</code>
        <h3>CNSA 2.0 Strict</h3>
        """
        res = audit_html_text(Path("legacy.html"), snippet)
        self.assertEqual(res.legacy_naming, 2)
        self.assertEqual(res.unshipped_counts["forge-server"], 1)
        self.assertEqual(res.unshipped_counts["unverified-compliance"], 1)

    def test_rejects_outdated_crypto_primitives_in_html_and_home_workbench(self) -> None:
        html_cases = [
            ("Ed25519", "<dt>Ed25519 Signature Status</dt>"),
            ("BLAKE3", "<span>BLAKE3 tree hash match</span>"),
            ("b3:", "<code>b3:9a1c4f02e8d1a7b6</code>"),
        ]
        for label, snippet in html_cases:
            with self.subTest(html_primitive=label):
                res = audit_html_text(Path("outdated.html"), snippet)
                self.assertEqual(res.unshipped_counts["outdated-crypto"], 1)
                self.assertEqual(res.unshipped_total, 1)

        # Ensure hex strings and CSS colors do not trigger false positives for b3:
        safe_snippet = (
            '<div style="color: #b3b3b3;">'
            "<code>sha384:deadb3:1234</code>"
            "<span>ML-DSA-87 + ECDSA P-384</span>"
            "</div>"
        )
        safe_res = audit_html_text(Path("safe.html"), safe_snippet)
        self.assertEqual(safe_res.unshipped_counts["outdated-crypto"], 0)
        self.assertEqual(safe_res.unshipped_total, 0)

        # Verify audit_home_workbench rejects Ed25519, BLAKE3, and b3: in Home workbench files
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text(
                '<select id="repo-selector"></select>'
                '<input id="command-palette-input">'
                '<ul id="file-tree-list"></ul>'
                '<div id="diff-container"></div>'
                '<button class="ord-verb-btn"></button>'
                '<svg id="dag-svg"></svg>'
                '<input id="timeline-scrubber">',
                encoding="utf-8",
            )
            (tmp / "home-fixtures.js").write_text(
                "const rev = { proofDigest: 'b3:9a1c4f02e8d1a7b6' };\n",
                encoding="utf-8",
            )
            (tmp / "home-workbench.js").write_text(
                "const msg = 'Proof OK (offline): Ed25519 signature + BLAKE3 tree digest';\n",
                encoding="utf-8",
            )
            report = audit_home_workbench(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["honesty_violation_count"], 3)

    def test_home_workbench_replaces_canned_swaps_with_direct_controls(self) -> None:
        report = audit_home_workbench(PROTOTYPES_DIR)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["canned_swap_count"], 0)
        self.assertEqual(report["direct_controls_missing"], [])
        self.assertEqual(report["decorative_clutter_count"], 0)
        self.assertEqual(report["legacy_naming_count"], 0)
        self.assertEqual(report["honesty_violation_count"], 0)

    def test_home_workbench_rejects_reintroduced_canned_swaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text(
                '<button class="sim-tab"></button><button id="graph-toggle-btn"></button>',
                encoding="utf-8",
            )
            (tmp / "home-fixtures.js").write_text("const x = 1;\n", encoding="utf-8")
            (tmp / "home-workbench.js").write_text("var simData = {};\n", encoding="utf-8")
            report = audit_home_workbench(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["canned_swap_count"], 3)
            self.assertGreater(len(report["direct_controls_missing"]), 0)

    def test_main_raises_assertion_error_when_clutter_or_legacy_naming_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "Bad.html"
            bad.write_text(
                f'<div class="backdrop-blur-md shadow-2xl">{_LEGACY_TOKEN} status</div>',
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                main([str(bad)])

    def test_live_announcer_wired_across_all_active_prototypes(self) -> None:
        self.assertTrue((PROTOTYPES_DIR / "live-announcer.js").exists())
        index_html = (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn("live-announcer.js", index_html, "index.html must include live-announcer.js")
        for name in ("HowItWorks.html", "TryIt.html"):
            html = (PROTOTYPES_DIR / name).read_text(encoding="utf-8")
            self.assertIn('role="status"', html, f"{name} must include accessible status regions")
        report = self._shipped_audit_report
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["a11y_error_count"], 0)

    def test_shipped_tokens_meet_wcag_aa_contrast_minimums(self) -> None:
        report = audit_token_contrast(PROTOTYPES_DIR / "tokens.css")
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["error_count"], 0)
        self.assertGreater(report["checked_count"], 0)
        self.assertAlmostEqual(contrast_ratio("#526075", "#FFFFFF"), 6.39, places=2)
        self.assertAlmostEqual(contrast_ratio("#526075", "#F2F4F6"), 5.79, places=2)
        self.assertAlmostEqual(contrast_ratio("#15803D", "#F0FDF4"), 4.79, places=2)
        self.assertAlmostEqual(contrast_ratio("#B91C1C", "#FEF2F2"), 5.91, places=2)
        self.assertAlmostEqual(contrast_ratio("#3B66E0", "#FFFFFF"), 5.04, places=2)
        self.assertAlmostEqual(contrast_ratio("#3B66E0", "#EEF2FF"), 4.51, places=2)
        self.assertAlmostEqual(contrast_ratio("#3B66E0", "#DCE1FF"), 3.91, places=2)
        self.assertAlmostEqual(contrast_ratio("#3B66E0", "#F8FAFC"), 4.82, places=2)
        self.assertAlmostEqual(contrast_ratio("#475569", "#F2F4F6"), 6.87, places=2)
        self.assertAlmostEqual(contrast_ratio("#DC2626", "#FEF2F2"), 4.41, places=2)
        self.assertAlmostEqual(contrast_ratio("#DC2626", "#F8FAFC"), 4.62, places=2)
        self.assertAlmostEqual(contrast_ratio("#991B1B", "#FEF2F2"), 7.60, places=2)
        checked_pairs = {(pair["fg"], pair["bg"]) for pair in report["pairs"]}
        for required_pair in (
            ("--control-border", "--surface"),
            ("--control-border", "--panel"),
            ("--control-border", "--canvas"),
            ("--reverted-fg", "--reverted-bg"), ("--reverted-num", "--reverted-bg"),
            ("--reverted-label", "--canvas"), ("--reverted-dot-stroke", "--reverted-dot-bg"),
            ("--reverted-dot-stroke", "--canvas"), ("--reverted-dot-mark", "--reverted-dot-bg"),
        ):
            self.assertIn(required_pair, checked_pairs)

    def test_rejects_low_contrast_accent_border_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_tokens = Path(tmpdir) / "tokens.css"
            bad_tokens.write_text(
                ":root {\n"
                "  --panel: #FFFFFF;\n"
                "  --accent-tint: #EEF2FF;\n"
                "  --accent-fixed: #DCE1FF;\n"
                "  --canvas: #F8FAFC;\n"
                "  --accent-border: #93B4FF;\n"
                "}\n",
                encoding="utf-8",
            )
            report = audit_token_contrast(
                bad_tokens,
                pairs=(
                    ("--accent-border", "--panel", 3.0),
                    ("--accent-border", "--accent-tint", 3.0),
                    ("--accent-border", "--accent-fixed", 3.0),
                    ("--accent-border", "--canvas", 3.0),
                ),
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 4)
            self.assertTrue(all("--accent-border" in err for err in report["errors"]))

    def test_rejects_sub_wcag_aa_contrast_token_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_tokens = Path(tmpdir) / "tokens.css"
            bad_tokens.write_text(
                ":root {\n"
                "  --panel: #FFFFFF;\n"
                "  --surface-low: #F2F4F6;\n"
                "  --line-num: #94A3B8;\n"
                "  --ink-subtle: #64748B;\n"
                "}\n",
                encoding="utf-8",
            )
            report = audit_token_contrast(
                bad_tokens,
                pairs=(
                    ("--line-num", "--panel", 4.5),
                    ("--ink-subtle", "--surface-low", 4.5),
                ),
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 2)
            self.assertTrue(any("--line-num" in err for err in report["errors"]))
            self.assertTrue(any("--ink-subtle" in err for err in report["errors"]))

    def test_rejects_missing_contrast_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            incomplete_tokens = Path(tmpdir) / "tokens.css"
            incomplete_tokens.write_text(":root { --panel: #FFFFFF; }\n", encoding="utf-8")
            report = audit_token_contrast(
                incomplete_tokens,
                pairs=(("--line-num", "--panel", 4.5),),
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["error_count"], 1)
            self.assertIn("--line-num", report["errors"][0])

    def test_rejects_forbidden_secondary_crypto_tokens_recursively(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text(
                "<p>Verified with ML-DSA-87 + ECDSA P-384 and SHA-384.</p>\n",
                encoding="utf-8",
            )
            clean_report = audit_forbidden_crypto(tmp)
            self.assertTrue(clean_report["passed"], clean_report)
            self.assertEqual(clean_report["violation_count"], 0)

            nested = tmp / "action-log-workbench"
            nested.mkdir()
            (nested / "index.html").write_text(
                "<span>Ed25519 Signature Status</span>\n"
                "<code>blake3:8f2a9c41</code>\n"
                "<code>b3:deadbeef</code>\n"
                "<p>Uses ed25519-dalek and BLAKE3.</p>\n",
                encoding="utf-8",
            )
            bad_report = audit_forbidden_crypto(tmp)
            self.assertFalse(bad_report["passed"])
            self.assertGreaterEqual(bad_report["violation_count"], 5)
            files_hit = {v["file"] for v in bad_report["violations"]}
            self.assertIn("action-log-workbench/index.html", files_hit)

    def test_rejects_invalid_ord_cli_commands_and_accepts_shipped_commands(self) -> None:
        global_flags, commands = load_ord_cli_schema()
        invalid_commands = [
            "ord resolve --3way",
            "ord proof verify --offline .ord/proofs/pcc_8f2a9c41.ocp",
            "ord git sync --dry-run c_8f2a9c41",
            "ord git sync c_8f2a9c41",
            "ord git park c_8f2a9c41",
            "ord diff --bridge c_8f2a9c41",
            "ord log --bridge",
            "ord log --limit 20",
            "ord agent run --warrant",
            "ord undo --dry-run op_91f4c2",
            "ord undo --run",
        ]
        for cmd in invalid_commands:
            with self.subTest(invalid_cmd=cmd):
                err = validate_ord_command(cmd, global_flags, commands)
                self.assertIsNotNone(err, f"Expected `{cmd}` to be rejected")

        valid_commands = [
            "ord init --git",
            "ord status --json",
            "ord resolve --show",
            "ord resolve --take ours src/auth/token.rs",
            "ord resolve --mark-resolved src/auth/token.rs",
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers",
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --json",
            "ord git mapping",
            "ord git sync",
            "ord diff -r c_8f2a9c41",
            "ord log --all",
            "ord log -n 20",
            'ord agent --scope "src/auth/*" -- claude "update ttl clock"',
            "ord undo --dry-run --op op_91f4c2",
            "ord undo --run 8f2a",
        ]
        for cmd in valid_commands:
            with self.subTest(valid_cmd=cmd):
                err = validate_ord_command(cmd, global_flags, commands)
                self.assertIsNone(err, f"Expected `{cmd}` to be accepted, got: {err}")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            nested = tmp / "action-log-workbench"
            nested.mkdir()
            (nested / "index.html").write_text(
                '<code>ord resolve --3way</code>\n'
                '<button data-ord-cmd="ord git park c_8f2a9c41">Park</button>\n',
                encoding="utf-8",
            )
            cli_report = audit_cli_commands(tmp)
            self.assertFalse(cli_report["passed"])
            self.assertEqual(cli_report["error_count"], 2)

    def test_home_workbench_rejects_git_staging_ui_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text(
                '<select id="repo-selector"></select>'
                '<input id="command-palette-input" />'
                '<ul id="file-tree-list"></ul>'
                '<div id="diff-container"></div>'
                '<button class="ord-verb-btn"></button>'
                '<g class="dag-node"></g>'
                '<input id="timeline-scrubber" />'
                '<span id="staged-counter">1/3 staged</span>'
                '<input class="stage-checkbox" type="checkbox" />'
                '<button>Stage Hunk</button>',
                encoding="utf-8",
            )
            (tmp / "home-fixtures.js").write_text("const staged = true;\n", encoding="utf-8")
            (tmp / "home-workbench.js").write_text("const label = 'Unstage Hunk';\n", encoding="utf-8")
            report = audit_home_workbench(tmp)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["staging_violation_count"], 5)

    def test_walkthrough_pages_pass_offline_nav_and_disclosure_audit(self) -> None:
        report = audit_walkthrough_pages(PROTOTYPES_DIR)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["pages_checked"], 3)
        self.assertEqual(report["pages_expected"], 3)
        self.assertEqual(report["external_cdn_count"], 0)
        self.assertEqual(report["nav_error_count"], 0)
        self.assertEqual(report["disclosure_error_count"], 0)

        for p in ("HowItWorks.html", "TryIt.html"):
            self.assertNotIn("ord-walkthrough-bar", (PROTOTYPES_DIR / p).read_text(encoding="utf-8"))
        self.assertIn("index.html#working-copy", (PROTOTYPES_DIR / "Home.html").read_text(encoding="utf-8"))
        self.assertIn('id="mobile-nav-drawer"', (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8"))

    def test_recursive_discovery_and_external_asset_or_keyframes_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            nested = tmp / "nested"
            nested.mkdir()
            bad_html = nested / "leak.html"
            bad_html.write_text(
                '<link rel="stylesheet" href="https://example.com/theme.css">'
                '<script src="http://example.com/app.js"></script>'
                '<style>@keyframes fadeSlide { from { opacity: 0; } to { opacity: 1; } }</style>',
                encoding="utf-8",
            )
            nested_css = nested / "extra.css"
            nested_css.write_text("body { box-shadow: 0 2px 4px #000; }\n", encoding="utf-8")

            discovered_html = collect_html_files([tmp])
            discovered_css = collect_css_files([tmp])
            self.assertEqual(discovered_html, [bad_html])
            self.assertEqual(discovered_css, [nested_css])

            results, total_clutter, _, _ = run_audit([tmp])
            self.assertEqual(len(results), 1)
            self.assertGreaterEqual(total_clutter, 3)
            self.assertEqual(results[0].clutter_counts["external_link_asset"], 1)
            self.assertEqual(results[0].clutter_counts["external_script_tag"], 1)
            self.assertEqual(results[0].clutter_counts["css_keyframes"], 1)
            with self.assertRaises(AssertionError):
                main([str(tmp)])

    def test_core_suite_structural_a11y_checks_pass_on_shipped_files(self) -> None:
        html_text = (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8")
        app_js_text = read_prototype_sources(APP_SCRIPT_FILES)
        layout_css_text = (PROTOTYPES_DIR / "workbench-layout.css").read_text(encoding="utf-8")
        errors = audit_core_suite_structure(html_text, app_js_text, layout_css_text)
        self.assertEqual(errors, [], errors)

    def test_core_suite_structural_a11y_rejects_regressions(self) -> None:
        bad_html = """<!DOCTYPE html>
        <html lang="en"><body>
          <header><a href="#top">Brand</a><nav aria-label="Empty"><span>crumb</span></nav></header>
          <main>
            <section class="view-panel" data-view-panel="demo">
              <h2 class="section-label">Heading without H1</h2>
              <div class="section-label">Fake Heading</div>
              <span class="section-label">Fake Span Heading</span>
              <h4>Skipped Level</h4>
            </section>
          </main>
        </body></html>
        """
        bad_js = """
        function switchView(name) {
          state.activeView = name;
        }
        var dynamic = '<div class="section-label">DYNAMIC</div>';
        """
        bad_css = ".other { display: block; }"
        errors = audit_core_suite_structure(bad_html, bad_js, bad_css)
        joined = "\n".join(errors)
        self.assertIn("skip-link", joined)
        self.assertIn('id="main-content"', joined)
        self.assertIn("linkless <nav>", joined)
        self.assertIn("non-heading .section-label", joined)
        self.assertIn("must contain exactly 1 <h1>", joined)
        self.assertIn("skips heading level", joined)
        self.assertIn("document.title", joined)
        self.assertIn("dynamic .section-label", joined)
        self.assertIn(".sr-only", joined)

    def test_core_suite_structural_a11y_rejects_table_and_aria_state_regressions(self) -> None:
        bad_html = """<!DOCTYPE html>
        <html lang="en"><body>
          <a class="skip-link" href="#main-content">Skip</a>
          <main id="main-content" tabindex="-1">
            <section class="view-panel" data-view-panel="demo">
              <h1>Demo</h1>
              <div id="agent-status-filters">
                <button type="button" class="status-chip-btn is-active" data-run-status="all">All</button>
              </div>
              <button type="button" id="agent-mode-diff-btn">Unified Diff</button>
              <button type="button" id="agent-mode-stat-btn" aria-pressed="maybe">File Stat</button>
              <table class="blame-table">
                <thead><tr><th>Ln</th><th>Rev</th></tr></thead>
                <tbody></tbody>
              </table>
            </section>
          </main>
        </body></html>
        """
        bad_js = """
        function switchView(name) {
          document.title = name;
        }
        function renderRehearsalMatrix() {
          var tableEl = document.getElementById('rehearsal-matrix-table');
          tableEl.innerHTML = '<thead><tr><th>Pair</th></tr></thead>';
        }
        """
        errors = audit_core_suite_structure(bad_html, bad_js)
        joined = "\n".join(errors)
        self.assertIn("must include a non-empty <caption>", joined)
        self.assertIn("missing a valid scope attribute", joined)
        self.assertIn("static filter/mode button(s) missing valid aria-pressed", joined)
        self.assertIn("OrdAriaState.syncPressedGroup", joined)
        self.assertIn("OrdAriaState.syncCurrentGroup", joined)
        self.assertIn("#rehearsal-matrix-table markup must include a <caption>", joined)
        self.assertIn('scope="col" and scope="row"', joined)

    def test_structural_parser_detects_nested_aside_and_div_in_button(self) -> None:
        bad_html = """<html><body>
          <main id="main-content" tabindex="-1">
            <aside><button type="button"><div>Bad</div><h2>Heading</h2><p>Para</p></button></aside>
          </main>
        </body></html>"""
        parser = StructuralA11yParser()
        parser.feed(bad_html)
        self.assertEqual(parser.aside_in_main_count, 1)
        self.assertEqual(parser.div_in_button_count, 1)
        self.assertEqual([tag for _, tag in parser.invalid_button_children], ["div", "h2", "p"])

    def test_walkthrough_pages_pass_structural_a11y_and_shared_skip_link_css(self) -> None:
        errors = audit_walkthrough_structural_a11y(PROTOTYPES_DIR)
        self.assertEqual(errors, [], errors)

        walkthrough_css = (PROTOTYPES_DIR / "walkthrough-chrome.css").read_text(encoding="utf-8")
        self.assertEqual(audit_walkthrough_chrome_css(walkthrough_css), [])

        try_it_html = (PROTOTYPES_DIR / "TryIt.html").read_text(encoding="utf-8")
        parser = StructuralA11yParser()
        parser.feed(try_it_html)
        for btn_id in ("tab-prebuilt", "tab-container", "tab-source", "copy", "run-cmd-btn"):
            self.assertIn(btn_id, parser.buttons_by_id)
        how_html = (PROTOTYPES_DIR / "HowItWorks.html").read_text(encoding="utf-8")
        how_parser = StructuralA11yParser()
        how_parser.feed(how_html)
        for btn_id in ("wf-profile-composite", "wf-profile-strict", "wf-proof-tamper", "wf-proof-scope"):
            self.assertIn(btn_id, how_parser.buttons_by_id)
        self.assertIn('id="wf-proof-json"', how_html)

    def test_walkthrough_structural_a11y_rejects_missing_skip_link_bad_button_and_static_copy_label(
        self,
    ) -> None:
        bad_page = """<!DOCTYPE html>
        <html lang="en"><body>
          <header><a href="Home.html">Brand</a></header>
          <main class="ord-main">
            <button type="button" class="stage-card">
              <div class="ord-row-between"><span>Stage 1</span></div>
              <h2 class="ord-h3">Auto-snapshot first</h2>
              <p class="ord-body-sm">Description</p>
            </button>
            <button id="qs-copy-btn" type="button" aria-label="Copy commands"><span>Copy</span></button>
            <pre class="ord-pre">git clone https://github.com/Ordinality-Labs/ordinality.git</pre>
          </main>
        </body></html>
        """
        errors = audit_page_structural_a11y("HowItWorks.html", bad_page)
        joined = "\n".join(errors)
        self.assertIn("skip-link", joined)
        self.assertIn('id="main-content"', joined)
        self.assertIn("nested inside <button>", joined)
        self.assertIn("<div>", joined)
        self.assertIn("<h2>", joined)
        self.assertIn("<p>", joined)
        self.assertIn("#qs-copy-btn", joined)
        self.assertIn("pre.ord-pre", joined)
        self.assertIn('tabindex="0"', joined)
        self.assertIn('role="region"', joined)
        self.assertIn("aria-label", joined)

        css_errors = audit_walkthrough_chrome_css(".sr-only { position: absolute; }")
        css_joined = "\n".join(css_errors)
        self.assertIn(".skip-link", css_joined)
        self.assertIn(".skip-link:focus", css_joined)
        self.assertIn(".skip-link:focus-visible", css_joined)
        self.assertIn('main[tabindex="-1"]:focus', css_joined)
        self.assertIn(".ord-pre:focus-visible", css_joined)

    def test_shipped_prototypes_pass_icon_ligature_and_wordmark_a11y(self) -> None:
        self.assertEqual(audit_prototype_html_a11y(PROTOTYPES_DIR), [])
        walkthrough_css = (PROTOTYPES_DIR / "walkthrough-chrome.css").read_text(encoding="utf-8")
        self.assertIn(".sr-only", walkthrough_css)
        for name in ("HowItWorks.html", "TryIt.html"):
            html = (PROTOTYPES_DIR / name).read_text(encoding="utf-8")
            self.assertIn('alt="">Ordinality</a>', html, name)
            self.assertNotIn(">rdinality<", html, name)

    def test_rejects_unhidden_material_symbols_ligatures_and_allows_accessible_icons(self) -> None:
        bad_html = (
            '<a href="TryIt.html">Try Locally '
            '<span class="material-symbols-outlined">arrow_forward</span></a>\n'
            '<button><span class="material-symbols-outlined" aria-hidden="false">bolt</span></button>\n'
            '<span class="material-symbols-outlined" role="img">info</span>\n'
        )
        errors = audit_html_icon_and_wordmark_a11y("Sample.html", bad_html)
        self.assertEqual(len(errors), 3, errors)
        for err in errors:
            self.assertIn("material-symbols-outlined", err)

        good_html = (
            '<a href="TryIt.html">Try Locally '
            '<span class="material-symbols-outlined" aria-hidden="true">arrow_forward</span></a>\n'
            '<span class="material-symbols-outlined" role="img" aria-label="Verified">check_circle</span>\n'
        )
        self.assertEqual(audit_html_icon_and_wordmark_a11y("Sample.html", good_html), [])

    def test_rejects_truncated_rdinality_wordmarks_and_accepts_sr_only_wordmark(self) -> None:
        truncated_html = (
            '<span class="ord-brand-wordmark">'
            '<svg aria-hidden="true"></svg>'
            "<span>rdinality</span>"
            "</span>"
        )
        errors = audit_html_icon_and_wordmark_a11y("Wordmark.html", truncated_html)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any('missing aria-hidden="true"' in err for err in errors))
        self.assertTrue(any('<span class="sr-only">Ordinality</span>' in err for err in errors))

        missing_sr_only = (
            '<span class="ord-brand-wordmark">'
            '<svg aria-hidden="true"></svg>'
            '<span aria-hidden="true">rdinality</span>'
            "</span>"
        )
        sr_errors = audit_html_icon_and_wordmark_a11y("Wordmark.html", missing_sr_only)
        self.assertEqual(len(sr_errors), 1, sr_errors)
        self.assertIn('<span class="sr-only">Ordinality</span>', sr_errors[0])

        unhidden_rdinality = (
            '<span class="ord-brand-wordmark">'
            '<span class="sr-only">Ordinality</span>'
            '<svg aria-hidden="true"></svg>'
            "<span>rdinality</span>"
            "</span>"
        )
        hidden_errors = audit_html_icon_and_wordmark_a11y("Wordmark.html", unhidden_rdinality)
        self.assertEqual(len(hidden_errors), 1, hidden_errors)
        self.assertIn('missing aria-hidden="true"', hidden_errors[0])

        valid_wordmark = (
            '<span class="ord-brand-wordmark">'
            '<span class="sr-only">Ordinality</span>'
            '<svg aria-hidden="true"></svg>'
            '<span aria-hidden="true">rdinality</span>'
            "</span>"
        )
        self.assertEqual(audit_html_icon_and_wordmark_a11y("Wordmark.html", valid_wordmark), [])

    def test_sticky_header_scroll_padding_tokens_and_opt_in(self) -> None:
        tokens_css = (PROTOTYPES_DIR / "tokens.css").read_text(encoding="utf-8")
        aria_state_js = (PROTOTYPES_DIR / "aria-state.js").read_text(encoding="utf-8")
        for token in (
            "--sticky-header-height: 65px;",
            "--sticky-header-scroll-padding: 80px;",
            "scrollbar-gutter: stable;",
            "html.has-sticky-header",
            "scroll-padding-top: var(--sticky-header-offset, var(--sticky-header-scroll-padding));",
            "@media (max-height: 400px)",
            "scroll-padding-top: 0;",
            "html.has-sticky-header .masthead",
            "html.has-sticky-header .unified-header",
        ):
            self.assertIn(token, tokens_css)
        for token in ("function bindStickyMobileMenu", "--sticky-header-offset", "event.key === 'Escape'", "focusout"):
            self.assertIn(token, aria_state_js)
        for sticky_page in ("HowItWorks.html", "TryIt.html"):
            html = (PROTOTYPES_DIR / sticky_page).read_text(encoding="utf-8")
            self.assertIn('<html lang="en" class="has-sticky-header">', html)
            self.assertIn('<header class="masthead sticky">', html)
        index_html = (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en" class="has-sticky-header">', index_html)
        home_html = (PROTOTYPES_DIR / "Home.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', home_html)
        self.assertNotIn("has-sticky-header", home_html)

    def test_target_size_audit_passes_on_shipped_files(self) -> None:
        tokens_css = (PROTOTYPES_DIR / "tokens.css").read_text(encoding="utf-8")
        styles_css = read_prototype_sources(APP_STYLE_FILES)
        app_js = read_prototype_sources(APP_SCRIPT_FILES)
        errors = audit_target_size_rules(tokens_css, styles_css, app_js)
        self.assertEqual(errors, [], errors)

    def test_target_size_audit_rejects_dimensions_below_24px(self) -> None:
        bad_tokens = ":root { --target-size-min: 20px; }\n"
        good_styles = (
            ".code-line-picker { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
            ".json-field-btn { min-height: var(--target-size-min); }\n"
            ".meta-value-btn { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
            ".meta-link { min-width: var(--target-size-min); min-height: var(--target-size-min); }\n"
        )
        joined_token_errors = "\n".join(audit_target_size_rules(bad_tokens, good_styles))
        self.assertIn("--target-size-min", joined_token_errors)
        self.assertIn("20px", joined_token_errors)

        good_tokens = ":root { --target-size-min: 24px; }\n"
        shrunk_styles = (
            ".code-line-picker { min-width: 18px; min-height: 20px; }\n"
            ".json-field-btn { min-height: 21px; }\n"
            ".meta-value-btn { min-width: 24px; min-height: 18px; }\n"
            ".meta-link { min-width: 24px; min-height: 18px; }\n"
        )
        style_errors = audit_target_size_rules(good_tokens, shrunk_styles)
        self.assertEqual(len(style_errors), 5, style_errors)
        joined_style_errors = "\n".join(style_errors)
        for token in (".code-line-picker", "18px", "20px", ".json-field-btn", "21px", ".meta-value-btn", ".meta-link"):
            self.assertIn(token, joined_style_errors)

        span_js = (
            'pickerHtml = \'<span class="code-line-picker">\' + '
            '\'<input type="checkbox" class="diff-line-checkbox">\';'
        )
        js_errors = audit_target_size_rules(good_tokens, good_styles, span_js)
        self.assertGreaterEqual(len(js_errors), 1, js_errors)
        self.assertTrue(any('<label class="code-line-picker">' in err for err in js_errors))

    def test_prohibited_generic_aria_allows_valid_landmarks_and_explicit_roles(self) -> None:
        valid_html = (
            '<section id="proof-fault-simulator" aria-label="Fault and Tamper Simulator"></section>\n'
            '<nav aria-label="Primary"><a href="#main-content">Home</a></nav>\n'
            '<aside aria-labelledby="panel-title"><h2 id="panel-title">Details</h2></aside>\n'
            '<pre id="rehearsal-cli-json" tabindex="0" role="region" aria-label="Rehearsal JSON output"></pre>\n'
            '<div role="group" aria-label="Filters"></div>\n'
            '<div role="tabpanel" aria-labelledby="tab-1"></div>\n'
            '<span role="img" aria-label="Verified">ok</span>\n'
            '<span class="diff-marker-base"><span class="sr-only">Changed base line </span>'
            '<span aria-hidden="true">~</span></span>\n'
        )
        self.assertEqual(audit_html_prohibited_generic_aria("Valid.html", valid_html), [])

        valid_js = (
            "var a = '<div class=\"diff-code\" tabindex=\"0\" role=\"region\" aria-label=\"' + lbl + '\"></div>';\n"
            "var b = `<pre tabindex=\"0\" role=\"region\" aria-label=\"${title}\"></pre>`;\n"
            "var c = '<span class=\"diff-marker-base\"><span class=\"sr-only\">Changed base line </span>"
            "<span aria-hidden=\"true\">~</span></span>';\n"
        )
        self.assertEqual(audit_js_prohibited_generic_aria("valid.js", valid_js), [])

    def test_prohibited_generic_aria_rejects_html_and_js_regressions(self) -> None:
        bad_html = (
            '<div aria-label="Unroled container"></div>\n'
            '<span aria-labelledby="heading-1">~</span>\n'
            '<pre tabindex="0" role="" aria-label="Empty role"></pre>\n'
            '<p role="generic" aria-label="Generic role"></p>\n'
            '<code role="none" aria-label="None role">ord</code>\n'
            '<div role="presentation" aria-labelledby="h2"></div>\n'
        )
        html_errors = audit_html_prohibited_generic_aria("Bad.html", bad_html)
        self.assertEqual(len(html_errors), 6, html_errors)
        self.assertIn("Bad.html:1: generic <div> uses aria-label with no explicit role", html_errors[0])
        self.assertIn("Bad.html:2: generic <span> uses aria-labelledby with no explicit role", html_errors[1])
        self.assertIn('Bad.html:3: generic <pre> uses aria-label with role=""', html_errors[2])
        self.assertIn('Bad.html:4: generic <p> uses aria-label with role="generic"', html_errors[3])
        self.assertIn('Bad.html:5: generic <code> uses aria-label with role="none"', html_errors[4])
        self.assertIn(
            'Bad.html:6: generic <div> uses aria-labelledby with role="presentation"',
            html_errors[5],
        )

        bad_js = (
            "var line1 = '<span class=\"diff-marker-base\" aria-label=\"Changed base line\">~</span>';\n"
            "var line2 = '<div class=\"panel\" ' +\n"
            "  'aria-labelledby=\"panel-head\"></div>';\n"
            "var line4 = `<pre role=\"presentation\" aria-label=\"${out}\"></pre>`;\n"
            "var line5 = '<p role=\"generic\" aria-label=\"Note\"></p>';\n"
            "var line6 = '<code role=\"\" aria-label=\"Snippet\"></code>';\n"
        )
        js_errors = audit_js_prohibited_generic_aria("bad.js", bad_js)
        self.assertEqual(len(js_errors), 5, js_errors)
        self.assertIn("bad.js:1: generic <span> uses aria-label with no explicit role", js_errors[0])
        self.assertIn("bad.js:2: generic <div> uses aria-labelledby with no explicit role", js_errors[1])
        self.assertIn('bad.js:4: generic <pre> uses aria-label with role="presentation"', js_errors[2])
        self.assertIn('bad.js:5: generic <p> uses aria-label with role="generic"', js_errors[3])
        self.assertIn('bad.js:6: generic <code> uses aria-label with role=""', js_errors[4])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            (tmp_path / "Sample.html").write_text(bad_html, encoding="utf-8")
            (tmp_path / "sample.js").write_text(bad_js, encoding="utf-8")
            dir_errors = audit_prototype_html_a11y(tmp_path)
            self.assertEqual(len(dir_errors), 11, dir_errors)

        core_errors = audit_core_suite_structure(
            '<!DOCTYPE html><html lang="en"><body>'
            '<a class="skip-link" href="#main-content">Skip</a>'
            '<main id="main-content" tabindex="-1">'
            '<section class="view-panel" data-view-panel="demo"><h1>Title</h1>'
            '<div aria-label="Bad panel"></div>'
            "</section></main></body></html>",
            "function switchView(n) { document.title = n; OrdAriaState.syncPressedGroup(); OrdAriaState.syncCurrentGroup(); }\n"
            "var x = '<span aria-label=\"Bad span\">~</span>';\n",
        )
        self.assertEqual(len(core_errors), 2, core_errors)
        self.assertTrue(any("index.html:1: generic <div>" in err for err in core_errors))
        self.assertTrue(any("app.js:2: generic <span>" in err for err in core_errors))

    def test_label_in_name_audit_passes_scope_path_input_and_rejects_mismatches(self) -> None:
        index_html = (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8")
        self.assertEqual(audit_html_label_in_name("index.html", index_html), [])
        self.assertIn('id="scope-path-input"', index_html)
        self.assertIn('aria-describedby="scope-path-help"', index_html)
        self.assertIn('<span class="sr-only" id="scope-path-help">Test file path against warrant scope</span>', index_html)
        self.assertNotIn('aria-label="Test file path against warrant scope"', index_html)
        valid_html = (
            '<label for="rehearsal-base-select">BASE</label>'
            '<select id="rehearsal-base-select" aria-label="Rehearsal base revision"></select>'
            '<label for="scope-path-input">WARRANT SCOPE TESTER</label>'
            '<input id="scope-path-input" aria-describedby="scope-path-help" />'
        )
        self.assertEqual(audit_html_label_in_name("Valid.html", valid_html), [])
        bad_html = '<label for="scope-path-input">WARRANT SCOPE TESTER</label>\n<input id="scope-path-input" aria-label="Test file path against warrant scope" />\n'
        errors = audit_html_label_in_name("Bad.html", bad_html)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn('Bad.html:2: <input id="scope-path-input">', errors[0])
        self.assertIn("WCAG 2.2 SC 2.5.3", errors[0])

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

    def test_cli_only_mode_runs_cli_audits_supports_json_and_exits_1_on_failure(self) -> None:
        import io
        import json
        from contextlib import redirect_stderr, redirect_stdout

        with patch("docs.prototypes.prototype_audit.audit", side_effect=AssertionError("full audit must not run")):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["--cli-only", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["passed"])
            self.assertGreater(payload["cli_commands"]["checked_command_count"], 0)
            self.assertEqual(payload["cli_error_count"], 0)
            self.assertEqual(payload["cli_family_uncategorized_count"], 0)

            failing_cli = {
                "passed": False,
                "checked_command_count": 1,
                "error_count": 1,
                "errors": [{"file": "TryIt.html", "line": 10, "command": "ord nope", "error": "unknown subcommand"}],
            }
            passing_family = {
                "passed": True,
                "total_families": 1,
                "covered_count": 1,
                "excluded_count": 0,
                "uncategorized_count": 0,
                "coverage_percent": 100.0,
                "categorized_percent": 100.0,
                "covered": ["status"],
                "covered_sources": {"status": ["index.html"]},
                "excluded": {},
                "uncategorized": [],
                "stale_exclusions": [],
            }
            with (
                patch("docs.prototypes.prototype_cli_coverage.audit_cli_commands", return_value=failing_cli),
                patch("docs.prototypes.prototype_cli_coverage.audit_cli_family_prototype_coverage", return_value=passing_family),
            ):
                err_buf = io.StringIO()
                out_buf = io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    fail_rc = main(["--cli-only"])
                self.assertEqual(fail_rc, 1)
                self.assertIn("AUDIT FAILED", err_buf.getvalue())

                json_buf = io.StringIO()
                with redirect_stdout(json_buf):
                    fail_json_rc = main(["--cli-only", "--json"])
                self.assertEqual(fail_json_rc, 1)
                self.assertFalse(json.loads(json_buf.getvalue())["passed"])

    def test_desktop_height_budget_tokens_and_interactive_receipt_controls(self) -> None:
        layout_css = (PROTOTYPES_DIR / "workbench-layout.css").read_text(encoding="utf-8")
        self.assertIn("@media (min-width: 961px)", layout_css)
        for token in ("--shell-header-h: 85px;", "--shell-footer-h: 59px;", "--desktop-view-h:"):
            self.assertIn(token, layout_css)
        index_html = (PROTOTYPES_DIR / "index.html").read_text(encoding="utf-8")
        for control_id in (
            'id="resolver-proof-id"', 'id="resolver-copy-bundle-btn"',
            'id="resolver-proof-sig-btn"', 'id="resolver-proof-sig"', 'id="resolver-proof-sig-detail"',
            'id="resolver-proof-hash-btn"', 'id="resolver-proof-hash"', 'id="resolver-proof-hash-detail"',
            'id="resolver-proof-scope-btn"', 'id="resolver-proof-scope"',
        ):
            self.assertIn(control_id, index_html)


    def test_walkthrough_interactive_controls_and_source_copy_button(self) -> None:
        how_html = (PROTOTYPES_DIR / "HowItWorks.html").read_text(encoding="utf-8")
        for control_id in (
            "wf-apply-undo", "wf-verify-proof", "wf-proof-valid", "wf-proof-tamper",
            "wf-proof-scope", "wf-profile-composite", "wf-profile-strict", "wf-proof-json",
        ):
            self.assertIn(f'id="{control_id}"', how_html)
        self.assertIn('href="index.html#action-log"', how_html)

        try_html = (PROTOTYPES_DIR / "TryIt.html").read_text(encoding="utf-8")
        chrome_css = (PROTOTYPES_DIR / "walkthrough-chrome.css").read_text(encoding="utf-8")
        self.assertNotIn("ord-btn-static", try_html)
        self.assertNotIn(".ord-btn-static", chrome_css)
        self.assertIn("ghcr.io/ordinality-labs/ordinality:preview", try_html)
        self.assertIn('href="index.html#working-copy"', try_html)

        parser = StructuralA11yParser()
        parser.feed(try_html)
        for btn_id in ("tab-prebuilt", "tab-container", "tab-source", "copy", "run-cmd-btn"):
            self.assertIn(btn_id, parser.buttons_by_id)

    def test_inline_style_audit_passes_shipped_files_and_rejects_regressions(self) -> None:
        shipped = audit_inline_styles(PROTOTYPES_DIR)
        self.assertTrue(shipped["passed"], f"Expected zero inline style errors, got: {shipped['errors']}")
        self.assertGreater(shipped["files_checked"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "index.html").write_text(
                '<!DOCTYPE html><html lang="en"><body><div class="text-xs">ok</div></body></html>\n',
                encoding="utf-8",
            )
            (tmp_dir / "ok.js").write_text(
                "var style = window.getComputedStyle(el);\n"
                "el.style.display = 'none';\n"
                "const html = '<span class=\"mono text-xs\">ok</span>';\n",
                encoding="utf-8",
            )
            clean = audit_inline_styles(tmp_dir)
            self.assertTrue(clean["passed"], clean["errors"])

            (tmp_dir / "bad.js").write_text(
                "const a = '<span style=\"font-size: 12px;\">x</span>';\n"
                "const b = '<style>.x{color:red}</style>';\n"
                "el.setAttribute('style', 'color: red');\n"
                "el.style.cssText = 'color: red';\n",
                encoding="utf-8",
            )
            bad = audit_inline_styles(tmp_dir)
            self.assertFalse(bad["passed"])
            self.assertEqual(bad["error_count"], 4)
            joined = "\n".join(bad["errors"])
            for rule in ("inline_style_attr", "inline_style_tag", "set_attribute_style", "css_text_mutation"):
                self.assertIn(rule, joined)


try:
    from docs.prototypes.test_prototype_audit_parity import PrototypeAuditParityTest, PrototypeSiteAuditTest
    from docs.prototypes.test_run_browser_tests import RunBrowserTestsTest
except ModuleNotFoundError:
    from test_prototype_audit_parity import PrototypeAuditParityTest, PrototypeSiteAuditTest  # type: ignore[import-not-found,no-redef]  # noqa: F401
    from test_run_browser_tests import RunBrowserTestsTest  # type: ignore[import-not-found,no-redef]  # noqa: F401


if __name__ == "__main__":
    unittest.main()
