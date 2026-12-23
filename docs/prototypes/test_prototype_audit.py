#!/usr/bin/env python3
"""Unit tests for docs/prototypes/prototype_audit.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROTOTYPES_DIR = Path(__file__).resolve().parent
if str(PROTOTYPES_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOTYPES_DIR))

from prototype_audit import (
    ASSET_FILES,
    audit,
    audit_home_workbench,
    audit_html_text,
    audit_token_contrast,
    contrast_ratio,
    main,
    run_audit,
)


class PrototypeAuditTest(unittest.TestCase):
    def test_shipped_1280px_prototypes_have_zero_clutter_and_zero_sor(self) -> None:
        results, total_clutter, total_sor, total_unshipped = run_audit([PROTOTYPES_DIR])
        names = [res.path.name for res in results]
        self.assertEqual(names, ["Home.html", "HowItWorks.html", "TryIt.html", "index.html"])
        self.assertEqual(total_clutter, 0)
        self.assertEqual(total_sor, 0)
        self.assertEqual(total_unshipped, 0)
        self.assertEqual(main([str(PROTOTYPES_DIR)]), 0)

    def test_core_workflow_prototype_suite_passes_audit(self) -> None:
        report = audit()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["core_view_prototype_coverage"]["covered"], 5)
        self.assertEqual(report["core_view_prototype_coverage"]["total"], 5)
        self.assertEqual(report["legacy_naming_count"], 0)
        self.assertEqual(report["honesty_violation_count"], 0)
        self.assertEqual(report["decorative_clutter_count"], 0)
        self.assertEqual(report["a11y_error_count"], 0)
        self.assertEqual(report["contrast_error_count"], 0)
        self.assertIn("tokens.css", ASSET_FILES)
        self.assertEqual(main(["--json"]), 0)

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

    def test_rejects_legacy_sor_and_unshipped_claims(self) -> None:
        snippet = """
        <code>sor init</code>
        <code>sor forge --port 8080</code>
        <h3>CNSA 2.0 Strict</h3>
        """
        res = audit_html_text(Path("legacy.html"), snippet)
        self.assertEqual(res.legacy_sor, 2)
        self.assertEqual(res.unshipped_counts["forge-server"], 1)
        self.assertEqual(res.unshipped_counts["unverified-compliance"], 1)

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
            (tmp / "Home.html").write_text(
                '<button class="sim-tab"></button><button id="graph-toggle-btn"></button>',
                encoding="utf-8",
            )
            (tmp / "home-fixtures.js").write_text("const x = 1;\n", encoding="utf-8")
            (tmp / "home-workbench.js").write_text("var simData = {};\n", encoding="utf-8")
            report = audit_home_workbench(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["canned_swap_count"], 3)
            self.assertGreater(len(report["direct_controls_missing"]), 0)

    def test_main_raises_assertion_error_when_clutter_or_sor_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "Bad.html"
            bad.write_text(
                '<div class="backdrop-blur-md shadow-2xl">sor status</div>',
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                main([str(bad)])

    def test_rejects_unhidden_material_symbols_and_unlabeled_contenteditable(self) -> None:
        snippet = """
        <span class="material-symbols-outlined text-body-sm">check_circle</span>
        <pre class="hunk-card-editor" contenteditable="true">let x = 1;</pre>
        <div contenteditable="true" role="textbox">missing label</div>
        <div contenteditable="true" aria-label="Editor">missing role</div>
        """
        res = audit_html_text(Path("a11y_bad.html"), snippet)
        self.assertEqual(res.a11y_counts["unhidden-material-symbol"], 1)
        self.assertEqual(res.a11y_counts["unlabeled-contenteditable"], 3)
        self.assertEqual(res.a11y_total, 4)

    def test_accepts_hidden_material_symbols_and_labeled_contenteditable(self) -> None:
        snippet = """
        <span class="material-symbols-outlined text-body-sm" aria-hidden="true">check_circle</span>
        <div contenteditable="true" role="textbox" aria-label="Code editor">ok</div>
        <div contenteditable="true" role="textbox" aria-labelledby="editor-heading">ok</div>
        """
        res = audit_html_text(Path("a11y_ok.html"), snippet)
        self.assertEqual(res.a11y_total, 0)

    def test_main_raises_assertion_error_when_a11y_violation_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "BadA11y.html"
            bad.write_text(
                '<span class="material-symbols-outlined">shield</span>',
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                main([str(bad)])

    def test_live_announcer_wired_across_all_four_prototypes(self) -> None:
        self.assertTrue((PROTOTYPES_DIR / "live-announcer.js").exists())
        for name in ("Home.html", "HowItWorks.html", "TryIt.html", "index.html"):
            html = (PROTOTYPES_DIR / name).read_text(encoding="utf-8")
            self.assertIn("live-announcer.js", html, f"{name} must include live-announcer.js")
        report = audit()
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


if __name__ == "__main__":
    unittest.main()
