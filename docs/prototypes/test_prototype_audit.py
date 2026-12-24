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
    audit_cli_commands,
    audit_forbidden_crypto,
    audit_home_workbench,
    audit_html_text,
    audit_token_contrast,
    audit_walkthrough_pages,
    contrast_ratio,
    load_ord_cli_schema,
    main,
    run_audit,
    validate_ord_command,
)


class PrototypeAuditTest(unittest.TestCase):
    def test_shipped_1280px_prototypes_have_zero_clutter_and_zero_sor(self) -> None:
        results, total_clutter, total_sor, total_unshipped = run_audit([PROTOTYPES_DIR])
        rel_paths = [res.path.relative_to(PROTOTYPES_DIR).as_posix() for res in results]
        self.assertEqual(
            rel_paths,
            [
                "Home.html",
                "HowItWorks.html",
                "TryIt.html",
                "action-log-workbench/index.html",
                "index.html",
            ],
        )
        self.assertEqual(total_clutter, 0)
        self.assertEqual(total_sor, 0)
        self.assertEqual(total_unshipped, 0)
        self.assertEqual(main([str(PROTOTYPES_DIR)]), 0)

    def test_core_workflow_prototype_suite_passes_audit(self) -> None:
        report = audit()
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["core_view_prototype_coverage"]["covered"], 10)
        self.assertEqual(report["core_view_prototype_coverage"]["total"], 10)
        self.assertEqual(report["core_view_prototype_coverage"]["percent"], 100.0)
        for expected_view in (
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
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp",
            "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --json",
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
            (tmp / "Home.html").write_text(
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
        self.assertEqual(report["pages_checked"], 5)
        self.assertEqual(report["pages_expected"], 5)
        self.assertEqual(report["external_cdn_count"], 0)
        self.assertEqual(report["nav_error_count"], 0)
        self.assertEqual(report["disclosure_error_count"], 0)

    def test_walkthrough_audit_rejects_cdn_missing_nav_and_missing_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "action-log-workbench").mkdir()
            valid_top = (
                '<div data-prototype-disclosure="static-preview">Static prototype using simulated fixtures</div>'
                '<a href="Home.html">Home</a>'
                '<a href="HowItWorks.html">How It Works</a>'
                '<a href="index.html">Core Suite</a>'
                '<a href="action-log-workbench/index.html">Action Log</a>'
                '<a href="TryIt.html">Try It</a>'
                '<a href="https://github.com/Ordinality-Labs/ordinality">GitHub</a>'
            )
            valid_nested = (
                '<div data-prototype-disclosure="static-preview">Static prototype using simulated fixtures</div>'
                '<a href="../Home.html">Home</a>'
                '<a href="../HowItWorks.html">How It Works</a>'
                '<a href="../index.html">Core Suite</a>'
                '<a href="index.html">Action Log</a>'
                '<a href="../TryIt.html">Try It</a>'
                '<a href="https://github.com/Ordinality-Labs/ordinality">GitHub</a>'
            )
            (tmp / "Home.html").write_text(valid_top, encoding="utf-8")
            (tmp / "HowItWorks.html").write_text(
                '<script src="https://cdn.tailwindcss.com"></script>' + valid_top,
                encoding="utf-8",
            )
            (tmp / "TryIt.html").write_text(
                '<a href="Home.html">Home</a>',
                encoding="utf-8",
            )
            (tmp / "index.html").write_text(valid_top, encoding="utf-8")
            (tmp / "action-log-workbench" / "index.html").write_text(valid_nested, encoding="utf-8")

            report = audit_walkthrough_pages(tmp)
            self.assertFalse(report["passed"])
            self.assertGreaterEqual(report["external_cdn_count"], 1)
            self.assertGreaterEqual(report["nav_error_count"], 1)
            self.assertGreaterEqual(report["disclosure_error_count"], 1)


if __name__ == "__main__":
    unittest.main()
