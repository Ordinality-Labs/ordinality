#!/usr/bin/env python3
"""Unit tests for docs/prototypes/prototype_token_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

PROTOTYPES_DIR = Path(__file__).resolve().parent
SITE_CSS = PROTOTYPES_DIR.parent.parent / "site" / "site.css"

from docs.prototypes.prototype_token_audit import audit_design_tokens


class PrototypeTokenAuditTest(unittest.TestCase):
    def test_shipped_stylesheets_and_index_html_pass_design_token_audit(self) -> None:
        report = audit_design_tokens(PROTOTYPES_DIR, SITE_CSS)
        self.assertTrue(report["passed"], report)
        self.assertGreaterEqual(report["coverage_percent"], 95.0)
        self.assertEqual(report["raw_color_count"], 0)
        self.assertEqual(report["raw_radius_count"], 0)
        self.assertEqual(report["raw_spacing_count"], 0)
        self.assertEqual(report["raw_font_size_count"], 0)
        self.assertEqual(report["inline_style_count"], 0)
        self.assertEqual(report["missing_tokens"], [])
        self.assertIn("site/site.css", report["files_checked"])
        self.assertIn("site/workbench-masthead.css", report["files_checked"])
        site_files = [f for f in report["files_checked"] if f.startswith("site/")]
        self.assertEqual(len(site_files), 7, site_files)
        self.assertEqual(report["coverage_percent"], 100.0)

    def _make_minimal_fixture(self, tmp: Path, css_body: str = "", html_body: str = "<div>ok</div>") -> Path:
        shutil.copyfile(PROTOTYPES_DIR / "tokens.css", tmp / "tokens.css")
        (tmp / "styles.css").write_text(css_body, encoding="utf-8")
        (tmp / "index.html").write_text(f"<!doctype html><html><body>{html_body}</body></html>", encoding="utf-8")
        return tmp

    def test_rejects_raw_hex_color_literal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(Path(tmpdir), css_body=".foo { color: #1d4ed8; }\n")
            report = audit_design_tokens(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["raw_color_count"], 1)

    def test_rejects_pill_and_off_scale_radii(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(
                Path(tmpdir),
                css_body=".pill { border-radius: 9999px; }\n.tag { border-radius: 3px; }\n",
            )
            report = audit_design_tokens(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["raw_radius_count"], 2)

    def test_rejects_raw_spacing_and_font_size_literals(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(
                Path(tmpdir),
                css_body=".box { padding: 8px 12px; font-size: 11px; }\n",
            )
            report = audit_design_tokens(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["raw_spacing_count"], 2)
            self.assertEqual(report["raw_font_size_count"], 1)

    def test_rejects_inline_style_attribute_in_index_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(
                Path(tmpdir),
                css_body=".ok { color: var(--ok); padding: var(--space-2); font-size: var(--text-xs); }\n",
                html_body='<span class="mono" style="font-size: 11px;">bad</span>',
            )
            report = audit_design_tokens(tmp)
            self.assertFalse(report["passed"])
            self.assertEqual(report["inline_style_count"], 1)

    def test_rejects_undefined_css_var_and_allows_local_and_js_vars(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(
                Path(tmpdir),
                css_body=".box {\n  background: var(--missing-token);\n}\n",
            )
            report = audit_design_tokens(tmp)
            self.assertFalse(report["passed"], report)
            self.assertEqual(report["undefined_var_count"], 1)
            self.assertTrue(
                any("styles.css:2:" in err and "--missing-token" in err for err in report["errors"]),
                report["errors"],
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = self._make_minimal_fixture(
                Path(tmpdir),
                css_body=(
                    ".box {\n"
                    "  --local-bg: var(--surface);\n"
                    "  background: var(--local-bg);\n"
                    "  top: var(--js-top-offset, 0px);\n"
                    "}\n"
                ),
            )
            (tmp / "app.js").write_text(
                "document.documentElement.style.setProperty('--js-top-offset', '16px');\n",
                encoding="utf-8",
            )
            report = audit_design_tokens(tmp)
            self.assertTrue(report["passed"], report)
            self.assertEqual(report["undefined_var_count"], 0)


if __name__ == "__main__":
    unittest.main()
