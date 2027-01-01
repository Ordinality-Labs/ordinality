#!/usr/bin/env python3
"""CSS cascade, mobile reflow, and border contrast unit tests for site/site_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditCssTests(unittest.TestCase):
    def _copy_site(self, tmp: str) -> tuple[Path, Path]:
        root = Path(tmp)
        site_copy = root / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        docs_copy = root / "docs"
        shutil.copytree(
            site_audit.REPO_ROOT / "docs",
            docs_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        return site_copy, docs_copy / "SUMMARY.md"

    def test_rejects_portal_css_missing_or_overridden_36rem_grid_collapse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            portal_css = site_copy / "site-portal.css"
            original = portal_css.read_text(encoding="utf-8")

            without_36rem = original.split("@media (max-width: 36rem)", 1)[0]
            self.assertNotEqual(without_36rem, original)
            portal_css.write_text(without_36rem, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("site/site-portal.css: missing @media (max-width: 36rem)" in e for e in errors),
                errors,
            )

            missing_split = original.replace(
                ".pricing-grid,\n  .form-field-split { grid-template-columns: 1fr }",
                ".pricing-grid { grid-template-columns: 1fr }",
                1,
            )
            self.assertNotEqual(missing_split, original)
            portal_css.write_text(missing_split, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any(".form-field-split" in e and "36rem" in e for e in errors),
                errors,
            )

            portal_css.write_text(
                original
                + "\n@media (max-width: 60rem) { .pricing-grid { grid-template-columns: repeat(2, minmax(0, 1fr)) } }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("overriding narrow mobile reflow" in e for e in errors),
                errors,
            )

    def test_rejects_portal_form_input_hairline_border_contrast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            portal_css = site_copy / "site-portal.css"
            original = portal_css.read_text(encoding="utf-8")

            reverted_hairline = original.replace(
                "border: 1px solid var(--control-border);",
                "border: 1px solid var(--hairline);",
                1,
            )
            self.assertNotEqual(reverted_hairline, original)
            portal_css.write_text(reverted_hairline, encoding="utf-8")
            errors = site_audit.audit_control_border_contrast_check(site_copy)
            for sel in (
                '.form-field input[type="text"]',
                '.form-field input[type="email"]',
                '.form-field input[type="number"]',
            ):
                self.assertTrue(any(sel in e for e in errors), (sel, errors))

            reverted_fallback = original.replace(
                "border: 1px solid var(--control-border);",
                "border: 1px solid var(--hairline-strong, var(--hairline));",
                1,
            )
            portal_css.write_text(reverted_fallback, encoding="utf-8")
            errors = site_audit.audit_control_border_contrast_check(site_copy)
            self.assertTrue(
                any('.form-field input[type="text"]' in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
