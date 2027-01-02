#!/usr/bin/env python3
"""CSS cascade, mobile reflow, and border contrast unit tests for site/site_audit.py."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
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

    def test_rejects_mobile_css_nav_cascade_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            css.write_text(
                css.read_text(encoding="utf-8")
                + "\n@media (max-width: 54rem) { nav ul { justify-content: center; gap: 1.5rem } }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("overriding narrow mobile navigation" in e for e in errors))

    def test_rejects_duplicate_control_states_import_in_site_css(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                '@import "./control-states.css";\n' + css.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            errors = site_audit.audit_control_states_completeness(site_copy)
            self.assertTrue(
                any("site/site.css" in e and "must not @import control-states.css" in e for e in errors),
                errors,
            )

    def test_rejects_workbench_mobile_css_missing_file_tree_height_reservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            wb_css = site_copy.parent / "docs" / "prototypes" / "workbench-extensions.css"
            text = wb_css.read_text(encoding="utf-8")
            wb_css.write_text(
                text + "\n@media (max-width: 960px) { .file-tree-panel { height: auto; min-height: auto; } }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("missing explicit height reservation for .file-tree-panel" in e for e in errors),
                errors,
            )

    def test_rejects_unwrapped_try_output_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".try-output-head {\n  display: flex;\n  flex-wrap: wrap;",
                ".try-output-head {\n  display: flex;",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".try-output-head must set flex-wrap: wrap" in e for e in errors), errors)

    def test_rejects_nowrap_try_status_pill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace("white-space: normal;", "white-space: nowrap;", 1).replace(
                "flex-shrink: 1;", "flex-shrink: 0;", 1
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".try-status-pill must not set white-space: nowrap" in e for e in errors), errors)
            self.assertTrue(any(".try-status-pill must not set flex-shrink: 0" in e for e in errors), errors)

    def test_rejects_unwrapped_switch_control(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".switch {\n  display: inline-flex;\n  flex-wrap: wrap;",
                ".switch {\n  display: inline-flex;",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".switch must set flex-wrap: wrap" in e for e in errors), errors)

    def test_rejects_unwrapped_families_control(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".families {\n  display: inline-flex;\n  flex-wrap: wrap;",
                ".families {\n  display: inline-flex;",
                1,
            ).replace(
                "  border-radius: var(--radius-md);\n  max-width: 100%;\n  gap: var(--space-1);\n}\n.families button",
                "  border-radius: var(--radius-md);\n  gap: var(--space-1);\n}\n.families button",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".families must set flex-wrap: wrap" in e for e in errors), errors)
            self.assertTrue(any(".families must set max-width: 100%" in e for e in errors), errors)

    def test_rejects_missing_mobile_system_picker_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                "  .system-picker { display: flex; width: 100%; gap: var(--space-1) }\n"
                "  .system-picker button { flex: 1 1 auto; padding: var(--space-2) var(--space-2-5); font-size: var(--text-md); min-height: 2.75rem }\n",
                "",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("missing .system-picker responsive rule" in e for e in errors), errors)
            self.assertTrue(any("missing .system-picker button responsive rule" in e for e in errors), errors)

    def test_css_layer_order_passes_on_repo_and_rejects_unlayered_regressions(self) -> None:
        self.assertEqual(site_audit.audit_css_layer_order(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            bundles_js = site_copy / "build_bundles.mjs"
            original_bundles = bundles_js.read_text(encoding="utf-8")
            bundles_js.write_text(
                original_bundles.replace("@layer control-primitives, site-base, control-states, site-overrides;", "", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_css_layer_order(site_copy)
            self.assertTrue(
                any(
                    "build_bundles.mjs" in e
                    and "@layer control-primitives, site-base, control-states, site-overrides;" in e
                    for e in errors
                ),
                errors,
            )
            bundles_js.write_text(original_bundles, encoding="utf-8")

            sandbox_css = site_copy / "site-sandbox.css"
            original_sandbox = sandbox_css.read_text(encoding="utf-8")
            sandbox_css.write_text(
                original_sandbox + "\n.status-choice { background: var(--panel); color: var(--ink-secondary); }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_css_layer_order(site_copy)
            self.assertTrue(any("site/site-sandbox.css: unlayered top-level CSS rule" in e for e in errors), errors)
            sandbox_css.write_text(original_sandbox, encoding="utf-8")

            pages_css = site_copy / "site-pages.css"
            original_pages = pages_css.read_text(encoding="utf-8")
            pages_css.write_text(
                original_pages.replace(
                    ".wb-views-count {",
                    '.wb-views-cats .filter-btn[aria-pressed="true"] { color: var(--cobalt); }\n.wb-views-count {',
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_css_layer_order(site_copy)
            self.assertTrue(any("redundant filter-btn [aria-pressed] override" in e for e in errors), errors)

    def test_rejects_bare_1fr_mobile_sandbox_grid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                "  .sandbox-grid { grid-template-columns: minmax(0, 1fr) }",
                "  .sandbox-grid { grid-template-columns: 1fr }",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any(".sandbox-grid must use grid-template-columns: minmax(0, 1fr)" in e for e in errors),
                errors,
            )

    def test_rejects_nowrap_sales_inspector_hint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-chart.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".sales-inspector-hint {\n  color: var(--ink-subtle);\n  min-width: 0;\n  overflow-wrap: break-word;\n}",
                ".sales-inspector-hint {\n  color: var(--ink-subtle);\n  white-space: nowrap;\n  flex-shrink: 0;\n}",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".sales-inspector-hint must not set white-space: nowrap" in e for e in errors), errors)
            self.assertTrue(any(".sales-inspector-hint must not set flex-shrink: 0" in e for e in errors), errors)
            self.assertTrue(any(".sales-inspector-hint must set min-width: 0" in e for e in errors), errors)
            self.assertTrue(any(".sales-inspector-hint must set overflow-wrap: break-word" in e for e in errors), errors)

    def test_rejects_pricing_cta_button_missing_wrap_and_alignment_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            portal_css = site_copy / "site-portal.css"
            original = portal_css.read_text(encoding="utf-8")

            stripped = original.replace(
                ".pricing-cta .btn {\n"
                "  width: 100%;\n"
                "  max-width: 100%;\n"
                "  justify-content: center;\n"
                "  text-align: center;\n"
                "  overflow-wrap: anywhere;\n"
                "}",
                ".pricing-cta .btn { width: 100%; justify-content: center }",
                1,
            )
            self.assertNotEqual(stripped, original)
            portal_css.write_text(stripped, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any(".pricing-cta .btn must set max-width: 100%" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(".pricing-cta .btn must set text-align: center" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any(".pricing-cta .btn must set overflow-wrap: anywhere" in e for e in errors),
                errors,
            )

            removed = original.replace(
                ".pricing-cta .btn {\n"
                "  width: 100%;\n"
                "  max-width: 100%;\n"
                "  justify-content: center;\n"
                "  text-align: center;\n"
                "  overflow-wrap: anywhere;\n"
                "}\n",
                "",
                1,
            )
            self.assertNotEqual(removed, original)
            portal_css.write_text(removed, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("missing .pricing-cta .btn rule" in e for e in errors),
                errors,
            )

    def test_undefined_css_vars_passes_on_repo_and_rejects_missing_tokens(self) -> None:
        self.assertEqual(site_audit.audit_undefined_css_vars(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)

            site_css = site_copy / "site.css"
            orig_site_css = site_css.read_text(encoding="utf-8")
            site_css.write_text(
                orig_site_css + "\n.probe { background: var(--missing-token); }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_undefined_css_vars(site_copy)
            self.assertTrue(
                any("site/site.css:" in e and "--missing-token" in e for e in errors),
                errors,
            )
            site_css.write_text(orig_site_css, encoding="utf-8")

            proto_css = site_copy.parent / "docs" / "prototypes" / "workbench-extensions.css"
            orig_proto_css = proto_css.read_text(encoding="utf-8")
            proto_css.write_text(
                orig_proto_css + "\n.probe { background: var(--missing-token); }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_undefined_css_vars(site_copy)
            self.assertTrue(
                any("docs/prototypes/workbench-extensions.css:" in e and "--missing-token" in e for e in errors),
                errors,
            )

            proto_css.write_text(
                orig_proto_css
                + "\n.probe { --local-fill: var(--surface); background: var(--local-fill); top: var(--js-var); }\n",
                encoding="utf-8",
            )
            (site_copy / "site.js").write_text(
                (site_copy / "site.js").read_text(encoding="utf-8")
                + "\ndocument.documentElement.style.setProperty('--js-var', '8px');\n",
                encoding="utf-8",
            )
            self.assertEqual(site_audit.audit_undefined_css_vars(site_copy), [])

    def test_marketing_build_prunes_workbench_control_states_selectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
            env["ORD_ALLOW_SHALLOW_LASTMOD"] = "1"
            env["ORD_SKIP_STANDALONE_WRITE"] = "1"
            proc = subprocess.run(
                ["node", str(site_copy / "build.mjs")],
                cwd=tmp,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"build.mjs failed: {proc.stderr or proc.stdout}")

            public_dir = site_copy / "dist" / "public"
            marketing_files = [
                public_dir / "index.html",
                public_dir / "how-it-works" / "index.html",
                public_dir / "try" / "index.html",
                public_dir / "pricing" / "index.html",
                public_dir / "portal" / "index.html",
                public_dir / "docs" / "index.html",
                public_dir / "status" / "index.html",
                public_dir / "404.html",
            ]
            for html_path in marketing_files:
                html = html_path.read_text(encoding="utf-8")
                style_match = re.search(r"<style>([\s\S]*?)</style>", html)
                self.assertIsNotNone(style_match, f"{html_path.name}: missing inline <style>")
                inline_css = style_match.group(1) if style_match else ""
                self.assertNotIn(".btn-hunk", inline_css, html_path.name)
                self.assertNotIn("#view-action-log", inline_css, html_path.name)
                self.assertIn("--control-hover-bg", inline_css, html_path.name)
                self.assertIn("--control-disabled-bg", inline_css, html_path.name)
                self.assertIn(
                    "@layer control-primitives,site-base,control-states,site-overrides;",
                    inline_css,
                    html_path.name,
                )

            workbench_html = (public_dir / "workbench" / "index.html").read_text(encoding="utf-8")
            self.assertIn(".btn-hunk", workbench_html)
            self.assertIn("#view-action-log", workbench_html)
            self.assertIn("--control-disabled-bg", workbench_html)

            control_states_assets = list((public_dir / "assets").glob("control-states.*.css"))
            self.assertEqual(len(control_states_assets), 1)
            asset_css = control_states_assets[0].read_text(encoding="utf-8")
            self.assertIn(".btn-hunk", asset_css)
            self.assertIn("#view-action-log", asset_css)


if __name__ == "__main__":
    unittest.main()
