#!/usr/bin/env python3
"""Metadata and social card unit tests for site/site_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditMetadataTests(unittest.TestCase):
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

    def test_metadata_and_social_passes_on_repo(self) -> None:
        errors = site_audit.audit_metadata_and_social(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_over_budget_title(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            build_mjs.write_text(
                text.replace(
                    '"Project status | Ordinality"',
                    '"Project status | Ordinality early developer preview platform matrix and limitations"',
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("/status/: <title> exceeds 60 chars" in e for e in errors), errors)

    def test_rejects_over_and_under_budget_descriptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            over_budget = (
                '"Ordinality 0.1.0 early developer preview status on macOS, Linux, and Windows, '
                "covering Git colocation, ord-tui, editors/vscode, docs/prototypes/, and draft format "
                'and compliance limitations."'
            )
            under_budget = '"Too short description for the home page."'
            text = text.replace(
                '"Ordinality 0.1.0 early developer preview status for macOS, Linux, and Windows: Git colocation, ord-tui, VS Code, and draft format limits."',
                over_budget,
                1,
            ).replace(
                '"See what you and your coding agent changed, undo a single task cleanly, and share a signed verifiable record of the work with any reviewer."',
                under_budget,
                1,
            )
            build_mjs.write_text(text, encoding="utf-8")
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any('/status/: <meta name="description"> must be 120-155 chars' in e for e in errors), errors)
            self.assertTrue(any('/: <meta name="description"> must be 120-155 chars' in e for e in errors), errors)

    def test_rejects_missing_open_graph_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            build_mjs.write_text(
                text.replace("        '<meta property=\"og:locale\" content=\"en_US\">',\n", "")
                .replace("        '<meta property=\"og:image:type\" content=\"image/jpeg\">',\n", "")
                .replace('        `<meta property="og:image:alt" content="${escapedOgImageAlt}">`,\n', ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("og:locale" in e for e in errors), errors)
            self.assertTrue(any("og:image:type" in e for e in errors), errors)
            self.assertTrue(any("missing og:image:alt" in e for e in errors), errors)

    def test_rejects_invalid_social_card_dimensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            # Minimal valid JPEG SOI + SOF0 segment declaring 640x480 dimensions.
            bad_jpeg = b"\xff\xd8\xff\xc0\x00\x0b\x08\x01\xe0\x02\x80\x03\x01\x11\x00\xff\xd9"
            (site_copy / "social.jpg").write_bytes(bad_jpeg)
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("expected 1200x630 JPEG, got 640x480" in e for e in errors), errors)

    def _copy_site_with_prototypes(self, tmp: str) -> Path:
        site_copy, _ = self._copy_site(tmp)
        proto_copy = Path(tmp) / "docs" / "prototypes"
        shutil.copytree(
            site_audit.REPO_ROOT / "docs" / "prototypes",
            proto_copy,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.py", "*.pyc"),
        )
        return site_copy

    def test_rejects_packaged_html_route_missing_from_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            build_mjs.write_text(
                text.replace(
                    "addText('/robots.txt',",
                    "addText('/unmapped/', 'text/html', '<!doctype html><title>Unmapped</title>');\naddText('/robots.txt',",
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(
                any("packaged HTTP 200 HTML route missing from /sitemap.xml: /unmapped/" in e for e in errors),
                errors,
            )

    def test_rejects_missing_workbench_legacy_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            handler_mjs = site_copy / "handler.mjs"
            text = handler_mjs.read_text(encoding="utf-8")
            handler_mjs.write_text(
                text.replace("  '/workbench/TryIt.html': '/try/'\n", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("GET /workbench/TryIt.html: expected 308 -> /try/" in e for e in errors), errors)

    def test_rejects_404_missing_noindex_and_leaked_seo_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            handler = site_copy / "handler.mjs"
            handler.write_text(
                handler.read_text(encoding="utf-8").replace(
                    "if (!found) headers.set('X-Robots-Tag', 'noindex');\n", ""
                ),
                encoding="utf-8",
            )
            build = site_copy / "build.mjs"
            build.write_text(
                build.read_text(encoding="utf-8").replace(
                    "id === '404'", "false"
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("GET 404: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("HEAD 404: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("GET /404.html: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("GET 404: missing noindex robots meta tag" in e for e in errors), errors)
            self.assertTrue(any('GET 404: must not emit rel="canonical"' in e for e in errors), errors)
            self.assertTrue(any("GET 404: must not emit og: tags" in e for e in errors), errors)
            self.assertTrue(any("GET 404: must not emit twitter: tags" in e for e in errors), errors)

    def test_rejects_incomplete_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_dst = Path(tmp) / "docs" / "prototypes"
            proto_dst.mkdir(parents=True, exist_ok=True)
            for name in ("index.html", "tokens.css", "app.js"):
                shutil.copy2(site_audit.REPO_ROOT / "docs" / "prototypes" / name, proto_dst / name)
            build_mjs = site_copy / "build.mjs"
            build_mjs.write_text(
                build_mjs.read_text(encoding="utf-8").replace(", '/workbench/'", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertIn(
                "missing expected route https://ordinality.dev/workbench/",
                "\n".join(errors),
            )

    def test_control_border_contrast_passes_on_repo_and_rejects_low_contrast_history_item(self) -> None:
        self.assertEqual(site_audit.audit_control_border_contrast_check(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            original = css.read_text(encoding="utf-8")
            target = "  border: 1px solid var(--control-border);\n  border-left: 3px solid transparent;"
            self.assertIn(target, original)
            css.write_text(
                original.replace(
                    target,
                    "  border: 1px solid var(--hairline);\n  border-left: 3px solid transparent;",
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_control_border_contrast_check(site_copy)
            self.assertGreaterEqual(len(errors), 3, errors)
            self.assertTrue(all(".history-item" in err for err in errors), errors)

    def test_rejects_narrow_availability_table_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                '  .availability :is(tbody, tr, th[scope="row"], td) { display: block; width: 100% }',
                "  .availability th:first-child { width: 46% }",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("narrow th:first-child percentage width" in e for e in errors), errors)
            self.assertTrue(any("stack .availability table rows with display: block" in e for e in errors), errors)

    def test_rejects_missing_availability_table_link_styles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    ".availability td a { color: var(--cobalt); text-decoration: underline; text-underline-offset: .2em }\n",
                    "",
                    1,
                )
                .replace(".availability td a:hover { color: var(--cobalt-hover) }\n", "", 1)
                .replace(".availability td a code { color: inherit }\n", "", 1)
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("missing .availability td a rule" in e for e in errors), errors)
            self.assertTrue(any("missing .availability td a:hover rule" in e for e in errors), errors)
            self.assertTrue(any("missing .availability td a code rule" in e for e in errors), errors)

    def test_rejects_workflow_heading_token_regression_and_mobile_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".workflow-intro h1 { font-size: var(--text-heading-xl);",
                ".workflow-intro h1 { font-size: var(--text-heading-lg);",
                1,
            ).replace(
                ".intro:not(.workflow-intro) h1, .hero h1",
                ".intro h1, .hero h1",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".workflow-intro h1 must use var(--text-heading-xl)" in e for e in errors), errors)
            self.assertTrue(any("scope .intro:not(.workflow-intro) h1" in e for e in errors), errors)

    def test_accepts_wrapped_dir_label_and_rejects_unwrapped_inline_code_in_docs_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            self.assertEqual(site_audit.audit_docs_links(site_copy, summary_copy), [])

            docs_html = site_copy / "docs.html"
            text = docs_html.read_text(encoding="utf-8")
            unwrapped = text.replace(
                '<span class="dir-label">Interactive TUI (<code>ord-tui</code>)</span>',
                "Interactive TUI (<code>ord-tui</code>)",
                1,
            )
            self.assertNotEqual(text, unwrapped)
            docs_html.write_text(unwrapped, encoding="utf-8")

            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("contains direct <code> child" in e for e in errors), errors)

    def test_rejects_directory_arrow_missing_flex_shrink_and_unscoped_span(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site-sandbox.css"
            text = css.read_text(encoding="utf-8")

            missing_shrink = text.replace(
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl); flex-shrink: 0 }',
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl) }',
                1,
            )
            self.assertNotEqual(text, missing_shrink)
            css.write_text(missing_shrink, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any('.directory li a > span[aria-hidden="true"] must set flex-shrink: 0' in e for e in errors),
                errors,
            )

            unscoped = text.replace(
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl); flex-shrink: 0 }',
                ".directory li a span { color: var(--cobalt); font-size: var(--text-xl) }",
                1,
            )
            self.assertNotEqual(text, unscoped)
            css.write_text(unscoped, encoding="utf-8")
            unscoped_errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("must be scoped to .directory li a > span" in e for e in unscoped_errors),
                unscoped_errors,
            )
            self.assertTrue(
                any('missing scoped .directory li a > span[aria-hidden="true"]' in e for e in unscoped_errors),
                unscoped_errors,
            )


if __name__ == "__main__":
    unittest.main()
