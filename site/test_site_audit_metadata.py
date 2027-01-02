#!/usr/bin/env python3
"""Metadata and social card unit tests for site/site_audit.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import site as py_site
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import site_audit
import site_audit_metadata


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
                '"Ordinality 0.1.0 preview status for macOS, Linux, Windows: CI verification actions, ord-tui, ord-mcp, editors/neovim, and sandbox caveats."',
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

    def test_build_and_worker_passes_without_git_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertEqual(errors, [])

    def test_rejects_legacy_no_referrer_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            handler = site_copy / "handler.mjs"
            handler.write_text(
                handler.read_text(encoding="utf-8").replace(
                    "strict-origin-when-cross-origin", "no-referrer"
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("Referrer-Policy" in e for e in errors), errors)

    def test_proof_refusal_codes_passes_on_repo(self) -> None:
        codes, errors = site_audit.extract_wire_proof_refusal_codes(site_audit.REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertIn("ERR_PCC_DIGEST_MISMATCH", codes)
        self.assertIn("ERR_ACW_SCOPE", codes)
        self.assertEqual(
            site_audit.audit_proof_refusal_codes(site_audit.SITE_DIR, site_audit.REPO_ROOT),
            [],
        )

    def test_proof_refusal_codes_rejects_fabricated_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            js_path = site_copy / "site.js"
            js_text = js_path.read_text(encoding="utf-8")
            js_text = js_text.replace("ERR_PCC_DIGEST_MISMATCH", "DIGEST_MISMATCH", 1)
            js_text = js_text.replace("ERR_ACW_SCOPE", "SCOPE_VIOLATION", 1)
            js_path.write_text(js_text, encoding="utf-8")
            errors = site_audit.audit_proof_refusal_codes(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("DIGEST_MISMATCH" in e for e in errors), errors)
            self.assertTrue(any("SCOPE_VIOLATION" in e for e in errors), errors)

    def test_proof_refusal_codes_reports_missing_refusal_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            errors = site_audit.audit_proof_refusal_codes(site_copy, Path(tmp))
            self.assertTrue(any("refusal.rs" in e for e in errors), errors)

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
            text = build_mjs.read_text(encoding="utf-8")
            updated = text.replace(
                "  ...pages.map(([path]) => path),\n  '/workbench/'",
                "  ...pages.map(([path]) => path)",
                1,
            )
            self.assertNotEqual(text, updated)
            build_mjs.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertIn(
                "missing expected route https://ordinality.dev/workbench/",
                "\n".join(errors),
            )

    @staticmethod
    def _minimal_png_header(width: int, height: int) -> bytes:
        return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", width, height) + b"\x08\x02\x00\x00\x00"

    def test_rejects_invalid_non_square_and_undersized_png_logo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            logo_path = site_copy / "ordinality-logo.png"

            logo_path.write_bytes(b"not-a-png")
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("site/ordinality-logo.png: invalid PNG file" in e for e in errors), errors)

            logo_path.write_bytes(self._minimal_png_header(200, 120))
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("expected square PNG logo, got 200x120" in e for e in errors), errors)

            logo_path.write_bytes(self._minimal_png_header(64, 64))
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("expected at least 112x112 PNG, got 64x64" in e for e in errors), errors)

    def test_rejects_workbench_metadata_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_workbench_mjs = site_copy / "build_workbench.mjs"
            text = build_workbench_mjs.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    "'Explore Ordinality in your browser: inspect working-copy diffs, review signed agent runs, try selective undo, and verify proofs interactively.'",
                    "'Explore Ordinality in your browser: inspect working-copy changes, review signed agent runs, try selective undo, and verify proofs in an interactive walkthrough.'",
                    1,
                )
                .replace("    '  <meta property=\"og:locale\" content=\"en_US\">',\n", "", 1)
                .replace("    '  <meta property=\"og:image:type\" content=\"image/jpeg\">',\n", "", 1)
                .replace("    '  <meta property=\"og:type\" content=\"website\">',\n", "    '  <meta property=\"og:type\" content=\"article\">',\n", 1)
            )
            self.assertNotEqual(text, updated)
            build_workbench_mjs.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any('/workbench/: <meta name="description"> must be 120-155 chars' in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:type='website'" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:locale='en_US'" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:image:type='image/jpeg'" in e for e in errors), errors)

    def test_rejects_jsonld_svg_logo_and_mistyped_code_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    "url: `${origin}/assets/ordinality-logo.png`,",
                    "url: `${origin}/assets/ordinality-icon.svg`,",
                    1,
                )
                .replace(
                    "'@type': ['SoftwareApplication', 'SoftwareSourceCode'],",
                    "'@type': 'SoftwareApplication',",
                    1,
                )
            )
            self.assertNotEqual(text, updated)
            build_jsonld.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("Organization.logo must not use SVG URL" in e for e in errors), errors)
            self.assertTrue(any("codeRepository must include SoftwareSourceCode" in e for e in errors), errors)

    def test_rejects_unresolved_jsonld_id_refs_and_missing_webapplication_offers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            updated = (
                text.replace("        ...canonicalSiteEntities(),\n", "")
                .replace("      ...canonicalSiteEntities(),\n", "")
                .replace("        offers: freeOffer,\n", "", 1)
            )
            self.assertNotEqual(text, updated)
            build_jsonld.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("/docs/: unresolved JSON-LD @id reference https://ordinality.dev/#organization" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: unresolved JSON-LD @id reference https://ordinality.dev/#software" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: WebApplication missing valid Offer in offers" in e for e in errors), errors)

    def test_rejects_unlinked_pricing_offer_catalog_and_mailto_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            target = (
                "      commercialOffer('Enterprise (per seat / month, custom annual)', url, avail, '99', 50, 0, 1, 'MON', 'month', '$99 USD per seat per month on custom annual terms for 50 or more seats.')"
            )
            replacement = (
                "      { '@type': 'Offer', name: 'Enterprise (per seat / month, custom annual)', priceCurrency: 'USD', url: 'mailto:enterprise@ordinality.dev', availability: avail }"
            )
            self.assertIn(target, text)
            build_jsonld.write_text(text.replace(target, replacement, 1), encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("/pricing/: OfferCatalog Offer \"Enterprise (per seat / month, custom annual)\" url must start with https://" in e for e in errors), errors)
            self.assertTrue(any("/pricing/: OfferCatalog Offer \"Enterprise (per seat / month, custom annual)\" missing itemOffered @id https://ordinality.dev/#appliance" in e for e in errors), errors)
            self.assertTrue(any("/pricing/: OfferCatalog Offer \"Enterprise (per seat / month, custom annual)\" missing seller @id https://ordinality.dev/#organization" in e for e in errors), errors)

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

    def test_rejects_missing_security_headers_in_handler(self) -> None:
        header_cases = [
            ("headers.set('Strict-Transport-Security', STRICT_TRANSPORT_SECURITY);", "strict-transport-security"),
            ("'Content-Security-Policy': resolveCsp(pathname),", "content-security-policy"),
            ("'Permissions-Policy': PERMISSIONS_POLICY,", "permissions-policy"),
            ("'X-Frame-Options': X_FRAME_OPTIONS,", "x-frame-options"),
            ("'X-Content-Type-Options': X_CONTENT_TYPE_OPTIONS,", "x-content-type-options"),
            ("'Referrer-Policy': REFERRER_POLICY", "referrer-policy"),
        ]
        for snippet, expected_header in header_cases:
            with self.subTest(missing=expected_header), tempfile.TemporaryDirectory() as tmp:
                site_copy = self._copy_site_with_prototypes(tmp)
                handler = site_copy / "handler.mjs"
                original = handler.read_text(encoding="utf-8")
                self.assertIn(snippet, original)
                handler.write_text(original.replace(snippet, ""), encoding="utf-8")
                errors = site_audit.audit_build_and_worker(site_copy)
                self.assertTrue(
                    any(expected_header in e.lower() for e in errors),
                    f"Expected missing {expected_header} error, got: {errors}",
                )

    def test_standalone_prototypes_audit_passes_and_rejects_drift(self) -> None:
        self.assertEqual(site_audit.audit_standalone_prototypes(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_dir = site_copy.parent / "docs" / "prototypes"
            how_path = proto_dir / "HowItWorks.html"
            how_path.write_text(
                how_path.read_text(encoding="utf-8") + "\n<!-- stale prototype -->\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_standalone_prototypes(site_copy, proto_dir)
            self.assertTrue(any("out of sync with site/build.mjs" in e for e in errors), errors)

    def test_cli_sandbox_parity_reports_missing_rust_source_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            errors = site_audit.audit_cli_sandbox_parity(site_copy, Path(tmp))
            self.assertTrue(any("proof_create.rs" in e and "proof-warrant" in e for e in errors), errors)
            self.assertTrue(any("config.rs" in e and "config" in e for e in errors), errors)

    def test_rejects_nonexistent_fixture_data_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["init"]["json"]["data"]["repo_root"] = ".ord"
            fixtures["restore"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "restore",
                "ok": True,
                "data": {"from": "@-", "default_source": "@-"},
            }
            fixtures["proof-verify"]["json"]["data"]["scope_match"] = True
            fixtures["proof-warrant"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "proof warrant",
                "ok": True,
                "data": {"scope_globs": ["charts/**"]},
            }
            fixtures["proof-create"]["json"]["data"]["bundle"] = "change.ocp"
            fixtures["git-colocate"]["json"]["data"]["tracked_refs"] = ["refs/heads/main"]
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'init'" in e and "'repo_root'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'restore'" in e and "'default_source'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-verify'" in e and "'scope_match'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'scope_globs'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-create'" in e and "'bundle'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'git-colocate'" in e and "'tracked_refs'" in e for e in errors), errors)

    def test_cli_sandbox_parity_discovers_config_keys_in_config_module_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fake_repo = Path(tmp) / "repo"
            required_rels = {
                "crates/pqvcs-cli-runtime/src/json.rs",
                "crates/pqvcs-cli/src/cli.rs",
                "crates/pqvcs-cli/src/cli/cli_args.rs",
                "crates/pqvcs-cli/src/cli/metadata.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_create.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_create/cli_args.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_protect.rs",
                "crates/pqvcs-cli-mutate/src/commands/restore.rs",
                "crates/pqvcs-cli-inspect/src/commands/version.rs",
                "crates/pqvcs-kernel/src/git.rs",
                "crates/pqvcs-cli-git/src/git/drift.rs",
                "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs",
            }
            for specs in site_audit._FIXTURE_RUST_FIELD_SPECS.values():
                for rel, *_ in specs:
                    required_rels.add(rel)
            for rel in sorted(required_rels):
                dst = fake_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(site_audit.REPO_ROOT / rel, dst)

            # Place a stub config.rs without ConfigKey::as_str and put ConfigKey::as_str
            # in a nested submodule under crates/pqvcs-cli-inspect/src/commands/config/.
            config_rs = fake_repo / "crates/pqvcs-cli-inspect/src/commands/config.rs"
            config_rs.parent.mkdir(parents=True, exist_ok=True)
            config_rs.write_text("mod nested;\n", encoding="utf-8")
            nested_rs = fake_repo / "crates/pqvcs-cli-inspect/src/commands/config/nested/storage.rs"
            nested_rs.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                site_audit.REPO_ROOT / "crates/pqvcs-cli-inspect/src/commands/config/storage.rs",
                nested_rs,
            )

            self.assertEqual(site_audit.audit_cli_sandbox_parity(site_copy, fake_repo), [])

            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["config"]["json"]["data"]["unknown_key"] = True
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, fake_repo)
            self.assertTrue(
                any("fixture 'config'" in e and "unknown_key" in e for e in errors),
                errors,
            )

    def test_cli_contract_passes_on_repo(self) -> None:
        errors = site_audit.audit_cli_contract(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_skip_build_omits_cli_contract_and_in_process_import_avoids_subprocess(self) -> None:
        skip_report = site_audit.run_audit(skip_build=True)
        self.assertTrue(skip_report["passed"], skip_report["errors"])
        self.assertNotIn("cli_contract", skip_report["checks"])

        repo_root_str = str(site_audit.REPO_ROOT.resolve())
        before_sys_path = list(sys.path)
        self.assertIn(repo_root_str, [str(Path(p).resolve()) for p in before_sys_path])
        with (
            mock.patch.dict(sys.modules),
            mock.patch.object(
                site_audit_metadata.subprocess,
                "run",
                side_effect=AssertionError("audit_cli_contract should not spawn a subprocess for REPO_ROOT"),
            ),
        ):
            for mod_name in list(sys.modules):
                if mod_name == "scripts" or mod_name.startswith("scripts."):
                    sys.modules.pop(mod_name, None)
            errors = site_audit.audit_cli_contract(site_audit.SITE_DIR, site_audit.REPO_ROOT)
            self.assertEqual(errors, [])
            self.assertEqual(sys.path, before_sys_path)

        full_report = site_audit.run_audit(skip_build=False)
        self.assertTrue(full_report["passed"], full_report["errors"])
        self.assertIn("cli_contract", full_report["checks"])

    def test_cli_contract_custom_repo_root_uses_trusted_verifier_without_mutating_sys_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            custom_root = Path(tmp) / "custom-repo"
            poisoned_scripts = custom_root / "scripts"
            poisoned_scripts.mkdir(parents=True)
            (poisoned_scripts / "cli_contract_audit.py").write_text(
                'raise AssertionError("untrusted custom_root verifier executed")\n',
                encoding="utf-8",
            )
            custom_root_str = str(custom_root.resolve())
            before_sys_path = list(sys.path)
            errors = site_audit.audit_cli_contract(site_audit.SITE_DIR, custom_root)
            self.assertEqual(len(errors), 1)
            self.assertIn("CLI definition not found", errors[0])
            self.assertIn("custom-repo", errors[0])
            self.assertNotIn(custom_root_str, sys.path)
            self.assertEqual(sys.path, before_sys_path)

    def test_rejects_drifted_cli_flags_and_json_envelopes_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            site_js.write_text(
                site_js.read_text(encoding="utf-8")
                + "\nconst driftedCliFixtures = {\n"
                + "  badFlag: { cmd: 'ord proof warrant --allow --json', out: '{\"schema_version\":\"ordinality.cli.v1\",\"command\":\"proof.warrant\",\"result\":{}}' },\n"
                + "  badBundle: { cmd: 'ord proof protect --bundle out.ocp --json', out: '{\"schema\":\"ordinality.cli.v1\",\"command\":\"proof protect\",\"ok\":true,\"data\":{}}' },\n"
                + "  badJsonCmd: { cmd: 'ord completions bash --json', out: '{\"schema\":\"ordinality.cli.v1\",\"command\":\"completions\",\"ok\":true,\"data\":{}}' },\n"
                + "  bareVerify: { cmd: 'ord proof verify', out: '' },\n"
                + "};\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_cli_contract(site_copy)
            joined = "\n".join(errors)
            self.assertIn("--allow", joined)
            self.assertIn("--bundle", joined)
            self.assertIn("schema_version", joined)
            self.assertIn("completions", joined)
            self.assertIn("ord proof verify", joined)

    def test_rejects_json_envelope_on_help_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            for cmd in ("restore", "proof-warrant"):
                fixtures[cmd]["json"] = {
                    "schema": "ordinality.cli.v1",
                    "command": cmd.replace("-", " "),
                    "ok": True,
                    "data": {},
                }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'restore'" in e and "--help" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("fixture 'proof-warrant'" in e and "--help" in e for e in errors),
                errors,
            )

    def test_try_fixtures_audit_passes_on_repo(self) -> None:
        errors = site_audit.audit_try_fixtures(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_try_fixtures_rejects_missing_key_and_drifted_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures.pop("git-mapping")
            fixtures["init"]["json"] = {
                "schema_version": "ordinality.cli.v1",
                "command": "init",
                "ok": True,
                "result": {"repo_root": ".ord"},
            }
            fixtures["restore"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "restore",
                "ok": True,
                "data": {},
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_try_fixtures(site_copy)
            self.assertTrue(any("missing button keys" in e for e in errors), errors)
            self.assertTrue(any("schema_version" in e for e in errors), errors)
            self.assertTrue(any("result" in e for e in errors), errors)
            self.assertTrue(any("non-JSON command must have json: null" in e for e in errors), errors)

    def test_sitemap_lastmod_tracks_manifest_derived_inputs(self) -> None:
        all_routes = ("/", "/how-it-works/", "/try/", "/pricing/", "/portal/", "/docs/", "/status/", "/workbench/")
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, repo_dir = self._copy_site_with_prototypes(tmp), Path(tmp)
            base_env = {k: v for k, v in os.environ.items() if k not in {"SOURCE_DATE_EPOCH", "ORD_ALLOW_SHALLOW_LASTMOD", "CI"}}
            def git_run(args: list[str], date: str | None = None) -> None:
                env = {**base_env, **({"GIT_AUTHOR_DATE": f"{date}T12:00:00Z", "GIT_COMMITTER_DATE": f"{date}T12:00:00Z"} if date else {})}
                subprocess.run(["git", *args], cwd=str(repo_dir), env=env, check=True, capture_output=True, text=True)
            def build_dates() -> tuple[dict[str, str], str]:
                proc = subprocess.run(["node", "site/build.mjs"], cwd=str(repo_dir), env=base_env, capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                xml = (site_copy / "dist" / "public" / "sitemap.xml").read_text(encoding="utf-8")
                by_route = dict(re.findall(r"<url><loc>https://ordinality\.dev([^<]+)</loc><lastmod>([^<]+)</lastmod></url>", xml))
                self.assertEqual(set(by_route), set(all_routes))
                m = re.search(r'<script type="application/ld\+json">([\s\S]*?)</script>', (site_copy / "dist" / "public" / "docs" / "index.html").read_text(encoding="utf-8"))
                self.assertIsNotNone(m)
                articles = [n for n in json.loads(m.group(1)).get("@graph", []) if n.get("@type") == "TechArticle"]  # type: ignore[union-attr]
                return by_route, str(articles[0].get("dateModified", ""))
            for args in (["init"], ["config", "user.name", "Test"], ["config", "user.email", "test@ordinality.dev"], ["config", "commit.gpgsign", "false"], ["add", "-A"]):
                git_run(args)
            git_run(["commit", "-m", "baseline"], date="2026-01-01")
            expected = dict.fromkeys(all_routes, "2026-01-01")
            self.assertEqual(build_dates(), (expected, "2026-01-01"))
            cases: list[tuple[str, bytes, str, tuple[str, ...]]] = [
                ("social-how-it-works.jpg", b"\x00", "2026-01-02", ("/how-it-works/",)),
                ("workflow-proof-fixtures.generated.json", b"\n", "2026-01-03", ("/how-it-works/",)),
                ("try-fixtures.generated.json", b"\n", "2026-01-04", ("/try/", "/docs/", "/status/")),
                ("site-chart.css", b"\n/* touch */\n", "2026-01-05", ("/how-it-works/",)),
                ("site.css", b"\n/* touch */\n", "2026-01-06", all_routes[:-1]),
                ("layout.html", b"\n<!-- touch -->\n", "2026-01-07", all_routes),
                ("social-cards.json", b"\n", "2026-01-08", all_routes),
                ("build_jsonld.mjs", b"\n// touch\n", "2026-01-09", all_routes),
            ]
            for rel, suffix, date, affected in cases:
                (p := site_copy / rel).write_bytes(p.read_bytes() + suffix)
                git_run(["add", "-A"]); git_run(["commit", "-m", f"update {rel}"], date=date)
                expected.update(dict.fromkeys(affected, date))
                self.assertEqual(build_dates(), (expected, expected["/docs/"]), f"after updating {rel}")

    def test_cli_contract_audit_main_json_flag_emits_valid_json_report(self) -> None:
        repo_root_str = str(site_audit.REPO_ROOT.resolve())
        if repo_root_str not in sys.path:
            py_site.addsitedir(repo_root_str)
        from scripts import cli_contract_audit

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_contract_audit.main(["--scope", "site", "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertTrue(report["passed"])
        self.assertEqual(report["scope"], "site")
        self.assertEqual(report["error_count"], 0)
        self.assertIn("site", report["targets"])


if __name__ == "__main__":
    unittest.main()
