#!/usr/bin/env python3
"""JSON-LD regression unit tests for /pricing/ and /docs/ in site/site_audit.py."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import site_audit


class SiteAuditJsonLdTests(unittest.TestCase):
    def _copy_site_with_prototypes(self, tmp: str) -> Path:
        root = Path(tmp)
        site_copy = root / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        proto_src = site_audit.REPO_ROOT / "docs" / "prototypes"
        proto_dst = root / "docs" / "prototypes"
        shutil.copytree(
            proto_src,
            proto_dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        return site_copy

    def test_live_billing_and_preview_builds_pass_jsonld_audit(self) -> None:
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            with mock.patch.dict(os.environ, base_env, clear=True):
                self.assertEqual(site_audit.audit_build_and_worker(site_copy), [])
            live_env = dict(base_env, ORD_BILLING_ENABLED="1")
            with mock.patch.dict(os.environ, live_env, clear=True):
                self.assertEqual(site_audit.audit_build_and_worker(site_copy), [])

    def test_rejects_flat_unspecd_paid_offers_and_software_links_on_paid_tiers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            team_target = (
                "      commercialOffer('Team (per seat / month, billed annually)', `${url}#pricing-configurator`, avail, '49', 1, 50, 1, 'MON', 'month', '$49 USD per seat per month, billed annually ($588 USD per seat per year) for 1 to 50 seats.'),"
            )
            team_replacement = (
                "      { ...commercialOffer('Team (per seat / month, billed annually)', `${url}#pricing-configurator`, avail, '49', 1, 50, 1, 'MON', 'month', '$49 USD per seat per month, billed annually ($588 USD per seat per year) for 1 to 50 seats.'), price: '49', itemOffered: swRef, priceSpecification: { '@type': 'PriceSpecification', price: '49', priceCurrency: 'USD' } },"
            )
            self.assertIn(team_target, text)
            updated = text.replace(team_target, team_replacement, 1)
            self.assertNotEqual(text, updated)
            build_jsonld.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn(
                'OfferCatalog Offer "Team (per seat / month, billed annually)" missing itemOffered @id https://ordinality.dev/#appliance',
                joined,
            )
            self.assertIn(
                'OfferCatalog Offer "Team (per seat / month, billed annually)" must not emit flat top-level price on paid per-seat tier',
                joined,
            )
            self.assertIn(
                'OfferCatalog Offer "Team (per seat / month, billed annually)" missing valid UnitPriceSpecification',
                joined,
            )

    def test_rejects_missing_preview_availability_and_wrong_live_availability(self) -> None:
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            target = "    const avail = `https://schema.org/${billingMode === 'live' ? 'InStock' : 'LimitedAvailability'}`;"
            self.assertIn(target, text)

            # Preview mode wrongly emitting InStock
            build_jsonld.write_text(
                text.replace(target, "    const avail = 'https://schema.org/InStock';", 1),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, base_env, clear=True):
                preview_errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(
                any("preview-mode availability must be PreOrder or LimitedAvailability" in e for e in preview_errors),
                preview_errors,
            )

            # Live mode wrongly emitting LimitedAvailability
            build_jsonld.write_text(
                text.replace(target, "    const avail = 'https://schema.org/LimitedAvailability';", 1),
                encoding="utf-8",
            )
            live_env = dict(base_env, ORD_BILLING_ENABLED="1")
            with mock.patch.dict(os.environ, live_env, clear=True):
                live_errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(
                any("live-mode availability must be https://schema.org/InStock" in e for e in live_errors),
                live_errors,
            )

    def test_rejects_stale_docs_article_section_and_missing_techarticle_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            updated = (
                text.replace("          mainEntityOfPage: { '@type': 'WebPage', '@id': url },\n", "", 1)
                .replace("          image: { '@type': 'ImageObject', url: `${origin}${socialImagePath}`, width: 1200, height: 630 },\n", "", 1)
                .replace("          dateModified, ", "          ", 1)
                .replace(
                    "          articleSection: extractDocsArticleSections(mainHtml)",
                    "          articleSection: ['Signed history', 'TUI, editor & walkthrough']",
                    1,
                )
            )
            self.assertNotEqual(text, updated)
            build_jsonld.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn("/docs/: TechArticle missing valid mainEntityOfPage", joined)
            self.assertIn("/docs/: TechArticle missing valid 1200x630 fingerprinted social-docs ImageObject", joined)
            self.assertIn("/docs/: TechArticle missing valid ISO dateModified", joined)
            self.assertIn("/docs/: TechArticle.articleSection", joined)
            self.assertIn("/docs/: TechArticle.articleSection must include MCP", joined)


if __name__ == "__main__":
    unittest.main()
