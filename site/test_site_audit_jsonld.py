#!/usr/bin/env python3
"""JSON-LD regression unit tests across all indexable routes in site/site_audit.py."""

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
                "      commercialOffer(commercialOfferIds.team, 'Team (per seat / month, billed annually)', `${url}#pricing-configurator`, avail, '49', 1, 50, 1, 'MON', 'month', '$49 USD per seat per month, billed annually ($588 USD per seat per year) for 1 to 50 seats.'),"
            )
            team_replacement = (
                "      { ...commercialOffer(commercialOfferIds.team, 'Team (per seat / month, billed annually)', `${url}#pricing-configurator`, avail, '49', 1, 50, 1, 'MON', 'month', '$49 USD per seat per month, billed annually ($588 USD per seat per year) for 1 to 50 seats.'), price: '49', itemOffered: swRef, priceSpecification: { '@type': 'PriceSpecification', price: '49', priceCurrency: 'USD' } },"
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
                .replace(
                    "          articleSection: extractDocsArticleSections(mainHtml)",
                    "          articleSection: ['Signed history', 'TUI, editor & walkthrough']",
                    1,
                )
                .replace(
                    "        crumb: 'Docs', url, socialImagePath, dateModified",
                    "        crumb: 'Docs', url, socialImagePath: '', dateModified: ''",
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

    def test_rejects_missing_site_entities_and_primary_links_on_non_home_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            status_target = (
                "    if (path === '/status/') {\n"
                "      return renderPageGraph({\n"
                "        primaryNode: { '@type': 'FAQPage', '@id': `${url}#faq`, name: title, description, url, inLanguage: 'en', mainEntity: extractStatusLimitationsFaq(mainHtml) },\n"
                "        crumb: 'Project status', url, socialImagePath, dateModified\n"
                "      });\n"
                "    }"
            )
            status_replacement = (
                "    if (path === '/status/') {\n"
                "      return renderJsonLd([\n"
                "        { '@type': 'FAQPage', '@id': `${url}#faq`, name: title, description, url, inLanguage: 'en', image: socialImage(socialImagePath), dateModified, mainEntity: extractStatusLimitationsFaq(mainHtml) },\n"
                "        breadcrumb('Project status', url)\n"
                "      ]);\n"
                "    }"
            )
            self.assertIn(status_target, text)
            build_jsonld.write_text(text.replace(status_target, status_replacement, 1), encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn("/status/: JSON-LD @graph missing @type Organization", joined)
            self.assertIn("/status/: JSON-LD @graph missing @type WebSite", joined)
            self.assertIn("/status/: JSON-LD @graph missing @type SoftwareApplication", joined)
            self.assertIn("/status/: JSON-LD @graph missing @type SoftwareSourceCode", joined)
            self.assertIn("/status/: FAQPage missing isPartOf @id https://ordinality.dev/#website", joined)
            self.assertIn("/status/: FAQPage missing publisher @id https://ordinality.dev/#organization", joined)
            self.assertIn("/status/: FAQPage missing about @id https://ordinality.dev/#software", joined)

    def test_rejects_missing_non_docs_dates_and_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            home_target = "    if (path === '/') return renderJsonLd(canonicalSiteEntities(description, { socialImagePath, dateModified }));"
            howto_target = "      crumb, url, socialImagePath, dateModified"
            wb_target = "      crumb: 'Workbench', url, socialImagePath, dateModified"
            self.assertIn(home_target, text)
            self.assertIn(howto_target, text)
            self.assertIn(wb_target, text)
            updated = (
                text.replace(home_target, "    if (path === '/') return renderJsonLd(canonicalSiteEntities(description));", 1)
                .replace(howto_target, "      crumb, url, socialImagePath: '', dateModified: ''", 1)
                .replace(wb_target, "      crumb: 'Workbench', url, socialImagePath: '', dateModified: ''", 1)
            )
            build_jsonld.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn("/: WebSite missing valid 1200x630 fingerprinted social ImageObject", joined)
            self.assertIn("/: WebSite missing valid ISO dateModified", joined)
            self.assertIn("/how-it-works/: HowTo missing valid 1200x630 fingerprinted social-how-it-works ImageObject", joined)
            self.assertIn("/how-it-works/: HowTo missing valid ISO dateModified", joined)
            self.assertIn("/workbench/: WebApplication missing valid 1200x630 fingerprinted social-workbench ImageObject", joined)
            self.assertIn("/workbench/: WebApplication missing valid ISO dateModified", joined)
            self.assertIn("/workbench/: missing JSON-LD dateModified to match /sitemap.xml <lastmod>", joined)

    def test_rejects_missing_appliance_offers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            target = "    author: orgRef, publisher: orgRef,\n    offers: Object.values(commercialOfferIds).map(id => ({ '@id': id }))"
            self.assertIn(target, text)
            build_jsonld.write_text(text.replace(target, "    author: orgRef, publisher: orgRef", 1), encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn("/pricing/: #appliance.offers must reference", joined)

    def test_rejects_missing_software_source_code_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            target = (
                "        programmingLanguage: 'Rust', isAccessibleForFree: true,\n"
                "        url: `${origin}/`, installUrl: `${origin}/try/`, softwareHelp: `${origin}/docs/`,"
            )
            self.assertIn(target, text)
            build_jsonld.write_text(text.replace(target, "        url: `${origin}/`,", 1), encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn('/: #software missing programmingLanguage "Rust"', joined)
            self.assertIn("/: #software missing installUrl https://ordinality.dev/try/", joined)
            self.assertIn("/: #software missing softwareHelp https://ordinality.dev/docs/", joined)
            self.assertIn("/: #software missing isAccessibleForFree true", joined)

    def test_rejects_missing_howto_steps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_jsonld = site_copy / "build_jsonld.mjs"
            text = build_jsonld.read_text(encoding="utf-8")
            target = "      primaryNode: { '@type': 'HowTo', '@id': `${url}#howto`, name, description, url, inLanguage: 'en', step },"
            self.assertIn(target, text)
            build_jsonld.write_text(
                text.replace(
                    target,
                    "      primaryNode: { '@type': 'HowTo', '@id': `${url}#howto`, name, description, url, inLanguage: 'en', step: [] },",
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            joined = "\n".join(errors)
            self.assertIn("/how-it-works/: HowTo missing non-empty step array", joined)
            self.assertIn("/try/: HowTo missing non-empty step array", joined)


if __name__ == "__main__":
    unittest.main()
