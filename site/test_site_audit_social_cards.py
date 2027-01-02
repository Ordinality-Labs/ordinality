#!/usr/bin/env python3
"""Per-route social card audit unit tests for site/site_audit.py."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditSocialCardTests(unittest.TestCase):
    def _copy_site(self, tmp: str) -> Path:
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
        return site_copy

    def test_rejects_stale_cli_strings_in_social_cards_manifest_and_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            manifest_path = site_copy / "social-cards.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["cards"][0]["panelHeader"] = "$ ord log --verify"
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            template_path = site_copy / "social-card-template.html"
            template_path.write_text(
                template_path.read_text(encoding="utf-8") + "\n<!-- proof.ord -->\n",
                encoding="utf-8",
            )

            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("ord log --verify" in e for e in errors), errors)
            self.assertTrue(any("proof.ord" in e for e in errors), errors)

    def test_rejects_out_of_sync_social_card_after_manifest_edit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            manifest_path = site_copy / "social-cards.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for card in manifest["cards"]:
                if card["route"] == "/pricing/":
                    card["subtitle"] = "Updated pricing subtitle without regenerating JPEG."
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(
                any("site/social-pricing.jpg: out of sync with site/social-cards.json" in e for e in errors),
                errors,
            )

    def test_rejects_non_progressive_and_oversized_social_card(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            # Minimal valid baseline (SOF0, not progressive SOF2) 1200x630 JPEG.
            baseline_1200x630 = b"\xff\xd8\xff\xc0\x00\x0b\x08\x02\x76\x04\xb0\x03\x01\x11\x00\xff\xd9"
            (site_copy / "social-try.jpg").write_bytes(baseline_1200x630)

            docs_card = site_copy / "social-docs.jpg"
            docs_bytes = docs_card.read_bytes()
            docs_card.write_bytes(docs_bytes + b"\x00" * (100_500 - len(docs_bytes)))

            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(
                any("site/social-try.jpg: expected progressive JPEG (SOF2)" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("site/social-docs.jpg: size" in e and "exceeds 100000 byte budget" in e for e in errors),
                errors,
            )

    def test_rejects_route_social_card_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            updated = text.replace(
                "const socialImagePath = id === '404' ? '' : (socialCardsByRoute.get(path) || getSocialCard('/')).assetPath;",
                "const socialImagePath = id === '404' ? '' : (path === '/pricing/' ? '/assets/social.jpg' : (socialCardsByRoute.get(path) || getSocialCard('/')).assetPath);",
                1,
            )
            self.assertNotEqual(text, updated)
            build_mjs.write_text(updated, encoding="utf-8")

            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(
                any("/pricing/: og:image" in e and "does not match manifest asset '/assets/social-pricing.jpg'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("/pricing/: duplicate og:image also used by /" in e for e in errors),
                errors,
            )

    def test_cli_contract_rejects_proof_verify_without_trust_anchors_or_repo_in_social_cards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            manifest_path = site_copy / "social-cards.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            for card in manifest["cards"]:
                if card["route"] == "/how-it-works/":
                    card["panelHeader"] = "$ ord proof verify change.ocp"
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

            errors = site_audit.audit_cli_contract(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any(
                    "site/social-cards.json:" in e
                    and "runtime constraint: `ord proof verify` requires `--trust-anchors <PATH>` or `--repo <PATH>`" in e
                    for e in errors
                ),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
