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


if __name__ == "__main__":
    unittest.main()
