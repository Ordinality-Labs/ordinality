#!/usr/bin/env python3
"""Unit tests for companion-tool parity checks in site/site_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditCompanionParityTests(unittest.TestCase):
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

    def test_rejects_missing_neovim_pricing_and_container_companion_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            for page in ("docs.html", "status.html", "pricing.html"):
                path = site_copy / page
                path.write_text(
                    path.read_text(encoding="utf-8")
                    .replace("editors/neovim/README.md", "editors/removed/README.md")
                    .replace("ordinality.nvim", "removed.nvim")
                    .replace("ord-mcp", "ord-removed"),
                    encoding="utf-8",
                )
            try_path = site_copy / "try.html"
            try_text = try_path.read_text(encoding="utf-8")
            try_path.write_text(
                try_text.replace(
                    "includes <code>ord</code>, <code>pqvcs-sign</code>, <code>ord-tui</code>, and <code>ord-mcp</code>",
                    "includes <code>ord</code> and <code>pqvcs-sign</code>",
                ),
                encoding="utf-8",
            )
            docs_errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("editors/neovim/README.md" in e for e in docs_errors), docs_errors)
            status_errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("ordinality.nvim" in e for e in status_errors), status_errors)
            self.assertTrue(any("editors/neovim/readme.md" in e for e in status_errors), status_errors)
            pricing_errors = site_audit.audit_pricing_parity(site_copy)
            self.assertTrue(any("ord-mcp" in e for e in pricing_errors), pricing_errors)
            self.assertTrue(any("ordinality.nvim" in e for e in pricing_errors), pricing_errors)
            try_errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("ord-tui in GHCR container docs" in e for e in try_errors), try_errors)
            self.assertTrue(any("ord-mcp in GHCR container docs" in e for e in try_errors), try_errors)


if __name__ == "__main__":
    unittest.main()
