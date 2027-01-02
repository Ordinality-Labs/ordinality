#!/usr/bin/env python3
"""Regression tests for site surface links, metadata keywords, and OS sandboxing parity."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditSurfacesTests(unittest.TestCase):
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

    def test_rejects_omitted_surfaces_metadata_keywords_and_sandbox_caveats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)

            # Removing a CI action / demo / appliance link from docs.html must fail audit_docs_links.
            docs_path = site_copy / "docs.html"
            docs_orig = docs_path.read_text(encoding="utf-8")
            docs_path.write_text(
                docs_orig.replace("actions/verify-proof/README.md", "actions/removed/README.md"),
                encoding="utf-8",
            )
            docs_errs = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("actions/verify-proof" in e for e in docs_errs), docs_errs)
            docs_path.write_text(docs_orig, encoding="utf-8")

            # Removing appliance/support links from pricing.html or portal.html must fail audit_pricing_parity.
            portal_path = site_copy / "portal.html"
            portal_orig = portal_path.read_text(encoding="utf-8")
            portal_path.write_text(
                portal_orig.replace("deploy/helm/ordinality-appliance/README.md", "deploy/removed/README.md"),
                encoding="utf-8",
            )
            pricing_errs = site_audit.audit_pricing_parity(site_copy)
            self.assertTrue(any("portal.html" in e and "Helm chart" in e for e in pricing_errs), pricing_errs)
            portal_path.write_text(portal_orig, encoding="utf-8")

            # Removing OS sandboxing caveat or CI action links from status.html must fail audit_status_and_honesty.
            status_path = site_copy / "status.html"
            status_orig = status_path.read_text(encoding="utf-8")
            status_path.write_text(
                status_orig.replace('data-caveat-id="agent-sandbox"', 'data-caveat-id="removed"')
                .replace("--sandbox off", "--removed"),
                encoding="utf-8",
            )
            status_errs = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("agent-sandbox" in e for e in status_errs), status_errs)
            self.assertTrue(any("--sandbox off" in e for e in status_errs), status_errs)
            status_path.write_text(status_orig, encoding="utf-8")

            # Removing sandbox flags from try.html must fail audit_install_parity.
            try_path = site_copy / "try.html"
            try_orig = try_path.read_text(encoding="utf-8")
            try_path.write_text(try_orig.replace("AppContainer", "Removed"), encoding="utf-8")
            try_errs = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("appcontainer" in e.lower() for e in try_errs), try_errs)
            try_path.write_text(try_orig, encoding="utf-8")

            # Removing metadata keyword or agent-sandbox highlight must fail audit_sandbox_and_metadata_parity.
            build_path = site_copy / "build.mjs"
            build_orig = build_path.read_text(encoding="utf-8")
            build_path.write_text(
                build_orig.replace("CI verification actions", "CI actions"),
                encoding="utf-8",
            )
            meta_errs = site_audit.audit_sandbox_and_metadata_parity(site_copy)
            self.assertTrue(any("ci verification actions" in e for e in meta_errs), meta_errs)
            build_path.write_text(build_orig, encoding="utf-8")

            pages_js_path = site_copy / "site-pages.js"
            pages_js_orig = pages_js_path.read_text(encoding="utf-8")
            pages_js_path.write_text(
                pages_js_orig.replace("'agent-sandbox'", "'removed'"),
                encoding="utf-8",
            )
            sandbox_errs = site_audit.audit_sandbox_and_metadata_parity(site_copy)
            self.assertTrue(any("platformCaveats.linux" in e for e in sandbox_errs), sandbox_errs)
            pages_js_path.write_text(pages_js_orig, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
