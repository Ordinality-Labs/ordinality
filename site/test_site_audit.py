#!/usr/bin/env python3
"""Unit tests for site/site_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import live_audit
import site_audit


class SiteAuditTests(unittest.TestCase):
    def test_repo_site_passes_full_audit(self) -> None:
        report = site_audit.run_audit()
        self.assertTrue(report["passed"], f"Expected site audit to pass, got errors: {report['errors']}")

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

    def test_rejects_false_1_0_claim_and_stale_commit_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            status = site_copy / "status.html"
            text = status.read_text(encoding="utf-8")
            status.write_text(text + "\n<p>1.0 format approved at 65a673b8</p>\n", encoding="utf-8")
            errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("1.0 format approval" in e for e in errors))
            self.assertTrue(any("65a673b8" in e for e in errors))

    def test_rejects_disabled_github_pages_and_missing_doc_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            docs_html = site_copy / "docs.html"
            text = docs_html.read_text(encoding="utf-8")
            docs_html.write_text(
                text.replace(
                    "{{docs}}/m2/README.md",
                    "https://ordinality-labs.github.io/ordinality/m2/index.html",
                ).replace(
                    "{{docs}}/m3/format.md",
                    "{{docs}}/m3/does-not-exist.md",
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("disabled GitHub Pages" in e for e in errors), errors)
            self.assertTrue(any("does not exist at docs/m3/does-not-exist.md" in e for e in errors), errors)

    def test_rejects_mobile_css_nav_cascade_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                css.read_text(encoding="utf-8")
                + "\n@media (max-width: 54rem) { nav ul { justify-content: center; gap: 1.5rem } }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("overriding narrow mobile navigation" in e for e in errors))

    def test_rejects_missing_install_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8").replace("brew install ordinality", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("Homebrew install command" in e for e in errors))

    def test_tablist_aria_passes_on_repo(self) -> None:
        errors = site_audit.audit_tablist_aria(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_tablist_missing_aria_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            workflow = site_copy / "workflow.html"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(' aria-controls="wf-lens-panel"', "", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_tablist_aria(site_copy)
            self.assertTrue(any("missing aria-controls" in e for e in errors), errors)

    def test_rejects_tablist_missing_tabpanel_role(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            workflow = site_copy / "workflow.html"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(' role="tabpanel"', "", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_tablist_aria(site_copy)
            self.assertTrue(any('missing role="tabpanel"' in e for e in errors), errors)

    def test_rejects_tablist_missing_aria_labelledby(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            workflow = site_copy / "workflow.html"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(' aria-labelledby="wf-tab-al"', "", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_tablist_aria(site_copy)
            self.assertTrue(any("missing aria-labelledby" in e for e in errors), errors)

    def test_rejects_tablist_dangling_aria_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            workflow = site_copy / "workflow.html"
            text = workflow.read_text(encoding="utf-8")
            workflow.write_text(
                text.replace('aria-controls="wf-lens-panel"', 'aria-controls="missing-panel"', 1).replace(
                    'aria-labelledby="wf-tab-al"', 'aria-labelledby="missing-tab"', 1
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_tablist_aria(site_copy)
            self.assertTrue(any('aria-controls="missing-panel"' in e for e in errors), errors)
            self.assertTrue(any('aria-labelledby="missing-tab"' in e for e in errors), errors)


class LiveSiteAuditTests(unittest.TestCase):
    def test_live_audit_fails_on_stale_december_site(self) -> None:
        stale_pages = {
            "https://ordinality.dev/": (200, "text/html; charset=utf-8", "<!doctype html><p>Home</p>"),
            "https://ordinality.dev/status/": (
                200,
                "text/html; charset=utf-8",
                "<!doctype html><p>Snapshot 65a673b8: 1.0 format approved on 2026-12-20.</p>",
            ),
            "https://ordinality.dev/try/": (
                200,
                "text/html; charset=utf-8",
                "<!doctype html><pre>ord proof verify change.ocp</pre>",
            ),
            "https://ordinality.dev/docs/": (
                200,
                "text/html; charset=utf-8",
                '<!doctype html><a href="https://ordinality-labs.github.io/ordinality/">Docs</a>',
            ),
            "https://ordinality.dev/workbench/": (404, "text/plain", "Not found"),
            "https://ordinality.dev/security/": (404, "text/plain", "Not found"),
        }

        def fake_fetch(url: str, method: str = "GET", timeout: float = 15.0):
            return stale_pages.get(url, (404, "text/plain", "Not found"))

        findings = live_audit.audit_live_site(
            fetcher=fake_fetch,
            link_checker=lambda url: (False, "HTTP 404") if "github.io" in url else (True, "HTTP 200"),
        )
        joined = "\n".join(findings)
        self.assertIn("1.0 format approved", joined)
        self.assertIn("65a673b8", joined)
        self.assertIn("--trust-anchors", joined)
        self.assertIn("/workbench/", joined)
        self.assertIn("styled text/html 404", joined)
        self.assertIn("ordinality-labs.github.io", joined)

    def test_live_audit_passes_on_updated_worker_responses(self) -> None:
        fresh_pages = {
            "https://ordinality.dev/": (
                200,
                "text/html; charset=utf-8",
                '<!doctype html><a href="https://github.com/Ordinality-Labs/ordinality">GitHub</a>',
            ),
            "https://ordinality.dev/status/": (
                200,
                "text/html; charset=utf-8",
                '<!doctype html><p>Early developer preview</p>'
                '<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/docs/index.md">Docs</a>',
            ),
            "https://ordinality.dev/try/": (
                200,
                "text/html; charset=utf-8",
                "<!doctype html><pre>ord proof verify change.ocp --trust-anchors signers --json</pre>",
            ),
            "https://ordinality.dev/docs/": (
                200,
                "text/html; charset=utf-8",
                '<!doctype html><a href="/workbench/">Workbench</a>'
                '<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/docs/guides/tutorial.md">Tutorial</a>',
            ),
            "https://ordinality.dev/workbench/": (200, "text/html; charset=utf-8", "<!doctype html><p>WB</p>"),
            "https://ordinality.dev/security/": (
                404,
                "text/html; charset=utf-8",
                "<!doctype html><h1>Page not found.</h1>",
            ),
        }

        def fake_fetch(url: str, method: str = "GET", timeout: float = 15.0):
            return fresh_pages[url]

        probed: list[str] = []

        def fake_link_checker(url: str) -> tuple[bool, str]:
            probed.append(url)
            return True, "HTTP 200"

        findings = live_audit.audit_live_site(fetcher=fake_fetch, link_checker=fake_link_checker)
        self.assertEqual(findings, [])
        self.assertEqual(
            probed,
            [
                "https://github.com/Ordinality-Labs/ordinality",
                "https://github.com/Ordinality-Labs/ordinality/blob/main/docs/index.md",
                "https://github.com/Ordinality-Labs/ordinality/blob/main/docs/guides/tutorial.md",
            ],
        )

    def test_rendered_external_links_reports_non_2xx_and_passes_on_200(self) -> None:
        ok_findings = live_audit.audit_rendered_external_links(
            site_audit.SITE_DIR,
            link_checker=lambda url: (True, "HTTP 200"),
        )
        self.assertEqual(ok_findings, [])

        bad_findings = live_audit.audit_rendered_external_links(
            site_audit.SITE_DIR,
            link_checker=lambda url: (False, "HTTP 404") if url.endswith("/docs/index.md") else (True, "HTTP 200"),
        )
        self.assertEqual(len(bad_findings), 1, bad_findings)
        self.assertIn("docs/index.md", bad_findings[0])
        self.assertIn("HTTP 404", bad_findings[0])


if __name__ == "__main__":
    unittest.main()
