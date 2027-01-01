#!/usr/bin/env python3
"""Unit tests for site/live_audit.py."""

from __future__ import annotations

import unittest

import live_audit
import site_audit


class LiveSiteAuditTests(unittest.TestCase):
    def test_live_audit_fails_on_stale_december_site(self) -> None:
        stale_pages = {
            "https://ordinality.dev/": (200, "text/html; charset=utf-8", "<!doctype html><p>Home</p>"),
            "https://ordinality.dev/how-it-works/": (200, "text/html; charset=utf-8", "<!doctype html><p>How it works</p>"),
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
            "https://ordinality.dev/how-it-works/": (
                200,
                "text/html; charset=utf-8",
                "<!doctype html><p>How Ordinality works</p>",
            ),
            "https://ordinality.dev/status/": (
                200,
                "text/html; charset=utf-8",
                '<!doctype html><p>Early developer preview</p>'
                '<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/docs/README.md">Docs</a>',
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
                "https://github.com/Ordinality-Labs/ordinality/blob/main/docs/README.md",
                "https://github.com/Ordinality-Labs/ordinality/blob/main/docs/guides/tutorial.md",
            ],
        )

    def test_live_audit_fails_on_broken_how_it_works_route(self) -> None:
        base_pages = {
            "https://ordinality.dev/": (200, "text/html; charset=utf-8", "<!doctype html><p>Home</p>"),
            "https://ordinality.dev/how-it-works/": (200, "text/html; charset=utf-8", "<!doctype html><p>How</p>"),
            "https://ordinality.dev/status/": (200, "text/html; charset=utf-8", "<!doctype html><p>Status</p>"),
            "https://ordinality.dev/try/": (
                200,
                "text/html; charset=utf-8",
                "<!doctype html><pre>ord proof verify change.ocp --trust-anchors signers</pre>",
            ),
            "https://ordinality.dev/docs/": (200, "text/html; charset=utf-8", "<!doctype html><p>Docs</p>"),
            "https://ordinality.dev/workbench/": (200, "text/html; charset=utf-8", "<!doctype html><p>WB</p>"),
            "https://ordinality.dev/security/": (404, "text/html; charset=utf-8", "<!doctype html><h1>404</h1>"),
        }

        missing_pages = {**base_pages, "https://ordinality.dev/how-it-works/": (404, "text/html; charset=utf-8", "404")}
        missing_findings = live_audit.audit_live_site(
            fetcher=lambda url, method="GET", timeout=15.0: missing_pages[url],
            check_external_links=False,
        )
        self.assertTrue(
            any("/how-it-works/: expected HTTP 200, got HTTP 404" in f for f in missing_findings),
            missing_findings,
        )

        wrong_ct_pages = {
            **base_pages,
            "https://ordinality.dev/how-it-works/": (200, "text/plain; charset=utf-8", "plain text"),
        }
        wrong_ct_findings = live_audit.audit_live_site(
            fetcher=lambda url, method="GET", timeout=15.0: wrong_ct_pages[url],
            check_external_links=False,
        )
        self.assertTrue(
            any("/how-it-works/: expected text/html Content-Type" in f for f in wrong_ct_findings),
            wrong_ct_findings,
        )

    def test_rendered_external_links_reports_non_2xx_and_passes_on_200(self) -> None:
        ok_findings = live_audit.audit_rendered_external_links(
            site_audit.SITE_DIR,
            link_checker=lambda url: (True, "HTTP 200"),
        )
        self.assertEqual(ok_findings, [])

        bad_findings = live_audit.audit_rendered_external_links(
            site_audit.SITE_DIR,
            link_checker=lambda url: (False, "HTTP 404") if url.endswith("/docs/README.md") else (True, "HTTP 200"),
        )
        self.assertEqual(len(bad_findings), 1, bad_findings)
        self.assertIn("docs/README.md", bad_findings[0])
        self.assertIn("HTTP 404", bad_findings[0])


if __name__ == "__main__":
    unittest.main()
