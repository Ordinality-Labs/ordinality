#!/usr/bin/env python3
"""Unit tests for internal workbench handoff link auditing in site/site_audit_links.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class WorkbenchHandoffAuditTests(unittest.TestCase):
    def _copy_site_and_docs(self, tmp: str) -> Path:
        root = Path(tmp)
        site_copy = root / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        proto_dst = root / "docs" / "prototypes"
        proto_dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(site_audit.REPO_ROOT / "docs" / "prototypes" / "app.js", proto_dst / "app.js")
        return site_copy

    def test_workbench_handoff_links_passes_on_repo(self) -> None:
        errors = site_audit.audit_workbench_handoff_links(site_audit.SITE_DIR)
        self.assertEqual(errors, [])
        report = site_audit.run_audit(skip_build=True)
        self.assertIn("workbench_handoff_links", report["checks"])
        self.assertEqual(report["checks"]["workbench_handoff_links"], [])

    def test_rejects_bad_workbench_view_and_unsupported_query_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_and_docs(tmp)
            home_html = site_copy / "home.html"
            home_html.write_text(
                home_html.read_text(encoding="utf-8")
                .replace("/workbench/#offline-proofs", "/workbench/#nonexistent-view", 1)
                .replace("/workbench/#working-copy", "/workbench/#working-copy?bogus=1", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_workbench_handoff_links(site_copy)
            self.assertTrue(any("unknown view 'nonexistent-view'" in e for e in errors), errors)
            self.assertTrue(any("unsupported hash query key 'bogus'" in e for e in errors), errors)

    def test_rejects_cli_drawer_missing_flag_selective_undo_mismatch_and_bare_docs_card(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_and_docs(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8").replace(
                    "/workbench/#working-copy?cli=1",
                    "/workbench/#working-copy",
                    1,
                ),
                encoding="utf-8",
            )
            docs_html = site_copy / "docs.html"
            docs_html.write_text(
                docs_html.read_text(encoding="utf-8").replace(
                    "/workbench/#working-copy?cli=1",
                    "/workbench/",
                    1,
                ),
                encoding="utf-8",
            )
            home_html = site_copy / "home.html"
            home_html.write_text(
                home_html.read_text(encoding="utf-8").replace(
                    'href="/workbench/#action-log">Preview selective undo',
                    'href="/workbench/#working-copy">Preview selective undo',
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_workbench_handoff_links(site_copy)
            self.assertTrue(any("site/try.html" in e and "must include cli=1" in e for e in errors), errors)
            self.assertTrue(any("site/docs.html" in e and "must not use bare '/workbench/'" in e for e in errors), errors)
            self.assertTrue(any("site/docs.html" in e and "must include cli=1" in e for e in errors), errors)
            self.assertTrue(any("site/home.html" in e and "must target #action-log" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
