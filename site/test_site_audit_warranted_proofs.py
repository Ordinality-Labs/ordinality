#!/usr/bin/env python3
"""Unit tests for warranted proof semantic checks in site/site_audit_fixture_specs.py."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditWarrantedProofTests(unittest.TestCase):
    def _copy_site(self, tmp: str) -> Path:
        root = Path(tmp)
        site_copy = root / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        return site_copy

    def test_rejects_warranted_proof_semantic_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["proof-create"]["json"]["data"]["warrant_id"] = None
            fixtures["proof-create"]["json"]["data"]["warrant_path"] = None
            fixtures["proof-create"]["json"]["data"]["evidence"]["warrant"] = {
                "status": "verified",
                "present": False,
                "absence": "explicit_human_device",
            }
            fixtures["proof-show"]["json"]["data"]["ids"]["warrant_id"] = "0" * 96
            fixtures["proof-show"]["json"]["data"]["warrant_scope"]["present"] = False
            fixtures["proof-verify"]["json"]["data"]["evaluation_time"] = None
            fixtures["who"]["status"] = "1 revision · Sales.tsx"
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8")
                .replace(" --output change.ocp --json", " --json")
                .replace(" --evaluation-time 1768478400000 --json", " --json"),
                encoding="utf-8",
            )
            docs_html = site_copy / "docs.html"
            docs_html.write_text(
                docs_html.read_text(encoding="utf-8").replace(
                    " --evaluation-time 1768478400000", ""
                ),
                encoding="utf-8",
            )
            workflow_html = site_copy / "workflow.html"
            workflow_html.write_text(
                workflow_html.read_text(encoding="utf-8").replace(
                    "ord proof create --warrant allowed.acw --output change.ocp",
                    "ord proof create --output change.ocp",
                ),
                encoding="utf-8",
            )

            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("non-null, non-zero warrant_id" in e for e in errors), errors)
            self.assertTrue(any("non-null warrant_path" in e for e in errors), errors)
            self.assertTrue(any("contradicts --warrant" in e for e in errors), errors)
            self.assertTrue(any("non-zero ids.warrant_id" in e for e in errors), errors)
            self.assertTrue(any("warrant_scope.present == true" in e for e in errors), errors)
            self.assertTrue(any("positive integer evaluation_time" in e for e in errors), errors)
            self.assertTrue(any("omits --output/-o" in e for e in errors), errors)
            self.assertTrue(any("site/try.html" in e and "--evaluation-time" in e for e in errors), errors)
            self.assertTrue(any("site/docs.html" in e and "--evaluation-time" in e for e in errors), errors)
            self.assertTrue(any("site/workflow.html" in e and "--warrant" in e for e in errors), errors)
            self.assertTrue(any("fixture 'who' status" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
