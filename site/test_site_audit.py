#!/usr/bin/env python3
"""Unit tests for site/site_audit.py."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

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
        summary_copy = root / "docs" / "SUMMARY.md"
        summary_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(site_audit.REPO_ROOT / "docs" / "SUMMARY.md", summary_copy)
        tokens_copy = root / "docs" / "prototypes" / "tokens.css"
        tokens_copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(site_audit.REPO_ROOT / "docs" / "prototypes" / "tokens.css", tokens_copy)
        return site_copy, summary_copy

    def test_rejects_false_1_0_claim_and_stale_commit_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            status = site_copy / "status.html"
            text = status.read_text(encoding="utf-8")
            status.write_text(text + "\n<p>1.0 format approved at 65a673b8</p>\n", encoding="utf-8")
            errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("1.0 format approval" in e for e in errors))
            self.assertTrue(any("65a673b8" in e for e in errors))

    def test_rejects_raw_github_blob_for_hosted_mdbook_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            docs_html = site_copy / "docs.html"
            text = docs_html.read_text(encoding="utf-8")
            docs_html.write_text(
                text.replace("{{docs}}/m2/index.html", "{{repo}}/blob/main/docs/m2/README.md"),
                encoding="utf-8",
            )
            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("raw GitHub blob" in e for e in errors))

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

    def test_try_cli_sandbox_passes_on_repo(self) -> None:
        errors = site_audit.audit_try_cli_sandbox(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_legacy_schema_version_and_result_in_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "cli-fixtures.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            init_json = fixtures["init"]["json"]
            init_json["schema_version"] = init_json.pop("schema")
            init_json["result"] = init_json.pop("data")
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("schema_version" in e for e in errors), errors)
            self.assertTrue(any("top-level key 'result'" in e for e in errors), errors)

    def test_rejects_nonexistent_cli_flag_in_fixture_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "cli-fixtures.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["proof-warrant"]["diff"] = (
                "Usage: ord proof warrant --run <RUN_ID> --allow <glob> --out allowed.acw\n"
                "Issues a warrant."
            )
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("--allow" in e or "unknown flag" in e for e in errors), errors)

    def test_rejects_out_of_scope_agent_success_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "cli-fixtures.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent"]["json"]["data"]["touched_paths"] = ["charts/Sales.tsx"]
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("out-of-scope path" in e for e in errors), errors)

    def test_accepts_agent_refusal_error_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "cli-fixtures.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "agent",
                "ok": False,
                "error": {
                    "kind": "scope_violation",
                    "message": "refused out-of-scope edit to charts/Sales.tsx outside src/**",
                },
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertEqual(errors, [])

    def test_rejects_try_html_initial_output_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            text = try_html.read_text(encoding="utf-8")
            mismatched_json = json.dumps(
                {
                    "schema": "ordinality.cli.v1",
                    "command": "init",
                    "ok": True,
                    "data": {"repo_root": ".different"},
                },
                indent=2,
            )
            try_html.write_text(
                text.replace("{{try_init_json}}", mismatched_json),
                encoding="utf-8",
            )

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("does not match site/cli-fixtures.json[init]" in e for e in errors), errors)

    def test_rejects_wrong_restore_default_and_git_mapping_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "cli-fixtures.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["restore"]["json"]["data"]["default_source"] = "HEAD"
            fixtures["git-mapping"]["json"]["data"] = {
                "mappings": [{"ord_ref": "refs/ord/heads/main", "git_ref": "refs/heads/main"}]
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("default_source must be '@-'" in e for e in errors), errors)
            self.assertTrue(any("data.entries" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
