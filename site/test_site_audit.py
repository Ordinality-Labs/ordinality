#!/usr/bin/env python3
"""Unit tests for site/site_audit.py."""

from __future__ import annotations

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

    def test_status_and_honesty_covers_site_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            site_js.write_text(
                site_js.read_text(encoding="utf-8") + "\n// 1.0 format approved\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("site/site.js" in e and "1.0 format approval" in e for e in errors), errors)

    def test_cli_sandbox_parity_passes_on_repo(self) -> None:
        errors = site_audit.audit_cli_sandbox_parity(site_audit.SITE_DIR, site_audit.REPO_ROOT)
        self.assertEqual(errors, [])

    def test_rejects_schema_version_and_result_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8")
                .replace('"schema": "ordinality.cli.v1"', '"schema_version": "ordinality.cli.v1"', 1)
                .replace('"data": {', '"result": {', 1),
                encoding="utf-8",
            )
            site_js = site_copy / "site.js"
            site_js.write_text(
                site_js.read_text(encoding="utf-8")
                .replace("schema: 'ordinality.cli.v1', command: 'status', ok: true, data:",
                         "schema_version: 'ordinality.cli.v1', command: 'status', ok: true, result:", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("site/try.html" in e and "schema_version" in e for e in errors), errors)
            self.assertTrue(any("site/try.html" in e and "'result'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'status'" in e and "schema_version" in e for e in errors), errors)
            self.assertTrue(any("fixture 'status'" in e and "'result'" in e for e in errors), errors)

    def test_rejects_fabricated_flags_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            text = site_js.read_text(encoding="utf-8")
            text = text.replace(
                "Usage: ord proof warrant (--run <RUN_ID> | --latest) --output <PATH>",
                "Usage: ord proof warrant --run <RUN_ID> --allow <glob> --out allowed.acw",
                1,
            ).replace(
                "Usage: ord proof protect <PROOF> --descriptor <PATH> --reconciliation <PATH> --evaluation-time <MS> --trust-anchors <PATH> --output <PATH>",
                "Usage: ord proof protect --bundle change.ocp --out protected.ocp",
                1,
            )
            site_js.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'--allow'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'--out'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-protect'" in e and "'--bundle'" in e for e in errors), errors)

    def test_rejects_invalid_refs_ord_namespace_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            text = site_js.read_text(encoding="utf-8")
            text = text.replace(
                "refs/ord/parked/main/1",
                "refs/ord/heads/main",
                1,
            )
            site_js.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'git-mapping'" in e and "refs/ord/heads/main" in e for e in errors),
                errors,
            )

    def test_rejects_json_envelope_on_non_json_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            text = site_js.read_text(encoding="utf-8")
            text = text.replace(
                "      json: null,\n      jsonNotice: 'Plain-text output only: `ord agent`",
                "      json: { schema: 'ordinality.cli.v1', command: 'agent', ok: true, data: {} },\n      jsonNotice: 'Plain-text output only: `ord agent`",
                1,
            )
            site_js.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'agent'" in e and "supports_json is false" in e for e in errors),
                errors,
            )

    def test_rejects_invalid_config_key_and_version_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            text = site_js.read_text(encoding="utf-8")
            text = text.replace(
                "profile: 'default'",
                "'signature.profile': 'composite-mldsa87-p384'",
                1,
            ).replace(
                "commit: 'dev'",
                "formats_frozen: false",
                1,
            )
            site_js.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'config'" in e and "signature.profile" in e for e in errors), errors)
            self.assertTrue(any("fixture 'version'" in e and "commit" in e for e in errors), errors)
            self.assertTrue(any("fixture 'version'" in e and "formats_frozen" in e for e in errors), errors)

    def test_cli_sandbox_parity_reports_missing_rust_source_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            errors = site_audit.audit_cli_sandbox_parity(site_copy, Path(tmp))
            self.assertTrue(any("proof_create.rs" in e and "proof-warrant" in e for e in errors), errors)
            self.assertTrue(any("config.rs" in e and "config" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
