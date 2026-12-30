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

    def test_rejects_dead_github_pages_links_and_unknown_docs_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            docs_html = site_copy / "docs.html"
            text = docs_html.read_text(encoding="utf-8")
            docs_html.write_text(
                text.replace(
                    "{{docs}}/m2/README.md",
                    "https://ordinality-labs.github.io/ordinality/m2/index.html",
                ).replace(
                    "{{docs}}/m3/README.md",
                    "{{docs}}/does-not-exist.md",
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("ordinality-labs.github.io" in e for e in errors), errors)
            self.assertTrue(any("not found in docs/SUMMARY.md" in e for e in errors), errors)

    def test_external_link_check_passes_on_200_and_fails_on_404(self) -> None:
        build_errors = site_audit.audit_build_and_worker(site_audit.SITE_DIR)
        self.assertEqual(build_errors, [])

        seen: list[str] = []

        def ok_fetcher(url: str, _timeout: float) -> tuple[int | None, str | None]:
            seen.append(url)
            return 200, None

        ok_errors = site_audit.audit_external_links(site_audit.SITE_DIR, fetcher=ok_fetcher)
        self.assertEqual(ok_errors, [])
        self.assertTrue(any(u.startswith(site_audit.DOCS_URL + "/") for u in seen), seen)
        self.assertFalse(any("ordinality-labs.github.io" in u for u in seen), seen)

        def fail_one_fetcher(url: str, _timeout: float) -> tuple[int | None, str | None]:
            if url.endswith("/docs/index.md"):
                return 404, "HTTP 404"
            return 200, None

        fail_errors = site_audit.audit_external_links(site_audit.SITE_DIR, fetcher=fail_one_fetcher)
        self.assertEqual(len(fail_errors), 1, fail_errors)
        self.assertIn("HTTP 404", fail_errors[0])
        self.assertIn("/docs/index.md", fail_errors[0])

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

    def test_rejects_unwrapped_try_output_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".try-output-head {\n  display: flex;\n  flex-wrap: wrap;",
                ".try-output-head {\n  display: flex;",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".try-output-head must set flex-wrap: wrap" in e for e in errors), errors)

    def test_rejects_nowrap_try_status_pill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace("white-space: normal;", "white-space: nowrap;", 1).replace(
                "flex-shrink: 1;", "flex-shrink: 0;", 1
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".try-status-pill must not set white-space: nowrap" in e for e in errors), errors)
            self.assertTrue(any(".try-status-pill must not set flex-shrink: 0" in e for e in errors), errors)

    def test_rejects_narrow_availability_table_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                '  .availability :is(tbody, tr, th[scope="row"], td) { display: block; width: 100% }',
                "  .availability th:first-child { width: 46% }",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("narrow th:first-child percentage width" in e for e in errors), errors)
            self.assertTrue(any("stack .availability table rows with display: block" in e for e in errors), errors)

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

    def test_cli_fixtures_and_scopes_passes_on_repo(self) -> None:
        errors = site_audit.audit_cli_fixtures_and_scopes(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_invalid_proof_warrant_and_protect_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            js_path = site_copy / "site.js"
            text = js_path.read_text(encoding="utf-8")
            text = text.replace(
                "Usage: ord proof warrant <--run <RUN_ID> | --latest> -o, --output <PATH>",
                "Usage: ord proof warrant --run <full-run-id> --allow <glob> --out allowed.acw",
                1,
            ).replace(
                "Usage: ord proof protect --descriptor <PATH> --reconciliation <PATH> --evaluation-time <MS> [--trust-anchors <PATH> | --repo <PATH>] -o, --output <PATH> <PROOF>",
                "Usage: ord proof protect --bundle change.ocp --out protected.ocp",
                1,
            )
            js_path.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("proof-warrant fixture uses nonexistent --allow" in e for e in errors), errors)
            self.assertTrue(any("proof-warrant fixture uses nonexistent --out" in e for e in errors), errors)
            self.assertTrue(any("proof-protect fixture uses nonexistent --bundle" in e for e in errors), errors)
            self.assertTrue(any("proof-protect fixture uses nonexistent --out" in e for e in errors), errors)

    def test_rejects_restore_head_default_source_and_required_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            js_path = site_copy / "site.js"
            text = js_path.read_text(encoding="utf-8")
            text = text.replace("default_source: '@-'", "default_source: 'HEAD'", 1).replace(
                "[<PATH>...]", "<path>...", 1
            )
            js_path.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("default_source to 'HEAD'" in e for e in errors), errors)
            self.assertTrue(any("marks <path>... required" in e for e in errors), errors)

    def test_rejects_out_of_scope_agent_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_path = site_copy / "try.html"
            try_path.write_text(
                try_path.read_text(encoding="utf-8").replace(
                    "--scope &quot;charts/**&quot;", "--scope &quot;src/**&quot;", 1
                ),
                encoding="utf-8",
            )
            js_path = site_copy / "site.js"
            js_path.write_text(
                js_path.read_text(encoding="utf-8").replace("scope: ['charts/**']", "scope: ['src/**']", 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("outside declared scope" in e for e in errors), errors)
            self.assertTrue(any("site/try.html: agent example --scope" in e for e in errors), errors)

    def test_rejects_unscoped_workflow_step2_and_unconfirmed_undo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            js_path = site_copy / "site.js"
            text = js_path.read_text(encoding="utf-8")
            text = text.replace(
                '$ ord agent --name agent --scope "charts/**" -- ./update-chart',
                "$ ord agent --name agent -- ./update-chart",
                1,
            ).replace(
                "$ ord undo --run 8f2a --yes  # applied as op_94c1a8",
                "$ ord undo --run 8f2a  # applied as op_94c1a8",
                1,
            )
            js_path.write_text(text, encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("workflow agent command missing --scope" in e for e in errors), errors)
            self.assertTrue(any("unconfirmed 'ord undo --run'" in e for e in errors), errors)

    def test_rejects_404_missing_noindex_and_leaked_seo_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_src = site_audit.REPO_ROOT / "docs" / "prototypes"
            proto_dst = Path(tmp) / "docs" / "prototypes"
            for asset in proto_src.iterdir():
                if asset.suffix in {".html", ".css", ".js"}:
                    shutil.copy2(asset, proto_dst / asset.name)
            handler = site_copy / "handler.mjs"
            handler.write_text(
                handler.read_text(encoding="utf-8").replace(
                    "if (!found) headers.set('X-Robots-Tag', 'noindex');\n", ""
                ),
                encoding="utf-8",
            )
            build = site_copy / "build.mjs"
            build.write_text(
                build.read_text(encoding="utf-8").replace(
                    "id === '404'", "false"
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("GET 404: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("HEAD 404: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("GET /404.html: expected X-Robots-Tag: noindex" in e for e in errors), errors)
            self.assertTrue(any("GET 404: missing noindex robots meta tag" in e for e in errors), errors)
            self.assertTrue(any('GET 404: must not emit rel="canonical"' in e for e in errors), errors)
            self.assertTrue(any("GET 404: must not emit og: tags" in e for e in errors), errors)
            self.assertTrue(any("GET 404: must not emit twitter: tags" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
