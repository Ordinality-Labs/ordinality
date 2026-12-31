#!/usr/bin/env python3
"""Unit tests for site/site_audit.py."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import live_audit
import site_audit


class SiteAuditTests(unittest.TestCase):
    def test_repo_site_passes_full_audit(self) -> None:
        report = site_audit.run_audit()
        self.assertTrue(report["passed"], f"Expected site audit to pass, got errors: {report['errors']}")
        self.assertIn("metadata_and_social", report["checks"])

    def test_skip_build_runs_static_checks_without_build_and_worker(self) -> None:
        report = site_audit.run_audit(skip_build=True)
        self.assertTrue(report["passed"], f"Expected static site audit to pass, got errors: {report['errors']}")
        self.assertNotIn("build_and_worker", report["checks"])
        self.assertNotIn("metadata_and_social", report["checks"])
        self.assertIn("docs_links", report["checks"])
        self.assertIn("status_and_honesty", report["checks"])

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
            self.assertTrue(any("targets missing file docs/does-not-exist.md" in e for e in errors), errors)

    def test_accepts_wrapped_dir_label_and_rejects_unwrapped_inline_code_in_docs_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            self.assertEqual(site_audit.audit_docs_links(site_copy, summary_copy), [])

            docs_html = site_copy / "docs.html"
            text = docs_html.read_text(encoding="utf-8")
            unwrapped = text.replace(
                '<span class="dir-label">Interactive TUI (<code>ord-tui</code>)</span>',
                "Interactive TUI (<code>ord-tui</code>)",
                1,
            )
            self.assertNotEqual(text, unwrapped)
            docs_html.write_text(unwrapped, encoding="utf-8")

            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("contains direct <code> child" in e for e in errors), errors)

    def test_rejects_directory_arrow_missing_flex_shrink_and_unscoped_span(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")

            missing_shrink = text.replace(
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl); flex-shrink: 0 }',
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl) }',
                1,
            )
            self.assertNotEqual(text, missing_shrink)
            css.write_text(missing_shrink, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any('.directory li a > span[aria-hidden="true"] must set flex-shrink: 0' in e for e in errors),
                errors,
            )

            unscoped = text.replace(
                '.directory li a > span[aria-hidden="true"] { color: var(--cobalt); font-size: var(--text-xl); flex-shrink: 0 }',
                ".directory li a span { color: var(--cobalt); font-size: var(--text-xl) }",
                1,
            )
            self.assertNotEqual(text, unscoped)
            css.write_text(unscoped, encoding="utf-8")
            unscoped_errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("must be scoped to .directory li a > span" in e for e in unscoped_errors),
                unscoped_errors,
            )
            self.assertTrue(
                any('missing scoped .directory li a > span[aria-hidden="true"]' in e for e in unscoped_errors),
                unscoped_errors,
            )

    def test_rejects_broken_relative_html_link_inside_linked_docs_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            docs_readme = summary_copy.parent / "README.md"
            docs_readme.write_text(
                docs_readme.read_text(encoding="utf-8")
                + "\n- [Broken Local CLI guide](m2/index.html)\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(
                any("docs/README.md" in e and "m2/index.html" in e for e in errors),
                errors,
            )

    def test_build_routes_blob_docs_index_to_readme_and_hosted_docs_to_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            repo_copy = site_copy.parent

            def build_and_render(env_override: dict[str, str] | None = None) -> dict[str, str]:
                env = os.environ.copy()
                env.pop("DOCS_BASE_URL", None)
                if env_override:
                    env.update(env_override)
                build_proc = subprocess.run(
                    ["node", str(site_copy / "build.mjs")],
                    cwd=str(repo_copy),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    build_proc.returncode,
                    0,
                    f"node site/build.mjs failed: {build_proc.stderr or build_proc.stdout}",
                )
                pages, render_errors = live_audit.render_worker_routes(
                    site_copy,
                    routes=("/docs/", "/try/", "/status/"),
                )
                self.assertEqual(render_errors, [])
                return pages

            default_pages = build_and_render()
            expected_blob_readme = f"{site_audit.DOCS_URL}/README.md"
            self.assertEqual(default_pages["/docs/"].count(f'href="{expected_blob_readme}"'), 2)
            self.assertEqual(default_pages["/try/"].count(f'href="{expected_blob_readme}"'), 2)
            self.assertEqual(default_pages["/status/"].count(f'href="{expected_blob_readme}"'), 1)
            for route, html in default_pages.items():
                self.assertNotIn(f"{site_audit.DOCS_URL}/index.md", html, route)

            hosted_base = "https://docs.ordinality.dev"
            hosted_pages = build_and_render({"DOCS_BASE_URL": hosted_base})
            self.assertEqual(hosted_pages["/docs/"].count(f'href="{hosted_base}/"'), 2)
            self.assertEqual(hosted_pages["/try/"].count(f'href="{hosted_base}/"'), 2)
            self.assertEqual(hosted_pages["/status/"].count(f'href="{hosted_base}/"'), 1)
            for route, html in hosted_pages.items():
                self.assertNotIn(f"{hosted_base}/README.md", html, route)
                self.assertNotIn(f"{hosted_base}/README.html", html, route)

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
            if url.endswith("/docs/README.md"):
                return 404, "HTTP 404"
            return 200, None

        fail_errors = site_audit.audit_external_links(site_audit.SITE_DIR, fetcher=fail_one_fetcher)
        self.assertEqual(len(fail_errors), 1, fail_errors)
        self.assertIn("HTTP 404", fail_errors[0])
        self.assertIn("/docs/README.md", fail_errors[0])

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

    def test_rejects_duplicate_control_states_import_in_site_css(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                '@import "./control-states.css";\n' + css.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            errors = site_audit.audit_control_states_completeness(site_copy)
            self.assertTrue(
                any("site/site.css" in e and "must not @import control-states.css" in e for e in errors),
                errors,
            )

    def test_rejects_workbench_mobile_css_missing_file_tree_height_reservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            wb_css = site_copy.parent / "docs" / "prototypes" / "workbench-extensions.css"
            text = wb_css.read_text(encoding="utf-8")
            wb_css.write_text(
                text + "\n@media (max-width: 960px) { .file-tree-panel { height: auto; min-height: auto; } }\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(
                any("missing explicit height reservation for .file-tree-panel" in e for e in errors),
                errors,
            )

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

    def test_rejects_missing_availability_table_link_styles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    ".availability td a { color: var(--cobalt); text-decoration: underline; text-underline-offset: .2em }\n",
                    "",
                    1,
                )
                .replace(".availability td a:hover { color: var(--cobalt-hover) }\n", "", 1)
                .replace(".availability td a code { color: inherit }\n", "", 1)
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("missing .availability td a rule" in e for e in errors), errors)
            self.assertTrue(any("missing .availability td a:hover rule" in e for e in errors), errors)
            self.assertTrue(any("missing .availability td a code rule" in e for e in errors), errors)

    def test_rejects_workflow_heading_token_regression_and_mobile_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".workflow-intro h1 { font-size: var(--text-heading-xl);",
                ".workflow-intro h1 { font-size: var(--text-heading-lg);",
                1,
            ).replace(
                ".intro:not(.workflow-intro) h1, .hero h1",
                ".intro h1, .hero h1",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".workflow-intro h1 must use var(--text-heading-xl)" in e for e in errors), errors)
            self.assertTrue(any("scope .intro:not(.workflow-intro) h1" in e for e in errors), errors)

    def test_rejects_unwrapped_switch_control(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                ".switch {\n  display: inline-flex;\n  flex-wrap: wrap;",
                ".switch {\n  display: inline-flex;",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any(".switch must set flex-wrap: wrap" in e for e in errors), errors)

    def test_rejects_missing_mobile_system_picker_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            text = css.read_text(encoding="utf-8")
            updated = text.replace(
                "  .system-picker { display: flex; width: 100%; gap: var(--space-1) }\n"
                "  .system-picker button { flex: 1 1 auto; padding: var(--space-2) var(--space-2-5); font-size: var(--text-md); min-height: 2.75rem }\n",
                "",
                1,
            )
            self.assertNotEqual(text, updated)
            css.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_mobile_css(site_copy)
            self.assertTrue(any("missing .system-picker responsive rule" in e for e in errors), errors)
            self.assertTrue(any("missing .system-picker button responsive rule" in e for e in errors), errors)

    def test_rejects_missing_install_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8").replace("scripts/install-ord.sh", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("POSIX collision-aware installer script" in e for e in errors), errors)

    def test_rejects_missing_ord_mcp_across_try_docs_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            for page in ("try.html", "docs.html", "status.html"):
                path = site_copy / page
                path.write_text(
                    path.read_text(encoding="utf-8")
                    .replace("sidecars/ord-mcp/README.md", "sidecars/removed/README.md")
                    .replace("ord-mcp", "ord-removed"),
                    encoding="utf-8",
                )
            try_errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("ord-mcp" in e for e in try_errors), try_errors)
            docs_errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("sidecars/ord-mcp/README.md" in e for e in docs_errors), docs_errors)
            status_errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("ord-mcp" in e for e in status_errors), status_errors)
            self.assertTrue(any("sidecars/ord-mcp/readme.md" in e for e in status_errors), status_errors)

    def test_rejects_preview_homebrew_snippet_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8")
                + "\n<pre><code>brew tap Ordinality-Labs/tap\nbrew install ordinality</code></pre>\n",
                encoding="utf-8",
            )
            build_mjs = site_copy / "build.mjs"
            build_mjs.write_text(
                build_mjs.read_text(encoding="utf-8").replace("installers, container", "Homebrew, container"),
                encoding="utf-8",
            )
            errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("copyable Homebrew commands" in e for e in errors), errors)
            self.assertTrue(any("must not advertise Homebrew" in e for e in errors), errors)

    def test_rejects_unqualified_homebrew_mention_in_try_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            try_html.write_text(
                try_html.read_text(encoding="utf-8").replace("numbered stable releases", "releases"),
                encoding="utf-8",
            )
            errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("scoped to numbered stable releases" in e for e in errors), errors)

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

    def test_try_fixtures_audit_passes_on_repo(self) -> None:
        errors = site_audit.audit_try_fixtures(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_try_fixtures_rejects_missing_key_and_drifted_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures.pop("git-mapping")
            fixtures["init"]["json"] = {
                "schema_version": "ordinality.cli.v1",
                "command": "init",
                "ok": True,
                "result": {"repo_root": ".ord"},
            }
            fixtures["agent"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "agent",
                "ok": True,
                "data": {},
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_try_fixtures(site_copy)
            self.assertTrue(any("missing button keys" in e for e in errors), errors)
            self.assertTrue(any("schema_version" in e for e in errors), errors)
            self.assertTrue(any("result" in e for e in errors), errors)
            self.assertTrue(any("non-JSON command must have json: null" in e for e in errors), errors)

    def test_cli_contract_passes_on_repo(self) -> None:
        errors = site_audit.audit_cli_contract(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_drifted_cli_flags_and_json_envelopes_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            site_js.write_text(
                site_js.read_text(encoding="utf-8")
                + "\nconst driftedCliFixtures = {\n"
                + "  badFlag: { cmd: 'ord proof warrant --allow --json', out: '{\"schema_version\":\"ordinality.cli.v1\",\"command\":\"proof.warrant\",\"result\":{}}' },\n"
                + "  badBundle: { cmd: 'ord proof protect --bundle out.ocp --json', out: '{\"schema\":\"ordinality.cli.v1\",\"command\":\"proof protect\",\"ok\":true,\"data\":{}}' },\n"
                + "  badJsonCmd: { cmd: 'ord completions bash --json', out: '{\"schema\":\"ordinality.cli.v1\",\"command\":\"completions\",\"ok\":true,\"data\":{}}' },\n"
                + "  bareVerify: { cmd: 'ord proof verify', out: '' },\n"
                + "};\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_cli_contract(site_copy)
            joined = "\n".join(errors)
            self.assertIn("--allow", joined)
            self.assertIn("--bundle", joined)
            self.assertIn("schema_version", joined)
            self.assertIn("completions", joined)
            self.assertIn("ord proof verify", joined)

    def _copy_site_with_prototypes(self, tmp: str) -> Path:
        site_copy, _ = self._copy_site(tmp)
        proto_copy = Path(tmp) / "docs" / "prototypes"
        shutil.copytree(
            site_audit.REPO_ROOT / "docs" / "prototypes",
            proto_copy,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.py", "*.pyc"),
        )
        return site_copy

    def test_rejects_missing_security_headers_in_handler(self) -> None:
        header_cases = [
            ("headers.set('Strict-Transport-Security', STRICT_TRANSPORT_SECURITY);", "strict-transport-security"),
            ("'Content-Security-Policy': isWorkbench ? WORKBENCH_CSP : defaultCsp,", "content-security-policy"),
            ("'Permissions-Policy': PERMISSIONS_POLICY,", "permissions-policy"),
            ("'X-Frame-Options': 'DENY',", "x-frame-options"),
            ("'X-Content-Type-Options': 'nosniff',", "x-content-type-options"),
            ("'Referrer-Policy': 'strict-origin-when-cross-origin'", "referrer-policy"),
        ]
        for snippet, expected_header in header_cases:
            with self.subTest(missing=expected_header), tempfile.TemporaryDirectory() as tmp:
                site_copy = self._copy_site_with_prototypes(tmp)
                handler = site_copy / "handler.mjs"
                original = handler.read_text(encoding="utf-8")
                self.assertIn(snippet, original)
                handler.write_text(original.replace(snippet, ""), encoding="utf-8")
                errors = site_audit.audit_build_and_worker(site_copy)
                self.assertTrue(
                    any(expected_header in e.lower() for e in errors),
                    f"Expected missing {expected_header} error, got: {errors}",
                )

    def test_build_and_worker_passes_without_git_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertEqual(errors, [])

    def test_rejects_legacy_no_referrer_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            handler = site_copy / "handler.mjs"
            handler.write_text(
                handler.read_text(encoding="utf-8").replace(
                    "strict-origin-when-cross-origin", "no-referrer"
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("Referrer-Policy" in e for e in errors), errors)

    def test_rejects_packaged_html_route_missing_from_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            build_mjs.write_text(
                text.replace(
                    "addText('/robots.txt',",
                    "addText('/unmapped/', 'text/html', '<!doctype html><title>Unmapped</title>');\naddText('/robots.txt',",
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(
                any("packaged HTTP 200 HTML route missing from /sitemap.xml: /unmapped/" in e for e in errors),
                errors,
            )

    def test_rejects_missing_workbench_legacy_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
            handler_mjs = site_copy / "handler.mjs"
            text = handler_mjs.read_text(encoding="utf-8")
            handler_mjs.write_text(
                text.replace("  '/workbench/TryIt.html': '/try/'\n", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("GET /workbench/TryIt.html: expected 308 -> /try/" in e for e in errors), errors)

    def test_rejects_worker_bundle_exceeding_size_budget(self) -> None:
        errors = site_audit.audit_build_and_worker(site_audit.SITE_DIR, max_bundle_bytes=1024)
        self.assertTrue(
            any("exceeds budget ceiling of 1024 bytes" in e for e in errors),
            errors,
        )

    def test_worker_bundle_passes_default_budget_and_deduplicates_assets(self) -> None:
        errors = site_audit.audit_build_and_worker(site_audit.SITE_DIR)
        self.assertEqual(errors, [])
        worker_path = site_audit.SITE_DIR / "dist" / "worker.mjs"
        self.assertLessEqual(worker_path.stat().st_size, site_audit.MAX_WORKER_BUNDLE_BYTES)
        worker_source = worker_path.read_text(encoding="utf-8")
        manifest_marker = "\nconst manifest="
        m_start = worker_source.index(manifest_marker) + len(manifest_marker)
        m_end = worker_source.index(";\nexport ", m_start)
        manifest = json.loads(worker_source[m_start:m_end])
        redirects_marker = "\nexport const assetRedirects="
        r_start = worker_source.index(redirects_marker) + len(redirects_marker)
        r_end = worker_source.index(";\nexport ", r_start)
        asset_redirects = json.loads(worker_source[r_start:r_end])
        tokens_target = asset_redirects["/assets/tokens.css"]
        self.assertIn(tokens_target, manifest)
        self.assertNotIn("/assets/tokens.css", manifest)
        self.assertEqual(len(manifest), 43)
        self.assertNotIn('"/workbench/tokens.css":', worker_source)
        for legacy in ("Home.html", "HowItWorks.html", "TryIt.html"):
            self.assertNotIn(f'"/workbench/{legacy}":', worker_source)

    def test_copy_and_snippets_passes_on_repo(self) -> None:
        errors = site_audit.audit_copy_and_snippets(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_broken_setup_snippets_and_missing_copy_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            try_html = site_copy / "try.html"
            text = try_html.read_text(encoding="utf-8")
            mutated = (
                text.replace('ARCHIVE="ord-${TAG}-${TARGET}.tar.gz"', "ARCHIVE=ord-&lt;tag&gt;-&lt;target&gt;.tar.gz", 1)
                .replace("trap 'rm -rf \"$CHECK\"' EXIT\n", "", 1)
                .replace('data-copy-target="cmd-json-output"', "", 1)
            )
            try_html.write_text(mutated, encoding="utf-8")
            docs_html = site_copy / "docs.html"
            docs_html.write_text(
                docs_html.read_text(encoding="utf-8").replace('class="copy"', 'class="btn"', 1),
                encoding="utf-8",
            )
            errors = site_audit.audit_copy_and_snippets(site_copy)
            self.assertTrue(any("<tag>/<target>" in e for e in errors), errors)
            self.assertTrue(any("EXIT cleanup trap" in e for e in errors), errors)
            self.assertTrue(any("cmd-json-output" in e for e in errors), errors)
            self.assertTrue(any("site/docs.html" in e and ".copy" in e for e in errors), errors)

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

    def test_rejects_missing_jsonld_slot_in_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_src = site_audit.REPO_ROOT / "docs" / "prototypes"
            proto_dst = site_copy.parent / "docs" / "prototypes"
            for name in ("index.html", "app.js"):
                shutil.copy2(proto_src / name, proto_dst / name)
            layout = site_copy / "layout.html"
            layout.write_text(
                layout.read_text(encoding="utf-8").replace("{{jsonld}}", ""),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("expected 1 JSON-LD script block, got 0" in e for e in errors), errors)

    def test_try_cli_sandbox_passes_on_repo(self) -> None:
        errors = site_audit.audit_try_cli_sandbox(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_legacy_schema_version_and_result_in_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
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
            fixtures_path = site_copy / "try-fixtures.generated.json"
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
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "agent",
                "ok": True,
                "data": {
                    "run_id": "8f2a",
                    "actor": "agent-runner-04",
                    "scope": ["charts/**"],
                    "touched_paths": ["src/charts/Sales.tsx"],
                },
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("out-of-scope path" in e for e in errors), errors)

    def test_accepts_agent_refusal_error_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "agent",
                "ok": False,
                "error": {
                    "kind": "scope_violation",
                    "message": "refused out-of-scope edit to src/charts/Sales.tsx outside charts/**",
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
            self.assertTrue(
                any("does not match site/try-fixtures.generated.json[init]" in e for e in errors),
                errors,
            )

    def test_rejects_wrong_restore_default_and_git_mapping_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["restore"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "restore",
                "ok": True,
                "data": {"from": "HEAD"},
            }
            fixtures["git-mapping"]["json"]["data"] = {
                "mappings": [{"ord_ref": "refs/ord/heads/main", "git_ref": "refs/heads/main"}]
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_try_cli_sandbox(site_copy)
            self.assertTrue(any("from must be '@-'" in e for e in errors), errors)
            self.assertTrue(any("data.entries" in e for e in errors), errors)

    def test_cli_fixtures_and_scopes_passes_on_repo(self) -> None:
        errors = site_audit.audit_cli_fixtures_and_scopes(site_audit.SITE_DIR)
        self.assertEqual(errors, [])

    def test_rejects_invalid_proof_warrant_and_protect_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["proof-warrant"]["diff"] = (
                "Usage: ord proof warrant --run <full-run-id> --allow <glob> --out allowed.acw"
            )
            fixtures["proof-protect"]["diff"] = (
                "Usage: ord proof protect --bundle change.ocp --out protected.ocp"
            )
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("proof-warrant fixture uses nonexistent --allow" in e for e in errors), errors)
            self.assertTrue(any("proof-warrant fixture uses nonexistent --out" in e for e in errors), errors)
            self.assertTrue(any("proof-protect fixture uses nonexistent --bundle" in e for e in errors), errors)
            self.assertTrue(any("proof-protect fixture uses nonexistent --out" in e for e in errors), errors)

    def test_rejects_restore_head_from_and_required_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["restore"]["diff"] = (
                "Usage: ord restore [OPTIONS] <path>...\n"
                "  --from <FROM>  The revision to take files from (default `HEAD`)"
            )
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("sets default to 'HEAD'" in e for e in errors), errors)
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
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent-show"]["diff"] = fixtures["agent-show"]["diff"].replace(
                "scope:      charts/**", "scope:      src/**", 1
            )
            fixtures["agent-show"]["json"]["data"]["scope"] = ["src/**"]
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_fixtures_and_scopes(site_copy)
            self.assertTrue(any("agent-show fixture diff scope" in e for e in errors), errors)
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
            legacy_init = json.dumps(
                {
                    "schema_version": "ordinality.cli.v1",
                    "command": "init",
                    "ok": True,
                    "result": {"repo_root": ".ord"},
                },
                indent=2,
            )
            try_html.write_text(
                try_html.read_text(encoding="utf-8").replace("{{try_init_json}}", legacy_init, 1),
                encoding="utf-8",
            )
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["status"]["json"] = {
                "schema_version": "ordinality.cli.v1",
                "command": "status",
                "ok": True,
                "result": {},
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("site/try.html" in e and "schema_version" in e for e in errors), errors)
            self.assertTrue(any("site/try.html" in e and "'result'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'status'" in e and "schema_version" in e for e in errors), errors)
            self.assertTrue(any("fixture 'status'" in e and "'result'" in e for e in errors), errors)

    def test_rejects_fabricated_flags_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["proof-warrant"]["diff"] = (
                "Usage: ord proof warrant --run <RUN_ID> --allow <glob> --out allowed.acw"
            )
            fixtures["proof-protect"]["diff"] = (
                "Usage: ord proof protect --bundle change.ocp --out protected.ocp"
            )
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'--allow'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'--out'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-protect'" in e and "'--bundle'" in e for e in errors), errors)

    def test_rejects_invalid_refs_ord_namespace_in_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["git-mapping"]["diff"] += "\nrefs/ord/heads/main"
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'git-mapping'" in e and "refs/ord/heads/main" in e for e in errors),
                errors,
            )

    def test_rejects_json_envelope_on_non_json_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["agent"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "agent",
                "ok": True,
                "data": {},
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'agent'" in e and "supports_json is false" in e for e in errors),
                errors,
            )

    def test_rejects_json_envelope_on_help_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            for cmd in ("restore", "proof-warrant"):
                fixtures[cmd]["json"] = {
                    "schema": "ordinality.cli.v1",
                    "command": cmd.replace("-", " "),
                    "ok": True,
                    "data": {},
                }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("fixture 'restore'" in e and "--help" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("fixture 'proof-warrant'" in e and "--help" in e for e in errors),
                errors,
            )

    def test_rejects_invalid_config_key_and_version_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["config"]["json"]["data"]["signature.profile"] = "composite-mldsa87-p384"
            fixtures["version"]["json"]["data"].pop("commit", None)
            fixtures["version"]["json"]["data"]["formats_frozen"] = False
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'config'" in e and "signature.profile" in e for e in errors), errors)
            self.assertTrue(any("fixture 'version'" in e and "commit" in e for e in errors), errors)
            self.assertTrue(any("fixture 'version'" in e and "formats_frozen" in e for e in errors), errors)

    def test_rejects_unknown_refusal_code_in_site_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            text = site_js.read_text(encoding="utf-8")
            updated = text.replace("ERR_PCC_DIGEST_MISMATCH", "DIGEST_MISMATCH", 1).replace(
                "ERR_ACW_SCOPE", "SCOPE_VIOLATION", 1
            )
            self.assertNotEqual(text, updated)
            site_js.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("site/site.js" in e and "'DIGEST_MISMATCH'" in e for e in errors),
                errors,
            )
            self.assertTrue(
                any("site/site.js" in e and "'SCOPE_VIOLATION'" in e for e in errors),
                errors,
            )

    def test_rejects_nonexistent_fixture_data_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["init"]["json"]["data"]["repo_root"] = ".ord"
            fixtures["restore"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "restore",
                "ok": True,
                "data": {"from": "@-", "default_source": "@-"},
            }
            fixtures["proof-verify"]["json"]["data"]["scope_match"] = True
            fixtures["proof-warrant"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "proof warrant",
                "ok": True,
                "data": {"scope_globs": ["charts/**"]},
            }
            fixtures["proof-create"]["json"]["data"]["bundle"] = "change.ocp"
            fixtures["git-colocate"]["json"]["data"]["tracked_refs"] = ["refs/heads/main"]
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("fixture 'init'" in e and "'repo_root'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'restore'" in e and "'default_source'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-verify'" in e and "'scope_match'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-warrant'" in e and "'scope_globs'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-create'" in e and "'bundle'" in e for e in errors), errors)
            self.assertTrue(any("fixture 'git-colocate'" in e and "'tracked_refs'" in e for e in errors), errors)

    def test_cli_sandbox_parity_discovers_config_keys_in_config_module_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            fake_repo = Path(tmp) / "repo"
            required_rels = {
                "crates/pqvcs-cli-runtime/src/json.rs",
                "crates/pqvcs-cli/src/cli.rs",
                "crates/pqvcs-cli/src/cli/cli_args.rs",
                "crates/pqvcs-cli/src/cli/metadata.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_create.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_create/cli_args.rs",
                "crates/pqvcs-cli-proof/src/commands/proof_protect.rs",
                "crates/pqvcs-cli-mutate/src/commands/restore.rs",
                "crates/pqvcs-cli-inspect/src/commands/version.rs",
                "crates/pqvcs-kernel/src/git.rs",
                "crates/pqvcs-cli-git/src/git/drift.rs",
                "crates/pqvcs-wire-proofs/src/change_proof/refusal.rs",
            }
            for specs in site_audit._FIXTURE_RUST_FIELD_SPECS.values():
                for rel, *_ in specs:
                    required_rels.add(rel)
            for rel in sorted(required_rels):
                dst = fake_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(site_audit.REPO_ROOT / rel, dst)

            # Place a stub config.rs without ConfigKey::as_str and put ConfigKey::as_str
            # in a nested submodule under crates/pqvcs-cli-inspect/src/commands/config/.
            config_rs = fake_repo / "crates/pqvcs-cli-inspect/src/commands/config.rs"
            config_rs.parent.mkdir(parents=True, exist_ok=True)
            config_rs.write_text("mod nested;\n", encoding="utf-8")
            nested_rs = fake_repo / "crates/pqvcs-cli-inspect/src/commands/config/nested/storage.rs"
            nested_rs.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                site_audit.REPO_ROOT / "crates/pqvcs-cli-inspect/src/commands/config/storage.rs",
                nested_rs,
            )

            self.assertEqual(site_audit.audit_cli_sandbox_parity(site_copy, fake_repo), [])

            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["config"]["json"]["data"]["unknown_key"] = True
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_cli_sandbox_parity(site_copy, fake_repo)
            self.assertTrue(
                any("fixture 'config'" in e and "unknown_key" in e for e in errors),
                errors,
            )

    def test_cli_sandbox_parity_reports_missing_rust_source_clearly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            errors = site_audit.audit_cli_sandbox_parity(site_copy, Path(tmp))
            self.assertTrue(any("proof_create.rs" in e and "proof-warrant" in e for e in errors), errors)
            self.assertTrue(any("config.rs" in e and "config" in e for e in errors), errors)

    def test_proof_refusal_codes_passes_on_repo(self) -> None:
        codes, errors = site_audit.extract_wire_proof_refusal_codes(site_audit.REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertIn("ERR_PCC_DIGEST_MISMATCH", codes)
        self.assertIn("ERR_ACW_SCOPE", codes)
        self.assertEqual(
            site_audit.audit_proof_refusal_codes(site_audit.SITE_DIR, site_audit.REPO_ROOT),
            [],
        )

    def test_proof_refusal_codes_rejects_fabricated_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            js_path = site_copy / "site.js"
            js_text = js_path.read_text(encoding="utf-8")
            js_text = js_text.replace("ERR_PCC_DIGEST_MISMATCH", "DIGEST_MISMATCH", 1)
            js_text = js_text.replace("ERR_ACW_SCOPE", "SCOPE_VIOLATION", 1)
            js_path.write_text(js_text, encoding="utf-8")
            errors = site_audit.audit_proof_refusal_codes(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("DIGEST_MISMATCH" in e for e in errors), errors)
            self.assertTrue(any("SCOPE_VIOLATION" in e for e in errors), errors)

    def test_proof_refusal_codes_reports_missing_refusal_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            errors = site_audit.audit_proof_refusal_codes(site_copy, Path(tmp))
            self.assertTrue(any("refusal.rs" in e for e in errors), errors)

    def test_rejects_404_missing_noindex_and_leaked_seo_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site_with_prototypes(tmp)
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


    def test_rejects_incomplete_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_dst = Path(tmp) / "docs" / "prototypes"
            proto_dst.mkdir(parents=True, exist_ok=True)
            for name in ("index.html", "tokens.css", "app.js"):
                shutil.copy2(site_audit.REPO_ROOT / "docs" / "prototypes" / name, proto_dst / name)
            build_mjs = site_copy / "build.mjs"
            build_mjs.write_text(
                build_mjs.read_text(encoding="utf-8").replace(
                    "  ['/workbench/', workbenchSourcePaths]", ""
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertIn(
                "missing expected route https://ordinality.dev/workbench/",
                "\n".join(errors),
            )

    def test_standalone_prototypes_audit_passes_and_rejects_drift(self) -> None:
        self.assertEqual(site_audit.audit_standalone_prototypes(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            proto_dir = site_copy.parent / "docs" / "prototypes"
            how_path = proto_dir / "HowItWorks.html"
            how_path.write_text(
                how_path.read_text(encoding="utf-8") + "\n<!-- stale prototype -->\n",
                encoding="utf-8",
            )
            errors = site_audit.audit_standalone_prototypes(site_copy, proto_dir)
            self.assertTrue(any("out of sync with site/build.mjs" in e for e in errors), errors)

    @staticmethod
    def _minimal_png_header(width: int, height: int) -> bytes:
        return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", width, height) + b"\x08\x02\x00\x00\x00"

    def test_rejects_invalid_non_square_and_undersized_png_logo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            logo_path = site_copy / "ordinality-logo.png"

            logo_path.write_bytes(b"not-a-png")
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("site/ordinality-logo.png: invalid PNG file" in e for e in errors), errors)

            logo_path.write_bytes(self._minimal_png_header(200, 120))
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("expected square PNG logo, got 200x120" in e for e in errors), errors)

            logo_path.write_bytes(self._minimal_png_header(64, 64))
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any("expected at least 112x112 PNG, got 64x64" in e for e in errors), errors)

    def test_rejects_workbench_metadata_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    "'Explore Ordinality in your browser: inspect working-copy diffs, review signed agent runs, try selective undo, and verify proofs interactively.'",
                    "'Explore Ordinality in your browser: inspect working-copy changes, review signed agent runs, try selective undo, and verify proofs in an interactive walkthrough.'",
                    1,
                )
                .replace("    '  <meta property=\"og:locale\" content=\"en_US\">',\n", "", 1)
                .replace("    '  <meta property=\"og:image:type\" content=\"image/jpeg\">',\n", "", 1)
                .replace("    '  <meta property=\"og:type\" content=\"website\">',\n", "    '  <meta property=\"og:type\" content=\"article\">',\n", 1)
            )
            self.assertNotEqual(text, updated)
            build_mjs.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_metadata_and_social(site_copy)
            self.assertTrue(any('/workbench/: <meta name="description"> must be 120-155 chars' in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:type='website'" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:locale='en_US'" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: expected og:image:type='image/jpeg'" in e for e in errors), errors)

    def test_rejects_jsonld_svg_logo_and_mistyped_code_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            updated = (
                text.replace(
                    "url: `${origin}/assets/ordinality-logo.png`,",
                    "url: `${origin}/assets/ordinality-icon.svg`,",
                    1,
                )
                .replace(
                    "'@type': ['SoftwareApplication', 'SoftwareSourceCode'],",
                    "'@type': 'SoftwareApplication',",
                    1,
                )
            )
            self.assertNotEqual(text, updated)
            build_mjs.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("Organization.logo must not use SVG URL" in e for e in errors), errors)
            self.assertTrue(any("codeRepository must include SoftwareSourceCode" in e for e in errors), errors)

    def test_rejects_unresolved_jsonld_id_refs_and_missing_webapplication_offers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            build_mjs = site_copy / "build.mjs"
            text = build_mjs.read_text(encoding="utf-8")
            updated = (
                text.replace("      ...canonicalSiteEntities(),\n", "")
                .replace("    ...canonicalSiteEntities(),\n", "")
                .replace(
                    "      offers: {\n        '@type': 'Offer',\n        price: '0',\n        priceCurrency: 'USD'\n      },\n",
                    "",
                    1,
                )
            )
            self.assertNotEqual(text, updated)
            build_mjs.write_text(updated, encoding="utf-8")
            errors = site_audit.audit_build_and_worker(site_copy)
            self.assertTrue(any("/docs/: unresolved JSON-LD @id reference https://ordinality.dev/#organization" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: unresolved JSON-LD @id reference https://ordinality.dev/#software" in e for e in errors), errors)
            self.assertTrue(any("/workbench/: WebApplication missing valid Offer in offers" in e for e in errors), errors)

    def test_control_border_contrast_passes_on_repo_and_rejects_low_contrast_history_item(self) -> None:
        self.assertEqual(site_audit.audit_control_border_contrast_check(site_audit.SITE_DIR), [])

        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            css = site_copy / "site.css"
            original = css.read_text(encoding="utf-8")
            target = "  border: 1px solid var(--control-border);\n  border-left: 3px solid transparent;"
            self.assertIn(target, original)
            css.write_text(
                original.replace(
                    target,
                    "  border: 1px solid var(--hairline);\n  border-left: 3px solid transparent;",
                    1,
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_control_border_contrast_check(site_copy)
            self.assertGreaterEqual(len(errors), 3, errors)
            self.assertTrue(all(".history-item" in err for err in errors), errors)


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
