#!/usr/bin/env python3
"""Unit tests for site/site_audit.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import live_audit
import site_audit
import site_audit_metadata
import site_audit_worker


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
        self.assertEqual(len(manifest), 49)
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

    def test_main_json_flag_emits_valid_json_report(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(site_audit.main(["--skip-build", "--json"]), 0)
        report = json.loads(buf.getvalue())
        self.assertTrue(report["passed"] and "docs_links" in report["checks"])

    def test_reuse_build_passes_on_fresh_build_without_rebuilding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            build_proc = subprocess.run(
                ["node", str(site_copy / "build.mjs")],
                cwd=str(site_copy.parent),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build_proc.returncode,
                0,
                f"node site/build.mjs failed: {build_proc.stderr or build_proc.stdout}",
            )
            with (
                mock.patch.object(
                    site_audit_worker,
                    "_build_worker_bundle",
                    side_effect=AssertionError("audit_build_and_worker must not rebuild under reuse_build=True"),
                ),
                mock.patch.object(
                    site_audit_metadata,
                    "_build_worker_bundle",
                    side_effect=AssertionError("audit_metadata_and_social must not rebuild under reuse_build=True"),
                ),
            ):
                report = site_audit.run_audit(
                    site_dir=site_copy,
                    summary_md=summary_copy,
                    repo_root=site_audit.REPO_ROOT,
                    reuse_build=True,
                )
            self.assertTrue(report["passed"], f"Expected reuse_build audit to pass, got: {report['errors']}")
            self.assertIn("build_and_worker", report["checks"])
            self.assertIn("metadata_and_social", report["checks"])
            self.assertIn("standalone_prototypes", report["checks"])

    def test_reuse_build_fails_closed_when_worker_bundle_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            report = site_audit.run_audit(
                site_dir=site_copy,
                summary_md=summary_copy,
                repo_root=site_audit.REPO_ROOT,
                reuse_build=True,
            )
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("site/dist/worker.mjs is missing" in e for e in report["checks"]["build_and_worker"]),
                report["checks"]["build_and_worker"],
            )
            self.assertTrue(
                any("site/dist/worker.mjs is missing" in e for e in report["checks"]["metadata_and_social"]),
                report["checks"]["metadata_and_social"],
            )

            worker_path = site_copy / "dist" / "worker.mjs"
            worker_path.parent.mkdir(parents=True, exist_ok=True)
            worker_path.write_text("// stub\n", encoding="utf-8")
            missing_public_errors = site_audit.audit_build_and_worker(site_copy, reuse_build=True)
            self.assertTrue(
                any("site/dist/public/ is missing" in e for e in missing_public_errors),
                missing_public_errors,
            )

    def test_portal_appliance_cli_parity_rejects_unsupported_flag_and_bare_loopback(self) -> None:
        self.assertEqual(site_audit.audit_portal_appliance_cli(site_audit.SITE_DIR, site_audit.REPO_ROOT), [])
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            portal = site_copy / "portal.html"
            original = portal.read_text(encoding="utf-8")
            portal.write_text(
                original.replace(
                    "--credentials /etc/ordinality/operator-credentials.conf",
                    "--admin-token-file /etc/ordinality/operator.secret",
                ),
                encoding="utf-8",
            )
            errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("--admin-token-file", errors[0])

            portal.write_text(
                original.replace(
                    "--admin-endpoint https://appliance.internal:8448",
                    "--admin-endpoint https://appliance.internal:8443",
                ),
                encoding="utf-8",
            )
            port_errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(port_errors), 1, port_errors)
            self.assertIn("8448", port_errors[0])

            portal.write_text(
                original.replace(
                    "--admin-endpoint https://appliance.internal:8448",
                    "--admin-endpoint https://127.0.0.1:8448",
                ),
                encoding="utf-8",
            )
            loopback_errors = site_audit.audit_portal_appliance_cli(site_copy, site_audit.REPO_ROOT)
            self.assertEqual(len(loopback_errors), 1, loopback_errors)
            self.assertIn("--server-name", loopback_errors[0])

    def test_status_and_honesty_enforces_pricing_and_portal_preview_notices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            pricing = site_copy / "pricing.html"
            portal = site_copy / "portal.html"
            pricing.write_text(
                "<section><p>Production appliance with dedicated onboarding and support SLAs.</p></section>\n",
                encoding="utf-8",
            )
            portal.write_text("<section><p>Portal without disclaimers.</p></section>\n", encoding="utf-8")
            errors = site_audit.audit_status_and_honesty(site_copy)
            joined = "\n".join(errors)
            self.assertIn("site/pricing.html: missing early developer preview notice", joined)
            self.assertIn("site/pricing.html: missing unfrozen file format notice", joined)
            self.assertIn("site/pricing.html: missing no-compliance disclaimer", joined)
            self.assertIn("site/pricing.html: contains unqualified production appliance claim", joined)
            self.assertIn("site/pricing.html: contains unqualified support SLA promise", joined)
            self.assertIn("site/portal.html: missing early developer preview notice", joined)
            self.assertIn("site/portal.html: missing unfrozen file format notice", joined)
            self.assertIn("site/portal.html: missing no-compliance disclaimer", joined)


if __name__ == "__main__":
    unittest.main()
