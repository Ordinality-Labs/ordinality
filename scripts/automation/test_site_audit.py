"""Unit tests for scripts/automation/site_audit.py and site/ Worker build contracts."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import site_audit
except ModuleNotFoundError:
    import site_audit  # type: ignore[no-redef]


def _copy_site_tree(dst_root: Path) -> Path:
    dst_site = dst_root / "site"
    shutil.copytree(
        site_audit.DEFAULT_SITE_DIR,
        dst_site,
        ignore=shutil.ignore_patterns("dist", ".wrangler", "__pycache__", "*.pyc"),
    )
    src_docs = site_audit.REPO_ROOT / "docs"
    dst_docs = dst_root / "docs"
    try:
        os.symlink(src_docs, dst_docs, target_is_directory=True)
    except (OSError, NotImplementedError):
        shutil.copytree(
            src_docs,
            dst_docs,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
    return dst_site


_SHARED_BUILD_TMPDIR: tempfile.TemporaryDirectory[str] | None = None
_SHARED_BUILD_RESULT: tuple[tuple[str, ...], Path] | None = None


def _cleanup_shared_build_fixture() -> None:
    global _SHARED_BUILD_TMPDIR, _SHARED_BUILD_RESULT
    _SHARED_BUILD_RESULT = None
    if _SHARED_BUILD_TMPDIR is not None:
        _SHARED_BUILD_TMPDIR.cleanup()
        _SHARED_BUILD_TMPDIR = None


atexit.register(_cleanup_shared_build_fixture)


def tearDownModule() -> None:
    _cleanup_shared_build_fixture()


def _get_shared_build_result() -> tuple[list[str], Path]:
    global _SHARED_BUILD_TMPDIR, _SHARED_BUILD_RESULT
    if _SHARED_BUILD_RESULT is None:
        tmp_dir = tempfile.TemporaryDirectory()
        try:
            site_dir = _copy_site_tree(Path(tmp_dir.name))
            with mock.patch.dict(os.environ, {"ORD_ALLOW_SHALLOW_LASTMOD": "1"}):
                findings = tuple(site_audit.check_site_build(site_dir))
            worker_path = site_dir / "dist" / "worker.mjs"
        except BaseException:
            tmp_dir.cleanup()
            raise
        _SHARED_BUILD_TMPDIR = tmp_dir
        _SHARED_BUILD_RESULT = (findings, worker_path)
    findings, worker_path = _SHARED_BUILD_RESULT
    return list(findings), worker_path


class SiteAuditRepositoryTests(unittest.TestCase):
    def test_live_site_passes_honesty_content_and_worker_build(self) -> None:
        findings = site_audit.find_site_drift(site_audit.DEFAULT_SITE_DIR, run_build=False)
        build_findings, _ = _get_shared_build_result()
        all_findings = [*findings, *build_findings]
        self.assertEqual(all_findings, [], "\n".join(all_findings))


class SiteAuditSyntheticTests(unittest.TestCase):
    def test_rejects_stale_commit_pin_and_1_0_format_approved_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            status_path = site_dir / "status.html"
            status_path.write_text(
                status_path.read_text(encoding="utf-8")
                + "\n<p>Snapshot 65a673b8 with 1.0 format approved.</p>\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_honesty(site_dir)
            joined = "\n".join(findings)
            self.assertIn("65a673b8", joined)
            self.assertIn("1.0 format approved", joined)

    def test_rejects_positive_preview_honesty_violations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            try_path = site_dir / "try.html"
            try_path.write_text(
                try_path.read_text(encoding="utf-8")
                + "\n<p>This build is FIPS 140-3 validated, CNSA 2.0 compliant, "
                "and uses frozen file formats with hardware-backed keys.</p>\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_honesty(site_dir)
            joined = "\n".join(findings)
            self.assertIn("FIPS validation claim", joined)
            self.assertIn("CNSA 2.0 compliance claim", joined)
            self.assertIn("frozen file format claim", joined)
            self.assertIn("hardware-backed key claim", joined)

    def test_rejects_embedded_cloudflare_account_or_zone_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            build_path = site_dir / "build.mjs"
            build_path.write_text(
                build_path.read_text(encoding="utf-8")
                + "\n// account_id = '0123456789abcdef0123456789abcdef'\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_honesty(site_dir)
            self.assertTrue(
                any("Cloudflare account/zone identifier" in item for item in findings),
                findings,
            )

    def test_rejects_missing_macos_and_git_colocation_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            (site_dir / "try.html").write_text(
                "<section><p>Windows and Linux only. Run ord init --no-git.</p></section>\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_content(site_dir)
            joined = "\n".join(findings)
            self.assertIn('value="macos"', joined)
            self.assertIn('data-system="macos"', joined)
            self.assertIn("Git colocation", joined)

    def test_rejects_missing_visual_tools_and_docs_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            (site_dir / "status.html").write_text(
                "<section><p>Early developer preview on macOS, Linux, Windows.</p></section>\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_content(site_dir)
            joined = "\n".join(findings)
            for expected in (
                "ord-tui",
                "ord-mcp",
                "sidecars/ord-mcp/README.md",
                "editors/vscode",
                "docs/prototypes/",
                "repository docs link",
                "/workbench/ walkthrough link",
            ):
                self.assertIn(expected, joined)

    def test_rejects_missing_ord_mcp_across_try_docs_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            for page in ("try.html", "docs.html", "status.html"):
                page_path = site_dir / page
                page_path.write_text(
                    page_path.read_text(encoding="utf-8")
                    .replace("sidecars/ord-mcp/README.md", "sidecars/removed/README.md")
                    .replace("ord-mcp", "ord-removed"),
                    encoding="utf-8",
                )
            findings = site_audit.check_site_content(site_dir)
            self.assertTrue(any("site/try.html" in f and "ord-mcp" in f for f in findings), findings)
            self.assertTrue(any("site/docs.html" in f and "ord-mcp" in f for f in findings), findings)
            self.assertTrue(any("site/docs.html" in f and "sidecars/ord-mcp/README.md" in f for f in findings), findings)
            self.assertTrue(any("site/status.html" in f and "ord-mcp" in f for f in findings), findings)
            self.assertTrue(any("site/status.html" in f and "sidecars/ord-mcp/README.md" in f for f in findings), findings)

    def test_rejects_bare_m5_demo_contract_labeled_for_macos_in_try_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            try_path = site_dir / "try.html"
            try_path.write_text(
                try_path.read_text(encoding="utf-8")
                + '\n<div class="snippet"><div class="row"><span class="micro">5-minute demo &middot; Linux &amp; macOS / Bash</span></div>'
                + "<pre><code>bash scripts/m5-demo-contract.sh</code></pre></div>\n"
                + "<p>Run <code>bash scripts/m5-demo-contract.sh</code> (Linux / macOS).</p>\n",
                encoding="utf-8",
            )
            findings = site_audit.check_site_content(site_dir)
            macos_findings = [
                item for item in findings if "bash scripts/m5-demo-contract.sh" in item and "macOS" in item
            ]
            self.assertEqual(len(macos_findings), 2, findings)

    def test_rejects_disabled_github_pages_and_missing_doc_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            docs_path = site_dir / "docs.html"
            docs_path.write_text(
                docs_path.read_text(encoding="utf-8")
                .replace("{{docs}}/m2/README.md", "https://ordinality-labs.github.io/ordinality/m2/index.html")
                .replace("{{docs}}/m3/format.md", "{{docs}}/m3/missing-file.md"),
                encoding="utf-8",
            )
            findings = site_audit.check_site_content(site_dir)
            joined = "\n".join(findings)
            self.assertIn("disabled GitHub Pages", joined)
            self.assertIn("docs/m3/missing-file.md", joined)

    def test_rejects_disabled_github_pages_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            docs_path = site_dir / "docs.html"
            docs_path.write_text(
                docs_path.read_text(encoding="utf-8")
                + '\n<p><a href="https://ordinality-labs.github.io/ordinality/">dead</a></p>\n',
                encoding="utf-8",
            )
            findings = site_audit.check_site_honesty(site_dir)
            self.assertTrue(
                any("ordinality-labs.github.io" in item for item in findings),
                findings,
            )

    def test_site_deploy_workflow_gates_on_audits_and_keeps_secrets_external(self) -> None:
        workflow_path = site_audit.REPO_ROOT / ".github" / "workflows" / "site-deploy.yml"
        self.assertTrue(workflow_path.is_file(), "missing .github/workflows/site-deploy.yml")
        text = workflow_path.read_text(encoding="utf-8")
        self.assertIn("site/**", text)
        self.assertIn("docs/prototypes/**", text)
        self.assertIn("workflow_dispatch", text)
        self.assertIn("python3 site/site_audit.py --check-links", text)
        self.assertIn("needs: validate", text)
        self.assertIn("secrets.CLOUDFLARE_API_TOKEN", text)
        self.assertIn("secrets.CLOUDFLARE_ACCOUNT_ID", text)
        self.assertIn("wrangler", text)
        self.assertIn("python3 site/site_audit.py --check-live", text)

    def test_build_check_executes_build_mjs_in_isolated_copy(self) -> None:
        findings, worker_path = _get_shared_build_result()
        self.assertEqual(findings, [], "\n".join(findings))
        self.assertTrue(worker_path.is_file())


if __name__ == "__main__":
    unittest.main()
