"""Unit tests for scripts/automation/site_audit.py and site/ Worker build contracts."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import site_audit
except ModuleNotFoundError:
    import site_audit  # type: ignore[no-redef]


def _copy_site_tree(dst_root: Path) -> Path:
    dst_site = dst_root / "site"
    shutil.copytree(
        site_audit.DEFAULT_SITE_DIR,
        dst_site,
        ignore=shutil.ignore_patterns("dist", ".wrangler"),
    )
    tokens_src = site_audit.REPO_ROOT / "docs" / "prototypes" / "tokens.css"
    tokens_dst = dst_root / "docs" / "prototypes" / "tokens.css"
    tokens_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tokens_src, tokens_dst)
    return dst_site


class SiteAuditRepositoryTests(unittest.TestCase):
    def test_live_site_passes_honesty_content_and_worker_build(self) -> None:
        findings = site_audit.find_site_drift(site_audit.DEFAULT_SITE_DIR, run_build=True)
        self.assertEqual(findings, [], "\n".join(findings))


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
            for expected in ("ord-tui", "ord-mcp", "editors/vscode", "docs/prototypes/", "repository docs link", "/workbench/ walkthrough link"):
                self.assertIn(expected, joined)

    def test_rejects_missing_ord_mcp_in_docs_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            for name in ("docs.html", "status.html"):
                path = site_dir / name
                path.write_text(
                    path.read_text(encoding="utf-8").replace("ord-mcp", "removed-sidecar"),
                    encoding="utf-8",
                )
            findings = site_audit.check_site_content(site_dir)
            self.assertTrue(
                any("site/docs.html:" in item and "ord-mcp" in item for item in findings),
                findings,
            )
            self.assertTrue(
                any("site/status.html:" in item and "ord-mcp" in item for item in findings),
                findings,
            )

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

    def test_build_check_executes_build_mjs_in_isolated_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_dir = _copy_site_tree(Path(tmp))
            findings = site_audit.check_site_build(site_dir)
            self.assertEqual(findings, [], "\n".join(findings))
            self.assertTrue((site_dir / "dist" / "worker.mjs").is_file())


if __name__ == "__main__":
    unittest.main()
