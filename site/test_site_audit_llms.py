#!/usr/bin/env python3
"""Unit and regression tests for /llms.txt and /llms-full.txt generation and audits."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditLlmsTests(unittest.TestCase):
    def _copy_site_and_prototypes(self, tmp: str) -> tuple[Path, Path]:
        tmp_root = Path(tmp)
        site_copy = tmp_root / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        shutil.copytree(
            site_audit.REPO_ROOT / "docs" / "prototypes",
            tmp_root / "docs" / "prototypes",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        return tmp_root, site_copy

    def _build_site(self, tmp_root: Path, site_copy: Path, extra_env: dict[str, str] | None = None) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("ORD_BILLING_")}
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            ["node", str(site_copy / "build.mjs")],
            cwd=str(tmp_root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"build.mjs failed: {proc.stderr or proc.stdout}")

    def test_preview_and_live_llms_outputs_meet_all_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root, site_copy = self._copy_site_and_prototypes(tmp)

            # Default preview mode build
            self._build_site(tmp_root, site_copy)
            llms_txt = (site_copy / "dist" / "public" / "llms.txt").read_text(encoding="utf-8")
            llms_full_bytes = (site_copy / "dist" / "public" / "llms-full.txt").read_bytes()
            llms_full = llms_full_bytes.decode("utf-8")

            self.assertLessEqual(
                len(llms_full_bytes),
                46000,
                f"Expected /llms-full.txt <= 46,000 bytes, got {len(llms_full_bytes)}",
            )
            for expected_surface in (
                "sidecars/ord-tui/README.md",
                "sidecars/ord-mcp/README.md",
                "editors/vscode/README.md",
                "editors/neovim/README.md",
                "actions/sign/README.md",
                "actions/verify-proof/README.md",
                "actions/verify-provenance/README.md",
                "examples/parallel-agents-demo/README.md",
                "examples/ci",
                "deploy/appliance/README.md",
                "deploy/helm/ordinality-appliance/README.md",
                "LICENSE-COMMERCIAL",
                "SUPPORT.md",
                "docs/README.md",
            ):
                self.assertIn(expected_surface, llms_txt)
            self.assertNotIn("docs/index.md", llms_txt)
            self.assertIn("docs/README.md", llms_full)
            self.assertNotIn("docs/index.md", llms_full)
            self.assertIn("## Ordinality Workbench", llms_full)
            self.assertIn("URL: https://ordinality.dev/workbench/", llms_full)

            for cli in (
                "`ord proof verify <proof.ocp> --trust-anchors <dir>`",
                "`ord agent --scope <glob> -- <cmd>`",
                "`ord undo --run <run-id> --dry-run`",
            ):
                self.assertIn(cli, llms_full)

            for anchor in (
                "https://ordinality.dev/try/#build",
                "https://ordinality.dev/pricing/#pilot-trial",
                "https://ordinality.dev/pricing/#pricing-configurator",
                "https://ordinality.dev/portal/#offline-license-install",
                "https://ordinality.dev/docs/#workbench-views",
            ):
                self.assertIn(anchor, llms_full)

            for hidden in (
                "Continue to Stripe Checkout",
                "Send verification code",
                "Signed Pilot license ready",
                "Open Stripe Customer Portal",
                "Reset filter",
                "Try probe",
                "JavaScript is disabled",
                "Run fixture",
            ):
                self.assertNotIn(hidden, llms_full)

            self.assertNotRegex(llms_full, r"Try probe[^\n|]*Text JSON")
            self.assertIn("10 seats × $49/mo × 12 months · 10 repos", llms_full)

            for name, content in (("/llms.txt", llms_txt), ("/llms-full.txt", llms_full)):
                outside_code = re.sub(r"```[\s\S]*?```", "", content)
                self.assertIsNone(re.search(r"&[a-zA-Z]+;", outside_code), f"Undecoded entity in {name}")
                self.assertIsNone(re.search(r"\]\(#[^)]*\)", outside_code), f"Relative anchor in {name}")

            # Live billing mode build
            self._build_site(tmp_root, site_copy, {"ORD_BILLING_ENABLED": "1"})
            live_full_bytes = (site_copy / "dist" / "public" / "llms-full.txt").read_bytes()
            live_full = live_full_bytes.decode("utf-8")
            self.assertLessEqual(
                len(live_full_bytes),
                46000,
                f"Expected live /llms-full.txt <= 46,000 bytes, got {len(live_full_bytes)}",
            )
            self.assertIn("## Ordinality Workbench", live_full)
            self.assertIn("URL: https://ordinality.dev/workbench/", live_full)
            self.assertIn("Continue to Stripe Checkout", live_full)
            self.assertIn("Send verification code", live_full)
            self.assertIn("Open Stripe Customer Portal", live_full)
            self.assertIn("10 seats × $49/mo × 12 months · 10 repos", live_full)
            self.assertNotIn("Try probe", live_full)
            self.assertNotIn("JavaScript is disabled", live_full)
            self.assertNotIn("Run fixture", live_full)
            self.assertNotIn("Reset filter", live_full)
            self.assertNotIn("Self-serve checkout is currently in preview contact mode", live_full)
            self.assertNotIn("Automated online Pilot issuance is disabled during preview mode", live_full)
            self.assertNotIn("Online License Portal sign-in is disabled during preview mode", live_full)
            self.assertNotIn("Signed Pilot license ready", live_full)
            self.assertNotIn("Email verification code", live_full)
            self.assertNotIn("Resend code", live_full)

            # Live billing build must also pass smoke.mjs
            smoke_live = subprocess.run(
                ["node", str(site_copy / "smoke.mjs")],
                cwd=str(tmp_root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(smoke_live.returncode, 0, f"smoke.mjs failed in live mode: {smoke_live.stderr}")

    def test_hosted_docs_base_url_rewrites_llms_txt_docs_links_to_html(self) -> None:
        hosted_base = "https://docs.ordinality.dev"
        expected_hosted_urls = (
            f"{hosted_base}/",
            f"{hosted_base}/guides/tutorial.html",
            f"{hosted_base}/guides/five-minute-demo.html",
            f"{hosted_base}/reference/cli-commands.html",
            f"{hosted_base}/m2/index.html",
            f"{hosted_base}/m3/index.html",
            f"{hosted_base}/format-spec/index.html",
        )
        expected_blob_urls = (
            f"{site_audit.REPO_URL}/blob/main/examples/parallel-agents-demo/README.md",
            f"{site_audit.REPO_URL}/blob/main/actions/sign/README.md",
            f"{site_audit.REPO_URL}/blob/main/actions/verify-proof/README.md",
            f"{site_audit.REPO_URL}/blob/main/actions/verify-provenance/README.md",
            f"{site_audit.REPO_URL}/blob/main/deploy/appliance/README.md",
            f"{site_audit.REPO_URL}/blob/main/deploy/helm/ordinality-appliance/README.md",
            f"{site_audit.REPO_URL}/blob/main/LICENSE-COMMERCIAL",
            f"{site_audit.REPO_URL}/blob/main/SUPPORT.md",
            f"{site_audit.REPO_URL}/blob/main/sidecars/ord-tui/README.md",
            f"{site_audit.REPO_URL}/blob/main/sidecars/ord-mcp/README.md",
            f"{site_audit.REPO_URL}/blob/main/editors/vscode/README.md",
            f"{site_audit.REPO_URL}/blob/main/editors/neovim/README.md",
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root, site_copy = self._copy_site_and_prototypes(tmp)
            self._build_site(tmp_root, site_copy, {"DOCS_BASE_URL": hosted_base})
            llms_txt = (site_copy / "dist" / "public" / "llms.txt").read_text(encoding="utf-8")

            hosted_links = re.findall(r"\]\((https://docs\.ordinality\.dev[^)]*)\)", llms_txt)
            self.assertEqual(hosted_links, list(expected_hosted_urls))
            for url in hosted_links:
                self.assertTrue(
                    url.endswith("/") or url.endswith(".html"),
                    f"Expected hosted docs link to end with / or .html, got {url}",
                )
                self.assertFalse(url.endswith(".md"), f"Unexpected .md hosted docs link: {url}")

            for blob_url in expected_blob_urls:
                self.assertIn(f"]({blob_url})", llms_txt)

    def test_strip_hidden_elements_and_html_to_markdown_edge_cases(self) -> None:
        script = r"""
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
const { stripHiddenElements, htmlToMarkdown } = await import(pathToFileURL(process.argv[1]).href);

// Boolean, empty, hidden="hidden", hidden="until-found", nested same-tag, and void elements
const sample = [
  '<p>Keep top</p>',
  '<div hidden><div>nested 1</div><div>nested 2</div></div>',
  '<section hidden="">Drop empty</section>',
  '<article hidden="hidden">Drop explicit</article>',
  '<aside hidden="until-found">Drop until-found</aside>',
  '<input type="text" value="secret" hidden><span>Keep after void</span>',
  '<div aria-hidden="false" data-hidden="1" aria-label="show hidden">Keep non-hidden</div>',
  '<noscript><p>JavaScript is disabled. Fallback text.</p></noscript>',
  '<button type="button" class="copy">Copy</button>',
  '<button type="button" class="pill-control capability-probe">Try probe</button>',
  '<button type="button" class="pill-control filter-btn">Core CLI</button>',
  '<button type="button" class="sandbox-btn primary fixture-run">Run fixture</button>',
  '<button type="button" class="pill-control fixture-format">JSON</button>',
  '<button type="button" class="pill-control docs-filter-reset">Reset filter</button>',
  '<button type="submit" class="btn">Continue to Stripe Checkout</button>',
  '<button type="button" class="history-item">Save dashboard</button>',
  '<p>Run <code>ord proof verify &lt;proof.ocp&gt; --trust-anchors &lt;dir&gt;</code> &amp; check 10 &times; 12 <a href="#sec">Jump</a></p>'
].join('\n');

const stripped = stripHiddenElements(sample);
assert.ok(!stripped.includes('nested 1'));
assert.ok(!stripped.includes('nested 2'));
assert.ok(!stripped.includes('Drop empty'));
assert.ok(!stripped.includes('Drop explicit'));
assert.ok(!stripped.includes('Drop until-found'));
assert.ok(!stripped.includes('secret'));
assert.ok(stripped.includes('Keep top'));
assert.ok(stripped.includes('Keep after void'));
assert.ok(stripped.includes('Keep non-hidden'));

const md = htmlToMarkdown('https://ordinality.dev', sample, '/pricing/');
assert.ok(md.includes('`ord proof verify <proof.ocp> --trust-anchors <dir>`'));
assert.ok(md.includes('10 × 12'));
assert.ok(md.includes('[Jump](https://ordinality.dev/pricing/#sec)'));
assert.ok(md.includes('Continue to Stripe Checkout'));
assert.ok(md.includes('Save dashboard'));
assert.ok(!md.includes('nested 1'));
assert.ok(!md.includes('Drop until-found'));
assert.ok(!md.includes('JavaScript is disabled'));
assert.ok(!md.includes('Try probe'));
assert.ok(!md.includes('Core CLI'));
assert.ok(!md.includes('Run fixture'));
assert.ok(!md.includes('Reset filter'));
assert.ok(!md.includes('JSON'));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script, str(site_audit.SITE_DIR / "build_llms.mjs")],
            cwd=str(site_audit.REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_smoke_and_worker_audit_reject_reintroduced_llms_defects(self) -> None:
        mutations = [
            ("truncated_cli", "llms-full.txt", lambda s: s.replace("<proof.ocp>", ""), "missing intact CLI placeholder"),
            ("leaked_hidden", "llms-full.txt", lambda s: s + "\nContinue to Stripe Checkout\n", "leaked preview-hidden billing"),
            ("undecoded_entity", "llms-full.txt", lambda s: s + "\n10 &times; 12\n", "undecoded HTML entity"),
            ("relative_anchor", "llms-full.txt", lambda s: s + "\n[Jump](#broken)\n", "unresolved fragment-only Markdown link"),
            ("missing_companion", "llms.txt", lambda s: s.replace("sidecars/ord-mcp/README.md", "sidecars/removed/README.md"), "sidecars/ord-mcp/README.md"),
            ("missing_sign_action", "llms.txt", lambda s: s.replace("actions/sign/README.md", "actions/removed/README.md"), "actions/sign/README.md"),
            ("missing_tui_readme", "llms.txt", lambda s: s.replace("sidecars/ord-tui/README.md", "sidecars/removed/README.md"), "sidecars/ord-tui/README.md"),
            ("missing_vscode_readme", "llms.txt", lambda s: s.replace("editors/vscode/README.md", "editors/removed/README.md"), "editors/vscode/README.md"),
            ("raw_docs_index_llms", "llms.txt", lambda s: s.replace("docs/README.md", "docs/index.md", 1), "raw docs/index.md"),
            ("raw_docs_index_full", "llms-full.txt", lambda s: s.replace("docs/README.md", "docs/index.md", 1), "raw docs/index.md"),
            ("missing_workbench_section", "llms-full.txt", lambda s: s.replace("## Ordinality Workbench", "## Removed Section"), "missing ## Ordinality Workbench"),
            ("leaked_try_probe", "llms-full.txt", lambda s: s + "\nTry probe\n", "Try probe"),
            ("leaked_noscript", "llms-full.txt", lambda s: s + "\nJavaScript is disabled.\n", "JavaScript is disabled"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root, site_copy = self._copy_site_and_prototypes(tmp)
            self._build_site(tmp_root, site_copy)
            public_dir = site_copy / "dist" / "public"
            worker_mjs = site_copy / "dist" / "worker.mjs"
            original_worker = worker_mjs.read_text(encoding="utf-8")
            originals = {
                "llms.txt": (public_dir / "llms.txt").read_text(encoding="utf-8"),
                "llms-full.txt": (public_dir / "llms-full.txt").read_text(encoding="utf-8"),
            }

            for label, target_name, mutate, expected_err in mutations:
                with self.subTest(defect=label):
                    target = public_dir / target_name
                    mutated_text = mutate(originals[target_name])
                    target.write_text(mutated_text, encoding="utf-8")
                    route_key = f"/{target_name}"
                    orig_len = len(originals[target_name].encode("utf-8"))
                    new_len = len(mutated_text.encode("utf-8"))
                    worker_mjs.write_text(
                        original_worker.replace(
                            f'"{route_key}":["text/plain; charset=utf-8",{orig_len},',
                            f'"{route_key}":["text/plain; charset=utf-8",{new_len},',
                            1,
                        ),
                        encoding="utf-8",
                    )
                    try:
                        worker_errors = site_audit.audit_build_and_worker(site_copy, reuse_build=True)
                        self.assertTrue(
                            any(expected_err in err for err in worker_errors),
                            f"site_audit_worker.py missed {label}: {worker_errors}",
                        )
                        smoke_proc = subprocess.run(
                            ["node", str(site_copy / "smoke.mjs")],
                            cwd=str(tmp_root),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertNotEqual(smoke_proc.returncode, 0, f"smoke.mjs must fail on {label}")
                        self.assertIn(expected_err, smoke_proc.stderr + smoke_proc.stdout)
                    finally:
                        target.write_text(originals[target_name], encoding="utf-8")
                        worker_mjs.write_text(original_worker, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
