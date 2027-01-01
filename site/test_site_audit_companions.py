#!/usr/bin/env python3
"""Unit tests for companion-tool parity checks in site/site_audit.py."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit
from site_audit_fixture_specs import audit_companion_probe_contracts
from site_audit_sandbox import _extract_rust_brace_block


class SiteAuditCompanionParityTests(unittest.TestCase):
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

    def test_rejects_missing_neovim_pricing_and_container_companion_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, summary_copy = self._copy_site(tmp)
            for page in ("docs.html", "status.html", "pricing.html"):
                path = site_copy / page
                path.write_text(
                    path.read_text(encoding="utf-8")
                    .replace("editors/neovim/README.md", "editors/removed/README.md")
                    .replace("ordinality.nvim", "removed.nvim")
                    .replace("ord-mcp", "ord-removed"),
                    encoding="utf-8",
                )
            try_path = site_copy / "try.html"
            try_text = try_path.read_text(encoding="utf-8")
            try_path.write_text(
                try_text.replace(
                    "includes <code>ord</code>, <code>pqvcs-sign</code>, <code>ord-tui</code>, and <code>ord-mcp</code>",
                    "includes <code>ord</code> and <code>pqvcs-sign</code>",
                ),
                encoding="utf-8",
            )
            docs_errors = site_audit.audit_docs_links(site_copy, summary_copy)
            self.assertTrue(any("editors/neovim/README.md" in e for e in docs_errors), docs_errors)
            status_errors = site_audit.audit_status_and_honesty(site_copy)
            self.assertTrue(any("ordinality.nvim" in e for e in status_errors), status_errors)
            self.assertTrue(any("editors/neovim/readme.md" in e for e in status_errors), status_errors)
            pricing_errors = site_audit.audit_pricing_parity(site_copy)
            self.assertTrue(any("ord-mcp" in e for e in pricing_errors), pricing_errors)
            self.assertTrue(any("ordinality.nvim" in e for e in pricing_errors), pricing_errors)
            try_errors = site_audit.audit_install_parity(site_copy)
            self.assertTrue(any("ord-tui in GHCR container docs" in e for e in try_errors), try_errors)
            self.assertTrue(any("ord-mcp in GHCR container docs" in e for e in try_errors), try_errors)

    def test_rejects_short_key_invented_claims_and_drifted_companion_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy, _ = self._copy_site(tmp)
            key_96 = "a1b2c3d40090" + ("0" * 80) + "0090"
            for page in ("status.html", "docs.html"):
                p = site_copy / page
                p.write_text(p.read_text(encoding="utf-8").replace(key_96, "a1b2c3d40090"), encoding="utf-8")

            fixtures = json.loads((site_copy / "try-fixtures.generated.json").read_text(encoding="utf-8"))
            fixtures["pqvcs-sign"]["json"]["data"]["claims"] = {
                "release": "v0.1.0-preview.1",
                "target": "x86_64-unknown-linux-gnu",
            }
            fixtures["editors-vscode"]["json"]["command"] = "editors-vscode"
            fixtures["editors-neovim"]["json"]["command"] = "editors-neovim"
            fixtures["ord-tui"]["json"]["command"] = "ord-tui"
            fixtures["ord-mcp"]["diff"] = "ord-mcp 0.1.0 (dev, Ordinality)"

            errors = audit_companion_probe_contracts(
                site_copy, site_audit.REPO_ROOT, fixtures, _extract_rust_brace_block
            )
            self.assertTrue(any("invented data.claims keys" in e for e in errors), errors)
            self.assertTrue(any("site/status.html" in e and "96-hex-character Key_ID" in e for e in errors), errors)
            self.assertTrue(any("site/docs.html" in e and "96-hex-character Key_ID" in e for e in errors), errors)
            self.assertTrue(any("editors-vscode" in e and "command 'status'" in e for e in errors), errors)
            self.assertTrue(any("editors-neovim" in e and "command 'status'" in e for e in errors), errors)
            self.assertTrue(any("ord-tui" in e and "command 'version'" in e for e in errors), errors)
            self.assertTrue(any("ord-mcp" in e and "plain-text diff" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
