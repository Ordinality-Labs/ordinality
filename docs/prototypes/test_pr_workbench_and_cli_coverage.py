#!/usr/bin/env python3
"""Unit and Playwright tests for PR workbench and dynamic CLI family prototype coverage."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from docs.prototypes.prototype_audit import audit
from docs.prototypes.prototype_cli_coverage import (
    CLI_FAMILY_PROTOTYPE_EXCLUSIONS,
    CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS,
    audit_cli_family_prototype_coverage,
)
from docs.prototypes.prototype_content_audit import CLI_COMMAND_DIRS, CLI_RS

PROTOTYPES_DIR = Path(__file__).resolve().parent


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


class TestPrWorkbenchAndCliCoverage(unittest.TestCase):
    def test_cli_family_prototype_coverage_passes_with_zero_uncategorized(self) -> None:
        report = audit()
        self.assertIn("cli_family_prototype_coverage", report)
        cov = report["cli_family_prototype_coverage"]
        self.assertTrue(cov["passed"], cov)
        self.assertEqual(cov["uncategorized_count"], 0)
        self.assertEqual(cov["uncategorized"], [])
        self.assertEqual(cov["stale_exclusions"], [])
        self.assertGreaterEqual(cov["total_families"], 18)
        self.assertEqual(cov["covered_count"], 13)
        self.assertIn("pr", cov["covered"])
        self.assertIn("rehearse", cov["covered"])
        self.assertIn("git", cov["covered"])
        self.assertIn("stash", cov["covered"])
        self.assertIn("shelve", cov["covered"])
        self.assertIn("sparse", cov["covered"])
        self.assertIn("bisect", cov["covered"])
        self.assertIn("workspace", cov["covered"])
        self.assertIn("config", cov["excluded"])
        self.assertEqual(cov["uncategorized_subcommand_count"], 0)
        self.assertEqual(cov["subcommand_uncategorized"], [])
        self.assertEqual(cov["stale_subcommand_exclusions"], [])
        self.assertEqual(
            set(cov["subcommand_covered"]["key"]),
            {"export", "export-manifest", "import", "rotate", "revoke", "list", "label", "trust", "untrust"},
        )
        self.assertEqual(
            set(cov["subcommand_covered"]["hosted"]),
            {
                "preview",
                "enroll",
                "unenroll",
                "status",
                "trust-publisher",
                "policy-import",
                "disable-sync",
                "enable-sync",
                "login",
                "policy-pull",
                "proof-push",
                "sync-status",
            },
        )

    def test_cli_family_coverage_flags_uncategorized_family_on_drift(self) -> None:
        # Removing a non-covered family from exclusions must fail the coverage check.
        trimmed_exclusions = {
            k: v for k, v in CLI_FAMILY_PROTOTYPE_EXCLUSIONS.items() if k != "config"
        }
        cov = audit_cli_family_prototype_coverage(
            PROTOTYPES_DIR,
            CLI_RS,
            CLI_COMMAND_DIRS,
            exclusions=trimmed_exclusions,
        )
        self.assertFalse(cov["passed"])
        self.assertIn("config", cov["uncategorized"])
        self.assertEqual(cov["uncategorized_count"], 1)

    def test_cli_family_coverage_flags_stale_exclusion_when_family_is_covered(self) -> None:
        stale_exclusions = dict(CLI_FAMILY_PROTOTYPE_EXCLUSIONS)
        stale_exclusions["pr"] = "Stale exclusion for already covered pr family."
        cov = audit_cli_family_prototype_coverage(
            PROTOTYPES_DIR,
            CLI_RS,
            CLI_COMMAND_DIRS,
            exclusions=stale_exclusions,
        )
        self.assertFalse(cov["passed"])
        self.assertIn("pr", cov["stale_exclusions"])

    def test_cli_family_coverage_detects_missing_pr_in_empty_prototype_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text("<p>ord status</p>", encoding="utf-8")
            cov = audit_cli_family_prototype_coverage(tmp, CLI_RS, CLI_COMMAND_DIRS)
            self.assertFalse(cov["passed"])
            self.assertIn("pr", cov["uncategorized"])

    def test_cli_subcommand_coverage_fails_when_subcommand_removed_without_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Only list is present for `key`; remaining 8 subcommands have no exclusion.
            (tmp / "index.html").write_text("<p>ord key list</p>", encoding="utf-8")
            cov = audit_cli_family_prototype_coverage(tmp, CLI_RS, CLI_COMMAND_DIRS)
            self.assertFalse(cov["passed"])
            self.assertIn("key rotate", cov["subcommand_uncategorized"])
            self.assertIn("key revoke", cov["subcommand_uncategorized"])

    def test_cli_subcommand_coverage_flags_stale_subcommand_exclusion(self) -> None:
        stale_subs = dict(CLI_SUBCOMMAND_PROTOTYPE_EXCLUSIONS)
        stale_subs["key rotate"] = "Stale exclusion for covered key rotate."
        cov = audit_cli_family_prototype_coverage(
            PROTOTYPES_DIR,
            CLI_RS,
            CLI_COMMAND_DIRS,
            subcommand_exclusions=stale_subs,
        )
        self.assertFalse(cov["passed"])
        self.assertIn("key rotate", cov["stale_subcommand_exclusions"])

    def test_pr_workbench_playwright_end_to_end(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright not installed")

        handler = partial(_QuietHandler, directory=str(PROTOTYPES_DIR))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        console_errors: list[str] = []
        page_errors: list[str] = []

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
                self.assertTrue(page.locator("#view-pr-workbench.is-active").is_visible())

                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
                self.assertFalse(overflow, "PR workbench has horizontal overflow at 1280x800")

                # Default GitHub PR #1786
                self.assertIn("PR #1786", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn(
                    "ord rehearse pr 1786",
                    page.locator("#pr-rehearsal-text").text_content() or "",
                )
                self.assertIn(
                    "ord pr create --stack --attach-proof --proof .ord/proofs/pcc_8f2a9c41.ocp",
                    page.locator("#pr-cli-preview").text_content() or "",
                )

                # Toggle --draft updates CLI preview
                page.locator("#pr-opt-draft").check()
                self.assertIn("--draft", page.locator("#pr-cli-preview").text_content() or "")
                page.locator("#pr-run-cmd-btn").click()
                out_text = page.locator("#pr-cli-output-pre").text_content() or ""
                self.assertIn('"draft": true', out_text)

                # Approve PR #1786
                page.locator("#pr-approve-btn").click()
                self.assertIn('"review_state": "approved"', page.locator("#pr-cli-output-pre").text_content() or "")

                # Re-run rehearsal
                page.locator("#pr-rehearse-btn").click()
                self.assertIn("ord rehearse pr 1786", page.locator("#pr-cli-output-cmd").text_content() or "")

                # Switch forge to GitLab (glab)
                page.locator("#pr-forge-gitlab-btn").click()
                self.assertEqual(
                    page.locator("#pr-forge-gitlab-btn").get_attribute("aria-pressed"), "true"
                )
                self.assertIn("MR !412", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn("ord pr list --forge gitlab", page.locator("#pr-cli-output-cmd").text_content() or "")

                # Select MR !411 and preview merge
                page.locator('.pr-list-item[data-pr-number="411"]').click()
                self.assertIn("MR !411", page.locator("#pr-detail-title").text_content() or "")
                page.locator("#pr-merge-btn").click()
                self.assertIn("ord pr merge 411", page.locator("#pr-cli-output-cmd").text_content() or "")

                browser.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])


if __name__ == "__main__":
    unittest.main()
