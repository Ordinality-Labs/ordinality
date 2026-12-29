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
    CLI_SINGLE_VERB_EXCLUSIONS,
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
        self.assertGreaterEqual(cov["total_commands"], 55)
        self.assertGreaterEqual(cov["total_families"], 18)
        self.assertEqual(cov["family_covered_count"], 15)
        self.assertGreaterEqual(cov["single_verb_total"], 37)
        self.assertIn("pr", cov["covered"])
        self.assertIn("rehearse", cov["covered"])
        self.assertIn("git", cov["covered"])
        self.assertIn("stash", cov["covered"])
        self.assertIn("shelve", cov["covered"])
        self.assertIn("sparse", cov["covered"])
        self.assertIn("bisect", cov["covered"])
        self.assertIn("workspace", cov["covered"])
        self.assertIn("branch", cov["covered"])
        self.assertIn("tag", cov["covered"])
        self.assertIn("absorb", cov["covered"])
        self.assertIn("rebase", cov["covered"])
        self.assertIn("range-diff", cov["covered"])
        self.assertIn("doctor", cov["covered"])
        self.assertIn("cherry-pick", cov["covered"])
        self.assertIn("revert", cov["covered"])
        self.assertIn("abandon", cov["covered"])
        self.assertIn("describe", cov["covered"])
        self.assertIn("restore", cov["covered"])
        self.assertIn("switch", cov["covered"])
        self.assertIn("config", cov["excluded"])
        self.assertIn("completions", cov["excluded"])
        self.assertEqual(cov["static_only_commands"], {})
        self.assertEqual(cov["static_only_subcommands"], {})
        self.assertEqual(cov["uncategorized_subcommand_count"], 0)
        self.assertEqual(cov["subcommand_uncategorized"], [])
        self.assertEqual(cov["stale_subcommand_exclusions"], [])
        self.assertIn("review", cov["subcommand_covered"]["agent"])
        self.assertIn("checkpoint", cov["subcommand_covered"]["agent"])
        self.assertIn("rollback", cov["subcommand_covered"]["agent"])
        self.assertIn("watch", cov["subcommand_covered"]["agent"])
        self.assertIn("comments", cov["subcommand_covered"]["pr"])
        self.assertIn("plan", cov["subcommand_covered"]["rehearse"])
        self.assertIn("create", cov["subcommand_covered"]["proof"])
        self.assertIn("colocate", cov["subcommand_covered"]["git"])
        self.assertEqual(
            set(cov["subcommand_covered"]["branch"]),
            {"create", "delete", "list", "set"},
        )
        self.assertEqual(
            set(cov["subcommand_covered"]["tag"]),
            {"delete", "list", "set"},
        )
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

    def test_cli_single_verb_coverage_flags_uncategorized_and_stale_exclusions(self) -> None:
        trimmed_single = {
            k: v for k, v in CLI_SINGLE_VERB_EXCLUSIONS.items() if k != "completions"
        }
        cov = audit_cli_family_prototype_coverage(
            PROTOTYPES_DIR,
            CLI_RS,
            CLI_COMMAND_DIRS,
            single_verb_exclusions=trimmed_single,
        )
        self.assertFalse(cov["passed"])
        self.assertIn("completions", cov["uncategorized"])
        self.assertIn("completions", cov["single_verb_uncategorized"])
        self.assertEqual(cov["uncategorized_count"], 1)

        stale_single = dict(CLI_SINGLE_VERB_EXCLUSIONS)
        stale_single["doctor"] = "Stale exclusion for already covered doctor command."
        cov_stale = audit_cli_family_prototype_coverage(
            PROTOTYPES_DIR,
            CLI_RS,
            CLI_COMMAND_DIRS,
            single_verb_exclusions=stale_single,
        )
        self.assertFalse(cov_stale["passed"])
        self.assertIn("doctor", cov_stale["stale_exclusions"])
        self.assertIn("doctor", cov_stale["single_verb_stale_exclusions"])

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

    def test_cli_coverage_rejects_doc_only_and_fixture_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Only static docs and fixtures mention `pr`, `key rotate`, and `init`.
            (tmp / "README.md").write_text("`ord pr list` and `ord key rotate`\n", encoding="utf-8")
            (tmp / "TryIt.html").write_text("<code>ord init</code><code>ord git colocate</code>\n", encoding="utf-8")
            (tmp / "HowItWorks.html").write_text("<code>ord pr create</code>\n", encoding="utf-8")
            (tmp / "pr-fixtures.js").write_text("const cmd = 'ord pr view 1';\n", encoding="utf-8")
            # Interactive workbench mentions only `ord key list` and `ord git status`.
            (tmp / "index.html").write_text(
                "<button>ord key list</button><button>ord git status</button>\n",
                encoding="utf-8",
            )
            cov = audit_cli_family_prototype_coverage(tmp, CLI_RS, CLI_COMMAND_DIRS)
            self.assertFalse(cov["passed"])
            self.assertNotIn("pr", cov["covered"])
            self.assertIn("pr", cov["uncategorized"])
            self.assertIn("pr", cov["doc_only_commands"])
            self.assertIn("README.md", cov["doc_only_sources"]["pr"])
            self.assertIn("pr-fixtures.js", cov["doc_only_sources"]["pr"])
            self.assertIn("init", cov["doc_only_commands"])
            self.assertNotIn("rotate", cov["subcommand_covered"].get("key", []))
            self.assertIn("key rotate", cov["subcommand_uncategorized"])
            self.assertIn("key rotate", cov["doc_only_subcommands"])
            self.assertIn("README.md", cov["doc_only_subcommand_sources"]["key rotate"])
            self.assertIn("git colocate", cov["doc_only_subcommands"])

    def test_cli_coverage_rejects_static_docs_and_fixture_only_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "index.html").write_text("<p>ord status</p><p>ord proof verify</p><p>ord pr list</p>", encoding="utf-8")
            (tmp / "TryIt.html").write_text("<p>ord verify --strict</p>", encoding="utf-8")
            (tmp / "HowItWorks.html").write_text("<p>ord proof create</p>", encoding="utf-8")
            (tmp / "fixtures.js").write_text("const x = 'ord init';", encoding="utf-8")
            (tmp / "README.md").write_text("Run `ord who` and `ord pr comments 1`", encoding="utf-8")
            cov = audit_cli_family_prototype_coverage(tmp, CLI_RS, CLI_COMMAND_DIRS)
            self.assertFalse(cov["passed"])
            self.assertNotIn("verify", cov["covered"])
            self.assertNotIn("init", cov["covered"])
            self.assertNotIn("who", cov["covered"])
            self.assertIn("verify", cov["static_only_commands"])
            self.assertIn("init", cov["static_only_commands"])
            self.assertIn("who", cov["static_only_commands"])
            self.assertIn("proof create", cov["static_only_subcommands"])
            self.assertIn("pr comments", cov["static_only_subcommands"])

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

                # Verify shared diffLineStatusLabel helper and PR diff .sr-only labels + aria-hidden signs
                helper_results = page.evaluate(
                    """() => ({
                        add: window.OrdAriaState.diffLineStatusLabel('add'),
                        del: window.OrdAriaState.diffLineStatusLabel('del'),
                        ctx: window.OrdAriaState.diffLineStatusLabel('ctx'),
                        meta: window.OrdAriaState.diffLineStatusLabel('meta'),
                        hunk: window.OrdAriaState.diffLineStatusLabel('hunk'),
                    })"""
                )
                self.assertEqual(
                    helper_results,
                    {"add": "Added line ", "del": "Removed line ", "ctx": "", "meta": "", "hunk": ""},
                )

                pr_add_rows = page.locator("#pr-diff-lines .pr-diff-line.is-add")
                pr_del_rows = page.locator("#pr-diff-lines .pr-diff-line.is-del")
                pr_ctx_rows = page.locator("#pr-diff-lines .pr-diff-line:not(.is-add):not(.is-del)")
                self.assertGreater(pr_add_rows.count(), 0, "Expected at least one added PR diff row")
                self.assertGreater(pr_del_rows.count(), 0, "Expected at least one removed PR diff row")
                self.assertGreater(pr_ctx_rows.count(), 0, "Expected at least one context PR diff row")

                pr_add_sr = page.locator("#pr-diff-lines .pr-diff-line.is-add .sr-only").all_text_contents()
                self.assertEqual(len(pr_add_sr), pr_add_rows.count())
                self.assertTrue(all(label == "Added line " for label in pr_add_sr), pr_add_sr)

                pr_del_sr = page.locator("#pr-diff-lines .pr-diff-line.is-del .sr-only").all_text_contents()
                self.assertEqual(len(pr_del_sr), pr_del_rows.count())
                self.assertTrue(all(label == "Removed line " for label in pr_del_sr), pr_del_sr)

                self.assertEqual(
                    page.locator("#pr-diff-lines .pr-diff-line:not(.is-add):not(.is-del) .sr-only").count(),
                    0,
                    "Context PR diff rows must omit .sr-only labels",
                )

                pr_signs_missing_aria_hidden = page.evaluate(
                    """() => {
                        const signs = Array.from(document.querySelectorAll('#pr-diff-lines .pr-diff-sign'));
                        return signs.filter(el => el.getAttribute('aria-hidden') !== 'true').length;
                    }"""
                )
                self.assertGreater(page.locator("#pr-diff-lines .pr-diff-sign").count(), 0)
                self.assertEqual(
                    pr_signs_missing_aria_hidden,
                    0,
                    f"Expected all .pr-diff-sign elements to have aria-hidden='true', missing on {pr_signs_missing_aria_hidden}",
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

                # Keyboard focus visibility on forge toggle buttons (WCAG 2.2 SC 2.4.7)
                page.locator("#pr-forge-github-btn").focus()
                page.keyboard.press("Tab")
                for btn_id, nav_key in (
                    ("#pr-forge-gitlab-btn", "Shift+Tab"),
                    ("#pr-forge-github-btn", None),
                ):
                    focus_state = page.evaluate(
                        """(selector) => {
                            const toggle = document.querySelector('.pr-forge-toggle');
                            const btn = document.querySelector(selector);
                            const toggleStyle = getComputedStyle(toggle);
                            const btnStyle = getComputedStyle(btn);
                            return {
                                isActive: document.activeElement === btn,
                                matchesFocusVisible: btn.matches(':focus-visible'),
                                toggleOverflow: toggleStyle.overflow,
                                outlineStyle: btnStyle.outlineStyle,
                                outlineWidth: btnStyle.outlineWidth,
                                zIndex: btnStyle.zIndex,
                            };
                        }""",
                        btn_id,
                    )
                    self.assertTrue(focus_state["isActive"], f"{btn_id} was not focused: {focus_state}")
                    self.assertTrue(
                        focus_state["matchesFocusVisible"],
                        f"{btn_id} did not match :focus-visible: {focus_state}",
                    )
                    self.assertEqual(focus_state["toggleOverflow"], "visible", focus_state)
                    self.assertEqual(focus_state["outlineStyle"], "solid", focus_state)
                    self.assertEqual(focus_state["outlineWidth"], "2px", focus_state)
                    self.assertEqual(focus_state["zIndex"], "1", focus_state)
                    if nav_key is not None:
                        page.keyboard.press(nav_key)

                # Switch forge to GitLab (glab)
                page.locator("#pr-forge-gitlab-btn").click()
                self.assertEqual(
                    page.locator("#pr-forge-gitlab-btn").get_attribute("aria-pressed"), "true"
                )
                self.assertIn("MR !412", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn("ord pr list --forge gitlab", page.locator("#pr-cli-output-cmd").text_content() or "")

                # Select MR !411 and preview merge (must remain read-only, not marked merged)
                page.locator('.pr-list-item[data-pr-number="411"]').click()
                self.assertIn("MR !411", page.locator("#pr-detail-title").text_content() or "")
                page.locator("#pr-merge-btn").click()
                self.assertIn("ord pr merge 411", page.locator("#pr-cli-output-cmd").text_content() or "")
                self.assertIn('"objects_written": 0', page.locator("#pr-cli-output-pre").text_content() or "")
                self.assertNotIn(
                    "merged",
                    (page.locator('.pr-list-item[data-pr-number="411"]').text_content() or "").lower(),
                )

                # Switch shell repository to my-team/core-sdk@main and verify PR store updates
                page.locator("#repo-selector").select_option("my-team/core-sdk@main")
                self.assertIn("PR #204", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn("src/stream/parser.rs", page.locator("#pr-diff-file").text_content() or "")
                self.assertIn("parse_proof_stream", page.locator("#pr-diff-hunk").text_content() or "")
                self.assertIn("pcc_3b7e2a19.ocp", page.locator("#pr-cli-preview").text_content() or "")
                self.assertIn("#204", page.locator("#pr-list-container").text_content() or "")

                # Switch shell repository to my-team/app-repo@feat/auth-v2 and verify distinct data
                page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
                self.assertIn("PR #1804", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn("src/auth/pkce.rs", page.locator("#pr-diff-file").text_content() or "")
                self.assertIn("1 failed", page.locator("#pr-checks-btn").text_content() or "")

                # Switch back to my-team/core-sdk@main and exercise inline diff comment composer
                page.locator("#repo-selector").select_option("my-team/core-sdk@main")
                page.locator('#pr-diff-lines .pr-line-comment-btn[data-comment-idx="3"]').click()
                page.locator("#pr-inline-input-3").fill("Verify slice bounds on empty chunk")
                page.locator(".pr-inline-submit-btn").click()
                self.assertIn(
                    "Verify slice bounds on empty chunk",
                    page.locator("#pr-diff-lines .pr-inline-thread").text_content() or "",
                )
                self.assertIn(
                    "ord pr review 204 --comment",
                    page.locator("#pr-cli-output-pre").text_content() or "",
                )

                # Exercise CI checks (checks + check --stack) and lifecycle actions
                page.locator("#pr-checks-btn").click()
                self.assertIn("ord pr checks 204", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-check-stack-btn").click()
                self.assertIn("ord pr check --stack", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-sync-btn").click()
                self.assertIn("ord pr sync --dry-run", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-checkout-btn").click()
                self.assertIn("ord pr checkout 204", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-edit-btn").click()
                page.locator("#pr-edit-title-input").fill("Zero-copy proof stream parser v2")
                page.locator("#pr-edit-save-btn").click()
                self.assertIn("Zero-copy proof stream parser v2", page.locator("#pr-detail-title").text_content() or "")
                self.assertIn("ord pr edit 204", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-close-reopen-btn").click()
                self.assertIn("ord pr close 204", page.locator("#pr-cli-output-pre").text_content() or "")
                self.assertEqual((page.locator("#pr-close-reopen-btn").text_content() or "").strip(), "Reopen")
                page.locator("#pr-close-reopen-btn").click()
                self.assertIn("ord pr reopen 204", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-ready-btn").click()
                self.assertIn("ord pr ready 204 --undo", page.locator("#pr-cli-output-pre").text_content() or "")
                self.assertEqual((page.locator("#pr-ready-btn").text_content() or "").strip(), "Mark Ready")
                page.locator("#pr-ready-btn").click()
                self.assertIn("ord pr ready 204 --dry-run", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-raw-diff-btn").click()
                self.assertIn("ord pr diff 204", page.locator("#pr-cli-output-pre").text_content() or "")
                page.locator("#pr-status-btn").click()
                self.assertIn("ord pr status", page.locator("#pr-cli-output-pre").text_content() or "")

                overflow_after = page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
                self.assertFalse(overflow_after, "PR workbench has horizontal overflow after interactions")

                browser.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])

    def test_pr_workbench_cli_output_keyboard_focus_and_scroll_playwright(self) -> None:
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
                for width, height in ((1280, 800), (320, 640)):
                    page = browser.new_page(viewport={"width": width, "height": height})
                    page.on(
                        "console",
                        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                    )
                    page.on("pageerror", lambda err: page_errors.append(str(err)))

                    page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
                    self.assertTrue(page.locator("#view-pr-workbench.is-active").is_visible())

                    pre = page.locator("#pr-cli-output-pre")
                    self.assertEqual(pre.get_attribute("tabindex"), "0")
                    self.assertEqual(pre.get_attribute("role"), "region")
                    aria_label = (pre.get_attribute("aria-label") or "").strip()
                    self.assertTrue(aria_label, "Expected non-empty aria-label on #pr-cli-output-pre")
                    parent_label = (
                        page.locator(".pr-output-strip").get_attribute("aria-label") or ""
                    ).strip()
                    self.assertNotEqual(
                        aria_label,
                        parent_label,
                        "CLI output log aria-label should be distinct from parent section label",
                    )
                    self.assertIn("wb-2d-scroll", (pre.get_attribute("class") or "").split())

                    # Run a command to ensure realistic CLI output, then Tab from Run Command into the log.
                    page.locator("#pr-run-cmd-btn").click()
                    page.locator("#pr-run-cmd-btn").focus()
                    page.keyboard.press("Tab")

                    focus_state = page.evaluate(
                        """() => {
                            const el = document.getElementById('pr-cli-output-pre');
                            const cs = getComputedStyle(el);
                            return {
                                activeId: document.activeElement ? document.activeElement.id : null,
                                focusVisible: el.matches(':focus-visible'),
                                outlineStyle: cs.outlineStyle,
                                outlineOffset: cs.outlineOffset,
                                scrollHeight: el.scrollHeight,
                                clientHeight: el.clientHeight,
                                scrollWidth: el.scrollWidth,
                                clientWidth: el.clientWidth,
                            };
                        }"""
                    )
                    self.assertEqual(
                        focus_state["activeId"],
                        "pr-cli-output-pre",
                        f"Expected Tab from #pr-run-cmd-btn to focus #pr-cli-output-pre at {width}x{height}",
                    )
                    self.assertTrue(
                        focus_state["focusVisible"],
                        f"Expected :focus-visible on #pr-cli-output-pre at {width}x{height}",
                    )
                    self.assertNotEqual(focus_state["outlineStyle"], "none")
                    self.assertEqual(focus_state["outlineOffset"], "-2px")

                    # Verify vertical keyboard scrolling via ArrowDown.
                    self.assertGreater(
                        focus_state["scrollHeight"],
                        focus_state["clientHeight"],
                        f"Expected vertical overflow on #pr-cli-output-pre at {width}x{height}",
                    )
                    page.keyboard.press("ArrowDown")
                    page.wait_for_function(
                        "document.getElementById('pr-cli-output-pre').scrollTop > 0",
                        timeout=2000,
                    )
                    scroll_top = page.evaluate(
                        "document.getElementById('pr-cli-output-pre').scrollTop"
                    )
                    self.assertGreater(
                        scroll_top,
                        0,
                        f"Expected ArrowDown to scroll #pr-cli-output-pre vertically at {width}x{height}",
                    )

                    # Verify horizontal keyboard scrolling via ArrowRight.
                    # On 320x640 default output overflows horizontally; on 1280x800 ensure a wide line if needed.
                    if focus_state["scrollWidth"] <= focus_state["clientWidth"]:
                        page.evaluate(
                            """() => {
                                const el = document.getElementById('pr-cli-output-pre');
                                el.textContent += '\\n' + 'proof_bundle_digest=' + 'a'.repeat(240);
                            }"""
                        )
                    self.assertGreater(
                        page.evaluate("document.getElementById('pr-cli-output-pre').scrollWidth"),
                        page.evaluate("document.getElementById('pr-cli-output-pre').clientWidth"),
                        f"Expected horizontal overflow on #pr-cli-output-pre at {width}x{height}",
                    )
                    page.keyboard.press("ArrowRight")
                    page.wait_for_function(
                        "document.getElementById('pr-cli-output-pre').scrollLeft > 0",
                        timeout=2000,
                    )
                    scroll_left = page.evaluate(
                        "document.getElementById('pr-cli-output-pre').scrollLeft"
                    )
                    self.assertGreater(
                        scroll_left,
                        0,
                        f"Expected ArrowRight to scroll #pr-cli-output-pre horizontally at {width}x{height}",
                    )

                    page.close()
                browser.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])

    def test_working_copy_inline_history_and_repo_doctor_drawer_playwright(self) -> None:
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

                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
                self.assertTrue(page.locator("#view-working-copy.is-active").is_visible())

                # 1. ord absorb --dry-run renders target revision badge and pqvcs/absorb/v1 JSON
                page.locator("#btn-absorb-dry-run").click()
                badge_text = page.locator(".hunk-absorb-target").first.text_content() or ""
                self.assertIn("-> #4090 .git Sync", badge_text)
                absorb_out = page.locator("#command-output-pre").text_content() or ""
                self.assertIn('"schema": "pqvcs/absorb/v1"', absorb_out)
                self.assertIn('"dry_run": true', absorb_out)
                self.assertEqual(page.locator("#cmd-status-code").text_content(), "exit 0")

                # 2. ord rebase updates SVG preview edge and command output strip
                page.locator("#btn-graph-rebase").click()
                self.assertTrue(page.locator("#rebase-preview-edge").count() == 1)
                rebase_out = page.locator("#command-output-pre").text_content() or ""
                self.assertIn("pqvcs/rebase/v1", rebase_out)
                self.assertIn("#4092", rebase_out)

                # 3. ord range-diff highlights predecessor edge and prints inter-diff summary
                page.locator("#btn-graph-range-diff").click()
                self.assertTrue(page.locator("#range-diff-edge").count() == 1)
                rd_out = page.locator("#command-output-pre").text_content() or ""
                self.assertIn("match_method: change_id", rd_out)
                self.assertIn("ord range-diff -r ord-change-4091 --stat", rd_out)

                # 4. Repo Doctor drawer: open, check strict, dry-run fix, apply fix, verify zero overflow
                page.locator("#toggle-doctor-btn").click()
                self.assertTrue(page.locator("#repo-doctor-drawer.is-open").is_visible())
                self.assertEqual(
                    page.locator("#toggle-doctor-btn").get_attribute("aria-expanded"), "true"
                )
                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
                self.assertFalse(overflow, "Working Copy with Repo Doctor drawer overflows at 1280x800")

                lock_row = page.locator('.doctor-check-row[data-check-id="stale-op-lock"]')
                self.assertEqual(lock_row.get_attribute("data-check-status"), "warn")

                page.locator("#doctor-strict-btn").click()
                self.assertEqual(page.locator("#doctor-exit-code").text_content(), "exit 1")

                page.locator("#doctor-fix-dry-run-btn").click()
                self.assertEqual(page.locator("#doctor-exit-code").text_content(), "exit 0")
                self.assertIn(
                    "Planned fix: remove stale .ord/op.lock",
                    page.locator("#doctor-preview-box").text_content() or "",
                )
                self.assertEqual(lock_row.get_attribute("data-check-status"), "warn")

                page.locator("#doctor-fix-yes-btn").click()
                self.assertEqual(lock_row.get_attribute("data-check-status"), "ok")
                self.assertIn(
                    '"healthy": true',
                    page.locator("#doctor-preview-box").text_content() or "",
                )

                page.locator("#doctor-strict-btn").click()
                self.assertEqual(page.locator("#doctor-exit-code").text_content(), "exit 0")

                # Escape closes drawer and restores aria-expanded=false
                page.keyboard.press("Escape")
                self.assertEqual(
                    page.locator("#toggle-doctor-btn").get_attribute("aria-expanded"), "false"
                )

                browser.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])

    def test_pr_workbench_repo_sync_dry_run_and_cli_replay_playwright(self) -> None:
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

                # 1. Hash-route startup with non-default repo initializes PR workbench without drift
                page.goto(
                    f"http://127.0.0.1:{port}/index.html#pr-workbench?repo=my-team/core-sdk@main",
                    wait_until="load",
                )
                self.assertTrue(page.locator("#view-pr-workbench.is-active").is_visible())
                self.assertEqual(page.evaluate("window.OrdAppBridge.getRepoId()"), "my-team/core-sdk@main")
                self.assertEqual(page.evaluate("window.OrdPrWorkbench.getRepository()"), "my-team/core-sdk@main")
                self.assertTrue(
                    page.evaluate(
                        "Boolean(window.ORD_PR_FIXTURES_BY_REPO && window.ORD_PR_FIXTURES_BY_REPO['my-team/core-sdk@main'])"
                    )
                )
                self.assertIn("PR #204", page.locator("#pr-detail-title").text_content() or "")

                # 2. Draft PR fallback proof path uses active repo fixture instead of app-repo default
                page.locator('.pr-list-item[data-pr-number="199"]').click()
                self.assertIn("pcc_3b7e2a19.ocp", page.locator("#pr-cli-preview").text_content() or "")
                self.assertNotIn("pcc_8f2a9c41.ocp", page.locator("#pr-cli-preview").text_content() or "")
                self.assertIn("pcc_3b7e2a19.ocp", page.locator("#pr-attach-proof-label").text_content() or "")

                page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
                page.locator('.pr-list-item[data-pr-number="1801"]').click()
                self.assertIn("pcc_5103f0a1.ocp", page.locator("#pr-cli-preview").text_content() or "")
                self.assertNotIn("pcc_8f2a9c41.ocp", page.locator("#pr-cli-preview").text_content() or "")

                # 3. Switch back to core-sdk, log PR + rehearse + clone + pull commands, verify dry-run merge stays unmerged
                page.locator("#repo-selector").select_option("my-team/core-sdk@main")
                page.locator("#pr-rehearse-btn").click()
                page.locator("#pr-merge-btn").click()
                self.assertIn('"action": "merge_dry_run"', page.locator("#pr-cli-output-pre").text_content() or "")
                self.assertNotIn(
                    "merged",
                    (page.locator('.pr-list-item[data-pr-number="204"]').text_content() or "").lower(),
                )

                page.locator('.nav-tab[data-view="git-bridge"]').click()
                page.locator("#preview-clone-btn").click()
                page.locator("#preview-pull-btn").click()

                # 4. Open CLI drawer and Replay logged pr, rehearse, clone, and pull entries
                page.locator("#toggle-cli-btn").click()
                self.assertTrue(page.locator("#cli-drawer.is-open").is_visible())

                for cmd_str, expected_out in [
                    ("ord pr merge 204 --dry-run", '"action": "merge_dry_run"'),
                    ("ord rehearse pr 204", '"read_only": true'),
                    (
                        "ord clone https://github.com/my-team/core-sdk.git",
                        "Planned colocated clone: https://github.com/my-team/core-sdk.git -> ./core-sdk",
                    ),
                    ("ord pull --dry-run", "Dry-run pull from origin/main (my-team/core-sdk)"),
                ]:
                    before_count = page.locator("#cli-log-entries .cli-entry").count()
                    replay_btn = page.locator(f'.cli-replay-btn[data-cli-cmd="{cmd_str}"]').first
                    self.assertTrue(replay_btn.is_visible(), f"Missing Replay button for {cmd_str}")
                    replay_btn.click()
                    self.assertEqual(
                        page.locator("#cli-log-entries .cli-entry").count(),
                        before_count + 1,
                        f"Replay did not append entry for {cmd_str}",
                    )
                    latest_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                    self.assertIn(expected_out, latest_out)
                    self.assertNotIn("Local prototype commands:", latest_out)

                # 5. Unknown PR number returns clean local error without throwing
                page.locator("#cli-command-input").fill("ord pr view 9999")
                page.locator("#cli-run-btn").click()
                err_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn("error: no PR #9999 found", err_out)

                # 6. Fallback help includes active repo proof path and all supported command families
                page.locator("#cli-command-input").fill("ord help")
                page.locator("#cli-run-btn").click()
                help_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn(".ord/proofs/pcc_2203c9e1.ocp", help_out)
                for token in [
                    "ord stash",
                    "ord shelve",
                    "ord sparse",
                    "ord bisect",
                    "ord workspace",
                    "ord pr",
                    "ord rehearse",
                    "ord clone https://github.com/my-team/core-sdk.git",
                    "ord pull --dry-run",
                ]:
                    self.assertIn(token, help_out)

                browser.close()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])


if __name__ == "__main__":
    unittest.main()
