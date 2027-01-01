#!/usr/bin/env python3
"""Playwright E2E tests verifying workbench runtime CLI flags, hunk resolve, git sparse, and proof verify."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes

PROTOTYPE_DIR = Path(__file__).resolve().parent


class TestWorkbenchCliRuntime(unittest.TestCase):
    def test_workbench_runtime_rejects_log_actor_and_emits_hunk_git_sparse_and_proof_args(self) -> None:
        with serve_prototypes(PROTOTYPE_DIR) as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

                # 1. Working Copy proof verify verb button carries active bundle + trust anchors
                proof_btn = page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
                self.assertEqual(
                    proof_btn.get_attribute("data-ord-cmd"),
                    "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers",
                )
                page.locator("#repo-selector").select_option("my-team/core-sdk@main")
                self.assertEqual(
                    proof_btn.get_attribute("data-ord-cmd"),
                    "ord proof verify .ord/proofs/pcc_2203c9e1.ocp --trust-anchors .ord/signers",
                )
                page.locator("#repo-selector").select_option("my-team/app-repo@main")

                # 2. Sparse controls emit public `ord git sparse` commands
                page.locator("#sparse-edit-toggle").click()
                page.locator("#sparse-list-btn").click()
                page.locator("#toggle-cli-btn").click()
                cli_entries = page.locator("#cli-log-entries").text_content() or ""
                self.assertIn("ord git sparse list", cli_entries)

                # 3. CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
                page.locator("#cli-command-input").fill("ord log --actor agent")
                page.locator("#cli-run-btn").click()
                actor_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn("error: unknown flag `--actor`", actor_out)
                self.assertIn("--author", actor_out)

                page.locator("#cli-command-input").fill("ord log --node 4091")
                page.locator("#cli-run-btn").click()
                node_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn("error: unknown flag `--node`", node_out)

                page.locator("#cli-command-input").fill("ord log --author agent")
                page.locator("#cli-run-btn").click()
                author_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertNotIn("error: unknown flag", author_out)

                # 4. Conflict resolver emits `--hunk <N>` on `--take` and no `--hunk`/comment on `--mark-resolved`
                page.locator("#close-cli-btn").click()
                page.locator('button.nav-tab[data-view="conflict-resolver"]').click()
                page.locator('#hunk-actions button[data-choice="ours"]').click()
                page.locator('#hunk-actions button[data-choice="both"]').click()
                page.locator("#toggle-cli-btn").click()
                cmds = [
                    (page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").nth(i).text_content() or "").strip()
                    for i in range(page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").count())
                ]
                self.assertTrue(
                    any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds),
                    cmds,
                )
                self.assertTrue(
                    any(
                        "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c
                        for c in cmds
                    ),
                    cmds,
                )

                browser.close()

    def test_workbench_cli_drawer_json_supported_and_unsupported_envelopes(self) -> None:
        with serve_prototypes(PROTOTYPE_DIR) as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

                # 1. Verify runtime supportsJson matches Rust crates/pqvcs-cli/src/cli/metadata.rs
                support_results = page.evaluate(
                    """() => {
                        const env = window.OrdCliEnvelope;
                        const cmds = [
                            'status', 'file show', 'proof protect', 'key trust', 'hosted enroll', 'split',
                            'completions', 'agent', 'git lfs', 'git submodule', 'split -p', 'split --patch'
                        ];
                        return Object.fromEntries(cmds.map(c => [c, env.supportsJson(c)]));
                    }"""
                )
                for supported in ("status", "file show", "proof protect", "key trust", "hosted enroll", "split"):
                    self.assertTrue(support_results[supported], f"expected supportsJson({supported!r}) == True")
                for unsupported in ("completions", "agent", "git lfs", "git submodule", "split -p", "split --patch"):
                    self.assertFalse(support_results[unsupported], f"expected supportsJson({unsupported!r}) == False")

                # 2. Execute supported `ord status --json` in CLI drawer
                page.locator("#toggle-cli-btn").click()
                page.locator("#cli-command-input").fill("ord status --json")
                page.locator("#cli-run-btn").click()
                status_raw = (page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or "").strip()
                status_env = json.loads(status_raw)
                self.assertEqual(status_env.get("schema"), "ordinality.cli.v1")
                self.assertEqual(status_env.get("command"), "status")
                self.assertIs(status_env.get("ok"), True)
                self.assertIsInstance(status_env.get("data"), dict)
                for req_key in ("working_copy", "changes", "conflicts", "warnings", "git"):
                    self.assertIn(req_key, status_env["data"], status_env)

                # 3. Execute unsupported `ord split -p --json` in CLI drawer
                page.locator("#cli-command-input").fill("ord split -p --json")
                page.locator("#cli-run-btn").click()
                split_raw = (page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or "").strip()
                split_env = json.loads(split_raw)
                self.assertEqual(split_env.get("schema"), "ordinality.cli.v1")
                self.assertIs(split_env.get("ok"), False)
                self.assertIsInstance(split_env.get("error"), dict)
                self.assertEqual(split_env["error"].get("kind"), "json_unsupported")
                self.assertTrue(split_env["error"].get("message"))

                browser.close()


if __name__ == "__main__":
    unittest.main()
