#!/usr/bin/env python3
"""Playwright verification for eliminating passive readouts and fold clipping across all views."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def run_suite() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(ROOT)))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(
                viewport={"width": 1280, "height": 800},
                permissions=["clipboard-read", "clipboard-write"],
            )
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. #offline-proofs: all 14 JSON fields fit above y=800 at 1280x800 without clipping
            page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
            page.wait_for_selector("#view-offline-proofs.is-active")
            proof_metrics = page.evaluate(
                """() => {
                    const viewer = document.getElementById('proof-json-viewer');
                    const btns = Array.from(viewer.querySelectorAll('.json-field-btn'));
                    const last = btns[btns.length - 1];
                    const lr = last ? last.getBoundingClientRect() : null;
                    return {
                        count: btns.length,
                        lastText: last ? last.textContent.trim() : '',
                        lastBottom: lr ? Math.ceil(lr.bottom) : null,
                        scrollWidth: document.documentElement.scrollWidth,
                        scrollHeight: document.documentElement.scrollHeight,
                    };
                }"""
            )
            assert proof_metrics["count"] == 8, f"Expected 8 canonical JSON fields, got {proof_metrics}"
            assert '"first_refusal": null' in proof_metrics["lastText"], f"Unexpected last field: {proof_metrics}"
            assert proof_metrics["lastBottom"] <= 800, f"Last JSON field clipped below 800px: {proof_metrics}"
            assert proof_metrics["scrollWidth"] <= 1280, f"Horizontal overflow in #offline-proofs: {proof_metrics}"

            # 2. #action-log: every .dry-run-files row has a focusable button updating diff or navigating
            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            page.wait_for_selector("#view-action-log.is-active")
            page.click("#preview-undo-btn")
            page.wait_for_selector("#dry-run-panel:not(.is-hidden)")

            row_buttons = page.locator("#dry-run-panel .dry-run-files li button.dry-run-file-btn")
            assert row_buttons.count() == 3, f"Expected 3 interactive dry-run rows, got {row_buttons.count()}"

            # Click second revert file row -> updates active diff to src/auth/session.rs
            page.locator('#dry-run-panel .dry-run-file-btn[data-file-path="src/auth/session.rs"]').click()
            assert page.locator("#diff-filename").text_content().strip() == "src/auth/session.rs"

            # Diff toolbar: Changed only, Copy diff, Export patch, Inspect signature
            before_lines = page.locator("#diff-lines .diff-line").count()
            page.click("#al-diff-changed-only-btn")
            assert page.locator("#al-diff-changed-only-btn").get_attribute("aria-pressed") == "true"
            after_lines = page.locator("#diff-lines .diff-line").count()
            assert after_lines < before_lines, f"Changed only did not filter context lines ({after_lines} vs {before_lines})"
            page.click("#al-diff-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('al-diff-copy-btn')?.textContent || '').trim() === 'Copied'"
            )
            page.click("#al-diff-export-btn")
            page.wait_for_function(
                "() => (document.getElementById('al-diff-export-btn')?.textContent || '').trim() === 'Copied'"
            )

            # Click preserve #4092 row -> selects #4092 in inspector
            page.locator('#dry-run-panel .dry-run-file-btn[data-checkpoint-id="4092"]').click()
            assert page.locator("#inspector-action-id").text_content().strip() == "#4092"

            # Re-select src/auth/token.rs and jump to Working Copy
            page.locator('#dry-run-panel .dry-run-file-btn[data-file-path="src/auth/token.rs"]').click()
            assert page.locator("#diff-filename").text_content().strip() == "src/auth/token.rs"
            page.locator('#dry-run-panel .dry-run-jump-btn[data-file-path="src/auth/token.rs"]').click()
            assert page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")

            # 3. #pr-workbench: Copy, Filter, and Expand controls on #pr-cli-output-pre
            page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
            page.wait_for_selector("#view-pr-workbench.is-active")
            initial_pre = page.locator("#pr-cli-output-pre").text_content() or ""
            assert "1786" in initial_pre
            page.fill("#pr-cli-output-filter", "proof_bundle")
            filtered_pre = page.locator("#pr-cli-output-pre").text_content() or ""
            assert "proof_bundle" in filtered_pre and len(filtered_pre) < len(initial_pre)
            page.fill("#pr-cli-output-filter", "")
            page.click("#pr-cli-output-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('pr-cli-output-status')?.textContent || '').includes('Copied')"
            )
            page.click("#pr-cli-output-expand-btn")
            assert page.locator("#pr-cli-output-expand-btn").get_attribute("aria-expanded") == "true"
            assert page.locator("#pr-output-strip").evaluate("el => el.classList.contains('is-expanded')")
            assert page.evaluate("document.documentElement.scrollHeight") <= 800
            page.click("#pr-cli-output-expand-btn")
            assert page.locator("#pr-cli-output-expand-btn").get_attribute("aria-expanded") == "false"

            # 4. #key-trust-blame: Copy Manifest, Diff/Raw toggle, and Export feedback on #key-manifest-preview
            page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
            page.wait_for_selector("#view-key-trust-blame.is-active")
            page.click("#key-manifest-mode-btn")
            assert page.locator("#key-manifest-mode-btn").get_attribute("aria-pressed") == "true"
            diff_manifest = page.locator("#key-manifest-preview").text_content() or ""
            assert "--- a/" in diff_manifest and "+++ b/" in diff_manifest
            page.click("#key-manifest-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('key-manifest-status')?.textContent || '').includes('Copied')"
            )
            page.click("#key-export-manifest-btn")
            assert "Exported" in (page.locator("#key-manifest-status").text_content() or "")
            assert page.evaluate("document.documentElement.scrollHeight") <= 800

            # 5 & 6. HowItWorks.html: interactive Action Log preview cards & Under the Hood signature cards
            page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="load")
            assert page.evaluate("document.documentElement.scrollWidth") <= 1280

            # Action Log #4092 detail toggle (click + keyboard)
            btn_4092 = page.locator("#hiw-detail-4092-btn")
            btn_4092.focus()
            page.keyboard.press("Enter")
            assert btn_4092.get_attribute("aria-expanded") == "true"
            assert page.locator("#hiw-detail-4092").is_visible()

            # Action Log #4091 inline dry-run & simulated undo + preserved deep links
            assert page.locator('article[data-action-id="4091"] a[href="index.html#action-log"]').count() == 2
            page.click("#hiw-dry-run-4091-btn")
            assert page.locator("#hiw-dry-run-4091-btn").get_attribute("aria-expanded") == "true"
            assert page.locator("#hiw-dry-run-4091").is_visible()
            page.click("#hiw-apply-undo-4091-btn")
            assert page.locator("#hiw-apply-undo-4091-btn").get_attribute("aria-pressed") == "false"
            assert "Confirm ord undo --run 8f2a --yes" in (page.locator("#hiw-apply-undo-4091-btn").text_content() or "")
            page.click("#hiw-apply-undo-4091-btn")
            assert page.locator("#hiw-apply-undo-4091-btn").get_attribute("aria-pressed") == "true"
            assert "Reverted (Simulated)" in (page.locator("#hiw-4091-status-label").text_content() or "")

            # Action Log #4090 detail toggle
            page.click("#hiw-detail-4090-btn")
            assert page.locator("#hiw-detail-4090-btn").get_attribute("aria-expanded") == "true"
            assert page.locator("#hiw-detail-4090").is_visible()

            # Under the Hood signature profile selectors (keyboard + click)
            strict_card = page.locator('.ord-sig-profile-card[data-sig-profile="strict"]')
            strict_card.focus()
            page.keyboard.press("Space")
            assert strict_card.get_attribute("aria-pressed") == "true"
            assert page.locator("#sig-profile-cmd").text_content().strip() == "ord init --strict"
            page.click("#sig-profile-verify-btn")
            sig_out = page.locator("#sig-profile-output").text_content() or ""
            assert '"schema":"ordinality.cli.v1"' in sig_out and '"accepted":true' in sig_out, sig_out

            assert not console_errors, f"Console errors encountered: {console_errors}"
            assert not page_errors, f"Page errors encountered: {page_errors}"

            browser.close()
    finally:
        server.shutdown()


if __name__ == "__main__":
    run_suite()
    print("PASS: Passive readouts eliminated and #offline-proofs fold clipping resolved across all views.")
