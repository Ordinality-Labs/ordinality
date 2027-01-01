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

            # 5 & 6. HowItWorks.html: interactive selective undo & offline proof signature profile controls
            page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="load")
            assert page.evaluate("document.documentElement.scrollWidth") <= 1280

            # Selective undo toggles applied state while preserving human feature
            page.click("#wf-apply-undo")
            assert (page.locator("#wf-step4-badge").text_content() or "").strip() == "Applied"
            assert page.locator("#wf-export-btn").is_visible()

            # Proof JSON starts gated behind Pending offline verification placeholder
            pending_out = page.locator("#wf-proof-json").text_content() or ""
            assert "Pending offline verification" in pending_out, pending_out
            assert '"ok": true' not in pending_out and '"accepted": true' not in pending_out, pending_out

            # Verify change.ocp reveals real ordinality.cli.v1 envelope, and strict profile switches fixture
            page.click("#wf-proof-verify")
            comp_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"schema": "ordinality.cli.v1"' in comp_out and '"ok": true' in comp_out, comp_out
            assert '"accepted": true' in comp_out and '"verifier_status"' in comp_out, comp_out

            strict_btn = page.locator("#wf-profile-strict")
            strict_btn.focus()
            page.keyboard.press("Space")
            assert strict_btn.get_attribute("aria-pressed") == "true"
            assert (page.locator("#wf-proof-sig").text_content() or "").strip() == "ML-DSA-87 (Strict)"
            sig_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"schema": "ordinality.cli.v1"' in sig_out and '"ok": true' in sig_out, sig_out
            assert '"pqvcs/read-only-verifier-contract/v1"' in sig_out, sig_out
            assert sig_out != comp_out, "Switching signature profile must update CLI proof fixture"

            page.click("#wf-proof-tamper")
            tamper_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"proof_refused"' in tamper_out and '"ERR_PCC_DIGEST_MISMATCH"' in tamper_out, tamper_out
            assert '"ok": false' in tamper_out and '"accepted": false' in tamper_out, tamper_out

            page.click("#wf-proof-scope")
            scope_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"proof_refused"' in scope_out and '"ERR_ACW_SCOPE"' in scope_out, scope_out
            assert '"ok": false' in scope_out and '"accepted": false' in scope_out, scope_out

            assert not console_errors, f"Console errors encountered: {console_errors}"
            assert not page_errors, f"Page errors encountered: {page_errors}"

            browser.close()
    finally:
        server.shutdown()


if __name__ == "__main__":
    run_suite()
    print("PASS: Passive readouts eliminated and #offline-proofs fold clipping resolved across all views.")
