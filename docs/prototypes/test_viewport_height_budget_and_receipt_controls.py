#!/usr/bin/env python3
"""Playwright 1280x800 viewport height budget, narrow-screen reflow, and interactive receipt controls audit."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

ALL_VIEWS = (
    "working-copy",
    "conflict-resolver",
    "git-bridge",
    "offline-proofs",
    "action-log",
    "rehearsal-matrix",
    "agent-guardrails",
    "op-diff-evolog",
    "key-trust-blame",
    "hosted-policy-gates",
    "pr-workbench",
)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def run_suite() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(ROOT)))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()

            # 1. All 11 views must fit within 1280x800 with zero vertical or horizontal overflow.
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            for view in ALL_VIEWS:
                page.goto(f"http://127.0.0.1:{port}/index.html#{view}", wait_until="load")
                metrics = page.evaluate(
                    """() => {
                        const footer = document.querySelector('footer.shell-footer-disclosure');
                        const footerRect = footer ? footer.getBoundingClientRect() : null;
                        return {
                            scrollHeight: document.documentElement.scrollHeight,
                            scrollWidth: document.documentElement.scrollWidth,
                            clientHeight: document.documentElement.clientHeight,
                            clientWidth: document.documentElement.clientWidth,
                            footerBottom: footerRect ? Math.ceil(footerRect.bottom) : null,
                            footerVisible: Boolean(footerRect && footerRect.height > 0 && footerRect.bottom <= 800),
                        };
                    }"""
                )
                assert metrics["scrollHeight"] <= 800, f"#{view} vertical overflow at 1280x800: {metrics}"
                assert metrics["scrollWidth"] <= 1280, f"#{view} horizontal overflow at 1280x800: {metrics}"
                assert metrics["footerVisible"], f"#{view} footer not fully visible <= 800px: {metrics}"

            # 2. In #conflict-resolver at 1280x800, #mark-resolved-save-btn and footer stay visible above 800px.
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            save_geom = page.evaluate(
                """() => {
                    const btn = document.getElementById('mark-resolved-save-btn');
                    const footer = document.querySelector('footer.shell-footer-disclosure');
                    const br = btn.getBoundingClientRect();
                    const fr = footer.getBoundingClientRect();
                    return {
                        btnTop: Math.floor(br.top),
                        btnBottom: Math.ceil(br.bottom),
                        footerTop: Math.floor(fr.top),
                        footerBottom: Math.ceil(fr.bottom),
                    };
                }"""
            )
            assert save_geom["btnBottom"] <= 800, f"#mark-resolved-save-btn below 800px: {save_geom}"
            assert save_geom["btnBottom"] <= save_geom["footerTop"] + 1, (
                f"#mark-resolved-save-btn overlaps footer: {save_geom}"
            )
            assert save_geom["footerBottom"] <= 800, f"footer below 800px: {save_geom}"

            # 3. All four interactive receipt controls in #resolver-proof-rail work and update accessible state.
            # Row 1: Copy PCC Bundle ID (must update status synchronously without clipboard promise race)
            assert page.locator("#resolver-proof-id").text_content().strip() == "pcc_8f2a9c41"
            status_after_copy = page.evaluate(
                """() => {
                    document.getElementById('resolver-copy-bundle-btn').click();
                    return document.getElementById('resolver-proof-verify-status').textContent || '';
                }"""
            )
            assert "pcc_8f2a9c41" in status_after_copy, f"Expected bundle ID in status, got: {status_after_copy}"

            # Row 2: Expandable ML-DSA-87 + ECDSA P-384 signature check
            sig_btn = page.locator("#resolver-proof-sig-btn")
            sig_detail = page.locator("#resolver-proof-sig-detail")
            assert page.locator("#resolver-proof-sig").text_content().strip() == "PASS"
            assert sig_btn.get_attribute("aria-expanded") == "false"
            assert sig_detail.is_hidden()
            sig_btn.click()
            assert sig_btn.get_attribute("aria-expanded") == "true"
            assert sig_detail.is_visible()
            assert "agent-runner-04" in (sig_detail.text_content() or "")
            sig_btn.click()
            assert sig_btn.get_attribute("aria-expanded") == "false"
            assert sig_detail.is_hidden()

            # Row 3: Expandable SHA-384 tree hash match with offline check
            hash_btn = page.locator("#resolver-proof-hash-btn")
            hash_detail = page.locator("#resolver-proof-hash-detail")
            assert page.locator("#resolver-proof-hash").text_content().strip() == "PASS"
            assert hash_btn.get_attribute("aria-expanded") == "false"
            assert hash_detail.is_hidden()
            hash_btn.click()
            assert hash_btn.get_attribute("aria-expanded") == "true"
            assert hash_detail.is_visible()
            assert "sha384:" in (hash_detail.text_content() or "")
            status_after_hash = page.locator("#resolver-proof-verify-status").text_content() or ""
            assert "SHA-384" in status_after_hash, f"Expected SHA-384 status, got: {status_after_hash}"

            # Verify outer document still has zero vertical overflow with expanded receipt detail
            doc_h_expanded = page.evaluate("document.documentElement.scrollHeight")
            assert doc_h_expanded <= 800, f"Expanded receipt overflowed 1280x800: {doc_h_expanded}"

            # Row 4: Warrant scope navigation to #agent-guardrails scoped to src/auth/*
            assert page.locator("#resolver-proof-scope").text_content().strip() == "src/auth/*"
            page.locator("#resolver-proof-scope-btn").click()
            assert page.locator("#view-agent-guardrails").evaluate("el => el.classList.contains('is-active')")
            pane_label = page.locator("#agent-pane-label").text_content() or ""
            assert "src/auth/*" in pane_label, f"Expected src/auth/* scope in #agent-pane-label, got: {pane_label}"

            page.close()

            # 4. Narrow-screen WCAG 2.2 SC 1.4.10 reflow at 960px and 640px has zero horizontal overflow.
            for width in (960, 640):
                narrow = browser.new_page(viewport={"width": width, "height": 800})
                for view in ("conflict-resolver", "offline-proofs", "action-log", "pr-workbench"):
                    narrow.goto(f"http://127.0.0.1:{port}/index.html#{view}", wait_until="load")
                    scroll_w = narrow.evaluate("document.documentElement.scrollWidth")
                    assert scroll_w <= width, f"#{view} horizontal overflow at {width}px: {scroll_w}"
                narrow.close()

            browser.close()
    finally:
        server.shutdown()


if __name__ == "__main__":
    run_suite()
    print("PASS: 1280x800 height budget, narrow-screen reflow, and interactive receipt controls verified.")
