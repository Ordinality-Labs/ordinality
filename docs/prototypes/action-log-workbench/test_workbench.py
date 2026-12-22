#!/usr/bin/env python3
"""Playwright 1280x800 verification for the three-column Action Log workbench."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def run_verification(screenshots_dir: Path | None) -> None:
    handler = partial(QuietHandler, directory=str(ROOT))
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
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")

            # Verify zero horizontal overflow at 1280x800
            overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
            assert not overflow, "Page has horizontal overflow at 1280x800"

            # Verify default three-column geometry
            widths = page.evaluate(
                """() => ({
                    left: document.querySelector('.left-rail').getBoundingClientRect().width,
                    center: document.querySelector('.center-stream').getBoundingClientRect().width,
                    right: document.querySelector('.right-inspector').getBoundingClientRect().width
                })"""
            )
            assert abs(widths["left"] - 240) <= 1, f"Expected 240px left rail, got {widths['left']}"
            assert abs(widths["center"] - 460) <= 1, f"Expected 460px center column, got {widths['center']}"
            assert widths["right"] >= 520, f"Expected >=520px right inspector, got {widths['right']}"

            # Initial state: 3 events visible, #4091 selected, dry-run panel hidden
            assert page.locator("#stream-count").text_content() == "3 events"
            assert page.locator("#inspector-action-id").text_content() == "#4091"
            assert page.locator("#diff-filename").text_content() == "src/auth/token.rs"
            assert not page.locator("#dry-run-panel").is_visible()

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "workbench-default.png"), full_page=False)

            # 1. Clicking agent:refactor-bot filters the stream and highlights active warrant scope
            agent_node = page.locator("button.tree-node[data-node='agent:refactor-bot']")
            agent_node.click()
            assert agent_node.get_attribute("aria-pressed") == "true"
            assert page.locator("#stream-count").text_content() == "1 event"
            assert page.locator(".action-card[data-id='4091']").is_visible()
            assert not page.locator(".action-card[data-id='4092']").is_visible()
            assert not page.locator(".action-card[data-id='4090']").is_visible()

            # Reset tree filter by clicking agent:refactor-bot again
            agent_node.click()
            assert page.locator("#stream-count").text_content() == "3 events"

            # 2. Clicking #4092 then #4091 updates the right-hand diff pane
            page.locator(".action-card[data-id='4092']").click()
            assert page.locator("#inspector-action-id").text_content() == "#4092"
            assert page.locator("#diff-filename").text_content() == "src/auth/cookie.rs"

            page.locator(".action-card[data-id='4091']").click()
            assert page.locator("#inspector-action-id").text_content() == "#4091"
            assert page.locator("#diff-filename").text_content() == "src/auth/token.rs"
            assert page.locator("#tab-btn-diffs").text_content() == "File Diffs (2)"

            # 3. Clicking Preview Undo Run #8f2a displays the dry-run file impact panel
            preview_btn = page.locator("#preview-undo-btn")
            preview_btn.click()
            assert preview_btn.get_attribute("aria-expanded") == "true"
            assert page.locator("#dry-run-panel").is_visible()
            assert "2 files restored, #4092 preserved" in (page.locator("#dry-run-panel").text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-dry-run.png"), full_page=False)

            # Confirm undo updates #4091 simulated state without mutating #4092
            card_4092_before = page.locator(".action-card[data-id='4092']").text_content()
            page.locator("#confirm-undo-btn").click()
            assert page.locator("#undo-feedback").is_visible()
            assert page.locator("#confirm-undo-btn").is_disabled()
            assert "Reverted" in (page.locator("#card-4091-badge").text_content() or "")
            assert page.locator(".action-card[data-id='4092']").text_content() == card_4092_before

            # 4. Offline Proof and Warrant Scope tabs
            page.locator("#tab-btn-proof").click()
            assert page.locator("#tab-proof").is_visible()
            proof_text = page.locator("#tab-proof").text_content() or ""
            assert "PCC Receipt Hash" in proof_text
            assert "Ed25519 Signature Status" in proof_text
            assert "Local-Only Verification Timestamp" in proof_text
            assert "ord proof verify" in proof_text

            page.locator("#reverify-proof-btn").click()
            assert page.locator("#proof-run-status").is_visible()

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-offline-proof.png"), full_page=False)

            page.locator("#tab-btn-warrant").click()
            assert page.locator("#tab-warrant").is_visible()
            assert "src/auth/*" in (page.locator("#warrant-paths").text_content() or "")

            # 5. Actor filter pills (Human / Agent / All)
            page.locator(".filter-pill[data-filter='agent']").click()
            assert page.locator("#stream-count").text_content() == "1 event"
            page.locator(".filter-pill[data-filter='human']").click()
            assert page.locator("#stream-count").text_content() == "2 events"
            page.locator(".filter-pill[data-filter='all']").click()
            assert page.locator("#stream-count").text_content() == "3 events"

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: all Playwright 1280x800 workbench assertions succeeded.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Action Log workbench in Playwright.")
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write 1280x800 verification PNG screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
