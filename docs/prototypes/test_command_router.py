#!/usr/bin/env python3
"""Playwright verification for shared OrdCommandRouter Working Copy behavior."""

from __future__ import annotations

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.home_workbench_live_regions import wait_for_live_text
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes
    from home_workbench_live_regions import wait_for_live_text


def run_verification() -> None:
    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page_errors: list[str] = []
            console_errors: list[str] = []
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="networkidle")
            page.locator(".dag-node[data-id='#4091']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"

            # Unmatched undo target leaves #4091 untouched and exits 1 with assertive alert
            page.locator("#command-palette-input").fill("ord undo --run nonexistent")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "nonexistent" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            wait_for_live_text(page, "#ord-live-alert", "nonexistent")

            # Missing flag value on ord undo --run exits 1 without mutating #4091
            page.locator("#command-palette-input").fill("ord undo --run")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "missing value" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            wait_for_live_text(page, "#ord-live-alert", "missing value")

            # Explicit ord undo --run 8f2a while #4092 is selected prompts for confirmation, and --yes resolves to #4091 (not #4092)
            page.locator(".dag-node[data-id='#4092']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            page.locator("#command-palette-input").fill("ord undo --run 8f2a")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "--yes" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            page.locator("#command-palette-input").fill("ord undo --run 8f2a --yes")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "Reverted Agent Run #8f2a (#4091)" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")

            # Empty submission returns consistent usage hint with exit 1
            page.locator("#command-palette-input").fill("")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "Usage: ord <" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "Usage: ord <")

            # Explicit help exits 0 with supported commands
            page.locator("#command-palette-input").fill("help")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            help_out = page.locator("#command-output-pre").text_content() or ""
            assert "Supported ord commands:" in help_out and "ord diff" in help_out

            assert not page_errors, f"Page errors: {page_errors}"
            assert not console_errors, f"Console errors: {console_errors}"
            browser.close()


if __name__ == "__main__":
    run_verification()
    print("PASS: shared command router Working Copy verification passed.")
