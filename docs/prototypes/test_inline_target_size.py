#!/usr/bin/env python3
"""Playwright WCAG 2.2 SC 2.5.8 target-size and SC 2.4.7 focus-ring tests for inline controls."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
VIEWPORTS: tuple[tuple[int, int], ...] = (
    (1280, 800),
    (375, 812),
    (320, 640),
)
VIEWS: tuple[str, ...] = (
    "rehearsal-matrix",
    "agent-guardrails",
    "hosted-policy-gates",
    "key-trust-blame",
)
CONTROL_SELECTORS: tuple[str, ...] = (
    ".stepper-btn",
    ".policy-toggle-chip",
    ".scope-chip-btn",
    ".inline-chip-btn",
    ".inline-link-btn",
    ".inline-copy-btn",
    ".blame-rev-btn",
)
MIN_TARGET_PX = 24.0


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def run_verification() -> None:
    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/index.html"

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for width, height in VIEWPORTS:
                context = browser.new_context(viewport={"width": width, "height": height})
                page = context.new_page()
                page.goto(base_url, wait_until="networkidle")

                total_steppers = 0
                for view in VIEWS:
                    page.evaluate(f"window.location.hash = '#{view}'")
                    page.wait_for_timeout(120)

                    overflow = page.evaluate(
                        """() => ({
                            scrollWidth: document.documentElement.scrollWidth,
                            innerWidth: window.innerWidth,
                        })"""
                    )
                    assert overflow["scrollWidth"] <= overflow["innerWidth"], (
                        f"[{width}x{height} #{view}] horizontal overflow: "
                        f"scrollWidth={overflow['scrollWidth']} > innerWidth={overflow['innerWidth']}"
                    )

                    section_sel = f"#view-{view}"
                    measurements = page.evaluate(
                        """({sectionSel, selectors}) => {
                            const root = document.querySelector(sectionSel) || document;
                            const out = [];
                            for (const sel of selectors) {
                                for (const el of root.querySelectorAll(sel)) {
                                    const rect = el.getBoundingClientRect();
                                    if (rect.width === 0 && rect.height === 0) continue;
                                    out.push({
                                        sel,
                                        label: el.getAttribute('aria-label') || (el.textContent || '').trim().slice(0, 32),
                                        width: Math.round(rect.width * 100) / 100,
                                        height: Math.round(rect.height * 100) / 100,
                                    });
                                }
                            }
                            return out;
                        }""",
                        {"sectionSel": section_sel, "selectors": list(CONTROL_SELECTORS)},
                    )
                    assert measurements, f"[{width}x{height} #{view}] expected visible inline controls"

                    steppers = [item for item in measurements if item["sel"] == ".stepper-btn"]
                    total_steppers += len(steppers)

                    for item in measurements:
                        assert item["width"] >= MIN_TARGET_PX and item["height"] >= MIN_TARGET_PX, (
                            f"[{width}x{height} #{view}] {item['sel']} ({item['label']!r}) "
                            f"measured {item['width']}x{item['height']}px (< {MIN_TARGET_PX:g}px)"
                        )

                    if steppers:
                        stepper_btn = page.locator(f"{section_sel} .stepper-btn:not(:disabled)").first
                        assert stepper_btn.count() == 1
                        stepper_btn.focus()
                        page.keyboard.press("Tab")
                        page.keyboard.press("Shift+Tab")
                        focus_info = stepper_btn.evaluate(
                            """el => {
                                const cs = getComputedStyle(el);
                                const containerCs = getComputedStyle(el.closest('.inline-stepper'));
                                return {
                                    focusVisible: el.matches(':focus-visible'),
                                    outlineWidth: cs.outlineWidth,
                                    outlineStyle: cs.outlineStyle,
                                    outlineOffset: cs.outlineOffset,
                                    containerOverflow: containerCs.overflow,
                                };
                            }"""
                        )
                        assert focus_info["focusVisible"], (
                            f"[{width}x{height} #{view}] .stepper-btn did not match :focus-visible"
                        )
                        assert (
                            focus_info["outlineWidth"] == "2px"
                            and focus_info["outlineStyle"] == "solid"
                            and focus_info["outlineOffset"] == "-2px"
                        ), f"[{width}x{height} #{view}] unexpected stepper focus ring: {focus_info}"
                        assert focus_info["containerOverflow"] != "hidden", (
                            f"[{width}x{height} #{view}] .inline-stepper must not clip focus rings with overflow: hidden"
                        )

                assert total_steppers == 8, (
                    f"[{width}x{height}] expected 8 .stepper-btn controls across views, found {total_steppers}"
                )
                context.close()
            browser.close()
    finally:
        server.shutdown()

    print("PASS: Inline stepper, chip, and button 24px target sizes, focus rings, and 320px reflow verified.")


if __name__ == "__main__":
    run_verification()
