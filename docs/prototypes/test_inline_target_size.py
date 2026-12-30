#!/usr/bin/env python3
"""Playwright WCAG 2.2 SC 2.5.8 target-size and SC 2.4.7 focus-ring tests for inline controls."""

from __future__ import annotations

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes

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
    "offline-proofs",
)
CONTROL_SELECTORS: tuple[str, ...] = (
    ".stepper-btn",
    ".policy-toggle-chip",
    ".scope-chip-btn",
    ".inline-chip-btn",
    ".inline-link-btn",
    ".inline-copy-btn",
    ".blame-rev-btn",
    ".json-field-btn",
    ".meta-value-btn",
    ".meta-link",
    ".meta-link.meta-link-secondary",
)
OFFLINE_PROOFS_REQUIRED_SELECTORS: tuple[tuple[str, int], ...] = (
    (".json-field-btn", 14),
    (".meta-value-btn", 3),
    (".meta-link", 3),
    (".meta-link.meta-link-secondary", 2),
)
MIN_TARGET_PX = 24.0


def run_verification() -> None:
    with serve_prototypes() as port:
        base_url = f"http://127.0.0.1:{port}/index.html"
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

                    if view == "offline-proofs":
                        for req_sel, min_count in OFFLINE_PROOFS_REQUIRED_SELECTORS:
                            matched = [item for item in measurements if item["sel"] == req_sel]
                            assert len(matched) >= min_count, (
                                f"[{width}x{height} #offline-proofs] expected >= {min_count} {req_sel} controls, "
                                f"found {len(matched)}"
                            )
                        overlap_issues = page.evaluate(
                            """() => {
                                const issues = [];
                                const checkPairwise = (els, groupName) => {
                                    const rects = Array.from(els)
                                        .map(el => ({
                                            id: el.id || (el.textContent || '').trim().slice(0, 24),
                                            r: el.getBoundingClientRect(),
                                        }))
                                        .filter(item => item.r.width > 0 && item.r.height > 0);
                                    for (let i = 0; i < rects.length; i += 1) {
                                        for (let j = i + 1; j < rects.length; j += 1) {
                                            const a = rects[i].r;
                                            const b = rects[j].r;
                                            const xOverlap = Math.min(a.right, b.right) - Math.max(a.left, b.left);
                                            const yOverlap = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
                                            if (xOverlap > 0.5 && yOverlap > 0.5) {
                                                issues.push(
                                                    `${groupName}: '${rects[i].id}' overlaps '${rects[j].id}' `
                                                    + `(${xOverlap.toFixed(1)}x${yOverlap.toFixed(1)}px)`
                                                );
                                            }
                                        }
                                    }
                                };
                                checkPairwise(
                                    document.querySelectorAll('#proof-json-viewer .json-field-btn'),
                                    'json-field-btn'
                                );
                                checkPairwise(
                                    document.querySelectorAll('#proof-detail-meta .meta-value-btn, #proof-detail-meta .meta-link'),
                                    'proof-detail-meta'
                                );
                                return issues;
                            }"""
                        )
                        assert not overlap_issues, (
                            f"[{width}x{height} #offline-proofs] overlapping hit boxes: {overlap_issues}"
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

    print("PASS: Inline stepper, chip, and button 24px target sizes, focus rings, and 320px reflow verified.")


if __name__ == "__main__":
    run_verification()
