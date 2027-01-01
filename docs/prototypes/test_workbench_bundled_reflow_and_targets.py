#!/usr/bin/env python3
"""Playwright WCAG 2.2 SC 1.4.10 reflow and SC 2.5.8 target-size gate for bundled /workbench/."""

from __future__ import annotations

from playwright.sync_api import Page, sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.test_workbench_lazy_boot_and_recovery import serve_built_worker
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes  # type: ignore[import-not-found,no-redef]
    from test_workbench_lazy_boot_and_recovery import serve_built_worker  # type: ignore[import-not-found,no-redef]

VIEWPORTS: tuple[tuple[int, int], ...] = (
    (1280, 800),
    (375, 812),
    (320, 640),
)
ALL_WORKBENCH_VIEWS: tuple[str, ...] = (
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
MIN_TARGET_PX = 24.0


def _assert_no_overflow(page: Page, label: str) -> None:
    metrics = page.evaluate(
        """() => ({
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
        })"""
    )
    assert metrics["scrollWidth"] <= metrics["innerWidth"], (
        f"{label}: horizontal overflow scrollWidth={metrics['scrollWidth']} "
        f"> innerWidth={metrics['innerWidth']}"
    )


def _assert_initial_working_copy_controls(page: Page, label: str) -> None:
    """Verify SSR working-copy controls meet >=24px before any lazy PR styles load."""
    checkboxes = page.evaluate(
        """() => Array.from(document.querySelectorAll('input.hunk-select-checkbox')).map((el) => {
            const rect = el.getBoundingClientRect();
            return {
                width: Math.round(rect.width * 100) / 100,
                height: Math.round(rect.height * 100) / 100,
                ariaLabel: el.getAttribute('aria-label') || '',
            };
        })"""
    )
    assert checkboxes, f"{label}: expected at least one initial input.hunk-select-checkbox"
    for idx, item in enumerate(checkboxes):
        assert item["width"] >= MIN_TARGET_PX and item["height"] >= MIN_TARGET_PX, (
            f"{label}: initial input.hunk-select-checkbox[{idx}] measured "
            f"{item['width']}x{item['height']}px (< {MIN_TARGET_PX:g}px)"
        )
        assert item["ariaLabel"], f"{label}: input.hunk-select-checkbox[{idx}] missing aria-label"

    first_cb = page.locator("input.hunk-select-checkbox").first
    first_cb.focus()
    page.keyboard.press("Tab")
    page.keyboard.press("Shift+Tab")
    cb_focus = first_cb.evaluate(
        """(el) => {
            const cs = getComputedStyle(el);
            return {
                focusVisible: el.matches(':focus-visible'),
                outlineStyle: cs.outlineStyle,
                outlineWidth: cs.outlineWidth,
            };
        }"""
    )
    assert cb_focus["focusVisible"] and cb_focus["outlineStyle"] != "none" and cb_focus["outlineWidth"] != "0px", (
        f"{label}: input.hunk-select-checkbox lost keyboard :focus-visible ring: {cb_focus}"
    )

    scrubber = page.locator('input[type="range"].timeline-scrubber').first
    assert scrubber.count() == 1, f"{label}: expected visible timeline-scrubber"
    scrubber_info = scrubber.evaluate(
        """(el) => {
            const rect = el.getBoundingClientRect();
            return {
                width: Math.round(rect.width * 100) / 100,
                height: Math.round(rect.height * 100) / 100,
                ariaLabel: el.getAttribute('aria-label') || '',
            };
        }"""
    )
    assert scrubber_info["height"] >= MIN_TARGET_PX, (
        f"{label}: timeline-scrubber height {scrubber_info['height']}px (< {MIN_TARGET_PX:g}px)"
    )
    assert scrubber_info["ariaLabel"], f"{label}: timeline-scrubber missing aria-label"

    scrubber.focus()
    page.keyboard.press("Tab")
    page.keyboard.press("Shift+Tab")
    scrubber_focus = scrubber.evaluate(
        """(el) => {
            const cs = getComputedStyle(el);
            return {
                focusVisible: el.matches(':focus-visible'),
                outlineStyle: cs.outlineStyle,
                outlineWidth: cs.outlineWidth,
            };
        }"""
    )
    assert (
        scrubber_focus["focusVisible"]
        and scrubber_focus["outlineStyle"] != "none"
        and scrubber_focus["outlineWidth"] != "0px"
    ), f"{label}: timeline-scrubber lost keyboard :focus-visible ring: {scrubber_focus}"


def _assert_view_targets(page: Page, view: str, width: int, height: int) -> None:
    label = f"[bundled {width}x{height} #{view}]"
    section_sel = f"#view-{view}"

    scrubbers = page.evaluate(
        """(sel) => {
            const root = document.querySelector(sel) || document;
            return Array.from(root.querySelectorAll('input[type="range"].timeline-scrubber'))
                .map((el) => el.getBoundingClientRect())
                .filter((r) => r.width > 0 && r.height > 0)
                .map((r) => ({
                    width: Math.round(r.width * 100) / 100,
                    height: Math.round(r.height * 100) / 100,
                }));
        }""",
        section_sel,
    )
    for idx, item in enumerate(scrubbers):
        assert item["height"] >= MIN_TARGET_PX, (
            f"{label}: timeline-scrubber[{idx}] height {item['height']}px (< {MIN_TARGET_PX:g}px)"
        )

    if view == "rehearsal-matrix":
        matrix_btns = page.evaluate(
            """(sel) => {
                const root = document.querySelector(sel) || document;
                return Array.from(root.querySelectorAll('button.matrix-cell-btn'))
                    .map((el) => ({
                        text: (el.textContent || '').trim().slice(0, 24),
                        rect: el.getBoundingClientRect(),
                    }))
                    .filter((item) => item.rect.width > 0 && item.rect.height > 0)
                    .map((item) => ({
                        text: item.text,
                        width: Math.round(item.rect.width * 100) / 100,
                        height: Math.round(item.rect.height * 100) / 100,
                    }));
            }""",
            section_sel,
        )
        assert matrix_btns, f"{label}: expected visible button.matrix-cell-btn controls"
        for item in matrix_btns:
            assert item["width"] >= MIN_TARGET_PX and item["height"] >= MIN_TARGET_PX, (
                f"{label}: button.matrix-cell-btn ({item['text']!r}) measured "
                f"{item['width']}x{item['height']}px (< {MIN_TARGET_PX:g}px)"
            )

    undersized = page.evaluate(
        """({sectionSel, minPx}) => {
            const root = document.querySelector(sectionSel);
            if (!root) return [];
            const candidates = Array.from(
                root.querySelectorAll(
                    'button, a[href], input:not([type="hidden"]), select, textarea, summary, [role="button"], [role="tab"]'
                )
            );
            const targets = [];
            for (const el of candidates) {
                const rect = el.getBoundingClientRect();
                if (rect.width === 0 || rect.height === 0) continue;
                const label = el.tagName === 'INPUT' ? el.closest('label') : null;
                const hitRect = label ? label.getBoundingClientRect() : rect;
                targets.push({
                    el,
                    tag: el.tagName,
                    cls: el.className || '',
                    text: (el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 32),
                    w: Math.round(hitRect.width * 100) / 100,
                    h: Math.round(hitRect.height * 100) / 100,
                    cx: hitRect.left + hitRect.width / 2,
                    cy: hitRect.top + hitRect.height / 2,
                });
            }
            const failures = [];
            for (let i = 0; i < targets.length; i += 1) {
                const item = targets[i];
                if (item.w >= minPx && item.h >= minPx) continue;
                // WCAG 2.2 SC 2.5.8 Spacing exception: a 24px diameter circle centered on the
                // undersized target does not intersect another target or its 24px circle.
                const hasSpacingException = targets.every((other, j) => {
                    if (i === j) return true;
                    const dx = item.cx - other.cx;
                    const dy = item.cy - other.cy;
                    return Math.hypot(dx, dy) >= minPx;
                });
                if (!hasSpacingException) {
                    failures.push({
                        tag: item.tag,
                        cls: item.cls,
                        text: item.text,
                        w: item.w,
                        h: item.h,
                    });
                }
            }
            return failures;
        }""",
        {"sectionSel": section_sel, "minPx": MIN_TARGET_PX},
    )
    assert not undersized, f"{label}: undersized interactive controls without SC 2.5.8 spacing exception: {undersized}"


def run_verification() -> None:
    with serve_built_worker() as worker_port, serve_prototypes() as proto_port:
        bundled_url = f"http://127.0.0.1:{worker_port}/workbench/"
        unbundled_url = f"http://127.0.0.1:{proto_port}/index.html"

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                for width, height in VIEWPORTS:
                    context = browser.new_context(viewport={"width": width, "height": height})
                    page = context.new_page()
                    page.goto(bundled_url, wait_until="networkidle")

                    _assert_initial_working_copy_controls(page, f"[bundled {width}x{height} initial]")

                    for view in ALL_WORKBENCH_VIEWS:
                        page.evaluate(f"window.location.hash = '#{view}'")
                        page.wait_for_timeout(180)
                        page.wait_for_load_state("networkidle")
                        _assert_no_overflow(page, f"[bundled {width}x{height} #{view}]")
                        _assert_view_targets(page, view, width, height)

                    context.close()

                # Verify unbundled docs/prototypes/index.html stays compliant at 320x640 and 1280x800.
                for width, height in ((1280, 800), (320, 640)):
                    context = browser.new_context(viewport={"width": width, "height": height})
                    page = context.new_page()
                    page.goto(unbundled_url, wait_until="networkidle")
                    for view in ALL_WORKBENCH_VIEWS:
                        page.evaluate(f"window.location.hash = '#{view}'")
                        page.wait_for_timeout(120)
                        _assert_no_overflow(page, f"[unbundled {width}x{height} #{view}]")
                    context.close()
            finally:
                browser.close()

    print(
        f"PASS: All {len(ALL_WORKBENCH_VIEWS)} bundled /workbench/ views and unbundled prototypes "
        "verified for 320px/375px/1280px reflow and >=24px WCAG 2.2 SC 2.5.8 target sizes."
    )


if __name__ == "__main__":
    run_verification()
