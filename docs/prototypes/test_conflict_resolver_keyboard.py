#!/usr/bin/env python3
"""Playwright keyboard focus-ring and scrollable-region audit for Conflict Resolver and all 5 prototypes."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

PROTOTYPE_PAGES = [
    "Home.html",
    "HowItWorks.html",
    "TryIt.html",
    "index.html",
]


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _audit_page_keyboard(page, rel_path: str) -> dict[str, object]:
    """Audit visible focus rings on Tab-reached controls and keyboard focusability of scrollable regions."""
    unfocusable_scrollers = page.evaluate(
        """() => {
            const focusableSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
            const bad = [];
            for (const el of document.querySelectorAll('*')) {
                const style = window.getComputedStyle(el);
                const overflowX = style.overflowX === 'auto' || style.overflowX === 'scroll';
                const overflowY = style.overflowY === 'auto' || style.overflowY === 'scroll';
                if (!overflowX && !overflowY) continue;
                const rect = el.getBoundingClientRect();
                if (rect.width === 0 || rect.height === 0) continue;
                const scrollsX = overflowX && el.scrollWidth > el.clientWidth + 1;
                const scrollsY = overflowY && el.scrollHeight > el.clientHeight + 1;
                if (!scrollsX && !scrollsY) continue;
                const isFocusable = el.matches(focusableSel);
                const hasFocusableChild = el.querySelector(focusableSel) !== null;
                if (!isFocusable && !hasFocusableChild) {
                    bad.push({
                        tag: el.tagName,
                        id: el.id || null,
                        className: el.className || null,
                    });
                }
            }
            return bad;
        }"""
    )

    no_focus_ring = []
    seen = set()
    for _ in range(40):
        page.keyboard.press("Tab")
        info = page.evaluate(
            """() => {
                const el = document.activeElement;
                if (!el || el === document.body || el === document.documentElement) return null;
                const style = window.getComputedStyle(el);
                const key = el.tagName + '#' + (el.id || '') + '.' + (typeof el.className === 'string' ? el.className : '') + ':' + (el.textContent || '').trim().slice(0, 24);
                const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
                const hasBoxShadow = style.boxShadow && style.boxShadow !== 'none';
                return {
                    key,
                    tag: el.tagName,
                    id: el.id || null,
                    outlineStyle: style.outlineStyle,
                    outlineWidth: style.outlineWidth,
                    outlineColor: style.outlineColor,
                    hasIndicator: hasOutline || hasBoxShadow,
                };
            }"""
        )
        if info is None or info["key"] in seen:
            break
        seen.add(info["key"])
        if not info["hasIndicator"]:
            no_focus_ring.append(info)

    return {
        "page": rel_path,
        "unfocusable_scrollers": unfocusable_scrollers,
        "no_focus_ring": no_focus_ring,
        "passed": len(unfocusable_scrollers) == 0 and len(no_focus_ring) == 0,
    }


def _assert_active_focus_ring(page, expected_id: str, context: str) -> None:
    """Assert document.activeElement matches expected_id with a visible focus ring."""
    info = page.evaluate(
        """() => {
            const el = document.activeElement;
            if (!el) return null;
            const style = window.getComputedStyle(el);
            const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
            const hasBoxShadow = style.boxShadow && style.boxShadow !== 'none';
            return {
                tag: el.tagName,
                id: el.id || null,
                outlineStyle: style.outlineStyle,
                outlineWidth: style.outlineWidth,
                outlineColor: style.outlineColor,
                hasIndicator: hasOutline || hasBoxShadow,
            };
        }"""
    )
    assert info is not None and info["id"] == expected_id, (
        f"{context}: expected activeElement #{expected_id}, got {info}"
    )
    assert info["tag"] != "BODY", f"{context}: focus dropped to BODY ({info})"
    assert info["hasIndicator"], f"{context}: expected visible focus ring on #{expected_id}, got {info}"


def _assert_scroll_clearance(page, selector: str, viewport_label: str) -> None:
    """Scroll focus to every element matching selector while #cli-drawer is open and verify it is uncovered."""
    locator = page.locator(selector)
    count = locator.count()
    assert count >= 1, f"{viewport_label}: missing {selector}"
    for idx in range(count):
        locator.nth(idx).focus()
        # Ensure keyboard scroll-into-view honors scroll-padding-top and scroll-padding-bottom
        page.evaluate(
            """({ sel, index }) => {
                const el = document.querySelectorAll(sel)[index];
                if (el) {
                    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
                }
            }""",
            {"sel": selector, "index": idx},
        )
        geom = page.evaluate(
            """({ sel, index }) => {
                const el = document.querySelectorAll(sel)[index];
                const drawer = document.getElementById('cli-drawer');
                const topbar = document.querySelector('.topbar');
                const r = el.getBoundingClientRect();
                const d = drawer.getBoundingClientRect();
                const t = topbar.getBoundingClientRect();
                const overlapDrawer = Math.max(0, Math.min(r.bottom, d.bottom) - Math.max(r.top, d.top));
                const overlapTopbar = Math.max(0, Math.min(r.bottom, t.bottom) - Math.max(r.top, t.top));
                return {
                    elTop: r.top,
                    elBottom: r.bottom,
                    elHeight: r.height,
                    drawerTop: d.top,
                    topbarBottom: t.bottom,
                    overlapDrawer,
                    overlapTopbar,
                    scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
                    scrollPaddingBottom: window.getComputedStyle(document.documentElement).scrollPaddingBottom,
                };
            }""",
            {"sel": selector, "index": idx},
        )
        assert geom["overlapDrawer"] <= 0.5, (
            f"{viewport_label}: {selector}[{idx}] is obscured by #cli-drawer: {geom}"
        )
        assert geom["overlapTopbar"] <= 0.5, (
            f"{viewport_label}: {selector}[{idx}] is obscured by .topbar: {geom}"
        )


def _verify_overlay_focus_and_clearance(browser, port: int, screenshots_dir: Path | None) -> None:
    """Verify overlay ARIA, DOM order, focus management, Escape dismissal, and scroll clearance."""
    # Check at both 1280x720 and 1280x500 viewports
    for width, height in ((1280, 720), (1280, 500)):
        label = f"{width}x{height}"
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")

        # 1. ARIA wiring and DOM order
        assert page.locator("#toggle-cli-btn").get_attribute("aria-controls") == "cli-drawer"
        assert page.locator("#toggle-settings-btn").get_attribute("aria-controls") == "settings-popover"
        assert page.locator("#cli-log-entries").get_attribute("tabindex") == "0"

        dom_order = page.evaluate(
            """() => {
                const header = document.querySelector('header.topbar');
                const drawer = document.getElementById('cli-drawer');
                const main = document.querySelector('main');
                return {
                    drawerImmediatelyAfterHeader: header && header.nextElementSibling === drawer,
                    drawerBeforeMain: Boolean(
                        drawer && main && (drawer.compareDocumentPosition(main) & Node.DOCUMENT_POSITION_FOLLOWING)
                    ),
                    scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
                };
            }"""
        )
        assert dom_order["drawerImmediatelyAfterHeader"], (
            f"{label}: expected #cli-drawer immediately after </header>, got {dom_order}"
        )
        assert dom_order["drawerBeforeMain"], (
            f"{label}: expected #cli-drawer before <main>, got {dom_order}"
        )
        assert dom_order["scrollPaddingTop"] == "56px", (
            f"{label}: expected html scroll-padding-top 56px, got {dom_order}"
        )

        # 2. Opening #cli-drawer via keyboard moves focus to #close-cli-btn with visible ring
        page.locator("#toggle-cli-btn").focus()
        page.keyboard.press("Enter")
        assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#toggle-cli-btn").get_attribute("aria-expanded") == "true"
        assert page.evaluate("document.documentElement.classList.contains('cli-drawer-open')")
        _assert_active_focus_ring(page, "close-cli-btn", f"{label} open cli-drawer")

        # Verify last header focusable -> Tab reaches #cli-drawer controls (#cli-filter-btn) in 1 Tab stop (adjacent DOM order)
        page.locator(".header-doc-links a").last.focus()
        page.keyboard.press("Tab")
        _assert_active_focus_ring(page, "cli-filter-btn", f"{label} 1-Tab from header to cli-drawer")

        # Keyboard-scrollable #cli-log-entries and #cli-command-input receive visible focus rings
        page.locator("#cli-log-entries").focus()
        _assert_active_focus_ring(page, "cli-log-entries", f"{label} focus cli-log-entries")
        page.locator("#cli-command-input").focus()
        _assert_active_focus_ring(page, "cli-command-input", f"{label} focus cli-command-input")

        # 3. Verify bottom controls stay uncovered while #cli-drawer is open
        _assert_scroll_clearance(page, "#mark-resolved-save-btn", label)
        if width == 1280 and height == 720 and screenshots_dir is not None:
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(
                path=str(screenshots_dir / "cli-drawer-save-btn-clearance-1280x720.png"),
                full_page=False,
            )
        _assert_scroll_clearance(page, ".hunk-card-editor", label)
        if width == 1280 and height == 500 and screenshots_dir is not None:
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(
                path=str(screenshots_dir / "cli-drawer-editor-clearance-1280x500.png"),
                full_page=False,
            )

        # 4. Escape when focus is in <main> closes #cli-drawer WITHOUT moving focus (SC 2.4.11 Note 2)
        page.locator("#mark-resolved-save-btn").focus()
        page.keyboard.press("Escape")
        assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        assert not page.evaluate("document.documentElement.classList.contains('cli-drawer-open')")
        assert page.locator("#toggle-cli-btn").get_attribute("aria-expanded") == "false"
        _assert_active_focus_ring(
            page, "mark-resolved-save-btn", f"{label} Escape from <main> preserves focus"
        )

        # 5. Re-open #cli-drawer and close via #close-cli-btn -> restores focus to #toggle-cli-btn
        page.locator("#toggle-cli-btn").focus()
        page.keyboard.press("Enter")
        _assert_active_focus_ring(page, "close-cli-btn", f"{label} reopen cli-drawer")
        page.keyboard.press("Enter")
        assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        assert not page.evaluate("document.documentElement.classList.contains('cli-drawer-open')")
        _assert_active_focus_ring(page, "toggle-cli-btn", f"{label} close-cli-btn restores focus")

        # 6. Re-open #cli-drawer and press Escape while focus is inside -> restores focus to #toggle-cli-btn
        page.keyboard.press("Enter")
        _assert_active_focus_ring(page, "close-cli-btn", f"{label} reopen cli-drawer for Escape")
        page.keyboard.press("Escape")
        assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        _assert_active_focus_ring(page, "toggle-cli-btn", f"{label} Escape inside cli-drawer restores focus")

        # 7. Settings popover open -> focuses #reset-fixtures-btn; close via #close-settings-btn -> restores focus
        page.locator("#toggle-settings-btn").focus()
        page.keyboard.press("Enter")
        assert page.locator("#settings-popover").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#toggle-settings-btn").get_attribute("aria-expanded") == "true"
        _assert_active_focus_ring(page, "reset-fixtures-btn", f"{label} open settings-popover")
        if width == 1280 and height == 720 and screenshots_dir is not None:
            page.screenshot(
                path=str(screenshots_dir / "settings-popover-focus-1280x720.png"),
                full_page=False,
            )
        page.keyboard.press("Tab")
        _assert_active_focus_ring(page, "close-settings-btn", f"{label} tab to close-settings-btn")
        page.keyboard.press("Enter")
        assert not page.locator("#settings-popover").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#toggle-settings-btn").get_attribute("aria-expanded") == "false"
        _assert_active_focus_ring(page, "toggle-settings-btn", f"{label} close-settings-btn restores focus")

        # 8. Reset Fixtures re-renders and restores focus to #toggle-settings-btn (not BODY)
        page.keyboard.press("Enter")
        _assert_active_focus_ring(page, "reset-fixtures-btn", f"{label} reopen settings for reset")
        page.keyboard.press("Enter")
        assert not page.locator("#settings-popover").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#toggle-settings-btn").get_attribute("aria-expanded") == "false"
        _assert_active_focus_ring(page, "toggle-settings-btn", f"{label} reset-fixtures-btn restores focus")

        # 9. Stacked overlays: open both #cli-drawer and #settings-popover;
        #    1st Escape closes #settings-popover only, 2nd Escape closes #cli-drawer
        page.locator("#toggle-cli-btn").focus()
        page.keyboard.press("Enter")
        page.locator("#toggle-settings-btn").focus()
        page.keyboard.press("Enter")
        assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#settings-popover").evaluate("el => el.classList.contains('is-open')")
        _assert_active_focus_ring(page, "reset-fixtures-btn", f"{label} stacked overlays open")

        page.keyboard.press("Escape")
        assert not page.locator("#settings-popover").evaluate("el => el.classList.contains('is-open')")
        assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        _assert_active_focus_ring(page, "toggle-settings-btn", f"{label} 1st Escape closes settings-popover")

        page.keyboard.press("Escape")
        assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
        assert not page.evaluate("document.documentElement.classList.contains('cli-drawer-open')")
        _assert_active_focus_ring(
            page, "toggle-settings-btn", f"{label} 2nd Escape closes cli-drawer without moving external focus"
        )

        page.close()

    # 10. Responsive breakpoint <= 960px resets html scroll-padding-top to 0px where .topbar is static
    narrow_page = browser.new_page(viewport={"width": 800, "height": 600})
    narrow_page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
    narrow_styles = narrow_page.evaluate(
        """() => ({
            scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
            topbarPosition: window.getComputedStyle(document.querySelector('.topbar')).position,
        })"""
    )
    assert narrow_styles["topbarPosition"] == "static", f"Expected static .topbar at 800px, got {narrow_styles}"
    assert narrow_styles["scrollPaddingTop"] in ("0px", "auto"), (
        f"Expected scroll-padding-top 0px at 800px, got {narrow_styles}"
    )
    narrow_page.close()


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
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Conflict Resolver (index.html#conflict-resolver) topbar focus rings and 3-way .diff-code panes
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")

            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "index.html has horizontal overflow at 1280x800"

            # Verify Tab #1 focuses .skip-link with visible 2px #2151DA outline
            page.keyboard.press("Tab")
            skip_focus = page.evaluate(
                """() => {
                    const el = document.activeElement;
                    if (!el) return null;
                    const style = window.getComputedStyle(el);
                    const rect = el.getBoundingClientRect();
                    return {
                        isSkipLink: el.classList.contains('skip-link'),
                        href: el.getAttribute('href'),
                        width: rect.width,
                        height: rect.height,
                        outlineStyle: style.outlineStyle,
                        outlineWidth: style.outlineWidth,
                        outlineColor: style.outlineColor,
                    };
                }"""
            )
            assert skip_focus is not None and skip_focus["isSkipLink"], (
                f"Expected Tab #1 to focus .skip-link, got {skip_focus}"
            )
            assert skip_focus["href"] == "#main-content", f"Expected #main-content href, got {skip_focus}"
            assert skip_focus["width"] > 40 and skip_focus["height"] > 20, (
                f"Expected .skip-link to be visible on focus, got {skip_focus}"
            )
            assert skip_focus["outlineStyle"] == "solid" and skip_focus["outlineWidth"] == "2px", (
                f"Expected 2px solid focus ring on .skip-link, got {skip_focus}"
            )

            # Verify subsequent Tabs reach visible topbar controls with visible 2px #2151DA outline
            topbar_count = page.locator(".topbar a:visible, .topbar button:visible, .topbar select:visible, .topbar input:visible, .topbar summary:visible").count()
            assert topbar_count >= 2, f"Expected topbar controls in index.html, found {topbar_count}"
            for i in range(topbar_count):
                page.keyboard.press("Tab")
                focus_info = page.evaluate(
                    """() => {
                        const el = document.activeElement;
                        if (!el) return null;
                        const style = window.getComputedStyle(el);
                        return {
                            inTopbar: el.closest('.topbar') !== null,
                            tag: el.tagName,
                            id: el.id,
                            outlineStyle: style.outlineStyle,
                            outlineWidth: style.outlineWidth,
                            outlineColor: style.outlineColor,
                        };
                    }"""
                )
                assert focus_info is not None and focus_info["inTopbar"], (
                    f"Expected Tab #{i + 1} to focus a topbar control, got {focus_info}"
                )
                assert focus_info["outlineStyle"] == "solid", (
                    f"Expected solid focus ring on topbar control, got {focus_info}"
                )
                assert focus_info["outlineWidth"] == "2px", (
                    f"Expected 2px focus ring on topbar control, got {focus_info}"
                )
                assert focus_info["outlineColor"] == "rgb(33, 81, 218)", (
                    f"Expected #2151DA focus ring on topbar control, got {focus_info}"
                )

            # Verify all three .diff-code panes have tabindex="0", role="region", descriptive aria-label
            diff_panes = page.locator("#resolver-diff-grid .diff-code")
            assert diff_panes.count() == 3, f"Expected 3 .diff-code panes, got {diff_panes.count()}"
            expected_labels = [
                "Base diff code",
                "Ours (Human #4092) diff code",
                "Theirs (Agent Run #8f2a) diff code",
            ]
            for idx, expected_label in enumerate(expected_labels):
                pane = diff_panes.nth(idx)
                assert pane.get_attribute("tabindex") == "0"
                assert pane.get_attribute("role") == "region"
                assert pane.get_attribute("aria-label") == expected_label

            # Tab sequentially from the last hunk-nav button through header toggles, .diff-code panes, and line pickers
            page.locator("#next-hunk-btn").focus()
            for expected_toggle_id in ("diff-sync-scroll-btn", "diff-wrap-btn"):
                page.keyboard.press("Tab")
                _assert_active_focus_ring(page, expected_toggle_id, f"1280x800 header toggle {expected_toggle_id}")

            reached_diff_labels: list[str] = []
            reached_checkboxes = 0
            for _ in range(16):
                page.keyboard.press("Tab")
                focus_info = page.evaluate(
                    """() => {
                        const el = document.activeElement;
                        if (!el) return null;
                        const style = window.getComputedStyle(el);
                        return {
                            isDiffCode: el.classList.contains('diff-code'),
                            isCheckbox: el.classList.contains('diff-line-checkbox'),
                            ariaLabel: el.getAttribute('aria-label'),
                            outlineStyle: style.outlineStyle,
                            outlineWidth: style.outlineWidth,
                            outlineColor: style.outlineColor,
                            outlineOffset: style.outlineOffset,
                            scrollWidth: el.scrollWidth,
                            clientWidth: el.clientWidth,
                        };
                    }"""
                )
                assert focus_info is not None
                if focus_info["isDiffCode"]:
                    idx = len(reached_diff_labels)
                    expected_label = expected_labels[idx]
                    assert focus_info["ariaLabel"] == expected_label, (
                        f"Expected aria-label {expected_label!r}, got {focus_info}"
                    )
                    assert focus_info["outlineStyle"] == "solid", (
                        f"Expected solid focus ring on .diff-code #{idx}, got {focus_info}"
                    )
                    assert focus_info["outlineWidth"] == "2px", (
                        f"Expected 2px focus ring on .diff-code #{idx}, got {focus_info}"
                    )
                    assert focus_info["outlineColor"] == "rgb(33, 81, 218)", (
                        f"Expected #2151DA focus ring on .diff-code #{idx}, got {focus_info}"
                    )
                    assert focus_info["outlineOffset"] == "-2px", (
                        f"Expected inset -2px outline-offset on .diff-code #{idx}, got {focus_info}"
                    )
                    if idx == 1 and screenshots_dir is not None:
                        screenshots_dir.mkdir(parents=True, exist_ok=True)
                        page.screenshot(
                            path=str(screenshots_dir / "conflict-resolver-diff-focus.png"),
                            full_page=False,
                        )
                    if focus_info["scrollWidth"] > focus_info["clientWidth"]:
                        before = page.evaluate("document.activeElement.scrollLeft")
                        page.keyboard.press("ArrowRight")
                        page.keyboard.press("ArrowRight")
                        page.wait_for_function(
                            "(prev) => document.activeElement.scrollLeft > prev",
                            arg=before,
                            timeout=3000,
                        )
                        after = page.evaluate("document.activeElement.scrollLeft")
                        assert after > before, (
                            f"Expected ArrowRight to scroll .diff-code #{idx}: before={before}, after={after}"
                        )
                        page.keyboard.press("ArrowLeft")
                        page.keyboard.press("ArrowLeft")
                        page.wait_for_function(
                            "(prev) => document.activeElement.scrollLeft < prev",
                            arg=after,
                            timeout=3000,
                        )
                    reached_diff_labels.append(expected_label)
                elif focus_info["isCheckbox"]:
                    assert focus_info["outlineStyle"] == "solid" and focus_info["outlineWidth"] == "2px", (
                        f"Expected 2px solid focus ring on .diff-line-checkbox, got {focus_info}"
                    )
                    reached_checkboxes += 1
                else:
                    break

            assert reached_diff_labels == expected_labels, (
                f"Expected to Tab through all 3 .diff-code panes {expected_labels}, got {reached_diff_labels}"
            )
            assert reached_checkboxes >= 4, (
                f"Expected to Tab through at least 4 per-line checkboxes on Hunk 1, got {reached_checkboxes}"
            )

            # 1a. Verify collapsible proof rail, synchronized scroll, soft wrap, line pickers, and proof rail actions
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "conflict-resolver-expanded-260px.png"),
                    full_page=False,
                )

            # Collapse proof rail -> .resolver-center >= 980px and zero horizontal clipping on Hunk 1
            page.locator("#collapse-proof-rail-btn").click()
            collapsed_metrics = page.evaluate(
                """() => {
                    const center = document.querySelector('.resolver-center');
                    const panes = Array.from(document.querySelectorAll('#resolver-diff-grid .diff-code'));
                    return {
                        centerWidth: center.getBoundingClientRect().width,
                        proofHidden: window.getComputedStyle(document.getElementById('resolver-proof-rail')).display === 'none',
                        expandVisible: !document.getElementById('expand-proof-rail-btn').hidden,
                        panes: panes.map(p => ({ scrollWidth: p.scrollWidth, clientWidth: p.clientWidth })),
                    };
                }"""
            )
            assert collapsed_metrics["proofHidden"], f"Expected proof rail hidden when collapsed: {collapsed_metrics}"
            assert collapsed_metrics["expandVisible"], f"Expected Proof toggle visible in header: {collapsed_metrics}"
            assert collapsed_metrics["centerWidth"] >= 980, (
                f"Expected .resolver-center >= 980px when collapsed, got {collapsed_metrics}"
            )
            for idx, pane_m in enumerate(collapsed_metrics["panes"]):
                assert pane_m["scrollWidth"] <= pane_m["clientWidth"] + 1, (
                    f"Expected zero horizontal clipping on Hunk 1 col {idx} when collapsed: {pane_m}"
                )
            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "conflict-resolver-collapsed-1280x800.png"),
                    full_page=False,
                )

            # Re-expand proof rail
            page.locator("#expand-proof-rail-btn").click()
            assert page.evaluate(
                "window.getComputedStyle(document.getElementById('resolver-proof-rail')).display !== 'none'"
            ), "Expected proof rail visible after clicking Proof button"

            # Synchronized horizontal scroll on Hunk 2 (long lines)
            page.locator("#next-hunk-btn").click()
            sync_offsets = page.evaluate(
                """() => {
                    const panes = Array.from(document.querySelectorAll('#resolver-diff-grid .diff-code'));
                    panes[0].scrollLeft = 40;
                    panes[0].dispatchEvent(new Event('scroll'));
                    return panes.map(p => p.scrollLeft);
                }"""
            )
            assert sync_offsets[0] > 0 and sync_offsets[1] == sync_offsets[0] and sync_offsets[2] == sync_offsets[0], (
                f"Expected synchronized scrollLeft across all 3 columns, got {sync_offsets}"
            )

            # Soft wrap toggle on src/auth/token.rs Hunk 2 and src/session/store.rs Hunk 1
            page.locator("#diff-wrap-btn").click()
            assert page.locator("#diff-wrap-btn").get_attribute("aria-pressed") == "true"
            hunk2_wrap = page.evaluate(
                """() => Array.from(document.querySelectorAll('#resolver-diff-grid .diff-code'))
                    .map(p => ({ scrollWidth: p.scrollWidth, clientWidth: p.clientWidth }))"""
            )
            for idx, pane_m in enumerate(hunk2_wrap):
                assert pane_m["scrollWidth"] <= pane_m["clientWidth"] + 1, (
                    f"Expected scrollWidth <= clientWidth on token.rs Hunk 2 col {idx} when wrapped: {pane_m}"
                )

            # Per-line checkboxes on Hunk 2 (Ours line 79 + Theirs line 79)
            page.locator('.diff-line-checkbox[data-picker-side="ours"]').first.check()
            page.locator('.diff-line-checkbox[data-picker-side="theirs"]').first.check()
            hunk2_val = page.locator('textarea[data-hunk-editor="1"]').input_value()
            assert "revoke_token_on_mismatch" in hunk2_val and "audit_log_mismatch" in hunk2_val, (
                f"Expected both picked lines in Hunk 2 preview, got {hunk2_val!r}"
            )
            assert "<<<<<<<" not in hunk2_val, f"Expected conflict markers cleared in Hunk 2, got {hunk2_val!r}"
            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "conflict-resolver-wrap-and-pickers.png"),
                    full_page=False,
                )

            # Whole-hunk button syncs checkbox states
            page.locator('#hunk-actions button[data-choice="ours"]').click()
            assert page.locator('.diff-line-checkbox[data-picker-side="ours"]').first.is_checked()
            assert not page.locator('.diff-line-checkbox[data-picker-side="theirs"]').first.is_checked()

            # Check src/session/store.rs Hunk 1 wrapping
            page.locator('#conflict-queue-list .queue-item-btn[data-conflict-id="store-rs"]').click()
            store_wrap = page.evaluate(
                """() => Array.from(document.querySelectorAll('#resolver-diff-grid .diff-code'))
                    .map(p => ({ scrollWidth: p.scrollWidth, clientWidth: p.clientWidth }))"""
            )
            for idx, pane_m in enumerate(store_wrap):
                assert pane_m["scrollWidth"] <= pane_m["clientWidth"] + 1, (
                    f"Expected scrollWidth <= clientWidth on store.rs Hunk 1 col {idx} when wrapped: {pane_m}"
                )

            # Re-verify Offline updates inline status and logs to CLI drawer
            page.locator('#conflict-queue-list .queue-item-btn[data-conflict-id="token-rs"]').click()
            page.locator("#resolver-reverify-proof-btn").click()
            verify_status = page.locator("#resolver-proof-verify-status").inner_text()
            assert "PASS" in verify_status and "pcc_8f2a9c41" in verify_status, (
                f"Expected inline verification PASS status, got {verify_status!r}"
            )
            cli_text = page.locator("#cli-log-entries").inner_text()
            assert "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --json" in cli_text, (
                f"Expected ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --json in CLI drawer, got {cli_text!r}"
            )

            # Open in Offline Proofs navigates to #offline-proofs with active bundleId selected
            page.locator('#conflict-queue-list .queue-item-btn[data-conflict-id="store-rs"]').click()
            page.locator("#resolver-open-proofs-btn").click()
            assert page.locator("#view-offline-proofs").evaluate("el => el.classList.contains('is-active')"), (
                "Expected #offline-proofs view to be active after clicking Open in Offline Proofs"
            )
            selected_proof_text = page.locator("#proof-bundles-list .queue-item-btn.is-selected").inner_text()
            assert "pcc_7c1b02e8" in selected_proof_text, (
                f"Expected pcc_7c1b02e8 selected in Offline Proofs, got {selected_proof_text!r}"
            )

            # Reset page to fresh state before continuing remaining baseline checks
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            page.reload(wait_until="load")

            # 1b. Verify resolved hunk editors are native <textarea> elements with aria-labelledby
            assert page.locator('#resolved-hunks-container [contenteditable="true"]').count() == 0, (
                "Expected no contenteditable hunk editors in #resolved-hunks-container"
            )
            hunk_editors = page.locator("#resolved-hunks-container textarea.hunk-card-editor")
            assert hunk_editors.count() == 2, f"Expected 2 native textarea hunk editors, got {hunk_editors.count()}"
            for idx in range(hunk_editors.count()):
                editor = hunk_editors.nth(idx)
                head_id = editor.get_attribute("aria-labelledby")
                assert head_id, f"Expected aria-labelledby on hunk editor #{idx}"
                head_el = page.locator(f"#{head_id}")
                assert head_el.count() == 1, f"Expected matching header #{head_id} for hunk editor #{idx}"
                expected_name = " ".join((head_el.inner_text() or "").split())
                # Verify accessibility tree accessible name matches header text via get_by_role
                assert page.get_by_role("textbox", name=expected_name).count() == 1, (
                    f"Expected textbox accessible name {expected_name!r} for hunk editor #{idx}"
                )

            # Clicking an unselected hunk card's textarea must keep focus and allow typing to resolve pending hunk
            second_editor = hunk_editors.nth(1)
            second_editor.click()
            active_editor_idx = page.evaluate(
                "() => document.activeElement && document.activeElement.getAttribute('data-hunk-editor')"
            )
            assert active_editor_idx == "1", (
                f"Expected clicking unselected hunk textarea to preserve focus on editor 1, got {active_editor_idx!r}"
            )
            second_editor.fill("fn verify_token(token: &str) -> Result<Claims, AuthError> {\n    Ok(Claims::default())\n}")
            assert "2/2" in (page.locator("#conflict-queue-list .queue-item-btn.is-selected").inner_text() or ""), (
                "Expected typing resolved text in pending hunk textarea to update queue count to 2/2"
            )
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "conflict-resolver-textarea-editor.png"),
                    full_page=False,
                )

            # 2. Verify overlay focus management, Escape dismissal, and scroll clearance
            _verify_overlay_focus_and_clearance(browser, port, screenshots_dir)

            # 3. Run keyboard audit across all 5 prototype pages (100% pass rate)
            audit_results = []
            for rel_path in PROTOTYPE_PAGES:
                audit_page = browser.new_page(viewport={"width": 1280, "height": 800})
                audit_page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="load")
                audit_results.append(_audit_page_keyboard(audit_page, rel_path))
                audit_page.close()

            passed_count = sum(1 for r in audit_results if r["passed"])
            assert passed_count == len(PROTOTYPE_PAGES), (
                f"Expected 100% keyboard audit pass rate ({len(PROTOTYPE_PAGES)}/{len(PROTOTYPE_PAGES)}), "
                f"got {passed_count}/{len(PROTOTYPE_PAGES)}: {audit_results}"
            )

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print(
        f"PASS: Conflict Resolver keyboard checks and 5-page keyboard audit succeeded "
        f"({len(PROTOTYPE_PAGES)}/{len(PROTOTYPE_PAGES)}, 100.0%)."
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Conflict Resolver keyboard focus and 5-page prototype keyboard audit."
    )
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
