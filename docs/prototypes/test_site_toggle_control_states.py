#!/usr/bin/env python3
"""Playwright regression test verifying CSS layer order and toggle control states across all 7 site routes."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, sync_playwright

try:
    from docs.prototypes.test_workbench_lazy_boot_and_recovery import serve_built_worker
except ModuleNotFoundError:
    from test_workbench_lazy_boot_and_recovery import serve_built_worker  # type: ignore[import-not-found,no-redef]

SITE_ROUTES: tuple[str, ...] = (
    "/",
    "/docs/",
    "/how-it-works/",
    "/portal/",
    "/pricing/",
    "/status/",
    "/try/",
)

# Canonical tokens from docs/prototypes/tokens.css
COBALT_TINT_RGB = "rgb(239, 246, 255)"      # --cobalt-tint (#EFF6FF)
COBALT_RGB = "rgb(33, 81, 218)"             # --cobalt (#2151DA)
HOVER_BG_RGB = "rgb(241, 245, 249)"         # --control-hover-bg (#F1F5F9)
HOVER_BORDER_RGB = "rgb(71, 85, 105)"       # --control-border-hover (#475569)
INK_RGB = "rgb(15, 23, 42)"                 # --ink (#0F172A)


def _launch_browser(playwright: Any) -> Any:
    chrome_path = Path("/usr/bin/google-chrome")
    if chrome_path.is_file() and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        return playwright.chromium.launch(
            executable_path=str(chrome_path),
            headless=True,
            args=["--no-sandbox"],
        )
    return playwright.chromium.launch(headless=True)


def _computed_visual_signature(page: Page, selector: str) -> dict[str, str]:
    return page.locator(selector).first.evaluate(
        """(el) => {
            const cs = getComputedStyle(el);
            return {
                bg: cs.backgroundColor,
                borderTop: cs.borderTopColor,
                borderBottom: cs.borderBottomColor,
                borderLeft: cs.borderLeftColor,
                color: cs.color,
                stroke: cs.stroke,
                strokeWidth: cs.strokeWidth,
            };
        }"""
    )


def _assert_all_toggle_groups_distinct(page: Page, route: str) -> int:
    groups = page.evaluate(
        """() => {
            const results = [];
            const seen = new Set();

            function inspectGroup(container, controls, attr) {
                if (!container || seen.has(container) || controls.length < 2) return;
                seen.add(container);
                const items = controls.map((el) => {
                    const cs = getComputedStyle(el);
                    return {
                        tag: el.tagName.toLowerCase(),
                        cls: typeof el.className === 'string' ? el.className : '',
                        text: (el.textContent || '').trim().slice(0, 40),
                        state: el.getAttribute(attr),
                        sig: [
                            cs.backgroundColor,
                            cs.borderTopColor,
                            cs.borderBottomColor,
                            cs.borderLeftColor,
                            cs.color,
                            cs.fontWeight,
                            cs.stroke,
                            cs.strokeWidth,
                        ].join('|'),
                    };
                });
                const active = items.filter((i) => i.state === 'true');
                const inactive = items.filter((i) => i.state === 'false');
                if (active.length === 0 || inactive.length === 0) return;
                results.push({
                    container: typeof container.className === 'string' ? container.className : container.tagName,
                    attr,
                    active: active[0],
                    inactive: inactive[0],
                    distinct: active[0].sig !== inactive[0].sig,
                });
            }

            const pressedByParent = new Map();
            for (const el of document.querySelectorAll('[aria-pressed]')) {
                const parent = el.closest('[role="group"], .docs-filter-cats, .wb-views-cats, .status-filter-cats, .status-btn-row, .fixture-format-group, .families, .commands > div, .proof-controls, .switch, .hero-preview-list, .history-list') || el.parentElement;
                if (!pressedByParent.has(parent)) pressedByParent.set(parent, []);
                pressedByParent.get(parent).push(el);
            }
            for (const [parent, controls] of pressedByParent.entries()) {
                inspectGroup(parent, controls, 'aria-pressed');
            }

            const tabsByParent = new Map();
            for (const el of document.querySelectorAll('[role="tab"][aria-selected]')) {
                const parent = el.closest('[role="tablist"]') || el.parentElement;
                if (!tabsByParent.has(parent)) tabsByParent.set(parent, []);
                tabsByParent.get(parent).push(el);
            }
            for (const [parent, controls] of tabsByParent.entries()) {
                inspectGroup(parent, controls, 'aria-selected');
            }

            return results;
        }"""
    )
    for group in groups:
        assert group["distinct"], (
            f"{route}: toggle group {group['container']!r} ({group['attr']}) renders "
            f"active and inactive states identically: active={group['active']} inactive={group['inactive']}"
        )
    return len(groups)


def _assert_active_pill_tokens(style: dict[str, str], label: str) -> None:
    assert style["bg"] == COBALT_TINT_RGB, f"{label}: expected --cobalt-tint bg {COBALT_TINT_RGB}, got {style['bg']}"
    assert style["borderTop"] == COBALT_RGB, f"{label}: expected --cobalt border {COBALT_RGB}, got {style['borderTop']}"
    assert style["color"] == COBALT_RGB, f"{label}: expected --cobalt color {COBALT_RGB}, got {style['color']}"


def _assert_hover_pill_tokens(style: dict[str, str], label: str) -> None:
    assert style["bg"] == HOVER_BG_RGB, f"{label}: expected --control-hover-bg {HOVER_BG_RGB}, got {style['bg']}"
    assert style["borderTop"] == HOVER_BORDER_RGB, f"{label}: expected --control-border-hover {HOVER_BORDER_RGB}, got {style['borderTop']}"
    assert style["color"] == INK_RGB, f"{label}: expected --ink color {INK_RGB}, got {style['color']}"


def _assert_btn_geometry(page: Page, route: str) -> int:
    buttons = page.evaluate(
        """() => Array.from(document.querySelectorAll('.btn')).filter((el) => {
            const rect = el.getBoundingClientRect();
            return rect.width > 0 && rect.height > 0;
        }).map((el) => {
            const cs = getComputedStyle(el);
            const rect = el.getBoundingClientRect();
            return {
                text: (el.textContent || '').trim().slice(0, 40),
                borderRadius: cs.borderRadius,
                minHeight: cs.minHeight,
                height: rect.height,
            };
        })"""
    )
    assert buttons, f"{route}: expected visible .btn controls"
    for btn in buttons:
        assert btn["borderRadius"] == "4px", (
            f"{route}: .btn {btn['text']!r} expected border-radius 4px, got {btn['borderRadius']}"
        )
        assert btn["minHeight"] == "44px", (
            f"{route}: .btn {btn['text']!r} expected min-height 44px, got {btn['minHeight']}"
        )
        assert btn["height"] >= 43.0, (
            f"{route}: .btn {btn['text']!r} expected rendered height >= 44px, got {btn['height']:.2f}px"
        )
    return len(buttons)


def _assert_docs_fixture_toolbars(page: Page) -> int:
    toolbars = page.evaluate(
        """() => Array.from(document.querySelectorAll('.fixture-controls')).map((bar, idx) => {
            const inspect = (sel) => {
                const el = bar.querySelector(sel);
                if (!el) return null;
                const cs = getComputedStyle(el);
                const rect = el.getBoundingClientRect();
                return {
                    hidden: el.hidden,
                    height: rect.height,
                    width: rect.width,
                    borderRadius: cs.borderRadius,
                };
            };
            const formats = Array.from(bar.querySelectorAll('.fixture-format')).map((el) => {
                const rect = el.getBoundingClientRect();
                return {
                    text: (el.textContent || '').trim(),
                    pressed: el.getAttribute('aria-pressed'),
                    height: rect.height,
                };
            });
            return {
                index: idx,
                copy: inspect('.fixture-action'),
                run: inspect('.fixture-run'),
                group: inspect('.fixture-format-group'),
                formats,
            };
        })"""
    )
    assert len(toolbars) == 6, f"/docs/: expected 6 .fixture-controls toolbars, found {len(toolbars)}"
    for tb in toolbars:
        idx = tb["index"]
        for name in ("copy", "run", "group"):
            item = tb[name]
            assert item is not None, f"/docs/ toolbar #{idx}: missing {name} control"
            assert not item["hidden"], f"/docs/ toolbar #{idx}: {name} control is hidden"
            assert abs(item["height"] - 32.0) <= 1.0, (
                f"/docs/ toolbar #{idx}: {name} expected 32px (±1px) height, got {item['height']:.2f}px"
            )
            assert item["borderRadius"] == "4px", (
                f"/docs/ toolbar #{idx}: {name} expected 4px border-radius, got {item['borderRadius']}"
            )
        assert len(tb["formats"]) == 2, f"/docs/ toolbar #{idx}: expected 2 .fixture-format buttons"
        for fmt in tb["formats"]:
            assert fmt["height"] >= 24.0, (
                f"/docs/ toolbar #{idx}: .fixture-format {fmt['text']!r} expected >= 24px height, got {fmt['height']:.2f}px"
            )
    return len(toolbars)


def _assert_focus_visible_outline(page: Page, selector: str, label: str) -> None:
    locator = page.locator(selector).first
    locator.scroll_into_view_if_needed()
    # Trigger keyboard modality so :focus-visible matches when focused via keyboard/Tab or programmatic focus after keydown.
    page.keyboard.press("Tab")
    locator.focus()
    outline = locator.evaluate(
        """(el) => {
            const cs = getComputedStyle(el);
            return {
                matchesFocusVisible: el.matches(':focus-visible'),
                outlineStyle: cs.outlineStyle,
                outlineWidth: cs.outlineWidth,
                outlineColor: cs.outlineColor,
            };
        }"""
    )
    assert outline["matchesFocusVisible"], f"{label}: expected :focus-visible to match after keyboard focus"
    assert outline["outlineStyle"] == "solid", f"{label}: expected solid focus outline, got {outline['outlineStyle']}"
    assert outline["outlineWidth"] == "2px", f"{label}: expected 2px focus outline, got {outline['outlineWidth']}"
    assert outline["outlineColor"] == COBALT_RGB, f"{label}: expected --cobalt focus outline, got {outline['outlineColor']}"


def run_tests() -> None:
    with serve_built_worker() as port:
        base_url = f"http://127.0.0.1:{port}"
        with sync_playwright() as p:
            browser = _launch_browser(p)
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            total_groups = 0

            for route in SITE_ROUTES:
                page.goto(f"{base_url}{route}", wait_until="networkidle")
                total_groups += _assert_all_toggle_groups_distinct(page, route)

            assert total_groups >= 25, f"Expected at least 25 toggle groups across 7 routes, found {total_groups}"

            # / hero .btn geometry check at 1280x800
            page.goto(f"{base_url}/", wait_until="networkidle")
            home_btns = _assert_btn_geometry(page, "/")

            # /docs/: hero .btn geometry, all 6 .fixture-controls toolbars, and interactive states
            page.goto(f"{base_url}/docs/", wait_until="networkidle")
            docs_btns = _assert_btn_geometry(page, "/docs/")
            docs_toolbars = _assert_docs_fixture_toolbars(page)

            # Verify hover, focus-visible, and pressed states on fixture toolbar controls and .btn
            _assert_focus_visible_outline(page, ".intro .btn", "/docs/ hero .btn")
            _assert_focus_visible_outline(page, ".fixture-controls .fixture-action", "/docs/ Copy button")
            _assert_focus_visible_outline(page, ".fixture-controls .fixture-run", "/docs/ Run fixture button")
            _assert_focus_visible_outline(page, ".fixture-controls .fixture-format", "/docs/ Text format button")

            copy_btn = page.locator(".fixture-controls .fixture-action").first
            copy_btn.hover()
            _assert_hover_pill_tokens(
                _computed_visual_signature(page, ".fixture-controls .fixture-action"),
                "/docs/ hovered Copy button",
            )

            run_btn = page.locator(".fixture-controls .fixture-run").first
            run_btn.hover()
            run_hover = _computed_visual_signature(page, ".fixture-controls .fixture-run")
            assert run_hover["bg"] == "rgb(26, 67, 184)", (
                f"/docs/ hovered Run fixture button: expected --cobalt-hover rgb(26, 67, 184), got {run_hover['bg']}"
            )

            json_fmt = page.locator('.fixture-controls .fixture-format[data-format="json"]').first
            json_fmt.hover()
            _assert_hover_pill_tokens(
                _computed_visual_signature(page, '.fixture-controls .fixture-format[data-format="json"]'),
                "/docs/ hovered inactive JSON format button",
            )
            json_fmt.click()
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.fixture-controls .fixture-format[data-format="json"]'),
                "/docs/ clicked active JSON format button",
            )

            # /docs/: active All pill, hover inactive CLI & History pill, click CLI & History
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.docs-filter-cats .filter-btn[aria-pressed="true"]'),
                "/docs/ initial active filter pill",
            )
            inactive_docs_pill = page.locator('.docs-filter-cats .filter-btn[data-docs-cat="cli"]')
            inactive_docs_pill.hover()
            _assert_hover_pill_tokens(
                _computed_visual_signature(page, '.docs-filter-cats .filter-btn[data-docs-cat="cli"]'),
                "/docs/ hovered inactive filter pill",
            )
            inactive_docs_pill.click()
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.docs-filter-cats .filter-btn[data-docs-cat="cli"]'),
                "/docs/ clicked active filter pill",
            )

            # /status/: active macOS & Composite pills, hover inactive pills, click Linux & Strict
            page.goto(f"{base_url}/status/", wait_until="networkidle")
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-platform="macos"]'),
                "/status/ initial active macOS pill",
            )
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-profile="composite"]'),
                "/status/ initial active Composite pill",
            )
            linux_pill = page.locator('.status-choice[data-status-platform="linux"]')
            linux_pill.hover()
            _assert_hover_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-platform="linux"]'),
                "/status/ hovered inactive Linux pill",
            )
            linux_pill.click()
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-platform="linux"]'),
                "/status/ clicked active Linux pill",
            )
            strict_pill = page.locator('.status-choice[data-status-profile="strict"]')
            strict_pill.hover()
            _assert_hover_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-profile="strict"]'),
                "/status/ hovered inactive Strict pill",
            )
            strict_pill.click()
            _assert_active_pill_tokens(
                _computed_visual_signature(page, '.status-choice[data-status-profile="strict"]'),
                "/status/ clicked active Strict pill",
            )

            browser.close()
    print(
        f"PASS: verified {total_groups} toggle groups across {len(SITE_ROUTES)} site routes, "
        f"{home_btns + docs_btns} .btn controls (4px radius, 44px min-height), "
        f"and {docs_toolbars} /docs/ fixture toolbars (32px uniform height)."
    )


if __name__ == "__main__":
    run_tests()
