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

            # /docs/: active All pill, hover inactive CLI & History pill, click CLI & History
            page.goto(f"{base_url}/docs/", wait_until="networkidle")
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
    print(f"PASS: verified {total_groups} toggle groups across {len(SITE_ROUTES)} site routes and pill active/hover states.")


if __name__ == "__main__":
    run_tests()
