#!/usr/bin/env python3
"""Playwright verification for cross-view focus handoff and boundary-stepper sibling fallback."""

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


def get_active_info(page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const el = document.activeElement;
            if (!el) return { tag: null };
            const style = window.getComputedStyle(el);
            const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
            const hasBoxShadow = Boolean(style.boxShadow && style.boxShadow !== 'none');
            return {
                tag: el.tagName,
                id: el.id || null,
                className: typeof el.className === 'string' ? el.className : null,
                disabled: Boolean(el.disabled),
                isBody: el === document.body || el === document.documentElement,
                tabindex: el.getAttribute('tabindex'),
                role: el.getAttribute('role'),
                ariaLabel: el.getAttribute('aria-label'),
                matchesFocusVisible: typeof el.matches === 'function' ? el.matches(':focus-visible') : false,
                hasIndicator: hasOutline || hasBoxShadow,
                outline: `${style.outlineStyle} ${style.outlineWidth} ${style.outlineColor}`,
                boxShadow: style.boxShadow,
            };
        }"""
    )


def assert_focus_manager_loaded(page, label: str) -> None:
    loaded = page.evaluate(
        """() => Boolean(
            window.OrdFocusManager &&
            typeof window.OrdFocusManager.preserveFocus === 'function' &&
            typeof window.OrdFocusManager.focusContainer === 'function'
        )"""
    )
    assert loaded, f"{label}: window.OrdFocusManager not loaded"


def activate_with_keyboard(page, locator, key: str = "Enter") -> dict[str, object]:
    """Focus a control via keyboard modality (Tab/focus) and activate with Enter or Space."""
    page.keyboard.press("Tab")
    locator.focus()
    page.keyboard.press(key)
    return get_active_info(page)


def verify_cross_view_and_stepper_focus(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    def active_in_panel(view_name: str) -> bool:
        return bool(
            page.evaluate(
                """(view) => {
                    const panel = document.querySelector(`.view-panel.is-active[data-view-panel="${view}"]`);
                    return Boolean(panel && document.activeElement && panel.contains(document.activeElement));
                }""",
                view_name,
            )
        )

    # Cross-view action buttons relocate focus into the newly active .view-panel
    cross_view_cases = (
        ("conflict-resolver", None, "#resolver-open-proofs-btn", "offline-proofs"),
        ("conflict-resolver", None, "#resolver-proof-scope-btn", "agent-guardrails"),
        ("action-log", "#tab-btn-proof", "#al-open-offline-proofs-btn", "offline-proofs"),
        ("rehearsal-matrix", None, "#rehearsal-open-resolver-btn", "conflict-resolver"),
        ("rehearsal-matrix", None, "#rehearsal-view-audit-log-btn", "action-log"),
        ("rehearsal-matrix", None, "[data-rehearsal-open-file]", "conflict-resolver"),
        ("op-diff-evolog", None, "[data-opdiff-blame-path]", "key-trust-blame"),
        ("key-trust-blame", None, "[data-blame-rev]", "op-diff-evolog"),
        ("key-trust-blame", None, "[data-prov-agent-run]", "agent-guardrails"),
        ("hosted-policy-gates", None, "#hosted-sig-jump-btn", "key-trust-blame"),
    )
    for src_view, setup_sel, selector, dst_view in cross_view_cases:
        page.goto(f"http://127.0.0.1:{port}/index.html#{src_view}", wait_until="load")
        assert_focus_manager_loaded(page, f"index.html#{src_view}")
        if setup_sel is not None:
            page.locator(setup_sel).click()
        btn = page.locator(selector).first
        assert btn.count() == 1, f"Expected cross-view button {selector} in #{src_view}"
        info = activate_with_keyboard(page, btn, "Enter")
        assert not info["isBody"], f"Cross-view {selector} ({src_view} -> {dst_view}) dropped focus to BODY: {info}"
        assert active_in_panel(dst_view), (
            f"Expected focus inside active panel {dst_view} after {selector}, got {info}"
        )
        assert info["hasIndicator"], f"Missing visible focus indicator after {selector} -> {dst_view}: {info}"
        if screenshots_dir is not None and selector == "#resolver-open-proofs-btn":
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(screenshots_dir / "focus-cross-view-handoff.png"), full_page=False)

    # #more-views-menu tab relocates focus; top-bar .nav-tab & .brand preserve focus
    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    activate_with_keyboard(page, page.locator("#more-views-menu > summary"), "Enter")
    menu_tab = page.locator('#more-views-menu .more-views-popover .nav-tab[data-view="rehearsal-matrix"]')
    info = activate_with_keyboard(page, menu_tab, "Enter")
    assert not page.locator("#more-views-menu").evaluate("el => el.open"), "Expected #more-views-menu to close"
    assert not info["isBody"], f"#more-views-menu tab activation dropped focus to BODY: {info}"
    assert active_in_panel("rehearsal-matrix"), f"Expected focus inside rehearsal-matrix panel, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator after #more-views-menu switch: {info}"

    top_tab = page.locator('.primary-nav > .nav-tab[data-view="action-log"]')
    info = activate_with_keyboard(page, top_tab, "Enter")
    assert page.evaluate("() => document.activeElement?.getAttribute('data-view')") == "action-log", (
        f"Expected focus to remain on top-bar action-log tab, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on top-bar nav-tab: {info}"
    page.keyboard.press("ArrowRight")
    assert page.evaluate("() => document.activeElement?.getAttribute('data-view')") == "offline-proofs", (
        "Expected ArrowRight to keep focus on next top-bar nav-tab"
    )
    brand_info = activate_with_keyboard(page, page.locator(".brand"), "Enter")
    assert brand_info["className"] and "brand" in brand_info["className"], (
        f"Expected focus to remain on .brand link, got {brand_info}"
    )

    # Inline numeric boundary steppers move focus to enabled opposite sibling
    stepper_cases = (
        ("rehearsal-matrix", "data-cap-step"),
        ("agent-guardrails", "data-ttl-step"),
        ("hosted-policy-gates", "data-hosted-ret-step"),
        ("hosted-policy-gates", "data-hosted-exp-step"),
    )
    for view_name, attr in stepper_cases:
        page.goto(f"http://127.0.0.1:{port}/index.html#{view_name}", wait_until="load")
        for direction, opposite in (("-1", "1"), ("1", "-1")):
            btn = page.locator(f'button[{attr}="{direction}"]')
            assert btn.count() == 1, f"Expected stepper button [{attr}='{direction}'] in #{view_name}"
            for _ in range(10):
                if btn.is_disabled():
                    break
                info = activate_with_keyboard(page, btn, "Enter")
                assert not info["isBody"], f"Stepper [{attr}='{direction}'] in #{view_name} dropped focus: {info}"
                assert info["hasIndicator"], f"Missing visible focus indicator on [{attr}] in #{view_name}: {info}"
            assert btn.is_disabled(), f"Expected [{attr}='{direction}'] to reach disabled boundary in #{view_name}"
            sibling_ok = page.evaluate(
                """([attrName, oppVal]) => {
                    const active = document.activeElement;
                    const group = active && active.closest ? active.closest('.inline-stepper') : null;
                    return Boolean(
                        active &&
                        group &&
                        !active.disabled &&
                        active.getAttribute(attrName) === oppVal &&
                        group.querySelector(`button[${attrName}]:disabled`)
                    );
                }""",
                [attr, opposite],
            )
            assert sibling_ok, (
                f"Expected focus on enabled opposite [{attr}='{opposite}'] in same .inline-stepper for #{view_name}, "
                f"got {get_active_info(page)}"
            )
        if screenshots_dir is not None and attr == "data-hosted-exp-step":
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(screenshots_dir / "focus-hosted-stepper-boundary.png"), full_page=False)

    assert not console_errors, f"Cross-view/stepper focus console errors: {console_errors}"
    assert not page_errors, f"Cross-view/stepper focus page errors: {page_errors}"
    page.close()


def run_verification(screenshots_dir: Path | None) -> None:
    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            verify_cross_view_and_stepper_focus(browser, port, screenshots_dir)
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: cross-view focus handoff, menu-tab relocation, and boundary-stepper sibling fallback flows succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
