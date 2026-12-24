#!/usr/bin/env python3
"""Headless Chromium Shift+Tab verification for sticky-header scroll-padding (WCAG 2.2 SC 2.4.11)."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

STICKY_VIEWPORT_CASES: tuple[tuple[str, int, int, bool], ...] = (
    # (page, width, height, expect_sticky_header)
    ("HowItWorks.html", 1280, 720, True),
    ("HowItWorks.html", 1280, 400, False),
    ("HowItWorks.html", 800, 450, True),
    ("TryIt.html", 1280, 500, True),
)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _check_reverse_tab_obscuration(
    page,
    rel_path: str,
    width: int,
    height: int,
    expect_sticky: bool,
    screenshots_dir: Path | None = None,
) -> dict[str, object]:
    meta = page.evaluate(
        """() => {
            const hdr = document.querySelector('header');
            const hs = hdr ? window.getComputedStyle(hdr) : null;
            const hr = hdr ? hdr.getBoundingClientRect() : null;
            return {
                hasClass: document.documentElement.classList.contains('has-sticky-header'),
                scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
                headerPosition: hs ? hs.position : null,
                headerHeight: hr ? Math.round(hr.height) : 0,
            };
        }"""
    )

    assert meta["hasClass"], f"{rel_path}: expected html.has-sticky-header class"
    assert meta["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ {width}x{height}: expected scroll-padding-top 80px, got {meta['scrollPaddingTop']}"
    )
    expected_position = "sticky" if expect_sticky else "static"
    assert meta["headerPosition"] == expected_position, (
        f"{rel_path} @ {width}x{height}: expected header position {expected_position}, got {meta['headerPosition']}"
    )

    # Scroll to bottom and focus last visible focusable element, then reverse-tab through the page.
    focusable_count = page.evaluate(
        """() => {
            window.scrollTo(0, document.body.scrollHeight);
            const focusables = Array.from(
                document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')
            ).filter((el) => {
                const r = el.getBoundingClientRect();
                const s = window.getComputedStyle(el);
                return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
            });
            if (focusables.length > 0) {
                focusables[focusables.length - 1].focus();
            }
            return focusables.length;
        }"""
    )
    assert focusable_count > 5, f"{rel_path}: expected >5 focusable controls, got {focusable_count}"

    obscured: list[dict[str, object]] = []
    screenshot_taken = False

    for _ in range(focusable_count + 5):
        page.keyboard.press("Shift+Tab")
        info = page.evaluate(
            """() => {
                const el = document.activeElement;
                if (!el || el === document.body || el === document.documentElement) return null;
                const hdr = document.querySelector('header');
                if (!hdr || hdr.contains(el)) return { inHeader: true };
                const hs = window.getComputedStyle(hdr);
                if (hs.position !== 'sticky' && hs.position !== 'fixed') {
                    return { sticky: false, id: el.id || '', text: (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) };
                }
                const hr = hdr.getBoundingClientRect();
                const er = el.getBoundingClientRect();
                const partiallyHidden = er.top < hr.bottom && er.bottom > hr.top;
                const fullyHidden = er.top >= hr.top && er.bottom <= hr.bottom;
                return {
                    inHeader: false,
                    sticky: true,
                    id: el.id || '',
                    tag: el.tagName,
                    text: (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40),
                    erTop: Math.round(er.top),
                    erBottom: Math.round(er.bottom),
                    hrBottom: Math.round(hr.bottom),
                    partiallyHidden,
                    fullyHidden,
                };
            }"""
        )
        if not info or info.get("inHeader"):
            continue

        if screenshots_dir and not screenshot_taken:
            target_text = info.get("text", "")
            if (
                (rel_path == "HowItWorks.html" and width == 1280 and height == 720 and "All Actions" in target_text)
                or (rel_path == "HowItWorks.html" and width == 800 and info.get("id") == "verify-offline-btn")
                or (rel_path == "TryIt.html" and "See How It Works" in target_text)
            ):
                slug = f"{Path(rel_path).stem.lower()}-{width}x{height}.png"
                page.screenshot(path=str(screenshots_dir / slug))
                screenshot_taken = True

        if info.get("sticky") and (info["partiallyHidden"] or info["fullyHidden"]):
            obscured.append(info)

    assert not obscured, (
        f"{rel_path} @ {width}x{height}: found {len(obscured)} obscured control(s) during Shift+Tab: {obscured[:5]}"
    )

    return {
        "page": rel_path,
        "viewport": f"{width}x{height}",
        "meta": meta,
        "obscured_count": len(obscured),
    }


def _check_mobile_menu_escape(browser, port: int, rel_path: str) -> None:
    page = browser.new_page(viewport={"width": 800, "height": 600})
    page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")

    menu_btn = page.locator("#mobile-menu-btn")
    mobile_menu = page.locator("#mobile-menu")
    assert menu_btn.is_visible(), f"{rel_path}: expected #mobile-menu-btn visible at 800x600"
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu initially hidden"

    # Case 1: Open menu via click (focus on toggle button), press Escape -> closes without moving focus.
    menu_btn.click()
    assert mobile_menu.is_visible(), f"{rel_path}: expected #mobile-menu visible after click"
    assert menu_btn.get_attribute("aria-expanded") == "true"

    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after Escape"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path}: expected focus to stay on #mobile-menu-btn, got {active_id}"
    )

    # Case 2: Open menu, tab into a mobile link, press Escape -> closes and restores focus to #mobile-menu-btn.
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.keyboard.press("Tab")
    in_menu = page.evaluate(
        "() => document.getElementById('mobile-menu').contains(document.activeElement)"
    )
    assert in_menu, f"{rel_path}: expected Tab from #mobile-menu-btn to enter #mobile-menu"
    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after Escape from link"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path}: expected Escape from inside #mobile-menu to return focus to #mobile-menu-btn, got {active_id}"
    )

    page.close()


def _check_non_sticky_pages_unaffected(browser, port: int) -> None:
    for rel_path in ("Home.html", "index.html"):
        page = browser.new_page(viewport={"width": 1280, "height": 720})
        page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")
        info = page.evaluate(
            """() => ({
                hasClass: document.documentElement.classList.contains('has-sticky-header'),
                scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
            })"""
        )
        assert not info["hasClass"], f"{rel_path}: must not opt into has-sticky-header"
        assert info["scrollPaddingTop"] == "auto", (
            f"{rel_path}: expected scroll-padding-top auto, got {info['scrollPaddingTop']}"
        )
        page.close()


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for rel_path, width, height, expect_sticky in STICKY_VIEWPORT_CASES:
                page = browser.new_page(viewport={"width": width, "height": height})
                page_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")
                res = _check_reverse_tab_obscuration(
                    page, rel_path, width, height, expect_sticky, screenshots_dir
                )
                assert not page_errors, f"{rel_path}: unexpected page errors: {page_errors}"
                print(
                    f"PASS {res['page']} @ {res['viewport']}: "
                    f"scroll-padding-top={res['meta']['scrollPaddingTop']}, "
                    f"header={res['meta']['headerPosition']} ({res['meta']['headerHeight']}px), "
                    f"obscured={res['obscured_count']}"
                )
                page.close()

            for rel_path in ("HowItWorks.html", "TryIt.html"):
                _check_mobile_menu_escape(browser, port, rel_path)
                print(f"PASS {rel_path}: #mobile-menu Escape dismissal verified")

            _check_non_sticky_pages_unaffected(browser, port)
            print("PASS Home.html & index.html: unaffected (scroll-padding-top=auto)")

            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify sticky-header scroll-padding-top and Shift+Tab focus visibility in headless Chromium."
    )
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write verification PNG screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
