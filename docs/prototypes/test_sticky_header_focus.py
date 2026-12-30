#!/usr/bin/env python3
"""Headless Chromium Shift+Tab verification for sticky-header scroll-padding (WCAG 2.2 SC 2.4.11)."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes

STICKY_VIEWPORT_CASES: tuple[tuple[str, int, int, bool], ...] = (
    # (page, width, height, expect_sticky_header)
    ("HowItWorks.html", 1280, 720, True),
    ("HowItWorks.html", 1280, 400, False),
    ("HowItWorks.html", 800, 450, True),
    ("HowItWorks.html", 320, 640, True),
    ("TryIt.html", 1280, 500, True),
    ("TryIt.html", 375, 812, True),
    ("TryIt.html", 320, 640, True),
)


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
    expected_scroll_padding = "80px" if expect_sticky else "0px"
    assert meta["scrollPaddingTop"] == expected_scroll_padding, (
        f"{rel_path} @ {width}x{height}: expected scroll-padding-top {expected_scroll_padding}, got {meta['scrollPaddingTop']}"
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
                if (el.classList.contains('skip-link')) {
                    const er = el.getBoundingClientRect();
                    const topEl = document.elementFromPoint(
                        Math.round(er.left + er.width / 2),
                        Math.round(er.top + er.height / 2)
                    );
                    if (topEl && (topEl === el || el.contains(topEl))) {
                        return { inHeader: true };
                    }
                }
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
                or (rel_path == "HowItWorks.html" and width in (800, 320) and info.get("id") == "verify-offline-btn")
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


def _get_sticky_offset_state(page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const root = document.documentElement;
            const hdr = document.querySelector('.ord-header');
            const rect = hdr ? hdr.getBoundingClientRect() : null;
            const hdrStyle = hdr ? window.getComputedStyle(hdr) : null;
            return {
                offsetVar: root.style.getPropertyValue('--sticky-header-offset').trim(),
                scrollPaddingTop: window.getComputedStyle(root).scrollPaddingTop,
                headerHeight: rect ? Math.ceil(rect.height) : 0,
                headerPosition: hdrStyle ? hdrStyle.position : null,
            };
        }"""
    )


def _check_mobile_menu_narrow_viewport(
    browser,
    port: int,
    rel_path: str,
    screenshots_dir: Path | None = None,
) -> None:
    page = browser.new_page(viewport={"width": 320, "height": 640})
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")

    menu_btn = page.locator("#mobile-menu-btn")
    mobile_menu = page.locator("#mobile-menu")
    assert menu_btn.is_visible(), f"{rel_path} @ 320x640: expected #mobile-menu-btn visible"
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu initially hidden"

    initial = _get_sticky_offset_state(page)
    assert initial["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected unset --sticky-header-offset initially, got {initial['offsetVar']!r}"
    )
    assert initial["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected initial scroll-padding-top 80px, got {initial['scrollPaddingTop']}"
    )

    # 1. Open menu -> sets --sticky-header-offset to headerHeight + 16px and updates scroll-padding-top.
    menu_btn.click()
    assert mobile_menu.is_visible(), f"{rel_path} @ 320x640: expected #mobile-menu visible after click"
    assert menu_btn.get_attribute("aria-expanded") == "true"

    opened = _get_sticky_offset_state(page)
    expected_offset = f"{opened['headerHeight'] + 16}px"
    assert opened["headerHeight"] > 150, (
        f"{rel_path} @ 320x640: expected expanded header height > 150px, got {opened['headerHeight']}"
    )
    assert opened["offsetVar"] == expected_offset, (
        f"{rel_path} @ 320x640: expected --sticky-header-offset {expected_offset}, got {opened['offsetVar']!r}"
    )
    assert opened["scrollPaddingTop"] == expected_offset, (
        f"{rel_path} @ 320x640: expected computed scroll-padding-top {expected_offset}, got {opened['scrollPaddingTop']}"
    )

    if screenshots_dir is not None:
        slug = f"{Path(rel_path).stem.lower()}-320x640-menu-open.png"
        page.screenshot(path=str(screenshots_dir / slug))

    # 2. Moving focus inside .ord-header (into #mobile-menu) must NOT collapse the menu.
    page.keyboard.press("Tab")
    in_menu = page.evaluate(
        "() => document.getElementById('mobile-menu').contains(document.activeElement)"
    )
    assert in_menu, f"{rel_path} @ 320x640: expected Tab from #mobile-menu-btn to enter #mobile-menu"
    assert mobile_menu.is_visible(), f"{rel_path} @ 320x640: menu collapsed on focus move inside .ord-header"
    assert menu_btn.get_attribute("aria-expanded") == "true"
    still_open = _get_sticky_offset_state(page)
    assert still_open["offsetVar"] == expected_offset, (
        f"{rel_path} @ 320x640: expected --sticky-header-offset preserved inside header, got {still_open['offsetVar']!r}"
    )

    # 3. Escape from inside #mobile-menu collapses, clears --sticky-header-offset, and restores focus.
    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu hidden after Escape"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_escape = _get_sticky_offset_state(page)
    assert after_escape["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected --sticky-header-offset cleared on Escape, got {after_escape['offsetVar']!r}"
    )
    assert after_escape["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected scroll-padding-top 80px after Escape, got {after_escape['scrollPaddingTop']}"
    )
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path} @ 320x640: expected Escape to return focus to #mobile-menu-btn, got {active_id}"
    )

    # 4. Tabbing past the last link in #mobile-menu (focusout outside .ord-header) auto-collapses & clears offset.
    menu_btn.click()
    assert mobile_menu.is_visible()
    mobile_link_count = page.locator("#mobile-menu a").count()
    assert mobile_link_count >= 1
    for _ in range(mobile_link_count + 1):
        page.keyboard.press("Tab")
    outside_header = page.evaluate(
        "() => !document.querySelector('.ord-header').contains(document.activeElement)"
    )
    assert outside_header, f"{rel_path} @ 320x640: expected focus to leave .ord-header after tabbing past mobile links"
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu to collapse on focusout outside .ord-header"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_focusout = _get_sticky_offset_state(page)
    assert after_focusout["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected --sticky-header-offset cleared on focusout, got {after_focusout['offsetVar']!r}"
    )
    assert after_focusout["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected scroll-padding-top 80px after focusout, got {after_focusout['scrollPaddingTop']}"
    )

    # 5. Resize above 900px collapses menu and clears --sticky-header-offset.
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.set_viewport_size({"width": 960, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after resize to 960x640"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_desktop_resize = _get_sticky_offset_state(page)
    assert after_desktop_resize["offsetVar"] == "", (
        f"{rel_path}: expected --sticky-header-offset cleared at 960x640, got {after_desktop_resize['offsetVar']!r}"
    )
    assert after_desktop_resize["scrollPaddingTop"] == "80px"

    # 6. Resize across the 400px height media query clears stale sticky offset when header becomes static.
    page.set_viewport_size({"width": 320, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.set_viewport_size({"width": 320, "height": 380})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    short_state = _get_sticky_offset_state(page)
    assert short_state["headerPosition"] == "static", (
        f"{rel_path} @ 320x380: expected static header, got {short_state['headerPosition']}"
    )
    assert short_state["offsetVar"] == "", (
        f"{rel_path} @ 320x380: expected --sticky-header-offset cleared when header is static, got {short_state['offsetVar']!r}"
    )
    page.set_viewport_size({"width": 320, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    restored_state = _get_sticky_offset_state(page)
    assert restored_state["headerPosition"] == "sticky"
    assert restored_state["offsetVar"] == f"{restored_state['headerHeight'] + 16}px"

    # 7. With #mobile-menu open at 320x640, moving focus to the bottom control collapses the menu
    #    via focusout and reverse Shift+Tab traverses every control with zero obscuration.
    page.evaluate(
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
        }"""
    )
    assert mobile_menu.is_hidden(), (
        f"{rel_path} @ 320x640: expected #mobile-menu to collapse when focus moves to bottom control"
    )
    res = _check_reverse_tab_obscuration(page, rel_path, 320, 640, True, screenshots_dir=None)
    assert res["obscured_count"] == 0
    assert not page_errors, f"{rel_path} @ 320x640: unexpected page errors: {page_errors}"
    page.close()


def _check_tryit_install_pre_keyboard(
    browser,
    port: int,
    screenshots_dir: Path | None = None,
) -> None:
    for width, height in ((320, 640), (375, 812)):
        page = browser.new_page(viewport={"width": width, "height": height})
        page_errors: list[str] = []
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.goto(f"http://127.0.0.1:{port}/TryIt.html", wait_until="domcontentloaded")

        pre_meta = page.evaluate(
            """() => {
                const pre = document.querySelector('pre.ord-pre');
                if (!pre) return null;
                return {
                    tabindex: pre.getAttribute('tabindex'),
                    role: pre.getAttribute('role'),
                    ariaLabel: pre.getAttribute('aria-label') || '',
                    scrollWidth: pre.scrollWidth,
                    clientWidth: pre.clientWidth,
                };
            }"""
        )
        assert pre_meta is not None, f"TryIt.html @ {width}x{height}: missing pre.ord-pre"
        assert pre_meta["tabindex"] == "0", f"TryIt.html @ {width}x{height}: expected tabindex='0', got {pre_meta}"
        assert pre_meta["role"] == "region", f"TryIt.html @ {width}x{height}: expected role='region', got {pre_meta}"
        assert pre_meta["ariaLabel"].strip(), f"TryIt.html @ {width}x{height}: expected non-empty aria-label"
        assert pre_meta["scrollWidth"] > pre_meta["clientWidth"], (
            f"TryIt.html @ {width}x{height}: expected horizontal overflow on pre.ord-pre, got {pre_meta}"
        )

        reached = False
        for _ in range(40):
            page.keyboard.press("Tab")
            is_pre = page.evaluate(
                "() => Boolean(document.activeElement && document.activeElement.matches('pre.ord-pre'))"
            )
            if is_pre:
                reached = True
                break
        assert reached, f"TryIt.html @ {width}x{height}: keyboard Tab did not reach pre.ord-pre"

        focus_state = page.evaluate(
            """() => {
                const pre = document.querySelector('pre.ord-pre');
                const hdr = document.querySelector('header');
                const style = window.getComputedStyle(pre);
                const pr = pre.getBoundingClientRect();
                const hr = hdr ? hdr.getBoundingClientRect() : null;
                return {
                    focusVisible: pre.matches(':focus-visible'),
                    outlineStyle: style.outlineStyle,
                    outlineWidth: style.outlineWidth,
                    scrollLeft: pre.scrollLeft,
                    obscuredByHeader: Boolean(hr && pr.top < hr.bottom && pr.bottom > hr.top),
                };
            }"""
        )
        assert focus_state["focusVisible"], (
            f"TryIt.html @ {width}x{height}: expected pre.ord-pre to match :focus-visible, got {focus_state}"
        )
        assert focus_state["outlineStyle"] != "none" and focus_state["outlineWidth"] != "0px", (
            f"TryIt.html @ {width}x{height}: expected visible focus outline on pre.ord-pre, got {focus_state}"
        )
        assert not focus_state["obscuredByHeader"], (
            f"TryIt.html @ {width}x{height}: pre.ord-pre obscured by sticky header on Tab focus: {focus_state}"
        )

        if screenshots_dir is not None:
            page.screenshot(path=str(screenshots_dir / f"tryit-pre-focus-{width}x{height}.png"))

        initial_scroll_left = focus_state["scrollLeft"]
        page.keyboard.press("ArrowRight")
        page.wait_for_function(
            "(prev) => document.querySelector('pre.ord-pre').scrollLeft > prev",
            arg=initial_scroll_left,
            timeout=2000,
        )
        after_scroll_left = page.evaluate("() => document.querySelector('pre.ord-pre').scrollLeft")
        assert after_scroll_left > initial_scroll_left, (
            f"TryIt.html @ {width}x{height}: expected ArrowRight to increase pre.ord-pre scrollLeft "
            f"(before={initial_scroll_left}, after={after_scroll_left})"
        )
        assert not page_errors, f"TryIt.html @ {width}x{height}: unexpected page errors: {page_errors}"
        page.close()


@contextmanager
def _serve_site_try_page():
    repo_root = Path(__file__).resolve().parents[2]
    site_dir = repo_root / "site"
    prototypes_dir = Path(__file__).resolve().parent

    nav_items = [
        ("/how-it-works/", "How it works"),
        ("/try/", "Try it"),
        ("/docs/", "Docs"),
        ("/workbench/", "Workbench"),
    ]
    nav_html = "\n".join(
        f'<li><a href="{href}"{" aria-current=\"page\"" if href == "/try/" else ""}>{label}</a></li>'
        for href, label in nav_items
    )
    layout_html = (site_dir / "layout.html").read_text(encoding="utf-8")
    try_main = (
        (site_dir / "try.html")
        .read_text(encoding="utf-8")
        .replace("{{repo}}", "https://github.com/Ordinality-Labs/ordinality")
        .replace("{{docs}}", "https://ordinality-labs.github.io/ordinality")
        .replace("{{walkthrough}}", "https://ordinality-labs.github.io/ordinality/prototypes/")
    )
    tokens_css = (prototypes_dir / "tokens.css").read_text(encoding="utf-8")
    control_states_css = (prototypes_dir / "control-states.css").read_text(encoding="utf-8")
    site_css = (site_dir / "site.css").read_text(encoding="utf-8").replace('@import "./control-states.css";', "")
    try_html = (
        layout_html.replace("{{id}}", "try")
        .replace("{{nav}}", nav_html)
        .replace("{{title}}", "Try Ordinality")
        .replace("{{description}}", "Try Ordinality")
        .replace("{{seoHead}}", "")
        .replace("{{styles}}", f"<style>{tokens_css}\n{control_states_css}\n{site_css}</style>")
        .replace("{{scripts}}", '\n  <script defer src="/assets/site.js"></script>')
        .replace("{{jsonld}}", "")
        .replace("{{path}}", "/try/")
        .replace("{{origin}}", "https://ordinality.dev")
        .replace("{{repo}}", "https://github.com/Ordinality-Labs/ordinality")
        .replace("{{main}}", try_main)
    )
    routes: dict[str, tuple[str, bytes]] = {
        "/try/": ("text/html; charset=utf-8", try_html.encode("utf-8")),
        "/assets/tokens.css": ("text/css; charset=utf-8", (prototypes_dir / "tokens.css").read_bytes()),
        "/assets/control-states.css": (
            "text/css; charset=utf-8",
            (prototypes_dir / "control-states.css").read_bytes(),
        ),
        "/assets/site.css": ("text/css; charset=utf-8", (site_dir / "site.css").read_bytes()),
        "/assets/site.js": ("text/javascript; charset=utf-8", (site_dir / "site.js").read_bytes()),
        "/assets/ordinality-icon.svg": ("image/svg+xml", (site_dir / "ordinality-icon.svg").read_bytes()),
    }

    class _SiteHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in routes:
                ctype, body = routes[path]
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _check_workbench_sticky_header(browser, port: int) -> None:
    cases = (
        (1280, 720, "100px", "sticky"),
        (1280, 400, "0px", "static"),
        (800, 600, "0px", "static"),
    )
    for width, height, expected_padding, expected_position in cases:
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="domcontentloaded")
        info = page.evaluate(
            """() => {
                const html = document.documentElement;
                const hdr = document.querySelector('.unified-header');
                const hs = hdr ? window.getComputedStyle(hdr) : null;
                const htmlStyle = window.getComputedStyle(html);
                return {
                    hasClass: html.classList.contains('has-sticky-header'),
                    offsetVar: html.style.getPropertyValue('--sticky-header-offset').trim(),
                    scrollPaddingTop: htmlStyle.scrollPaddingTop,
                    scrollbarGutter: htmlStyle.scrollbarGutter,
                    headerPosition: hs ? hs.position : null,
                };
            }"""
        )
        assert info["hasClass"], f"index.html @ {width}x{height}: expected has-sticky-header class"
        assert info["offsetVar"] == "", (
            f"index.html @ {width}x{height}: must not set --sticky-header-offset, got {info['offsetVar']!r}"
        )
        assert info["scrollPaddingTop"] == expected_padding, (
            f"index.html @ {width}x{height}: expected scroll-padding-top {expected_padding}, got {info['scrollPaddingTop']}"
        )
        assert info["headerPosition"] == expected_position, (
            f"index.html @ {width}x{height}: expected .unified-header position {expected_position}, got {info['headerPosition']}"
        )
        assert info["scrollbarGutter"] == "stable", (
            f"index.html @ {width}x{height}: expected scrollbar-gutter stable, got {info['scrollbarGutter']}"
        )
        page.close()


def _check_site_masthead_scroll_padding_and_unstick(
    browser,
    screenshots_dir: Path | None = None,
) -> None:
    with _serve_site_try_page() as site_port:
        # 1. /try/#commands at 375x812 must clear the two-row sticky .masthead
        page = browser.new_page(viewport={"width": 375, "height": 812})
        page.goto(f"http://127.0.0.1:{site_port}/try/#commands", wait_until="load")
        page.wait_for_timeout(100)
        mobile_info = page.evaluate(
            """() => {
                const html = document.documentElement;
                const hdr = document.querySelector('.masthead');
                const target = document.getElementById('commands');
                const hr = hdr.getBoundingClientRect();
                const tr = target.getBoundingClientRect();
                return {
                    hasClass: html.classList.contains('has-sticky-header'),
                    scrollPaddingTop: window.getComputedStyle(html).scrollPaddingTop,
                    headerPosition: window.getComputedStyle(hdr).position,
                    headerBottom: hr.bottom,
                    targetTop: tr.top,
                };
            }"""
        )
        assert mobile_info["hasClass"], "/try/#commands @ 375x812: expected has-sticky-header"
        assert mobile_info["scrollPaddingTop"] == "120px", (
            f"/try/#commands @ 375x812: expected scroll-padding-top 120px, got {mobile_info}"
        )
        assert mobile_info["headerPosition"] == "sticky", (
            f"/try/#commands @ 375x812: expected sticky .masthead, got {mobile_info}"
        )
        assert mobile_info["targetTop"] >= mobile_info["headerBottom"], (
            f"/try/#commands @ 375x812: #commands overlapped by .masthead: {mobile_info}"
        )
        if screenshots_dir is not None:
            page.screenshot(path=str(screenshots_dir / "site-try-commands-375x812.png"))
        page.close()

        # 2. Short viewports (<= 400px height) must unstick .masthead and reset scroll-padding-top
        for width, height in ((1280, 400), (375, 400)):
            short_page = browser.new_page(viewport={"width": width, "height": height})
            short_page.goto(f"http://127.0.0.1:{site_port}/try/", wait_until="load")
            short_info = short_page.evaluate(
                """() => {
                    const html = document.documentElement;
                    const hdr = document.querySelector('.masthead');
                    return {
                        scrollPaddingTop: window.getComputedStyle(html).scrollPaddingTop,
                        headerPosition: window.getComputedStyle(hdr).position,
                    };
                }"""
            )
            assert short_info["headerPosition"] == "static", (
                f"/try/ @ {width}x{height}: expected static .masthead, got {short_info}"
            )
            assert short_info["scrollPaddingTop"] == "0px", (
                f"/try/ @ {width}x{height}: expected scroll-padding-top 0px, got {short_info}"
            )
            short_page.close()


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    with serve_prototypes() as port:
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
                _check_mobile_menu_narrow_viewport(browser, port, rel_path, screenshots_dir)
                print(f"PASS {rel_path} @ 320x640: mobile menu offset sync, focusout collapse, Escape & resize verified")

            _check_tryit_install_pre_keyboard(browser, port, screenshots_dir)
            print("PASS TryIt.html @ 320x640 & 375x812: pre.ord-pre Tab focus, :focus-visible ring, and ArrowRight scroll verified")

            _check_workbench_sticky_header(browser, port)
            print("PASS index.html: sticky-header scroll-padding (100px desktop, 0px @ <=960px & <=400px height) and .unified-header unstick verified")

            _check_site_masthead_scroll_padding_and_unstick(browser, screenshots_dir)
            print("PASS site /try/#commands @ 375x812 clears .masthead (120px) and .masthead unsticks at <=400px height")

            browser.close()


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
