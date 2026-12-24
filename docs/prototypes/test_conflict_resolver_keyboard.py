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
    "action-log-workbench/index.html",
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

            # 1. Conflict Resolver (index.html) topbar focus rings and 3-way .diff-code panes
            page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")

            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "index.html has horizontal overflow at 1280x800"

            # Verify Tab reaches topbar controls with visible 2px #2151DA outline
            topbar_count = page.locator(".topbar a, .topbar button").count()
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

            # Tab sequentially from the last hunk-nav button through all three .diff-code panes
            page.locator("#next-hunk-btn").focus()
            for idx, expected_label in enumerate(expected_labels):
                page.keyboard.press("Tab")
                pane_focus = page.evaluate(
                    """() => {
                        const el = document.activeElement;
                        if (!el) return null;
                        const style = window.getComputedStyle(el);
                        return {
                            isDiffCode: el.classList.contains('diff-code'),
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
                assert pane_focus is not None and pane_focus["isDiffCode"], (
                    f"Expected Tab to focus .diff-code #{idx}, got {pane_focus}"
                )
                assert pane_focus["ariaLabel"] == expected_label, (
                    f"Expected aria-label {expected_label!r}, got {pane_focus}"
                )
                assert pane_focus["outlineStyle"] == "solid", (
                    f"Expected solid focus ring on .diff-code #{idx}, got {pane_focus}"
                )
                assert pane_focus["outlineWidth"] == "2px", (
                    f"Expected 2px focus ring on .diff-code #{idx}, got {pane_focus}"
                )
                assert pane_focus["outlineColor"] == "rgb(33, 81, 218)", (
                    f"Expected #2151DA focus ring on .diff-code #{idx}, got {pane_focus}"
                )
                assert pane_focus["outlineOffset"] == "-2px", (
                    f"Expected inset -2px outline-offset on .diff-code #{idx}, got {pane_focus}"
                )
                if idx == 1 and screenshots_dir is not None:
                    screenshots_dir.mkdir(parents=True, exist_ok=True)
                    page.screenshot(
                        path=str(screenshots_dir / "conflict-resolver-diff-focus.png"),
                        full_page=False,
                    )
                if pane_focus["scrollWidth"] > pane_focus["clientWidth"]:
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

            # 2. Run keyboard audit across all 5 prototype pages (100% pass rate)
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
