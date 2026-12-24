#!/usr/bin/env python3
"""Playwright 1280x800 verification for the three-column Action Log workbench."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
PROTOTYPES_ROOT = ROOT.parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def wait_for_live_text(page, selector: str, expected_substring: str) -> str:
    page.wait_for_function(
        """([sel, needle]) => {
            const el = document.querySelector(sel);
            return Boolean(el && el.textContent && el.textContent.includes(needle));
        }""",
        arg=[selector, expected_substring],
        timeout=3000,
    )
    return page.locator(selector).text_content() or ""


def run_verification(screenshots_dir: Path | None) -> None:
    handler = partial(QuietHandler, directory=str(PROTOTYPES_ROOT))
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
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/action-log-workbench/index.html", wait_until="load")

            # Verify zero horizontal overflow at 1280x800
            overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
            assert not overflow, "Page has horizontal overflow at 1280x800"

            # Verify skip link on first Tab press and Enter moves focus to main#main-content
            page.keyboard.press("Tab")
            skip_info = page.evaluate(
                """() => {
                    const el = document.activeElement;
                    if (!el) return null;
                    const rect = el.getBoundingClientRect();
                    return {
                        tag: el.tagName,
                        className: el.className,
                        href: el.getAttribute('href'),
                        width: rect.width,
                        height: rect.height,
                    };
                }"""
            )
            assert skip_info is not None and "skip-link" in skip_info["className"], (
                f"Expected first Tab to focus .skip-link, got {skip_info}"
            )
            assert skip_info["href"] == "#main-content", f"Unexpected skip-link href: {skip_info}"
            assert skip_info["width"] > 40 and skip_info["height"] > 20, (
                f"Expected focused .skip-link to be visible, got {skip_info}"
            )
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "workbench-skip-link.png"), full_page=False)

            page.keyboard.press("Enter")
            focused_main = page.evaluate(
                "() => ({ tag: document.activeElement?.tagName, id: document.activeElement?.id })"
            )
            assert focused_main == {"tag": "MAIN", "id": "main-content"}, (
                f"Expected Enter on skip-link to focus main#main-content, got {focused_main}"
            )

            # Verify structural landmarks, heading order, and button phrasing invariants
            structure = page.evaluate(
                """() => ({
                    asideInMain: document.querySelectorAll('main aside').length,
                    linklessNavs: Array.from(document.querySelectorAll('nav')).filter(
                        (n) => n.querySelectorAll('a[href], button').length === 0
                    ).length,
                    divInButton: document.querySelectorAll('button div').length,
                    headings: Array.from(document.querySelectorAll('h1,h2,h3,h4,h5,h6')).map(
                        (h) => Number(h.tagName.slice(1))
                    ),
                })"""
            )
            assert structure["asideInMain"] == 0, f"Unexpected <aside> inside <main>: {structure}"
            assert structure["linklessNavs"] == 0, f"Unexpected linkless <nav>: {structure}"
            assert structure["divInButton"] == 0, f"Unexpected <div> inside <button>: {structure}"
            assert structure["headings"][0] == 1 and structure["headings"].count(1) == 1, (
                f"Expected single <h1> before all other headings, got {structure['headings']}"
            )

            # Verify default three-column geometry
            widths = page.evaluate(
                """() => ({
                    left: document.querySelector('.left-rail').getBoundingClientRect().width,
                    center: document.querySelector('.center-stream').getBoundingClientRect().width,
                    right: document.querySelector('.right-inspector').getBoundingClientRect().width
                })"""
            )
            assert abs(widths["left"] - 240) <= 1, f"Expected 240px left rail, got {widths['left']}"
            assert abs(widths["center"] - 460) <= 1, f"Expected 460px center column, got {widths['center']}"
            assert widths["right"] >= 520, f"Expected >=520px right inspector, got {widths['right']}"

            # Initial state: 3 events visible, #4091 selected, dry-run panel hidden
            assert page.locator("#stream-count").text_content() == "3 events"
            assert page.locator("#inspector-action-id").text_content() == "#4091"
            assert page.locator("#diff-filename").text_content() == "src/auth/token.rs"
            assert not page.locator("#dry-run-panel").is_visible()

            # Shared OrdLiveAnnouncer regions mounted on load, silent before user interaction, no duplicate inline live regions
            assert page.locator('#ord-live-status[role="status"][aria-live="polite"][aria-atomic="true"]').count() == 1
            assert page.locator('#ord-live-alert[role="alert"][aria-live="assertive"][aria-atomic="true"]').count() == 1
            page.wait_for_timeout(100)
            assert (page.locator("#ord-live-status").text_content() or "") == ""
            assert (page.locator("#ord-live-alert").text_content() or "") == ""
            assert page.locator("#undo-feedback").get_attribute("aria-live") is None
            assert page.locator("#undo-feedback").get_attribute("role") != "status"
            assert page.locator("#proof-run-status").get_attribute("aria-live") is None
            assert page.locator("#proof-run-status").get_attribute("role") != "status"

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "workbench-default.png"), full_page=False)

            # 1. Clicking agent:refactor-bot filters the stream and highlights active warrant scope
            agent_node = page.locator("button.tree-node[data-node='agent:refactor-bot']")
            agent_node.click()
            assert agent_node.get_attribute("aria-pressed") == "true"
            assert page.locator("#stream-count").text_content() == "1 event"
            wait_for_live_text(page, "#ord-live-status", "Showing 1 action log event.")
            assert page.locator(".action-card[data-id='4091']").is_visible()
            assert not page.locator(".action-card[data-id='4092']").is_visible()
            assert not page.locator(".action-card[data-id='4090']").is_visible()

            # Reset tree filter by clicking agent:refactor-bot again
            agent_node.click()
            assert page.locator("#stream-count").text_content() == "3 events"
            wait_for_live_text(page, "#ord-live-status", "Showing 3 action log events.")

            # 2. Clicking #4092 then #4091 updates the right-hand diff pane
            page.locator(".action-card[data-id='4092']").click()
            assert page.locator("#inspector-action-id").text_content() == "#4092"
            assert page.locator("#diff-filename").text_content() == "src/auth/cookie.rs"
            assert page.locator("#diff-lines").get_attribute("aria-label") == "File diff code for src/auth/cookie.rs"

            page.locator(".action-card[data-id='4091']").click()
            assert page.locator("#inspector-action-id").text_content() == "#4091"
            assert page.locator("#diff-filename").text_content() == "src/auth/token.rs"
            assert page.locator("#tab-btn-diffs").text_content() == "File Diffs (2)"

            # 2b. Verify #diff-lines is keyboard-focusable with region landmark, unclipped focus ring, and Arrow scrolling
            diff_lines = page.locator("#diff-lines")
            assert diff_lines.get_attribute("tabindex") == "0"
            assert diff_lines.get_attribute("role") == "region"
            assert diff_lines.get_attribute("aria-label") == "File diff code for src/auth/token.rs"

            # Tab from the last file-switcher button directly into #diff-lines
            page.locator("#diff-file-switcher button").last.focus()
            page.keyboard.press("Tab")
            diff_focus = page.evaluate(
                """() => {
                    const el = document.activeElement;
                    if (!el) return null;
                    const style = window.getComputedStyle(el);
                    return {
                        id: el.id,
                        outlineStyle: style.outlineStyle,
                        outlineWidth: style.outlineWidth,
                        outlineColor: style.outlineColor,
                        outlineOffset: style.outlineOffset,
                        scrollWidth: el.scrollWidth,
                        clientWidth: el.clientWidth,
                    };
                }"""
            )
            assert diff_focus is not None and diff_focus["id"] == "diff-lines", (
                f"Expected Tab from file switcher to focus #diff-lines, got {diff_focus}"
            )
            assert diff_focus["outlineStyle"] == "solid", f"Expected solid focus ring on #diff-lines, got {diff_focus}"
            assert diff_focus["outlineWidth"] == "2px", f"Expected 2px focus ring on #diff-lines, got {diff_focus}"
            assert diff_focus["outlineColor"] == "rgb(33, 81, 218)", (
                f"Expected #2151DA focus ring on #diff-lines, got {diff_focus}"
            )
            assert diff_focus["outlineOffset"] == "-2px", (
                f"Expected inset -2px outline-offset on #diff-lines inside overflow:hidden card, got {diff_focus}"
            )
            assert diff_focus["scrollWidth"] > diff_focus["clientWidth"], (
                f"Expected #diff-lines to overflow horizontally for scroll test, got {diff_focus}"
            )

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-diff-focus.png"), full_page=False)

            scroll_before = page.evaluate("document.getElementById('diff-lines').scrollLeft")
            page.keyboard.press("ArrowRight")
            page.keyboard.press("ArrowRight")
            page.wait_for_function(
                "(prev) => document.getElementById('diff-lines').scrollLeft > prev",
                arg=scroll_before,
                timeout=3000,
            )
            scroll_after = page.evaluate("document.getElementById('diff-lines').scrollLeft")
            assert scroll_after > scroll_before, (
                f"Expected ArrowRight to scroll #diff-lines horizontally: before={scroll_before}, after={scroll_after}"
            )
            page.keyboard.press("ArrowLeft")
            page.keyboard.press("ArrowLeft")
            page.wait_for_function(
                "(prev) => document.getElementById('diff-lines').scrollLeft < prev",
                arg=scroll_after,
                timeout=3000,
            )
            scroll_back = page.evaluate("document.getElementById('diff-lines').scrollLeft")
            assert scroll_back < scroll_after, (
                f"Expected ArrowLeft to scroll #diff-lines back: after={scroll_after}, back={scroll_back}"
            )

            # 3. Clicking Preview Undo Run #8f2a displays the dry-run file impact panel
            preview_btn = page.locator("#preview-undo-btn")
            preview_btn.click()
            assert preview_btn.get_attribute("aria-expanded") == "true"
            assert page.locator("#dry-run-panel").is_visible()
            assert "2 files restored, #4092 preserved" in (page.locator("#dry-run-panel").text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-dry-run.png"), full_page=False)

            # Confirm undo updates #4091 simulated state without mutating #4092
            card_4092_before = page.locator(".action-card[data-id='4092']").text_content()
            page.locator("#confirm-undo-btn").click()
            assert page.locator("#undo-feedback").is_visible()
            wait_for_live_text(page, "#ord-live-status", "ord undo --run 8f2a")
            assert page.locator("#confirm-undo-btn").is_disabled()
            assert "Reverted" in (page.locator("#card-4091-badge").text_content() or "")
            assert page.locator(".action-card[data-id='4092']").text_content() == card_4092_before

            # 4. Offline Proof and Warrant Scope tabs
            page.locator("#tab-btn-proof").click()
            assert page.locator("#tab-proof").is_visible()
            proof_text = page.locator("#tab-proof").text_content() or ""
            assert "PCC Receipt Hash" in proof_text
            assert "ML-DSA-87 + ECDSA P-384 Signature Status" in proof_text
            assert "Local-Only Verification Timestamp" in proof_text
            assert "ord proof verify" in proof_text

            page.locator("#reverify-proof-btn").click()
            assert page.locator("#proof-run-status").is_visible()
            wait_for_live_text(page, "#ord-live-status", "Local check #1 passed")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-offline-proof.png"), full_page=False)

            page.locator("#tab-btn-warrant").click()
            assert page.locator("#tab-warrant").is_visible()
            assert "src/auth/*" in (page.locator("#warrant-paths").text_content() or "")

            # 5. Actor filter pills (Human / Agent / All) and empty-stream + reset announcement
            page.locator(".filter-pill[data-filter='agent']").click()
            assert page.locator("#stream-count").text_content() == "1 event"
            wait_for_live_text(page, "#ord-live-status", "Showing 1 action log event.")
            human_pill = page.locator(".filter-pill[data-filter='human']")
            human_pill.click()
            assert page.locator("#stream-count").text_content() == "2 events"
            wait_for_live_text(page, "#ord-live-status", "Showing 2 action log events.")

            # Combine Human filter + agent:refactor-bot node to trigger empty state without shifting focus
            agent_node.click()
            assert page.locator("#stream-count").text_content() == "0 events"
            assert page.locator("#empty-stream").is_visible()
            wait_for_live_text(page, "#ord-live-status", "No action log events match the current filter.")
            assert page.evaluate("document.activeElement && document.activeElement.getAttribute('data-node')") == "agent:refactor-bot"

            # Reset filters restores all 3 events and announces restored count
            page.locator("#reset-filters-btn").click()
            assert page.locator("#stream-count").text_content() == "3 events"
            assert not page.locator("#empty-stream").is_visible()
            wait_for_live_text(page, "#ord-live-status", "Filters reset. Showing 3 action log events.")

            # 6. Selecting #4090 syncs #topbar-verify-label, and #topbar-verify-btn opens #tab-proof & focuses #tab-btn-proof
            page.locator(".action-card[data-id='4090']").click()
            assert page.locator("#topbar-verify-label").text_content() == "Offline Verified · #4090"
            page.locator("#tab-btn-diffs").click()
            assert not page.locator("#tab-proof").is_visible()
            page.locator("#topbar-verify-btn").click()
            assert page.locator("#tab-proof").is_visible()
            focused_id = page.evaluate("document.activeElement?.id")
            assert focused_id == "tab-btn-proof", (
                f"Expected #topbar-verify-btn click to focus #tab-btn-proof, got {focused_id!r}"
            )
            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "workbench-4090-verify-focus.png"), full_page=False)

            # 7. Fluid grid reflow across mid-width (1219, 1024, 961) and stacked (960, 320) viewports
            for vw in (1219, 1024, 961, 960, 320):
                rpage = browser.new_page(viewport={"width": vw, "height": 800})
                rpage.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                rpage.on("pageerror", lambda err: page_errors.append(str(err)))
                rpage.goto(f"http://127.0.0.1:{port}/action-log-workbench/index.html", wait_until="load")

                layout = rpage.evaluate(
                    """() => {
                        const l = document.querySelector('.left-rail').getBoundingClientRect();
                        const c = document.querySelector('.center-stream').getBoundingClientRect();
                        const r = document.querySelector('.right-inspector').getBoundingClientRect();
                        return {
                            vw: window.innerWidth,
                            sw: document.documentElement.scrollWidth,
                            ly: Math.round(l.y),
                            cy: Math.round(c.y),
                            ry: Math.round(r.y),
                            rRight: Math.round(r.right),
                        };
                    }"""
                )
                assert layout["sw"] == vw, f"Horizontal overflow at {vw}px: {layout}"
                assert layout["rRight"] <= vw, f".right-inspector clipped at {vw}px: {layout}"
                if vw >= 961:
                    assert layout["ly"] == layout["cy"] == layout["ry"], (
                        f"Expected three side-by-side columns at {vw}px, got {layout}"
                    )
                else:
                    assert layout["ly"] < layout["cy"] < layout["ry"], (
                        f"Expected stacked single column in DOM order at {vw}px, got {layout}"
                    )

                for tab_btn_id, action_btn_id, panel_id in (
                    ("#tab-btn-proof", "#reverify-proof-btn", "#tab-proof"),
                    ("#tab-btn-warrant", "#filter-by-warrant-btn", "#tab-warrant"),
                ):
                    rpage.locator(tab_btn_id).click()
                    bounds = rpage.evaluate(
                        """([btnSel, panelSel]) => {
                            const btn = document.querySelector(btnSel).getBoundingClientRect();
                            const dds = [...document.querySelectorAll(panelSel + ' dd')].map((el) => ({
                                id: el.id,
                                left: Math.round(el.getBoundingClientRect().left),
                                right: Math.round(el.getBoundingClientRect().right),
                            }));
                            return {
                                sw: document.documentElement.scrollWidth,
                                btnLeft: Math.round(btn.left),
                                btnRight: Math.round(btn.right),
                                dds,
                            };
                        }""",
                        [action_btn_id, panel_id],
                    )
                    assert bounds["sw"] == vw, f"Overflow on {panel_id} at {vw}px: {bounds}"
                    assert 0 <= bounds["btnLeft"] and bounds["btnRight"] <= vw, (
                        f"{action_btn_id} clipped at {vw}px: {bounds}"
                    )
                    for dd in bounds["dds"]:
                        assert 0 <= dd["left"] and dd["right"] <= vw, (
                            f"Inspector <dd> {dd['id']} clipped at {vw}px: {dd}"
                        )
                rpage.close()

            # 8. 200% text resize on 1280x800: .topbar and .btn variants must not clip
            for rel_url in ("action-log-workbench/index.html", "index.html"):
                tpage = browser.new_page(viewport={"width": 1280, "height": 800})
                tpage.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                tpage.on("pageerror", lambda err: page_errors.append(str(err)))
                tpage.goto(f"http://127.0.0.1:{port}/{rel_url}", wait_until="load")
                tpage.evaluate(
                    """() => {
                        document.querySelectorAll('*').forEach((el) => {
                            const fs = parseFloat(window.getComputedStyle(el).fontSize);
                            if (fs) el.dataset.origFs = String(fs);
                        });
                        document.querySelectorAll('*').forEach((el) => {
                            if (el.dataset.origFs) {
                                el.style.fontSize = (parseFloat(el.dataset.origFs) * 2) + 'px';
                            }
                        });
                    }"""
                )
                resize_check = tpage.evaluate(
                    """() => {
                        const tb = document.querySelector('.topbar');
                        const controls = [...document.querySelectorAll('.btn, .btn-sm, .btn-full, .btn-outline')]
                            .filter((el) => el.offsetParent !== null)
                            .map((el) => ({
                                cls: el.className,
                                sh: el.scrollHeight,
                                ch: el.clientHeight,
                                sw: el.scrollWidth,
                                cw: el.clientWidth,
                            }));
                        return {
                            topbar: {
                                sh: tb.scrollHeight,
                                ch: tb.clientHeight,
                                sw: tb.scrollWidth,
                                cw: tb.clientWidth,
                            },
                            clipped: controls.filter((c) => c.sh > c.ch + 1 || c.sw > c.cw + 1),
                        };
                    }"""
                )
                assert resize_check["topbar"]["sh"] <= resize_check["topbar"]["ch"] + 1, (
                    f".topbar vertical clip at 200% text resize on {rel_url}: {resize_check['topbar']}"
                )
                assert resize_check["topbar"]["sw"] <= resize_check["topbar"]["cw"] + 1, (
                    f".topbar horizontal clip at 200% text resize on {rel_url}: {resize_check['topbar']}"
                )
                assert not resize_check["clipped"], (
                    f"Button clipping at 200% text resize on {rel_url}: {resize_check['clipped']}"
                )
                tpage.close()

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: all Playwright 1280x800 workbench assertions succeeded.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Action Log workbench in Playwright.")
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
