#!/usr/bin/env python3
"""Playwright verification for OrdFocusManager across all ten keyboard focus-preservation flows."""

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
                dataConflictId: el.getAttribute('data-conflict-id'),
                dataProofId: el.getAttribute('data-proof-id'),
                dataChangeId: el.getAttribute('data-change-id'),
                dataRowAction: el.getAttribute('data-row-action'),
                dataHunkEditor: el.getAttribute('data-hunk-editor'),
                dataHunkAction: el.getAttribute('data-hunk-action'),
                dataFilePath: el.getAttribute('data-file-path'),
                dataFile: el.getAttribute('data-file'),
                dataStageCheckbox: el.getAttribute('data-stage-checkbox'),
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
            typeof window.OrdFocusManager.moveFocusSafely === 'function'
        )"""
    )
    assert loaded, f"{label}: window.OrdFocusManager not loaded"


def activate_with_keyboard(page, locator, key: str = "Enter") -> dict[str, object]:
    """Focus a control via keyboard modality (Tab/focus) and activate with Enter or Space."""
    # Trigger keyboard modality before focusing target so :focus-visible matches faithfully.
    page.keyboard.press("Tab")
    locator.focus()
    page.keyboard.press(key)
    return get_active_info(page)


def verify_core_suite(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
    assert_focus_manager_loaded(page, "index.html")

    # Flow 1: Conflict Queue (.queue-item-btn) preserves focus on Enter
    second_conflict = page.locator("#conflict-queue-list .queue-item-btn").nth(1)
    conflict_id = second_conflict.get_attribute("data-conflict-id")
    assert conflict_id, "Expected second conflict queue button to have data-conflict-id"
    info = activate_with_keyboard(page, second_conflict, "Enter")
    assert not info["isBody"], f"Conflict Queue dropped focus to BODY: {info}"
    assert info["dataConflictId"] == conflict_id, f"Expected focus on conflict {conflict_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on conflict queue button: {info}"

    # Switch back to first conflict (which has multiple hunks) for Flow 2
    first_conflict = page.locator("#conflict-queue-list .queue-item-btn").nth(0)
    activate_with_keyboard(page, first_conflict, "Enter")

    # Flow 2: Non-active .hunk-card editor preserves focus and caret offset
    editor_1 = page.locator('[data-hunk-editor="1"]')
    assert editor_1.count() == 1, "Expected second hunk editor in Conflict Resolver"
    caret_before = page.evaluate(
        """() => {
            const editor = document.querySelector('[data-hunk-editor="1"]');
            editor.focus();
            const textNode = editor.firstChild;
            const offset = textNode && textNode.nodeValue ? Math.min(5, textNode.nodeValue.length) : 0;
            const range = document.createRange();
            if (textNode) {
                range.setStart(textNode, offset);
                range.setEnd(textNode, offset);
            } else {
                range.setStart(editor, 0);
                range.setEnd(editor, 0);
            }
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
            return offset;
        }"""
    )
    editor_1.dispatch_event("click")
    info = get_active_info(page)
    assert not info["isBody"], f"Conflict Resolver hunk switch dropped focus to BODY: {info}"
    assert info["dataHunkEditor"] == "1", f"Expected focus on [data-hunk-editor='1'], got {info}"
    caret_after = page.evaluate(
        """() => {
            const editor = document.querySelector('[data-hunk-editor="1"]');
            const sel = window.getSelection();
            if (!sel || sel.rangeCount === 0) return null;
            const r = sel.getRangeAt(0);
            const pre = document.createRange();
            pre.selectNodeContents(editor);
            pre.setEnd(r.startContainer, r.startOffset);
            return pre.toString().length;
        }"""
    )
    assert caret_after == caret_before, f"Expected caret offset {caret_before}, got {caret_after}"

    # Flow 3: Git Bridge row actions (preview-import, re-park -> preview-import fallback, inspect-diff)
    page.locator('button.nav-tab[data-view="git-bridge"]').click()

    preview_btn = page.locator('button[data-change-id="ord-change-7c1b"][data-row-action="preview-import"]')
    info = activate_with_keyboard(page, preview_btn, "Enter")
    assert not info["isBody"], f"Git Bridge preview-import dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-7c1b" and info["dataRowAction"] == "preview-import", (
        f"Expected focus on preview-import button, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on preview-import: {info}"

    repark_btn = page.locator('button[data-change-id="ord-change-3e90"][data-row-action="re-park"]')
    info = activate_with_keyboard(page, repark_btn, "Enter")
    assert not info["isBody"], f"Git Bridge re-park dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-3e90" and info["dataRowAction"] == "preview-import", (
        f"Expected re-park fallback to preview-import on same row, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after re-park fallback: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-git-bridge-repark.png"), full_page=False)

    inspect_btn = page.locator('button[data-change-id="ord-change-7c1b"][data-row-action="inspect-diff"]')
    info = activate_with_keyboard(page, inspect_btn, "Enter")
    assert not info["isBody"], f"Git Bridge inspect-diff dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-7c1b" and info["dataRowAction"] == "inspect-diff", (
        f"Expected focus on inspect-diff button, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on inspect-diff: {info}"

    # Flow 4: Offline Proofs queue (.queue-item-btn) preserves focus on Enter
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    second_proof = page.locator("#proof-bundles-list .queue-item-btn").nth(1)
    proof_id = second_proof.get_attribute("data-proof-id")
    assert proof_id, "Expected second proof bundle button to have data-proof-id"
    info = activate_with_keyboard(page, second_proof, "Enter")
    assert not info["isBody"], f"Offline Proofs queue dropped focus to BODY: {info}"
    assert info["dataProofId"] == proof_id, f"Expected focus on proof {proof_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on Offline Proofs button: {info}"

    # Flow 5: CLI drawer & Settings popover return focus to toggle buttons
    activate_with_keyboard(page, page.locator("#toggle-cli-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#close-cli-btn"), "Enter")
    assert info["id"] == "toggle-cli-btn", f"Expected #close-cli-btn to return focus to #toggle-cli-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-cli-btn: {info}"

    activate_with_keyboard(page, page.locator("#toggle-settings-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#close-settings-btn"), "Enter")
    assert info["id"] == "toggle-settings-btn", (
        f"Expected #close-settings-btn to return focus to #toggle-settings-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-settings-btn: {info}"

    activate_with_keyboard(page, page.locator("#toggle-settings-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#reset-fixtures-btn"), "Enter")
    assert info["id"] == "toggle-settings-btn", (
        f"Expected #reset-fixtures-btn to return focus to #toggle-settings-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-settings-btn after reset: {info}"

    assert not console_errors, f"index.html console errors: {console_errors}"
    assert not page_errors, f"index.html page errors: {page_errors}"
    page.close()


def verify_home_workbench(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")
    assert_focus_manager_loaded(page, "Home.html")

    # Flow 6a: Stage Hunk preserves focus on #btn-stage-hunk
    info = activate_with_keyboard(page, page.locator("#btn-stage-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-stage-hunk dropped focus to BODY: {info}"
    assert info["id"] == "btn-stage-hunk" and info["dataHunkAction"] == "stage", (
        f"Expected focus on #btn-stage-hunk, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-stage-hunk: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-home-stage-hunk.png"), full_page=False)

    # Flow 6b: Revert Hunk preserves focus on #btn-revert-hunk
    info = activate_with_keyboard(page, page.locator("#btn-revert-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-revert-hunk dropped focus to BODY: {info}"
    assert info["id"] == "btn-revert-hunk" and info["dataHunkAction"] == "revert", (
        f"Expected focus on #btn-revert-hunk, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-revert-hunk: {info}"

    # Verify migrated renderFileTree still preserves focus on both file button and stage checkbox
    file_btn = page.locator("#file-tree-list .file-select-btn").nth(1)
    file_path = file_btn.get_attribute("data-file")
    info = activate_with_keyboard(page, file_btn, "Enter")
    assert info["dataFile"] == file_path, f"Expected file tree button focus on {file_path}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on file-select-btn: {info}"

    checkbox = page.locator("#file-tree-list .stage-checkbox").nth(0)
    cb_path = checkbox.get_attribute("data-stage-checkbox")
    info = activate_with_keyboard(page, checkbox, "Space")
    assert info["dataStageCheckbox"] == cb_path, f"Expected checkbox focus on {cb_path}, got {info}"

    assert not console_errors, f"Home.html console errors: {console_errors}"
    assert not page_errors, f"Home.html page errors: {page_errors}"
    page.close()


def verify_action_log_workbench(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/action-log-workbench/index.html", wait_until="load")
    assert_focus_manager_loaded(page, "action-log-workbench/index.html")

    # Flow 7: Diff file switcher preserves focus on activated .diff-file-btn
    second_file = page.locator('#diff-file-switcher .diff-file-btn[data-file-path="src/auth/session.rs"]')
    assert second_file.count() == 1, "Expected .diff-file-btn with data-file-path='src/auth/session.rs'"
    info = activate_with_keyboard(page, second_file, "Enter")
    assert not info["isBody"], f"Action Log .diff-file-btn dropped focus to BODY: {info}"
    assert info["dataFilePath"] == "src/auth/session.rs", f"Expected focus on session.rs diff button, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on .diff-file-btn: {info}"

    # Flow 8: #cancel-undo-btn hides #dry-run-panel and returns focus to #preview-undo-btn
    activate_with_keyboard(page, page.locator("#preview-undo-btn"), "Enter")
    assert page.locator("#dry-run-panel").is_visible()
    info = activate_with_keyboard(page, page.locator("#cancel-undo-btn"), "Enter")
    assert not page.locator("#dry-run-panel").is_visible()
    assert not info["isBody"], f"#cancel-undo-btn dropped focus to BODY: {info}"
    assert info["id"] == "preview-undo-btn", f"Expected focus on #preview-undo-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #preview-undo-btn: {info}"

    # Flow 9: #confirm-undo-btn disables itself and moves focus to #cancel-undo-btn
    activate_with_keyboard(page, page.locator("#preview-undo-btn"), "Enter")
    assert page.locator("#dry-run-panel").is_visible()
    info = activate_with_keyboard(page, page.locator("#confirm-undo-btn"), "Enter")
    assert page.locator("#confirm-undo-btn").is_disabled()
    assert not info["isBody"], f"#confirm-undo-btn dropped focus to BODY: {info}"
    assert info["id"] == "cancel-undo-btn", f"Expected focus on #cancel-undo-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #cancel-undo-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-action-log-undo.png"), full_page=False)

    # Flow 10: #reset-filters-btn hides #empty-stream and moves focus to first visible .action-card-select
    page.locator(".filter-pill[data-filter='human']").click()
    page.locator("button.tree-node[data-node='agent:refactor-bot']").click()
    assert page.locator("#empty-stream").is_visible()
    info = activate_with_keyboard(page, page.locator("#reset-filters-btn"), "Enter")
    assert not page.locator("#empty-stream").is_visible()
    assert not info["isBody"], f"#reset-filters-btn dropped focus to BODY: {info}"
    assert info["className"] and "action-card-select" in info["className"], (
        f"Expected focus on first visible .action-card-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .action-card-select: {info}"

    assert not console_errors, f"action-log-workbench console errors: {console_errors}"
    assert not page_errors, f"action-log-workbench page errors: {page_errors}"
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
            verify_core_suite(browser, port, screenshots_dir)
            verify_home_workbench(browser, port, screenshots_dir)
            verify_action_log_workbench(browser, port, screenshots_dir)
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: all 10 keyboard focus-preservation and overlay-return flows succeeded across 3 workbenches.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
