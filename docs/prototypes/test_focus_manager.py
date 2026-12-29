#!/usr/bin/env python3
"""Playwright verification for OrdFocusManager across all core and extended keyboard focus flows."""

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
                dataJsonKey: el.getAttribute('data-json-key'),
                dataCheckKey: el.getAttribute('data-check-key'),
                dataRehearseCandidate: el.getAttribute('data-rehearse-candidate'),
                dataRehearseCell: el.getAttribute('data-rehearse-cell'),
                dataAgentRun: el.getAttribute('data-agent-run'),
                dataOplogId: el.getAttribute('data-oplog-id'),
                dataToggleKeyTrust: el.getAttribute('data-toggle-key-trust'),
                dataKeyRotate: el.getAttribute('data-key-rotate'),
                dataKeyExport: el.getAttribute('data-key-export'),
                dataKeyLabel: el.getAttribute('data-key-label'),
                dataSelectKeyBtn: el.getAttribute('data-select-key-btn'),
                tabindex: el.getAttribute('tabindex'),
                role: el.getAttribute('role'),
                ariaLabel: el.getAttribute('aria-label'),
                matchesFocusVisible: typeof el.matches === 'function' ? el.matches(':focus-visible') : false,
                dataCliEntryId: el.getAttribute('data-cli-entry-id'),
                dataCliAction: el.getAttribute('data-cli-action'),
                dataPrNumber: el.getAttribute('data-pr-number'),
                dataShelfId: el.getAttribute('data-shelf-id'),
                dataShelfControl: el.getAttribute('data-shelf-control'),
                dataWorkspaceName: el.getAttribute('data-workspace-name'),
                dataWorkspaceAction: el.getAttribute('data-workspace-action'),
                ariaExpanded: el.getAttribute('aria-expanded'),
                ariaPressed: el.getAttribute('aria-pressed'),
                hasIndicator: hasOutline || hasBoxShadow,
                outline: `${style.outlineStyle} ${style.outlineWidth} ${style.outlineColor}`,
                outlineOffset: style.outlineOffset,
                border: `${style.borderTopStyle} ${style.borderTopWidth} ${style.borderTopColor}`,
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

    page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#conflict-resolver")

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

    # Flow 2: Non-active .hunk-card textarea editor preserves focus and caret offset across re-render
    editor_1 = page.locator('textarea[data-hunk-editor="1"]')
    assert editor_1.count() == 1, "Expected second hunk textarea editor in Conflict Resolver"
    caret_before = page.evaluate(
        """() => {
            const editor = document.querySelector('textarea[data-hunk-editor="1"]');
            editor.focus();
            const offset = Math.min(5, (editor.value || '').length);
            editor.setSelectionRange(offset, offset);
            return offset;
        }"""
    )
    page.locator('.hunk-card[data-hunk-card-index="1"]').dispatch_event("click")
    info = get_active_info(page)
    assert not info["isBody"], f"Conflict Resolver hunk switch dropped focus to BODY: {info}"
    assert info["tag"] == "TEXTAREA" and info["dataHunkEditor"] == "1", (
        f"Expected focus on textarea[data-hunk-editor='1'], got {info}"
    )
    caret_after = page.evaluate(
        """() => {
            const editor = document.querySelector('textarea[data-hunk-editor="1"]');
            return editor ? { start: editor.selectionStart, end: editor.selectionEnd } : null;
        }"""
    )
    assert caret_after == {"start": caret_before, "end": caret_before}, (
        f"Expected caret offset {caret_before}, got {caret_after}"
    )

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

    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#working-copy")

    # Flow 6a: Revert Hunk preserves focus on #btn-revert-hunk
    info = activate_with_keyboard(page, page.locator("#btn-revert-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-revert-hunk dropped focus to BODY: {info}"
    assert info["id"] == "btn-revert-hunk" and info["dataHunkAction"] == "revert", (
        f"Expected focus on #btn-revert-hunk, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-revert-hunk: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-home-revert-hunk.png"), full_page=False)

    # Flow 6b: Restore Hunk preserves focus on #btn-revert-hunk
    info = activate_with_keyboard(page, page.locator("#btn-revert-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-revert-hunk (restore) dropped focus to BODY: {info}"
    assert info["id"] == "btn-revert-hunk" and info["dataHunkAction"] == "revert", (
        f"Expected focus on #btn-revert-hunk after restore, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-revert-hunk after restore: {info}"

    # Verify migrated renderFileTree still preserves focus on file selection buttons
    file_btn = page.locator("#file-tree-list .file-select-btn").nth(1)
    file_path = file_btn.get_attribute("data-file")
    info = activate_with_keyboard(page, file_btn, "Enter")
    assert info["dataFile"] == file_path, f"Expected file tree button focus on {file_path}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on file-select-btn: {info}"

    assert not console_errors, f"index.html#working-copy console errors: {console_errors}"
    assert not page_errors, f"index.html#working-copy page errors: {page_errors}"
    page.close()


def verify_action_log_workbench(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#action-log")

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

    assert not console_errors, f"index.html#action-log console errors: {console_errors}"
    assert not page_errors, f"index.html#action-log page errors: {page_errors}"
    page.close()


def verify_extended_views(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    # Flow 11: #offline-proofs check rows, JSON field buttons, and #toggle-signer-trust-btn
    page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#offline-proofs")

    check_row = page.locator("#proof-checks-list .proof-check-row").nth(1)
    check_key = check_row.get_attribute("data-check-key")
    assert check_key, "Expected proof check row to have data-check-key"
    info = activate_with_keyboard(page, check_row, "Enter")
    assert not info["isBody"], f"Offline Proofs check row dropped focus to BODY: {info}"
    assert info["dataCheckKey"] == check_key, f"Expected focus on check row {check_key}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on proof check row: {info}"

    json_btn = page.locator("#proof-json-viewer .json-field-btn").nth(2)
    json_key = json_btn.get_attribute("data-json-key")
    assert json_key, "Expected JSON field button to have data-json-key"
    info = activate_with_keyboard(page, json_btn, "Enter")
    assert not info["isBody"], f"Offline Proofs JSON field dropped focus to BODY: {info}"
    assert info["dataJsonKey"] == json_key, f"Expected focus on JSON field {json_key}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on JSON field button: {info}"

    trust_btn = page.locator("#toggle-signer-trust-btn")
    info = activate_with_keyboard(page, trust_btn, "Enter")
    assert not info["isBody"], f"#toggle-signer-trust-btn dropped focus to BODY: {info}"
    assert info["id"] == "toggle-signer-trust-btn", (
        f"Expected focus on #toggle-signer-trust-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-signer-trust-btn: {info}"

    # Flow 12: #rehearsal-matrix candidate checkboxes, matrix cells, and selected focus ring
    page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
    cand_cb = page.locator('#rehearsal-candidate-list input[data-rehearse-candidate]:not([disabled])').nth(0)
    cand_id = cand_cb.get_attribute("data-rehearse-candidate")
    assert cand_id, "Expected enabled candidate checkbox to have data-rehearse-candidate"
    info = activate_with_keyboard(page, cand_cb, "Space")
    assert not info["isBody"], f"Rehearsal candidate checkbox dropped focus to BODY: {info}"
    assert info["dataRehearseCandidate"] == cand_id, (
        f"Expected focus on candidate checkbox {cand_id}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on candidate checkbox: {info}"
    # Re-enable candidate so full matrix is active for cell tests
    cand_cb = page.locator(f'#rehearsal-candidate-list input[data-rehearse-candidate="{cand_id}"]')
    info = activate_with_keyboard(page, cand_cb, "Space")
    assert info["dataRehearseCandidate"] == cand_id, (
        f"Expected focus to remain on candidate checkbox {cand_id} after re-check, got {info}"
    )

    matrix_cell = page.locator("#rehearsal-matrix-table .matrix-cell-btn[data-rehearse-cell]").nth(1)
    cell_key = matrix_cell.get_attribute("data-rehearse-cell")
    assert cell_key, "Expected matrix cell button to have data-rehearse-cell"
    info = activate_with_keyboard(page, matrix_cell, "Enter")
    assert not info["isBody"], f"Rehearsal matrix cell dropped focus to BODY: {info}"
    assert info["dataRehearseCell"] == cell_key, (
        f"Expected focus on exact matrix cell {cell_key}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on selected matrix cell: {info}"

    matrix_style_check = page.evaluate(
        """(focusedCellKey) => {
            const selectedCells = Array.from(
                document.querySelectorAll('#rehearsal-matrix-table .matrix-cell-btn.is-selected')
            );
            const focused = selectedCells.find(
                (el) => el.getAttribute('data-rehearse-cell') === focusedCellKey
            );
            const unfocused = selectedCells.find(
                (el) => el.getAttribute('data-rehearse-cell') !== focusedCellKey
            );
            if (!focused || !unfocused) {
                return { ok: false, count: selectedCells.length };
            }
            const fStyle = window.getComputedStyle(focused);
            const uStyle = window.getComputedStyle(unfocused);
            return {
                ok: true,
                focusedMatchesFocusVisible: focused.matches(':focus-visible'),
                focusedOutline: `${fStyle.outlineStyle} ${fStyle.outlineWidth} ${fStyle.outlineColor}`,
                focusedOutlineOffset: fStyle.outlineOffset,
                focusedBorder: `${fStyle.borderTopStyle} ${fStyle.borderTopWidth} ${fStyle.borderTopColor}`,
                unfocusedOutline: `${uStyle.outlineStyle} ${uStyle.outlineWidth} ${uStyle.outlineColor}`,
                unfocusedOutlineOffset: uStyle.outlineOffset,
                unfocusedBorder: `${uStyle.borderTopStyle} ${uStyle.borderTopWidth} ${uStyle.borderTopColor}`,
            };
        }""",
        cell_key,
    )
    assert matrix_style_check["ok"], f"Expected 2 symmetric selected matrix cells: {matrix_style_check}"
    assert matrix_style_check["focusedMatchesFocusVisible"], (
        f"Expected focused selected matrix cell to match :focus-visible: {matrix_style_check}"
    )
    assert matrix_style_check["focusedOutline"] != matrix_style_check["unfocusedOutline"], (
        f"Selected focused cell outline must differ from unfocused selected cell: {matrix_style_check}"
    )
    assert not matrix_style_check["focusedOutline"].startswith("none "), (
        f"Focused selected matrix cell must have a visible outline: {matrix_style_check}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-rehearsal-matrix-selected.png"), full_page=False)

    # Flow 13: #agent-guardrails run rows and #agent-close-dead-btn focus handoff
    page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
    dead_run_btn = page.locator("#agent-run-list [data-agent-run]", has_text="dead").first
    dead_run_prefix = dead_run_btn.get_attribute("data-agent-run")
    assert dead_run_prefix, "Expected a dead agent run button in #agent-run-list"
    info = activate_with_keyboard(page, dead_run_btn, "Enter")
    assert not info["isBody"], f"Agent Guardrails run row dropped focus to BODY: {info}"
    assert info["dataAgentRun"] == dead_run_prefix, (
        f"Expected focus on dead agent run {dead_run_prefix}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on agent run row: {info}"

    close_dead_btn = page.locator("#agent-close-dead-btn")
    assert not close_dead_btn.is_disabled(), "Expected #agent-close-dead-btn to be enabled for dead run"
    info = activate_with_keyboard(page, close_dead_btn, "Enter")
    assert close_dead_btn.is_disabled(), "Expected #agent-close-dead-btn to disable after closing dead run"
    assert not info["isBody"], f"#agent-close-dead-btn dropped focus to BODY: {info}"
    assert info["dataAgentRun"] is not None or info["id"] == "agent-profile-select", (
        f"Expected focus handoff to selected run or #agent-profile-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after closing dead run: {info}"

    # Flow 14: #op-diff-evolog operation rows
    page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
    op_row = page.locator("#opdiff-op-list [data-oplog-id]").nth(1)
    op_id = op_row.get_attribute("data-oplog-id")
    assert op_id, "Expected operation row to have data-oplog-id"
    info = activate_with_keyboard(page, op_row, "Enter")
    assert not info["isBody"], f"Op Diff operation row dropped focus to BODY: {info}"
    assert info["dataOplogId"] == op_id, f"Expected focus on operation row {op_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on operation row: {info}"

    # Flow 15: #key-trust-blame trust toggles, focus fallbacks, and focusable manifest preview
    page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
    key_btn = page.locator("#key-trust-list [data-toggle-key-trust]").nth(0)
    key_id = key_btn.get_attribute("data-toggle-key-trust")
    assert key_id, "Expected key trust button to have data-toggle-key-trust"
    info = activate_with_keyboard(page, key_btn, "Enter")
    assert not info["isBody"], f"Key Trust toggle button dropped focus to BODY: {info}"
    assert info["dataToggleKeyTrust"] == key_id, f"Expected focus on key trust button {key_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on key trust button: {info}"

    # Row Rotate button hands off focus to the newly created active [data-key-rotate] button
    rotate_btn = page.locator("#key-trust-list button[data-key-rotate]").first
    old_rotate_id = rotate_btn.get_attribute("data-key-rotate")
    assert old_rotate_id, "Expected active key row to have data-key-rotate"
    info = activate_with_keyboard(page, rotate_btn, "Enter")
    assert not info["isBody"], f"Row Rotate button dropped focus to BODY: {info}"
    assert info["dataKeyRotate"] and info["dataKeyRotate"] != old_rotate_id, (
        f"Expected focus handoff to new active [data-key-rotate], got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after row Rotate: {info}"

    # Row Revoke button hands off focus to same row's Export or Label button
    revoke_row_btn = page.locator("#key-trust-list button[data-key-revoke]").first
    revoked_row_id = revoke_row_btn.get_attribute("data-key-revoke")
    assert revoked_row_id, "Expected revocable key row to have data-key-revoke"
    info = activate_with_keyboard(page, revoke_row_btn, "Enter")
    assert not info["isBody"], f"Row Revoke button dropped focus to BODY: {info}"
    assert info["dataKeyExport"] == revoked_row_id or info["dataKeyLabel"] == revoked_row_id, (
        f"Expected focus handoff to Export/Label for revoked key {revoked_row_id}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after row Revoke: {info}"

    # Lifecycle bar #key-revoke-btn disables on activation and hands off focus to #key-export-btn
    second_revocable_id = page.locator("#key-trust-list button[data-key-revoke]").first.get_attribute("data-key-revoke")
    assert second_revocable_id, "Expected another revocable key row for #key-revoke-btn test"
    activate_with_keyboard(
        page,
        page.locator(f'#key-trust-list button[data-select-key-btn="{second_revocable_id}"]'),
        "Enter",
    )
    lifecycle_revoke_btn = page.locator("#key-revoke-btn")
    assert not lifecycle_revoke_btn.is_disabled(), "Expected #key-revoke-btn to be enabled for selected non-active key"
    info = activate_with_keyboard(page, lifecycle_revoke_btn, "Enter")
    assert lifecycle_revoke_btn.is_disabled(), "Expected #key-revoke-btn to disable after revoking selected key"
    assert not info["isBody"], f"#key-revoke-btn dropped focus to BODY: {info}"
    assert info["id"] == "key-export-btn", f"Expected focus handoff to #key-export-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator after #key-revoke-btn: {info}"

    # #key-manifest-preview is a focusable region, scrolls via keyboard, and passes scrollable-region-focusable
    dryrun_btn = page.locator("#key-import-dryrun-btn")
    activate_with_keyboard(page, dryrun_btn, "Enter")
    export_btn = page.locator("#key-export-btn")
    export_btn.focus()
    page.keyboard.press("Tab")
    info = get_active_info(page)
    assert not info["isBody"], f"Tab from #key-export-btn dropped focus to BODY: {info}"
    assert info["id"] == "key-manifest-preview", f"Expected Tab focus on #key-manifest-preview, got {info}"
    assert info["tabindex"] == "0" and info["role"] == "region" and info["ariaLabel"] == "Trust manifest preview", (
        f"Expected focusable region attributes on #key-manifest-preview, got {info}"
    )
    assert info["matchesFocusVisible"], f"Expected :focus-visible on #key-manifest-preview, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #key-manifest-preview: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#key-lifecycle-bar").scroll_into_view_if_needed()
        page.screenshot(path=str(screenshots_dir / "focus-key-manifest-preview.png"), full_page=False)

    scroll_before = page.evaluate("() => document.getElementById('key-manifest-preview').scrollTop")
    page.keyboard.press("ArrowDown")
    page.wait_for_function(
        "(prev) => document.getElementById('key-manifest-preview').scrollTop > prev",
        arg=scroll_before,
        timeout=3000,
    )
    scroll_after = page.evaluate("() => document.getElementById('key-manifest-preview').scrollTop")
    assert scroll_after > scroll_before, (
        f"Expected ArrowDown to scroll #key-manifest-preview (before={scroll_before}, after={scroll_after})"
    )

    for vp_w, vp_h in [(1280, 800), (375, 812), (320, 640)]:
        page.set_viewport_size({"width": vp_w, "height": vp_h})
        manifest_audit = page.evaluate(
            """() => {
                const el = document.getElementById('key-manifest-preview');
                if (!el) return { found: false };
                const style = window.getComputedStyle(el);
                const overflowX = style.overflowX === 'auto' || style.overflowX === 'scroll';
                const overflowY = style.overflowY === 'auto' || style.overflowY === 'scroll';
                const scrollsX = overflowX && el.scrollWidth > el.clientWidth + 1;
                const scrollsY = overflowY && el.scrollHeight > el.clientHeight + 1;
                const focusableSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
                const isFocusable = el.matches(focusableSel);
                return { found: true, scrollsX, scrollsY, isFocusable };
            }"""
        )
        assert manifest_audit["found"], f"Missing #key-manifest-preview at {vp_w}x{vp_h}"
        assert manifest_audit["isFocusable"], (
            f"#key-manifest-preview fails scrollable-region-focusable at {vp_w}x{vp_h}: {manifest_audit}"
        )
    page.set_viewport_size({"width": 1280, "height": 800})

    # Lifecycle bar #key-import-apply-btn disables after import and hands off focus to #key-import-dryrun-btn
    apply_import_btn = page.locator("#key-import-apply-btn")
    assert not apply_import_btn.is_disabled(), "Expected #key-import-apply-btn to be enabled with pending import"
    info = activate_with_keyboard(page, apply_import_btn, "Enter")
    assert apply_import_btn.is_disabled(), "Expected #key-import-apply-btn to disable after applying import"
    assert not info["isBody"], f"#key-import-apply-btn dropped focus to BODY: {info}"
    assert info["id"] == "key-import-dryrun-btn", f"Expected focus handoff to #key-import-dryrun-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator after #key-import-apply-btn: {info}"

    # Flow 16: #hosted-policy-gates #hosted-activate-policy-btn and #hosted-unenroll-btn focus handoff
    page.goto(f"http://127.0.0.1:{port}/index.html#hosted-policy-gates", wait_until="load")
    activate_policy_btn = page.locator("#hosted-activate-policy-btn")
    assert not activate_policy_btn.is_disabled(), (
        "Expected #hosted-activate-policy-btn to be enabled for draft policy release"
    )
    info = activate_with_keyboard(page, activate_policy_btn, "Enter")
    assert activate_policy_btn.is_disabled(), (
        "Expected #hosted-activate-policy-btn to disable after activation"
    )
    assert not info["isBody"], f"#hosted-activate-policy-btn dropped focus to BODY: {info}"
    assert info["id"] in {"hosted-dry-run-btn", "hosted-release-select"}, (
        f"Expected focus handoff to #hosted-dry-run-btn or #hosted-release-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after activating policy: {info}"

    unenroll_btn = page.locator("#hosted-unenroll-btn")
    assert not unenroll_btn.is_disabled(), "Expected #hosted-unenroll-btn to be enabled while enrolled"
    info = activate_with_keyboard(page, unenroll_btn, "Enter")
    assert unenroll_btn.is_disabled(), "Expected #hosted-unenroll-btn to disable after unenrolling"
    assert not info["isBody"], f"#hosted-unenroll-btn dropped focus to BODY: {info}"
    assert info["id"] == "hosted-enroll-btn", f"Expected focus handoff to #hosted-enroll-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator after #hosted-unenroll-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#hosted-sync-bar").scroll_into_view_if_needed()
        page.screenshot(path=str(screenshots_dir / "focus-hosted-unenroll-handoff.png"), full_page=False)

    # Flow 17: CLI drawer .cli-replay-btn preserves focus on exact replayed entry
    activate_with_keyboard(page, page.locator("#toggle-cli-btn"), "Enter")
    replay_btn = page.locator("#cli-log-entries .cli-replay-btn").first
    entry_id = replay_btn.get_attribute("data-cli-entry-id")
    assert entry_id, "Expected .cli-replay-btn to have data-cli-entry-id"
    info = activate_with_keyboard(page, replay_btn, "Enter")
    assert not info["isBody"], f"CLI drawer .cli-replay-btn dropped focus to BODY: {info}"
    assert info["dataCliEntryId"] == entry_id and info["dataCliAction"] == "replay", (
        f"Expected focus on replayed CLI entry {entry_id} (action=replay), got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .cli-replay-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-cli-drawer-replay.png"), full_page=False)

    assert not console_errors, f"Extended views console errors: {console_errors}"
    assert not page_errors, f"Extended views page errors: {page_errors}"
    page.close()


def verify_more_views_menu_dismissal(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#offline-proofs (more-views)")

    menu = page.locator("#more-views-menu")
    summary = page.locator("#more-views-menu > summary")
    proof_link = page.locator("a#proof-link-change-id")
    assert proof_link.count() == 1, "Expected a#proof-link-change-id on #offline-proofs"

    def is_element_unobscured(selector: str) -> dict[str, object]:
        return page.evaluate(
            """(sel) => {
                const el = document.querySelector(sel);
                if (!el) return { found: false };
                const r = el.getBoundingClientRect();
                const cx = Math.round(r.left + r.width / 2);
                const cy = Math.round(r.top + r.height / 2);
                const topEl = document.elementFromPoint(cx, cy);
                const menuEl = document.getElementById('more-views-menu');
                const popover = document.querySelector('#more-views-menu .more-views-popover');
                const popoverHidden = Boolean(menuEl && !menuEl.open) && (
                    !popover || (typeof popover.checkVisibility === 'function'
                        ? !popover.checkVisibility()
                        : popover.getBoundingClientRect().height === 0)
                );
                return {
                    found: true,
                    visible: r.width > 0 && r.height > 0,
                    unobscured: Boolean(topEl && (topEl === el || el.contains(topEl))),
                    topTag: topEl ? topEl.tagName : null,
                    topClass: topEl && typeof topEl.className === 'string' ? topEl.className : null,
                    popoverHidden,
                };
            }""",
            selector,
        )

    # Flow 18a: Tab exit forward closes #more-views-menu and leaves a#proof-link-change-id unobscured
    activate_with_keyboard(page, summary, "Enter")
    assert menu.evaluate("el => el.open"), "Expected #more-views-menu to open via Enter on summary"
    menu_item_count = page.locator("#more-views-menu .more-views-popover .nav-tab").count()
    assert menu_item_count > 0, "Expected .nav-tab items inside .more-views-popover"
    for _ in range(menu_item_count + 1):
        page.keyboard.press("Tab")
    assert not menu.evaluate("el => el.open"), (
        "Expected #more-views-menu to close when Tab moves focus outside the menu"
    )
    info = get_active_info(page)
    assert not info["isBody"], f"Tab exit from #more-views-menu dropped focus to BODY: {info}"
    assert info["tag"] != "SUMMARY", f"Tab exit should not pull focus back to summary: {info}"

    proof_link.focus()
    vis = is_element_unobscured("a#proof-link-change-id")
    assert vis["visible"] and vis["unobscured"] and vis["popoverHidden"], (
        f"Expected a#proof-link-change-id to remain visible and unobscured after Tab exit: {vis}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-more-views-dismissed.png"), full_page=False)

    # Flow 18b: Shift+Tab backward from <summary> closes #more-views-menu without pulling focus back
    activate_with_keyboard(page, summary, "Enter")
    assert menu.evaluate("el => el.open"), "Expected #more-views-menu to open before Shift+Tab exit"
    page.keyboard.press("Shift+Tab")
    assert not menu.evaluate("el => el.open"), (
        "Expected #more-views-menu to close on Shift+Tab out of summary"
    )
    info = get_active_info(page)
    assert info["tag"] == "BUTTON" and info["className"] and "nav-tab" in info["className"], (
        f"Expected Shift+Tab from summary to land on previous nav tab, got {info}"
    )

    # Flow 18c: Escape from inside #more-views-menu closes it and restores focus to <summary>
    activate_with_keyboard(page, summary, "Enter")
    assert menu.evaluate("el => el.open"), "Expected #more-views-menu to open before Escape-inside"
    page.keyboard.press("Tab")
    inside = page.evaluate(
        "() => document.getElementById('more-views-menu').contains(document.activeElement)"
    )
    assert inside, "Expected Tab from summary to move focus inside #more-views-menu"
    page.keyboard.press("Escape")
    assert not menu.evaluate("el => el.open"), "Expected Escape from inside to close #more-views-menu"
    info = get_active_info(page)
    assert info["tag"] == "SUMMARY", (
        f"Expected Escape from inside #more-views-menu to restore focus to summary, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on summary after Escape: {info}"

    # Flow 18d: Escape from outside #more-views-menu closes it while preserving outside focus (SC 2.4.11 Note 2)
    page.evaluate(
        """() => {
            const m = document.getElementById('more-views-menu');
            const link = document.getElementById('proof-link-change-id');
            link.focus();
            m.open = true;
        }"""
    )
    assert menu.evaluate("el => el.open"), "Expected #more-views-menu to be open before Escape-outside"
    # Opening <details> programmatically only queues the `toggle` task that pushes the overlay onto the
    # shared Escape stack, and Chromium may service a queued keydown input task ahead of it. Wait for the
    # registration instead of assuming the ordering, so Escape is not delivered to an unregistered overlay.
    page.wait_for_function(
        """() => {
            const state = window.OrdAriaState;
            const stack = state && typeof state.getOverlayStack === 'function'
                ? state.getOverlayStack()
                : null;
            return Boolean(stack && stack.indexOf('more-views-menu') !== -1);
        }""",
        timeout=5000,
    )
    assert get_active_info(page)["id"] == "proof-link-change-id"
    pre_vis = is_element_unobscured("a#proof-link-change-id")
    assert not pre_vis["unobscured"], (
        f"Expected open #more-views-menu to obscure a#proof-link-change-id before Escape: {pre_vis}"
    )
    page.keyboard.press("Escape")
    assert not menu.evaluate("el => el.open"), "Expected Escape from outside to close #more-views-menu"
    info = get_active_info(page)
    assert info["id"] == "proof-link-change-id", (
        f"Expected Escape from outside to preserve focus on a#proof-link-change-id, got {info}"
    )
    vis = is_element_unobscured("a#proof-link-change-id")
    assert vis["visible"] and vis["unobscured"] and vis["popoverHidden"], (
        f"Expected a#proof-link-change-id to be visible and unobscured after Escape: {vis}"
    )

    # Flow 18e: Outside pointer click closes #more-views-menu
    summary.click()
    assert menu.evaluate("el => el.open"), "Expected #more-views-menu to open on summary click"
    page.locator("#view-offline-proofs .section-label").first.click()
    assert not menu.evaluate("el => el.open"), "Expected outside pointer click to close #more-views-menu"

    assert not console_errors, f"More Views dismissal console errors: {console_errors}"
    assert not page_errors, f"More Views dismissal page errors: {page_errors}"
    page.close()


def verify_list_renderer_focus(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    # Flow 19: PR Workbench list (.pr-list-item) preserves focus on Enter and Space
    page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#pr-workbench")

    second_pr = page.locator("#pr-list-container .pr-list-item").nth(1)
    second_pr_num = second_pr.get_attribute("data-pr-number")
    assert second_pr_num, "Expected second .pr-list-item to have data-pr-number"
    info = activate_with_keyboard(page, second_pr, "Enter")
    assert not info["isBody"], f"PR list Enter dropped focus to BODY: {info}"
    assert info["dataPrNumber"] == second_pr_num and info["ariaPressed"] == "true", (
        f"Expected focus on PR {second_pr_num} with aria-pressed=true, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .pr-list-item: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-pr-workbench-list.png"), full_page=False)

    first_pr = page.locator("#pr-list-container .pr-list-item").nth(0)
    first_pr_num = first_pr.get_attribute("data-pr-number")
    assert first_pr_num, "Expected first .pr-list-item to have data-pr-number"
    info = activate_with_keyboard(page, first_pr, "Space")
    assert not info["isBody"], f"PR list Space dropped focus to BODY: {info}"
    assert info["dataPrNumber"] == first_pr_num and info["ariaPressed"] == "true", (
        f"Expected focus on PR {first_pr_num} after Space, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .pr-list-item after Space: {info}"

    # Flow 20: Patch Shelf (.patch-shelf-name-btn) expand/collapse + Pop/Drop fallbacks
    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#working-copy (list renderers)")

    first_shelf = page.locator("#patch-shelf-list .patch-shelf-name-btn").nth(0)
    first_shelf_id = first_shelf.get_attribute("data-shelf-id")
    assert first_shelf_id, "Expected first .patch-shelf-name-btn to have data-shelf-id"
    info = activate_with_keyboard(page, first_shelf, "Enter")
    assert not info["isBody"], f"Patch Shelf expand dropped focus to BODY: {info}"
    assert (
        info["dataShelfId"] == first_shelf_id
        and info["dataShelfControl"] == "toggle"
        and info["ariaExpanded"] == "true"
    ), f"Expected focus on expanded toggle {first_shelf_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on .patch-shelf-name-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-patch-shelf-expanded.png"), full_page=False)

    # Tab moves from toggle through quick actions directly into newly revealed detail actions
    page.keyboard.press("Tab")
    assert get_active_info(page)["dataShelfControl"] == "quick-apply"
    page.keyboard.press("Tab")
    assert get_active_info(page)["dataShelfControl"] == "quick-pop"
    page.keyboard.press("Tab")
    detail_info = get_active_info(page)
    assert detail_info["dataShelfId"] == first_shelf_id and detail_info["dataShelfControl"] == "detail-apply", (
        f"Expected Tab to enter detail-apply for {first_shelf_id}, got {detail_info}"
    )

    # Space collapses the entry while keeping focus on the toggle button
    first_shelf = page.locator(f'#patch-shelf-list .patch-shelf-name-btn[data-shelf-id="{first_shelf_id}"]')
    info = activate_with_keyboard(page, first_shelf, "Space")
    assert not info["isBody"], f"Patch Shelf collapse dropped focus to BODY: {info}"
    assert (
        info["dataShelfId"] == first_shelf_id
        and info["dataShelfControl"] == "toggle"
        and info["ariaExpanded"] == "false"
    ), f"Expected focus on collapsed toggle {first_shelf_id}, got {info}"

    # Quick Pop removes first entry and moves focus to the next remaining .patch-shelf-name-btn
    second_shelf_id = page.locator("#patch-shelf-list .patch-shelf-name-btn").nth(1).get_attribute("data-shelf-id")
    assert second_shelf_id, "Expected second patch shelf entry"
    pop_btn = page.locator(f'#patch-shelf-list button[data-shelf-id="{first_shelf_id}"][data-shelf-control="quick-pop"]')
    info = activate_with_keyboard(page, pop_btn, "Enter")
    assert not info["isBody"], f"Patch Shelf Pop dropped focus to BODY: {info}"
    assert info["dataShelfId"] == second_shelf_id and info["dataShelfControl"] == "toggle", (
        f"Expected Pop to move focus to next entry {second_shelf_id}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Patch Shelf Pop: {info}"

    # Expand last entry and Drop it -> focus moves to #patch-shelf-toggle
    last_shelf = page.locator(f'#patch-shelf-list .patch-shelf-name-btn[data-shelf-id="{second_shelf_id}"]')
    activate_with_keyboard(page, last_shelf, "Enter")
    drop_btn = page.locator(
        f'#patch-shelf-list button[data-shelf-id="{second_shelf_id}"][data-shelf-control="detail-drop"]'
    )
    info = activate_with_keyboard(page, drop_btn, "Enter")
    assert not info["isBody"], f"Patch Shelf Drop (empty) dropped focus to BODY: {info}"
    assert info["id"] == "patch-shelf-toggle", (
        f"Expected empty Patch Shelf Drop to move focus to #patch-shelf-toggle, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #patch-shelf-toggle: {info}"

    # Flow 21: Workspace Popover (.workspace-switch-btn) switch + Rename/Remove/Forget fallbacks
    activate_with_keyboard(page, page.locator("#workspace-selector"), "Enter")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to open"

    review_switch = page.locator('#workspace-list .workspace-switch-btn[data-workspace-name="review-wt"]')
    info = activate_with_keyboard(page, review_switch, "Enter")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to stay open on switch"
    assert not info["isBody"], f"Workspace switch Enter dropped focus to BODY: {info}"
    assert (
        info["dataWorkspaceName"] == "review-wt"
        and info["dataWorkspaceAction"] == "switch"
        and info["ariaPressed"] == "true"
    ), f"Expected focus on switched workspace review-wt, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on .workspace-switch-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-workspace-popover-list.png"), full_page=False)

    default_switch = page.locator('#workspace-list .workspace-switch-btn[data-workspace-name="default"]')
    info = activate_with_keyboard(page, default_switch, "Space")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to stay open on Space"
    assert not info["isBody"], f"Workspace switch Space dropped focus to BODY: {info}"
    assert (
        info["dataWorkspaceName"] == "default"
        and info["dataWorkspaceAction"] == "switch"
        and info["ariaPressed"] == "true"
    ), f"Expected focus on default workspace after Space, got {info}"

    # Rename moves focus to the matching renamed control
    rename_btn = page.locator('#workspace-list button[data-workspace-name="review-wt"][data-workspace-action="rename"]')
    info = activate_with_keyboard(page, rename_btn, "Enter")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to stay open on Rename"
    assert not info["isBody"], f"Workspace Rename dropped focus to BODY: {info}"
    assert info["dataWorkspaceName"] == "review-wt-renamed" and info["dataWorkspaceAction"] == "rename", (
        f"Expected focus on renamed workspace control review-wt-renamed, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Workspace Rename: {info}"

    # Remove moves focus to next remaining .workspace-switch-btn (ci-stale)
    remove_btn = page.locator(
        '#workspace-list button[data-workspace-name="review-wt-renamed"][data-workspace-action="remove"]'
    )
    info = activate_with_keyboard(page, remove_btn, "Enter")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to stay open on Remove"
    assert not info["isBody"], f"Workspace Remove dropped focus to BODY: {info}"
    assert info["dataWorkspaceName"] == "ci-stale" and info["dataWorkspaceAction"] == "switch", (
        f"Expected Remove to move focus to next workspace ci-stale, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Workspace Remove: {info}"

    # Forget last non-default workspace moves focus to previous remaining .workspace-switch-btn (default)
    forget_btn = page.locator('#workspace-list button[data-workspace-name="ci-stale"][data-workspace-action="forget"]')
    info = activate_with_keyboard(page, forget_btn, "Enter")
    assert page.locator("#workspace-popover").is_visible(), "Expected #workspace-popover to stay open on Forget"
    assert not info["isBody"], f"Workspace Forget dropped focus to BODY: {info}"
    assert info["dataWorkspaceName"] == "default" and info["dataWorkspaceAction"] == "switch", (
        f"Expected Forget to move focus to remaining workspace default, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Workspace Forget: {info}"

    assert not console_errors, f"List renderer focus console errors: {console_errors}"
    assert not page_errors, f"List renderer focus page errors: {page_errors}"
    page.close()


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

    # Flow 22: Cross-view action buttons relocate focus into the newly active .view-panel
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

    # Flow 23: #more-views-menu tab relocates focus; top-bar .nav-tab & .brand preserve focus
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

    # Flow 24: Inline numeric boundary steppers move focus to enabled opposite sibling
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
            verify_core_suite(browser, port, screenshots_dir)
            verify_home_workbench(browser, port, screenshots_dir)
            verify_action_log_workbench(browser, port, screenshots_dir)
            verify_extended_views(browser, port, screenshots_dir)
            verify_more_views_menu_dismissal(browser, port, screenshots_dir)
            verify_list_renderer_focus(browser, port, screenshots_dir)
            verify_cross_view_and_stepper_focus(browser, port, screenshots_dir)
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print(
        "PASS: all 24 keyboard focus-preservation, focus-handoff, menu-dismissal, "
        "list-renderer, cross-view, and boundary-stepper flows succeeded."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
