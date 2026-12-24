#!/usr/bin/env python3
"""Playwright E2E test for the unified Action Log inspector and interactive CLI drawer."""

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


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            const diffBox = document.getElementById('log-inline-diff');
            const diffLines = document.getElementById('log-diff-lines');
            return {
                docOverflow: doc.scrollWidth - doc.clientWidth,
                diffBoxOverflow: diffBox && !diffBox.classList.contains('is-hidden')
                    ? diffBox.scrollWidth - diffBox.clientWidth : 0,
                diffLinesOverflow: diffLines && diffBox && !diffBox.classList.contains('is-hidden')
                    ? diffLines.scrollWidth - diffLines.clientWidth : 0,
            };
        }"""
    )
    assert metrics["docOverflow"] <= 1, f"{label}: document horizontal overflow: {metrics}"
    assert metrics["diffBoxOverflow"] <= 1, f"{label}: #log-inline-diff horizontal overflow: {metrics}"
    assert metrics["diffLinesOverflow"] <= 1, f"{label}: #log-diff-lines horizontal overflow: {metrics}"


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
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            assert page.locator("#view-action-log").is_visible(), "Expected #view-action-log to be visible"

            # 1. Reconcile fixture paths.length === files.length for every op
            fixture_mismatch = page.evaluate(
                """() => {
                    const ops = (window.ORD_PROTOTYPE_DATA && window.ORD_PROTOTYPE_DATA.actionLog) || [];
                    return ops.filter(op => !Array.isArray(op.files) || op.paths.length !== op.files.length)
                              .map(op => ({ opId: op.opId, paths: op.paths.length, files: op.files ? op.files.length : 0 }));
                }"""
            )
            assert not fixture_mismatch, f"Fixture paths/files mismatch: {fixture_mismatch}"

            # 2. Check every operation and every touched path tab renders wrapped inline diff with zero overflow
            op_ids = page.evaluate(
                "() => Array.from(document.querySelectorAll('#action-log-tbody tr')).map(r => r.getAttribute('data-op-id'))"
            )
            assert len(op_ids) == 4, f"Expected 4 initial Action Log rows, got {op_ids}"
            for op_id in op_ids:
                page.locator(f'#action-log-tbody tr[data-op-id="{op_id}"]').click()
                path_tabs = page.locator("#log-detail-paths .log-path-tab")
                tab_count = path_tabs.count()
                assert tab_count >= 1, f"Expected >= 1 touched path button for {op_id}"
                for idx in range(tab_count):
                    tab = path_tabs.nth(idx)
                    file_path = tab.get_attribute("data-file-path")
                    if tab.get_attribute("aria-selected") != "true":
                        tab.click()
                    assert page.locator("#log-inline-diff").is_visible(), (
                        f"Expected #log-inline-diff visible for {op_id} -> {file_path}"
                    )
                    assert page.locator("#log-diff-filename").text_content() == file_path
                    _assert_no_horizontal_overflow(page, f"{op_id}:{file_path}")

            # 3. Conflicted file shows "Open in Conflict Resolver" and navigates to Conflict Resolver
            page.locator('#action-log-tbody tr[data-op-id="op_91f4c2"]').click()
            token_tab = page.locator('#log-detail-paths .log-path-tab[data-file-path="src/auth/token.rs"]')
            if token_tab.get_attribute("aria-selected") != "true":
                token_tab.click()
            resolver_btn = page.locator("#log-open-resolver-btn")
            assert resolver_btn.is_visible(), "Expected Open in Conflict Resolver button on conflicted file"
            resolver_btn.click()
            assert page.locator("#view-conflict-resolver").is_visible(), (
                "Expected clicking Open in Conflict Resolver to switch to #view-conflict-resolver"
            )
            assert "src/auth/token.rs" in (page.locator("#resolver-file-path").text_content() or ""), (
                "Expected Conflict Resolver to select src/auth/token.rs"
            )

            # Return to Action Log
            page.locator('.nav-tab[data-view="action-log"]').click()
            assert page.locator("#view-action-log").is_visible()

            # 4. Open CLI drawer and preview undo on op_91f4c2, capture primary workbench screenshot
            page.locator("#toggle-cli-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
            page.locator("#log-undo-preview-btn").click()
            assert page.locator("#log-undo-confirm-box").is_visible()
            _assert_no_horizontal_overflow(page, "action-log-diff-undo-cli")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "action-log-diff-undo-cli.png"),
                    full_page=False,
                )

            # Cancel undo hides box without mutating timeline
            page.locator("#log-undo-cancel-btn").click()
            assert not page.locator("#log-undo-confirm-box").is_visible()
            assert page.locator("#action-log-tbody tr").count() == 4

            # Confirm undo prepends signed undo op, marks op_91f4c2 Reverted, and logs in #cli-drawer
            page.locator("#log-undo-preview-btn").click()
            page.locator("#log-undo-confirm-btn").click()
            assert page.locator("#action-log-tbody tr").count() == 5, (
                "Expected confirming undo to prepend a new signed undo op"
            )
            first_row_text = page.locator("#action-log-tbody tr").first.text_content() or ""
            assert "undo" in first_row_text.lower(), f"Expected prepended undo row first, got: {first_row_text}"
            reverted_row_text = page.locator('#action-log-tbody tr[data-op-id="op_91f4c2"]').text_content() or ""
            assert "Reverted" in reverted_row_text, f"Expected op_91f4c2 marked Reverted, got: {reverted_row_text}"
            cli_text = page.locator("#cli-log-entries").text_content() or ""
            assert "ord undo op_91f4c2" in cli_text, f"Expected CLI drawer to log ord undo op_91f4c2: {cli_text}"

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "action-log-after-undo.png"),
                    full_page=False,
                )

            # 5. Generalized undo on a second reversible op (op_91f1d0)
            page.locator('#action-log-tbody tr[data-op-id="op_91f1d0"]').click()
            page.locator("#log-undo-preview-btn").click()
            assert page.locator("#log-undo-confirm-box").is_visible()
            page.locator("#log-undo-confirm-btn").click()
            assert page.locator("#action-log-tbody tr").count() == 6
            assert "Reverted" in (page.locator('#action-log-tbody tr[data-op-id="op_91f1d0"]').text_content() or "")

            # 6. Delegation tree + actor filter + empty state reset
            page.locator('#log-filter-list .filter-btn[data-actor="human"]').click()
            page.locator('#log-delegation-tree .log-tree-node[data-node="agent:refactor-bot"]').click()
            assert page.locator("#log-empty-state").is_visible()
            page.locator("#log-reset-filters-btn").click()
            assert not page.locator("#log-empty-state").is_visible()
            assert page.locator("#action-log-tbody tr").count() == 6

            # 7. Interactive CLI drawer: quick chips, command input, Replay, Copy, Filter, Clear
            page.locator('#cli-quick-chips .cli-chip-btn[data-quick-cmd="ord log --actor agent"]').click()
            assert page.locator('#log-filter-list .filter-btn[data-actor="agent"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected quick chip 'ord log --actor agent' to sync Action Log actor filter"

            page.locator("#cli-command-input").fill("ord log --actor all")
            page.locator("#cli-run-btn").click()
            assert page.locator('#log-filter-list .filter-btn[data-actor="all"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected typed 'ord log --actor all' to reset Action Log actor filter"

            page.locator("#cli-command-input").fill("ord undo op_91f3a8")
            page.locator("#cli-run-btn").click()
            assert page.locator("#action-log-tbody tr").count() == 7, (
                "Expected CLI 'ord undo op_91f3a8' to prepend a signed undo op in Action Log"
            )
            assert "Reverted" in (page.locator('#action-log-tbody tr[data-op-id="op_91f3a8"]').text_content() or "")

            # Replay and Copy buttons on CLI entries
            entries_before_replay = page.locator("#cli-log-entries .cli-entry").count()
            page.locator("#cli-log-entries .cli-replay-btn").first.click()
            assert page.locator("#cli-log-entries .cli-entry").count() == entries_before_replay + 1, (
                "Expected Replay button to re-execute the command and append a CLI entry"
            )
            page.locator("#cli-log-entries .cli-copy-btn").first.click()

            # Filter and Clear controls
            page.locator("#cli-filter-btn").click()
            assert not page.locator("#cli-filter-bar").evaluate("el => el.classList.contains('is-hidden')")
            page.locator("#cli-filter-input").fill("op_91f3a8")
            filtered_count = page.locator("#cli-log-entries .cli-entry").count()
            assert 1 <= filtered_count < entries_before_replay + 1, (
                f"Expected CLI filter to narrow entries, got {filtered_count}"
            )
            page.locator("#cli-filter-clear-btn").click()
            page.locator("#cli-clear-btn").click()
            assert page.locator("#cli-log-entries .cli-entry").count() == 0, (
                "Expected Clear button to empty #cli-log-entries"
            )

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: Unified Action Log inspector and interactive CLI drawer E2E checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
