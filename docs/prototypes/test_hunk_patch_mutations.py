#!/usr/bin/env python3
"""Playwright 1280x800 verification for live hunk-mutation patch verbs (-p) and undo."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.home_workbench_live_regions import wait_for_live_text
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes
    from home_workbench_live_regions import wait_for_live_text


def _parse_pure_cli_envelope(output_text: str) -> dict:
    stripped = output_text.strip()
    assert stripped.startswith("{"), f"Expected pure JSON envelope, got: {output_text!r}"
    env = json.loads(stripped)
    assert env.get("schema") == "ordinality.cli.v1", f"Expected ordinality.cli.v1 schema, got: {env!r}"
    return env


def run_verification(screenshots_dir: Path | None = None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

            # Initial state: #4091 selected with 4 DAG nodes and 2/2 hunks selected
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#wc-change-counter").text_content() == "2 modified"
            assert "2/2 hunks selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            assert page.locator("#btn-undo-patch").is_hidden()

            # 1. Scenario: ord save -p with 1 of 2 hunks selected (uncheck src/auth/token.rs, save src/auth/session.rs)
            page.locator(".hunk-select-checkbox").first.uncheck()
            assert "1/2 hunks selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")

            save_btn = page.locator(".btn-patch-cmd[data-patch-cmd='ord save -p']")
            save_btn.focus()
            page.keyboard.press("Enter")

            assert page.locator(".dag-node").count() == 5
            assert "#4093 Partial Save (-p)" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 5 / 5 (#4093)"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4093"
            assert page.locator("#wc-change-counter").text_content() == "1 modified"
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "CLEAN"
            assert page.locator(".file-row[data-file='src/auth/token.rs'] .file-badge").text_content() == "M"
            assert "1/1 hunk selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            assert "#4093" in (page.locator("#synced-workspace-tag").text_content() or "")
            assert page.locator("#btn-undo-patch").is_visible()

            # Verify >= 24px target size on Undo patch and focus preserved inside #hunk-patch-bar
            metrics = page.evaluate(
                """() => {
                    const undo = document.getElementById('btn-undo-patch');
                    const rect = undo.getBoundingClientRect();
                    const activeInBar = Boolean(document.activeElement && document.activeElement.closest('#hunk-patch-bar'));
                    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth;
                    return { width: rect.width, height: rect.height, activeInBar, overflow };
                }"""
            )
            assert metrics["width"] >= 24 and metrics["height"] >= 24, f"Undo patch button < 24px: {metrics}"
            assert metrics["activeInBar"], "Keyboard focus was not preserved inside #hunk-patch-bar after ord save -p"
            assert not metrics["overflow"], "Horizontal overflow detected after ord save -p at 1280x800"

            save_out = page.locator("#command-output-pre").text_content() or ""
            assert "Saved 1 selected hunk into #4093 Partial Save (-p)" in save_out
            assert "{" not in save_out, f"Interactive ord save -p should emit plain text, got: {save_out!r}"
            wait_for_live_text(page, "#ord-live-status", "ord save -p exited 0.")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "working-copy-post-save-patch.png"),
                    full_page=False,
                )

            # Inline Undo patch via keyboard restores 4 DAG nodes, both files M, and keeps focus in #hunk-patch-bar
            page.locator("#btn-undo-patch").focus()
            page.keyboard.press("Enter")
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator("#wc-change-counter").text_content() == "2 modified"
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "M"
            assert "1/2 hunks selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            assert page.locator("#btn-undo-patch").is_hidden()
            assert "#4091" in (page.locator("#synced-workspace-tag").text_content() or "")
            undo_out = page.locator("#command-output-pre").text_content() or ""
            assert "Undid ord save -p: restored working copy to #4091" in undo_out
            assert "{" not in undo_out, f"Plain ord undo should emit human text, got: {undo_out!r}"
            wait_for_live_text(page, "#ord-live-status", "ord undo exited 0.")
            focus_after_undo = page.evaluate(
                "() => Boolean(document.activeElement && document.activeElement.closest('#hunk-patch-bar'))"
            )
            assert focus_after_undo, "Focus left #hunk-patch-bar when #btn-undo-patch hid after undo"

            # 2. Scenario: ord split -p with 1 of 2 hunks selected creates two linked revisions
            page.locator(".btn-patch-cmd[data-patch-cmd='ord split -p']").click()
            assert page.locator(".dag-node").count() == 6
            assert page.locator("#scrubber-readout").text_content() == "Rev 6 / 6 (#4094)"
            assert "#4094 Split Part 2 (-p)" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "CLEAN"
            assert page.locator(".file-row[data-file='src/auth/token.rs'] .file-badge").text_content() == "M"
            assert "#4094" in (page.locator("#synced-workspace-tag").text_content() or "")
            split_out = page.locator("#command-output-pre").text_content() or ""
            assert "Split 1 selected hunk into #4093 and #4094 via ord split -p" in split_out
            assert "{" not in split_out, f"Interactive ord split -p should emit plain text, got: {split_out!r}"
            wait_for_live_text(page, "#ord-live-status", "ord split -p exited 0.")

            # Clicking #4093 shows Part 1 (only session.rs modified)
            page.locator(".dag-node[data-id='#4093']").click()
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "M"
            assert page.locator(".file-row[data-file='src/auth/token.rs'] .file-badge").text_content() == "CLEAN"

            # Undo via CLI command palette `ord undo --json` restores 4 DAG nodes and emits pqvcs/undo/v1 envelope
            page.locator("#command-palette-input").fill("ord undo --json")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator("#wc-change-counter").text_content() == "2 modified"
            assert "1/2 hunks selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            undo_env = _parse_pure_cli_envelope(page.locator("#command-output-pre").text_content() or "")
            assert undo_env["command"] == "undo"
            assert undo_env["ok"] is True
            assert undo_env["data"]["schema"] == "pqvcs/undo/v1"
            assert undo_env["data"]["mode"] == "op"
            assert undo_env["data"]["dry_run"] is False
            assert undo_env["data"]["target_op_type"] == "split"
            assert isinstance(undo_env["data"]["checkout"]["written"], int)

            # 3. Scenario: ord squash -p merges selected hunk into parent #4090 without adding a DAG node
            page.locator(".btn-patch-cmd[data-patch-cmd='ord squash -p']").click()
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "CLEAN"
            assert page.locator(".file-row[data-file='src/auth/token.rs'] .file-badge").text_content() == "M"
            assert "1/1 hunk selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            squash_out = page.locator("#command-output-pre").text_content() or ""
            assert "Squashed 1 selected hunk into #4090" in squash_out
            assert "{" not in squash_out, f"Interactive ord squash -p should emit plain text, got: {squash_out!r}"
            wait_for_live_text(page, "#ord-live-status", "ord squash -p exited 0.")

            # 3b. Explicit --json invocations on interactive -p verbs fail with ordinality.cli.v1 error envelopes and do not mutate
            for cmd, expected_cmd, expected_kind in [
                ("ord split -p --json", "split -p", "json_unsupported"),
                ("ord split --patch --json", "split -p", "json_unsupported"),
                ("ord save -p --json", "save", "editor_error"),
                ("ord squash -p --json", "squash", "interactive_required"),
            ]:
                page.locator("#command-palette-input").fill(cmd)
                page.locator("#command-run-btn").click()
                assert page.locator("#cmd-status-code").text_content() == "exit 1", f"{cmd} must exit 1"
                err_env = _parse_pure_cli_envelope(page.locator("#command-output-pre").text_content() or "")
                assert err_env["command"] == expected_cmd, f"{cmd}: unexpected command {err_env!r}"
                assert err_env["ok"] is False, f"{cmd}: expected ok=false"
                assert err_env["error"]["kind"] == expected_kind, f"{cmd}: unexpected error kind {err_env!r}"
                assert page.locator(".dag-node").count() == 4, f"{cmd} must not mutate DAG"
                assert page.locator("#btn-undo-patch").is_visible(), f"{cmd} must not alter undo stack"

            # Parent #4090 now has 2 hunks on src/auth/session.rs
            page.locator(".dag-node[data-id='#4090']").click()
            page.locator(".file-row[data-file='src/auth/session.rs']").click()
            assert page.locator(".hunk-block").count() == 2

            # Undo patch restores both #4091 and #4090
            page.locator("#btn-undo-patch").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator(".file-row[data-file='src/auth/session.rs'] .file-badge").text_content() == "M"
            page.locator(".dag-node[data-id='#4090']").click()
            page.locator(".file-row[data-file='src/auth/session.rs']").click()
            assert page.locator(".hunk-block").count() == 1

            # 4. Guardrails: 0 hunks selected -> exit 1; root squash -> exit 1
            page.locator(".dag-node[data-id='#4089']").click()
            page.locator(".btn-patch-cmd[data-patch-cmd='ord squash -p']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "no mutable parent" in (page.locator("#command-output-pre").text_content() or "").lower()
            assert page.locator("#btn-undo-patch").is_hidden()

            page.locator(".hunk-select-checkbox").first.uncheck()
            assert "0/1 hunk selected for -p" in (page.locator("#hunk-selection-summary").text_content() or "")
            page.locator(".btn-patch-cmd[data-patch-cmd='ord save -p']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "No hunks selected" in (page.locator("#command-output-pre").text_content() or "")
            assert page.locator(".dag-node").count() == 4

            assert not console_errors, f"Console errors during hunk patch test: {console_errors}"
            assert not page_errors, f"Page errors during hunk patch test: {page_errors}"
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify live hunk patch mutations and undo at 1280x800.")
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: all live hunk patch mutation and undo assertions succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
