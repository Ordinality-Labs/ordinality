#!/usr/bin/env python3
"""Playwright 1280x800 E2E tests for workspace, sparse, stash/shelve, and bisect controls."""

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


def _assert_no_overflow(page, label: str) -> None:
    overflow = page.evaluate(
        "document.documentElement.scrollWidth > document.documentElement.clientWidth"
    )
    assert not overflow, f"{label}: horizontal overflow at 1280x800"


def _assert_cli_logged(page, expected_sub: str) -> None:
    entries_text = page.locator("#cli-log-entries").text_content() or ""
    assert expected_sub in entries_text, (
        f"Expected {expected_sub!r} in #cli-drawer log, got: {entries_text[:400]!r}"
    )


def _run_palette(page, cmd: str) -> str:
    page.locator("#command-palette-input").fill(cmd)
    page.locator("#command-run-btn").click()
    assert page.locator("#cmd-status-code").text_content() == "exit 0", (
        f"Command {cmd!r} failed: {page.locator('#command-output-pre').text_content()}"
    )
    return page.locator("#command-output-pre").text_content() or ""


def _assert_bisect_node_label_in_name(page, selector: str) -> str:
    node = page.locator(selector).first
    assert node.count() == 1, f"Expected bisect DAG node matching {selector!r}"
    label_text = (node.locator(".dag-label").text_content() or "").strip()
    badge_text = (node.locator(".dag-bisect-badge-text").text_content() or "").strip()
    aria_label = node.get_attribute("aria-label") or ""
    assert label_text and badge_text, (
        f"Expected visible label and bisect badge for {selector!r}, got label={label_text!r}, badge={badge_text!r}"
    )
    visible = " ".join((node.text_content() or "").split())
    assert visible == f"{label_text} {badge_text}", (
        f"DAG node {selector!r} concatenated text {visible!r} did not separate label and badge"
    )
    assert visible.lower() in aria_label.lower(), (
        f"DAG node {selector!r} aria-label {aria_label!r} does not contain visible label {visible!r}"
    )
    return aria_label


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

            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            _assert_no_overflow(page, "initial")

            # 1. Default Sparse + Patch Shelf state
            assert "SPARSE: src/auth/**" in (page.locator("#sparse-summary-text").text_content() or "")
            assert page.locator(".file-row[data-file='Cargo.toml'].is-sparse-filtered").count() == 1
            assert "PATCH SHELF (2)" in (page.locator("#patch-shelf-title").text_content() or "")

            # 2. Bisect Mode ON + all 7 bisect subcommands
            page.locator("#bisect-mode-toggle").click()
            assert page.locator("#bisect-mode-toggle").get_attribute("aria-pressed") == "true"
            assert "Bisect Mode: ON" in (page.locator("#bisect-mode-toggle").text_content() or "")
            assert page.locator(".dag-node[data-id='#4089'][data-bisect-state='good']").count() == 1
            assert page.locator(".dag-node[data-id='#4092'][data-bisect-state='bad']").count() == 1
            _assert_bisect_node_label_in_name(page, ".dag-node[data-id='#4089'][data-bisect-state='good']")
            _assert_bisect_node_label_in_name(page, ".dag-node[data-id='#4092'][data-bisect-state='bad']")
            assert "Bisect midpoint" in (page.locator("#dag-tooltip-text").text_content() or "")
            _assert_no_overflow(page, "bisect-mode-on")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "workbench-bisect-sparse-shelf.png"),
                    full_page=False,
                )

            page.locator("#bisect-status-btn").click()
            assert '"active": true' in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#bisect-skip-btn").click()
            assert "skip" in (page.locator("#command-output-pre").text_content() or "")
            _assert_bisect_node_label_in_name(page, ".dag-node[data-bisect-state='skip']")
            page.locator("#bisect-good-btn").click()
            assert "good" in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#bisect-bad-btn").click()
            assert "bad" in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#bisect-run-btn").click()
            assert "Bisect run" in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#bisect-reset-btn").click()
            assert "Bisect session reset" in (page.locator("#command-output-pre").text_content() or "")
            assert page.locator("#bisect-mode-toggle").get_attribute("aria-pressed") == "false"

            # 3. Sparse Filter controls (init, set, add, list, disable)
            page.locator("#sparse-edit-toggle").click()
            assert page.locator("#sparse-editor-panel").is_visible()
            page.locator("#sparse-list-btn").click()
            assert "src/auth/**" in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#sparse-pattern-input").fill("Cargo.toml")
            page.locator("#sparse-add-btn").click()
            assert page.locator(".file-row.is-sparse-filtered").count() == 0
            page.locator("#sparse-disable-btn").click()
            assert "SPARSE: full tree" in (page.locator("#sparse-summary-text").text_content() or "")
            page.locator("#sparse-init-btn").click()
            page.locator("#sparse-pattern-input").fill("src/auth/**")
            page.locator("#sparse-set-btn").click()
            assert page.locator(".file-row[data-file='Cargo.toml'].is-sparse-filtered").count() == 1
            page.locator("#sparse-edit-toggle").click()

            # 4. Patch Shelf: all 7 stash subcommands & all 6 shelve subcommands
            page.locator(".btn-patch-cmd[data-patch-cmd='ord stash push']").click()
            assert "Saved stash@{0}" in (page.locator("#command-output-pre").text_content() or "")
            page.locator(".btn-patch-cmd[data-patch-cmd='ord shelve push wip-hunks']").click()
            assert "Saved shelf/wip-hunks" in (page.locator("#command-output-pre").text_content() or "")
            assert "PATCH SHELF (4)" in (page.locator("#patch-shelf-title").text_content() or "")

            _run_palette(page, "ord stash list")
            _run_palette(page, "ord stash show stash@{0}")
            _run_palette(page, "ord stash apply stash@{0}")
            _run_palette(page, "ord stash pop stash@{0}")
            _run_palette(page, "ord stash drop stash@{0}")
            page.locator("#patch-shelf-clear-btn").click()
            assert "Cleared" in (page.locator("#command-output-pre").text_content() or "")

            _run_palette(page, "ord shelve list")
            _run_palette(page, "ord shelve show wip-hunks")
            _run_palette(page, "ord shelve apply wip-hunks")
            _run_palette(page, "ord shelve pop wip-hunks")
            _run_palette(page, "ord shelve drop session-guard")

            # 5. Workspace Selector & all 8 workspace subcommands
            page.locator("#workspace-selector").click()
            assert page.locator("#workspace-popover").is_visible()
            _assert_no_overflow(page, "workspace-popover-open")

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "workbench-workspace-popover.png"),
                    full_page=False,
                )

            page.locator("#workspace-add-name").fill("feature-wt")
            page.locator("#workspace-add-btn").click()
            assert "ws: feature-wt" in (page.locator("#workspace-selector-label").text_content() or "")
            page.locator("#workspace-close-btn").click()
            assert page.locator("#workspace-popover").is_hidden()
            _run_palette(page, "ord workspace list")
            _run_palette(page, "ord workspace root feature-wt")
            _run_palette(page, "ord workspace rename feature-wt feature-wt-2")
            _run_palette(page, "ord workspace forget feature-wt-2")
            _run_palette(page, "ord workspace remove review-wt")
            _run_palette(page, "ord workspace update-stale")
            _run_palette(page, "ord workspace add ../app-repo-tmp --name tmp-wt")
            _run_palette(page, "ord workspace prune --dry-run")

            # 6. CLI drawer logs all five families & executes commands directly
            page.locator("#toggle-cli-btn").click()
            _assert_cli_logged(page, "ord bisect start")
            _assert_cli_logged(page, "ord sparse set")
            _assert_cli_logged(page, "ord stash push")
            _assert_cli_logged(page, "ord shelve push")
            _assert_cli_logged(page, "ord workspace list")

            page.locator("#cli-command-input").fill("ord workspace list")
            page.locator("#cli-run-btn").click()
            _assert_cli_logged(page, "ord workspace list")
            page.locator("#close-cli-btn").click()

            # 7. Target sizes >= 24px on new controls
            sizes = page.evaluate(
                """() => {
                    const selectors = [
                        '#workspace-selector',
                        '#sparse-edit-toggle',
                        '#patch-shelf-toggle',
                        '#bisect-mode-toggle',
                    ];
                    return selectors.map((sel) => {
                        const r = document.querySelector(sel).getBoundingClientRect();
                        return { sel, width: r.width, height: r.height };
                    });
                }"""
            )
            for item in sizes:
                assert item["width"] >= 24 and item["height"] >= 24, f"Target too small: {item}"

            # 8. Edge case: reverted DAG node combined with Bisect Mode state preserves Label in Name
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            page.locator(".dag-node[data-id='#4092']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']").click()
            page.locator("#bisect-mode-toggle").click()
            reverted_aria = _assert_bisect_node_label_in_name(
                page, ".dag-node[data-id='#4092'].is-reverted[data-bisect-state='bad']"
            )
            assert reverted_aria == "#4092 Human Checkpoint (reverted) bad", (
                f"Unexpected reverted+bisect aria-label: {reverted_aria!r}"
            )

            _assert_no_overflow(page, "final")
            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors: {console_errors}"
    assert not page_errors, f"Page errors: {page_errors}"
    print("PASS: all Playwright workbench controls (stash/shelve/sparse/bisect/workspace) succeeded.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
