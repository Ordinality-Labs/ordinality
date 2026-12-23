#!/usr/bin/env python3
"""Playwright 1280x800 verification for the coupled Home file-diff workbench & scrubbable action graph."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def assert_live_regions_mounted(page, label: str) -> None:
    info = page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status[role="status"][aria-live="polite"][aria-atomic="true"]');
            const alert = document.querySelector('#ord-live-alert[role="alert"][aria-live="assertive"][aria-atomic="true"]');
            const rect = (el) => {
                if (!el) return null;
                const r = el.getBoundingClientRect();
                return { width: r.width, height: r.height };
            };
            return {
                hasStatus: Boolean(status),
                hasAlert: Boolean(alert),
                statusRect: rect(status),
                alertRect: rect(alert),
                hasApi: Boolean(
                    window.OrdLiveAnnouncer &&
                    typeof window.OrdLiveAnnouncer.announceStatus === 'function' &&
                    typeof window.OrdLiveAnnouncer.announceAlert === 'function'
                ),
            };
        }"""
    )
    assert info["hasStatus"], f"{label}: missing persistent polite role=status live region"
    assert info["hasAlert"], f"{label}: missing persistent assertive role=alert live region"
    assert info["hasApi"], f"{label}: missing window.OrdLiveAnnouncer API"
    assert info["statusRect"]["width"] <= 1 and info["statusRect"]["height"] <= 1, (
        f"{label}: expected visually hidden status live region, got {info['statusRect']}"
    )
    assert info["alertRect"]["width"] <= 1 and info["alertRect"]["height"] <= 1, (
        f"{label}: expected visually hidden alert live region, got {info['alertRect']}"
    )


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


def verify_other_prototypes_live_regions(browser, port: int) -> None:
    # A. HowItWorks.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "HowItWorks.html")

    page.locator('.stage-card[data-stage="2"]').click()
    wait_for_live_text(page, "#ord-live-status", "Stage 02:")

    page.locator('.filter-btn[data-filter="agent"]').click()
    wait_for_live_text(page, "#ord-live-status", "Showing 1 action for Agent Runs.")

    page.locator("#verify-offline-btn").click()
    assert not page.locator("#verify-drawer").evaluate("el => el.classList.contains('hidden')")
    wait_for_live_text(page, "#ord-live-status", "Offline receipt verified")
    assert not page_errors, f"HowItWorks.html page errors: {page_errors}"
    page.close()

    # B. TryIt.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/TryIt.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "TryIt.html")
    assert page.locator("#qs-copy-btn").get_attribute("aria-label") == "Copy commands"

    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.resolve() }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")

    # Repeated click must clear then re-populate the polite region on the next animation frame
    page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status');
            window.__clearedBeforeRepopulate = false;
            const obs = new MutationObserver(() => {
                if (status.textContent === '') {
                    window.__clearedBeforeRepopulate = true;
                }
            });
            obs.observe(status, { childList: true, characterData: true, subtree: true });
            window.__stopObs = () => obs.disconnect();
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")
    cleared = page.evaluate("() => { window.__stopObs(); return window.__clearedBeforeRepopulate; }")
    assert cleared, "TryIt.html: expected repeated copy to clear polite live region before re-writing"

    # Clipboard rejection must announce via assertive alert region
    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.reject(new Error('denied')) }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-alert", "Unable to copy commands to clipboard.")
    assert not page_errors, f"TryIt.html page errors: {page_errors}"
    page.close()

    # C. index.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
    assert_live_regions_mounted(page, "index.html")
    assert page.locator("#sync-rail-feedback").get_attribute("role") == "status"
    assert page.locator("#sync-rail-feedback").get_attribute("aria-live") == "polite"

    page.locator('button.nav-tab[data-view="git-bridge"]').click()
    page.locator("#run-sync-btn").click()
    assert "Synced just now via ord git sync" in (page.locator("#sync-rail-feedback").text_content() or "")
    # First sync updates #sync-rail-feedback directly without double-speaking via #ord-live-status
    page.wait_for_timeout(100)
    assert (page.locator("#ord-live-status").text_content() or "") == "", (
        "index.html: first sync should not double-speak in #ord-live-status"
    )
    # Repeated sync announces cleanly via #ord-live-status
    page.locator("#run-sync-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Synced just now via ord git sync.")
    page.locator("#apply-sync-btn").click()
    wait_for_live_text(page, "#ord-live-status", "via ord git sync.")
    assert not console_errors, f"index.html console errors: {console_errors}"
    assert not page_errors, f"index.html page errors: {page_errors}"
    page.close()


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

            page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

            has_a11y = page.evaluate(
                "typeof window.OrdinalityA11y === 'object' && typeof window.OrdinalityA11y.preserveFocus === 'function'"
            )
            assert has_a11y, "Expected window.OrdinalityA11y.preserveFocus to load on Home.html"

            # 1. Verify zero horizontal overflow at 1280x800 and two-tier geometry
            assert_live_regions_mounted(page, "Home.html")
            output_in_live = page.evaluate(
                """() => Boolean(document.querySelector('#command-output-pre').closest('[aria-live], [role="status"], [role="alert"]'))"""
            )
            assert not output_in_live, "#command-output-pre must stay outside live regions"

            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "Home.html has horizontal overflow at 1280x800"

            widths = page.evaluate(
                """() => ({
                    shell: document.querySelector('.workspace-shell').getBoundingClientRect().width,
                    left: document.querySelector('.file-tree-panel').getBoundingClientRect().width,
                    right: document.querySelector('.diff-command-pane').getBoundingClientRect().width,
                    graph: document.querySelector('.action-graph-timeline').getBoundingClientRect().width
                })"""
            )
            assert abs(widths["left"] - 300) <= 1, f"Expected 300px Working Copy panel, got {widths['left']}"
            assert abs(widths["right"] - 940) <= 4, f"Expected ~940px Diff panel, got {widths['right']}"
            assert abs(widths["graph"] - widths["shell"]) <= 1, (
                f"Expected full-width Action Graph ({widths['shell']}px), got {widths['graph']}"
            )

            # Initial state checks (#4091 selected, 1/3 staged, src/auth/token.rs active)
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 4 (#4091)"
            initial_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert initial_json["head"] == "#4091"
            assert initial_json["staged"] == ["src/auth/token.rs"]
            assert initial_json["modified"] == ["src/auth/session.rs"]

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "home-workbench-default.png"), full_page=False)

            # 1b. Keyboard Tab navigation reaches every topbar control with a 2px #2151DA focus ring
            expected_topbar = [
                ("a.wordmark", "Ordinality wordmark link"),
                ("#repo-selector", "Repository selector"),
                ("#command-palette-input", "Command palette input"),
                ("#command-run-btn", "Command run button"),
            ]
            for selector, label in expected_topbar:
                page.keyboard.press("Tab")
                focus_info = page.evaluate(
                    """(sel) => {
                        const active = document.activeElement;
                        if (!active) return null;
                        const style = window.getComputedStyle(active);
                        return {
                            matches: active.matches(sel),
                            tag: active.tagName,
                            id: active.id,
                            outlineStyle: style.outlineStyle,
                            outlineWidth: style.outlineWidth,
                            outlineColor: style.outlineColor,
                            outlineOffset: style.outlineOffset,
                        };
                    }""",
                    selector,
                )
                assert focus_info is not None and focus_info["matches"], (
                    f"Expected Tab to focus {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineStyle"] == "solid", (
                    f"Expected solid focus ring on {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineWidth"] == "2px", (
                    f"Expected 2px focus ring on {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineColor"] == "rgb(33, 81, 218)", (
                    f"Expected #2151DA focus ring on {label} ({selector}), got {focus_info}"
                )
                if screenshots_dir is not None and selector == "#command-palette-input":
                    page.screenshot(
                        path=str(screenshots_dir / "home-workbench-topbar-focus.png"),
                        full_page=False,
                    )

            # 2. Checking a file checkbox updates staged count and JSON output
            session_cb = page.locator("input[data-stage-checkbox='src/auth/session.rs']")
            session_cb.check()
            assert page.locator("#staged-counter").text_content() == "2/3 staged"
            wait_for_live_text(page, "#ord-live-status", "Staged src/auth/session.rs. 2/3 staged.")
            staged_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert staged_json["staged"] == ["src/auth/token.rs", "src/auth/session.rs"]
            assert staged_json["modified"] == []

            # Uncheck back to verify toggle works both directions
            session_cb.uncheck()
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            unstaged_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert unstaged_json["staged"] == ["src/auth/token.rs"]
            assert unstaged_json["modified"] == ["src/auth/session.rs"]

            # 2b. Verify WCAG 2.2 SC 2.5.8 24x24px target floor, non-overlapping Run button, and wrapper edge click
            target_metrics = page.evaluate(
                """() => {
                    const rect = (el) => {
                        const r = el.getBoundingClientRect();
                        return { width: r.width, height: r.height, left: r.left, right: r.right, top: r.top, bottom: r.bottom };
                    };
                    return {
                        runBtn: rect(document.querySelector('#command-run-btn')),
                        cmdInput: rect(document.querySelector('#command-palette-input')),
                        checkboxTargets: Array.from(document.querySelectorAll('.stage-checkbox-target')).map(rect),
                        checkboxes: Array.from(document.querySelectorAll('.stage-checkbox')).map(rect),
                        hunkBtns: Array.from(document.querySelectorAll('.btn-hunk')).map(rect),
                    };
                }"""
            )
            assert target_metrics["runBtn"]["width"] >= 24 and target_metrics["runBtn"]["height"] >= 24, (
                f"Expected #command-run-btn >= 24x24px, got {target_metrics['runBtn']}"
            )
            assert target_metrics["cmdInput"]["right"] <= target_metrics["runBtn"]["left"], (
                f"Expected #command-run-btn not to overlap #command-palette-input: {target_metrics}"
            )
            assert len(target_metrics["checkboxTargets"]) == 3
            for r in target_metrics["checkboxTargets"] + target_metrics["checkboxes"] + target_metrics["hunkBtns"]:
                assert r["width"] >= 24 and r["height"] >= 24, f"Expected control >= 24x24px, got {r}"

            session_target = page.locator(
                "label.stage-checkbox-target:has(input[data-stage-checkbox='src/auth/session.rs'])"
            )
            session_target.click(position={"x": 1, "y": 1})
            assert page.locator("#staged-counter").text_content() == "2/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            session_target.click(position={"x": 1, "y": 1})
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"

            # 3. Clicking Stage Hunk updates hunk status and output
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"
            page.locator("#btn-stage-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"
            assert "Staged hunk" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-status", "Staged hunk")

            # Select src/auth/session.rs and verify diff switches & Stage Hunk updates staged counter
            page.locator(".file-row[data-file='src/auth/session.rs']").click()
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "Duration::hours(12)" in (page.locator("#diff-lines").text_content() or "")
            page.locator("#btn-stage-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#staged-counter").text_content() == "2/3 staged"

            # Clicking Revert Hunk marks hunk reverted and updates file status
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "REVERTED"
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            # Restore hunk so state is clean for subsequent checks
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"

            # 3b. Keyboard focus retention across file tree and diff hunk re-renders
            session_cb = page.locator("input[data-stage-checkbox='src/auth/session.rs']")
            session_cb.focus()
            page.keyboard.press("Space")
            assert page.locator("#staged-counter").text_content() == "2/3 staged"
            cb_focus = page.evaluate(
                "() => ({ tag: document.activeElement?.tagName, key: document.activeElement?.getAttribute('data-focus-key') })"
            )
            assert cb_focus == {"tag": "INPUT", "key": "file-stage:src/auth/session.rs"}, (
                f"Expected focus to remain on .stage-checkbox after Space toggle, got {cb_focus}"
            )
            page.keyboard.press("Space")
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            cb_focus_back = page.evaluate(
                "() => ({ tag: document.activeElement?.tagName, key: document.activeElement?.getAttribute('data-focus-key') })"
            )
            assert cb_focus_back == {"tag": "INPUT", "key": "file-stage:src/auth/session.rs"}, (
                f"Expected focus to remain on .stage-checkbox after second Space toggle, got {cb_focus_back}"
            )

            token_select_btn = page.locator(".file-select-btn[data-file='src/auth/token.rs']")
            token_select_btn.focus()
            page.keyboard.press("Enter")
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            select_focus = page.evaluate(
                "() => ({ tag: document.activeElement?.tagName, key: document.activeElement?.getAttribute('data-focus-key') })"
            )
            assert select_focus == {"tag": "BUTTON", "key": "file-select:src/auth/token.rs"}, (
                f"Expected focus to remain on .file-select-btn after Enter, got {select_focus}"
            )

            # Focus #btn-stage-hunk and toggle via keyboard (Enter & Space)
            page.locator("#btn-stage-hunk").focus()
            page.keyboard.press("Enter")
            stage_focus = page.evaluate(
                "() => ({ id: document.activeElement?.id, key: document.activeElement?.getAttribute('data-focus-key') })"
            )
            assert stage_focus["id"] == "btn-stage-hunk", (
                f"Expected focus to remain on #btn-stage-hunk after Enter, got {stage_focus}"
            )
            page.keyboard.press("Space")
            stage_focus_back = page.evaluate(
                "() => ({ id: document.activeElement?.id, key: document.activeElement?.getAttribute('data-focus-key') })"
            )
            assert stage_focus_back["id"] == "btn-stage-hunk", (
                f"Expected focus to remain on #btn-stage-hunk after Space, got {stage_focus_back}"
            )

            # Focus #btn-revert-hunk and revert/restore via keyboard
            page.locator("#btn-revert-hunk").focus()
            page.keyboard.press("Enter")
            assert page.locator("#hunk-status-badge").text_content() == "REVERTED"
            assert page.locator("#btn-stage-hunk").is_disabled()
            revert_focus = page.evaluate(
                "() => ({ id: document.activeElement?.id, text: document.activeElement?.textContent })"
            )
            assert revert_focus == {"id": "btn-revert-hunk", "text": "Restore Hunk"}, (
                f"Expected focus to remain on #btn-revert-hunk after Enter, got {revert_focus}"
            )
            page.keyboard.press("Space")
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"
            restore_focus = page.evaluate(
                "() => ({ id: document.activeElement?.id, text: document.activeElement?.textContent })"
            )
            assert restore_focus == {"id": "btn-revert-hunk", "text": "Revert Hunk"}, (
                f"Expected focus to remain on #btn-revert-hunk after restore Space, got {restore_focus}"
            )

            # Re-stage src/auth/token.rs hunk so subsequent ord save check sees 1/3 staged
            page.locator("#btn-stage-hunk").focus()
            page.keyboard.press("Enter")
            assert page.locator("#staged-counter").text_content() == "1/3 staged"

            # Verify preserveFocus fallback when focused #btn-stage-hunk becomes disabled during re-render
            fallback_focus = page.evaluate(
                """() => {
                    const container = document.getElementById('diff-container');
                    const stageBtn = document.getElementById('btn-stage-hunk');
                    stageBtn.focus();
                    const hunkKey = stageBtn.getAttribute('data-focus-key');
                    const hunkId = hunkKey.slice('hunk-stage:'.length);
                    window.OrdinalityA11y.preserveFocus(
                        container,
                        () => {
                            const btn = document.getElementById('btn-stage-hunk');
                            btn.disabled = true;
                        },
                        (focusKey, root) => {
                            if (focusKey && focusKey.startsWith('hunk-stage:')) {
                                const targetKey = 'hunk-revert:' + focusKey.slice('hunk-stage:'.length);
                                return Array.from(root.querySelectorAll('[data-focus-key]')).find(
                                    (el) => el.getAttribute('data-focus-key') === targetKey
                                );
                            }
                            return '.btn-hunk:not(:disabled)';
                        }
                    );
                    const result = {
                        id: document.activeElement?.id,
                        key: document.activeElement?.getAttribute('data-focus-key'),
                        expectedKey: 'hunk-revert:' + hunkId,
                    };
                    document.getElementById('btn-stage-hunk').disabled = false;
                    return result;
                }"""
            )
            assert fallback_focus["id"] == "btn-revert-hunk", (
                f"Expected disabled #btn-stage-hunk fallback to focus #btn-revert-hunk, got {fallback_focus}"
            )
            assert fallback_focus["key"] == fallback_focus["expectedKey"], (
                f"Expected matching hunk-revert focus key, got {fallback_focus}"
            )

            # 4. Clicking DAG nodes and scrubbing timeline synchronizes revision, file tree, and diff
            page.locator(".dag-node[data-id='#4092']").click()
            assert "#4092 Human Checkpoint" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 4 / 4 (#4092)"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "require_same_site_strict" in (page.locator("#diff-lines").text_content() or "")

            # Scrub back to #4090 via timeline range input
            page.locator("#timeline-scrubber").fill("1")
            page.locator("#timeline-scrubber").dispatch_event("input")
            assert "#4090 .git Sync" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 2 / 4 (#4090)"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4090"

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-scrubbed-4090.png"), full_page=False)

            # Click #4091 node to return to Agent Run #8f2a
            page.locator(".dag-node[data-id='#4091']").click()
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "Duration::seconds(15)" in (page.locator("#diff-lines").text_content() or "")

            # 5. Live ord verb buttons & command input
            page.locator(".ord-verb-btn[data-ord-cmd='ord status']").click()
            status_announcement = wait_for_live_text(page, "#ord-live-status", "ord status exited 0")
            assert "{" not in status_announcement, "ord status live announcement must not recite raw JSON"

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_out = page.locator("#command-output-pre").text_content() or ""
            assert "@ #4091 Agent Run #8f2a" in log_out
            assert "o #4090 .git Sync" in log_out
            wait_for_live_text(page, "#ord-live-status", "ord log exited 0")

            page.locator(".ord-verb-btn[data-ord-cmd='ord proof verify']").click()
            proof_out = page.locator("#command-output-pre").text_content() or ""
            assert "Proof OK (offline)" in proof_out
            assert "Ed25519" in proof_out
            wait_for_live_text(page, "#ord-live-status", "Proof OK (offline)")

            page.locator(".ord-verb-btn[data-ord-cmd='ord save']").click()
            save_out = page.locator("#command-output-pre").text_content() or ""
            assert "Saved local snapshot #4093" in save_out
            wait_for_live_text(page, "#ord-live-status", "Saved local snapshot #4093")

            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
            undo_out = page.locator("#command-output-pre").text_content() or ""
            assert "Reverted Agent Run #8f2a" in undo_out
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4090"
            wait_for_live_text(page, "#ord-live-status", "Reverted Agent Run #8f2a")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-after-undo.png"), full_page=False)

            # 6. Triggering exit 1 error announces assertively via role="alert" without moving focus
            page.locator("#command-palette-input").fill("ord unknown-cmd")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            wait_for_live_text(page, "#ord-live-alert", 'Unknown command: "ord unknown-cmd"')

            # Verify zero horizontal overflow remains after live announcements
            overflow_after = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow_after, "Home.html has horizontal overflow after live announcements"

            verify_other_prototypes_live_regions(browser, port)

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: all Playwright 1280x800 Home workbench assertions succeeded.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Home workbench in Playwright at 1280x800.")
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
