#!/usr/bin/env python3
"""Playwright verification for eliminating passive readouts and fold clipping across all views."""

from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def run_suite() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(ROOT)))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(
                viewport={"width": 1280, "height": 800},
                permissions=["clipboard-read", "clipboard-write"],
            )
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. #offline-proofs: all 14 JSON fields fit above y=800 at 1280x800 without clipping
            page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
            page.wait_for_selector("#view-offline-proofs.is-active")
            proof_metrics = page.evaluate(
                """() => {
                    const viewer = document.getElementById('proof-json-viewer');
                    const btns = Array.from(viewer.querySelectorAll('.json-field-btn'));
                    const last = btns[btns.length - 1];
                    const lr = last ? last.getBoundingClientRect() : null;
                    return {
                        count: btns.length,
                        lastText: last ? last.textContent.trim() : '',
                        lastBottom: lr ? Math.ceil(lr.bottom) : null,
                        scrollWidth: document.documentElement.scrollWidth,
                        scrollHeight: document.documentElement.scrollHeight,
                    };
                }"""
            )
            assert proof_metrics["count"] == 8, f"Expected 8 canonical JSON fields, got {proof_metrics}"
            assert '"first_refusal": null' in proof_metrics["lastText"], f"Unexpected last field: {proof_metrics}"
            assert proof_metrics["lastBottom"] <= 800, f"Last JSON field clipped below 800px: {proof_metrics}"
            assert proof_metrics["scrollWidth"] <= 1280, f"Horizontal overflow in #offline-proofs: {proof_metrics}"

            # 2. #action-log: every .dry-run-files row has a focusable button updating diff or navigating
            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            page.wait_for_selector("#view-action-log.is-active")
            page.click("#preview-undo-btn")
            page.wait_for_selector("#dry-run-panel:not(.is-hidden)")

            row_buttons = page.locator("#dry-run-panel .dry-run-files li button.dry-run-file-btn")
            assert row_buttons.count() == 3, f"Expected 3 interactive dry-run rows, got {row_buttons.count()}"

            # Click second revert file row -> updates active diff to src/auth/session.rs
            page.locator('#dry-run-panel .dry-run-file-btn[data-file-path="src/auth/session.rs"]').click()
            assert page.locator("#diff-filename").text_content().strip() == "src/auth/session.rs"

            # Diff toolbar: Changed only, Copy diff, Export patch, Inspect signature
            before_lines = page.locator("#diff-lines .diff-line").count()
            page.click("#al-diff-changed-only-btn")
            assert page.locator("#al-diff-changed-only-btn").get_attribute("aria-pressed") == "true"
            after_lines = page.locator("#diff-lines .diff-line").count()
            assert after_lines < before_lines, f"Changed only did not filter context lines ({after_lines} vs {before_lines})"
            page.click("#al-diff-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('al-diff-copy-btn')?.textContent || '').trim() === 'Copied'"
            )
            page.click("#al-diff-export-btn")
            page.wait_for_function(
                "() => (document.getElementById('al-diff-export-btn')?.textContent || '').trim() === 'Copied'"
            )

            # Click preserve #4092 row -> selects #4092 in inspector
            page.locator('#dry-run-panel .dry-run-file-btn[data-checkpoint-id="4092"]').click()
            assert page.locator("#inspector-action-id").text_content().strip() == "#4092"

            # Re-select src/auth/token.rs and jump to Working Copy
            page.locator('#dry-run-panel .dry-run-file-btn[data-file-path="src/auth/token.rs"]').click()
            assert page.locator("#diff-filename").text_content().strip() == "src/auth/token.rs"
            page.locator('#dry-run-panel .dry-run-jump-btn[data-file-path="src/auth/token.rs"]').click()
            assert page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")

            # 3. #pr-workbench: Copy, Filter, and Expand controls on #pr-cli-output-pre
            page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
            page.wait_for_selector("#view-pr-workbench.is-active")
            initial_pre = page.locator("#pr-cli-output-pre").text_content() or ""
            assert "1786" in initial_pre
            page.fill("#pr-cli-output-filter", "proof_bundle")
            filtered_pre = page.locator("#pr-cli-output-pre").text_content() or ""
            assert "proof_bundle" in filtered_pre and len(filtered_pre) < len(initial_pre)
            page.fill("#pr-cli-output-filter", "")
            page.click("#pr-cli-output-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('pr-cli-output-status')?.textContent || '').includes('Copied')"
            )
            page.click("#pr-cli-output-expand-btn")
            assert page.locator("#pr-cli-output-expand-btn").get_attribute("aria-expanded") == "true"
            assert page.locator("#pr-output-strip").evaluate("el => el.classList.contains('is-expanded')")
            assert page.evaluate("document.documentElement.scrollWidth") <= 1280
            page.click("#pr-cli-output-expand-btn")
            assert page.locator("#pr-cli-output-expand-btn").get_attribute("aria-expanded") == "false"

            # 4. #key-trust-blame: Copy Manifest, Diff/Raw toggle, and Export feedback on #key-manifest-preview
            page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
            page.wait_for_selector("#view-key-trust-blame.is-active")
            page.click("#key-manifest-mode-btn")
            assert page.locator("#key-manifest-mode-btn").get_attribute("aria-pressed") == "true"
            diff_manifest = page.locator("#key-manifest-preview").text_content() or ""
            assert "--- a/" in diff_manifest and "+++ b/" in diff_manifest
            page.click("#key-manifest-copy-btn")
            page.wait_for_function(
                "() => (document.getElementById('key-manifest-status')?.textContent || '').includes('Copied')"
            )
            page.click("#key-export-manifest-btn")
            assert "Exported" in (page.locator("#key-manifest-status").text_content() or "")
            assert page.evaluate("document.documentElement.scrollWidth") <= 1280

            # 5 & 6. HowItWorks.html: interactive selective undo & offline proof signature profile controls
            page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="load")
            assert page.evaluate("document.documentElement.scrollWidth") <= 1280

            # Selective undo toggles applied state while preserving human feature
            page.click("#wf-apply-undo")
            assert (page.locator("#wf-step4-badge").text_content() or "").strip() == "Applied"
            assert page.locator("#wf-export-btn").is_visible()

            # Proof JSON starts gated behind Pending offline verification placeholder
            pending_out = page.locator("#wf-proof-json").text_content() or ""
            assert "Pending offline verification" in pending_out, pending_out
            assert '"ok": true' not in pending_out and '"accepted": true' not in pending_out, pending_out

            # Verify change.ocp reveals real ordinality.cli.v1 envelope, and strict profile switches fixture
            page.click("#wf-proof-verify")
            comp_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"schema": "ordinality.cli.v1"' in comp_out and '"ok": true' in comp_out, comp_out
            assert '"accepted": true' in comp_out and '"verifier_status"' in comp_out, comp_out

            strict_btn = page.locator("#wf-profile-strict")
            strict_btn.focus()
            page.keyboard.press("Space")
            assert strict_btn.get_attribute("aria-pressed") == "true"
            assert (page.locator("#wf-proof-sig").text_content() or "").strip() == "ML-DSA-87 (Strict)"
            sig_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"schema": "ordinality.cli.v1"' in sig_out and '"ok": true' in sig_out, sig_out
            assert '"pqvcs/read-only-verifier-contract/v1"' in sig_out, sig_out
            assert sig_out != comp_out, "Switching signature profile must update CLI proof fixture"

            page.click("#wf-proof-tamper")
            tamper_pending = page.locator("#wf-proof-json").text_content() or ""
            assert "Pending offline verification" in tamper_pending, tamper_pending
            page.click("#wf-proof-verify")
            assert page.locator("#wf-proof-tamper").get_attribute("aria-pressed") == "true"
            tamper_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"proof_refused"' in tamper_out and '"ERR_PCC_DIGEST_MISMATCH"' in tamper_out, tamper_out
            assert '"ok": false' in tamper_out and '"accepted": false' in tamper_out, tamper_out

            page.click("#wf-proof-scope")
            scope_pending = page.locator("#wf-proof-json").text_content() or ""
            assert "Pending offline verification" in scope_pending, scope_pending
            page.click("#wf-proof-verify")
            assert page.locator("#wf-proof-scope").get_attribute("aria-pressed") == "true"
            scope_out = page.locator("#wf-proof-json").text_content() or ""
            assert '"proof_refused"' in scope_out and '"ERR_ACW_SCOPE"' in scope_out, scope_out
            assert '"ok": false' in scope_out and '"accepted": false' in scope_out, scope_out

            # 6. 1280x800 unclipped CLI command chips, readiness badges, checkpoint labels, and clipboard copy
            clip_page = browser.new_page(viewport={"width": 1280, "height": 800})
            clip_page.add_init_script(
                """
                (() => {
                    window.__ordClipboardWrites = [];
                    window.__ordAllowClipboard = true;
                    Object.defineProperty(navigator, 'clipboard', {
                        configurable: true,
                        value: {
                            writeText: (text) => {
                                if (window.__ordAllowClipboard) {
                                    window.__ordClipboardWrites.push(String(text));
                                    return Promise.resolve();
                                }
                                return Promise.reject(new DOMException('Clipboard permission denied', 'NotAllowedError'));
                            },
                        },
                    });
                })();
                """
            )
            clip_page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            clip_page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 6a. #conflict-resolver: #resolver-proof-cmd starts single-line with expand toggle, has full title, wraps when expanded, and copies full command
            clip_page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            clip_page.wait_for_selector("#view-conflict-resolver.is-active")
            resolver_cmd_metrics = clip_page.evaluate(
                """() => {
                    const cmd = document.getElementById('resolver-proof-cmd');
                    const rail = document.getElementById('resolver-proof-rail');
                    const toggleBtn = document.getElementById('resolver-toggle-cmd-btn');
                    const copyBtn = document.getElementById('resolver-copy-cmd-btn');
                    return {
                        text: (cmd?.textContent || '').trim(),
                        title: (cmd?.getAttribute('title') || '').trim(),
                        clientWidth: cmd ? cmd.clientWidth : 0,
                        scrollWidth: cmd ? cmd.scrollWidth : 0,
                        collapsedHeight: cmd ? Math.ceil(cmd.getBoundingClientRect().height) : 0,
                        railWidth: rail ? Math.ceil(rail.getBoundingClientRect().width) : 0,
                        hasToggleBtn: Boolean(toggleBtn),
                        toggleExpanded: toggleBtn ? toggleBtn.getAttribute('aria-expanded') : null,
                        hasCopyBtn: Boolean(copyBtn),
                        docScrollWidth: document.documentElement.scrollWidth,
                    };
                }"""
            )
            assert resolver_cmd_metrics["hasToggleBtn"], f"Missing #resolver-toggle-cmd-btn: {resolver_cmd_metrics}"
            assert resolver_cmd_metrics["toggleExpanded"] == "false", resolver_cmd_metrics
            assert resolver_cmd_metrics["hasCopyBtn"], f"Missing #resolver-copy-cmd-btn: {resolver_cmd_metrics}"
            assert resolver_cmd_metrics["text"].startswith("ord proof verify "), resolver_cmd_metrics
            assert resolver_cmd_metrics["title"] == resolver_cmd_metrics["text"], resolver_cmd_metrics
            assert resolver_cmd_metrics["collapsedHeight"] <= 28, (
                f"#resolver-proof-cmd not single-line when collapsed: {resolver_cmd_metrics}"
            )
            assert resolver_cmd_metrics["railWidth"] <= 260, f"Right rail exceeded 260px: {resolver_cmd_metrics}"
            assert resolver_cmd_metrics["docScrollWidth"] <= 1280, resolver_cmd_metrics

            # Copy while collapsed still copies the full command
            clip_page.click("#resolver-copy-cmd-btn")
            clip_page.wait_for_function(
                "() => (document.getElementById('resolver-copy-cmd-btn')?.textContent || '').trim() === 'Copied'"
            )
            assert clip_page.evaluate("() => window.__ordClipboardWrites.at(-1)") == resolver_cmd_metrics["text"]

            # Expanding wraps cleanly inside the 260px rail without horizontal clipping
            clip_page.click("#resolver-toggle-cmd-btn")
            expanded_cmd_metrics = clip_page.evaluate(
                """() => {
                    const cmd = document.getElementById('resolver-proof-cmd');
                    const toggleBtn = document.getElementById('resolver-toggle-cmd-btn');
                    return {
                        toggleExpanded: toggleBtn ? toggleBtn.getAttribute('aria-expanded') : null,
                        clientWidth: cmd ? cmd.clientWidth : 0,
                        scrollWidth: cmd ? cmd.scrollWidth : 0,
                        expandedHeight: cmd ? Math.ceil(cmd.getBoundingClientRect().height) : 0,
                        docScrollWidth: document.documentElement.scrollWidth,
                    };
                }"""
            )
            assert expanded_cmd_metrics["toggleExpanded"] == "true", expanded_cmd_metrics
            assert expanded_cmd_metrics["scrollWidth"] <= expanded_cmd_metrics["clientWidth"], (
                f"#resolver-proof-cmd clipped when expanded: {expanded_cmd_metrics}"
            )
            assert expanded_cmd_metrics["expandedHeight"] > resolver_cmd_metrics["collapsedHeight"], (
                f"#resolver-proof-cmd did not expand: {expanded_cmd_metrics}"
            )
            assert expanded_cmd_metrics["docScrollWidth"] <= 1280, expanded_cmd_metrics
            clip_page.click("#resolver-toggle-cmd-btn")
            assert clip_page.locator("#resolver-toggle-cmd-btn").get_attribute("aria-expanded") == "false"

            # Clipboard permission denial falls back to Copy failed + is-warn status
            clip_page.evaluate("() => { window.__ordAllowClipboard = false; }")
            clip_page.click("#resolver-copy-cmd-btn")
            clip_page.wait_for_function(
                "() => (document.getElementById('resolver-copy-cmd-btn')?.textContent || '').trim() === 'Copy failed'"
            )
            assert clip_page.locator("#resolver-proof-verify-status").evaluate("el => el.classList.contains('is-warn')")
            clip_page.evaluate("() => { window.__ordAllowClipboard = true; }")

            # 6b. #offline-proofs: #proof-detail-cmd wraps cleanly, has title, and copies full command
            clip_page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
            clip_page.wait_for_selector("#view-offline-proofs.is-active")
            proof_cmd_metrics = clip_page.evaluate(
                """() => {
                    const cmd = document.getElementById('proof-detail-cmd');
                    const copyBtn = document.getElementById('proof-copy-cmd-btn');
                    return {
                        text: (cmd?.textContent || '').trim(),
                        title: (cmd?.getAttribute('title') || '').trim(),
                        clientWidth: cmd ? cmd.clientWidth : 0,
                        scrollWidth: cmd ? cmd.scrollWidth : 0,
                        hasCopyBtn: Boolean(copyBtn),
                        docScrollWidth: document.documentElement.scrollWidth,
                    };
                }"""
            )
            assert proof_cmd_metrics["hasCopyBtn"], f"Missing #proof-copy-cmd-btn: {proof_cmd_metrics}"
            assert proof_cmd_metrics["text"].endswith("--json"), proof_cmd_metrics
            assert proof_cmd_metrics["title"] == proof_cmd_metrics["text"], proof_cmd_metrics
            assert proof_cmd_metrics["scrollWidth"] <= proof_cmd_metrics["clientWidth"], (
                f"#proof-detail-cmd clipped: {proof_cmd_metrics}"
            )
            assert proof_cmd_metrics["docScrollWidth"] <= 1280, proof_cmd_metrics

            clip_page.click("#proof-copy-cmd-btn")
            clip_page.wait_for_function(
                "() => (document.getElementById('proof-copy-cmd-btn')?.textContent || '').trim() === 'Copied'"
            )
            assert clip_page.evaluate("() => window.__ordClipboardWrites.at(-1)") == proof_cmd_metrics["text"]

            # 6c. #rehearsal-matrix: candidate readiness badges never clip
            clip_page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
            clip_page.wait_for_selector("#view-rehearsal-matrix.is-active")
            rehearsal_metrics = clip_page.evaluate(
                """() => {
                    const chips = Array.from(document.querySelectorAll('#rehearsal-candidate-list .candidate-row .code-chip'));
                    return {
                        badges: chips.map((el) => ({
                            text: (el.textContent || '').trim(),
                            clientWidth: el.clientWidth,
                            scrollWidth: el.scrollWidth,
                        })),
                        docScrollWidth: document.documentElement.scrollWidth,
                    };
                }"""
            )
            assert rehearsal_metrics["badges"], "Expected rehearsal readiness badges"
            assert any("(missing head)" in b["text"] for b in rehearsal_metrics["badges"]), rehearsal_metrics
            assert any("(ready)" in b["text"] for b in rehearsal_metrics["badges"]), rehearsal_metrics
            for badge in rehearsal_metrics["badges"]:
                assert badge["scrollWidth"] <= badge["clientWidth"], f"Rehearsal badge clipped: {badge}"
            assert rehearsal_metrics["docScrollWidth"] <= 1280, rehearsal_metrics

            # 6d. #agent-guardrails: checkpoint labels are not 22-char sliced or clipped, with full title
            clip_page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
            clip_page.wait_for_selector("#view-agent-guardrails.is-active")
            cp_metrics = clip_page.evaluate(
                """() => {
                    const labels = Array.from(document.querySelectorAll('#agent-checkpoint-list .agent-checkpoint-label'));
                    return {
                        labels: labels.map((el) => ({
                            text: (el.textContent || '').trim(),
                            title: (el.getAttribute('title') || '').trim(),
                            clientWidth: el.clientWidth,
                            scrollWidth: el.scrollWidth,
                        })),
                        docScrollWidth: document.documentElement.scrollWidth,
                    };
                }"""
            )
            assert cp_metrics["labels"], "Expected agent checkpoint labels"
            for label in cp_metrics["labels"]:
                assert label["title"] == label["text"], f"Checkpoint title mismatch: {label}"
                assert "helpe ·" not in label["text"], f"Checkpoint label mid-word sliced: {label}"
                assert label["scrollWidth"] <= label["clientWidth"], f"Checkpoint label clipped: {label}"
            assert cp_metrics["docScrollWidth"] <= 1280, cp_metrics
            clip_page.close()

            # 7. Shared interactive diff surfaces & status cards across all 6 core views at 1280x800
            interactive_ctrl_sel = "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href]"
            surface_page = browser.new_page(
                viewport={"width": 1280, "height": 800},
                permissions=["clipboard-read", "clipboard-write"],
            )
            surface_page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            surface_page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 7a. Working Copy baseline
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            surface_page.wait_for_selector("#view-working-copy.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            assert surface_page.locator(f"#diff-container {interactive_ctrl_sel}").count() > 0

            # 7b. PR Workbench baseline
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
            surface_page.wait_for_selector("#view-pr-workbench.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            assert surface_page.locator(f"#pr-diff-lines {interactive_ctrl_sel}").count() > 0

            # 7c. Git Bridge: interactive .stat-grid-2 + #bridge-diff-body hunk controls
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")
            surface_page.wait_for_selector("#view-git-bridge.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            assert surface_page.locator(f"#view-git-bridge .stat-grid-2 {interactive_ctrl_sel}").count() >= 2
            assert surface_page.locator(f"#bridge-diff-body {interactive_ctrl_sel}").count() >= 6

            surface_page.click("#bridge-stat-parked-btn")
            assert surface_page.locator("#bridge-stat-parked-btn").get_attribute("aria-pressed") == "true"
            assert surface_page.locator("#bridge-revisions-tbody tr").count() == 1
            surface_page.click("#bridge-stat-parked-btn")
            assert surface_page.locator("#bridge-stat-parked-btn").get_attribute("aria-pressed") == "false"
            assert surface_page.locator("#bridge-revisions-tbody tr").count() == 3

            assert "2/2 hunks selected" in (surface_page.locator("#bridge-diff-body [data-ids-summary-count]").text_content() or "")
            surface_page.locator("#bridge-diff-body .ids-hunk-checkbox").first.uncheck()
            assert "1/2 hunks selected" in (surface_page.locator("#bridge-diff-body [data-ids-summary-count]").text_content() or "")
            surface_page.click("#bridge-sync-selected-btn")
            assert "Synced 1 hunk" in (surface_page.locator("#dry-run-output").text_content() or "")
            surface_page.locator('#bridge-diff-body [data-ids-hunk-action="sync-hunk"]').first.click()
            assert "Synced 1 hunk" in (surface_page.locator("#dry-run-output").text_content() or "")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280

            # 7d. Agent Guardrails: interactive .unified-diff-box hunk actions (Filter Path & Deny Path)
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
            surface_page.wait_for_selector("#view-agent-guardrails.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            assert surface_page.locator(f"#view-agent-guardrails .unified-diff-box {interactive_ctrl_sel}").count() >= 4

            filter_path_btn = surface_page.locator('#view-agent-guardrails .unified-diff-box [data-ids-hunk-action="filter-path"]').first
            filter_path_btn.click()
            assert filter_path_btn.get_attribute("aria-pressed") == "true"
            assert "src/auth/token.rs" in (surface_page.locator("#agent-pane-label").text_content() or "")
            filter_path_btn.click()
            assert filter_path_btn.get_attribute("aria-pressed") == "false"

            deny_path_btn = surface_page.locator('#view-agent-guardrails .unified-diff-box [data-ids-hunk-action="deny-path"]').first
            deny_path_btn.click()
            assert "src/auth/token.rs" in (surface_page.locator("#agent-policy-denies").text_content() or "")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280

            # 7e. Action Log: interactive #diff-lines hunk controls + Open in Working Copy
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            surface_page.wait_for_selector("#view-action-log.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            assert surface_page.locator(f"#diff-lines {interactive_ctrl_sel}").count() >= 3

            surface_page.click("#al-diff-changed-only-btn")
            assert surface_page.locator(f"#diff-lines {interactive_ctrl_sel}").count() >= 3
            surface_page.locator('#diff-lines [data-ids-hunk-action="open-wc"]').first.click()
            assert surface_page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")

            # 7f. Conflict Resolver: Base column line pickers + interactive .attestation-card buttons
            surface_page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            surface_page.wait_for_selector("#view-conflict-resolver.is-active")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            base_pickers = surface_page.locator('#resolver-diff-grid .diff-col:first-child .diff-code .diff-line-checkbox[data-picker-side="base"]')
            assert base_pickers.count() >= 1, "Expected interactive Base line pickers in Conflict Resolver"
            assert surface_page.locator(f"#view-conflict-resolver .attestation-card {interactive_ctrl_sel}").count() >= 3

            base_pickers.first.check()
            hunk1_val = surface_page.locator('textarea[data-hunk-editor="0"]').input_value()
            assert "SystemTime::now()" in hunk1_val, f"Expected Base line in resolved preview, got {hunk1_val!r}"

            surface_page.click("#resolver-attestation-signer-btn")
            assert "agent-runner-04" in (surface_page.locator("#resolver-proof-verify-status").text_content() or "")
            assert surface_page.evaluate("document.documentElement.scrollWidth") <= 1280
            surface_page.close()

            assert not console_errors, f"Console errors encountered: {console_errors}"
            assert not page_errors, f"Page errors encountered: {page_errors}"

            browser.close()
    finally:
        server.shutdown()


if __name__ == "__main__":
    run_suite()
    print("PASS: Passive readouts eliminated and #offline-proofs fold clipping resolved across all views.")
