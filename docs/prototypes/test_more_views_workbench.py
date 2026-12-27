#!/usr/bin/env python3
"""Playwright end-to-end verification for the five More Views workbench screens."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

MORE_VIEWS = [
    ("rehearsal-matrix", "#view-rehearsal-matrix"),
    ("agent-guardrails", "#view-agent-guardrails"),
    ("op-diff-evolog", "#view-op-diff-evolog"),
    ("key-trust-blame", "#view-key-trust-blame"),
    ("hosted-policy-gates", "#view-hosted-policy-gates"),
]


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def get_cli_commands(page) -> list[str]:
    return page.locator("#cli-log-entries .cli-entry-cmd").all_text_contents()


def count_passive_rows(page, panel_selector: str) -> dict[str, int]:
    return page.evaluate(
        """(selector) => {
            const root = document.querySelector(selector);
            if (!root) return { passiveKv: -1, passiveFile: -1 };
            const interactiveSelector = 'button, select, input, a[href], textarea';
            const kvRows = Array.from(root.querySelectorAll('.kv-row'));
            const passiveKv = kvRows.filter((row) => {
                if (row.matches(interactiveSelector)) return false;
                return !row.querySelector(interactiveSelector);
            }).length;
            const fileRows = Array.from(root.querySelectorAll('.affected-file-row'));
            const passiveFile = fileRows.filter((row) => {
                if (row.matches(interactiveSelector)) return false;
                return !row.querySelector(interactiveSelector);
            }).length;
            return {
                totalKv: kvRows.length,
                passiveKv,
                totalFile: fileRows.length,
                passiveFile
            };
        }""",
        panel_selector,
    )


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

            # 1. Audit all five More Views for zero passive rows and zero horizontal overflow at 1280x800
            for hash_name, panel_sel in MORE_VIEWS:
                page.goto(f"http://127.0.0.1:{port}/index.html#{hash_name}", wait_until="load")
                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > document.documentElement.clientWidth"
                )
                assert not overflow, f"{hash_name} has horizontal overflow at 1280x800"
                counts = count_passive_rows(page, panel_sel)
                assert counts["passiveKv"] == 0, f"{hash_name} still has passive kv-row: {counts}"
                assert counts["passiveFile"] == 0, (
                    f"{hash_name} still has passive affected-file-row: {counts}"
                )

            # 2. View 5: Rehearsal Matrix — Inventory button single line, JSON inspector, inline controls
            page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
            inv_metrics = page.evaluate(
                """() => {
                    const btn = document.getElementById('rehearsal-refresh-inventory-btn');
                    const range = document.createRange();
                    range.selectNodeContents(btn);
                    const rects = Array.from(range.getClientRects());
                    const box = btn.getBoundingClientRect();
                    return {
                        text: (btn.textContent || '').trim(),
                        lineRects: rects.length,
                        height: box.height,
                        width: box.width
                    };
                }"""
            )
            assert inv_metrics["text"] == "Inventory"
            assert inv_metrics["lineRects"] == 1, (
                f"Inventory button wrapped across multiple lines: {inv_metrics}"
            )
            assert inv_metrics["height"] <= 30, f"Inventory button too tall: {inv_metrics}"

            # Collapsed JSON strip: zero overflow, aria-expanded=false
            toggle_btn = page.locator("#rehearsal-toggle-json-btn")
            assert toggle_btn.get_attribute("aria-expanded") == "false"
            collapsed_overflow = page.evaluate(
                """() => {
                    const el = document.getElementById('rehearsal-cli-json');
                    return el.scrollWidth > el.clientWidth;
                }"""
            )
            assert not collapsed_overflow, "Collapsed #rehearsal-cli-json has horizontal overflow"

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "rehearsal-matrix-collapsed.png"), full_page=True
                )

            # Expand JSON inspector: pretty-printed, wrapped, <= 220px height, zero horizontal overflow
            toggle_btn.click()
            assert toggle_btn.get_attribute("aria-expanded") == "true"
            json_metrics = page.evaluate(
                """() => {
                    const el = document.getElementById('rehearsal-cli-json');
                    return {
                        scrollWidth: el.scrollWidth,
                        clientWidth: el.clientWidth,
                        clientHeight: el.clientHeight,
                        text: el.textContent || ''
                    };
                }"""
            )
            assert json_metrics["scrollWidth"] <= json_metrics["clientWidth"], (
                f"Expanded #rehearsal-cli-json overflows horizontally: {json_metrics}"
            )
            assert json_metrics["clientHeight"] <= 222, (
                f"Expanded #rehearsal-cli-json exceeds 220px cap: {json_metrics}"
            )
            assert "\n  " in json_metrics["text"], "JSON output should be pretty-printed"

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "rehearsal-matrix-expanded.png"), full_page=True
                )

            # Copy JSON button feedback
            page.locator("#rehearsal-copy-json-btn").click()
            assert "Copied formatted rehearsal JSON payload." in (
                page.locator("#rehearsal-feedback").text_content() or ""
            )

            # Overlay cap stepper (64 -> 128 MiB)
            page.locator('#rehearsal-overlay-stats button[data-cap-step="1"]').click()
            assert "128 MiB" in (page.locator("#rehearsal-cap-summary").text_content() or "")

            # Inline base revision select syncs with left rail
            page.locator("#rehearsal-inspector-base-select").select_option("release/1.4")
            assert page.locator("#rehearsal-base-select").input_value() == "release/1.4"

            # Clicking conflict file row opens Conflict Resolver
            page.locator('#rehearsal-inspector-body button[data-rehearsal-open-file="src/auth/token.rs"]').click()
            assert page.locator("#view-conflict-resolver.is-active").count() == 1

            # Clicking Mutations written jump button opens Action Log
            page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
            page.locator("#rehearsal-view-audit-log-btn").click()
            assert page.locator("#view-action-log.is-active").count() == 1

            # 3. View 6: Agent Guardrails — copy-reveal, scope filter, TTL stepper, workload switcher, deny toggles
            page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
            run_id_btn = page.locator('#agent-detail-meta button[data-copy-reveal="agent-run-id"]')
            assert run_id_btn.get_attribute("aria-expanded") == "false"
            run_id_btn.click()
            assert run_id_btn.get_attribute("aria-expanded") == "true"

            page.locator('#agent-policy-meta button[data-ttl-step="1"]').click()
            assert "24h" in (page.locator("#agent-policy-meta").text_content() or "")

            page.locator("#agent-workload-select").select_option("auth-bot")
            assert page.locator("#agent-workload-select").input_value() == "auth-bot"

            deny_btn = page.locator('#agent-policy-denies button[data-deny-rule-idx="0"]')
            assert deny_btn.get_attribute("aria-pressed") == "true"
            deny_btn.click()
            assert deny_btn.get_attribute("aria-pressed") == "false"

            # File Stat mode also has zero passive affected-file-row
            page.locator("#agent-mode-stat-btn").click()
            stat_counts = count_passive_rows(page, "#view-agent-guardrails")
            assert stat_counts["passiveFile"] == 0, f"Agent File Stat has passive rows: {stat_counts}"

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "agent-guardrails.png"), full_page=True
                )

            # 4. View 7: Op Diff & Evolog — swap range, wc filter, branch filter, path jump to blame
            page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
            swap_btn = page.locator("#opdiff-swap-range-btn")
            assert swap_btn.get_attribute("aria-pressed") == "false"
            swap_btn.click()
            assert swap_btn.get_attribute("aria-pressed") == "true"
            assert "op_91f4c2 -> op_91f1d0" in (
                page.locator("#opdiff-summary-meta").text_content() or ""
            )

            branch_btn = page.locator('#opdiff-branch-deltas button[data-opdiff-branch-filter="auth-leeway"]')
            branch_btn.click()
            assert branch_btn.get_attribute("aria-pressed") == "true"

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "op-diff-evolog.png"), full_page=True
                )

            page.locator('#opdiff-path-stats button[data-opdiff-blame-path="src/session/store.rs"]').click()
            assert page.locator("#view-key-trust-blame.is-active").count() == 1
            assert page.locator("#blame-file-select").input_value() == "src/session/store.rs"

            # 5. View 8: Key Trust & Blame — 6 semantic blame-rev-btn buttons & provenance jumps
            page.locator("#blame-file-select").select_option("src/auth/token.rs")
            blame_btns = page.locator("#blame-tbody button.blame-rev-btn")
            assert blame_btns.count() == 6, f"Expected 6 blame-rev-btn buttons, got {blame_btns.count()}"

            # Human signer provenance button toggles highlight filter
            signer_btn = page.locator('#provenance-summary-body button[data-prov-signer="workstation-primary"]')
            signer_btn.click()
            assert signer_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#blame-tbody tr.is-blame-highlighted").count() == 2

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "key-trust-blame.png"), full_page=True
                )

            # Clicking Line Blame revision button 4091a8c2 navigates to op-diff-evolog with snapshot focused
            rev_btn = page.locator('#blame-tbody button.blame-rev-btn[data-blame-rev="4091a8c2"]').first
            rev_btn.focus()
            page.keyboard.press("Enter")
            assert page.locator("#view-op-diff-evolog.is-active").count() == 1
            assert page.locator("#evolog-timeline-list .evolog-item.is-focused").count() == 1
            assert any("ord op show op_91f4c2" in c for c in get_cli_commands(page))

            # Clicking verified agent run provenance row jumps to agent-guardrails with dc1b867b selected
            page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
            page.locator('#provenance-summary-body button[data-prov-agent-run="dc1b867b"]').click()
            assert page.locator("#view-agent-guardrails.is-active").count() == 1
            assert "dc1b867b" in (page.locator("#agent-detail-heading").text_content() or "")

            # 6. View 9: Hosted Policy Gates — target ref, copy-reveal, steppers, toggles, signature & state actions
            page.goto(f"http://127.0.0.1:{port}/index.html#hosted-policy-gates", wait_until="load")
            digest_btn = page.locator('#hosted-preview-meta button[data-copy-reveal="hosted-digest"]')
            initial_digest = digest_btn.text_content() or ""

            # Toggle a grant chip and verify digest recomputes
            grant_btn = page.locator('#hosted-preview-lists button[data-hosted-toggle-val="evidence_writer"]')
            assert grant_btn.get_attribute("aria-pressed") == "true"
            grant_btn.click()
            assert grant_btn.get_attribute("aria-pressed") == "false"
            updated_digest = digest_btn.text_content() or ""
            assert updated_digest != initial_digest, "Toggling grant should recompute preview digest"

            # Retention stepper updates retention days
            page.locator('#hosted-preview-meta button[data-hosted-ret-step="1"]').click()
            assert "180d" in (page.locator("#hosted-preview-meta").text_content() or "")

            # Activation state button triggers dry-run verification
            page.locator("#hosted-state-dryrun-btn").click()
            assert "Dry-run PASS" in (
                page.locator("#hosted-policy-feedback").text_content() or ""
            )

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "hosted-policy-gates.png"), full_page=True
                )

            # Publisher signature button jumps to key-trust-blame
            page.locator("#hosted-sig-jump-btn").click()
            assert page.locator("#view-key-trust-blame.is-active").count() == 1

            assert not console_errors, f"Console errors detected: {console_errors}"
            assert not page_errors, f"Page errors detected: {page_errors}"

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    print("PASS: all five More Views inline controls, blame buttons, and wrapped JSON inspector verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify More Views workbench screens with Playwright.")
    parser.add_argument(
        "--screenshots",
        type=Path,
        default=None,
        help="Optional directory for 1280x800 PNG verification screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
