#!/usr/bin/env python3
"""Playwright 1280x800 functional verification for all 5 More Views workbench panels."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

MORE_VIEWS: tuple[str, ...] = (
    "rehearsal-matrix",
    "agent-guardrails",
    "op-diff-evolog",
    "key-trust-blame",
    "hosted-policy-gates",
)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _get_cli_commands(page) -> list[str]:
    return [c.strip() for c in page.locator("#cli-log-entries .cli-entry-cmd").all_text_contents()]


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            return {
                scrollWidth: doc.scrollWidth,
                clientWidth: doc.clientWidth,
            };
        }"""
    )
    assert metrics["scrollWidth"] <= metrics["clientWidth"], (
        f"Horizontal overflow at 1280x800 in {label}: {metrics}"
    )


def _navigate_via_more_views_menu(page, view_name: str) -> None:
    menu = page.locator("#more-views-menu")
    if not menu.evaluate("el => el.open"):
        page.locator("#more-views-menu > summary").click()
    assert menu.evaluate("el => el.open"), f"#more-views-menu did not open before selecting {view_name}"
    page.locator(f'#more-views-menu .nav-tab[data-view="{view_name}"]').click()

    panel = page.locator(f'.view-panel[data-view-panel="{view_name}"]')
    assert "is-active" in (panel.get_attribute("class") or ""), (
        f"Panel {view_name} did not become active via #more-views-menu"
    )
    assert not menu.evaluate("el => el.open"), (
        f"#more-views-menu did not close after selecting {view_name}"
    )
    assert "has-active" in (menu.get_attribute("class") or ""), (
        f"#more-views-menu missing .has-active after selecting {view_name}"
    )
    current_hash = page.evaluate("() => window.location.hash")
    assert current_hash.startswith(f"#{view_name}"), (
        f"Expected URL hash to start with #{view_name}, got {current_hash!r}"
    )
    _assert_no_horizontal_overflow(page, f"menu navigation -> {view_name}")


def _verify_hash_navigation(page, port: int) -> None:
    for view_name in MORE_VIEWS:
        page.goto(f"http://127.0.0.1:{port}/index.html#{view_name}", wait_until="load")
        panel = page.locator(f'.view-panel[data-view-panel="{view_name}"]')
        assert "is-active" in (panel.get_attribute("class") or ""), (
            f"Direct hash navigation #{view_name} did not activate panel"
        )
        menu = page.locator("#more-views-menu")
        assert "has-active" in (menu.get_attribute("class") or ""), (
            f"Direct hash navigation #{view_name} did not mark #more-views-menu.has-active"
        )
        _assert_no_horizontal_overflow(page, f"hash navigation #{view_name}")


def _verify_rehearsal_matrix(page, screenshots_dir: Path | None) -> None:
    _navigate_via_more_views_menu(page, "rehearsal-matrix")

    # 1. Refresh inventory
    page.locator("#rehearsal-refresh-inventory-btn").click()
    assert "Refreshed candidate inventory" in page.locator("#rehearsal-feedback").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord rehearse inventory --json" in c for c in cmds), (
        f"Expected ord rehearse inventory command in CLI drawer, got {cmds}"
    )

    # 2. Switch base revision
    page.locator("#rehearsal-base-select").select_option("release/1.4")
    cap_summary = page.locator("#rehearsal-cap-summary").inner_text()
    assert "Base: release/1.4" in cap_summary, f"Expected updated base summary, got {cap_summary!r}"
    cli_strip_cmd = page.locator("#rehearsal-cli-cmd").inner_text()
    assert "ord rehearse pairs --base release/1.4 --json" in cli_strip_cmd, (
        f"Unexpected rehearsal CLI strip cmd: {cli_strip_cmd!r}"
    )
    cmds = _get_cli_commands(page)
    assert any("ord rehearse pairs --base release/1.4 --json" in c for c in cmds), (
        f"Expected rehearsal base change command in CLI drawer, got {cmds}"
    )

    # 3. Inspect a different matrix cell
    non_selected_cell = page.locator("#rehearsal-matrix-table .matrix-cell-btn:not(.is-selected)").first
    pair_attr = non_selected_cell.get_attribute("data-rehearse-pair")
    assert pair_attr, "Expected non-selected matrix cell to have data-rehearse-pair"
    non_selected_cell.click()
    part_a, part_b = pair_attr.split("|", 1)
    inspector_title = page.locator("#rehearsal-inspector-title").inner_text()
    assert part_a in inspector_title and part_b in inspector_title, (
        f"Expected pair inspector title to include {part_a} and {part_b}, got {inspector_title!r}"
    )
    cmds = _get_cli_commands(page)
    assert any(
        f"--candidate {part_a} --candidate {part_b}" in c
        or f"--candidate {part_b} --candidate {part_a}" in c
        for c in cmds
    ), f"Expected pair inspection command for {pair_attr} in CLI drawer, got {cmds}"

    # 4. Toggle candidate checkbox and verify matrix dimensions update
    initial_dims = page.locator("#rehearsal-matrix-dims").inner_text()
    cand_cb = page.locator("#rehearsal-candidate-list input[data-rehearse-candidate]:not([disabled])").first
    cand_cb.uncheck()
    updated_dims = page.locator("#rehearsal-matrix-dims").inner_text()
    assert updated_dims != initial_dims, (
        f"Expected matrix dimensions to change after unchecking candidate: {initial_dims!r}"
    )
    page.locator("#rehearsal-candidate-list input[data-rehearse-candidate]:not([disabled])").first.check()
    assert page.locator("#rehearsal-matrix-dims").inner_text() == initial_dims

    _assert_no_horizontal_overflow(page, "rehearsal-matrix interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-rehearsal-matrix.png"), full_page=False)


def _verify_agent_guardrails(page, screenshots_dir: Path | None) -> None:
    _navigate_via_more_views_menu(page, "agent-guardrails")

    # 1. Status filter -> dead, then back to all
    initial_runs = page.locator("#agent-run-list [data-agent-run]").count()
    assert initial_runs >= 2, f"Expected multiple agent runs, got {initial_runs}"

    page.locator('#agent-status-filters .status-chip-btn[data-run-status="dead"]').click()
    dead_runs = page.locator("#agent-run-list [data-agent-run]").count()
    assert dead_runs == 1, f"Expected 1 dead run after filtering, got {dead_runs}"
    cmds = _get_cli_commands(page)
    assert any("ord agent list --status dead --json" in c for c in cmds), (
        f"Expected dead status filter command in CLI drawer, got {cmds}"
    )

    page.locator('#agent-status-filters .status-chip-btn[data-run-status="all"]').click()
    assert page.locator("#agent-run-list [data-agent-run]").count() == initial_runs

    # 2. Toggle Unified Diff <-> File Stat
    page.locator("#agent-mode-stat-btn").click()
    assert "FILE STAT" in page.locator("#agent-pane-label").inner_text().upper()
    assert "--stat" in page.locator("#agent-pane-cmd").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord agent diff " in c and "--stat --json" in c for c in cmds), (
        f"Expected agent diff --stat command in CLI drawer, got {cmds}"
    )

    page.locator("#agent-mode-diff-btn").click()
    assert "UNIFIED DIFF" in page.locator("#agent-pane-label").inner_text().upper()

    # 3. Switch guardrail profile
    page.locator("#agent-profile-select").select_option("strict-auth")
    cmds = _get_cli_commands(page)
    assert any("ord agent policy --profile strict-auth --json" in c for c in cmds), (
        f"Expected strict-auth policy command in CLI drawer, got {cmds}"
    )

    # 4. Select dead run and close it
    dead_run_btn = page.locator("#agent-run-list [data-agent-run]", has_text="dead").first
    dead_prefix = dead_run_btn.get_attribute("data-agent-run")
    assert dead_prefix, "Expected dead agent run prefix"
    dead_run_btn.click()
    close_btn = page.locator("#agent-close-dead-btn")
    assert not close_btn.is_disabled(), "Expected #agent-close-dead-btn to be enabled for dead run"
    close_btn.click()
    assert close_btn.is_disabled(), "Expected #agent-close-dead-btn to be disabled after closing"
    assert page.locator("#agent-detail-status").inner_text().strip() == "closed"
    assert dead_prefix in page.locator("#agent-action-feedback").inner_text()
    cmds = _get_cli_commands(page)
    assert any(f"ord agent close {dead_prefix} --json" in c for c in cmds), (
        f"Expected ord agent close {dead_prefix} command in CLI drawer, got {cmds}"
    )

    _assert_no_horizontal_overflow(page, "agent-guardrails interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-agent-guardrails.png"), full_page=False)


def _verify_op_diff_evolog(page, screenshots_dir: Path | None) -> None:
    _navigate_via_more_views_menu(page, "op-diff-evolog")

    # 1. Switch op-diff range
    page.locator("#opdiff-range-select").select_option("op_91e902..op_91f3a8")
    assert page.locator("#opdiff-branch-deltas").inner_text().strip()
    assert page.locator("#opdiff-path-stats").inner_text().strip()
    cmds = _get_cli_commands(page)
    assert any("ord op diff --from op_91e902 --to op_91f3a8 --stat --json" in c for c in cmds), (
        f"Expected op diff range command in CLI drawer, got {cmds}"
    )

    # 2. Switch evolog revision
    initial_evo_text = page.locator("#evolog-timeline-list").inner_text()
    page.locator("#evolog-rev-select").select_option("ord-change-4092")
    updated_evo_text = page.locator("#evolog-timeline-list").inner_text()
    assert updated_evo_text.strip() and updated_evo_text != initial_evo_text, (
        "Expected evolog timeline to update when switching revision"
    )
    cmds = _get_cli_commands(page)
    assert any("ord evolog -r ord-change-4092 --stat --json" in c for c in cmds), (
        f"Expected evolog revision command in CLI drawer, got {cmds}"
    )

    # 3. Run ord redo
    initial_ops = page.locator("#opdiff-op-list [data-oplog-id]").count()
    page.locator("#opdiff-redo-btn").click()
    assert page.locator("#opdiff-op-list [data-oplog-id]").count() >= initial_ops + 1
    assert "Redone" in page.locator("#opdiff-feedback").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord redo --json" in c for c in cmds), (
        f"Expected ord redo command in CLI drawer, got {cmds}"
    )

    _assert_no_horizontal_overflow(page, "op-diff-evolog interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-op-diff-evolog.png"), full_page=False)


def _verify_key_trust_blame(page, screenshots_dir: Path | None) -> None:
    _navigate_via_more_views_menu(page, "key-trust-blame")

    # 1. Local key trust toggle (both directions)
    assert page.locator("#key-local-scope-checkbox").is_checked(), (
        "Expected --local scope checkbox to be checked by default"
    )
    toggle_btn = page.locator("#key-trust-list [data-toggle-key-trust]").first
    key_id = toggle_btn.get_attribute("data-toggle-key-trust")
    assert key_id, "Expected signer key short_id on toggle button"
    initial_action = toggle_btn.inner_text().strip()
    toggle_btn.click()

    expected_first_verb = "untrust" if initial_action == "Untrust" else "trust"
    expected_second_verb = "trust" if expected_first_verb == "untrust" else "untrust"
    cmds = _get_cli_commands(page)
    assert any(f"ord key {expected_first_verb} {key_id}" in c and "--local" in c for c in cmds), (
        f"Expected local key {expected_first_verb} command for {key_id}, got {cmds}"
    )

    # Toggle back to verify both trust and untrust flows
    page.locator(f'#key-trust-list [data-toggle-key-trust="{key_id}"]').click()
    cmds = _get_cli_commands(page)
    assert any(f"ord key {expected_second_verb} {key_id}" in c and "--local" in c for c in cmds), (
        f"Expected local key {expected_second_verb} command for {key_id}, got {cmds}"
    )

    # 2. Switch blame file
    page.locator("#blame-file-select").select_option("src/session/store.rs")
    assert "src/session/store.rs" in page.locator("#blame-file-summary").inner_text()
    assert page.locator("#blame-tbody tr").count() > 0
    cmds = _get_cli_commands(page)
    assert any("ord blame src/session/store.rs --json" in c for c in cmds), (
        f"Expected ord blame src/session/store.rs command in CLI drawer, got {cmds}"
    )

    # 3. Switch provenance revset
    page.locator("#provenance-revset-select").select_option("HEAD~3..@")
    assert page.locator("#provenance-summary-body").inner_text().strip()
    assert page.locator("#provenance-advisory-note").inner_text().strip()
    cmds = _get_cli_commands(page)
    assert any("ord provenance HEAD~3..@ --format json" in c for c in cmds), (
        f"Expected ord provenance HEAD~3..@ command in CLI drawer, got {cmds}"
    )

    _assert_no_horizontal_overflow(page, "key-trust-blame interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-key-trust-blame.png"), full_page=False)


def _verify_hosted_policy_gates(page, screenshots_dir: Path | None) -> None:
    _navigate_via_more_views_menu(page, "hosted-policy-gates")

    # 1. Toggle local sync gate off and back on
    assert "sync enabled" in page.locator("#hosted-sync-badge").inner_text().lower()
    page.locator("#hosted-toggle-sync-btn").click()
    assert "sync disabled" in page.locator("#hosted-sync-badge").inner_text().lower()
    assert "disabled" in page.locator("#hosted-sync-feedback").inner_text().lower()
    cmds = _get_cli_commands(page)
    assert any("ord hosted disable-sync" in c for c in cmds), (
        f"Expected ord hosted disable-sync command in CLI drawer, got {cmds}"
    )

    page.locator("#hosted-toggle-sync-btn").click()
    assert "sync enabled" in page.locator("#hosted-sync-badge").inner_text().lower()
    cmds = _get_cli_commands(page)
    assert any("ord hosted enable-sync" in c for c in cmds), (
        f"Expected ord hosted enable-sync command in CLI drawer, got {cmds}"
    )

    # 2. Switch enrollment preview preset
    initial_preview = page.locator("#hosted-preview-meta").inner_text()
    page.locator("#hosted-preset-select").select_option("full-audit")
    updated_preview = page.locator("#hosted-preview-meta").inner_text()
    assert updated_preview.strip() and updated_preview != initial_preview, (
        "Expected hosted enrollment preview metadata to update on preset change"
    )
    cmds = _get_cli_commands(page)
    assert any("ord hosted preview --target" in c for c in cmds), (
        f"Expected ord hosted preview command in CLI drawer, got {cmds}"
    )

    # 3. Dry-run policy import
    page.locator("#hosted-dry-run-btn").click()
    assert "Dry-run PASS" in page.locator("#hosted-policy-feedback").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord hosted policy-import" in c and "--dry-run --json" in c for c in cmds), (
        f"Expected ord hosted policy-import --dry-run command in CLI drawer, got {cmds}"
    )

    # 4. Open CLI drawer and confirm emitted commands are visible without overflow
    page.locator("#toggle-cli-btn").click()
    assert "is-open" in (page.locator("#cli-drawer").get_attribute("class") or "")
    assert len(_get_cli_commands(page)) >= 12
    page.locator("#close-cli-btn").click()

    _assert_no_horizontal_overflow(page, "hosted-policy-gates interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-hosted-policy-gates.png"), full_page=False)


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            console_errors: list[str] = []
            page_errors: list[str] = []
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            # Verify direct URL hash routing across all 5 More Views panels
            _verify_hash_navigation(page, port)

            # Load default unified shell and exercise all 5 More Views via #more-views-menu
            page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
            _assert_no_horizontal_overflow(page, "index.html initial load")

            _verify_rehearsal_matrix(page, screenshots_dir)
            _verify_agent_guardrails(page, screenshots_dir)
            _verify_op_diff_evolog(page, screenshots_dir)
            _verify_key_trust_blame(page, screenshots_dir)
            _verify_hosted_policy_gates(page, screenshots_dir)

            assert not console_errors, f"More Views console errors: {console_errors}"
            assert not page_errors, f"More Views page errors: {page_errors}"
            page.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run 1280x800 Playwright functional verification for all 5 More Views panels."
    )
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write 1280x800 verification screenshots.",
    )
    args = parser.parse_args(argv)
    run_verification(args.screenshots_dir)
    print("PASS: All 5 More Views panels verified at 1280x800 with zero errors and zero overflow.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
