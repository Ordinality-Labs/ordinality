#!/usr/bin/env python3
"""Playwright 1280x800 end-to-end verification for all 5 More Views workbench panels."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

MORE_VIEWS: tuple[tuple[str, str], ...] = (
    ("rehearsal-matrix", "#view-rehearsal-matrix"),
    ("agent-guardrails", "#view-agent-guardrails"),
    ("op-diff-evolog", "#view-op-diff-evolog"),
    ("key-trust-blame", "#view-key-trust-blame"),
    ("hosted-policy-gates", "#view-hosted-policy-gates"),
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


def _assert_fits_desktop_viewport(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            return {
                scrollWidth: doc.scrollWidth,
                clientWidth: doc.clientWidth,
                scrollHeight: doc.scrollHeight,
                clientHeight: doc.clientHeight,
            };
        }"""
    )
    assert metrics["scrollWidth"] <= metrics["clientWidth"], (
        f"Horizontal overflow at 1280x800 in {label}: {metrics}"
    )
    assert metrics["scrollHeight"] <= 800, (
        f"Vertical overflow (>800px) at 1280x800 in {label}: {metrics}"
    )


def _count_passive_rows(page, panel_selector: str) -> dict[str, int]:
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


def _verify_hash_navigation_and_passive_rows(page, port: int) -> None:
    for view_name, panel_sel in MORE_VIEWS:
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
        counts = _count_passive_rows(page, panel_sel)
        assert counts["passiveKv"] == 0, f"{view_name} still has passive kv-row: {counts}"
        assert counts["passiveFile"] == 0, (
            f"{view_name} still has passive affected-file-row: {counts}"
        )


def _verify_rehearsal_matrix_menu_flow(page, screenshots_dir: Path | None) -> None:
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


def _verify_agent_guardrails_menu_flow(page, screenshots_dir: Path | None) -> None:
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

    # Verify screen-reader-only line status labels and aria-hidden signs in Agent Guardrails unified diff
    agent_add_rows = page.locator("#agent-pane-body .udiff-line.udiff-add")
    agent_del_rows = page.locator("#agent-pane-body .udiff-line.udiff-del")
    agent_meta_rows = page.locator("#agent-pane-body .udiff-line.udiff-meta")
    agent_hunk_rows = page.locator("#agent-pane-body .udiff-line.udiff-hunk")
    agent_ctx_rows = page.locator(
        "#agent-pane-body .udiff-line:not(.udiff-add):not(.udiff-del):not(.udiff-meta):not(.udiff-hunk)"
    )
    assert agent_add_rows.count() > 0, "Expected at least one added Agent Guardrails diff row"
    assert agent_del_rows.count() > 0, "Expected at least one removed Agent Guardrails diff row"
    assert agent_meta_rows.count() > 0, "Expected at least one meta Agent Guardrails diff row"
    assert agent_hunk_rows.count() > 0, "Expected at least one hunk Agent Guardrails diff row"
    assert agent_ctx_rows.count() > 0, "Expected at least one context Agent Guardrails diff row"

    agent_add_sr = page.locator("#agent-pane-body .udiff-line.udiff-add .sr-only").all_text_contents()
    assert len(agent_add_sr) == agent_add_rows.count(), (
        f"Expected one .sr-only label per added row, got {agent_add_sr}"
    )
    assert all(label == "Added line " for label in agent_add_sr), (
        f"Unexpected added-row .sr-only labels: {agent_add_sr}"
    )

    agent_del_sr = page.locator("#agent-pane-body .udiff-line.udiff-del .sr-only").all_text_contents()
    assert len(agent_del_sr) == agent_del_rows.count(), (
        f"Expected one .sr-only label per removed row, got {agent_del_sr}"
    )
    assert all(label == "Removed line " for label in agent_del_sr), (
        f"Unexpected removed-row .sr-only labels: {agent_del_sr}"
    )

    assert page.locator("#agent-pane-body .udiff-line.udiff-meta .sr-only").count() == 0, (
        "Meta unified diff rows must omit .sr-only labels"
    )
    assert page.locator("#agent-pane-body .udiff-line.udiff-hunk .sr-only").count() == 0, (
        "Hunk unified diff rows must omit .sr-only labels"
    )
    assert (
        page.locator(
            "#agent-pane-body .udiff-line:not(.udiff-add):not(.udiff-del):not(.udiff-meta):not(.udiff-hunk) .sr-only"
        ).count()
        == 0
    ), "Context unified diff rows must omit .sr-only labels"

    agent_signs_missing_aria_hidden = page.evaluate(
        """() => {
            const signs = Array.from(document.querySelectorAll('#agent-pane-body .udiff-sign'));
            return signs.filter(el => el.getAttribute('aria-hidden') !== 'true').length;
        }"""
    )
    assert page.locator("#agent-pane-body .udiff-sign").count() == (
        agent_add_rows.count() + agent_del_rows.count()
    ), "Expected one .udiff-sign per added/removed Agent Guardrails diff row"
    assert agent_signs_missing_aria_hidden == 0, (
        f"Expected all #agent-pane-body .udiff-sign elements to have aria-hidden='true', missing on {agent_signs_missing_aria_hidden}"
    )
    _assert_no_horizontal_overflow(page, "agent-guardrails unified diff labels")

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


def _verify_op_diff_evolog_menu_flow(page, screenshots_dir: Path | None) -> None:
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


def _verify_key_trust_blame_menu_flow(page, screenshots_dir: Path | None) -> None:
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

    # 4. Inline & lower-bar key lifecycle: label, export, rotate, revoke, export-manifest, import (dry-run + apply)
    _assert_fits_desktop_viewport(page, "key-trust-blame initial layout")

    page.locator('#key-trust-list [data-select-key-btn="8f2a9c8f2a30"]').click()
    page.locator("#key-label-input").fill("ci-signer-prod")
    page.locator("#key-label-save-btn").click()
    cmds = _get_cli_commands(page)
    assert any("ord key label 8f2a9c8f2a30 ci-signer-prod" in c for c in cmds), (
        f"Expected ord key label command in CLI drawer, got {cmds}"
    )

    page.locator("#key-export-btn").click()
    cmds = _get_cli_commands(page)
    assert any("ord key export 8f2a9c8f2a30" in c for c in cmds), (
        f"Expected ord key export command in CLI drawer, got {cmds}"
    )

    page.locator("#key-label-input").fill("workstation-rotated")
    page.locator('#key-trust-list [data-key-rotate]').first.click()
    assert "archived" in page.locator("#key-trust-list").inner_text().lower(), (
        "Expected archived key badge after key rotation"
    )
    cmds = _get_cli_commands(page)
    assert any("ord key rotate --label workstation-rotated" in c for c in cmds), (
        f"Expected ord key rotate command in CLI drawer, got {cmds}"
    )

    page.locator("#key-revoke-reason-input").fill("lost-laptop")
    page.locator('#key-trust-list [data-key-revoke="9c3f11d05a62"]').click()
    assert "revoked" in page.locator("#key-trust-list").inner_text().lower(), (
        "Expected revoked badge after revoking teammate-laptop"
    )
    cmds = _get_cli_commands(page)
    assert any("ord key revoke 9c3f11d05a62 --reason lost-laptop" in c for c in cmds), (
        f"Expected ord key revoke command in CLI drawer, got {cmds}"
    )

    page.locator("#key-export-manifest-btn").click()
    cmds = _get_cli_commands(page)
    assert any("ord key export-manifest --all --output team-signers.manifest" in c for c in cmds), (
        f"Expected ord key export-manifest command in CLI drawer, got {cmds}"
    )

    page.locator("#key-import-dryrun-btn").click()
    assert "secops-auditor" in page.locator("#key-manifest-preview").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord key import team-signers.manifest --dry-run" in c for c in cmds), (
        f"Expected ord key import --dry-run command in CLI drawer, got {cmds}"
    )

    page.locator("#key-import-apply-btn").click()
    assert "secops-auditor" in page.locator("#key-trust-list").inner_text()
    cmds = _get_cli_commands(page)
    assert any("ord key import team-signers.manifest --yes" in c for c in cmds), (
        f"Expected ord key import --yes command in CLI drawer, got {cmds}"
    )

    _assert_fits_desktop_viewport(page, "key-trust-blame interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-key-trust-blame.png"), full_page=False)


def _verify_hosted_policy_gates_menu_flow(page, screenshots_dir: Path | None) -> None:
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

    # 4. Offline enrollment controls (enroll, trust-publisher, unenroll) and opt-in hosted-client TLS strip
    _assert_fits_desktop_viewport(page, "hosted-policy-gates initial layout")

    # TLS sync buttons must be disabled by default until hosted-client toggle is enabled
    assert not page.locator("#hosted-client-mode-checkbox").is_checked(), (
        "Expected --features hosted-client toggle to be unchecked by default"
    )
    for tls_btn_id in ("#hosted-login-btn", "#hosted-policy-pull-btn", "#hosted-proof-push-btn", "#hosted-sync-status-btn"):
        assert page.locator(tls_btn_id).is_disabled(), (
            f"Expected {tls_btn_id} to be disabled by default in offline mode"
        )

    page.locator("#hosted-use-preview-digest-btn").click()
    page.locator("#hosted-enroll-btn").click()
    cmds = _get_cli_commands(page)
    assert any("ord hosted enroll --approve-digest" in c and "--from-preview" in c for c in cmds), (
        f"Expected ord hosted enroll command in CLI drawer, got {cmds}"
    )

    page.locator("#hosted-trust-publisher-btn").click()
    cmds = _get_cli_commands(page)
    assert any("ord hosted trust-publisher" in c for c in cmds), (
        f"Expected ord hosted trust-publisher command in CLI drawer, got {cmds}"
    )

    page.locator("#hosted-unenroll-btn").click()
    assert "unenrolled" in page.locator("#hosted-sync-badge").inner_text().lower()
    cmds = _get_cli_commands(page)
    assert any("ord hosted unenroll --yes" in c for c in cmds), (
        f"Expected ord hosted unenroll command in CLI drawer, got {cmds}"
    )

    # Re-enroll before exercising opt-in TLS sync commands
    page.locator("#hosted-use-preview-digest-btn").click()
    page.locator("#hosted-enroll-btn").click()

    page.locator("#hosted-client-mode-checkbox").check()
    for tls_btn_id in ("#hosted-login-btn", "#hosted-policy-pull-btn", "#hosted-proof-push-btn", "#hosted-sync-status-btn"):
        assert not page.locator(tls_btn_id).is_disabled(), (
            f"Expected {tls_btn_id} to be enabled after enabling hosted-client mode"
        )

    page.locator("#hosted-login-btn").click()
    page.locator("#hosted-policy-pull-btn").click()
    page.locator("#hosted-proof-push-btn").click()
    page.locator("#hosted-sync-status-btn").click()
    cmds = _get_cli_commands(page)
    for expected_sub in ("ord hosted login", "ord hosted policy-pull", "ord hosted proof-push", "ord hosted sync-status"):
        assert any(expected_sub in c for c in cmds), (
            f"Expected {expected_sub} command in CLI drawer, got {cmds}"
        )

    # 5. Open CLI drawer and confirm emitted commands are visible without overflow
    page.locator("#toggle-cli-btn").click()
    assert "is-open" in (page.locator("#cli-drawer").get_attribute("class") or "")
    assert len(_get_cli_commands(page)) >= 18
    page.locator("#close-cli-btn").click()

    _assert_fits_desktop_viewport(page, "hosted-policy-gates interactions")
    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "more-views-hosted-policy-gates.png"), full_page=False)

    # 6. Verify switching repositories updates both trust & hosted views cleanly
    page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
    assert not page.locator("#hosted-client-mode-checkbox").is_checked()
    assert "refs/heads/feat/auth-v2" in page.locator("#hosted-pin-summary").inner_text()
    _navigate_via_more_views_menu(page, "key-trust-blame")
    assert "maya-workstation" in page.locator("#key-trust-list").inner_text()
    _assert_fits_desktop_viewport(page, "key-trust-blame after repo switch to auth-v2")

    page.locator("#repo-selector").select_option("my-team/core-sdk@main")
    assert "elena-workstation" in page.locator("#key-trust-list").inner_text()
    _navigate_via_more_views_menu(page, "hosted-policy-gates")
    assert "refs/heads/main" in page.locator("#hosted-pin-summary").inner_text()
    _assert_fits_desktop_viewport(page, "hosted-policy-gates after repo switch to core-sdk")
    page.locator("#repo-selector").select_option("my-team/app-repo@main")


def _verify_inline_controls_and_json_inspector(page, port: int, screenshots_dir: Path | None) -> None:
    # View 5: Rehearsal Matrix — Inventory button single line, JSON inspector, inline controls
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

    # Clicking conflict file row opens Conflict Resolver (and satisfies WCAG 2.5.3 Label in Name)
    conflict_file_btn = page.locator(
        '#rehearsal-inspector-body button[data-rehearsal-open-file="src/auth/token.rs"]'
    )
    conflict_visible = " ".join(
        (conflict_file_btn.text_content() or "").replace("\u2192", "").split()
    )
    conflict_aria = conflict_file_btn.get_attribute("aria-label") or ""
    assert conflict_visible == "src/auth/token.rs line 15", (
        f"Unexpected conflict file button visible text: {conflict_visible!r}"
    )
    assert conflict_aria.lower().startswith(conflict_visible.lower()), (
        f"Conflict file button aria-label {conflict_aria!r} does not start with visible label {conflict_visible!r}"
    )
    conflict_file_btn.click()
    assert page.locator("#view-conflict-resolver.is-active").count() == 1

    # Verify clean_overlap affected-file button Label in Name, then jump to Action Log
    page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
    page.locator(
        '#rehearsal-matrix-table .matrix-cell-btn[data-rehearse-cell="#4093|#4094"]'
    ).click()
    clean_file_btn = page.locator(
        '#rehearsal-inspector-body button[data-rehearsal-open-file="src/audit/events.rs"]'
    )
    clean_visible = " ".join(
        (clean_file_btn.text_content() or "").replace("\u2192", "").split()
    )
    clean_aria = clean_file_btn.get_attribute("aria-label") or ""
    assert clean_visible == "src/audit/events.rs clean", (
        f"Unexpected clean_overlap button visible text: {clean_visible!r}"
    )
    assert clean_aria.lower().startswith(clean_visible.lower()), (
        f"Clean overlap button aria-label {clean_aria!r} does not start with visible label {clean_visible!r}"
    )
    page.locator("#rehearsal-view-audit-log-btn").click()
    assert page.locator("#view-action-log.is-active").count() == 1

    # View 6: Agent Guardrails — copy-reveal, scope filter, TTL stepper, workload switcher, deny toggles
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
    stat_counts = _count_passive_rows(page, "#view-agent-guardrails")
    assert stat_counts["passiveFile"] == 0, f"Agent File Stat has passive rows: {stat_counts}"

    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "agent-guardrails.png"), full_page=True)

    # View 7: Op Diff & Evolog — swap range, branch filter, path jump to blame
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
        page.screenshot(path=str(screenshots_dir / "op-diff-evolog.png"), full_page=True)

    page.locator('#opdiff-path-stats button[data-opdiff-blame-path="src/session/store.rs"]').click()
    assert page.locator("#view-key-trust-blame.is-active").count() == 1
    assert page.locator("#blame-file-select").input_value() == "src/session/store.rs"

    # View 8: Key Trust & Blame — 6 semantic blame-rev-btn buttons & provenance jumps
    page.locator("#blame-file-select").select_option("src/auth/token.rs")
    blame_btns = page.locator("#blame-tbody button.blame-rev-btn")
    assert blame_btns.count() == 6, f"Expected 6 blame-rev-btn buttons, got {blame_btns.count()}"

    # Human signer provenance button toggles highlight filter
    signer_btn = page.locator('#provenance-summary-body button[data-prov-signer="workstation-primary"]')
    signer_btn.click()
    assert signer_btn.get_attribute("aria-pressed") == "true"
    assert page.locator("#blame-tbody tr.is-blame-highlighted").count() == 2

    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "key-trust-blame.png"), full_page=True)

    # Clicking Line Blame revision button 4091a8c2 navigates to op-diff-evolog with snapshot focused
    rev_btn = page.locator('#blame-tbody button.blame-rev-btn[data-blame-rev="4091a8c2"]').first
    rev_btn.focus()
    page.keyboard.press("Enter")
    assert page.locator("#view-op-diff-evolog.is-active").count() == 1
    assert page.locator("#evolog-timeline-list .evolog-item.is-focused").count() == 1
    assert any("ord op show op_91f4c2" in c for c in _get_cli_commands(page))

    # Clicking verified agent run provenance row jumps to agent-guardrails with dc1b867b selected
    page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
    page.locator('#provenance-summary-body button[data-prov-agent-run="dc1b867b"]').click()
    assert page.locator("#view-agent-guardrails.is-active").count() == 1
    assert "dc1b867b" in (page.locator("#agent-detail-heading").text_content() or "")

    # View 9: Hosted Policy Gates — copy-reveal, steppers, toggles, signature & state actions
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
        page.screenshot(path=str(screenshots_dir / "hosted-policy-gates.png"), full_page=True)

    # Publisher signature button jumps to key-trust-blame
    page.locator("#hosted-sig-jump-btn").click()
    assert page.locator("#view-key-trust-blame.is-active").count() == 1


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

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

            # 1. Verify direct URL hash routing, zero passive rows, and zero overflow across all 5 More Views
            _verify_hash_navigation_and_passive_rows(page, port)

            # 2. Load default unified shell and exercise all 5 More Views via #more-views-menu & CLI drawer
            page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
            _assert_no_horizontal_overflow(page, "index.html initial load")
            _verify_rehearsal_matrix_menu_flow(page, screenshots_dir)
            _verify_agent_guardrails_menu_flow(page, screenshots_dir)
            _verify_op_diff_evolog_menu_flow(page, screenshots_dir)
            _verify_key_trust_blame_menu_flow(page, screenshots_dir)
            _verify_hosted_policy_gates_menu_flow(page, screenshots_dir)

            # 3. Verify inline controls, semantic blame buttons, wrapped JSON inspector, and cross-view jumps
            # Use a fresh page so in-memory state mutations from phase 2 (e.g. profile/base selections)
            # do not leak across hash-only navigations.
            page.close()
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            _verify_inline_controls_and_json_inspector(page, port, screenshots_dir)

            assert not console_errors, f"More Views console errors: {console_errors}"
            assert not page_errors, f"More Views page errors: {page_errors}"
            page.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run 1280x800 Playwright end-to-end verification for all 5 More Views panels."
    )
    parser.add_argument(
        "--screenshots-dir",
        "--screenshots",
        dest="screenshots_dir",
        type=Path,
        default=None,
        help="Optional directory to write 1280x800 verification screenshots.",
    )
    args = parser.parse_args(argv)
    run_verification(args.screenshots_dir)
    print(
        "PASS: All 5 More Views panels, inline controls, blame buttons, and wrapped JSON inspector verified at 1280x800."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
