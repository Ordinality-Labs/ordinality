#!/usr/bin/env python3
"""Playwright E2E regression suite for cross-view live state and proof evaluation."""

from __future__ import annotations

import argparse
from pathlib import Path
import unittest

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import (
        assert_no_horizontal_overflow,
        serve_prototypes,
    )
except ModuleNotFoundError:
    from browser_test_harness import (
        assert_no_horizontal_overflow,
        serve_prototypes,
    )


def _run_cli(page, command: str) -> str:
    drawer = page.locator("#cli-drawer")
    if not drawer.evaluate("el => el.classList.contains('is-open')"):
        page.locator("#toggle-cli-btn").click()
    page.locator("#cli-command-input").fill(command)
    page.locator("#cli-run-btn").click()
    return (page.locator("#cli-log-entries .cli-entry").first.text_content() or "").strip()


def run_cross_view_e2e(screenshots_dir: Path | None = None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Conflict Resolver save -> Action Log card + ord status / ord log parity
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            page.wait_for_selector("#view-conflict-resolver.is-active")
            assert_no_horizontal_overflow(page, "conflict-resolver-initial", max_overflow_px=1)

            # Resolve pending Hunk 2 in src/auth/token.rs and save
            page.locator("#next-hunk-btn").click()
            page.locator('#hunk-actions button[data-choice="ours"]').click()
            page.locator("#mark-resolved-save-btn").click()
            assert "Saved src/auth/token.rs" in (
                page.locator("#resolver-save-feedback").text_content() or ""
            )

            # Verify Rehearsal Matrix updates #4091 x #4093 from Conflict (1) to Clean without reload
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="rehearsal-matrix"]').click()
            page.wait_for_selector("#view-rehearsal-matrix.is-active")
            pair_cell = page.locator('#rehearsal-matrix-table [data-rehearse-pair="#4091|#4093"]').first
            pair_label = (pair_cell.text_content() or "").strip()
            assert "Clean" in pair_label and "Conflict" not in pair_label, (
                f"Expected #4091|#4093 cell to update to Clean after saving src/auth/token.rs, got: {pair_label}"
            )

            # Switch to Action Log and verify #4093 prepended at top of #action-cards
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert_no_horizontal_overflow(page, "action-log-after-save", max_overflow_px=1)

            assert page.locator("#action-cards .action-card").count() == 4
            assert page.locator("#stream-count").text_content().strip() == "4 events"
            first_card = page.locator("#action-cards .action-card").first
            assert first_card.get_attribute("data-id") == "4093"
            assert "Conflict Resolved" in (first_card.text_content() or "")
            assert "src/auth/token.rs" in (first_card.text_content() or "")

            # Select the newly created #4093 card and verify inspector reads live entry
            first_card.locator(".action-card-select").click()
            assert page.locator("#inspector-action-id").text_content().strip() == "#4093"
            assert page.locator("#inspector-action-title").text_content().strip() == "Conflict Resolved"
            assert page.locator("#diff-filename").text_content().strip() == "src/auth/token.rs"

            # Verify ord status and ord log agree with Action Log count (4 operations)
            status_out = _run_cli(page, "ord status")
            assert "1 conflicted file" in status_out, f"Unexpected ord status: {status_out}"
            assert "4 operations" in status_out, f"Expected 4 operations in ord status: {status_out}"

            log_out = _run_cli(page, "ord log")
            for expected_id in ("#4093", "#4092", "#4091", "#4090"):
                assert expected_id in log_out, f"Expected {expected_id} in ord log: {log_out}"
            assert_no_horizontal_overflow(page, "action-log-with-cli-open", max_overflow_px=1)

            # Close CLI drawer before switching tabs
            page.locator("#close-cli-btn").click()

            # 2. Proof fault injection on pcc_8f2a9c41 -> Conflict Resolver, Action Log, CLI
            page.locator('button.nav-tab[data-view="offline-proofs"]').click()
            page.wait_for_selector("#view-offline-proofs.is-active")
            page.locator('#proof-bundles-list button[data-proof-id="pcc_8f2a9c41"]').click()
            page.locator('#proof-fault-simulator .fault-chip[data-fault="digest"]').click()
            page.locator("#rerun-proof-verify-btn").click()
            assert page.locator("#proof-detail-verdict").text_content().strip() == "REFUSED (EXIT 1)"

            # Switch to Conflict Resolver -> immediate REFUSED (EXIT 1)
            page.locator('button.nav-tab[data-view="conflict-resolver"]').click()
            page.wait_for_selector("#view-conflict-resolver.is-active")
            assert page.locator("#resolver-proof-hash").text_content().strip() == "REFUSED"
            assert "REFUSED (EXIT 1)" in (
                page.locator("#resolver-proof-verify-status").text_content() or ""
            )

            # Switch to Action Log -> select #4091 -> crimson REFUSED badge & checklist + reverify
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            card_4091 = page.locator('#action-cards .action-card[data-id="4091"]')
            card_4091.locator(".action-card-select").click()
            assert "REFUSED" in (card_4091.locator(".card-proof-badge").text_content() or "")

            summary_sig = page.locator("#summary-sig-status").text_content() or ""
            assert "REFUSED (EXIT 1)" in summary_sig, f"Expected REFUSED (EXIT 1), got: {summary_sig}"
            assert "ERR_PCC_DIGEST_MISMATCH" in summary_sig

            # CLI ord proof verify refuses with --no-auto-repo without anchors, and evaluates live bundle (REFUSED on digest fault) with PR #7361 defaults or explicit flags
            missing_anchor_out = _run_cli(page, "ord proof verify --no-auto-repo .ord/proofs/pcc_8f2a9c41.ocp")
            assert "REFUSED (EXIT 1)" in missing_anchor_out and "trust anchors are required" in missing_anchor_out
            auto_repo_out = _run_cli(page, "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp")
            assert "REFUSED (EXIT 1)" in auto_repo_out and "ERR_PCC_DIGEST_MISMATCH" in auto_repo_out
            proof_cli_out = _run_cli(page, "ord proof verify --trust-anchors .ord/signers --evaluation-time 1797868330000 .ord/proofs/pcc_8f2a9c41.ocp")
            assert "REFUSED (EXIT 1)" in proof_cli_out, f"Unexpected ord proof output: {proof_cli_out}"
            assert "ERR_PCC_DIGEST_MISMATCH" in proof_cli_out
            assert_no_horizontal_overflow(page, "action-log-refused-with-cli", max_overflow_px=1)

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "cross-view-action-log-refused.png"),
                    full_page=False,
                )

            # Verify Offline Proof tab and #reverify-proof-btn also report REFUSED (EXIT 1)
            page.locator("#close-cli-btn").click()
            page.locator("#tab-btn-proof").click()
            proof_sig = page.locator("#proof-sig-status").text_content() or ""
            assert "REFUSED (EXIT 1)" in proof_sig
            page.locator("#reverify-proof-btn").click()
            reverify_out = page.locator("#proof-run-status").text_content() or ""
            assert "REFUSED (EXIT 1)" in reverify_out, f"Expected REFUSED (EXIT 1), got: {reverify_out}"
            assert "ERR_PCC_DIGEST_MISMATCH" in reverify_out
            assert "VERIFIED" not in reverify_out

            # Also verify immediate fault propagation even before clicking Re-verify Offline
            page.locator('button.nav-tab[data-view="offline-proofs"]').click()
            page.locator("#reset-faults-btn").click()
            page.locator('#proof-fault-simulator .fault-chip[data-fault="scope"]').click()
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.locator("#tab-btn-diffs").click()
            assert "ERR_ACW_SCOPE" in (
                page.locator("#summary-sig-status").text_content() or ""
            )

            # 3. Targeted CLI undo: --revision and --run require confirmation / --yes before mutating
            undo_4092_prompt = _run_cli(page, "ord undo --revision #4092")
            assert "Confirmation required" in undo_4092_prompt, f"Expected confirmation prompt for --revision: {undo_4092_prompt}"
            card_4092 = page.locator('#action-cards .action-card[data-id="4092"]')
            assert "(Reverted)" not in (card_4092.locator(".card-kind-badge").text_content() or "")
            undo_4092_out = _run_cli(page, "ord undo --revision #4092 --yes")
            assert "#4092" in undo_4092_out, f"Expected #4092 in undo output: {undo_4092_out}"
            assert "(Reverted)" in (card_4092.locator(".card-kind-badge").text_content() or "")
            assert "(Reverted)" not in (page.locator("#card-4091-badge").text_content() or "")

            undo_json_refusal = _run_cli(page, "ord undo --run 8f2a --json")
            assert "confirmation_required" in undo_json_refusal, f"Expected confirmation_required refusal: {undo_json_refusal}"
            undo_prompt_out = _run_cli(page, "ord undo --run 8f2a")
            assert "Confirmation required" in undo_prompt_out, f"Expected confirmation prompt: {undo_prompt_out}"
            assert "(Reverted)" not in (page.locator("#card-4091-badge").text_content() or "")

            undo_8f2a_out = _run_cli(page, "ord undo --run 8f2a --yes")
            assert "#4091" in undo_8f2a_out, f"Expected #4091 in undo output: {undo_8f2a_out}"
            assert "(Reverted)" in (page.locator("#card-4091-badge").text_content() or "")
            assert page.locator("#confirm-undo-btn").is_disabled()

            # 4. ord log --author bridge + Git Bridge sync logging
            bridge_log_initial = _run_cli(page, "ord log --author bridge")
            assert page.locator('#view-action-log .filter-pill[data-filter="bridge"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected Bridge filter pill to be active"
            assert "#4090" in bridge_log_initial
            assert "#4091" not in bridge_log_initial
            assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 1
            assert page.locator("#stream-count").text_content().strip() == "1 event"

            page.locator("#close-cli-btn").click()
            page.locator('button.nav-tab[data-view="git-bridge"]').click()
            page.wait_for_selector("#view-git-bridge.is-active")
            assert_no_horizontal_overflow(page, "git-bridge-initial", max_overflow_px=1)

            # Exercise all 4 Git Bridge mutation actions: re-park, apply-sync, resolve-drift, run-sync
            page.locator('button[data-row-action="re-park"]').first.click()
            page.locator("#apply-sync-btn").click()
            page.locator("#resolve-drift-btn").click()
            page.locator("#run-sync-btn").click()

            # Return to Action Log and filter bridge operations via CLI
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            bridge_log_after = _run_cli(page, "ord log --author bridge")
            assert page.locator('#view-action-log .filter-pill[data-filter="bridge"]').evaluate(
                "el => el.classList.contains('is-active')"
            )
            assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 5
            assert page.locator("#stream-count").text_content().strip() == "5 events"
            assert ".git Bridge Synced" in bridge_log_after
            assert ".git Bridge Re-parked" in bridge_log_after
            assert ".git Drift Resolved" in bridge_log_after
            assert_no_horizontal_overflow(page, "action-log-bridge-filtered", max_overflow_px=1)

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "cross-view-action-log-bridge-filter.png"),
                    full_page=False,
                )

            # 5. All 11 views render 3 distinct DOM states across the 3 shell repositories
            #    and #preview-clone-btn reflects the active repository.
            page.locator("#close-cli-btn").click()
            all_views = [
                ("working-copy", "#view-working-copy"),
                ("conflict-resolver", "#view-conflict-resolver"),
                ("action-log", "#view-action-log"),
                ("offline-proofs", "#view-offline-proofs"),
                ("git-bridge", "#view-git-bridge"),
                ("pr-workbench", "#view-pr-workbench"),
                ("rehearsal-matrix", "#view-rehearsal-matrix"),
                ("agent-guardrails", "#view-agent-guardrails"),
                ("op-diff-evolog", "#view-op-diff-evolog"),
                ("key-trust-blame", "#view-key-trust-blame"),
                ("hosted-policy-gates", "#view-hosted-policy-gates"),
            ]
            repos = [
                "my-team/app-repo@main",
                "my-team/app-repo@feat/auth-v2",
                "my-team/core-sdk@main",
            ]
            more_views = {
                "rehearsal-matrix",
                "agent-guardrails",
                "op-diff-evolog",
                "key-trust-blame",
                "hosted-policy-gates",
            }
            view_snapshots: dict[str, set[str]] = {v: set() for v, _ in all_views}

            for repo_id in repos:
                page.locator("#repo-selector").select_option(repo_id)
                for view_name, panel_sel in all_views:
                    if view_name in more_views:
                        page.locator("#more-views-menu > summary").click()
                    page.locator(f'button.nav-tab[data-view="{view_name}"]').click()
                    page.wait_for_selector(f"{panel_sel}.is-active")
                    snap = " ".join((page.locator(panel_sel).inner_text() or "").split())
                    view_snapshots[view_name].add(snap)

            for view_name, snapshots in view_snapshots.items():
                assert len(snapshots) == 3, (
                    f"View '{view_name}' produced {len(snapshots)} distinct states across 3 repos (expected 3)"
                )

            # Verify #preview-clone-btn reflects active repo (my-team/core-sdk@main is currently selected)
            page.locator('button.nav-tab[data-view="git-bridge"]').click()
            page.wait_for_selector("#view-git-bridge.is-active")
            page.locator("#preview-clone-btn").click()
            dry_cmd = (page.locator("#dry-run-cmd").text_content() or "").strip()
            dry_out = (page.locator("#dry-run-output").text_content() or "").strip()
            assert dry_cmd == "$ ord clone https://github.com/my-team/core-sdk.git", (
                f"Expected core-sdk clone cmd, got: {dry_cmd}"
            )
            assert "./core-sdk" in dry_out, f"Expected ./core-sdk in clone output, got: {dry_out}"

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()


def _assert_header_single_line(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const nav = document.querySelector('.unified-header .primary-nav');
            const tabs = Array.from(document.querySelectorAll('.unified-header .primary-nav > .nav-tab, .unified-header .primary-nav > .more-views-menu'));
            const tops = tabs.map((el) => Math.round(el.getBoundingClientRect().top));
            const doc = document.documentElement;
            return {
                docOverflow: doc.scrollWidth - doc.clientWidth,
                navOverflow: nav ? nav.scrollWidth - nav.clientWidth : 0,
                uniqueTops: Array.from(new Set(tops)),
            };
        }"""
    )
    assert metrics["docOverflow"] <= 1, f"{label}: document overflow: {metrics}"
    assert len(metrics["uniqueTops"]) == 1, f"{label}: header nav tabs wrapped across lines: {metrics}"


def run_shell_bus_reactive_e2e(screenshots_dir: Path | None = None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Key Trust & Blame: revoke signer key -> Offline Proofs + Action Log + header badges
            page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
            page.wait_for_selector("#view-key-trust-blame.is-active")

            page.locator("#key-revoke-reason-input").fill("lost-device")
            page.locator('#key-trust-list [data-key-revoke="8f2a9c8f2a30"]').click()

            # Impact badges appear on Offline Proofs (danger), Pull Requests (danger), and Action Log without wrapping header
            proofs_badge = page.locator('.unified-header .nav-tab[data-view="offline-proofs"] .nav-impact-badge')
            pr_badge_revoke = page.locator('.unified-header .nav-tab[data-view="pr-workbench"] .nav-impact-badge')
            action_badge = page.locator('.unified-header .nav-tab[data-view="action-log"] .nav-impact-badge')
            assert proofs_badge.text_content().strip() == "1"
            assert "is-danger" in (proofs_badge.get_attribute("class") or "")
            assert pr_badge_revoke.text_content().strip() == "1"
            assert "is-danger" in (pr_badge_revoke.get_attribute("class") or "")
            assert action_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "header-with-revoke-badges")

            # Visit Pull Requests -> badge clears, PR #1786 flips to REFUSED, refusal bar visible, Merge PR disabled
            page.locator('.unified-header .nav-tab[data-view="pr-workbench"]').click()
            page.wait_for_selector("#view-pr-workbench.is-active")
            assert pr_badge_revoke.count() == 0, "PR Workbench impact badge should clear on visit"
            pr_1786_tag = page.locator('.pr-list-item[data-pr-number="1786"] .pr-proof-tag')
            assert (pr_1786_tag.text_content() or "").strip() == "REFUSED"
            assert "is-refused" in (pr_1786_tag.get_attribute("class") or "")
            assert page.locator("#pr-proof-refusal-bar").is_visible()
            assert "ci-release-signer" in (page.locator("#pr-proof-refusal-text").text_content() or "")
            assert page.locator("#pr-merge-btn").is_disabled()
            assert "Blocked: proof signer" in (page.locator("#pr-merge-refusal-note").text_content() or "")

            # Visit Offline Proofs -> badge clears, pcc_8f2a9c41 is REFUSED with Updated tag & sync banner
            page.locator('.unified-header .nav-tab[data-view="offline-proofs"]').click()
            page.wait_for_selector("#view-offline-proofs.is-active")
            assert proofs_badge.count() == 0, "Offline Proofs impact badge should clear on visit"
            assert action_badge.count() == 1, "Action Log impact badge should remain until visited"
            assert page.locator("#proof-detail-verdict").text_content().strip() == "REFUSED (EXIT 1)"
            assert page.locator("#proof-signer-trust-badge").text_content().strip() == "Revoked"
            assert page.locator("#inspect-signer-key-btn").is_visible()
            banner_text = page.locator("#proof-sync-banner").text_content() or ""
            assert "Synced from Key Trust & Blame" in banner_text
            assert "agent-runner-04" in banner_text and "lost-device" in banner_text
            bundle_row = page.locator('#proof-bundles-list button[data-proof-id="pcc_8f2a9c41"]')
            assert "REFUSED" in (bundle_row.text_content() or "")
            assert "Updated" in (bundle_row.text_content() or "")
            sig_check = page.locator('.proof-check-row[data-check-key="signature"]').text_content() or ""
            assert "REFUSED" in sig_check and "(revoked)" in sig_check
            _assert_header_single_line(page, "offline-proofs-after-revoke")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "offline-proofs-revoked-sync.png"),
                    full_page=False,
                )

            # Click "View in Action Log" from sync banner -> Action Log clears badge & shows revocation entry
            page.locator("#proof-sync-view-action-log").click()
            page.wait_for_selector("#view-action-log.is-active")
            assert action_badge.count() == 0, "Action Log impact badge should clear on visit"
            first_card_text = page.locator("#action-cards .action-card").first.text_content() or ""
            assert "Signer Key Revoked" in first_card_text
            assert "Updated" in first_card_text

            # 2. Hosted Policy: Disable Sync -> Pull Requests, Agent Guardrails, Action Log
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="hosted-policy-gates"]').click()
            page.wait_for_selector("#view-hosted-policy-gates.is-active")
            page.locator("#hosted-toggle-sync-btn").click()

            pr_badge = page.locator('.unified-header .nav-tab[data-view="pr-workbench"] .nav-impact-badge')
            more_badge = page.locator("#more-views-menu > .more-views-summary .nav-impact-badge")
            assert pr_badge.text_content().strip() == "1"
            assert "is-danger" in (pr_badge.get_attribute("class") or "")
            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "header-with-hosted-sync-badges")

            # Visit Pull Requests -> badge clears and lifecycle bar shows Local-Only gate
            page.locator('.unified-header .nav-tab[data-view="pr-workbench"]').click()
            page.wait_for_selector("#view-pr-workbench.is-active")
            assert pr_badge.count() == 0
            gate_pill = page.locator("#pr-sync-gate-status")
            assert "Sync Gate: Local-Only" in (gate_pill.text_content() or "")
            assert "is-local-only" in (gate_pill.get_attribute("class") or "")

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "pr-workbench-sync-gate-local-only.png"),
                    full_page=False,
                )

            # Visit Agent Guardrails -> shows local-only sync gate and clears More Views badge
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="agent-guardrails"]').click()
            page.wait_for_selector("#view-agent-guardrails.is-active")
            assert more_badge.count() == 0
            assert "local-only" in (page.locator("#agent-hosted-sync-gate-btn").text_content() or "").lower()

            # Visit Action Log -> shows Hosted Sync Disabled entry
            page.locator('.unified-header .nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert "Hosted Sync Disabled" in (page.locator("#action-cards .action-card").first.text_content() or "")

            # 3. Working Copy: Revert Hunk & Restore Hunk -> Action Log + Op Diff & Evolog
            page.locator('.unified-header .nav-tab[data-view="working-copy"]').click()
            page.wait_for_selector("#view-working-copy.is-active")
            page.locator("#btn-revert-hunk").click()

            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "header-with-hunk-revert-badges")

            # Visit Action Log -> shows Hunk Reverted
            page.locator('.unified-header .nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert "Hunk Reverted" in (page.locator("#action-cards .action-card").first.text_content() or "")

            # Visit Op Diff & Evolog -> shows revert_hunk op with Updated tag and clears More Views badge
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="op-diff-evolog"]').click()
            page.wait_for_selector("#view-op-diff-evolog.is-active")
            assert more_badge.count() == 0
            first_op_text = page.locator("#opdiff-op-list .queue-item-btn").first.text_content() or ""
            assert "revert_hunk" in first_op_text and "Updated" in first_op_text

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "op-diff-after-hunk-revert.png"),
                    full_page=False,
                )

            # 4. Pending badges & shared state clear cleanly on Reset Fixtures and repo switch
            page.locator('.unified-header .nav-tab[data-view="working-copy"]').click()
            page.wait_for_selector("#view-working-copy.is-active")
            page.locator("#btn-revert-hunk").click()  # Restore Hunk
            assert page.locator(".unified-header .nav-impact-badge").count() >= 2

            # Reset Fixtures clears all pending badges and restores clean state
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()
            assert page.locator(".unified-header .nav-impact-badge").count() == 0
            page.locator('.unified-header .nav-tab[data-view="offline-proofs"]').click()
            page.wait_for_selector("#view-offline-proofs.is-active")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "ACCEPTED (EXIT 0)"
            assert page.locator("#proof-sync-banner").count() == 0

            # Trigger another cross-view mutation then switch repositories -> clears all pending badges
            page.locator('.unified-header .nav-tab[data-view="working-copy"]').click()
            page.locator("#btn-revert-hunk").click()
            assert page.locator(".unified-header .nav-impact-badge").count() >= 2
            page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
            assert page.locator(".unified-header .nav-impact-badge").count() == 0

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()


def run_workspace_mutations_sync_e2e(screenshots_dir: Path | None = None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            action_badge = page.locator('.unified-header .nav-tab[data-view="action-log"] .nav-impact-badge')
            more_badge = page.locator("#more-views-menu > .more-views-summary .nav-impact-badge")
            synced_tag = page.locator("#synced-workspace-tag")

            # 1. Rehearsal Matrix: Dry Run stays read-only; Land Wave 1 syncs #4092, Action Log, Op Diff, and badges
            page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
            page.wait_for_selector("#view-rehearsal-matrix.is-active")
            assert "Synced: ws default (#4091)" in (synced_tag.text_content() or "")

            page.locator("#rehearsal-synthesize-plan-btn").click()
            page.wait_for_selector("#rehearsal-plan-preview")

            # Dry run must remain read-only with zero badges or revision bump
            page.locator('[data-rehearsal-wave-dry-run="1"]').click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4091)" in (synced_tag.text_content() or "")
            assert page.locator(".unified-header .nav-impact-badge").count() == 0

            # Real Land Wave 1 advances header pill to #4092 without reverting and sets sibling badges
            page.locator('[data-rehearsal-wave-land="1"]').click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4092)" in (synced_tag.text_content() or "")
            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "rehearsal-wave-1-landed")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "rehearsal-wave-1-landed.png"),
                    full_page=False,
                )

            # Visit Action Log -> badge clears, count increments 3 -> 4, #4092 Wave 1 Landed + Updated tag
            page.locator('.unified-header .nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert action_badge.count() == 0
            assert more_badge.text_content().strip() == "1"
            assert page.locator("#action-cards .action-card").count() == 4
            wave_card_text = page.locator("#action-cards .action-card").first.text_content() or ""
            assert "#4092" in wave_card_text
            assert "Wave 1 Landed" in wave_card_text
            assert "Updated" in wave_card_text
            assert "Synced: ws default (#4092)" in (synced_tag.text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "action-log-after-wave-1.png"),
                    full_page=False,
                )

            # Visit Op Diff & Evolog -> badge clears, count increments 4 -> 5, wave_merge + Updated tag
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="op-diff-evolog"]').click()
            page.wait_for_selector("#view-op-diff-evolog.is-active")
            assert more_badge.count() == 0
            assert page.locator("#opdiff-op-list .queue-item-btn").count() == 5
            wave_op_text = page.locator("#opdiff-op-list .queue-item-btn").first.text_content() or ""
            assert "wave_merge" in wave_op_text and "Updated" in wave_op_text

            # 2. Agent Guardrails: Dry Run stays read-only; Promote Winner syncs #4092, Action Log, Op Diff, and badges
            page.goto("about:blank")
            page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
            page.wait_for_selector("#view-agent-guardrails.is-active")
            assert "Synced: ws default (#4091)" in (synced_tag.text_content() or "")

            page.locator("#agent-mode-compare-btn").click()
            page.wait_for_selector("#agent-promote-footer")
            page.locator("#agent-promote-winner-select").select_option("4e10a7b2")

            # Dry run must remain read-only
            page.locator("#agent-promote-dry-run-btn").click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4091)" in (synced_tag.text_content() or "")
            assert page.locator(".unified-header .nav-impact-badge").count() == 0

            # Real Promote Winner advances header pill to #4092 without reverting
            page.locator("#agent-promote-submit-btn").click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4092)" in (synced_tag.text_content() or "")
            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "agent-promote-winner")

            # Visit Op Diff & Evolog -> clears More Views badge and shows agent_promote at top with Updated tag
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="op-diff-evolog"]').click()
            page.wait_for_selector("#view-op-diff-evolog.is-active")
            assert more_badge.count() == 0
            assert page.locator("#opdiff-op-list .queue-item-btn").count() == 5
            promote_op_text = page.locator("#opdiff-op-list .queue-item-btn").first.text_content() or ""
            assert "agent_promote" in promote_op_text and "Updated" in promote_op_text
            assert "Synced: ws default (#4092)" in (synced_tag.text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "op-diff-after-agent-promote.png"),
                    full_page=False,
                )

            # Visit Action Log -> clears Action Log badge and shows Agent Winner Promoted
            page.locator('.unified-header .nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert action_badge.count() == 0
            assert page.locator("#action-cards .action-card").count() == 4
            promote_card_text = page.locator("#action-cards .action-card").first.text_content() or ""
            assert "#4092" in promote_card_text
            assert "Agent Winner Promoted" in promote_card_text
            assert "Updated" in promote_card_text

            # 3. Working Copy: ord save -p, ord split -p, ord squash -p sync across views + workspace switch clears badges
            page.goto("about:blank")
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")
            page.locator(".hunk-select-checkbox").first.uncheck()
            page.locator(".btn-patch-cmd[data-patch-cmd='ord save -p']").click()
            page.wait_for_timeout(50)

            assert "Synced: ws default (#4093)" in (synced_tag.text_content() or "")
            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"
            _assert_header_single_line(page, "working-copy-save-patch")

            page.locator('.unified-header .nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            assert action_badge.count() == 0
            assert page.locator("#action-cards .action-card").count() == 4
            patch_card_text = page.locator("#action-cards .action-card").first.text_content() or ""
            assert "#4093" in patch_card_text
            assert "Partial Patch Saved (-p)" in patch_card_text
            assert "Updated" in patch_card_text

            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="op-diff-evolog"]').click()
            page.wait_for_selector("#view-op-diff-evolog.is-active")
            assert more_badge.count() == 0
            assert page.locator("#opdiff-op-list .queue-item-btn").count() == 5
            patch_op_text = page.locator("#opdiff-op-list .queue-item-btn").first.text_content() or ""
            assert "patch_save" in patch_op_text and "Updated" in patch_op_text

            # Return to Working Copy, undo, then test ord split -p and ord squash -p
            page.locator('.unified-header .nav-tab[data-view="working-copy"]').click()
            page.wait_for_selector("#view-working-copy.is-active")
            page.locator("#btn-undo-patch").click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4091)" in (synced_tag.text_content() or "")
            assert action_badge.text_content().strip() == "1"
            assert more_badge.text_content().strip() == "1"

            page.locator(".btn-patch-cmd[data-patch-cmd='ord split -p']").click()
            page.wait_for_timeout(50)
            assert "Synced: ws default (#4094)" in (synced_tag.text_content() or "")
            assert int(action_badge.text_content().strip()) >= 2
            assert int(more_badge.text_content().strip()) >= 2
            _assert_header_single_line(page, "working-copy-split-patch")

            page.locator("#btn-undo-patch").click()
            page.locator(".btn-patch-cmd[data-patch-cmd='ord squash -p']").click()
            page.wait_for_timeout(50)
            assert page.locator(".unified-header .nav-impact-badge").count() >= 2

            # Visit Op Diff & Evolog -> confirms patch_squash recorded at top
            page.locator("#more-views-menu > summary").click()
            page.locator('#more-views-menu .nav-tab[data-view="op-diff-evolog"]').click()
            page.wait_for_selector("#view-op-diff-evolog.is-active")
            squash_op_text = page.locator("#opdiff-op-list .queue-item-btn").first.text_content() or ""
            assert "patch_squash" in squash_op_text and "Updated" in squash_op_text

            # Workspace switch clears remaining pending impact badges cleanly
            assert action_badge.count() == 1
            page.locator("#workspace-selector").click()
            page.wait_for_selector("#workspace-popover:not([hidden])")
            page.locator("#workspace-list .workspace-switch-btn").nth(1).click()
            page.wait_for_timeout(50)
            assert page.locator(".unified-header .nav-impact-badge").count() == 0

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()


def run_lazy_repo_hash_sync_e2e(screenshots_dir: Path | None = None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Initial load must not mutate the URL hash during init hydration
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")
            assert page.evaluate("() => window.location.hash") == "#working-copy"

            # 2. Selecting lazy repos updates hash and survives reload (core-sdk and auth-v2)
            active_files: dict[str, str] = {}
            for repo_id, encoded in (
                ("my-team/core-sdk@main", "repo=my-team%2Fcore-sdk%40main"),
                ("my-team/app-repo@feat/auth-v2", "repo=my-team%2Fapp-repo%40feat%2Fauth-v2"),
            ):
                page.locator("#repo-selector").select_option(repo_id)
                page.wait_for_function(f"() => window.location.hash.includes('{encoded}')")
                active_file = (page.locator("#active-file-label").text_content() or "").strip()
                assert active_file, f"Expected active file for {repo_id}"
                active_files[repo_id] = active_file

                page.reload(wait_until="load")
                page.wait_for_selector("#view-working-copy.is-active")
                page.wait_for_function(f"() => Boolean(window.ORD_FIXTURES_BY_REPO?.['{repo_id}'])")
                assert page.locator("#repo-selector").input_value() == repo_id
                assert (page.locator("#active-file-label").text_content() or "").strip() == active_file
                assert encoded in page.evaluate("() => window.location.hash")
                if screenshots_dir is not None and repo_id == "my-team/core-sdk@main":
                    screenshots_dir.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=str(screenshots_dir / "lazy-repo-core-sdk-reloaded.png"), full_page=False)
            assert active_files["my-team/core-sdk@main"] != active_files["my-team/app-repo@feat/auth-v2"]
            page.close()

            # 3. Rapid lazy repo switch ignores stale chunk completion and writes only latest hash
            rapid_page = browser.new_page(viewport={"width": 1280, "height": 800})
            rapid_page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            rapid_page.on("pageerror", lambda err: page_errors.append(str(err)))
            rapid_page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            rapid_page.wait_for_selector("#view-working-copy.is-active")
            rapid_page.evaluate(
                """() => {
                    const byRepo = window.ORD_FIXTURES_BY_REPO;
                    window.__savedFixtures = {
                        'repo-fixtures-core-sdk': ['my-team/core-sdk@main', byRepo['my-team/core-sdk@main']],
                        'repo-fixtures-auth-v2': ['my-team/app-repo@feat/auth-v2', byRepo['my-team/app-repo@feat/auth-v2']],
                    };
                    delete byRepo['my-team/core-sdk@main'];
                    delete byRepo['my-team/app-repo@feat/auth-v2'];
                    window.__chunkResolvers = {};
                    window.OrdWorkbenchLoader = {
                        loadChunk: (name) => new Promise((resolve) => {
                            window.__chunkResolvers[name] = () => {
                                const e = window.__savedFixtures[name];
                                if (e) window.ORD_FIXTURES_BY_REPO[e[0]] = e[1];
                                resolve();
                            };
                        }),
                    };
                }"""
            )
            rapid_page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            rapid_page.wait_for_function("() => typeof window.__chunkResolvers['repo-fixtures-core-sdk'] === 'function'")
            assert "core-sdk" not in rapid_page.evaluate("() => window.location.hash")

            rapid_page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
            rapid_page.wait_for_function("() => typeof window.__chunkResolvers['repo-fixtures-auth-v2'] === 'function'")
            rapid_page.evaluate("() => window.__chunkResolvers['repo-fixtures-auth-v2']()")
            rapid_page.wait_for_function("() => window.location.hash.includes('repo=my-team%2Fapp-repo%40feat%2Fauth-v2')")

            # Resolve stale first chunk and confirm hash & rendered state stay on auth-v2
            rapid_page.evaluate("() => window.__chunkResolvers['repo-fixtures-core-sdk']()")
            rapid_page.wait_for_timeout(50)
            assert "repo=my-team%2Fapp-repo%40feat%2Fauth-v2" in rapid_page.evaluate("() => window.location.hash")
            assert rapid_page.locator("#repo-selector").input_value() == "my-team/app-repo@feat/auth-v2"
            assert (rapid_page.locator("#active-file-label").text_content() or "").strip() == active_files["my-team/app-repo@feat/auth-v2"]

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            rapid_page.close()
            browser.close()


class CrossViewStateSyncTest(unittest.TestCase):
    def test_cross_view_live_state_and_proof_evaluation(self) -> None:
        run_cross_view_e2e(screenshots_dir=None)

    def test_centralized_shell_bus_cross_view_mutations(self) -> None:
        run_shell_bus_reactive_e2e(screenshots_dir=None)

    def test_workspace_mutations_cross_view_sync(self) -> None:
        run_workspace_mutations_sync_e2e(screenshots_dir=None)

    def test_lazy_repo_hash_sync_reload_and_rapid_switch(self) -> None:
        run_lazy_repo_hash_sync_e2e(screenshots_dir=None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args, remaining = parser.parse_known_args()
    if args.screenshots_dir is not None:
        run_cross_view_e2e(screenshots_dir=args.screenshots_dir)
        run_shell_bus_reactive_e2e(screenshots_dir=args.screenshots_dir)
        run_workspace_mutations_sync_e2e(screenshots_dir=args.screenshots_dir)
        run_lazy_repo_hash_sync_e2e(screenshots_dir=args.screenshots_dir)
        print("PASS: Cross-view live state and centralized shell-bus E2E checks succeeded.")
    else:
        unittest.main(argv=[__file__, *remaining])
