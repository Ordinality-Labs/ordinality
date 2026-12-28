#!/usr/bin/env python3
"""Playwright E2E regression suite for cross-view live state and proof evaluation."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
import unittest

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            return { docOverflow: doc.scrollWidth - doc.clientWidth };
        }"""
    )
    assert metrics["docOverflow"] <= 1, f"{label}: horizontal overflow at 1280x800: {metrics}"


def _run_cli(page, command: str) -> str:
    drawer = page.locator("#cli-drawer")
    if not drawer.evaluate("el => el.classList.contains('is-open')"):
        page.locator("#toggle-cli-btn").click()
    page.locator("#cli-command-input").fill(command)
    page.locator("#cli-run-btn").click()
    return (page.locator("#cli-log-entries .cli-entry").first.text_content() or "").strip()


def run_cross_view_e2e(screenshots_dir: Path | None = None) -> None:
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

            # 1. Conflict Resolver save -> Action Log card + ord status / ord log parity
            page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
            page.wait_for_selector("#view-conflict-resolver.is-active")
            _assert_no_horizontal_overflow(page, "conflict-resolver-initial")

            # Resolve pending Hunk 2 in src/auth/token.rs and save
            page.locator("#next-hunk-btn").click()
            page.locator('#hunk-actions button[data-choice="ours"]').click()
            page.locator("#mark-resolved-save-btn").click()
            assert "Saved src/auth/token.rs" in (
                page.locator("#resolver-save-feedback").text_content() or ""
            )

            # Switch to Action Log and verify #4093 prepended at top of #action-cards
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            _assert_no_horizontal_overflow(page, "action-log-after-save")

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
            _assert_no_horizontal_overflow(page, "action-log-with-cli-open")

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
            assert "SHA384_TREE_HASH_MISMATCH" in summary_sig

            # CLI ord proof verify returns live REFUSED (EXIT 1)
            proof_cli_out = _run_cli(page, "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp")
            assert "REFUSED (EXIT 1)" in proof_cli_out, f"Unexpected ord proof output: {proof_cli_out}"
            assert "SHA384_TREE_HASH_MISMATCH" in proof_cli_out
            _assert_no_horizontal_overflow(page, "action-log-refused-with-cli")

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
            assert "SHA384_TREE_HASH_MISMATCH" in reverify_out
            assert "VERIFIED" not in reverify_out

            # Also verify immediate fault propagation even before clicking Re-verify Offline
            page.locator('button.nav-tab[data-view="offline-proofs"]').click()
            page.locator("#reset-faults-btn").click()
            page.locator('#proof-fault-simulator .fault-chip[data-fault="scope"]').click()
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.locator("#tab-btn-diffs").click()
            assert "WARRANT_SCOPE_VIOLATION" in (
                page.locator("#summary-sig-status").text_content() or ""
            )

            # 3. Targeted CLI undo: ord undo #4092 reverts #4092 only; ord undo --run 8f2a reverts #4091
            undo_4092_out = _run_cli(page, "ord undo #4092")
            assert "#4092" in undo_4092_out, f"Expected #4092 in undo output: {undo_4092_out}"
            card_4092 = page.locator('#action-cards .action-card[data-id="4092"]')
            assert "(Reverted)" in (card_4092.locator(".card-kind-badge").text_content() or "")
            assert "(Reverted)" not in (page.locator("#card-4091-badge").text_content() or "")

            undo_8f2a_out = _run_cli(page, "ord undo --run 8f2a")
            assert "#4091" in undo_8f2a_out, f"Expected #4091 in undo output: {undo_8f2a_out}"
            assert "(Reverted)" in (page.locator("#card-4091-badge").text_content() or "")
            assert page.locator("#confirm-undo-btn").is_disabled()

            # 4. ord log --actor bridge + Git Bridge sync logging
            bridge_log_initial = _run_cli(page, "ord log --actor bridge")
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
            _assert_no_horizontal_overflow(page, "git-bridge-initial")

            # Exercise all 4 Git Bridge mutation actions: re-park, apply-sync, resolve-drift, run-sync
            page.locator('button[data-row-action="re-park"]').first.click()
            page.locator("#apply-sync-btn").click()
            page.locator("#resolve-drift-btn").click()
            page.locator("#run-sync-btn").click()

            # Return to Action Log and filter bridge operations via CLI
            page.locator('button.nav-tab[data-view="action-log"]').click()
            page.wait_for_selector("#view-action-log.is-active")
            bridge_log_after = _run_cli(page, "ord log --actor bridge")
            assert page.locator('#view-action-log .filter-pill[data-filter="bridge"]').evaluate(
                "el => el.classList.contains('is-active')"
            )
            assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 5
            assert page.locator("#stream-count").text_content().strip() == "5 events"
            assert ".git Bridge Synced" in bridge_log_after
            assert ".git Bridge Re-parked" in bridge_log_after
            assert ".git Drift Resolved" in bridge_log_after
            _assert_no_horizontal_overflow(page, "action-log-bridge-filtered")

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
    finally:
        server.shutdown()
        server.server_close()


class CrossViewStateSyncTest(unittest.TestCase):
    def test_cross_view_live_state_and_proof_evaluation(self) -> None:
        run_cross_view_e2e(screenshots_dir=None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args, remaining = parser.parse_known_args()
    if args.screenshots_dir is not None:
        run_cross_view_e2e(screenshots_dir=args.screenshots_dir)
        print("PASS: Cross-view live state and proof evaluation E2E checks succeeded.")
    else:
        unittest.main(argv=[__file__, *remaining])
