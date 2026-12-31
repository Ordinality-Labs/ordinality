#!/usr/bin/env python3
"""Playwright E2E tests for interactive CLI workbench controls across Ordinality prototype views."""

from __future__ import annotations

import argparse
from pathlib import Path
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


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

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

            # 1. Agent Guardrails: Review Hunks, Watch Stream, Checkpoints, Rollback
            page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
            assert page.locator("#view-agent-guardrails.is-active").is_visible()
            assert page.locator("#agent-mode-review-btn").is_visible()
            assert_no_horizontal_overflow(page, "#agent-guardrails (default)", max_overflow_px=0)

            # Switch to Review Hunks tab, triage hunk, and promote
            page.locator("#agent-mode-review-btn").click()
            assert page.locator("#agent-hunk-promote-btn").is_visible()
            page.locator("#agent-hunk-drop-btn").click()
            page.locator("#agent-hunk-keep-btn").click()
            page.locator("#agent-hunk-promote-btn").click()
            assert "Promoted" in (page.locator("#agent-action-feedback").text_content() or "")

            # Create checkpoint & rollback
            page.locator("#agent-create-checkpoint-btn").click()
            assert page.locator("#agent-checkpoint-list .agent-checkpoint-row").count() >= 3
            page.locator("#agent-checkpoint-list [data-agent-rollback]").first.click()
            assert "Rolled back" in (page.locator("#agent-action-feedback").text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "agent-guardrails-review.png"))

            # Switch to Watch Stream tab and toggle watch
            page.locator("#agent-mode-watch-btn").click()
            assert page.locator(".agent-watch-stream").is_visible()
            page.locator("#agent-watch-toggle-btn").click()
            assert "watch" in (page.locator("#agent-action-feedback").text_content() or "").lower()
            assert_no_horizontal_overflow(page, "#agent-guardrails (watch)", max_overflow_px=0)

            # Switch to Compare Runs mode, inspect overlap, dry-run, and promote winner
            page.locator("#agent-mode-compare-btn").click()
            assert page.locator(".agent-compare-overlap").is_visible()
            assert page.locator(".agent-compare-diff-grid .agent-compare-diff-panel").count() == 2
            assert page.locator("#agent-promote-footer").is_visible()
            assert "ord agent compare" in (page.locator("#agent-pane-cmd").text_content() or "")
            assert_no_horizontal_overflow(page, "#agent-guardrails (compare)", max_overflow_px=0)

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "agent-guardrails-compare.png"))

            # Verify active run cannot be promoted when added to comparison
            page.locator('input[data-agent-compare-check="dc1b867b"]').check()
            assert page.locator(".agent-compare-pair-tabs button").count() == 2
            page.locator("#agent-promote-winner-select").select_option("dc1b867b")
            assert page.locator("#agent-promote-submit-btn").is_disabled()
            page.locator('input[data-agent-compare-check="dc1b867b"]').uncheck()

            # Dry run promotion (strictly read-only)
            page.locator("#agent-promote-winner-select").select_option("4e10a7b2")
            assert not page.locator("#agent-promote-submit-btn").is_disabled()
            page.locator("#agent-promote-message-input").fill("promote lint-fix winner")
            page.locator("#agent-promote-keep-ws").check()
            page.locator("#agent-promote-dry-run-btn").click()
            assert "Dry-run preview" in (page.locator("#agent-action-feedback").text_content() or "")
            assert "discarded" not in (
                page.locator('#agent-run-list [data-agent-run="9c3f11d0"]').text_content() or ""
            )

            # Real promotion marks losing run as discarded
            page.locator("#agent-promote-submit-btn").click()
            assert "Promoted 4e10a7b2" in (page.locator("#agent-action-feedback").text_content() or "")
            assert "discarded" in (
                page.locator('#agent-run-list [data-agent-run="9c3f11d0"]').text_content() or ""
            )
            assert_no_horizontal_overflow(page, "#agent-guardrails (promoted)", max_overflow_px=0)

            # 2. PR Workbench: inline comments viewer & composer (ord pr comments)
            page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
            assert page.locator("#view-pr-workbench.is-active").is_visible()
            page.locator("#pr-comments-btn").click()
            assert page.locator("#pr-comments-panel").is_visible()
            assert "ord pr comments" in (page.locator("#pr-cli-output-cmd").text_content() or "")
            before_comments = page.locator("#pr-comments-list .pr-comment-card").count()
            page.locator("#pr-comments-input").fill("Looks solid after verifying the digest check.")
            page.locator("#pr-comments-submit-btn").click()
            assert page.locator("#pr-comments-list .pr-comment-card").count() == before_comments + 1
            assert_no_horizontal_overflow(page, "#pr-workbench (comments)", max_overflow_px=0)

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "pr-workbench-comments.png"))

            # 3. Rehearsal Matrix: Synthesize Plan (ord rehearse plan) & Wave Landing (ord merge --from-rehearsal)
            page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
            assert page.locator("#view-rehearsal-matrix.is-active").is_visible()
            page.locator("#rehearsal-synthesize-plan-btn").click()
            assert page.locator("#rehearsal-plan-preview").is_visible()
            assert page.locator(".rehearsal-plan-steps li").count() >= 2
            assert page.locator('[data-rehearsal-wave-land="2"]').is_disabled()
            assert page.locator('[data-rehearsal-wave-resolve="2"]').is_visible()

            # Toggle Strict Drift and Dry Run Wave 1 (read-only)
            page.locator("#rehearsal-strict-drift-toggle").check()
            page.locator('[data-rehearsal-wave-dry-run="1"]').click()
            dry_cmd = page.locator("#rehearsal-cli-cmd").text_content() or ""
            assert "ord merge --from-rehearsal" in dry_cmd
            assert "--wave 1" in dry_cmd
            assert "--strict-all-candidates" in dry_cmd
            assert "--dry-run" in dry_cmd
            assert "(landed)" not in (page.locator("#rehearsal-candidate-list").text_content() or "")

            # Land Wave 1 and verify candidate state updates to landed
            page.locator('[data-rehearsal-wave-land="1"]').click()
            land_cmd = page.locator("#rehearsal-cli-cmd").text_content() or ""
            assert "ord merge --from-rehearsal" in land_cmd
            assert "--wave 1" in land_cmd
            assert "--dry-run" not in land_cmd
            assert "(landed)" in (page.locator("#rehearsal-candidate-list").text_content() or "")
            assert_no_horizontal_overflow(page, "#rehearsal-matrix (plan)", max_overflow_px=0)

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "rehearsal-plan.png"))

            # 4. Working Copy: Branches & Tags drawer, Verify, History Actions, Workspace Init
            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            assert page.locator("#view-working-copy.is-active").is_visible()
            page.locator("#wc-branches-toggle").click()
            assert page.locator("#wc-branches-body").is_visible()
            page.locator("#wc-branch-name-input").fill("feat/cli-controls")
            page.locator("#wc-branch-create-form button[type='submit']").click()
            assert "feat/cli-controls" in (page.locator("#wc-branch-list").text_content() or "")
            page.locator('#wc-branch-list button[data-branch-switch="feat/cli-controls"]').click()
            assert "Switched working copy" in (page.locator("#command-output-pre").text_content() or "")
            page.locator("#wc-tag-name-input").fill("v0.2.0-rc1")
            page.locator("#wc-tag-set-form button[type='submit']").click()
            assert "v0.2.0-rc1" in (page.locator("#wc-tag-list").text_content() or "")
            page.locator('#wc-tag-list button[data-tag-show="v0.2.0-rc1"]').click()
            tag_output = page.locator("#command-output-pre").text_content() or ""
            assert "tag v0.2.0-rc1\ntype: lightweight\ntarget: " in tag_output
            page.locator('#wc-tag-list button[data-tag-verify="v0.2.0-rc1"]').click()
            assert 'Tag "v0.2.0-rc1" is lightweight and has no signature.' in (
                page.locator("#command-output-pre").text_content() or ""
            )

            page.locator("#wc-verify-btn").click()
            assert "Verified repository integrity" in (page.locator("#command-output-pre").text_content() or "")

            page.locator("#wc-history-actions-toggle").click()
            assert page.locator("#wc-history-actions-panel").is_visible()
            page.locator('#wc-history-actions-panel button[data-wc-hist="cherry-pick"]').click()
            assert "Dry-run cherry-pick" in (page.locator("#command-output-pre").text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "working-copy-branches.png"))
            assert_no_horizontal_overflow(page, "#working-copy (branches & history)", max_overflow_px=0)

            # Repo Doctor ord verify button
            page.locator("#toggle-doctor-btn").click()
            assert page.locator("#repo-doctor-drawer.is-open").is_visible()
            page.locator("#doctor-verify-btn").click()
            assert '"command": "verify"' in (page.locator("#doctor-preview-box").text_content() or "")
            page.keyboard.press("Escape")

            # Settings popover: ord who, ord version, ord init
            page.locator("#toggle-settings-btn").click()
            assert page.locator("#settings-popover").is_visible()
            page.locator("#settings-who-btn").click()
            assert "id-MLDSA87-ECDSA-P384-SHA512" in (page.locator("#settings-cli-output").text_content() or "")
            page.locator("#settings-version-btn").click()
            assert "0.1.0-preview" in (page.locator("#settings-cli-output").text_content() or "")
            page.locator("#settings-init-btn").click()
            assert "colocation" in (page.locator("#settings-cli-output").text_content() or "")
            page.keyboard.press("Escape")

            # 5. Op Diff & Evolog: Revision Actions bar
            page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
            assert page.locator("#view-op-diff-evolog.is-active").is_visible()
            for verb in ("cherry-pick", "revert", "abandon", "describe", "restore"):
                page.locator(f'#opdiff-rev-actions-section button[data-opdiff-rev-cmd="{verb}"]').click()
                assert verb in (page.locator("#opdiff-feedback").text_content() or "")
            assert_no_horizontal_overflow(page, "#op-diff-evolog", max_overflow_px=0)

            # 6. Offline Proofs: ord proof create
            page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
            assert page.locator("#view-offline-proofs.is-active").is_visible()
            page.locator("#proof-create-toggle-btn").click()
            assert page.locator("#proof-create-form").is_visible()
            page.locator("#proof-create-submit-btn").click()
            assert "ord proof create" in (page.locator("#proof-verify-feedback").text_content() or "")
            assert_no_horizontal_overflow(page, "#offline-proofs", max_overflow_px=0)

            # 7. Git Bridge: ord git colocate
            page.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")
            assert page.locator("#view-git-bridge.is-active").is_visible()
            page.locator("#bridge-colocate-btn").click()
            assert "ord git colocate" in (page.locator("#sync-rail-feedback").text_content() or "")
            assert_no_horizontal_overflow(page, "#git-bridge", max_overflow_px=0)

            # 8. CLI Command Log recorded entries
            page.locator("#toggle-cli-btn").click()
            assert page.locator("#cli-drawer.is-open").is_visible()
            assert page.locator("#cli-log-entries .cli-entry").count() >= 5
            page.close()

            # 9. Fresh-page check: proof verify args, git sparse, log flags, and resolve --hunk
            _verify_cli_flags_hunk_sparse_and_proof_args(
                browser, port, console_errors, page_errors
            )

            # 9. Workbench runtime rejects invalid `ord log` flags and emits
            #    valid hunk, `ord git sparse`, and `ord proof verify` args.
            runtime_page = browser.new_page(viewport={"width": 1280, "height": 900})
            runtime_page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            runtime_page.on("pageerror", lambda err: page_errors.append(str(err)))
            runtime_page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

            # Working Copy proof verify verb button carries active bundle + trust anchors
            proof_btn = runtime_page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
            assert (
                proof_btn.get_attribute("data-ord-cmd")
                == "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers"
            )
            runtime_page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert (
                proof_btn.get_attribute("data-ord-cmd")
                == "ord proof verify .ord/proofs/pcc_2203c9e1.ocp --trust-anchors .ord/signers"
            )
            runtime_page.locator("#repo-selector").select_option("my-team/app-repo@main")

            # Sparse controls emit public `ord git sparse` commands
            runtime_page.locator("#sparse-edit-toggle").click()
            runtime_page.locator("#sparse-list-btn").click()
            runtime_page.locator("#toggle-cli-btn").click()
            cli_entries = runtime_page.locator("#cli-log-entries").text_content() or ""
            assert "ord git sparse list" in cli_entries

            # CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
            runtime_page.locator("#cli-command-input").fill("ord log --actor agent")
            runtime_page.locator("#cli-run-btn").click()
            actor_out = runtime_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag `--actor`" in actor_out
            assert "--author" in actor_out

            runtime_page.locator("#cli-command-input").fill("ord log --node 4091")
            runtime_page.locator("#cli-run-btn").click()
            node_out = runtime_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag `--node`" in node_out

            runtime_page.locator("#cli-command-input").fill("ord log --author agent")
            runtime_page.locator("#cli-run-btn").click()
            author_out = runtime_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag" not in author_out

            # Conflict resolver emits `--hunk <N>` on `--take` and no `--hunk`/comment on `--mark-resolved`
            runtime_page.locator("#close-cli-btn").click()
            runtime_page.locator('button.nav-tab[data-view="conflict-resolver"]').click()
            runtime_page.locator('#hunk-actions button[data-choice="ours"]').click()
            runtime_page.locator('#hunk-actions button[data-choice="both"]').click()
            runtime_page.locator("#toggle-cli-btn").click()
            cmds = [
                (runtime_page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").nth(i).text_content() or "").strip()
                for i in range(runtime_page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").count())
            ]
            assert any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds), cmds
            assert any(
                "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c
                for c in cmds
            ), cmds
            runtime_page.close()

            browser.close()

    assert not console_errors, f"Console errors: {console_errors}"
    assert not page_errors, f"Page errors: {page_errors}"
    print("PASS: All interactive CLI workbench controls verified end-to-end with zero overflow.")


def _verify_cli_flags_hunk_sparse_and_proof_args(
    browser,
    port: int,
    console_errors: list[str],
    page_errors: list[str],
) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    try:
        page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

        # 1. Working Copy proof verify verb button carries active bundle + trust anchors
        proof_btn = page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
        assert (
            proof_btn.get_attribute("data-ord-cmd")
            == "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers"
        )
        page.locator("#repo-selector").select_option("my-team/core-sdk@main")
        assert (
            proof_btn.get_attribute("data-ord-cmd")
            == "ord proof verify .ord/proofs/pcc_2203c9e1.ocp --trust-anchors .ord/signers"
        )
        page.locator("#repo-selector").select_option("my-team/app-repo@main")

        # 2. Sparse controls emit public `ord git sparse` commands
        page.locator("#sparse-edit-toggle").click()
        page.locator("#sparse-list-btn").click()
        page.locator("#toggle-cli-btn").click()
        cli_entries = page.locator("#cli-log-entries").text_content() or ""
        assert "ord git sparse list" in cli_entries

        # 3. CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
        page.locator("#cli-command-input").fill("ord log --actor agent")
        page.locator("#cli-run-btn").click()
        actor_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
        assert "error: unknown flag `--actor`" in actor_out
        assert "--author" in actor_out

        page.locator("#cli-command-input").fill("ord log --node 4091")
        page.locator("#cli-run-btn").click()
        node_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
        assert "error: unknown flag `--node`" in node_out

        page.locator("#cli-command-input").fill("ord log --author agent")
        page.locator("#cli-run-btn").click()
        author_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
        assert "error: unknown flag" not in author_out

        # 4. Conflict resolver emits `--hunk <N>` on `--take` and no `--hunk`/comment on `--mark-resolved`
        page.locator("#close-cli-btn").click()
        page.locator('button.nav-tab[data-view="conflict-resolver"]').click()
        page.locator('#hunk-actions button[data-choice="ours"]').click()
        page.locator('#hunk-actions button[data-choice="both"]').click()
        page.locator("#toggle-cli-btn").click()
        cmds = [
            (page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").nth(i).text_content() or "").strip()
            for i in range(page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").count())
        ]
        assert any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds), cmds
        assert any(
            "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c
            for c in cmds
        ), cmds
    finally:
        page.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)


if __name__ == "__main__":
    main()
