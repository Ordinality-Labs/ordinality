#!/usr/bin/env python3
"""Playwright 1280x800 E2E tests for workspace, sparse, stash/shelve, and bisect controls."""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes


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


def _verify_mobile_workspace_disclosure(
    browser,
    port: int,
    width: int,
    height: int,
    screenshots_dir: Path | None,
    console_errors: list[str],
    page_errors: list[str],
) -> None:
    label = f"mobile-{width}x{height}"
    page = browser.new_page(viewport={"width": width, "height": height})
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

    # Verify WAI-ARIA disclosure attributes on trigger & region panel
    aria_attrs = page.evaluate(
        """() => {
            const btn = document.getElementById('workspace-selector');
            const pop = document.getElementById('workspace-popover');
            return {
                haspopup: btn.getAttribute('aria-haspopup'),
                expanded: btn.getAttribute('aria-expanded'),
                controls: btn.getAttribute('aria-controls'),
                role: pop.getAttribute('role'),
                label: pop.getAttribute('aria-label'),
            };
        }"""
    )
    assert aria_attrs["haspopup"] is None, f"{label}: unexpected aria-haspopup={aria_attrs['haspopup']!r}"
    assert aria_attrs["expanded"] == "false", f"{label}: expected aria-expanded='false', got {aria_attrs}"
    assert aria_attrs["controls"] == "workspace-popover", f"{label}: wrong aria-controls: {aria_attrs}"
    assert aria_attrs["role"] == "region", f"{label}: wrong role: {aria_attrs}"
    assert aria_attrs["label"] == "Workspace manager", f"{label}: wrong aria-label: {aria_attrs}"

    # Open mobile navigation drawer, then expand workspace disclosure
    page.locator("#toggle-mobile-nav-btn").click()
    assert page.locator("#mobile-nav-drawer.is-open").count() == 1, f"{label}: mobile drawer did not open"
    page.locator("#workspace-selector").click()
    assert page.locator("#workspace-popover").is_visible(), f"{label}: workspace popover did not open"
    assert page.locator("#workspace-selector").get_attribute("aria-expanded") == "true"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(
            path=str(screenshots_dir / f"workbench-workspace-mobile-{width}x{height}.png"),
            full_page=False,
        )

    # Reflow, inline positioning, non-overlap with nav tabs, and >= 24x24px target sizes
    metrics = page.evaluate(
        """() => {
            const vw = window.innerWidth;
            const sw = document.documentElement.scrollWidth;
            const pop = document.getElementById('workspace-popover');
            const popStyle = getComputedStyle(pop);
            const popRect = pop.getBoundingClientRect();
            const navTabs = Array.from(document.querySelectorAll('#mobile-nav-drawer .nav-tab'))
                .filter((el) => el.getClientRects().length > 0);
            const overlappingTabs = navTabs
                .filter((tab) => {
                    const r = tab.getBoundingClientRect();
                    return !(r.right <= popRect.left || r.left >= popRect.right || r.bottom <= popRect.top || r.top >= popRect.bottom);
                })
                .map((tab) => tab.textContent.trim());
            const buttons = Array.from(
                document.querySelectorAll(
                    '#mobile-nav-drawer button, #mobile-nav-drawer summary, #workspace-popover button'
                )
            ).filter((el) => el.getClientRects().length > 0 && !el.closest('[hidden]'));
            const smallTargets = [];
            const clippedTargets = [];
            for (const btn of buttons) {
                const r = btn.getBoundingClientRect();
                if (r.width < 24 || r.height < 24) {
                    smallTargets.push({
                        text: (btn.textContent || '').trim(),
                        cls: btn.className,
                        w: Math.round(r.width * 10) / 10,
                        h: Math.round(r.height * 10) / 10,
                    });
                }
                if (r.left < -0.5 || r.right > vw + 0.5) {
                    clippedTargets.push({
                        text: (btn.textContent || '').trim(),
                        cls: btn.className,
                        left: Math.round(r.left * 10) / 10,
                        right: Math.round(r.right * 10) / 10,
                        vw,
                    });
                }
            }
            return {
                vw,
                sw,
                position: popStyle.position,
                overlappingTabs,
                smallTargets,
                clippedTargets,
            };
        }"""
    )
    assert metrics["sw"] <= metrics["vw"], f"{label}: horizontal overflow scrollWidth={metrics['sw']} > vw={metrics['vw']}"
    assert metrics["position"] == "static", f"{label}: expected static popover, got {metrics['position']!r}"
    assert not metrics["overlappingTabs"], f"{label}: popover overlaps nav tabs: {metrics['overlappingTabs']}"
    assert not metrics["smallTargets"], f"{label}: targets smaller than 24x24px: {metrics['smallTargets']}"
    assert not metrics["clippedTargets"], f"{label}: clipped targets outside viewport: {metrics['clippedTargets']}"

    # Keyboard focus preservation when switching and renaming workspaces
    switch_btn = page.locator("#workspace-list .workspace-switch-btn").nth(1)
    switch_btn.focus()
    page.keyboard.press("Enter")
    active_after_switch = page.evaluate(
        "() => ({ action: document.activeElement?.getAttribute('data-workspace-action'), name: document.activeElement?.getAttribute('data-workspace-name') })"
    )
    assert active_after_switch == {"action": "switch", "name": "review-wt"}, (
        f"{label}: expected focus preserved on review-wt switch button, got {active_after_switch}"
    )

    rename_btn = page.locator("#workspace-list [data-workspace-action='rename']").first
    rename_btn.focus()
    page.keyboard.press("Enter")
    active_after_rename = page.evaluate(
        "() => ({ action: document.activeElement?.getAttribute('data-workspace-action'), name: document.activeElement?.getAttribute('data-workspace-name') })"
    )
    assert active_after_rename == {"action": "rename", "name": "review-wt-renamed"}, (
        f"{label}: expected focus preserved on renamed workspace Rename button, got {active_after_rename}"
    )

    # Journey J18: LIFO Escape closes only #workspace-popover first, then #mobile-nav-drawer
    page.keyboard.press("Escape")
    assert page.locator("#workspace-popover").is_hidden(), f"{label}: first Escape should close #workspace-popover"
    assert page.locator("#workspace-selector").get_attribute("aria-expanded") == "false"
    assert page.locator("#mobile-nav-drawer.is-open").count() == 1, f"{label}: first Escape must leave #mobile-nav-drawer open"
    assert page.evaluate("document.activeElement?.id") == "workspace-selector", (
        f"{label}: first Escape must return focus to #workspace-selector"
    )

    page.keyboard.press("Escape")
    assert page.locator("#mobile-nav-drawer.is-open").count() == 0, f"{label}: second Escape should close #mobile-nav-drawer"
    assert page.evaluate("document.activeElement?.id") == "toggle-mobile-nav-btn", (
        f"{label}: second Escape must return focus to #toggle-mobile-nav-btn"
    )

    # Auto-close #workspace-popover if #mobile-nav-drawer closes
    page.locator("#toggle-mobile-nav-btn").click()
    page.locator("#workspace-selector").click()
    assert page.locator("#workspace-popover").is_visible()
    page.locator("#toggle-mobile-nav-btn").click()
    assert page.locator("#mobile-nav-drawer.is-open").count() == 0
    assert page.locator("#workspace-popover").is_hidden(), (
        f"{label}: closing #mobile-nav-drawer must automatically close #workspace-popover"
    )

    page.close()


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
            _assert_cli_logged(page, "ord git sparse set")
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
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo']").click()
            page.locator("#bisect-mode-toggle").click()
            reverted_aria = _assert_bisect_node_label_in_name(
                page, ".dag-node[data-id='#4092'].is-reverted[data-bisect-state='bad']"
            )
            assert reverted_aria == "#4092 Human Checkpoint (reverted) bad", (
                f"Unexpected reverted+bisect aria-label: {reverted_aria!r}"
            )

            _assert_no_overflow(page, "final")
            page.close()

            _verify_mobile_workspace_disclosure(
                browser, port, 320, 640, screenshots_dir, console_errors, page_errors
            )
            _verify_mobile_workspace_disclosure(
                browser, port, 375, 812, screenshots_dir, console_errors, page_errors
            )
            _verify_cli_flag_rejection_and_command_args(
                browser, port, console_errors, page_errors
            )
            browser.close()

    assert not console_errors, f"Console errors: {console_errors}"
    assert not page_errors, f"Page errors: {page_errors}"
    print("PASS: all Playwright workbench controls (stash/shelve/sparse/bisect/workspace) succeeded.")


def _verify_cli_flag_rejection_and_command_args(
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
    assert "ord git sparse list" in cli_entries, cli_entries

    # 3. CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
    page.locator("#cli-command-input").fill("ord log --actor agent")
    page.locator("#cli-run-btn").click()
    actor_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag `--actor`" in actor_out, actor_out
    assert "--author" in actor_out, actor_out

    page.locator("#cli-command-input").fill("ord log --node 4091")
    page.locator("#cli-run-btn").click()
    node_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag `--node`" in node_out, node_out

    page.locator("#cli-command-input").fill("ord log --author agent")
    page.locator("#cli-run-btn").click()
    author_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag" not in author_out, author_out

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

    page.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
