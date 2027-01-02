#!/usr/bin/env python3
"""Playwright end-to-end verification for the interactive Git Bridge workbench."""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes


def get_cli_commands(page) -> list[str]:
    return page.locator("#cli-log-entries .cli-entry-cmd").all_text_contents()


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

            page.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")

            # 1. Zero horizontal overflow at 1280x800
            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "Git Bridge has horizontal overflow at 1280x800"

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "git-bridge-default.png"), full_page=True)

            # 2. All 6 previously passive cards (2 .ref-card, 2 .tree-card, 2 .affected-file-row) are interactive buttons
            assert page.locator("#view-git-bridge button.ref-card").count() == 2
            assert page.locator("#view-git-bridge button.tree-card").count() == 2
            assert page.locator("#affected-files-list button.affected-file-row").count() == 2

            # 3. Clicking and pressing Enter on .ref-card toggles ref filtering and logs `ord git mapping --json`
            main_ref_btn = page.locator('button.ref-card[data-ord-ref="refs/ord/heads/main"]')
            runs_ref_btn = page.locator('button.ref-card[data-ord-ref="refs/ord/runs/8f2a"]')
            assert main_ref_btn.get_attribute("aria-pressed") == "false"

            main_ref_btn.click()
            assert main_ref_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-revisions-tbody tr").count() == 2
            assert "Filter: refs/ord/heads/main" in (page.locator("#bridge-clear-filter-btn").text_content() or "")
            assert "$ ord git mapping --json" in get_cli_commands(page)

            # Keyboard Enter on runs ref switches filter
            runs_ref_btn.focus()
            page.keyboard.press("Enter")
            assert runs_ref_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-revisions-tbody tr").count() == 1
            assert "ord-change-3e90" in (page.locator("#bridge-revisions-tbody").text_content() or "")

            # Clicking clear-filter chip restores all 3 revisions
            page.locator("#bridge-clear-filter-btn").click()
            assert page.locator("#bridge-revisions-tbody tr").count() == 3

            # Select ord-change-7c1b and verify dedicated Unified Tree Diff + preserved #dry-run-output
            page.locator('tr[data-change-id="ord-change-7c1b"]').click()
            initial_dry_run = page.locator("#dry-run-output").text_content() or ""
            assert "import ord-change-7c1b" in initial_dry_run

            # Clicking Cargo.toml switches unified diff without clearing #dry-run-output
            page.locator('#affected-files-list button.affected-file-row[data-file-path="Cargo.toml"]').click()
            diff_text = page.locator("#bridge-diff-body").text_content() or ""
            assert "gix-ref" in diff_text, f"Expected Cargo.toml hunk in diff, got: {diff_text}"
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run

            # Clicking src/git/bridge.rs switches back
            page.locator('#affected-files-list button.affected-file-row[data-file-path="src/git/bridge.rs"]').click()
            diff_text = page.locator("#bridge-diff-body").text_content() or ""
            assert 'record_parked_revision("ord-change-7c1b")' in diff_text
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run

            # Verify screen-reader-only line status labels and aria-hidden signs in unified diff
            add_rows = page.locator("#bridge-diff-body .udiff-line-add")
            del_rows = page.locator("#bridge-diff-body .udiff-line-del")
            ctx_rows = page.locator("#bridge-diff-body .udiff-line-ctx")
            assert add_rows.count() > 0, "Expected at least one added unified diff row"
            assert del_rows.count() > 0, "Expected at least one removed unified diff row"
            assert ctx_rows.count() > 0, "Expected at least one context unified diff row"

            add_sr_labels = page.locator("#bridge-diff-body .udiff-line-add .sr-only").all_text_contents()
            assert len(add_sr_labels) == add_rows.count(), (
                f"Expected one .sr-only label per added row, got {add_sr_labels}"
            )
            assert all(label == "Added line " for label in add_sr_labels), (
                f"Unexpected added-row .sr-only labels: {add_sr_labels}"
            )

            del_sr_labels = page.locator("#bridge-diff-body .udiff-line-del .sr-only").all_text_contents()
            assert len(del_sr_labels) == del_rows.count(), (
                f"Expected one .sr-only label per removed row, got {del_sr_labels}"
            )
            assert all(label == "Removed line " for label in del_sr_labels), (
                f"Unexpected removed-row .sr-only labels: {del_sr_labels}"
            )

            assert page.locator("#bridge-diff-body .udiff-line-ctx .sr-only").count() == 0, (
                "Context unified diff rows must omit .sr-only labels"
            )

            signs_missing_aria_hidden = page.evaluate(
                """() => {
                    const signs = Array.from(document.querySelectorAll('#bridge-diff-body .udiff-sign'));
                    return signs.filter(el => el.getAttribute('aria-hidden') !== 'true').length;
                }"""
            )
            assert page.locator("#bridge-diff-body .udiff-sign").count() > 0
            assert signs_missing_aria_hidden == 0, (
                f"Expected all .udiff-sign elements to retain aria-hidden='true', missing on {signs_missing_aria_hidden}"
            )

            diff_overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not diff_overflow, "Git Bridge has horizontal overflow at 1280x800 after rendering unified diff"

            # Clicking Inspect Diff focuses diff pane and does not overwrite #dry-run-output
            page.locator('button[data-row-action="inspect-diff"][data-change-id="ord-change-7c1b"]').click()
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run
            assert "$ ord diff" in get_cli_commands(page)

            # 4. Clicking .tree-card buttons highlights selected tree side and focuses unified diff
            git_tree_btn = page.locator("#tree-card-git")
            ord_tree_btn = page.locator("#tree-card-ord")
            git_tree_btn.click()
            assert git_tree_btn.get_attribute("aria-pressed") == "true"
            assert ord_tree_btn.get_attribute("aria-pressed") == "false"
            assert page.locator("#bridge-diff-body").get_attribute("data-focus-side") == "git"
            assert "is-focused-tree" in (page.locator("#bridge-diff-git-label").get_attribute("class") or "")

            ord_tree_btn.click()
            assert ord_tree_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-diff-body").get_attribute("data-focus-side") == "ord"

            # 5. Activating Simulate Drift updates #bridge-drift-count and #bridge-colocation-badge
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "synced"

            page.locator("#simulate-drift-btn").click()
            assert page.locator("#simulate-drift-btn").get_attribute("aria-pressed") == "true"
            assert "2 drifted files" in (page.locator("#bridge-drift-count").text_content() or "")
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "drift detected"
            assert "badge-warn" in (page.locator("#bridge-colocation-badge").get_attribute("class") or "")
            assert not page.locator("#bridge-diff-drift-banner").is_hidden()
            assert "UncommittedDrift" in (page.locator("#bridge-diff-body").text_content() or "")

            # Also activate ref filter for interactive screenshot matching the approved mockup
            main_ref_btn.click()
            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "git-bridge-interactive.png"), full_page=True)
            page.locator("#bridge-clear-filter-btn").click()

            # 6. Resolve Drift, Apply Sync, and Run ord git sync resolve drift to 0 drift and log accurate CLI commands
            page.locator("#resolve-drift-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "synced"

            # Simulate drift again and resolve via Apply Sync
            page.locator("#simulate-drift-btn").click()
            assert "2 drifted files" in (page.locator("#bridge-drift-count").text_content() or "")
            page.locator("#apply-sync-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#inspector-badge").text_content() or "").strip() == "Synced"

            # Test Re-park on ord-change-3e90 and Run ord git sync
            page.locator('button[data-row-action="re-park"][data-change-id="ord-change-3e90"]').click()
            page.locator("#simulate-drift-btn").click()
            page.locator("#run-sync-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-parked-count").text_content() or "").strip() == "0 revisions"

            # Verify no fabricated CLI commands were logged
            all_cmds = get_cli_commands(page)
            assert "$ ord git sync" in all_cmds
            for cmd in all_cmds:
                assert "ord git sync --dry-run" not in cmd, f"Fabricated flag logged: {cmd}"
                assert "ord git park" not in cmd, f"Fabricated subcommand logged: {cmd}"
                assert not cmd.startswith("$ ord git sync ord-change-"), f"Fabricated arg logged: {cmd}"

            # 6b. Colocated ord clone and ord pull preview actions
            page.locator("#preview-clone-btn").click()
            assert "ord clone https://github.com/my-team/app-repo.git" in (page.locator("#dry-run-cmd").text_content() or "")
            assert "Planned colocated clone" in (page.locator("#dry-run-output").text_content() or "")
            assert "$ ord clone https://github.com/my-team/app-repo.git" in get_cli_commands(page)

            page.locator("#preview-pull-btn").click()
            assert "ord pull --dry-run" in (page.locator("#dry-run-cmd").text_content() or "")
            assert "Dry-run pull from origin/main" in (page.locator("#dry-run-output").text_content() or "")
            assert "$ ord pull --dry-run" in get_cli_commands(page)

            # 7. Keyboard navigation reaches all interactive controls with visible focus rings
            # Reset fixtures first so all controls are in default state
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()

            selectors_to_verify = [
                "#simulate-drift-btn",
                "#resolve-drift-btn",
                'button.ref-card[data-ord-ref="refs/ord/heads/main"]',
                'button.ref-card[data-ord-ref="refs/ord/runs/8f2a"]',
                "#run-sync-btn",
                'button[data-diff-file-path="src/git/bridge.rs"]',
                "#bridge-diff-body",
                "#tree-card-git",
                "#tree-card-ord",
                '#affected-files-list button.affected-file-row[data-file-path="src/git/bridge.rs"]',
                '#affected-files-list button.affected-file-row[data-file-path="Cargo.toml"]',
                "#refresh-dry-run-btn",
                "#apply-sync-btn",
            ]
            # Tab from topbar through #view-git-bridge and record reached elements
            page.locator('button.nav-tab[data-view="git-bridge"]').focus()
            reached_selectors = set()
            for _ in range(60):
                page.keyboard.press("Tab")
                info = page.evaluate(
                    """(sels) => {
                        const el = document.activeElement;
                        if (!el) return null;
                        const style = window.getComputedStyle(el);
                        const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
                        const matched = sels.filter(s => el.matches(s));
                        return { matched, hasOutline, outline: style.outline };
                    }""",
                    selectors_to_verify,
                )
                if info and info["matched"]:
                    assert info["hasOutline"], f"Missing visible focus ring on {info['matched']}: {info['outline']}"
                    for m in info["matched"]:
                        reached_selectors.add(m)

            missing = [s for s in selectors_to_verify if s not in reached_selectors]
            assert not missing, f"Keyboard Tab did not reach controls: {missing}"

            # Inactive diff file tabs use roving tabindex and are reached via arrow keys
            active_diff_tab = page.locator('#bridge-diff-tabs button[data-diff-file-path="src/git/bridge.rs"]')
            cargo_diff_tab = page.locator('#bridge-diff-tabs button[data-diff-file-path="Cargo.toml"]')
            assert active_diff_tab.get_attribute("tabindex") == "0"
            assert cargo_diff_tab.get_attribute("tabindex") == "-1"
            active_diff_tab.focus()
            page.keyboard.press("ArrowRight")
            arrow_info = page.evaluate(
                """() => {
                    const el = document.activeElement;
                    if (!el) return null;
                    const style = window.getComputedStyle(el);
                    return {
                        filePath: el.getAttribute('data-diff-file-path'),
                        ariaSelected: el.getAttribute('aria-selected'),
                        tabindex: el.getAttribute('tabindex'),
                        hasOutline: style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0,
                        outline: style.outline,
                    };
                }"""
            )
            assert arrow_info is not None and arrow_info["filePath"] == "Cargo.toml", (
                f"Expected ArrowRight to focus Cargo.toml tab, got {arrow_info}"
            )
            assert arrow_info["ariaSelected"] == "true" and arrow_info["tabindex"] == "0"
            assert arrow_info["hasOutline"], f"Missing visible focus ring on Cargo.toml tab: {arrow_info['outline']}"
            assert "gix-ref" in (page.locator("#bridge-diff-body").text_content() or "")
            page.keyboard.press("ArrowLeft")
            assert page.evaluate("document.activeElement && document.activeElement.getAttribute('data-diff-file-path')") == "src/git/bridge.rs"

            # Verify zero unfocusable scrollable regions
            unfocusable = page.evaluate(
                """() => {
                    const focusableSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
                    const bad = [];
                    for (const el of document.querySelectorAll('#view-git-bridge *')) {
                        const style = window.getComputedStyle(el);
                        const overflowX = style.overflowX === 'auto' || style.overflowX === 'scroll';
                        const overflowY = style.overflowY === 'auto' || style.overflowY === 'scroll';
                        if (!overflowX && !overflowY) continue;
                        const rect = el.getBoundingClientRect();
                        if (rect.width === 0 || rect.height === 0) continue;
                        const scrollsX = overflowX && el.scrollWidth > el.clientWidth + 1;
                        const scrollsY = overflowY && el.scrollHeight > el.clientHeight + 1;
                        if (!scrollsX && !scrollsY) continue;
                        if (!el.matches(focusableSel) && !el.querySelector(focusableSel)) {
                            bad.push({ tag: el.tagName, id: el.id || null, className: el.className || null });
                        }
                    }
                    return bad;
                }"""
            )
            assert not unfocusable, f"Unfocusable scrollable regions in Git Bridge: {unfocusable}"

            # 8. Responsive grid breakpoints and single-line Revisions Table action buttons
            responsive_cases = (
                (320, 568, False, 1, None),
                (375, 812, False, 1, "git-bridge-375x812.png"),
                (1024, 768, False, 2, "git-bridge-1024x768.png"),
                (1200, 800, False, 3, "git-bridge-1200x800.png"),
                (1280, 800, False, 3, "git-bridge-1280x800.png"),
                (1440, 900, False, 3, "git-bridge-1440x900.png"),
                (1280, 800, True, 2, "git-bridge-1280x800-doctor-open.png"),
            )
            for width, height, open_doctor, expected_tracks, screenshot_name in responsive_cases:
                rpage = browser.new_page(viewport={"width": width, "height": height})
                rpage.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                rpage.on("pageerror", lambda err: page_errors.append(str(err)))
                rpage.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")
                if open_doctor:
                    rpage.locator("#toggle-doctor-btn").click()
                    rpage.wait_for_function(
                        "() => document.documentElement.classList.contains('doctor-drawer-open')"
                    )
                rpage.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")

                case_label = f"{width}x{height}" + (" (doctor open)" if open_doctor else " (doctor closed)")
                layout = rpage.evaluate(
                    """() => {
                        const doc = document.documentElement;
                        const grid = document.querySelector('#view-git-bridge .bridge-grid');
                        const cols = grid ? window.getComputedStyle(grid).gridTemplateColumns.trim() : '';
                        const trackCount = cols && cols !== 'none' ? cols.split(/\\s+/).length : 0;
                        const gridRect = grid ? grid.getBoundingClientRect() : null;
                        const children = grid ? Array.from(grid.children) : [];
                        const firstRect = children[0] ? children[0].getBoundingClientRect() : null;
                        const thirdRect = children[2] ? children[2].getBoundingClientRect() : null;
                        const tableWrapEl = document.querySelector('#view-git-bridge .wb-2d-scroll.overflow-x-auto');
                        const tableWrapRect = tableWrapEl ? tableWrapEl.getBoundingClientRect() : null;
                        const tableWrap = tableWrapEl ? {
                            clientWidth: tableWrapEl.clientWidth,
                            scrollWidth: tableWrapEl.scrollWidth,
                            left: Math.round(tableWrapRect.left * 10) / 10,
                            right: Math.round(tableWrapRect.right * 10) / 10,
                        } : null;
                        const sidePanels = [children[0], children[2]].filter(Boolean).map((panel) => ({
                            label: panel.getAttribute('aria-label') || panel.tagName,
                            clientWidth: panel.clientWidth,
                            scrollWidth: panel.scrollWidth,
                        }));
                        const buttons = Array.from(
                            document.querySelectorAll('#view-git-bridge .data-table .table-actions .btn-sm')
                        ).map((btn) => {
                            const r = btn.getBoundingClientRect();
                            const cs = window.getComputedStyle(btn);
                            return {
                                text: (btn.textContent || '').trim(),
                                left: Math.round(r.left * 10) / 10,
                                right: Math.round(r.right * 10) / 10,
                                width: Math.round(r.width * 10) / 10,
                                height: Math.round(r.height * 10) / 10,
                                clientWidth: btn.clientWidth,
                                scrollWidth: btn.scrollWidth,
                                whiteSpace: cs.whiteSpace,
                            };
                        });
                        const headers = Array.from(
                            document.querySelectorAll('#view-git-bridge .data-table thead th')
                        ).map((th) => {
                            const r = th.getBoundingClientRect();
                            return {
                                text: (th.textContent || '').trim(),
                                left: Math.round(r.left * 10) / 10,
                                right: Math.round(r.right * 10) / 10,
                                height: Math.round(r.height * 10) / 10,
                                whiteSpace: window.getComputedStyle(th).whiteSpace,
                            };
                        });
                        const badges = Array.from(
                            document.querySelectorAll('#view-git-bridge .data-table .badge')
                        ).map((badge) => {
                            const r = badge.getBoundingClientRect();
                            return {
                                text: (badge.textContent || '').trim(),
                                height: Math.round(r.height * 10) / 10,
                                whiteSpace: window.getComputedStyle(badge).whiteSpace,
                            };
                        });
                        const focusableSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
                        const unfocusableScroll = [];
                        for (const el of document.querySelectorAll('#view-git-bridge *')) {
                            const style = window.getComputedStyle(el);
                            const ox = style.overflowX === 'auto' || style.overflowX === 'scroll';
                            const oy = style.overflowY === 'auto' || style.overflowY === 'scroll';
                            if (!ox && !oy) continue;
                            const rect = el.getBoundingClientRect();
                            if (rect.width === 0 || rect.height === 0) continue;
                            const scrollsX = ox && el.scrollWidth > el.clientWidth + 1;
                            const scrollsY = oy && el.scrollHeight > el.clientHeight + 1;
                            if (!scrollsX && !scrollsY) continue;
                            if (!el.matches(focusableSel) && !el.querySelector(focusableSel)) {
                                unfocusableScroll.push({ tag: el.tagName, id: el.id || null, className: el.className || null });
                            }
                        }
                        return {
                            scrollWidth: doc.scrollWidth,
                            clientWidth: doc.clientWidth,
                            trackCount,
                            cols,
                            gridWidth: gridRect ? Math.round(gridRect.width) : 0,
                            firstTop: firstRect ? Math.round(firstRect.top) : 0,
                            thirdTop: thirdRect ? Math.round(thirdRect.top) : 0,
                            thirdWidth: thirdRect ? Math.round(thirdRect.width) : 0,
                            tableWrap,
                            sidePanels,
                            buttons,
                            headers,
                            badges,
                            unfocusableScroll,
                        };
                    }"""
                )
                assert layout["scrollWidth"] <= layout["clientWidth"], (
                    f"{case_label}: outer horizontal overflow ({layout['scrollWidth']} > {layout['clientWidth']})"
                )
                assert layout["trackCount"] == expected_tracks, (
                    f"{case_label}: expected {expected_tracks} .bridge-grid tracks, got {layout['trackCount']} ({layout['cols']!r})"
                )
                if expected_tracks == 2:
                    assert layout["thirdTop"] > layout["firstTop"], (
                        f"{case_label}: expected Ref & Tree Inspector below top row, got {layout}"
                    )
                    assert abs(layout["thirdWidth"] - layout["gridWidth"]) <= 2, (
                        f"{case_label}: expected Ref & Tree Inspector to span full grid width, got {layout}"
                    )
                if expected_tracks == 3:
                    wrap = layout["tableWrap"]
                    assert wrap is not None, f"{case_label}: missing .wb-2d-scroll.overflow-x-auto wrapper"
                    assert wrap["scrollWidth"] <= wrap["clientWidth"] + 1, (
                        f"{case_label}: revisions table overflows horizontally ({wrap['scrollWidth']} > {wrap['clientWidth']})"
                    )
                    for th in layout["headers"]:
                        assert th["left"] >= wrap["left"] - 1 and th["right"] <= wrap["right"] + 1, (
                            f"{case_label}: table header clipped outside scroll wrapper: {th} vs {wrap}"
                        )
                    for btn in layout["buttons"]:
                        assert btn["left"] >= wrap["left"] - 1 and btn["right"] <= wrap["right"] + 1, (
                            f"{case_label}: action button clipped outside scroll wrapper: {btn} vs {wrap}"
                        )
                    button_labels = {btn["text"] for btn in layout["buttons"]}
                    for required_label in ("Preview Import", "Re-park", "Inspect Diff"):
                        assert required_label in button_labels, (
                            f"{case_label}: missing expected action button {required_label!r}, got {button_labels}"
                        )
                    for panel in layout["sidePanels"]:
                        assert panel["scrollWidth"] <= panel["clientWidth"] + 1, (
                            f"{case_label}: side panel overflows horizontally: {panel}"
                        )
                assert len(layout["buttons"]) >= 4, (
                    f"{case_label}: expected Revisions Table action buttons, got {layout['buttons']}"
                )
                for btn in layout["buttons"]:
                    assert btn["whiteSpace"] == "nowrap", f"{case_label}: button missing nowrap: {btn}"
                    assert btn["height"] <= 36, f"{case_label}: button wrapped vertically: {btn}"
                    assert btn["width"] > btn["height"], f"{case_label}: button collapsed horizontally: {btn}"
                    assert btn["scrollWidth"] <= btn["clientWidth"] + 1, f"{case_label}: button text clipped: {btn}"
                for th in layout["headers"]:
                    assert th["whiteSpace"] == "nowrap", f"{case_label}: table header missing nowrap: {th}"
                for badge in layout["badges"]:
                    assert badge["whiteSpace"] == "nowrap", f"{case_label}: status badge missing nowrap: {badge}"
                    assert badge["height"] <= 36, f"{case_label}: status badge wrapped vertically: {badge}"
                assert not layout["unfocusableScroll"], (
                    f"{case_label}: unfocusable scrollable regions: {layout['unfocusableScroll']}"
                )

                if screenshots_dir is not None and screenshot_name is not None:
                    screenshots_dir.mkdir(parents=True, exist_ok=True)
                    rpage.screenshot(path=str(screenshots_dir / screenshot_name), full_page=True)
                rpage.close()

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: Git Bridge interactive colocation workbench verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
