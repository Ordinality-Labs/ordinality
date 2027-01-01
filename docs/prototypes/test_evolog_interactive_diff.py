#!/usr/bin/env python3
"""Playwright 1280x800 end-to-end verification for interactive Change Evolution timeline & Snapshot Diff."""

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


def _get_cli_commands(page) -> list[str]:
    return [c.strip() for c in page.locator("#cli-log-entries .cli-entry-cmd").all_text_contents()]


def _assert_viewport_budget(page, label: str) -> None:
    assert_no_horizontal_overflow(page, label, max_overflow_px=0)
    footer_ok = page.evaluate(
        """() => {
            const main = document.querySelector('.app-shell > main');
            const footer = document.querySelector('footer.shell-footer-disclosure');
            if (!main || !footer) return false;
            return Math.ceil(footer.getBoundingClientRect().top) >= Math.floor(main.getBoundingClientRect().bottom) - 1;
        }"""
    )
    assert footer_ok, f"Footer overlaps <main> at 1280x800 in {label}"


def run_suite(screenshots_dir: Path | None = None) -> None:
    with serve_prototypes() as port:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")

            assert page.locator("#view-op-diff-evolog.is-active").is_visible()
            _assert_viewport_budget(page, "initial op-diff-evolog")

            # 0. Verify zero nested interactive elements and interactive controls inside #evolog-timeline-list
            dom_audit = page.evaluate(
                """() => {
                    const list = document.getElementById('evolog-timeline-list');
                    const cards = Array.from(list.querySelectorAll('.evolog-item'));
                    const buttons = Array.from(list.querySelectorAll('button'));
                    const nested = buttons.filter((b) => Boolean(b.parentElement && b.parentElement.closest('button, a[href], select, input')));
                    return {
                        cardCount: cards.length,
                        buttonCount: buttons.length,
                        nestedCount: nested.length,
                        selectBtns: list.querySelectorAll('[data-evolog-select]').length,
                        opBtns: list.querySelectorAll('[data-evolog-op-id]').length,
                        fileChips: list.querySelectorAll('[data-evolog-file-path]').length,
                        compareBtns: list.querySelectorAll('[data-evolog-compare]').length,
                        restoreBtns: list.querySelectorAll('[data-evolog-restore]').length,
                    };
                }"""
            )
            assert dom_audit["cardCount"] == 3, f"Expected 3 evolog cards, got {dom_audit}"
            assert dom_audit["nestedCount"] == 0, f"Found nested interactive elements: {dom_audit}"
            assert dom_audit["selectBtns"] == 3
            assert dom_audit["opBtns"] == 3
            assert dom_audit["fileChips"] >= 4
            assert dom_audit["compareBtns"] == 3
            assert dom_audit["restoreBtns"] == 3
            assert page.locator("#evolog-status-label").inner_text().strip() != "read-only"

            # 1. Click predecessor snapshot card sha384:88c1e04d71a2 -> active highlight + Snapshot Diff patch
            snap_btn = page.locator('#evolog-timeline-list [data-evolog-select="sha384:88c1e04d71a2"]')
            snap_btn.click()
            assert snap_btn.get_attribute("aria-current") == "true"
            assert page.locator('#evolog-timeline-list .evolog-item.is-focused[data-evolog-rev="sha384:88c1e04d71a2"]').count() == 1
            assert page.locator("#opdiff-mode-snapshot-btn").get_attribute("aria-selected") == "true"
            assert page.locator("#opdiff-snapshot-pane").is_visible()
            assert "src/auth/token.rs" in page.locator("#opdiff-snapshot-pane").inner_text()
            assert "sha384:88c1e04d71a2" in page.locator("#evolog-status-label").inner_text()
            _assert_viewport_budget(page, "single snapshot diff")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "evolog-single-snapshot.png"), full_page=False)

            # 2. Select second snapshot with Compare toggle -> A-vs-B interdiff + ord diff --from ... --to ...
            compare_btn = page.locator('#evolog-timeline-list [data-evolog-compare="sha384:4091a8c2f3e1"]')
            compare_btn.click()
            assert compare_btn.get_attribute("aria-pressed") == "true"
            cmd_chip = page.locator("#opdiff-range-cmd").inner_text().strip()
            assert cmd_chip == "ord diff --from sha384:88c1e04d71a2 --to sha384:4091a8c2f3e1", (
                f"Unexpected compare command chip: {cmd_chip!r}"
            )
            snap_text = page.locator("#opdiff-snapshot-pane").inner_text()
            assert "src/auth/token.rs" in snap_text and "src/auth/clock.rs" in snap_text
            assert "Comparing sha384:88c1e04d71a2 -> sha384:4091a8c2f3e1" in page.locator("#evolog-status-label").inner_text()
            cmds = _get_cli_commands(page)
            assert any("ord diff --from sha384:88c1e04d71a2 --to sha384:4091a8c2f3e1" in c for c in cmds), (
                f"Expected interdiff command in CLI drawer, got {cmds}"
            )
            _assert_viewport_budget(page, "A-vs-B snapshot interdiff")

            # Verify center Revision Actions bind to active snapshot sha384:88c1e04d71a2
            page.locator('#opdiff-rev-actions-section button[data-opdiff-rev-cmd="cherry-pick"]').click()
            assert "sha384:88c1e04d71a2" in page.locator("#opdiff-feedback").inner_text()

            # 3. Click op_91f3a8 button -> selects matching row in #opdiff-op-list & logs ord op show
            page.locator('#evolog-timeline-list [data-evolog-op-id="op_91f3a8"]').click()
            assert page.locator('#opdiff-op-list [data-oplog-id="op_91f3a8"]').get_attribute("aria-current") == "true"
            cmds = _get_cli_commands(page)
            assert any("ord op show op_91f3a8 --stat --json" in c for c in cmds), (
                f"Expected ord op show op_91f3a8 in CLI drawer, got {cmds}"
            )

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "evolog-compare-interdiff.png"), full_page=False)

            # 4. Keyboard accessibility: Tab & Enter activate card select and Compare without losing focus
            first_select = page.locator('#evolog-timeline-list [data-evolog-select="sha384:72b09f3e55c0"]')
            first_select.focus()
            page.keyboard.press("Enter")
            assert page.locator('#evolog-timeline-list [data-evolog-select="sha384:72b09f3e55c0"]').get_attribute("aria-current") == "true"
            focused_attr = page.evaluate("() => document.activeElement && document.activeElement.getAttribute('data-evolog-select')")
            assert focused_attr == "sha384:72b09f3e55c0", f"Focus not preserved on Enter: {focused_attr!r}"

            # 5. Click Restore on sha384:88c1e04d71a2 -> ord restore --from, feedback, CLI log, OrdShellBus mutation
            initial_ops = page.locator("#opdiff-op-list [data-oplog-id]").count()
            page.locator('#evolog-timeline-list [data-evolog-restore="sha384:88c1e04d71a2"]').click()
            assert "sha384:88c1e04d71a2" in page.locator("#opdiff-feedback").inner_text()
            assert page.locator("#opdiff-op-list [data-oplog-id]").count() == initial_ops + 1
            cmds = _get_cli_commands(page)
            assert any("ord restore --from sha384:88c1e04d71a2" in c for c in cmds), (
                f"Expected ord restore command in CLI drawer, got {cmds}"
            )

            # 6. Click file stat chip -> Line Blame for src/auth/token.rs, Working Copy for src/auth/clock.rs
            page.locator('#evolog-timeline-list [data-evolog-file-path="src/auth/token.rs"]').first.click()
            assert page.locator("#view-key-trust-blame.is-active").count() == 1
            assert page.locator("#blame-file-select").input_value() == "src/auth/token.rs"
            cmds = _get_cli_commands(page)
            assert any("ord blame src/auth/token.rs --json" in c for c in cmds)

            page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
            page.locator('#evolog-timeline-list [data-evolog-file-path="src/auth/clock.rs"]').first.click()
            assert page.locator("#view-working-copy.is-active").count() == 1
            assert page.locator("#active-file-label").inner_text().strip() == "src/auth/clock.rs"
            cmds = _get_cli_commands(page)
            assert any("ord diff src/auth/clock.rs --json" in c for c in cmds)

            # 7. Changing #evolog-rev-select resets opDiffMode to op-diff cleanly
            page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
            page.locator('#evolog-timeline-list [data-evolog-select="sha384:88c1e04d71a2"]').click()
            assert page.locator("#opdiff-mode-snapshot-btn").get_attribute("aria-selected") == "true"
            assert page.locator("#opdiff-snapshot-pane").is_visible()
            page.locator("#evolog-rev-select").select_option("ord-change-4092")
            assert page.locator("#opdiff-mode-state-btn").get_attribute("aria-selected") == "true"
            assert page.locator("#opdiff-state-pane").is_visible()
            assert not page.locator("#opdiff-snapshot-pane").is_visible()

            browser.close()
    print("PASS: Interactive Change Evolution timeline, Snapshot Diff interdiff, op cross-link, file drill-down, restore, and keyboard focus verified at 1280x800.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    ns = parser.parse_args()
    run_suite(ns.screenshots_dir)
