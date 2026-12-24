#!/usr/bin/env python3
"""Playwright 1280x800 verification for the coupled Home file-diff workbench & scrubbable action graph."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def assert_live_regions_mounted(page, label: str) -> None:
    info = page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status[role="status"][aria-live="polite"][aria-atomic="true"]');
            const alert = document.querySelector('#ord-live-alert[role="alert"][aria-live="assertive"][aria-atomic="true"]');
            const rect = (el) => {
                if (!el) return null;
                const r = el.getBoundingClientRect();
                return { width: r.width, height: r.height };
            };
            return {
                hasStatus: Boolean(status),
                hasAlert: Boolean(alert),
                statusRect: rect(status),
                alertRect: rect(alert),
                hasApi: Boolean(
                    window.OrdLiveAnnouncer &&
                    typeof window.OrdLiveAnnouncer.announceStatus === 'function' &&
                    typeof window.OrdLiveAnnouncer.announceAlert === 'function'
                ),
            };
        }"""
    )
    assert info["hasStatus"], f"{label}: missing persistent polite role=status live region"
    assert info["hasAlert"], f"{label}: missing persistent assertive role=alert live region"
    assert info["hasApi"], f"{label}: missing window.OrdLiveAnnouncer API"
    assert info["statusRect"]["width"] <= 1 and info["statusRect"]["height"] <= 1, (
        f"{label}: expected visually hidden status live region, got {info['statusRect']}"
    )
    assert info["alertRect"]["width"] <= 1 and info["alertRect"]["height"] <= 1, (
        f"{label}: expected visually hidden alert live region, got {info['alertRect']}"
    )


def wait_for_live_text(page, selector: str, expected_substring: str) -> str:
    page.wait_for_function(
        """([sel, needle]) => {
            const el = document.querySelector(sel);
            return Boolean(el && el.textContent && el.textContent.includes(needle));
        }""",
        arg=[selector, expected_substring],
        timeout=3000,
    )
    return page.locator(selector).text_content() or ""


def assert_aria_state_api_mounted(page, label: str) -> None:
    has_api = page.evaluate(
        """() => Boolean(
            window.OrdAriaState &&
            typeof window.OrdAriaState.syncPressedGroup === 'function' &&
            typeof window.OrdAriaState.syncCurrentGroup === 'function' &&
            typeof window.OrdAriaState.syncDisclosure === 'function' &&
            typeof window.OrdAriaState.syncRangeValueText === 'function'
        )"""
    )
    assert has_api, f"{label}: missing window.OrdAriaState helper API"


def verify_other_prototypes_live_regions(browser, port: int) -> None:
    # A. HowItWorks.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "HowItWorks.html")
    assert_aria_state_api_mounted(page, "HowItWorks.html")

    # Active desktop & mobile navigation links expose aria-current="page"
    assert (
        page.locator('nav[aria-label="Primary Navigation"] a[href="HowItWorks.html"]').get_attribute("aria-current")
        == "page"
    )
    assert (
        page.locator('nav[aria-label="Mobile Navigation"] a[href="HowItWorks.html"]').get_attribute("aria-current")
        == "page"
    )

    # Mobile menu disclosure attributes
    mobile_btn = page.locator("#mobile-menu-btn")
    assert mobile_btn.get_attribute("aria-expanded") == "false"
    assert mobile_btn.get_attribute("aria-controls") == "mobile-menu"
    assert page.locator("#mobile-menu").count() == 1

    # Stage cards initial and clicked aria-pressed state
    assert page.locator('.stage-card[data-stage="1"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.stage-card[data-stage="2"]').get_attribute("aria-pressed") == "false"
    page.locator('.stage-card[data-stage="2"]').click()
    assert page.locator('.stage-card[data-stage="1"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.stage-card[data-stage="2"]').get_attribute("aria-pressed") == "true"
    wait_for_live_text(page, "#ord-live-status", "Stage 02:")

    # Log filter buttons initial and clicked aria-pressed state
    assert page.locator('.filter-btn[data-filter="all"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.filter-btn[data-filter="agent"]').get_attribute("aria-pressed") == "false"
    page.locator('.filter-btn[data-filter="agent"]').click()
    assert page.locator('.filter-btn[data-filter="all"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.filter-btn[data-filter="agent"]').get_attribute("aria-pressed") == "true"
    wait_for_live_text(page, "#ord-live-status", "Showing 1 action for Agent Runs.")

    # Verify offline drawer disclosure attributes
    verify_btn = page.locator("#verify-offline-btn")
    assert verify_btn.get_attribute("aria-expanded") == "false"
    assert verify_btn.get_attribute("aria-controls") == "verify-drawer"
    verify_btn.click()
    assert not page.locator("#verify-drawer").evaluate("el => el.classList.contains('hidden')")
    assert verify_btn.get_attribute("aria-expanded") == "true"
    wait_for_live_text(page, "#ord-live-status", "Offline receipt verified")
    verify_btn.click()
    assert page.locator("#verify-drawer").evaluate("el => el.classList.contains('hidden')")
    assert verify_btn.get_attribute("aria-expanded") == "false"
    assert not console_errors, f"HowItWorks.html console errors: {console_errors}"
    assert not page_errors, f"HowItWorks.html page errors: {page_errors}"
    page.close()

    # B. TryIt.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/TryIt.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "TryIt.html")
    assert_aria_state_api_mounted(page, "TryIt.html")
    assert page.locator("#qs-copy-btn").get_attribute("aria-label") == "Copy commands"

    # Active desktop & mobile navigation links expose aria-current="page"
    assert (
        page.locator('nav[aria-label="Primary Navigation"] a[href="TryIt.html"]').get_attribute("aria-current")
        == "page"
    )
    assert (
        page.locator('nav[aria-label="Mobile Navigation"] a[href="TryIt.html"]').get_attribute("aria-current")
        == "page"
    )

    # Mobile menu disclosure attributes
    assert page.locator("#mobile-menu-btn").get_attribute("aria-expanded") == "false"
    assert page.locator("#mobile-menu-btn").get_attribute("aria-controls") == "mobile-menu"

    # Quickstart buttons aria-pressed on load and click
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.qs-tab[data-qs="cli"]').get_attribute("aria-pressed") == "false"
    page.locator('.qs-tab[data-qs="cli"]').click()
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.qs-tab[data-qs="cli"]').get_attribute("aria-pressed") == "true"
    page.locator('.qs-tab[data-qs="install"]').click()
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "true"

    # FAQ accordion triggers expose aria-expanded and valid aria-controls panel IDs
    acc_triggers = page.locator(".accordion-trigger")
    assert acc_triggers.count() == 2
    first_controls = acc_triggers.nth(0).get_attribute("aria-controls")
    second_controls = acc_triggers.nth(1).get_attribute("aria-controls")
    assert first_controls and page.locator(f"#{first_controls}").count() == 1
    assert second_controls and page.locator(f"#{second_controls}").count() == 1
    assert first_controls != second_controls
    assert acc_triggers.nth(0).get_attribute("aria-expanded") == "true"
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "false"
    acc_triggers.nth(1).click()
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "true"
    assert not page.locator(f"#{second_controls}").evaluate("el => el.classList.contains('hidden')")
    acc_triggers.nth(1).click()
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "false"

    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.resolve() }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")

    # Repeated click must clear then re-populate the polite region on the next animation frame
    page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status');
            window.__clearedBeforeRepopulate = false;
            const obs = new MutationObserver(() => {
                if (status.textContent === '') {
                    window.__clearedBeforeRepopulate = true;
                }
            });
            obs.observe(status, { childList: true, characterData: true, subtree: true });
            window.__stopObs = () => obs.disconnect();
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")
    cleared = page.evaluate("() => { window.__stopObs(); return window.__clearedBeforeRepopulate; }")
    assert cleared, "TryIt.html: expected repeated copy to clear polite live region before re-writing"

    # Clipboard rejection must announce via assertive alert region
    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.reject(new Error('denied')) }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-alert", "Unable to copy commands to clipboard.")
    assert not console_errors, f"TryIt.html console errors: {console_errors}"
    assert not page_errors, f"TryIt.html page errors: {page_errors}"
    page.close()

    # C. index.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/index.html", wait_until="load")
    assert_live_regions_mounted(page, "index.html")
    assert_aria_state_api_mounted(page, "index.html")
    # Initial page load must not announce status or alert messages
    page.wait_for_timeout(100)
    assert (page.locator("#ord-live-status").text_content() or "") == ""
    assert (page.locator("#ord-live-alert").text_content() or "") == ""

    # Visual feedback banners must not declare inline aria-live or role="status" (no double announcements)
    for banner_id in (
        "resolver-save-feedback",
        "sync-rail-feedback",
        "scope-test-result",
        "proof-verify-feedback",
        "log-undo-feedback",
    ):
        banner = page.locator(f"#{banner_id}")
        assert banner.get_attribute("aria-live") is None, f"#{banner_id} must not declare aria-live"
        assert banner.get_attribute("role") != "status", f"#{banner_id} must not declare role=status"

    # Conflict Resolver: repeat validation refusal on pending hunks announces distinctly via #ord-live-alert without moving focus
    save_btn = page.locator("#mark-resolved-save-btn")
    save_btn.click()
    first_alert = wait_for_live_text(page, "#ord-live-alert", "Refused:")
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mark-resolved-save-btn"
    save_btn.click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-alert').textContent || ''; return t.includes('Refused:') && t !== prev; }",
        arg=first_alert,
        timeout=3000,
    )
    second_alert = page.locator("#ord-live-alert").text_content() or ""
    assert second_alert != first_alert, "Repeat refusal must produce distinct DOM mutation in #ord-live-alert"
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mark-resolved-save-btn"

    # Conflict queue aria-current="true" on active item, omitted on inactive items
    conflict_btns = page.locator("#conflict-queue-list .queue-item-btn")
    assert conflict_btns.count() >= 2
    assert conflict_btns.nth(0).get_attribute("aria-current") == "true"
    assert conflict_btns.nth(1).get_attribute("aria-current") is None
    conflict_btns.nth(1).click()
    assert conflict_btns.nth(0).get_attribute("aria-current") is None
    assert conflict_btns.nth(1).get_attribute("aria-current") == "true"
    conflict_btns.nth(0).click()
    assert conflict_btns.nth(0).get_attribute("aria-current") == "true"

    # Hunk choice buttons aria-pressed on load and click
    assert page.locator('#hunk-actions button[data-choice="ours"]').get_attribute("aria-pressed") == "true"
    assert page.locator('#hunk-actions button[data-choice="theirs"]').get_attribute("aria-pressed") == "false"
    page.locator('#hunk-actions button[data-choice="theirs"]').click()
    assert page.locator('#hunk-actions button[data-choice="ours"]').get_attribute("aria-pressed") == "false"
    assert page.locator('#hunk-actions button[data-choice="theirs"]').get_attribute("aria-pressed") == "true"

    # Conflict Resolver: hunk navigation, resolution, and save confirmation announce via #ord-live-status
    page.locator("#next-hunk-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Selected Hunk 2 of 2")
    page.locator('#hunk-actions button[data-choice="ours"]').click()
    wait_for_live_text(page, "#ord-live-status", "Resolved Hunk 2")
    page.locator("#prev-hunk-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Selected Hunk 1 of 2")
    page.locator('#hunk-actions button[data-choice="theirs"]').click()
    wait_for_live_text(page, "#ord-live-status", "Resolved Hunk 1")
    save_btn.click()
    wait_for_live_text(page, "#ord-live-status", "Saved src/auth/token.rs via ord save")

    # Proof bundle queue aria-current="true" on active item, omitted on inactive items
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    proof_btns = page.locator("#proof-bundles-list .queue-item-btn")
    assert proof_btns.count() >= 2
    assert proof_btns.nth(0).get_attribute("aria-current") == "true"
    assert proof_btns.nth(1).get_attribute("aria-current") is None
    proof_btns.nth(1).click()
    assert proof_btns.nth(0).get_attribute("aria-current") is None
    assert proof_btns.nth(1).get_attribute("aria-current") == "true"
    proof_btns.nth(0).click()
    assert proof_btns.nth(0).get_attribute("aria-current") == "true"

    # Action Log actor filter buttons aria-pressed on load and click
    page.locator('button.nav-tab[data-view="action-log"]').click()
    assert page.locator('#log-filter-list .filter-btn[data-actor="all"]').get_attribute("aria-pressed") == "true"
    assert page.locator('#log-filter-list .filter-btn[data-actor="agent"]').get_attribute("aria-pressed") == "false"
    page.locator('#log-filter-list .filter-btn[data-actor="agent"]').click()
    assert page.locator('#log-filter-list .filter-btn[data-actor="all"]').get_attribute("aria-pressed") == "false"
    assert page.locator('#log-filter-list .filter-btn[data-actor="agent"]').get_attribute("aria-pressed") == "true"
    page.locator('#log-filter-list .filter-btn[data-actor="all"]').click()

    # Git Bridge: centralized sync + repeat sync + row actions announce via #ord-live-status
    page.locator('button.nav-tab[data-view="git-bridge"]').click()
    page.locator('button[data-row-action="preview-import"][data-change-id="ord-change-7c1b"]').click()
    wait_for_live_text(page, "#ord-live-status", "Loaded import dry-run preview for ord-change-7c1b.")
    page.locator('button[data-row-action="re-park"][data-change-id="ord-change-3e90"]').click()
    wait_for_live_text(page, "#ord-live-status", "Re-parked ord-change-3e90")
    page.locator("#run-sync-btn").click()
    assert "Synced just now via ord git sync" in (page.locator("#sync-rail-feedback").text_content() or "")
    first_sync = wait_for_live_text(page, "#ord-live-status", "Synced just now via ord git sync.")
    page.locator("#run-sync-btn").click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-status').textContent || ''; return t.includes('Synced just now via ord git sync.') && t !== prev; }",
        arg=first_sync,
        timeout=3000,
    )
    page.locator("#apply-sync-btn").click()
    wait_for_live_text(page, "#ord-live-status", "via ord git sync.")

    # Offline Proofs: clicking Re-verify Offline twice produces distinct #ord-live-status mutations
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    page.locator("#rerun-proof-verify-btn").click()
    first_proof = wait_for_live_text(page, "#ord-live-status", "ACCEPTED (exit 0)")
    page.locator("#rerun-proof-verify-btn").click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-status').textContent || ''; return t.includes('ACCEPTED (exit 0)') && t !== prev; }",
        arg=first_proof,
        timeout=3000,
    )

    # Action Log: actor filter counts + repeat Preview ord undo announce via #ord-live-status
    page.locator('button.nav-tab[data-view="action-log"]').click()
    page.locator('#log-filter-list .filter-btn[data-actor="agent"]').click()
    wait_for_live_text(page, "#ord-live-status", "Showing 1 operation for Agent Runs.")
    page.locator("#log-undo-preview-btn").click()
    first_undo = wait_for_live_text(page, "#ord-live-status", "Dry-run: ord undo")
    page.locator("#log-undo-preview-btn").click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-status').textContent || ''; return t.includes('Dry-run: ord undo') && t !== prev; }",
        arg=first_undo,
        timeout=3000,
    )

    # Fixture reset announces via #ord-live-status
    page.locator("#toggle-settings-btn").click()
    page.locator("#reset-fixtures-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Prototype fixtures reset to initial state.")

    assert not console_errors, f"index.html console errors: {console_errors}"
    assert not page_errors, f"index.html page errors: {page_errors}"
    page.close()


def verify_dag_zoom_resize_and_keyboard_scroll(
    browser, port: int, screenshots_dir: Path | None
) -> None:
    # 1. Measure 1280x800 baseline and verify 200% root text resize (WCAG 2.2 SC 1.4.4)
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    baseline = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const bodyFontSize = parseFloat(window.getComputedStyle(document.body).fontSize);
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                bodyFontSize,
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgRect: svg.getBoundingClientRect(),
                labelHeight: label.getBoundingClientRect().height,
                tooltipTextHeight: tooltipText.getBoundingClientRect().height,
            };
        }"""
    )
    assert not baseline["pageOverflow"], "Home.html has horizontal overflow at 1280x800"
    assert abs(baseline["bodyFontSize"] - 13.0) <= 0.2, (
        f"Expected 13px effective body font size at 16px root, got {baseline['bodyFontSize']}"
    )
    assert baseline["containerScrollWidth"] <= baseline["containerClientWidth"], (
        f"Expected .svg-dag-container to fit without horizontal scroll at 1280x800, got {baseline}"
    )

    # Apply 200% root text resize and verify DAG SVG + text scale uniformly without clipping
    page.evaluate("() => { document.documentElement.style.fontSize = '200%'; }")
    resized = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const svgRect = svg.getBoundingClientRect();
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const labelRect = label.getBoundingClientRect();
            const tooltip = document.querySelector('#dag-tooltip');
            const tooltipRect = tooltip.getBoundingClientRect();
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const tooltipTextRect = tooltipText.getBoundingClientRect();
            return {
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgWidth: svgRect.width,
                svgHeight: svgRect.height,
                labelHeight: labelRect.height,
                tooltipTextHeight: tooltipTextRect.height,
                labelInsideSvg:
                    labelRect.top >= svgRect.top - 1 &&
                    labelRect.bottom <= svgRect.bottom + 1 &&
                    labelRect.left >= svgRect.left - 1 &&
                    labelRect.right <= svgRect.right + 1,
                tooltipInsideSvg:
                    tooltipRect.top >= svgRect.top - 1 &&
                    tooltipRect.bottom <= svgRect.bottom + 1 &&
                    tooltipRect.left >= svgRect.left - 1 &&
                    tooltipRect.right <= svgRect.right + 1,
                tooltipTextInsideTooltip:
                    tooltipTextRect.left >= tooltipRect.left - 1 &&
                    tooltipTextRect.right <= tooltipRect.right + 1 &&
                    tooltipTextRect.top >= tooltipRect.top - 1 &&
                    tooltipTextRect.bottom <= tooltipRect.bottom + 1,
            };
        }"""
    )
    assert resized["containerScrollWidth"] > resized["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 200% text resize, got {resized}"
    )
    assert abs(resized["svgWidth"] - 2304) <= 2 and abs(resized["svgHeight"] - 260) <= 2, (
        f"Expected #dag-svg to scale to ~2304x260px at 200% text resize, got {resized}"
    )
    assert resized["labelHeight"] >= baseline["labelHeight"] * 1.85, (
        f"Expected .dag-label height to roughly double at 200% text resize: "
        f"baseline={baseline['labelHeight']}, resized={resized['labelHeight']}"
    )
    assert resized["tooltipTextHeight"] >= baseline["tooltipTextHeight"] * 1.85, (
        f"Expected #dag-tooltip-text height to roughly double at 200% text resize: "
        f"baseline={baseline['tooltipTextHeight']}, resized={resized['tooltipTextHeight']}"
    )
    assert resized["labelInsideSvg"], f".dag-label clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipInsideSvg"], f"#dag-tooltip clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipTextInsideTooltip"], (
        f"#dag-tooltip-text clipped outside #dag-tooltip at 200% text resize: {resized}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#timeline-scrubber").dispatch_event("input")
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.locator(".action-graph-timeline").screenshot(
            path=str(screenshots_dir / "home-workbench-dag-200pct-text.png")
        )

    assert not console_errors, f"200% text resize console errors: {console_errors}"
    assert not page_errors, f"200% text resize page errors: {page_errors}"
    page.close()

    # 2. Verify 320x600 reflow (400% zoom), keyboard scrolling, and active-node scroll-into-view
    page = browser.new_page(viewport={"width": 320, "height": 600})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    narrow = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const node = document.querySelector('.dag-node.is-selected');
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                windowScrollY: window.scrollY,
                tabIndex: container.getAttribute('tabindex'),
                role: container.getAttribute('role'),
                ariaLabel: container.getAttribute('aria-label'),
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                containerScrollLeft: container.scrollLeft,
                svgWidth: svg.getBoundingClientRect().width,
                svgHeight: svg.getBoundingClientRect().height,
                labelHeight: label.getBoundingClientRect().height,
                nodeHeight: node.getBoundingClientRect().height,
            };
        }"""
    )
    assert not narrow["pageOverflow"], f"Home.html has outer horizontal overflow at 320x600: {narrow}"
    assert narrow["windowScrollY"] == 0, f"Initial load should not vertically scroll page at 320x600: {narrow}"
    assert narrow["tabIndex"] == "0", f"Expected tabindex='0' on .svg-dag-container, got {narrow}"
    assert narrow["role"] == "region", f"Expected role='region' on .svg-dag-container, got {narrow}"
    assert narrow["ariaLabel"] == "Revision Action Graph timeline", (
        f"Expected aria-label='Revision Action Graph timeline', got {narrow}"
    )
    assert narrow["containerScrollWidth"] > narrow["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 320x600, got {narrow}"
    )
    assert narrow["labelHeight"] >= 10.0, (
        f"Expected .dag-label height >= 10px at 320x600, got {narrow['labelHeight']}"
    )
    assert narrow["nodeHeight"] >= 40.0, (
        f"Expected .dag-node height >= 40px at 320x600, got {narrow['nodeHeight']}"
    )

    # Keyboard focus ring and Left/Right arrow scrolling on .svg-dag-container
    dag_container = page.locator(".svg-dag-container")
    dag_container.scroll_into_view_if_needed()
    # Tab from the last focusable element before .svg-dag-container so :focus-visible triggers
    page.locator(".ord-verb-btn").last.focus()
    for _ in range(15):
        page.keyboard.press("Tab")
        is_container = page.evaluate(
            "() => document.activeElement === document.querySelector('.svg-dag-container')"
        )
        if is_container:
            break
    focus_style = page.evaluate(
        """() => {
            const active = document.activeElement;
            const style = window.getComputedStyle(active);
            return {
                isContainer: active === document.querySelector('.svg-dag-container'),
                outlineStyle: style.outlineStyle,
                outlineWidth: style.outlineWidth,
                outlineColor: style.outlineColor,
            };
        }"""
    )
    assert focus_style["isContainer"], f"Expected Tab to focus .svg-dag-container, got {focus_style}"
    assert focus_style["outlineStyle"] == "solid" and focus_style["outlineWidth"] == "2px", (
        f"Expected 2px solid focus ring on .svg-dag-container, got {focus_style}"
    )
    assert focus_style["outlineColor"] == "rgb(33, 81, 218)", (
        f"Expected #2151DA focus ring on .svg-dag-container, got {focus_style}"
    )

    scroll_before = dag_container.evaluate("el => el.scrollLeft")
    page.keyboard.press("ArrowLeft")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft < prev",
        arg=scroll_before,
        timeout=3000,
    )
    page.wait_for_timeout(300)
    scroll_after_left = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_left < scroll_before, (
        f"Expected ArrowLeft to scroll .svg-dag-container left: before={scroll_before}, after={scroll_after_left}"
    )
    page.keyboard.press("ArrowRight")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft > prev",
        arg=scroll_after_left,
        timeout=3000,
    )
    scroll_after_right = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_right > scroll_after_left, (
        f"Expected ArrowRight to scroll .svg-dag-container right: "
        f"left={scroll_after_left}, right={scroll_after_right}"
    )

    def assert_selected_node_visible_in_container(step_label: str) -> None:
        vis = page.evaluate(
            """() => {
                const container = document.querySelector('.svg-dag-container');
                const cRect = container.getBoundingClientRect();
                const node = document.querySelector('.dag-node.is-selected');
                const nRect = node.getBoundingClientRect();
                const tooltip = document.querySelector('#dag-tooltip');
                const tRect = tooltip.getBoundingClientRect();
                return {
                    scrollLeft: container.scrollLeft,
                    cLeft: cRect.left,
                    cRight: cRect.right,
                    nLeft: nRect.left,
                    nRight: nRect.right,
                    tLeft: tRect.left,
                    tRight: tRect.right,
                };
            }"""
        )
        assert vis["nLeft"] >= vis["cLeft"] - 2 and vis["nRight"] <= vis["cRight"] + 2, (
            f"{step_label}: selected .dag-node not visible inside .svg-dag-container: {vis}"
        )
        assert vis["tLeft"] >= vis["cLeft"] - 2 and vis["tRight"] <= vis["cRight"] + 2, (
            f"{step_label}: #dag-tooltip not visible inside .svg-dag-container: {vis}"
        )

    # Scrubbing to #4089 (leftmost) and #4092 (rightmost) keeps selected node and tooltip visible
    page.locator("#timeline-scrubber").fill("0")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4089")

    page.locator("#timeline-scrubber").fill("3")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4092")

    # Running ord undo --run from #4092 scrolls back to parent #4091 and keeps it visible
    page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
    assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
    assert_selected_node_visible_in_container("ord undo --run (#4091)")

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.screenshot(path=str(screenshots_dir / "home-workbench-320px-dag.png"), full_page=False)

    assert not console_errors, f"320x600 console errors: {console_errors}"
    assert not page_errors, f"320x600 page errors: {page_errors}"
    page.close()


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

            page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

            # 1. Verify zero horizontal overflow at 1280x800 and two-tier geometry
            assert_live_regions_mounted(page, "Home.html")
            assert_aria_state_api_mounted(page, "Home.html")
            output_in_live = page.evaluate(
                """() => Boolean(document.querySelector('#command-output-pre').closest('[aria-live], [role="status"], [role="alert"]'))"""
            )
            assert not output_in_live, "#command-output-pre must stay outside live regions"

            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "Home.html has horizontal overflow at 1280x800"

            widths = page.evaluate(
                """() => ({
                    shell: document.querySelector('.workspace-shell').getBoundingClientRect().width,
                    left: document.querySelector('.file-tree-panel').getBoundingClientRect().width,
                    right: document.querySelector('.diff-command-pane').getBoundingClientRect().width,
                    graph: document.querySelector('.action-graph-timeline').getBoundingClientRect().width
                })"""
            )
            assert abs(widths["left"] - 300) <= 1, f"Expected 300px Working Copy panel, got {widths['left']}"
            assert abs(widths["right"] - 940) <= 4, f"Expected ~940px Diff panel, got {widths['right']}"
            assert abs(widths["graph"] - widths["shell"]) <= 1, (
                f"Expected full-width Action Graph ({widths['shell']}px), got {widths['graph']}"
            )

            # Initial state checks (#4091 selected, 1/3 staged, src/auth/token.rs active)
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 4 (#4091)"
            assert (
                page.locator("#timeline-scrubber").get_attribute("aria-valuetext")
                == "Rev 3 of 4, #4091 Agent Run #8f2a"
            )
            initial_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert initial_json["head"] == "#4091"
            assert initial_json["staged"] == ["src/auth/token.rs"]
            assert initial_json["modified"] == ["src/auth/session.rs"]

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "home-workbench-default.png"), full_page=False)

            # 1b. Keyboard Tab navigation reaches every topbar control with a 2px #2151DA focus ring
            expected_topbar = [
                ("a.wordmark", "Ordinality wordmark link"),
                ("#repo-selector", "Repository selector"),
                ("#command-palette-input", "Command palette input"),
                ("#command-run-btn", "Command run button"),
            ]
            for selector, label in expected_topbar:
                page.keyboard.press("Tab")
                focus_info = page.evaluate(
                    """(sel) => {
                        const active = document.activeElement;
                        if (!active) return null;
                        const style = window.getComputedStyle(active);
                        return {
                            matches: active.matches(sel),
                            tag: active.tagName,
                            id: active.id,
                            outlineStyle: style.outlineStyle,
                            outlineWidth: style.outlineWidth,
                            outlineColor: style.outlineColor,
                            outlineOffset: style.outlineOffset,
                        };
                    }""",
                    selector,
                )
                assert focus_info is not None and focus_info["matches"], (
                    f"Expected Tab to focus {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineStyle"] == "solid", (
                    f"Expected solid focus ring on {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineWidth"] == "2px", (
                    f"Expected 2px focus ring on {label} ({selector}), got {focus_info}"
                )
                assert focus_info["outlineColor"] == "rgb(33, 81, 218)", (
                    f"Expected #2151DA focus ring on {label} ({selector}), got {focus_info}"
                )
                if screenshots_dir is not None and selector == "#command-palette-input":
                    page.screenshot(
                        path=str(screenshots_dir / "home-workbench-topbar-focus.png"),
                        full_page=False,
                    )

            # 2. Checking a file checkbox updates staged count and JSON output
            session_cb = page.locator("input[data-stage-checkbox='src/auth/session.rs']")
            session_cb.check()
            assert page.locator("#staged-counter").text_content() == "2/3 staged"
            wait_for_live_text(page, "#ord-live-status", "Staged src/auth/session.rs. 2/3 staged.")
            staged_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert staged_json["staged"] == ["src/auth/token.rs", "src/auth/session.rs"]
            assert staged_json["modified"] == []

            # Uncheck back to verify toggle works both directions
            session_cb.uncheck()
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            unstaged_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert unstaged_json["staged"] == ["src/auth/token.rs"]
            assert unstaged_json["modified"] == ["src/auth/session.rs"]

            # 2b. Verify WCAG 2.2 SC 2.5.8 24x24px target floor, non-overlapping Run button, and wrapper edge click
            target_metrics = page.evaluate(
                """() => {
                    const rect = (el) => {
                        const r = el.getBoundingClientRect();
                        return { width: r.width, height: r.height, left: r.left, right: r.right, top: r.top, bottom: r.bottom };
                    };
                    return {
                        runBtn: rect(document.querySelector('#command-run-btn')),
                        cmdInput: rect(document.querySelector('#command-palette-input')),
                        checkboxTargets: Array.from(document.querySelectorAll('.stage-checkbox-target')).map(rect),
                        checkboxes: Array.from(document.querySelectorAll('.stage-checkbox')).map(rect),
                        hunkBtns: Array.from(document.querySelectorAll('.btn-hunk')).map(rect),
                    };
                }"""
            )
            assert target_metrics["runBtn"]["width"] >= 24 and target_metrics["runBtn"]["height"] >= 24, (
                f"Expected #command-run-btn >= 24x24px, got {target_metrics['runBtn']}"
            )
            assert target_metrics["cmdInput"]["right"] <= target_metrics["runBtn"]["left"], (
                f"Expected #command-run-btn not to overlap #command-palette-input: {target_metrics}"
            )
            assert len(target_metrics["checkboxTargets"]) == 3
            for r in target_metrics["checkboxTargets"] + target_metrics["checkboxes"] + target_metrics["hunkBtns"]:
                assert r["width"] >= 24 and r["height"] >= 24, f"Expected control >= 24x24px, got {r}"

            session_target = page.locator(
                "label.stage-checkbox-target:has(input[data-stage-checkbox='src/auth/session.rs'])"
            )
            session_target.click(position={"x": 1, "y": 1})
            assert page.locator("#staged-counter").text_content() == "2/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            session_target.click(position={"x": 1, "y": 1})
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"

            # 3. Initial file-hunk staging parity on #4091, #4089, and #4092
            assert page.locator("input[data-stage-checkbox='src/auth/token.rs']").is_checked()
            assert "is-staged" in (
                page.locator(".file-row[data-file='src/auth/token.rs'] .file-badge").get_attribute("class") or ""
            )
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"

            # Verify #4089 (Cargo.toml) and #4092 (src/auth/session.rs) also agree on initial load
            page.locator(".dag-node[data-id='#4089']").click()
            assert page.locator("input[data-stage-checkbox='Cargo.toml']").is_checked()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"

            page.locator(".dag-node[data-id='#4092']").click()
            assert page.locator("input[data-stage-checkbox='src/auth/session.rs']").is_checked()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"

            # Return to #4091 and toggle Unstage Hunk -> Stage Hunk
            page.locator(".dag-node[data-id='#4091']").click()
            page.locator("#btn-stage-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Stage Hunk"
            assert not page.locator("input[data-stage-checkbox='src/auth/token.rs']").is_checked()
            assert page.locator("#staged-counter").text_content() == "0/3 staged"
            assert "Unstaged hunk" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-status", "Unstaged hunk")

            page.locator("#btn-stage-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"
            assert page.locator("input[data-stage-checkbox='src/auth/token.rs']").is_checked()
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            assert "Staged hunk" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-status", "Staged hunk")

            # Select src/auth/session.rs and verify diff switches & Stage Hunk updates staged counter
            page.locator(".file-row[data-file='src/auth/session.rs']").click()
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "Duration::hours(12)" in (page.locator("#diff-lines").text_content() or "")
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"
            page.locator("#btn-stage-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#staged-counter").text_content() == "2/3 staged"

            # Clicking Revert Hunk marks hunk reverted and updates file status
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "REVERTED"
            assert page.locator("#staged-counter").text_content() == "1/3 staged"
            # Restore hunk so state is clean for subsequent checks
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "UNSTAGED"

            # 4. Clicking DAG nodes and scrubbing timeline synchronizes revision, file tree, and diff
            page.locator(".dag-node[data-id='#4092']").click()
            assert "#4092 Human Checkpoint" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 4 / 4 (#4092)"
            assert (
                page.locator("#timeline-scrubber").get_attribute("aria-valuetext")
                == "Rev 4 of 4, #4092 Human Checkpoint"
            )
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "require_same_site_strict" in (page.locator("#diff-lines").text_content() or "")

            # Scrub back to #4090 via timeline range input
            page.locator("#timeline-scrubber").fill("1")
            page.locator("#timeline-scrubber").dispatch_event("input")
            assert "#4090 .git Sync" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 2 / 4 (#4090)"
            assert (
                page.locator("#timeline-scrubber").get_attribute("aria-valuetext")
                == "Rev 2 of 4, #4090 .git Sync"
            )
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4090"

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-scrubbed-4090.png"), full_page=False)

            # Click #4091 node to return to Agent Run #8f2a
            page.locator(".dag-node[data-id='#4091']").click()
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert (
                page.locator("#timeline-scrubber").get_attribute("aria-valuetext")
                == "Rev 3 of 4, #4091 Agent Run #8f2a"
            )
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "Duration::seconds(15)" in (page.locator("#diff-lines").text_content() or "")

            # 5. Live ord verb buttons, dynamic ord save graph expansion, & target-aware ord undo
            page.locator(".ord-verb-btn[data-ord-cmd='ord status']").click()
            status_announcement = wait_for_live_text(page, "#ord-live-status", "ord status exited 0")
            assert "{" not in status_announcement, "ord status live announcement must not recite raw JSON"

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_out = page.locator("#command-output-pre").text_content() or ""
            assert "@ #4091 Agent Run #8f2a" in log_out
            assert "o #4090 .git Sync" in log_out
            wait_for_live_text(page, "#ord-live-status", "ord log exited 0")

            page.locator(".ord-verb-btn[data-ord-cmd='ord proof verify']").click()
            proof_out = page.locator("#command-output-pre").text_content() or ""
            assert "Proof OK (offline)" in proof_out
            assert "ML-DSA-87 + ECDSA P-384" in proof_out
            assert "SHA-384" in proof_out
            assert "sha384:" in proof_out
            wait_for_live_text(page, "#ord-live-status", "Proof OK (offline)")

            # ord save mutates revision graph, expands scrubber max/readout, updates HEAD, and appears in ord log
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#timeline-scrubber").get_attribute("max") == "3"
            page.locator(".ord-verb-btn[data-ord-cmd='ord save']").click()
            save_out = page.locator("#command-output-pre").text_content() or ""
            assert "Saved local snapshot #4093" in save_out
            wait_for_live_text(page, "#ord-live-status", "Saved local snapshot #4093")
            assert page.locator(".dag-node").count() == 5
            assert page.locator(".dag-node[data-id='#4093']").count() == 1
            assert page.locator("#timeline-scrubber").get_attribute("max") == "4"
            assert page.locator("#scrubber-readout").text_content() == "Rev 5 / 5 (#4093)"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4093"
            assert "#4093 Local Snapshot" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#hunk-status-badge").text_content() == "STAGED"
            assert page.locator("#btn-stage-hunk").text_content() == "Unstage Hunk"

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-after-save.png"), full_page=False)

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_after_save = page.locator("#command-output-pre").text_content() or ""
            assert log_after_save.splitlines()[0].startswith("@ #4093 Local Snapshot"), (
                f"Expected #4093 Local Snapshot at top of ord log, got: {log_after_save}"
            )

            # 5b. Repository switching loads distinct workspace state and preserves session edits on return
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #2203"
            assert page.locator("#active-file-label").text_content() == "crates/sdk/src/verify.rs"
            assert "ord-proof-v0" in (page.locator("#diff-lines").text_content() or "")
            assert page.locator(".dag-node").count() == 3
            assert page.locator(".dag-node[data-id='#2203']").count() == 1
            assert page.locator("#timeline-scrubber").get_attribute("max") == "2"
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 3 (#2203)"
            sdk_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert sdk_json["repo"] == "my-team/core-sdk"
            assert sdk_json["branch"] == "main"
            assert sdk_json["head"] == "#2203"
            assert sdk_json["staged"] == ["crates/sdk/src/verify.rs"]

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-core-sdk.png"), full_page=False)

            page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #5103"
            assert page.locator("#active-file-label").text_content() == "src/auth/oauth2.rs"
            assert page.locator(".dag-node").count() == 3
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 3 (#5103)"

            # Switching back to my-team/app-repo@main restores #4093 snapshot from earlier in session
            page.locator("#repo-selector").select_option("my-team/app-repo@main")
            assert page.locator(".dag-node").count() == 5
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4093"
            assert page.locator("#scrubber-readout").text_content() == "Rev 5 / 5 (#4093)"

            # 5c. Target-aware ord undo --run from #4092 reverts #4092 and moves HEAD to #4091 (leaving #4091 active)
            page.locator(".dag-node[data-id='#4092']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
            undo_4092_out = page.locator("#command-output-pre").text_content() or ""
            assert "Reverted Human Checkpoint (#4092)" in undo_4092_out
            assert "#4091" in undo_4092_out
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "is-reverted" in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            wait_for_live_text(page, "#ord-live-status", "Reverted Human Checkpoint (#4092)")

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_after_undo = page.locator("#command-output-pre").text_content() or ""
            assert "o #4092 Human Checkpoint [human:dan] [reverted]" in log_after_undo
            assert "@ #4091 Agent Run #8f2a [agent:refactor-bot] (HEAD)" in log_after_undo

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-after-undo.png"), full_page=False)

            # Attempting ord undo --run on already-reverted #4092 returns exit 1
            page.locator(".dag-node[data-id='#4092']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "already reverted" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "already reverted")

            # Attempting ord undo --run on root revision #4089 returns exit 1
            page.locator(".dag-node[data-id='#4089']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "root revision #4089" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "root revision #4089")

            # Repeated ord save (>5 nodes) scrolls only inside .svg-dag-container with zero page overflow
            page.locator(".dag-node[data-id='#4093']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord save']").click()
            assert page.locator(".dag-node").count() == 6
            assert page.locator("#scrubber-readout").text_content() == "Rev 6 / 6 (#4094)"
            scroll_metrics = page.evaluate(
                """() => {
                    const container = document.querySelector('.svg-dag-container');
                    return {
                        pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                        containerOverflow: container.scrollWidth > container.clientWidth,
                    };
                }"""
            )
            assert not scroll_metrics["pageOverflow"], f"Page overflowed horizontally at 6 DAG nodes: {scroll_metrics}"
            assert scroll_metrics["containerOverflow"], (
                f"Expected .svg-dag-container to scroll horizontally when >5 nodes exist: {scroll_metrics}"
            )

            # 6. Triggering exit 1 error announces assertively via role="alert" without moving focus
            page.locator("#command-palette-input").fill("ord unknown-cmd")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            wait_for_live_text(page, "#ord-live-alert", 'Unknown command: "ord unknown-cmd"')

            # Verify zero horizontal overflow remains after live announcements
            overflow_after = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow_after, "Home.html has horizontal overflow after live announcements"

            verify_dag_zoom_resize_and_keyboard_scroll(browser, port, screenshots_dir)
            verify_other_prototypes_live_regions(browser, port)

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: all Playwright 1280x800 Home workbench assertions succeeded.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Home workbench in Playwright at 1280x800.")
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write 1280x800 verification PNG screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
