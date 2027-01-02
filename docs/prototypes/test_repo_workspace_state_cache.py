#!/usr/bin/env python3
"""Playwright E2E tests for per-repository and workspace state caching across all 11 views."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import subprocess
import threading
import unittest

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.test_workbench_lazy_boot_and_recovery import (
        BUILD_MJS,
        REPO_ROOT,
        WORKER_MJS,
        serve_built_worker,
    )
except ModuleNotFoundError:
    from test_workbench_lazy_boot_and_recovery import (
        BUILD_MJS,
        REPO_ROOT,
        WORKER_MJS,
        serve_built_worker,
    )

ROOT = Path(__file__).resolve().parent

ALL_11_VIEWS = (
    "working-copy",
    "conflict-resolver",
    "action-log",
    "offline-proofs",
    "git-bridge",
    "pr-workbench",
    "rehearsal-matrix",
    "agent-guardrails",
    "op-diff-evolog",
    "key-trust-blame",
    "hosted-policy-gates",
)

PRIMARY_VIEWS = {
    "working-copy",
    "conflict-resolver",
    "action-log",
    "offline-proofs",
    "git-bridge",
    "pr-workbench",
}

FEEDBACK_BANNER_IDS = (
    "resolver-save-feedback",
    "proof-verify-feedback",
    "rehearsal-feedback",
    "agent-action-feedback",
    "opdiff-feedback",
    "key-trust-feedback",
    "hosted-sync-feedback",
    "hosted-policy-feedback",
    "proof-run-status",
)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _navigate_to_view(page, view_name: str) -> None:
    if view_name in PRIMARY_VIEWS:
        page.locator(f'.primary-nav > .nav-tab[data-view="{view_name}"]').click()
    else:
        details = page.locator("#more-views-menu")
        if not details.evaluate("el => el.open"):
            page.locator(".more-views-summary").click()
        page.locator(f'#more-views-menu .nav-tab[data-view="{view_name}"]').click()
    page.wait_for_selector(f"#view-{view_name}.is-active")


def _assert_viewport_budget(page, label: str) -> None:
    metrics = page.evaluate(
        """() => ({
            scrollWidth: document.documentElement.scrollWidth,
            clientWidth: document.documentElement.clientWidth,
            scrollHeight: document.documentElement.scrollHeight,
            clientHeight: document.documentElement.clientHeight,
        })"""
    )
    assert metrics["scrollWidth"] <= metrics["clientWidth"] + 1, f"{label}: horizontal overflow {metrics}"
    assert metrics["scrollHeight"] >= metrics["clientHeight"], f"{label}: shell shorter than viewport {metrics}"


def _read_all_banners(page) -> dict[str, str]:
    return page.evaluate(
        """(ids) => {
            const out = {};
            for (const id of ids) {
                const el = document.getElementById(id);
                out[id] = el ? (el.textContent || '').trim() : '';
            }
            return out;
        }""",
        list(FEEDBACK_BANNER_IDS),
    )


def run_repo_workspace_cache_e2e(screenshots_dir: Path | None = None) -> None:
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

            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")
            _assert_viewport_budget(page, "initial-working-copy")

            # Initial pristine state: dirty badges hidden, synced tag reflects default (#4091)
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws default (#4091)"
            assert page.locator(".view-ws-context").count() == 0

            # 1. Switch workspace from default (#4091) -> review-wt (#4090) and verify ALL 11 views update
            page.locator("#workspace-selector").click()
            page.locator('.workspace-switch-btn[data-workspace-name="review-wt"]').click()
            page.locator("#workspace-close-btn").click()

            assert page.locator("#workspace-selector-label").text_content().strip() == "ws: review-wt"
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws review-wt (#4090)"
            assert "#4090" in (page.locator("#wc-head-label").text_content() or "")

            for view_name in ALL_11_VIEWS:
                _navigate_to_view(page, view_name)
                _assert_viewport_budget(page, f"review-wt-{view_name}")
                assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws review-wt (#4090)", (
                    f"{view_name}: expected #synced-workspace-tag to show review-wt (#4090)"
                )
                assert page.locator(".view-ws-context").count() == 0, (
                    f"{view_name}: expected zero .view-ws-context nodes in DOM"
                )
                panel = page.locator(f"#view-{view_name}")
                assert panel.get_attribute("data-active-workspace") == "review-wt", (
                    f"{view_name}: expected data-active-workspace=review-wt"
                )
                assert panel.get_attribute("data-active-rev") == "4090", (
                    f"{view_name}: expected data-active-rev=4090"
                )

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                _navigate_to_view(page, "action-log")
                page.screenshot(path=str(screenshots_dir / "workspace-review-wt-action-log.png"), full_page=False)

            # Mutate inside review-wt, switch back to default, then return to review-wt -> edit preserved
            _navigate_to_view(page, "working-copy")
            page.locator(".btn-hunk-revert").first.click()
            assert page.locator("#workspace-dirty-badge").is_visible()
            assert "#4090" in (page.locator("#workspace-dirty-badge").text_content() or "")

            page.locator("#workspace-selector").click()
            page.locator('.workspace-switch-btn[data-workspace-name="default"]').click()
            page.locator("#workspace-close-btn").click()
            assert page.locator("#workspace-selector-label").text_content().strip() == "ws: default"
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws default (#4091)"
            assert page.locator("#workspace-dirty-badge").is_hidden()

            page.locator("#workspace-selector").click()
            page.locator('.workspace-switch-btn[data-workspace-name="review-wt"]').click()
            page.locator("#workspace-close-btn").click()
            assert page.locator("#workspace-dirty-badge").is_visible()
            assert "Restore" in (page.locator(".btn-hunk-revert").first.text_content() or "")

            # Reset repo to start clean for Scenario 2 (multi-view repo round-trip)
            page.locator("#reset-repo-fixtures-btn").click()
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            assert page.locator("#workspace-selector-label").text_content().strip() == "ws: default"
            reset_repo_hash = page.evaluate("() => window.location.hash")
            assert "repo=my-team%2Fapp-repo%40main" in reset_repo_hash, f"Unexpected hash after repo reset: {reset_repo_hash}"
            assert "rev=4091" in reset_repo_hash, f"Expected default rev=4091 after repo reset: {reset_repo_hash}"

            # 2. Mutate working-copy, pr-workbench, key-trust-blame, hosted-policy-gates on app-repo@main
            _navigate_to_view(page, "working-copy")
            page.locator(".btn-hunk-revert").first.click()
            assert "Restore" in (page.locator(".btn-hunk-revert").first.text_content() or "")

            _navigate_to_view(page, "pr-workbench")
            page.locator("#pr-approve-btn").click()
            page.locator("#pr-run-cmd-btn").click()
            assert "approved" in (page.locator("#pr-cli-output-pre").text_content() or "").lower()

            _navigate_to_view(page, "key-trust-blame")
            page.locator("#key-trust-list [data-toggle-key-trust]").first.click()
            kt_feedback_before = (page.locator("#key-trust-feedback").text_content() or "").strip()
            assert kt_feedback_before, "Expected #key-trust-feedback to be populated after key trust toggle"

            _navigate_to_view(page, "hosted-policy-gates")
            page.locator("#hosted-state-dryrun-btn").click()
            hp_feedback_before = (page.locator("#hosted-policy-feedback").text_content() or "").strip()
            assert hp_feedback_before, "Expected #hosted-policy-feedback to be populated after dry-run"

            # Verify dirty-state badges on #repo-selector and #workspace-selector
            assert page.locator("#repo-dirty-badge").is_visible()
            assert "edit" in (page.locator("#repo-dirty-badge").text_content() or "")
            assert page.locator("#workspace-dirty-badge").is_visible()
            assert "#4091" in (page.locator("#workspace-dirty-badge").text_content() or "")
            assert "edited" in (page.locator("#workspace-dirty-badge").text_content() or "")

            if screenshots_dir is not None:
                _navigate_to_view(page, "working-copy")
                _assert_viewport_budget(page, "dirty-working-copy")
                page.screenshot(path=str(screenshots_dir / "dirty-working-copy-badges.png"), full_page=False)

            # 3. Switch to my-team/core-sdk@main -> zero stale banner leakage, clean badges
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws default (#2203)"
            core_banners = _read_all_banners(page)
            assert all(v == "" for v in core_banners.values()), f"Stale banners leaked into core-sdk: {core_banners}"

            # Make an edit in core-sdk so we can verify Reset Repo Fixtures only wipes the active repo
            _navigate_to_view(page, "working-copy")
            page.locator(".btn-hunk-revert").first.click()
            assert page.locator("#repo-dirty-badge").is_visible()

            # 4. Switch back to my-team/app-repo@main -> ALL 4 mutations & banners preserved
            page.locator("#repo-selector").select_option("my-team/app-repo@main")
            assert page.locator("#repo-dirty-badge").is_visible()
            assert page.locator("#workspace-dirty-badge").is_visible()

            _navigate_to_view(page, "working-copy")
            assert "Restore" in (page.locator(".btn-hunk-revert").first.text_content() or "")

            _navigate_to_view(page, "pr-workbench")
            assert "approved" in (page.locator('.pr-list-item[data-pr-number="1786"]').text_content() or "").lower()

            _navigate_to_view(page, "key-trust-blame")
            assert (page.locator("#key-trust-feedback").text_content() or "").strip() == kt_feedback_before

            _navigate_to_view(page, "hosted-policy-gates")
            assert (page.locator("#hosted-policy-feedback").text_content() or "").strip() == hp_feedback_before

            # 5. Click "Reset Repo Fixtures" -> clears ONLY app-repo@main, keeps core-sdk@main edits intact
            page.locator("#reset-repo-fixtures-btn").click()
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            reset_banners = _read_all_banners(page)
            assert all(v == "" for v in reset_banners.values()), f"Banners not cleared on repo reset: {reset_banners}"

            _navigate_to_view(page, "working-copy")
            assert "Revert" in (page.locator(".btn-hunk-revert").first.text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "after-reset-repo-fixtures.png"), full_page=False)

            # Switch to core-sdk@main -> edit still preserved!
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#repo-dirty-badge").is_visible()
            assert "Restore" in (page.locator(".btn-hunk-revert").first.text_content() or "")

            # 6. Global Reset Fixtures in #settings-popover clears ALL repositories and syncs URL hash
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            reset_all_hash = page.evaluate("() => window.location.hash")
            assert "repo=my-team%2Fapp-repo%40main" in reset_all_hash, (
                f"Expected reset hash to target default repo, got: {reset_all_hash}"
            )
            assert "rev=4091" in reset_all_hash, f"Expected default rev=4091 in reset hash, got: {reset_all_hash}"
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#repo-dirty-badge").is_hidden()

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"


NON_WORKING_COPY_VIEWS = tuple(v for v in ALL_11_VIEWS if v != "working-copy")

SR_ONLY_H1_EXPECTED = {
    "conflict-resolver": "3-Way Conflict Resolver",
    "action-log": "Action Log & Operation Timeline",
    "pr-workbench": "Pull Requests Workbench",
}


def run_rail_header_overflow_regression() -> None:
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

            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")

            assert page.locator(".view-ws-context").count() == 0, (
                "Initial load should not inject any .view-ws-context nodes"
            )
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws default (#4091)"

            for view_name in NON_WORKING_COPY_VIEWS:
                _navigate_to_view(page, view_name)
                assert page.locator(".view-ws-context").count() == 0, (
                    f"{view_name}: unexpected .view-ws-context node in DOM"
                )
                overflows = page.evaluate(
                    """(selector) => {
                        const panel = document.querySelector(selector);
                        if (!panel) return [{ error: 'panel not found' }];
                        const bad = [];
                        for (const hdr of panel.querySelectorAll('.card-header')) {
                            const rect = hdr.getBoundingClientRect();
                            if (rect.width === 0 && rect.height === 0) continue;
                            if (hdr.scrollWidth > hdr.clientWidth) {
                                bad.push({
                                    text: (hdr.textContent || '').trim().slice(0, 80),
                                    scrollWidth: hdr.scrollWidth,
                                    clientWidth: hdr.clientWidth,
                                });
                            }
                        }
                        return bad;
                    }""",
                    f"#view-{view_name}",
                )
                assert not overflows, f"{view_name}: .card-header horizontal overflow at 1280x800: {overflows}"

                if view_name in SR_ONLY_H1_EXPECTED:
                    sr_h1 = page.locator(f"#view-{view_name} > h1.sr-only")
                    assert sr_h1.locator(".view-ws-context").count() == 0, (
                        f"{view_name}: .view-ws-context injected into <h1 class='sr-only'>"
                    )
                    assert (sr_h1.text_content() or "").strip() == SR_ONLY_H1_EXPECTED[view_name], (
                        f"{view_name}: unexpected <h1 class='sr-only'> text: {(sr_h1.text_content() or '').strip()!r}"
                    )

            # Offline Proofs: + Create button fits completely within parent .card-header and .card and responds to clicks
            _navigate_to_view(page, "offline-proofs")
            create_btn = page.locator("#proof-create-toggle-btn")
            assert create_btn.is_visible(), "Offline Proofs + Create button must be visible at 1280x800"
            bounds = page.evaluate(
                """() => {
                    const btn = document.getElementById('proof-create-toggle-btn');
                    const header = btn ? btn.closest('.card-header') : null;
                    const card = btn ? btn.closest('.card') : null;
                    if (!btn || !header || !card) return null;
                    const pick = (r) => ({ left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height });
                    return {
                        btn: pick(btn.getBoundingClientRect()),
                        header: pick(header.getBoundingClientRect()),
                        card: pick(card.getBoundingClientRect()),
                    };
                }"""
            )
            assert bounds is not None, "Expected #proof-create-toggle-btn inside .card-header and .card"
            btn_box = bounds["btn"]
            for container_name in ("header", "card"):
                box = bounds[container_name]
                assert btn_box["width"] > 0 and btn_box["height"] > 0, f"+ Create button has empty bounds: {btn_box}"
                assert btn_box["left"] >= box["left"] - 0.5 and btn_box["right"] <= box["right"] + 0.5, (
                    f"+ Create button overflows {container_name} horizontally: btn={btn_box}, {container_name}={box}"
                )
                assert btn_box["top"] >= box["top"] - 0.5 and btn_box["bottom"] <= box["bottom"] + 0.5, (
                    f"+ Create button overflows {container_name} vertically: btn={btn_box}, {container_name}={box}"
                )

            create_btn.click()
            assert create_btn.get_attribute("aria-expanded") == "true"
            assert page.locator("#proof-create-form").is_visible()
            page.locator("#proof-create-cancel-btn").click()
            assert create_btn.get_attribute("aria-expanded") == "false"
            assert page.locator("#proof-create-form").is_hidden()

            # Switch workspace and confirm zero .view-ws-context nodes and clean sr-only h1 headings
            page.locator("#workspace-selector").click()
            page.locator('.workspace-switch-btn[data-workspace-name="review-wt"]').click()
            page.locator("#workspace-close-btn").click()
            assert page.locator("#synced-workspace-tag").text_content().strip() == "Synced: ws review-wt (#4090)"
            assert page.locator(".view-ws-context").count() == 0
            for view_name, expected_heading in SR_ONLY_H1_EXPECTED.items():
                sr_h1 = page.locator(f"#view-{view_name} > h1.sr-only")
                assert sr_h1.locator(".view-ws-context").count() == 0
                assert (sr_h1.text_content() or "").strip() == expected_heading

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"


def _ensure_fresh_workbench_bundle() -> None:
    watch_files = (
        ROOT / "app.js",
        ROOT / "shell-bus.js",
        ROOT / "home-workbench.js",
    )
    if not WORKER_MJS.exists() or any(
        f.stat().st_mtime > WORKER_MJS.stat().st_mtime for f in watch_files if f.exists()
    ):
        subprocess.run(["node", str(BUILD_MJS)], cwd=REPO_ROOT, check=True)


def run_route_reconciliation_regression(screenshots_dir: Path | None = None) -> None:
    """Verify cold-load ?rev= deep-links, browser Back across repo switches, and reset hash sync on /workbench/."""
    _ensure_fresh_workbench_bundle()
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_built_worker() as port:
        base_url = f"http://127.0.0.1:{port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])

            def new_tracked_page():
                pg = browser.new_page(viewport={"width": 1280, "height": 800})
                pg.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                pg.on("pageerror", lambda err: page_errors.append(str(err)))
                return pg

            # 1. Cold-load Action Log ?rev=4090 deep-link across lazy view-action-log chunk load
            page = new_tracked_page()
            page.goto(
                f"{base_url}/workbench/#action-log?repo=my-team/app-repo@main&rev=4090",
                wait_until="load",
            )
            page.wait_for_selector("#view-action-log.is-active")
            page.wait_for_selector('#action-cards .action-card.is-selected[data-id="4090"]')
            al_state = page.evaluate(
                """() => ({
                    hash: window.location.hash,
                    repoId: window.OrdAppBridge.getRepoId(),
                    activeRevId: window.OrdAppBridge.getState().activeRevId,
                    actionLogSelectedId: window.OrdAppBridge.getState().actionLogSelectedId,
                    wcRevId: window.OrdWorkingCopy.getState().revId,
                })"""
            )
            assert al_state["repoId"] == "my-team/app-repo@main", f"Unexpected Action Log repo: {al_state}"
            assert al_state["activeRevId"] == "4090", f"Expected activeRevId=4090: {al_state}"
            assert al_state["actionLogSelectedId"] == "4090", f"Expected actionLogSelectedId=4090: {al_state}"
            assert al_state["wcRevId"] == "4090", f"Expected Working Copy synced to 4090: {al_state}"
            assert "rev=4090" in al_state["hash"], f"Expected rev=4090 preserved in hash: {al_state}"
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "action-log-deeplink-4090.png"), full_page=False)
            page.close()

            # 2. Cold-load Working Copy ?rev=5102 deep-link in lazy feat/auth-v2 repo
            page = new_tracked_page()
            page.goto(
                f"{base_url}/workbench/#working-copy?repo=my-team/app-repo@feat/auth-v2&rev=5102",
                wait_until="load",
            )
            page.wait_for_selector("#view-working-copy.is-active")
            page.wait_for_function(
                """() => window.OrdAppBridge.getRepoId() === 'my-team/app-repo@feat/auth-v2'
                    && window.OrdWorkingCopy.getState().repoId === 'my-team/app-repo@feat/auth-v2'
                    && window.OrdWorkingCopy.getState().revId === '5102'"""
            )
            wc_state = page.evaluate(
                """() => ({
                    selector: document.getElementById('repo-selector').value,
                    repoId: window.OrdAppBridge.getRepoId(),
                    activeRevId: window.OrdAppBridge.getState().activeRevId,
                    wc: window.OrdWorkingCopy.getState(),
                    headLabel: (document.getElementById('wc-head-label').textContent || '').trim(),
                    selectedNodeId: (document.querySelector('.dag-node.is-selected') || {}).dataset
                        ? document.querySelector('.dag-node.is-selected').getAttribute('data-id')
                        : '',
                })"""
            )
            assert wc_state["selector"] == "my-team/app-repo@feat/auth-v2", f"Unexpected selector: {wc_state}"
            assert wc_state["repoId"] == "my-team/app-repo@feat/auth-v2", f"Unexpected repoId: {wc_state}"
            assert wc_state["activeRevId"] == "5102", f"Expected shell activeRevId=5102: {wc_state}"
            assert wc_state["wc"]["revId"] == "5102", f"Expected Working Copy revId=5102: {wc_state}"
            assert "#5102" in wc_state["headLabel"], f"Expected #5102 in #wc-head-label: {wc_state}"
            assert wc_state["selectedNodeId"] == "#5102", f"Expected #5102 DAG node selected: {wc_state}"
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "working-copy-deeplink-auth-v2-5102.png"), full_page=False)
            page.close()

            # 3. Browser Back across a repository switch when initial hash omits ?repo=
            page = new_tracked_page()
            page.goto(f"{base_url}/workbench/#working-copy", wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")
            assert page.title() == "Working Copy — Ordinality Workbench", (
                f"Expected Ordinality Workbench title on load, got: {page.title()!r}"
            )
            _navigate_to_view(page, "action-log")
            assert page.title() == "Action Log — Ordinality Workbench", (
                f"Expected Ordinality Workbench title after view switch, got: {page.title()!r}"
            )
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            page.wait_for_function(
                """() => window.OrdAppBridge.getRepoId() === 'my-team/core-sdk@main'
                    && window.OrdWorkingCopy.getState().repoId === 'my-team/core-sdk@main'"""
            )
            page.go_back()
            page.wait_for_selector("#view-working-copy.is-active")
            page.wait_for_function(
                """() => window.OrdAppBridge.getRepoId() === 'my-team/app-repo@main'
                    && window.OrdWorkingCopy.getState().repoId === 'my-team/app-repo@main'"""
            )
            back_state = page.evaluate(
                """() => ({
                    hash: window.location.hash,
                    selector: document.getElementById('repo-selector').value,
                    repoId: window.OrdAppBridge.getRepoId(),
                    wcRepoId: window.OrdWorkingCopy.getState().repoId,
                })"""
            )
            assert back_state["hash"] == "#working-copy", f"Expected #working-copy on Back: {back_state}"
            assert back_state["selector"] == "my-team/app-repo@main", f"Selector stuck after Back: {back_state}"
            assert back_state["repoId"] == "my-team/app-repo@main", f"Shell repo stuck after Back: {back_state}"
            assert back_state["wcRepoId"] == "my-team/app-repo@main", f"WC repo stuck after Back: {back_state}"

            # 4. Reset All Fixtures from my-team/core-sdk@main updates hash and persists across reload
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            page.wait_for_function(
                """() => window.OrdAppBridge.getRepoId() === 'my-team/core-sdk@main'
                    && window.OrdWorkingCopy.getState().repoId === 'my-team/core-sdk@main'"""
            )
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()
            page.wait_for_function(
                """() => window.OrdAppBridge.getRepoId() === 'my-team/app-repo@main'
                    && window.OrdWorkingCopy.getState().repoId === 'my-team/app-repo@main'"""
            )
            reset_hash = page.evaluate("() => window.location.hash")
            assert "repo=my-team%2Fapp-repo%40main" in reset_hash, f"Stale hash after reset: {reset_hash}"
            assert "rev=4091" in reset_hash, f"Expected default rev=4091 after reset: {reset_hash}"

            page.reload(wait_until="load")
            page.wait_for_selector("#view-working-copy.is-active")
            reload_state = page.evaluate(
                """() => ({
                    hash: window.location.hash,
                    selector: document.getElementById('repo-selector').value,
                    repoId: window.OrdAppBridge.getRepoId(),
                    wc: window.OrdWorkingCopy.getState(),
                })"""
            )
            assert reload_state["selector"] == "my-team/app-repo@main", f"Selector wrong after reload: {reload_state}"
            assert reload_state["repoId"] == "my-team/app-repo@main", f"Repo wrong after reload: {reload_state}"
            assert reload_state["wc"]["repoId"] == "my-team/app-repo@main", f"WC repo wrong after reload: {reload_state}"
            assert reload_state["wc"]["revId"] == "4091", f"WC rev wrong after reload: {reload_state}"
            page.close()

            # 5. Mobile 375x812: mobile context pill syncs on fixture reset and document.title uses Ordinality Workbench
            mobile = browser.new_page(viewport={"width": 375, "height": 812})
            mobile.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            mobile.on("pageerror", lambda err: page_errors.append(str(err)))
            mobile.goto(f"{base_url}/workbench/#working-copy", wait_until="load")
            mobile.wait_for_selector("#view-working-copy.is-active")
            assert mobile.title() == "Working Copy — Ordinality Workbench", (
                f"Expected mobile title 'Working Copy — Ordinality Workbench', got: {mobile.title()!r}"
            )
            assert (mobile.locator("#workbench-context-view").text_content() or "").strip() == "Working Copy"
            assert (mobile.locator("#workbench-context-repo").text_content() or "").strip() == "app-repo@main"
            assert mobile.locator("#workbench-context-repo").get_attribute("title") == "my-team/app-repo@main"

            def ensure_mobile_nav_open(open_state: bool) -> None:
                toggle = mobile.locator("#toggle-mobile-nav-btn")
                is_open = toggle.get_attribute("aria-expanded") == "true"
                if is_open != open_state:
                    toggle.click()

            ensure_mobile_nav_open(True)
            _navigate_to_view(mobile, "action-log")
            assert mobile.title() == "Action Log — Ordinality Workbench", (
                f"Expected mobile title 'Action Log — Ordinality Workbench', got: {mobile.title()!r}"
            )
            assert (mobile.locator("#workbench-context-view").text_content() or "").strip() == "Action Log"

            ensure_mobile_nav_open(True)
            mobile.locator("#repo-selector").select_option("my-team/core-sdk@main")
            mobile.wait_for_function("() => window.OrdAppBridge.getRepoId() === 'my-team/core-sdk@main'")
            ensure_mobile_nav_open(False)
            assert (mobile.locator("#workbench-context-repo").text_content() or "").strip() == "core-sdk@main"
            assert mobile.locator("#workbench-context-repo").get_attribute("title") == "my-team/core-sdk@main"
            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                mobile.screenshot(path=str(screenshots_dir / "mobile-pill-before-reset.png"), full_page=False)

            mobile.locator("#toggle-settings-btn").click()
            mobile.locator("#reset-fixtures-btn").click()
            mobile.wait_for_function("() => window.OrdAppBridge.getRepoId() === 'my-team/app-repo@main'")
            assert (mobile.locator("#workbench-context-repo").text_content() or "").strip() == "app-repo@main"
            assert mobile.locator("#workbench-context-repo").get_attribute("title") == "my-team/app-repo@main"
            assert (mobile.locator("#workbench-context-view").text_content() or "").strip() == "Action Log"
            assert mobile.title() == "Action Log — Ordinality Workbench"
            if screenshots_dir is not None:
                mobile.screenshot(path=str(screenshots_dir / "mobile-pill-after-reset.png"), full_page=False)
            mobile.close()
            browser.close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"


class TestRepoWorkspaceStateCache(unittest.TestCase):
    def test_repo_and_workspace_state_caching(self) -> None:
        run_repo_workspace_cache_e2e()

    def test_rail_header_no_ws_pill_overflow(self) -> None:
        run_rail_header_overflow_regression()

    def test_route_reconciliation_and_lazy_revision_sync(self) -> None:
        run_route_reconciliation_regression()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_repo_workspace_cache_e2e(screenshots_dir=args.screenshots_dir)
    run_rail_header_overflow_regression()
    run_route_reconciliation_regression(screenshots_dir=args.screenshots_dir)
    print("PASS: Per-repository, workspace caching, and route reconciliation verified across all 11 views.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
