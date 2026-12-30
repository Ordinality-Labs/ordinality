#!/usr/bin/env python3
"""Playwright E2E tests for per-repository and workspace state caching across all 11 views."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
import unittest

from playwright.sync_api import sync_playwright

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
    assert metrics["scrollHeight"] <= metrics["clientHeight"] + 1, f"{label}: vertical overflow {metrics}"


def _assert_view_context_bar_layout(page, view_name: str) -> None:
    metrics = page.evaluate(
        """(viewName) => {
            const panel = document.getElementById('view-' + viewName);
            const panelRect = panel.getBoundingClientRect();
            const bar = panel.querySelector(':scope > .view-context-bar[data-purpose="view-context-bar"]');
            const chip = panel.querySelector('.view-ws-context');
            if (viewName === 'working-copy') {
                return { isWorkingCopy: true, hasBar: Boolean(bar), hasChip: Boolean(chip) };
            }
            const barRect = bar ? bar.getBoundingClientRect() : null;
            const chipRect = chip ? chip.getBoundingClientRect() : null;
            const cardHeaderOverflows = [];
            for (const header of panel.querySelectorAll('.card-header')) {
                const container = header.closest('aside, .card') || header;
                const containerRect = container.getBoundingClientRect();
                if (containerRect.width <= 0 || containerRect.height <= 0) continue;
                for (const child of header.children) {
                    const style = window.getComputedStyle(child);
                    if (style.display === 'none' || style.visibility === 'hidden') continue;
                    const cr = child.getBoundingClientRect();
                    if (cr.width <= 0 || cr.height <= 0) continue;
                    if (cr.right > containerRect.right + 1 || cr.left < containerRect.left - 1) {
                        cardHeaderOverflows.push({
                            text: (child.textContent || '').trim(),
                            childRight: Math.ceil(cr.right),
                            containerRight: Math.ceil(containerRect.right),
                        });
                    }
                }
            }
            let proofCreate = null;
            if (viewName === 'offline-proofs') {
                const btn = document.getElementById('proof-create-toggle-btn');
                const aside = btn ? btn.closest('aside.card') : null;
                if (btn && aside) {
                    const br = btn.getBoundingClientRect();
                    const ar = aside.getBoundingClientRect();
                    proofCreate = {
                        visible: br.width > 0 && br.height > 0,
                        withinAside: br.left >= ar.left - 1 && br.right <= ar.right + 1 && br.bottom <= ar.bottom + 1,
                        btnRight: Math.ceil(br.right),
                        asideRight: Math.ceil(ar.right),
                    };
                }
            }
            return {
                isWorkingCopy: false,
                hasBar: Boolean(bar),
                barVisible: Boolean(barRect && barRect.width > 0 && barRect.height > 0),
                barWithinPanel: Boolean(
                    barRect && barRect.left >= panelRect.left - 1 && barRect.right <= panelRect.right + 1
                ),
                hasChip: Boolean(chip),
                chipInBar: Boolean(chip && bar && chip.closest('.view-context-bar') === bar),
                chipInSrOnly: Boolean(chip && chip.closest('.sr-only')),
                chipInCardHeader: Boolean(chip && chip.closest('.card-header')),
                chipVisible: Boolean(chipRect && chipRect.width > 0 && chipRect.height > 0),
                chipWithinBar: Boolean(
                    chipRect && barRect && chipRect.left >= barRect.left - 1 && chipRect.right <= barRect.right + 1
                ),
                cardHeaderOverflows,
                proofCreate,
            };
        }""",
        view_name,
    )
    if metrics["isWorkingCopy"]:
        assert not metrics["hasBar"], f"working-copy should not mount .view-context-bar: {metrics}"
        assert not metrics["hasChip"], f"working-copy should not mount .view-ws-context: {metrics}"
        return
    assert metrics["hasBar"] and metrics["barVisible"], f"{view_name}: missing or hidden .view-context-bar: {metrics}"
    assert metrics["barWithinPanel"], f"{view_name}: .view-context-bar overflows panel: {metrics}"
    assert metrics["hasChip"] and metrics["chipVisible"], f"{view_name}: missing or hidden .view-ws-context: {metrics}"
    assert metrics["chipInBar"], f"{view_name}: .view-ws-context not inside .view-context-bar: {metrics}"
    assert not metrics["chipInSrOnly"], f"{view_name}: .view-ws-context injected into .sr-only: {metrics}"
    assert not metrics["chipInCardHeader"], f"{view_name}: .view-ws-context still inside .card-header: {metrics}"
    assert metrics["chipWithinBar"], f"{view_name}: .view-ws-context overflows .view-context-bar: {metrics}"
    assert not metrics["cardHeaderOverflows"], f"{view_name}: .card-header child overflow: {metrics}"
    if view_name == "offline-proofs":
        assert metrics["proofCreate"] is not None, "offline-proofs: #proof-create-toggle-btn missing"
        assert metrics["proofCreate"]["visible"], f"offline-proofs: #proof-create-toggle-btn hidden: {metrics}"
        assert metrics["proofCreate"]["withinAside"], (
            f"offline-proofs: #proof-create-toggle-btn clipped by aside: {metrics}"
        )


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
                _assert_view_context_bar_layout(page, view_name)
                panel = page.locator(f"#view-{view_name}")
                assert panel.get_attribute("data-active-workspace") == "review-wt", (
                    f"{view_name}: expected data-active-workspace=review-wt"
                )
                assert panel.get_attribute("data-active-rev") == "4090", (
                    f"{view_name}: expected data-active-rev=4090"
                )
                panel_text = panel.text_content() or ""
                assert "4090" in panel_text, f"{view_name}: expected #4090 rendered in view text"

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

            # 6. Global Reset Fixtures in #settings-popover clears ALL repositories
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()
            assert page.locator("#repo-dirty-badge").is_hidden()
            assert page.locator("#workspace-dirty-badge").is_hidden()
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#repo-dirty-badge").is_hidden()

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"


class TestRepoWorkspaceStateCache(unittest.TestCase):
    def test_repo_and_workspace_state_caching(self) -> None:
        run_repo_workspace_cache_e2e()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_repo_workspace_cache_e2e(screenshots_dir=args.screenshots_dir)
    print("PASS: Per-repository and workspace state caching verified across all 11 views.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
