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


class TestRepoWorkspaceStateCache(unittest.TestCase):
    def test_repo_and_workspace_state_caching(self) -> None:
        run_repo_workspace_cache_e2e()

    def test_rail_header_no_ws_pill_overflow(self) -> None:
        run_rail_header_overflow_regression()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_repo_workspace_cache_e2e(screenshots_dir=args.screenshots_dir)
    run_rail_header_overflow_regression()
    print("PASS: Per-repository and workspace state caching verified across all 11 views.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
