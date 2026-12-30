#!/usr/bin/env python3
"""Playwright E2E test for unified desktop shell header controls across all 10 views."""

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

MORE_VIEW_LABELS = [
    ("rehearsal-matrix", "More Views: Rehearsal Matrix"),
    ("agent-guardrails", "More Views: Agent Guardrails"),
    ("op-diff-evolog", "More Views: Op Diff & Evolog"),
    ("key-trust-blame", "More Views: Key Trust & Blame"),
    ("hosted-policy-gates", "More Views: Hosted Policy"),
]

PRIMARY_VIEWS = [
    "working-copy",
    "conflict-resolver",
    "action-log",
    "offline-proofs",
    "git-bridge",
]

ALL_VIEWS = PRIMARY_VIEWS + [v for v, _ in MORE_VIEW_LABELS]


def _header_row_heights(page) -> list[int]:
    return page.evaluate(
        """() => {
            const r1 = document.querySelector('.header-row-1').getBoundingClientRect().height;
            const r2 = document.querySelector('.header-row-2').getBoundingClientRect().height;
            return [Math.round(r1), Math.round(r2)];
        }"""
    )


def _wait_live_status(page, substring: str = "") -> str:
    page.wait_for_function(
        """(sub) => {
            const el = document.getElementById('ord-live-status');
            const text = el ? (el.textContent || '').trim() : '';
            return sub ? text.includes(sub) : text.length > 0;
        }""",
        arg=substring,
        timeout=3000,
    )
    return (page.locator("#ord-live-status").text_content() or "").strip()


def _navigate_to_view(page, view_name: str) -> None:
    if view_name in PRIMARY_VIEWS:
        page.locator(f'.primary-nav > .nav-tab[data-view="{view_name}"]').click()
    else:
        details = page.locator("#more-views-menu")
        if not details.evaluate("el => el.open"):
            page.locator(".more-views-summary").click()
        page.locator(f'#more-views-menu .nav-tab[data-view="{view_name}"]').click()
    assert page.locator(f"#view-{view_name}").is_visible(), f"Expected #view-{view_name} visible"


def run_verification(screenshots_dir: Path | None) -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            assert page.locator("#view-action-log").is_visible()
            baseline_heights = _header_row_heights(page)
            assert_no_horizontal_overflow(page, "initial-action-log", max_overflow_px=1)

            # 1. Secondary view menu label & aria-current across all 5 secondary views
            more_menu = page.locator("#more-views-menu")
            summary = page.locator(".more-views-summary")
            assert (summary.text_content() or "").strip() == "More Views"
            for view_name, expected_label in MORE_VIEW_LABELS:
                _navigate_to_view(page, view_name)
                assert (summary.text_content() or "").strip() == expected_label, (
                    f"Expected {expected_label!r}, got {summary.text_content()!r}"
                )
                assert more_menu.evaluate("el => el.classList.contains('has-active')")
                active_btn = page.locator(f'#more-views-menu .nav-tab[data-view="{view_name}"]')
                assert active_btn.get_attribute("aria-current") == "page"
                _wait_live_status(page)
                assert _header_row_heights(page) == baseline_heights

            _navigate_to_view(page, "action-log")
            assert (summary.text_content() or "").strip() == "More Views"
            assert not more_menu.evaluate("el => el.classList.contains('has-active')")

            # 2. Switch repo to my-team/core-sdk@main and verify all 10 views + zero #4090 leakage
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            current_hash = page.evaluate("() => decodeURIComponent(window.location.hash)")
            assert "repo=my-team/core-sdk@main" in current_hash, f"Unexpected hash: {current_hash}"
            assert "rev=2203" in current_hash, f"Expected rev=2203 in hash: {current_hash}"
            assert "4090" not in current_hash, f"Leaked #4090 in hash: {current_hash}"
            _wait_live_status(page, "core-sdk")

            expected_tokens = {
                "working-copy": ["2203", "ML-DSA-87 Policy"],
                "action-log": ["2203", "sdk-bot", "crates/sdk/src/signer.rs"],
                "conflict-resolver": ["crates/sdk/src/signer.rs"],
                "git-bridge": ["2203", "crates/sdk/src/signer.rs"],
                "offline-proofs": ["2203"],
                "rehearsal-matrix": ["2203", "signer-mldsa", "2204", "pr-42-verify", "2205", "pr-48-digest", "12 / 64 MiB"],
                "agent-guardrails": ["sdk-bot"],
                "op-diff-evolog": ["2203"],
                "key-trust-blame": ["crates/sdk/src/signer.rs"],
                "hosted-policy-gates": ["2203ccddeeff"],
            }
            for view_name in ALL_VIEWS:
                _navigate_to_view(page, view_name)
                assert_no_horizontal_overflow(page, f"core-sdk-{view_name}", max_overflow_px=1)
                section_text = page.locator(f"#view-{view_name}").text_content() or ""
                assert "4090" not in section_text, f"Leaked #4090 in core-sdk {view_name}"
                for token in expected_tokens[view_name]:
                    assert token in section_text, f"Expected {token!r} in core-sdk {view_name}"

            # 3. Header command palette outside Working Copy opens CLI drawer with repo-scoped output
            _navigate_to_view(page, "rehearsal-matrix")
            if page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"):
                page.locator("#close-cli-btn").click()
            assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")

            page.locator("#command-palette-input").fill("ord log")
            page.locator("#command-run-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
            cli_log_text = page.locator("#cli-log-entries").text_content() or ""
            for expected in ("ord log", "my-team/core-sdk", "#2203", "signer-mldsa", "#2204", "pr-42-verify", "#2205", "pr-48-digest"):
                assert expected in cli_log_text, f"Missing {expected!r} in CLI log: {cli_log_text}"
            assert_no_horizontal_overflow(page, "core-sdk-rehearsal-cli-open", max_overflow_px=1)

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "shell-rehearsal-core-sdk-cli.png"),
                    full_page=False,
                )

            page.locator("#command-palette-input").fill("ord status --json")
            page.locator("#command-run-btn").click()
            cli_log_text = page.locator("#cli-log-entries").text_content() or ""
            assert "ord status --json" in cli_log_text
            assert "my-team/core-sdk @ main" in cli_log_text
            assert "#2203" in cli_log_text

            # 4. Switch repo to my-team/app-repo@feat/auth-v2 on Action Log + actor filter via header CLI
            _navigate_to_view(page, "action-log")
            if page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"):
                page.locator("#close-cli-btn").click()
            page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
            action_log_text = page.locator("#view-action-log").text_content() or ""
            assert "5103" in action_log_text and "4090" not in action_log_text

            if screenshots_dir is not None:
                page.screenshot(
                    path=str(screenshots_dir / "shell-action-log-auth-v2.png"),
                    full_page=False,
                )

            page.locator("#command-palette-input").fill("ord log --author agent")
            page.locator("#command-run-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
            assert page.locator('#view-action-log .filter-pill[data-filter="agent"]').evaluate(
                "el => el.classList.contains('is-active')"
            )

            # 5. Working Copy header command updates #command-output-pre AND mirrors into #cli-log-entries
            _navigate_to_view(page, "working-copy")
            if page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"):
                page.locator("#close-cli-btn").click()
            entries_before = page.locator("#cli-log-entries .cli-entry").count()
            page.locator("#command-palette-input").fill("ord proof verify .ord/proofs/pcc_5103f0a1.ocp --trust-anchors .ord/signers")
            page.locator("#command-run-btn").click()
            assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
            assert "Proof OK" in (page.locator("#command-output-pre").text_content() or "")
            assert page.locator("#cli-log-entries .cli-entry").count() == entries_before + 1
            assert "ord proof verify" in (page.locator("#cli-log-entries").text_content() or "")

            # 6. Shared command router parity on non-Working-Copy views (#action-log)
            page.locator("#repo-selector").select_option("my-team/app-repo@main")
            _navigate_to_view(page, "action-log")
            if page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"):
                page.locator("#close-cli-btn").click()

            # Invalid undo target from #command-palette-form on Action Log exits 1 and leaves #4091 untouched
            page.locator("#command-palette-input").fill("ord undo --run nonexistent")
            page.locator("#command-run-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
            latest = page.locator("#cli-log-entries .cli-entry").first
            assert latest.evaluate("el => el.classList.contains('is-error')")
            assert "exit 1" in (latest.locator(".cli-entry-status").text_content() or "")
            assert "nonexistent" in (latest.locator(".cli-entry-out").text_content() or "")
            assert "(Reverted)" not in (page.locator("#card-4091-badge").text_content() or "")

            # Empty submission from #command-palette-form on Action Log exits 1 with usage hint (never runs ord status)
            page.locator("#command-palette-input").fill("")
            page.locator("#command-run-btn").click()
            empty_latest = page.locator("#cli-log-entries .cli-entry").first
            assert empty_latest.evaluate("el => el.classList.contains('is-error')")
            assert "Usage: ord <" in (empty_latest.locator(".cli-entry-out").text_content() or "")
            assert "colocated" not in (empty_latest.locator(".cli-entry-out").text_content() or "")

            # Working Copy verbs ord diff and ord save from Action Log palette execute real Working Copy handlers
            page.locator("#command-palette-input").fill("ord diff")
            page.locator("#command-run-btn").click()
            diff_latest = page.locator("#cli-log-entries .cli-entry").first
            assert not diff_latest.evaluate("el => el.classList.contains('is-error')")
            assert "diff --ord" in (diff_latest.locator(".cli-entry-out").text_content() or "")

            page.locator("#command-palette-input").fill("ord save")
            page.locator("#command-run-btn").click()
            save_latest = page.locator("#cli-log-entries .cli-entry").first
            assert not save_latest.evaluate("el => el.classList.contains('is-error')")
            assert "Saved local snapshot" in (save_latest.locator(".cli-entry-out").text_content() or "")

            # help exits 0; ord foo exits 1 with error badge
            page.locator("#command-palette-input").fill("help")
            page.locator("#command-run-btn").click()
            help_latest = page.locator("#cli-log-entries .cli-entry").first
            assert not help_latest.evaluate("el => el.classList.contains('is-error')")
            assert "Supported ord commands:" in (help_latest.locator(".cli-entry-out").text_content() or "")

            page.locator("#command-palette-input").fill("ord foo")
            page.locator("#command-run-btn").click()
            foo_latest = page.locator("#cli-log-entries .cli-entry").first
            assert foo_latest.evaluate("el => el.classList.contains('is-error')")
            assert 'Unknown command: "ord foo"' in (foo_latest.locator(".cli-entry-out").text_content() or "")

            browser.close()

    assert not console_errors, f"Unexpected console errors: {console_errors}"
    assert not page_errors, f"Unexpected page errors: {page_errors}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify unified shell controls across all 10 views.")
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("Unified shell controls E2E passed.")


if __name__ == "__main__":
    main()
