"""Playwright keyboard focus and Escape tests for workbench CLI controls."""

from __future__ import annotations

from pathlib import Path


def _get_workbench_cli_active_info(page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const el = document.activeElement;
            if (!el) return { tag: null };
            const style = window.getComputedStyle(el);
            const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
            const hasBoxShadow = Boolean(style.boxShadow && style.boxShadow !== 'none');
            return {
                tag: el.tagName,
                id: el.id || null,
                disabled: Boolean(el.disabled),
                isBody: el === document.body || el === document.documentElement,
                dataBranchSwitch: el.getAttribute('data-branch-switch'),
                dataBranchSet: el.getAttribute('data-branch-set'),
                dataBranchDel: el.getAttribute('data-branch-del'),
                dataTagShow: el.getAttribute('data-tag-show'),
                dataTagVerify: el.getAttribute('data-tag-verify'),
                dataTagDel: el.getAttribute('data-tag-del'),
                dataProofId: el.getAttribute('data-proof-id'),
                ariaExpanded: el.getAttribute('aria-expanded'),
                hasIndicator: hasOutline || hasBoxShadow,
            };
        }"""
    )


def _activate_with_keyboard(page, locator, key: str = "Enter") -> dict[str, object]:
    page.keyboard.press("Tab")
    locator.focus()
    page.keyboard.press(key)
    return _get_workbench_cli_active_info(page)


def verify_workbench_cli_controls(browser, port: int, screenshots_dir: Path | None) -> None:
    """Verify focus preservation and Escape dismissal across workbench CLI controls."""
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    # Flow 22: Working Copy Branches & Tags drawer (Switch, Set, branch Del, tag Del)
    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    toggle_drawer = page.locator("#wc-branches-toggle")
    _activate_with_keyboard(page, toggle_drawer, "Enter")
    assert page.locator("#wc-branches-body").is_visible(), "Expected #wc-branches-body to expand"

    # 22a: Branch Switch disables itself and moves focus to enabled sibling Set in same row
    switch_btn = page.locator('#wc-branch-list button[data-branch-switch="feat/active-stack"]')
    assert switch_btn.count() == 1 and not switch_btn.is_disabled()
    info = _activate_with_keyboard(page, switch_btn, "Enter")
    assert not info["isBody"], f"Branch Switch dropped focus to BODY: {info}"
    assert not info["disabled"], f"Branch Switch focused a disabled element: {info}"
    assert info["dataBranchSet"] == "feat/active-stack", (
        f"Expected Branch Switch to move focus to sibling [data-branch-set='feat/active-stack'], got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Branch Switch: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#wc-branches-tags-section").scroll_into_view_if_needed()
        page.screenshot(path=str(screenshots_dir / "focus-workbench-branch-switch.png"), full_page=False)

    # 22b: Branch Set preserves focus on the matching [data-branch-set] button
    set_btn = page.locator('#wc-branch-list button[data-branch-set="feat/active-stack"]')
    info = _activate_with_keyboard(page, set_btn, "Enter")
    assert not info["isBody"], f"Branch Set dropped focus to BODY: {info}"
    assert info["dataBranchSet"] == "feat/active-stack", (
        f"Expected Branch Set to preserve focus on [data-branch-set='feat/active-stack'], got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Branch Set: {info}"

    # 22c: Branch Del moves focus to an enabled control in a remaining row
    del_branch_btn = page.locator('#wc-branch-list button[data-branch-del="main"]')
    assert del_branch_btn.count() == 1 and not del_branch_btn.is_disabled()
    info = _activate_with_keyboard(page, del_branch_btn, "Enter")
    assert not info["isBody"], f"Branch Del dropped focus to BODY: {info}"
    assert not info["disabled"], f"Branch Del focused a disabled element: {info}"
    assert info["dataBranchSet"] == "feat/active-stack", (
        f"Expected Branch Del to move focus to remaining row button, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Branch Del: {info}"

    # 22d: Tag Del moves focus to adjacent remaining tag row, then to #wc-tag-name-input when empty
    page.locator("#wc-tag-name-input").fill("v0.2.0-rc1")
    page.locator("#wc-tag-set-form button[type='submit']").click()
    assert page.locator("#wc-tag-list li.wc-ref-row").count() == 2

    del_first_tag = page.locator('#wc-tag-list button[data-tag-del="v0.1.0-rc1"]')
    info = _activate_with_keyboard(page, del_first_tag, "Enter")
    assert not info["isBody"], f"Tag Del (with remaining row) dropped focus to BODY: {info}"
    assert info["dataTagShow"] == "v0.2.0-rc1", (
        f"Expected Tag Del to move focus to remaining tag row v0.2.0-rc1, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after Tag Del (remaining row): {info}"

    del_last_tag = page.locator('#wc-tag-list button[data-tag-del="v0.2.0-rc1"]')
    info = _activate_with_keyboard(page, del_last_tag, "Enter")
    assert not info["isBody"], f"Tag Del (last tag) dropped focus to BODY: {info}"
    assert info["id"] == "wc-tag-name-input", (
        f"Expected deleting last tag to move focus to #wc-tag-name-input, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #wc-tag-name-input: {info}"

    # Flow 23: #wc-history-actions-panel Escape dismissal and [data-wc-hist] activation
    hist_toggle = page.locator("#wc-history-actions-toggle")
    hist_panel = page.locator("#wc-history-actions-panel")
    _activate_with_keyboard(page, hist_toggle, "Enter")
    assert hist_panel.is_visible(), "Expected #wc-history-actions-panel to open"
    assert hist_toggle.get_attribute("aria-expanded") == "true"

    # Tab into panel and press Escape -> closes panel, aria-expanded="false", returns focus to toggle
    page.keyboard.press("Tab")
    assert page.evaluate(
        "() => document.getElementById('wc-history-actions-panel').contains(document.activeElement)"
    ), "Expected Tab to move focus into #wc-history-actions-panel"
    page.keyboard.press("Escape")
    assert not hist_panel.is_visible(), "Expected Escape to close #wc-history-actions-panel"
    assert hist_toggle.get_attribute("aria-expanded") == "false"
    info = _get_workbench_cli_active_info(page)
    assert not info["isBody"], f"History popover Escape dropped focus to BODY: {info}"
    assert info["id"] == "wc-history-actions-toggle", (
        f"Expected Escape on history popover to focus #wc-history-actions-toggle, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #wc-history-actions-toggle after Escape: {info}"

    # Open again and activate a [data-wc-hist] button with Enter -> closes panel & focuses toggle
    _activate_with_keyboard(page, hist_toggle, "Enter")
    assert hist_panel.is_visible(), "Expected #wc-history-actions-panel to reopen"
    hist_btn = page.locator('#wc-history-actions-panel button[data-wc-hist="verify"]')
    info = _activate_with_keyboard(page, hist_btn, "Enter")
    assert not hist_panel.is_visible(), "Expected [data-wc-hist] activation to close #wc-history-actions-panel"
    assert hist_toggle.get_attribute("aria-expanded") == "false"
    assert not info["isBody"], f"[data-wc-hist] activation dropped focus to BODY: {info}"
    assert info["id"] == "wc-history-actions-toggle", (
        f"Expected [data-wc-hist] activation to return focus to #wc-history-actions-toggle, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #wc-history-actions-toggle after action: {info}"

    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "focus-workbench-history-popover.png"), full_page=False)

    # Flow 24: #proof-create-form Escape dismissal and Enter submission
    page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
    proof_toggle = page.locator("#proof-create-toggle-btn")
    proof_form = page.locator("#proof-create-form")
    _activate_with_keyboard(page, proof_toggle, "Enter")
    assert proof_form.is_visible(), "Expected #proof-create-form to open"
    assert proof_toggle.get_attribute("aria-expanded") == "true"
    assert _get_workbench_cli_active_info(page)["id"] == "proof-create-msg-input"

    # Escape closes form, sets aria-expanded="false", and returns focus to #proof-create-toggle-btn
    page.keyboard.press("Escape")
    assert not proof_form.is_visible(), "Expected Escape to close #proof-create-form"
    assert proof_toggle.get_attribute("aria-expanded") == "false"
    info = _get_workbench_cli_active_info(page)
    assert not info["isBody"], f"#proof-create-form Escape dropped focus to BODY: {info}"
    assert info["id"] == "proof-create-toggle-btn", (
        f"Expected Escape on #proof-create-form to focus #proof-create-toggle-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #proof-create-toggle-btn after Escape: {info}"

    # Open again and submit with Enter -> hides form and focuses newly created [data-proof-id] button
    _activate_with_keyboard(page, proof_toggle, "Enter")
    assert proof_form.is_visible(), "Expected #proof-create-form to reopen"
    page.locator("#proof-create-msg-input").fill("keyboard verified checkpoint")
    page.keyboard.press("Enter")
    assert not proof_form.is_visible(), "Expected submitting #proof-create-form to hide the form"
    assert proof_toggle.get_attribute("aria-expanded") == "false"
    info = _get_workbench_cli_active_info(page)
    assert not info["isBody"], f"#proof-create-form submit dropped focus to BODY: {info}"
    assert (info["dataProofId"] and str(info["dataProofId"]).startswith("pcc_local_")) or (
        info["id"] == "proof-create-toggle-btn"
    ), f"Expected submit to focus new [data-proof-id] button or #proof-create-toggle-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator after #proof-create-form submit: {info}"

    if screenshots_dir is not None:
        page.screenshot(path=str(screenshots_dir / "focus-workbench-proof-create.png"), full_page=False)

    assert not console_errors, f"Workbench CLI focus console errors: {console_errors}"
    assert not page_errors, f"Workbench CLI focus page errors: {page_errors}"
    page.close()
