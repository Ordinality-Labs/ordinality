#!/usr/bin/env python3
"""Playwright verification for workbench clipboard writes and error feedback (granted vs denied)."""

from __future__ import annotations

from playwright.sync_api import Page, sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes


def _install_clipboard_mock(page: Page, *, allow: bool) -> None:
    """Stub navigator.clipboard.writeText to record writes or reject with NotAllowedError."""
    page.add_init_script(
        f"""
        (() => {{
            window.__ordClipboardWrites = [];
            const mockClipboard = {{
                writeText: (text) => {{
                    if ({'true' if allow else 'false'}) {{
                        window.__ordClipboardWrites.push(String(text));
                        return Promise.resolve();
                    }}
                    return Promise.reject(new DOMException('Clipboard permission denied', 'NotAllowedError'));
                }},
            }};
            Object.defineProperty(navigator, 'clipboard', {{
                configurable: true,
                value: mockClipboard,
            }});
        }})();
        """
    )


def _install_missing_clipboard(page: Page) -> None:
    """Simulate a browser context where navigator.clipboard is unavailable."""
    page.add_init_script(
        """
        (() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: undefined,
            });
        })();
        """
    )


def _last_clipboard_write(page: Page) -> str:
    writes = page.evaluate("() => window.__ordClipboardWrites || []")
    assert writes, "Expected at least one navigator.clipboard.writeText call"
    return str(writes[-1])


def _verify_granted_clipboard_flows(page: Page, port: int) -> None:
    # 1. Rehearsal Matrix: Copy ord Command (strips leading '$ ') and Copy JSON
    page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
    page.wait_for_selector("#view-rehearsal-matrix.is-active")

    page.click("#rehearsal-copy-cmd-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-copy-cmd-btn')?.textContent || '').trim() === 'Copied'"
    )
    copied_cmd = _last_clipboard_write(page)
    assert copied_cmd.startswith("ord rehearse pairs --base "), (
        f"Expected raw command without '$ ' prefix, got: {copied_cmd!r}"
    )
    assert not copied_cmd.startswith("$"), f"Command should strip leading '$ ': {copied_cmd!r}"
    assert "Copied command:" in (page.locator("#rehearsal-feedback").text_content() or "")
    assert page.locator("#rehearsal-copy-cmd-btn").get_attribute("data-copy-orig-label") == "Copy ord Command"

    # Rapid double-click must preserve original label in data-copy-orig-label
    page.click("#rehearsal-copy-cmd-btn")
    assert page.locator("#rehearsal-copy-cmd-btn").get_attribute("data-copy-orig-label") == "Copy ord Command"

    page.click("#rehearsal-copy-json-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-feedback')?.textContent || '').includes('Copied formatted rehearsal JSON payload.')"
    )
    copied_json = _last_clipboard_write(page)
    assert '"command": "rehearse pairs"' in copied_json or '"rehearse pairs"' in copied_json
    assert (page.locator("#rehearsal-copy-json-btn").text_content() or "").strip() == "Copied"

    # 2. Action Log: Copy diff, Export patch, and CLI drawer entry Copy
    page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
    page.wait_for_selector("#view-action-log.is-active")

    page.click("#al-diff-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-copy-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert page.locator("#al-diff-copy-btn").get_attribute("data-copy-orig-label") == "Copy diff"
    assert len(_last_clipboard_write(page)) > 0

    page.click("#al-diff-export-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-export-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert page.locator("#al-diff-export-btn").get_attribute("data-copy-orig-label") == "Export patch"
    exported_patch = _last_clipboard_write(page)
    assert exported_patch.startswith("--- a/") and "+++ b/" in exported_patch

    # Open the CLI drawer and copy a logged command
    page.click("#toggle-cli-btn")
    cli_copy_btn = page.locator("#cli-log-entries .cli-copy-btn").first
    cli_copy_btn.click()
    page.wait_for_function(
        "() => (document.querySelector('#cli-log-entries .cli-copy-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert cli_copy_btn.get_attribute("data-copy-orig-label") == "Copy"
    assert _last_clipboard_write(page).startswith("ord ")

    # 3. PR Workbench: Copy CLI output
    page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
    page.wait_for_selector("#view-pr-workbench.is-active")
    page.click("#pr-cli-output-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('pr-cli-output-status')?.textContent || '').trim() === 'Copied output'"
    )
    assert "1786" in _last_clipboard_write(page)

    # 4. Conflict Resolver: Copy PCC Bundle ID
    page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
    page.wait_for_selector("#view-conflict-resolver.is-active")
    page.click("#resolver-copy-bundle-btn")
    page.wait_for_function(
        "() => (document.getElementById('resolver-copy-bundle-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert _last_clipboard_write(page) == "pcc_8f2a9c41"
    status_el = page.locator("#resolver-proof-verify-status")
    assert "Copied PCC Bundle ID: pcc_8f2a9c41" in (status_el.text_content() or "")
    assert not status_el.evaluate("el => el.classList.contains('is-warn')")
    saved_verdict = page.evaluate(
        "() => window.OrdAppBridge.getState().resolverProofStatus['pcc_8f2a9c41']?.verdict || null"
    )
    assert saved_verdict == "accepted", f"Expected accepted verdict on success, got {saved_verdict!r}"

    # 5. Key Trust & Blame: Copy Manifest
    page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
    page.wait_for_selector("#view-key-trust-blame.is-active")
    page.click("#key-manifest-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('key-manifest-status')?.textContent || '').includes('Copied')"
    )
    assert len(_last_clipboard_write(page)) > 0


def _verify_denied_clipboard_flows(page: Page, port: int, *, label: str) -> None:
    # 1. Rehearsal Matrix: Copy ord Command & Copy JSON must NOT report Copied
    page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
    page.wait_for_selector("#view-rehearsal-matrix.is-active")

    page.click("#rehearsal-copy-cmd-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-copy-cmd-btn')?.textContent || '').trim() === 'Copy failed'"
    )
    cmd_fb = page.locator("#rehearsal-feedback").text_content() or ""
    assert "Copied" not in cmd_fb, f"[{label}] False Copied in rehearsal cmd feedback: {cmd_fb!r}"
    assert "Clipboard unavailable" in cmd_fb

    page.click("#rehearsal-copy-json-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-copy-json-btn')?.textContent || '').trim() === 'Copy failed'"
    )
    json_fb = page.locator("#rehearsal-feedback").text_content() or ""
    assert "Copied" not in json_fb, f"[{label}] False Copied in rehearsal JSON feedback: {json_fb!r}"
    assert "Clipboard unavailable" in json_fb

    # 2. Action Log: Copy diff, Export patch, and CLI drawer Copy must report Copy failed
    page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
    page.wait_for_selector("#view-action-log.is-active")

    page.click("#al-diff-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-copy-btn')?.textContent || '').trim() === 'Copy failed'"
    )
    page.click("#al-diff-export-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-export-btn')?.textContent || '').trim() === 'Copy failed'"
    )
    page.click("#toggle-cli-btn")
    page.locator("#cli-log-entries .cli-copy-btn").first.click()
    page.wait_for_function(
        "() => (document.querySelector('#cli-log-entries .cli-copy-btn')?.textContent || '').trim() === 'Copy failed'"
    )

    # 3. PR Workbench: selects #pr-cli-output-pre and shows error status (not Copied output)
    page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
    page.wait_for_selector("#view-pr-workbench.is-active")
    page.click("#pr-cli-output-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('pr-cli-output-status')?.textContent || '').includes('Clipboard unavailable')"
    )
    pr_status = page.locator("#pr-cli-output-status").text_content() or ""
    assert "Copied" not in pr_status, f"[{label}] False Copied in PR status: {pr_status!r}"
    selected_text = page.evaluate("() => (window.getSelection() ? window.getSelection().toString() : '')")
    assert "1786" in selected_text, f"[{label}] Expected #pr-cli-output-pre text to be selected, got: {selected_text!r}"

    # 4. Conflict Resolver: sets Copy failed + .is-warn and does NOT save verdict: 'accepted'
    page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
    page.wait_for_selector("#view-conflict-resolver.is-active")
    page.click("#resolver-copy-bundle-btn")
    page.wait_for_function(
        "() => (document.getElementById('resolver-copy-bundle-btn')?.textContent || '').trim() === 'Copy failed'"
    )
    status_el = page.locator("#resolver-proof-verify-status")
    status_text = status_el.text_content() or ""
    assert "Copied" not in status_text, f"[{label}] False Copied in resolver status: {status_text!r}"
    assert status_el.evaluate("el => el.classList.contains('is-warn')"), (
        f"[{label}] Expected .is-warn on #resolver-proof-verify-status on copy failure"
    )
    saved_verdict = page.evaluate(
        "() => window.OrdAppBridge.getState().resolverProofStatus['pcc_8f2a9c41']?.verdict || null"
    )
    assert saved_verdict != "accepted", (
        f"[{label}] Expected verdict not to be saved as 'accepted' on copy failure, got {saved_verdict!r}"
    )

    # 5. Key Trust & Blame: Copy Manifest reports Copy failed
    page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
    page.wait_for_selector("#view-key-trust-blame.is-active")
    page.click("#key-manifest-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('key-manifest-status')?.textContent || '').trim() === 'Copy failed'"
    )


def run_suite() -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])

            # Scenario A: Clipboard write succeeds
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            _install_clipboard_mock(page, allow=True)
            _verify_granted_clipboard_flows(page, port)
            page.close()

            # Scenario B: navigator.clipboard.writeText rejects (permission denied)
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            _install_clipboard_mock(page, allow=False)
            _verify_denied_clipboard_flows(page, port, label="denied")
            page.close()

            # Scenario C: navigator.clipboard API absent
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            _install_missing_clipboard(page)
            _verify_denied_clipboard_flows(page, port, label="missing-api")
            page.close()

            browser.close()

    assert not console_errors, f"Console errors during clipboard suite: {console_errors}"
    assert not page_errors, f"Page errors during clipboard suite: {page_errors}"


if __name__ == "__main__":
    run_suite()
    print("PASS: Workbench clipboard granted, denied, and missing-API flows verified.")
