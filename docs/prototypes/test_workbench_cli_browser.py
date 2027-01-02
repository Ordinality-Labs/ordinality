#!/usr/bin/env python3
"""Browser regression tests for prototype workbench CLI commands."""

from __future__ import annotations

import unittest

from docs.prototypes.browser_test_harness import (
    assert_no_horizontal_overflow,
    serve_prototypes,
)


class TestWorkbenchCliBrowser(unittest.TestCase):
    def test_workbench_runtime_rejects_log_actor_and_emits_hunk_git_sparse_and_proof_args(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

                # 1. Working Copy proof verify verb button carries active bundle + trust anchors
                proof_btn = page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
                self.assertEqual(
                    proof_btn.get_attribute("data-ord-cmd"),
                    "ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_8f2a9c41.ocp",
                )
                page.locator("#repo-selector").select_option("my-team/core-sdk@main")
                self.assertEqual(
                    proof_btn.get_attribute("data-ord-cmd"),
                    "ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_2203c9e1.ocp",
                )
                page.locator("#repo-selector").select_option("my-team/app-repo@main")

                # 2. Sparse controls emit public `ord git sparse` commands
                page.locator("#sparse-edit-toggle").click()
                page.locator("#sparse-list-btn").click()
                page.locator("#toggle-cli-btn").click()
                cli_entries = page.locator("#cli-log-entries").text_content() or ""
                self.assertIn("ord git sparse list", cli_entries)

                # 3. CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
                page.locator("#cli-command-input").fill("ord log --actor agent")
                page.locator("#cli-run-btn").click()
                actor_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn("error: unknown flag `--actor`", actor_out)
                self.assertIn("--author", actor_out)

                page.locator("#cli-command-input").fill("ord log --node 4091")
                page.locator("#cli-run-btn").click()
                node_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertIn("error: unknown flag `--node`", node_out)

                page.locator("#cli-command-input").fill("ord log --author agent")
                page.locator("#cli-run-btn").click()
                author_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                self.assertNotIn("error: unknown flag", author_out)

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
                self.assertTrue(
                    any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds),
                    cmds,
                )
                self.assertTrue(
                    any(
                        "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c
                        for c in cmds
                    ),
                    cmds,
                )

                browser.close()

    def test_cli_drawer_replay_quick_chips_badges_and_autocomplete(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page_errors: list[str] = []
                console_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )

                page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="networkidle")

                # 1. Open CLI drawer and check view-aware quick chips for Conflict Resolver
                page.locator("#toggle-cli-btn").click()
                chips_text = page.locator("#cli-quick-chips").text_content() or ""
                self.assertIn("ord resolve --show", chips_text)
                self.assertIn("ord resolve --take ours --hunk 1 src/auth/token.rs", chips_text)
                resolve_chip = page.locator(
                    '#cli-quick-chips button[data-quick-cmd="ord resolve --take ours --hunk 1 src/auth/token.rs"]'
                )
                self.assertEqual(resolve_chip.count(), 1)

                # 2. Resolve Hunk 1 from the view, verify owning view badge & Replay exit 0
                page.locator("#close-cli-btn").click()
                page.locator('#hunk-actions button[data-choice="ours"]').click()
                page.locator("#toggle-cli-btn").click()

                resolve_entry = page.locator(
                    "#cli-log-entries .cli-entry",
                    has_text="ord resolve --take ours --hunk 1 src/auth/token.rs",
                ).first
                self.assertEqual(resolve_entry.get_attribute("data-exit-code"), "0")
                resolve_entry.locator(".cli-replay-btn").click()
                top_entry = page.locator("#cli-log-entries .cli-entry").first
                self.assertEqual(top_entry.get_attribute("data-exit-code"), "0")
                self.assertIn("ord resolve --take ours --hunk 1 src/auth/token.rs", top_entry.text_content() or "")
                self.assertIn("Conflict Resolver", top_entry.locator(".cli-entry-view-badge").text_content() or "")
                self.assertNotIn("Unknown command", top_entry.text_content() or "")

                # 3. Run & Replay commands across Agent Guardrails, Key Trust & Blame, and Rehearsal Matrix
                cross_view_commands = [
                    ("ord agent show", "Agent Guardrails"),
                    ("ord key trust", "Key Trust & Blame"),
                    ("ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1", "Rehearsal Matrix"),
                ]
                for cmd, expected_badge in cross_view_commands:
                    page.locator("#cli-command-input").fill(cmd)
                    page.locator("#cli-run-btn").click()
                    latest = page.locator("#cli-log-entries .cli-entry").first
                    self.assertEqual(latest.get_attribute("data-exit-code"), "0", cmd)
                    self.assertIn(expected_badge, latest.locator(".cli-entry-view-badge").text_content() or "", cmd)
                    self.assertNotIn("Unknown command", latest.text_content() or "", cmd)

                    # Click Replay button on the logged entry and verify exit 0 again
                    latest.locator(".cli-replay-btn").click()
                    replayed = page.locator("#cli-log-entries .cli-entry").first
                    self.assertEqual(replayed.get_attribute("data-exit-code"), "0", f"Replay {cmd}")
                    self.assertIn(expected_badge, replayed.locator(".cli-entry-view-badge").text_content() or "")
                    self.assertNotIn("Unknown command", replayed.text_content() or "")

                # 4. Autocomplete popover opens on typing `ord `, shows owning view labels, supports keyboard nav
                cmd_input = page.locator("#cli-command-input")
                cmd_input.click()
                cmd_input.fill("ord resolve")
                popover = page.locator("#cli-autocomplete-popover")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                self.assertGreater(popover.locator(".cli-autocomplete-item").count(), 0)
                self.assertIn("Conflict Resolver", popover.locator(".cli-ac-view").first.text_content() or "")

                # ArrowDown + Enter selects suggestion into input, second Enter executes it
                cmd_input.press("ArrowDown")
                cmd_input.press("Enter")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertTrue((cmd_input.input_value() or "").startswith("ord resolve"))

                # Escape closes open popover
                cmd_input.fill("ord ")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                cmd_input.press("Escape")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")

                self.assertEqual(page_errors, [])
                self.assertEqual(console_errors, [])
                browser.close()

    def test_cli_autocomplete_requires_arrow_selection_before_enter(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page_errors: list[str] = []
                console_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )

                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="networkidle")
                page.locator("#toggle-cli-btn").click()

                cmd_input = page.locator("#cli-command-input")
                popover = page.locator("#cli-autocomplete-popover")
                hint = popover.locator(".cli-autocomplete-hint")

                # 1. Typing valid commands with substring suggestions and pressing Enter runs exact typed command
                cases = [
                    ("ord status --json", "ord hosted status --json"),
                    ("ord log", "ord log --author agent"),
                    ("ord prev", "ord hosted preview --json"),
                ]
                for typed_cmd, hijacked_cmd in cases:
                    cmd_input.click()
                    cmd_input.fill(typed_cmd)
                    self.assertNotIn("is-hidden", popover.get_attribute("class") or "", typed_cmd)
                    self.assertGreater(popover.locator(".cli-autocomplete-item").count(), 0, typed_cmd)
                    self.assertEqual(popover.locator(".cli-autocomplete-item.is-active").count(), 0, typed_cmd)
                    self.assertIsNone(cmd_input.get_attribute("aria-activedescendant"), typed_cmd)
                    self.assertEqual(
                        (hint.text_content() or "").strip(),
                        "Tab to accept · Enter to run typed command",
                        typed_cmd,
                    )

                    cmd_input.press("Enter")
                    self.assertIn("is-hidden", popover.get_attribute("class") or "", typed_cmd)

                    latest_cmd = (
                        page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").first.text_content() or ""
                    ).strip()
                    self.assertEqual(latest_cmd.lstrip("$ ").strip(), typed_cmd, typed_cmd)
                    self.assertNotIn(hijacked_cmd, latest_cmd, typed_cmd)
                    active_tab = page.locator('button.nav-tab[aria-current="page"]').get_attribute("data-view")
                    self.assertEqual(active_tab, "working-copy", typed_cmd)

                # 2. Tab still completes the top suggestion when nothing is arrow-selected
                cmd_input.click()
                cmd_input.fill("ord status --json")
                first_suggestion = popover.locator(".cli-autocomplete-item").first.get_attribute("data-ac-cmd") or ""
                self.assertTrue(first_suggestion)
                cmd_input.press("Tab")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertEqual(cmd_input.input_value(), first_suggestion)

                # 3. ArrowDown activates index 0, updates hint and aria-activedescendant, and Enter runs it
                cmd_input.fill("ord log")
                self.assertEqual(popover.locator(".cli-autocomplete-item.is-active").count(), 0)
                cmd_input.press("ArrowDown")
                self.assertEqual(popover.locator(".cli-autocomplete-item.is-active").count(), 1)
                self.assertEqual(cmd_input.get_attribute("aria-activedescendant"), "cli-ac-opt-0")
                self.assertEqual(
                    (hint.text_content() or "").strip(),
                    "Enter to run selected suggestion · Esc to clear",
                )
                selected_cmd = popover.locator(".cli-autocomplete-item.is-active").get_attribute("data-ac-cmd") or ""
                cmd_input.press("Enter")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                latest_cmd = (
                    page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").first.text_content() or ""
                ).strip()
                self.assertEqual(latest_cmd.lstrip("$ ").strip(), selected_cmd)

                # 4. ArrowUp from unselected wraps to the last suggestion, Escape dismisses cleanly
                cmd_input.fill("ord ")
                item_count = popover.locator(".cli-autocomplete-item").count()
                self.assertGreater(item_count, 1)
                cmd_input.press("ArrowUp")
                self.assertEqual(cmd_input.get_attribute("aria-activedescendant"), f"cli-ac-opt-{item_count - 1}")
                self.assertEqual(
                    (hint.text_content() or "").strip(),
                    "Enter to run selected suggestion · Esc to clear",
                )
                cmd_input.press("Escape")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertIsNone(cmd_input.get_attribute("aria-activedescendant"))

                self.assertEqual(page_errors, [])
                self.assertEqual(console_errors, [])
                browser.close()

    def test_cli_drawer_hash_query_flag_and_close_cleanup(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 900})
                page_errors: list[str] = []
                console_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )

                # 1. Initial load with #working-copy?cli=1 opens #cli-drawer
                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy?cli=1", wait_until="load")
                self.assertTrue(page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')"))
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "true")

                # 2. Closing #cli-drawer clears cli=1 via replaceState without adding history entries
                history_before = page.evaluate("() => window.history.length")
                page.locator("#close-cli-btn").click()
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "false")
                self.assertEqual(page.evaluate("() => window.history.length"), history_before)
                self.assertNotIn("cli=", page.evaluate("() => window.location.hash"))

                # 3. Reloading after close does not reopen #cli-drawer
                page.reload(wait_until="load")
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "false")

                # 4. Initial load with #action-log?repo=my-team/app-repo@main&cli=1 preserves repo and opens drawer
                page.goto(
                    f"http://127.0.0.1:{port}/index.html#action-log?repo=my-team/app-repo@main&cli=1",
                    wait_until="load",
                )
                self.assertTrue(page.locator("#view-action-log").evaluate("el => el.classList.contains('is-active')"))
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "true")

                history_before_al = page.evaluate("() => window.history.length")
                page.locator("#close-cli-btn").click()
                self.assertEqual(page.evaluate("() => window.history.length"), history_before_al)
                al_hash = page.evaluate("() => window.location.hash")
                self.assertTrue(al_hash.startswith("#action-log?"), al_hash)
                self.assertIn("repo=my-team", al_hash)
                self.assertNotIn("cli=", al_hash)

                # 5. Hashchange with cli=true opens #cli-drawer
                page.evaluate("() => { window.location.hash = '#working-copy?cli=true'; }")
                self.assertTrue(page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')"))
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "true")

                # 6. Standalone TryIt.html rewrites CLI drawer link to index.html#working-copy?cli=1
                page.goto(f"http://127.0.0.1:{port}/TryIt.html", wait_until="load")
                cli_link = page.locator("a", has_text="Open full CLI drawer in Workbench")
                self.assertEqual(cli_link.get_attribute("href"), "index.html#working-copy?cli=1")

                self.assertEqual(page_errors, [])
                self.assertEqual(console_errors, [])
                browser.close()

    def test_cli_autocomplete_popover_not_clipped_on_mobile_after_clear(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                for width, height in ((640, 800), (375, 812)):
                    page = browser.new_page(viewport={"width": width, "height": height})
                    page_errors: list[str] = []
                    console_errors: list[str] = []
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on(
                        "console",
                        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                    )

                    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="networkidle")
                    page.locator("#toggle-cli-btn").click()
                    page.locator("#cli-clear-btn").click()

                    cmd_input = page.locator("#cli-command-input")
                    cmd_input.click()
                    cmd_input.fill("ord ")

                    popover = page.locator("#cli-autocomplete-popover")
                    self.assertNotIn("is-hidden", popover.get_attribute("class") or "", f"{width}x{height}")
                    first_item = popover.locator(".cli-autocomplete-item").first
                    self.assertGreater(popover.locator(".cli-autocomplete-item").count(), 0, f"{width}x{height}")

                    metrics = page.evaluate(
                        """() => {
                            const drawer = document.getElementById('cli-drawer');
                            const popoverEl = document.getElementById('cli-autocomplete-popover');
                            const firstOpt = popoverEl.querySelector('.cli-autocomplete-item');
                            const drawerStyle = window.getComputedStyle(drawer);
                            const popoverRect = popoverEl.getBoundingClientRect();
                            const firstRect = firstOpt.getBoundingClientRect();
                            const cx = firstRect.left + firstRect.width / 2;
                            const cy = firstRect.top + firstRect.height / 2;
                            const hitEl = document.elementFromPoint(cx, cy);
                            return {
                                drawerOverflowY: drawerStyle.overflowY,
                                popoverTop: popoverRect.top,
                                firstTop: firstRect.top,
                                firstHeight: firstRect.height,
                                hitMatchesFirst: Boolean(hitEl && firstOpt.contains(hitEl)),
                            };
                        }"""
                    )
                    self.assertEqual(metrics["drawerOverflowY"], "visible", f"{width}x{height}: {metrics}")
                    self.assertGreaterEqual(metrics["popoverTop"], 0, f"{width}x{height}: {metrics}")
                    self.assertGreaterEqual(
                        metrics["firstTop"],
                        metrics["popoverTop"] - 0.5,
                        f"{width}x{height}: {metrics}",
                    )
                    self.assertGreater(metrics["firstHeight"], 0, f"{width}x{height}: {metrics}")
                    self.assertTrue(metrics["hitMatchesFirst"], f"{width}x{height}: {metrics}")
                    assert_no_horizontal_overflow(page, f"cli-autocomplete-{width}x{height}")

                    expected_cmd = first_item.get_attribute("data-ac-cmd") or ""
                    self.assertTrue(expected_cmd, f"{width}x{height}")
                    first_item.click()
                    self.assertIn("is-hidden", popover.get_attribute("class") or "", f"{width}x{height}")
                    latest_entry = page.locator("#cli-log-entries .cli-entry").first
                    self.assertEqual(latest_entry.get_attribute("data-exit-code"), "0", f"{width}x{height}")
                    self.assertIn(expected_cmd, latest_entry.text_content() or "", f"{width}x{height}")

                    self.assertEqual(page_errors, [], f"{width}x{height}")
                    self.assertEqual(console_errors, [], f"{width}x{height}")
                    page.close()
                browser.close()

    def test_command_palette_shortcuts_autocomplete_and_escape_stack(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page_errors: list[str] = []
                console_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )

                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

                # 1. Combobox ARIA attributes and visible ⌘K shortcut hint
                palette_input = page.locator("#command-palette-input")
                popover = page.locator("#command-palette-autocomplete-popover")
                hint = page.locator("#command-palette-form .command-palette-shortcut")
                self.assertEqual(palette_input.get_attribute("role"), "combobox")
                self.assertEqual(palette_input.get_attribute("aria-autocomplete"), "list")
                self.assertEqual(palette_input.get_attribute("aria-expanded"), "false")
                self.assertEqual(
                    palette_input.get_attribute("aria-controls"),
                    "command-palette-autocomplete-popover",
                )
                self.assertTrue(hint.is_visible())
                self.assertEqual((hint.text_content() or "").strip(), "⌘K")

                # 2. Ctrl+K and Meta+K focus & select #command-palette-input from any view
                for view, key_combo in (("working-copy", "Control+k"), ("action-log", "Meta+k"), ("git-bridge", "Control+k")):
                    page.goto(f"http://127.0.0.1:{port}/index.html#{view}", wait_until="load")
                    page.locator("body").click(position={"x": 10, "y": 200})
                    page.keyboard.press(key_combo)
                    sel_info = page.evaluate(
                        """() => {
                            const el = document.getElementById('command-palette-input');
                            return {
                                activeId: document.activeElement ? document.activeElement.id : '',
                                valLen: el.value.length,
                                selStart: el.selectionStart,
                                selEnd: el.selectionEnd,
                            };
                        }"""
                    )
                    self.assertEqual(sel_info["activeId"], "command-palette-input", f"{view} {key_combo}")
                    self.assertEqual(sel_info["selStart"], 0, f"{view} {key_combo}")
                    self.assertEqual(sel_info["selEnd"], sel_info["valLen"], f"{view} {key_combo}")

                # 3. '/' focuses palette outside editable fields, but is ignored inside inputs/selects/contenteditable
                page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
                page.locator("body").click(position={"x": 10, "y": 200})
                page.keyboard.press("/")
                self.assertEqual(page.evaluate("() => document.activeElement?.id"), "command-palette-input")

                page.locator("#repo-selector").focus()
                page.keyboard.press("/")
                self.assertEqual(page.evaluate("() => document.activeElement?.id"), "repo-selector")

                page.evaluate(
                    """() => {
                        const ed = document.createElement('div');
                        ed.id = 'test-editable-guard';
                        ed.setAttribute('contenteditable', 'true');
                        ed.tabIndex = 0;
                        document.body.appendChild(ed);
                        ed.focus();
                    }"""
                )
                page.keyboard.press("/")
                self.assertEqual(page.evaluate("() => document.activeElement?.id"), "test-editable-guard")
                page.evaluate("() => document.getElementById('test-editable-guard')?.remove()")

                # 4. Typing 'ord ', '$ ord ', and 'status' opens bottom-anchored popover; Arrow/Tab/Enter/click work
                page.keyboard.press("Control+k")
                page.keyboard.type("ord ")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                self.assertEqual(palette_input.get_attribute("aria-expanded"), "true")
                self.assertGreater(popover.locator(".cli-autocomplete-item").count(), 0)
                self.assertLessEqual(popover.locator(".cli-autocomplete-item").count(), 5)

                # Verify popover is anchored below #command-palette-input with no horizontal overflow
                geom = page.evaluate(
                    """() => {
                        const ir = document.getElementById('command-palette-input').getBoundingClientRect();
                        const pr = document.getElementById('command-palette-autocomplete-popover').getBoundingClientRect();
                        return { inputBottom: ir.bottom, popoverTop: pr.top, popoverRight: pr.right, vw: window.innerWidth };
                    }"""
                )
                self.assertGreaterEqual(geom["popoverTop"], geom["inputBottom"] - 1)
                self.assertLessEqual(geom["popoverRight"], geom["vw"])
                assert_no_horizontal_overflow(page, "command-palette-autocomplete-1280")

                # Leading '$ ' prefix still yields suggestions
                palette_input.fill("$ ord ")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                self.assertGreater(popover.locator(".cli-autocomplete-item").count(), 0)

                # ArrowDown / ArrowUp / Tab completion
                page.keyboard.press("ArrowDown")
                first_id = popover.locator(".cli-autocomplete-item").nth(0).get_attribute("id")
                self.assertEqual(palette_input.get_attribute("aria-activedescendant"), first_id)
                page.keyboard.press("ArrowDown")
                second_cmd = popover.locator(".cli-autocomplete-item").nth(1).get_attribute("data-ac-cmd")
                page.keyboard.press("Tab")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertEqual(palette_input.input_value(), second_cmd)

                # Typing 'status' + ArrowDown + Enter runs through OrdShellCommandDispatcher and closes popover
                palette_input.fill("status")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                page.keyboard.press("ArrowDown")
                page.keyboard.press("Enter")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertEqual(palette_input.get_attribute("aria-expanded"), "false")
                self.assertIn('"command": "status"', page.locator("#command-output-pre").text_content() or "")

                # Click suggestion runs command and closes popover
                palette_input.fill("ord diff")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                popover.locator(".cli-autocomplete-item").first.click()
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertIn("ord diff", palette_input.input_value())

                # 5. OrdAriaState Escape stack: closes header popover before underlying #cli-drawer
                page.locator("#toggle-cli-btn").click()
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                page.keyboard.press("Control+k")
                page.keyboard.type("ord ")
                self.assertNotIn("is-hidden", popover.get_attribute("class") or "")
                self.assertIn(
                    "command-palette-autocomplete",
                    page.evaluate("() => window.OrdAriaState.getOverlayStack()"),
                )
                page.keyboard.press("Escape")
                self.assertIn("is-hidden", popover.get_attribute("class") or "")
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.evaluate("() => document.activeElement?.id"), "command-palette-input")
                page.keyboard.press("Escape")
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))

                self.assertEqual(page_errors, [])
                self.assertEqual(console_errors, [])
                browser.close()

    def test_cli_drawer_query_string_deep_links(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright is not installed in this environment")

        with serve_prototypes() as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page_errors: list[str] = []
                console_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )

                # 1. index.html?cli=1#working-copy opens #cli-drawer on initial load
                page.goto(f"http://127.0.0.1:{port}/index.html?cli=1#working-copy", wait_until="load")
                self.assertTrue(page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')"))
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertEqual(page.locator("#toggle-cli-btn").get_attribute("aria-expanded"), "true")

                # Closing clears cli=1 from search so reload keeps drawer closed
                page.locator("#close-cli-btn").click()
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))
                self.assertNotIn("cli=", page.evaluate("() => window.location.search"))
                page.reload(wait_until="load")
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))

                # 2. index.html?cli=1 (no hash) opens #cli-drawer on initial load
                page.goto(f"http://127.0.0.1:{port}/index.html?cli=1", wait_until="load")
                self.assertTrue(page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')"))
                self.assertTrue(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))

                # 3. Hash query parameter overrides window.location.search
                page.goto(f"http://127.0.0.1:{port}/index.html?cli=1#working-copy?cli=0", wait_until="load")
                self.assertFalse(page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')"))

                self.assertEqual(page_errors, [])
                self.assertEqual(console_errors, [])
                browser.close()


if __name__ == "__main__":
    unittest.main()
