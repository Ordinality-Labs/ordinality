#!/usr/bin/env python3
"""Playwright E2E test for the canonical Action Log workbench and interactive CLI drawer."""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess

from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_BUNDLE = REPO_ROOT / "site" / "dist" / "worker.mjs"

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
            assert page.locator("#view-action-log").is_visible(), "Expected #view-action-log to be visible"
            assert_no_horizontal_overflow(page, "action-log-initial", max_overflow_px=1)

            # 1. Canonical 3-column Action Log workbench: cards, file switcher, 3-tab inspector
            assert page.locator("#action-cards .action-card").count() == 3
            page.locator('#diff-file-switcher .diff-file-btn[data-file-path="src/auth/session.rs"]').click()
            assert page.locator("#diff-filename").text_content() == "src/auth/session.rs"

            page.locator("#tab-btn-proof").click()
            assert page.locator("#tab-proof").is_visible()
            page.locator("#reverify-proof-btn").click()
            assert page.locator("#proof-run-status").is_visible()

            page.locator("#tab-btn-warrant").click()
            assert page.locator("#tab-warrant").is_visible()
            page.locator("#tab-btn-diffs").click()
            assert page.locator("#tab-diffs").is_visible()

            # 2a. Invalid undo target in #cli-command-form rejects with exit 1 error badge and leaves #4091 untouched
            page.locator("#toggle-cli-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")

            page.locator("#cli-command-input").fill("ord undo --run nonexistent")
            page.locator("#cli-run-btn").click()
            latest_entry = page.locator("#cli-log-entries .cli-entry").first
            assert latest_entry.evaluate("el => el.classList.contains('is-error')")
            assert "exit 1" in (latest_entry.locator(".cli-entry-status").text_content() or "")
            assert "nonexistent" in (latest_entry.locator(".cli-entry-out").text_content() or "")
            assert "(Reverted)" not in (page.locator("#card-4091-badge").text_content() or "")

            # Empty submission in #cli-command-form returns consistent usage hint with exit 1 (never silent)
            entries_before_empty = page.locator("#cli-log-entries .cli-entry").count()
            page.locator("#cli-command-input").fill("")
            page.locator("#cli-run-btn").click()
            assert page.locator("#cli-log-entries .cli-entry").count() == entries_before_empty + 1
            empty_entry = page.locator("#cli-log-entries .cli-entry").first
            assert empty_entry.evaluate("el => el.classList.contains('is-error')")
            assert "exit 1" in (empty_entry.locator(".cli-entry-status").text_content() or "")
            assert "Usage: ord <" in (empty_entry.locator(".cli-entry-out").text_content() or "")
            assert "colocated" not in (empty_entry.locator(".cli-entry-out").text_content() or "")

            # Working Copy verbs (ord diff, ord save) execute real handlers from #cli-drawer
            page.locator("#cli-command-input").fill("ord diff")
            page.locator("#cli-run-btn").click()
            diff_entry = page.locator("#cli-log-entries .cli-entry").first
            assert not diff_entry.evaluate("el => el.classList.contains('is-error')")
            assert "exit 0" in (diff_entry.locator(".cli-entry-status").text_content() or "")
            diff_out = diff_entry.locator(".cli-entry-out").text_content() or ""
            assert "diff --ord" in diff_out and "Supported ord commands" not in diff_out

            page.locator("#cli-command-input").fill("ord save")
            page.locator("#cli-run-btn").click()
            save_entry = page.locator("#cli-log-entries .cli-entry").first
            assert not save_entry.evaluate("el => el.classList.contains('is-error')")
            assert "Saved local snapshot" in (save_entry.locator(".cli-entry-out").text_content() or "")

            # Explicit help exits 0; unknown command ord foo exits 1 with error badge
            page.locator("#cli-command-input").fill("ord help")
            page.locator("#cli-run-btn").click()
            help_entry = page.locator("#cli-log-entries .cli-entry").first
            assert not help_entry.evaluate("el => el.classList.contains('is-error')")
            assert "exit 0" in (help_entry.locator(".cli-entry-status").text_content() or "")
            assert "Supported ord commands:" in (help_entry.locator(".cli-entry-out").text_content() or "")

            page.locator("#cli-command-input").fill("ord foo")
            page.locator("#cli-run-btn").click()
            foo_entry = page.locator("#cli-log-entries .cli-entry").first
            assert foo_entry.evaluate("el => el.classList.contains('is-error')")
            assert "exit 1" in (foo_entry.locator(".cli-entry-status").text_content() or "")
            assert 'Unknown command: "ord foo"' in (foo_entry.locator(".cli-entry-out").text_content() or "")

            # 2. Inline dry-run undo preview, cancel, and confirm + CLI drawer logging

            page.locator("#preview-undo-btn").click()
            assert page.locator("#dry-run-panel").is_visible()
            assert_no_horizontal_overflow(page, "action-log-dry-run-cli", max_overflow_px=1)

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "action-log-diff-undo-cli.png"),
                    full_page=False,
                )

            page.locator("#cancel-undo-btn").click()
            assert not page.locator("#dry-run-panel").is_visible()

            page.locator("#preview-undo-btn").click()
            page.locator("#confirm-undo-btn").click()
            assert page.locator("#confirm-undo-btn").is_disabled()
            assert page.locator("#undo-feedback").is_visible()
            cli_text = page.locator("#cli-log-entries").text_content() or ""
            assert "ord undo --run 8f2a" in cli_text, f"Expected CLI drawer to log ord undo --run 8f2a: {cli_text}"

            # 3. Delegation tree + actor filter + empty state reset
            page.locator('#view-action-log .filter-pill[data-filter="human"]').click()
            page.locator('#delegation-tree .tree-node[data-node="agent:refactor-bot"]').click()
            assert page.locator("#empty-stream").is_visible()
            page.locator("#reset-filters-btn").click()
            assert not page.locator("#empty-stream").is_visible()
            assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 3

            # 4. Interactive CLI drawer: quick chips, command input, Replay, Copy, Filter, Clear
            page.locator('#cli-quick-chips .cli-chip-btn[data-quick-cmd="ord log --author agent"]').click()
            assert page.locator('#view-action-log .filter-pill[data-filter="agent"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected quick chip 'ord log --author agent' to sync Action Log actor filter"

            page.locator("#cli-command-input").fill("ord log --author all")
            page.locator("#cli-run-btn").click()
            assert page.locator('#view-action-log .filter-pill[data-filter="all"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected typed 'ord log --author all' to reset Action Log actor filter"

            page.locator("#cli-command-input").fill("ord status")
            page.locator("#cli-run-btn").click()

            # Replay and Copy buttons on CLI entries
            entries_before_replay = page.locator("#cli-log-entries .cli-entry").count()
            page.locator("#cli-log-entries .cli-replay-btn").first.click()
            assert page.locator("#cli-log-entries .cli-entry").count() == entries_before_replay + 1, (
                "Expected Replay button to re-execute the command and append a CLI entry"
            )
            page.locator("#cli-log-entries .cli-copy-btn").first.click()

            # Filter and Clear controls
            page.locator("#cli-filter-btn").click()
            assert not page.locator("#cli-filter-bar").evaluate("el => el.classList.contains('is-hidden')")
            page.locator("#cli-filter-input").fill("ord status")
            filtered_count = page.locator("#cli-log-entries .cli-entry").count()
            assert 1 <= filtered_count < entries_before_replay + 1, (
                f"Expected CLI filter to narrow entries, got {filtered_count}"
            )
            page.locator("#cli-filter-clear-btn").click()
            page.locator("#cli-clear-btn").click()
            assert page.locator("#cli-log-entries .cli-entry").count() == 0, (
                "Expected Clear button to empty #cli-log-entries"
            )

            # 5. Workbench CLI syntax runtime checks: proof verify args, git sparse, log flags, hunk resolve
            wb_page = browser.new_page(viewport={"width": 1280, "height": 900})
            wb_page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            wb_page.on("pageerror", lambda err: page_errors.append(str(err)))
            wb_page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

            proof_btn = wb_page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
            assert (
                proof_btn.get_attribute("data-ord-cmd")
                == "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers"
            )
            wb_page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert (
                proof_btn.get_attribute("data-ord-cmd")
                == "ord proof verify .ord/proofs/pcc_2203c9e1.ocp --trust-anchors .ord/signers"
            )
            wb_page.locator("#repo-selector").select_option("my-team/app-repo@main")

            wb_page.locator("#sparse-edit-toggle").click()
            wb_page.locator("#sparse-list-btn").click()
            wb_page.locator("#toggle-cli-btn").click()
            cli_entries = wb_page.locator("#cli-log-entries").text_content() or ""
            assert "ord git sparse list" in cli_entries, f"Expected 'ord git sparse list' in {cli_entries!r}"

            wb_page.locator("#cli-command-input").fill("ord log --actor agent")
            wb_page.locator("#cli-run-btn").click()
            actor_out = wb_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag `--actor`" in actor_out and "--author" in actor_out, actor_out

            wb_page.locator("#cli-command-input").fill("ord log --node 4091")
            wb_page.locator("#cli-run-btn").click()
            node_out = wb_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag `--node`" in node_out, node_out

            wb_page.locator("#cli-command-input").fill("ord log --author agent")
            wb_page.locator("#cli-run-btn").click()
            author_out = wb_page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
            assert "error: unknown flag" not in author_out, author_out

            wb_page.locator("#close-cli-btn").click()
            wb_page.locator('button.nav-tab[data-view="conflict-resolver"]').click()
            wb_page.locator('#hunk-actions button[data-choice="ours"]').click()
            wb_page.locator('#hunk-actions button[data-choice="both"]').click()
            wb_page.locator("#toggle-cli-btn").click()
            cmds = [
                (wb_page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").nth(i).text_content() or "").strip()
                for i in range(wb_page.locator("#cli-log-entries .cli-entry .cli-entry-cmd").count())
            ]
            assert any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds), cmds
            assert any(
                "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c for c in cmds
            ), cmds
            wb_page.close()

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            page.close()

            _verify_workbench_cli_flags_and_commands(browser, port, console_errors, page_errors)
            _verify_cli_drawer_json_envelopes(
                browser,
                port,
                console_errors,
                page_errors,
                screenshots_dir=screenshots_dir,
            )
            _verify_mobile_cli_drawer_bounds(
                browser,
                port,
                console_errors,
                page_errors,
                screenshots_dir=screenshots_dir,
            )
            _verify_bundled_workbench_action_log_fresh_load(
                browser,
                console_errors,
                page_errors,
                screenshots_dir=screenshots_dir,
            )
            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()


@contextmanager
def _serve_bundled_worker() -> Iterator[int]:
    """Build site/dist/worker.mjs and serve it on an ephemeral localhost port via Node."""
    subprocess.run(
        ["node", str(REPO_ROOT / "site" / "build.mjs")],
        cwd=REPO_ROOT, env={**os.environ, "ORD_ALLOW_SHALLOW_LASTMOD": "1"},
        check=True,
        capture_output=True,
        text=True,
    )
    server_script = """
import http from 'node:http';
import { pathToFileURL } from 'node:url';

const workerUrl = pathToFileURL(process.argv[1]).href;
const shimUrl = pathToFileURL(process.argv[2]).href;
const publicDir = process.argv[3];
const { default: worker } = await import(workerUrl);
const { createLocalAssetsEnv } = await import(shimUrl);
const assetsEnv = createLocalAssetsEnv(publicDir);

const server = http.createServer(async (req, res) => {
  try {
    const reqUrl = new URL(req.url || '/', 'https://ordinality.dev');
    const workerReq = new Request(reqUrl.toString(), {
      method: req.method || 'GET',
      headers: req.headers,
    });
    const workerRes = await worker.fetch(workerReq, assetsEnv);
    const headers = {};
    for (const [k, v] of workerRes.headers.entries()) {
      headers[k] = v;
    }
    res.writeHead(workerRes.status, headers);
    const buf = Buffer.from(await workerRes.arrayBuffer());
    res.end(buf);
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(String(err));
  }
});

server.listen(0, '127.0.0.1', () => {
  const addr = server.address();
  process.stdout.write(`${addr.port}\\n`);
});
"""
    proc = subprocess.Popen(
        [
            "node",
            "--input-type=module",
            "-e",
            server_script,
            str(WORKER_BUNDLE),
            str(REPO_ROOT / "site" / "assets_shim.mjs"),
            str(REPO_ROOT / "site" / "dist" / "public"),
        ],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        port_line = proc.stdout.readline().strip()
        if not port_line:
            stderr = proc.stderr.read() if proc.stderr is not None else ""
            raise RuntimeError(f"Failed to start bundled worker HTTP server: {stderr}")
        yield int(port_line)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


def _evaluate_author_filter_matrix(page) -> dict[str, list[bool]]:
    """Evaluate OrdActionLogView.matchesActionLogFilters across actor kinds and free-text substrings."""
    return page.evaluate(
        """() => {
            const entries = [
                {
                    id: 'e-human',
                    actorType: 'human',
                    delegationNode: 'human:dan',
                    author: 'Dan Reviewer',
                    signer: 'key-dan-01',
                    cardActorLabel: 'Human #4092',
                    subtitle: 'clock skew patch'
                },
                {
                    id: 'e-agent',
                    actorType: 'agent',
                    delegationNode: 'agent:refactor-bot',
                    author: 'refactor-bot',
                    signer: 'key-agent-8f2a',
                    cardActorLabel: 'Agent Run #8f2a',
                    warrant: { assignee: 'bot-assignee-77' },
                    subtitle: 'sliding ttl window'
                },
                {
                    id: 'e-bridge',
                    actorType: 'bridge',
                    delegationNode: 'root',
                    author: 'git-bridge',
                    signer: 'key-bridge-09',
                    cardActorLabel: 'Git Bridge',
                    subtitle: 'export refs/ord/heads/main'
                }
            ];
            const filters = [
                'all',
                '',
                'human',
                'agent',
                'bridge',
                'refactor-bot',
                'Dan Reviewer',
                'key-bridge-09',
                'Human #4092',
                'bot-assignee-77',
                'sliding ttl',
                'no-such-author'
            ];
            const results = {};
            for (const f of filters) {
                const fakeState = { actionLogFilter: f, actionLogNode: 'all', data: { actionLog: entries } };
                const view = window.OrdActionLogView.create({
                    getState: () => fakeState,
                    proofEval: { evaluateProofBundle: () => null, getProofContextForAction: () => null }
                });
                results[f] = entries.map((entry) => view.matchesActionLogFilters(entry));
            }
            return results;
        }"""
    )


def _verify_bundled_workbench_action_log_fresh_load(
    browser,
    console_errors: list[str],
    page_errors: list[str],
    screenshots_dir: Path | None = None,
) -> None:
    """Verify fresh /workbench/#action-log loads in site/dist/worker.mjs without cli-drawer loaded."""
    with _serve_bundled_worker() as worker_port:
        for width, height in ((320, 568), (375, 812), (768, 1024), (1280, 800)):
            context = browser.new_context(viewport={"width": width, "height": height})
            page = context.new_page()
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{worker_port}/workbench/#action-log", wait_until="load")
            page.locator("#action-cards .action-card").first.wait_for(state="visible", timeout=10000)

            assert page.locator("#view-action-log").is_visible(), (
                f"Expected #view-action-log to be visible at {width}x{height}"
            )
            assert page.locator("#action-cards .action-card").count() == 3, (
                f"Expected 3 rendered #action-cards at {width}x{height}"
            )
            cli_drawer_state = page.evaluate(
                """() => ({
                    hasGlobal: typeof window.OrdCliDrawer !== 'undefined',
                    chunkLoaded: Boolean(window.OrdWorkbenchLoader && window.OrdWorkbenchLoader.isLoaded('cli-drawer'))
                })"""
            )
            assert not cli_drawer_state["hasGlobal"] and not cli_drawer_state["chunkLoaded"], (
                f"Expected cli-drawer to remain lazy on fresh /workbench/#action-log load ({width}x{height}): "
                f"{cli_drawer_state}"
            )

            if screenshots_dir is not None and (width, height) in ((375, 812), (1280, 800)):
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / f"action-log-fresh-load-{width}x{height}.png"),
                    full_page=False,
                )

            if (width, height) == (1280, 800):
                # Exercise actor filter pills before cli-drawer lazy-loads
                for actor_filter, expected_visible in (("human", 1), ("agent", 1), ("bridge", 1), ("all", 3)):
                    page.locator(f'#view-action-log .filter-pill[data-filter="{actor_filter}"]').click()
                    visible_count = page.locator("#action-cards .action-card:not(.is-hidden)").count()
                    assert visible_count == expected_visible, (
                        f"Before cli-drawer load: filter={actor_filter!r} expected {expected_visible} cards, "
                        f"got {visible_count}"
                    )

                before_matrix = _evaluate_author_filter_matrix(page)
                assert before_matrix["all"] == [True, True, True]
                assert before_matrix[""] == [True, True, True]
                assert before_matrix["human"] == [True, False, False]
                assert before_matrix["agent"] == [False, True, False]
                assert before_matrix["bridge"] == [False, False, True]
                assert before_matrix["refactor-bot"] == [False, True, False]
                assert before_matrix["Dan Reviewer"] == [True, False, False]
                assert before_matrix["key-bridge-09"] == [False, False, True]
                assert before_matrix["Human #4092"] == [True, False, False]
                assert before_matrix["bot-assignee-77"] == [False, True, False]
                assert before_matrix["sliding ttl"] == [False, True, False]
                assert before_matrix["no-such-author"] == [False, False, False]

                # Now lazy-load cli-drawer via #toggle-cli-btn and verify identical filter behavior
                page.locator("#toggle-cli-btn").click()
                page.wait_for_function(
                    "() => Boolean(window.OrdCliDrawer && typeof window.OrdCliDrawer.matchesAuthorFilter === 'function')",
                    timeout=10000,
                )
                after_matrix = _evaluate_author_filter_matrix(page)
                assert before_matrix == after_matrix, (
                    f"Filter mismatch before vs after cli-drawer load:\n"
                    f"before={before_matrix}\nafter={after_matrix}"
                )

                page.locator("#cli-command-input").fill("ord log --author refactor-bot")
                page.locator("#cli-run-btn").click()
                assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 1
                page.locator("#cli-command-input").fill("ord log --author all")
                page.locator("#cli-run-btn").click()
                assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 3

            context.close()

        _verify_bundled_cli_filter_bar_toggle(browser, worker_port, console_errors, page_errors, screenshots_dir)


def _verify_bundled_cli_filter_bar_toggle(
    browser, worker_port: int, console_errors: list[str], page_errors: list[str], screenshots_dir: Path | None = None
) -> None:
    """Verify #cli-filter-bar starts collapsed on /workbench/#working-copy before workbench-views loads."""
    metrics_js = """() => {
        const bar = document.getElementById('cli-filter-bar');
        const btn = document.getElementById('cli-filter-btn');
        return {
            display: getComputedStyle(bar).display,
            height: bar.getBoundingClientRect().height,
            hidden: bar.classList.contains('is-hidden'),
            pressed: btn.getAttribute('aria-pressed'),
            viewsLoaded: Boolean(window.OrdWorkbenchLoader && window.OrdWorkbenchLoader.isLoaded('workbench-views')),
        };
    }"""
    for width, height in ((1280, 800), (375, 812)):
        context = browser.new_context(viewport={"width": width, "height": height})
        page = context.new_page()
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.goto(f"http://127.0.0.1:{worker_port}/workbench/#working-copy", wait_until="load")
        page.locator("#toggle-cli-btn").click()
        page.wait_for_function(
            "() => { const d = document.getElementById('cli-drawer'); return Boolean(d && d.classList.contains('is-open') && getComputedStyle(d).display === 'flex'); }",
            timeout=10000,
        )
        initial = page.evaluate(metrics_js)
        assert not initial["viewsLoaded"] and initial["hidden"] and initial["pressed"] == "false", initial
        assert initial["display"] == "none" and initial["height"] == 0, f"{width}x{height} initial: {initial}"
        if screenshots_dir is not None and (width, height) == (1280, 800):
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(screenshots_dir / "working-copy-cli-drawer-filter-collapsed.png"), full_page=False)
        page.locator("#cli-filter-btn").click()
        expanded = page.evaluate(metrics_js)
        assert not expanded["hidden"] and expanded["pressed"] == "true", expanded
        assert expanded["display"] == "flex" and expanded["height"] > 0, f"{width}x{height} expanded: {expanded}"
        if screenshots_dir is not None and (width, height) == (1280, 800):
            page.screenshot(path=str(screenshots_dir / "working-copy-cli-drawer-filter-expanded.png"), full_page=False)
        page.locator("#cli-filter-btn").click()
        collapsed = page.evaluate(metrics_js)
        assert collapsed["hidden"] and collapsed["pressed"] == "false", collapsed
        assert collapsed["display"] == "none" and collapsed["height"] == 0, f"{width}x{height} collapsed: {collapsed}"
        context.close()


def _assert_mobile_cli_drawer_geometry(
    page,
    viewport_width: int,
    viewport_height: int,
    label: str,
) -> None:
    """Assert #cli-drawer fits vertically without overflow and keeps command controls in viewport."""
    metrics = page.evaluate(
        """() => {
            const drawer = document.getElementById('cli-drawer');
            const input = document.getElementById('cli-command-input');
            const runBtn = document.getElementById('cli-run-btn');
            const chips = Array.from(document.querySelectorAll('#cli-quick-chips .cli-chip-btn'));
            const drawerRect = drawer.getBoundingClientRect();
            const inputRect = input.getBoundingClientRect();
            const runRect = runBtn.getBoundingClientRect();
            const chipTops = chips.map((el) => Math.round(el.getBoundingClientRect().top));
            return {
                drawerScrollHeight: drawer.scrollHeight,
                drawerClientHeight: drawer.clientHeight,
                drawerTop: drawerRect.top,
                drawerBottom: drawerRect.bottom,
                inputTop: inputRect.top,
                inputBottom: inputRect.bottom,
                inputLeft: inputRect.left,
                inputRight: inputRect.right,
                inputHeight: inputRect.height,
                runTop: runRect.top,
                runBottom: runRect.bottom,
                runLeft: runRect.left,
                runRight: runRect.right,
                runHeight: runRect.height,
                chipTops,
            };
        }"""
    )
    assert metrics["drawerScrollHeight"] <= metrics["drawerClientHeight"] + 1, (
        f"{label}: #cli-drawer overflows vertically: {metrics}"
    )
    assert metrics["drawerTop"] >= 0 and metrics["drawerBottom"] <= viewport_height + 0.5, (
        f"{label}: #cli-drawer exceeds viewport height ({viewport_height}px): {metrics}"
    )
    assert metrics["inputHeight"] > 0 and metrics["runHeight"] > 0, (
        f"{label}: #cli-command-input or #cli-run-btn has zero height: {metrics}"
    )
    assert (
        metrics["inputTop"] >= 0
        and metrics["inputBottom"] <= viewport_height + 0.5
        and metrics["inputLeft"] >= 0
        and metrics["inputRight"] <= viewport_width + 0.5
    ), f"{label}: #cli-command-input is outside viewport ({viewport_width}x{viewport_height}): {metrics}"
    assert (
        metrics["runTop"] >= 0
        and metrics["runBottom"] <= viewport_height + 0.5
        and metrics["runLeft"] >= 0
        and metrics["runRight"] <= viewport_width + 0.5
    ), f"{label}: #cli-run-btn is outside viewport ({viewport_width}x{viewport_height}): {metrics}"
    chip_tops = metrics["chipTops"]
    assert chip_tops and max(chip_tops) - min(chip_tops) <= 1, (
        f"{label}: expected #cli-quick-chips to stay on a single row, got tops={chip_tops}"
    )


def _verify_mobile_cli_drawer_bounds(
    browser,
    port: int,
    console_errors: list[str],
    page_errors: list[str],
    screenshots_dir: Path | None = None,
) -> None:
    """Verify #cli-drawer stays bounded on 320x568 and 375x812 viewports, including with #cli-filter-bar open."""
    for width, height in ((320, 568), (375, 812)):
        label = f"mobile-cli-drawer-{width}x{height}"
        page = browser.new_page(viewport={"width": width, "height": height})
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

        page.locator("#toggle-cli-btn").click()
        assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")

        # Populate multiple entries so log body must scroll internally without pushing form out of bounds
        for cmd in ("ord status", "ord log --author agent", "ord help"):
            page.locator("#cli-command-input").fill(cmd)
            page.locator("#cli-run-btn").click()

        assert_no_horizontal_overflow(page, f"{label}-default", max_overflow_px=1)
        _assert_mobile_cli_drawer_geometry(page, width, height, f"{label}-default")

        page.locator("#cli-filter-btn").click()
        assert not page.locator("#cli-filter-bar").evaluate("el => el.classList.contains('is-hidden')")
        assert_no_horizontal_overflow(page, f"{label}-filter-open", max_overflow_px=1)
        _assert_mobile_cli_drawer_geometry(page, width, height, f"{label}-filter-open")

        if screenshots_dir is not None:
            screenshots_dir.mkdir(parents=True, exist_ok=True)
            page.screenshot(
                path=str(screenshots_dir / f"cli-drawer-mobile-{width}x{height}.png"),
                full_page=False,
            )

        page.close()


def _verify_workbench_cli_flags_and_commands(
    browser,
    port: int,
    console_errors: list[str],
    page_errors: list[str],
) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

    # 1. Working Copy proof verify verb button carries active bundle + trust anchors
    proof_btn = page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
    assert proof_btn.get_attribute("data-ord-cmd") == (
        "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers"
    )
    page.locator("#repo-selector").select_option("my-team/core-sdk@main")
    assert proof_btn.get_attribute("data-ord-cmd") == (
        "ord proof verify .ord/proofs/pcc_2203c9e1.ocp --trust-anchors .ord/signers"
    )
    page.locator("#repo-selector").select_option("my-team/app-repo@main")

    # 2. Sparse controls emit public `ord git sparse` commands
    page.locator("#sparse-edit-toggle").click()
    page.locator("#sparse-list-btn").click()
    page.locator("#toggle-cli-btn").click()
    cli_entries = page.locator("#cli-log-entries").text_content() or ""
    assert "ord git sparse list" in cli_entries

    # 3. CLI drawer rejects `ord log --actor` and `--node`, accepts `--author`
    page.locator("#cli-command-input").fill("ord log --actor agent")
    page.locator("#cli-run-btn").click()
    actor_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag `--actor`" in actor_out
    assert "--author" in actor_out

    page.locator("#cli-command-input").fill("ord log --node 4091")
    page.locator("#cli-run-btn").click()
    node_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag `--node`" in node_out

    page.locator("#cli-command-input").fill("ord log --author agent")
    page.locator("#cli-run-btn").click()
    author_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    assert "error: unknown flag" not in author_out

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
    assert any("ord resolve --take ours --hunk 1 " in c and "#" not in c for c in cmds), cmds
    assert any(
        "ord resolve --mark-resolved " in c and "--hunk" not in c and "#" not in c
        for c in cmds
    ), cmds
    page.close()


def _verify_cli_drawer_json_envelopes(
    browser,
    port: int,
    console_errors: list[str],
    page_errors: list[str],
    screenshots_dir: Path | None = None,
) -> None:
    """Verify --json emits canonical ordinality.cli.v1 envelopes in the CLI drawer and plain text without --json."""
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
    page.locator("#toggle-cli-btn").click()

    def run_cmd(cmd: str) -> tuple[str, str]:
        page.locator("#cli-command-input").fill(cmd)
        page.locator("#cli-run-btn").click()
        entry = page.locator("#cli-log-entries .cli-entry").first
        out = (entry.locator(".cli-entry-out").text_content() or "").strip()
        code = entry.get_attribute("data-exit-code") or ""
        return out, code

    def parse_env(cmd: str, expected_cmd: str, expected_ok: bool) -> dict:
        out, code = run_cmd(cmd)
        payload = json.loads(out)
        assert payload["schema"] == "ordinality.cli.v1", payload
        assert payload["command"] == expected_cmd, payload
        assert payload["ok"] is expected_ok, payload
        assert code == ("0" if expected_ok else "1"), (cmd, code, payload)
        return payload

    undo_dry = parse_env("ord undo --dry-run --json", "undo", True)
    assert undo_dry["data"]["schema"] == "pqvcs/undo/v1" and undo_dry["data"]["dry_run"] is True
    undo_applied = parse_env("ord undo --op op_91f4c2 --json", "undo", True)
    assert undo_applied["data"]["schema"] == "pqvcs/undo/v1" and undo_applied["data"]["dry_run"] is False
    undo_refused = parse_env("ord undo --run 8f2a --json", "undo", False)
    assert undo_refused["error"]["kind"], undo_refused
    undo_missing = parse_env("ord undo --op nonexistent --json", "undo", False)
    assert undo_missing["error"]["kind"] == "target_not_found", undo_missing

    log_env = parse_env("ord log --json", "log", True)
    assert log_env["data"]["schema"] == "pqvcs/log/v1" and log_env["data"]["mode"] == "operations"
    assert isinstance(log_env["data"]["operations"], list) and len(log_env["data"]["operations"]) > 0
    log_err = parse_env("ord log --actor agent --json", "log", False)
    assert log_err["error"]["kind"] == "invalid_argument", log_err

    proof_ok = parse_env("ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1766332330 --json", "proof verify", True)
    assert proof_ok["data"]["contract"] == "pqvcs/read-only-verifier-contract/v1"
    proof_err = parse_env("ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --json", "proof verify", False)
    assert proof_err["error"]["kind"] == "proof_refused", proof_err

    clone_env = parse_env("ord clone https://github.com/my-team/app-repo.git --json", "clone", True)
    cd = clone_env["data"]
    assert cd["schema"] == "pqvcs/clone/v1" and cd["root"] == "app-repo" and cd["colocated"] is True and cd["branch"] is None and cd["depth"] is None and cd["filter"] is None
    assert not any(k in cd for k in ("directory", "dry_run", "network_writes")), cd
    assert parse_env("ord clone --dry-run --json", "clone", False)["error"]["kind"] == "invalid_argument"
    pd = parse_env("ord pull --dry-run --json", "pull", True)["data"]
    assert pd["schema"] == "pqvcs/pull/v1" and pd["dry_run"] is True and pd["remote"] == "origin" and pd["upstream"] == "origin/main" and pd["revision"] is None
    assert not any(k in pd for k in ("repo", "fast_forward", "upstream_commits", "conflicts", "objects_written", "stack_branches")), pd
    psd = parse_env("ord pull --stack --dry-run --json", "pull", True)["data"]
    assert psd["schema"] == "pqvcs/pull/v1" and psd["action"] == "stack_rebase" and all(k in psd for k in ("stack_branches", "rebased_count", "auto_resolved", "pruned_branches", "skipped_prune_branches")), psd

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "cli-drawer-json-envelopes.png"), full_page=False)

    # Verify plain text is preserved when --json is omitted
    for cmd, needle in (
        ("ord undo --dry-run", "Dry-run ready for"),
        ("ord log", "repo:"),
        ("ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers --evaluation-time 1766332330", "0 network calls"),
        ("ord clone https://github.com/my-team/app-repo.git", "Planned colocated clone:"),
        ("ord pull --dry-run", "Dry-run pull from origin/"),
    ):
        plain_out, plain_code = run_cmd(cmd)
        assert plain_code == "0" and not plain_out.startswith("{") and needle in plain_out, (cmd, plain_out)

    page.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: Canonical Action Log workbench and interactive CLI drawer E2E checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
