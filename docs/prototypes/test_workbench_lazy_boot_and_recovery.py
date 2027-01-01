#!/usr/bin/env python3
"""Playwright regression tests for bundled /workbench/ lazy boot, clipboard, doctor, and chunk recovery."""

from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Iterator
from pathlib import Path
import subprocess
import sys

from playwright.sync_api import Page, sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_MJS = REPO_ROOT / "site" / "dist" / "worker.mjs"
PUBLIC_DIR = REPO_ROOT / "site" / "dist" / "public"
ASSETS_SHIM_MJS = REPO_ROOT / "site" / "assets_shim.mjs"
BUILD_MJS = REPO_ROOT / "site" / "build.mjs"

NODE_WORKER_SERVER = r"""
import http from 'node:http';
import { pathToFileURL } from 'node:url';

const workerPath = process.argv[1];
const assetsShimPath = process.argv[2];
const publicDir = process.argv[3];
const { default: worker } = await import(pathToFileURL(workerPath).href);
const { createLocalAssetsEnv } = await import(pathToFileURL(assetsShimPath).href);
const assetsEnv = createLocalAssetsEnv(publicDir);

const server = http.createServer(async (req, res) => {
  try {
    const url = `http://127.0.0.1:${server.address().port}${req.url || '/'}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) {
        for (const item of v) headers.append(k, item);
      } else if (v !== undefined) {
        headers.set(k, v);
      }
    }
    const request = new Request(url, { method: req.method || 'GET', headers });
    const response = await worker.fetch(request, assetsEnv);
    const outHeaders = {};
    response.headers.forEach((value, key) => {
      outHeaders[key] = value;
    });
    res.writeHead(response.status, outHeaders);
    const buf = Buffer.from(await response.arrayBuffer());
    res.end(buf);
  } catch (err) {
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end(String(err && err.stack ? err.stack : err));
  }
});

server.listen(0, '127.0.0.1', () => {
  console.log(`PORT=${server.address().port}`);
});
"""


@contextmanager
def serve_built_worker() -> Iterator[int]:
    """Ensure site/dist/worker.mjs is built and serve it on an ephemeral localhost port."""
    if not WORKER_MJS.exists() or not PUBLIC_DIR.exists():
        subprocess.run(["node", str(BUILD_MJS)], cwd=REPO_ROOT, check=True)

    proc = subprocess.Popen(
        [
            "node",
            "--input-type=module",
            "-e",
            NODE_WORKER_SERVER,
            str(WORKER_MJS),
            str(ASSETS_SHIM_MJS),
            str(PUBLIC_DIR),
        ],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        if not line.startswith("PORT="):
            stderr_out = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Failed to start worker HTTP server: {line!r} {stderr_out!r}")
        port = int(line.split("=", 1)[1])
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _install_clipboard_mock(page: Page) -> None:
    page.add_init_script(
        """
        (() => {
            window.__ordClipboardWrites = [];
            window.__ordUnhandledRejections = [];
            window.addEventListener('unhandledrejection', (ev) => {
                window.__ordUnhandledRejections.push(String(ev.reason || 'unknown'));
            });
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: {
                    writeText: (text) => {
                        window.__ordClipboardWrites.push(String(text));
                        return Promise.resolve();
                    },
                },
            });
        })();
        """
    )


def _last_clipboard_write(page: Page) -> str:
    writes = page.evaluate("() => window.__ordClipboardWrites || []")
    assert writes, "Expected at least one navigator.clipboard.writeText call"
    return str(writes[-1])


def _wait_for_lazy_view(
    page: Page,
    view_id: str,
    chunks: tuple[str, ...],
    styles: tuple[str, ...] = ("workbench-views",),
    ready_selector: str | None = None,
) -> None:
    page.wait_for_selector(f"#view-{view_id}.is-active")
    page.wait_for_function(
        """({ chunks, styles }) => {
            const loader = window.OrdWorkbenchLoader;
            if (!loader) return false;
            return chunks.every((c) => loader.isLoaded(c)) &&
                styles.every((s) => typeof loader.isStyleLoaded !== 'function' || loader.isStyleLoaded(s));
        }""",
        arg={"chunks": list(chunks), "styles": list(styles)},
    )
    if ready_selector:
        page.wait_for_selector(ready_selector)


def _verify_fresh_load_copy_controls(page: Page, base_url: str) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"{base_url}/workbench/", wait_until="load")
    assert page.evaluate("() => Boolean(window.OrdWorkbenchLoader)"), "Expected bundled OrdWorkbenchLoader"
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('cli-drawer')"), "cli-drawer must start unloaded"
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-agent-ops')"), "view-agent-ops must start unloaded"
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-trust-hosted')"), "view-trust-hosted must start unloaded"
    assert page.evaluate("() => typeof window.OrdCliDrawer === 'undefined'"), "OrdCliDrawer must start undefined"

    # 1 & 2. Rehearsal Matrix: Copy ord Command + Copy JSON
    page.goto(f"{base_url}/workbench/#rehearsal-matrix", wait_until="load")
    _wait_for_lazy_view(
        page,
        "rehearsal-matrix",
        ("view-rehearsal-matrix", "workbench-extensions"),
        ("workbench-views", "workbench-agent-rehearsal"),
        ready_selector="#view-rehearsal-matrix.is-active #rehearsal-matrix-table [data-rehearse-pair]",
    )

    page.click("#rehearsal-copy-cmd-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-copy-cmd-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert _last_clipboard_write(page).startswith("ord rehearse pairs --base ")
    assert "Copied command:" in (page.locator("#rehearsal-feedback").text_content() or "")

    page.click("#rehearsal-copy-json-btn")
    page.wait_for_function(
        "() => (document.getElementById('rehearsal-copy-json-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert "rehearse pairs" in _last_clipboard_write(page)
    assert "Copied formatted rehearsal JSON payload." in (page.locator("#rehearsal-feedback").text_content() or "")

    # 3 & 4. Action Log: Copy diff + Export patch
    page.goto(f"{base_url}/workbench/#action-log", wait_until="load")
    _wait_for_lazy_view(page, "action-log", ("proof-eval", "view-action-log"))

    page.click("#al-diff-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-copy-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert len(_last_clipboard_write(page)) > 0

    page.click("#al-diff-export-btn")
    page.wait_for_function(
        "() => (document.getElementById('al-diff-export-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert _last_clipboard_write(page).startswith("--- a/")

    # 5. Conflict Resolver: Copy PCC Bundle ID
    page.goto(f"{base_url}/workbench/#conflict-resolver", wait_until="load")
    _wait_for_lazy_view(page, "conflict-resolver", ("proof-eval", "view-conflict-resolver"))
    page.click("#resolver-copy-bundle-btn")
    page.wait_for_function(
        "() => (document.getElementById('resolver-copy-bundle-btn')?.textContent || '').trim() === 'Copied'"
    )
    assert _last_clipboard_write(page) == "pcc_8f2a9c41"
    assert "Copied PCC Bundle ID: pcc_8f2a9c41" in (page.locator("#resolver-proof-verify-status").text_content() or "")

    # 6. Pull Requests: Copy CLI output (lazy chunk pr-workbench loads, cli-drawer stays unloaded)
    page.goto(f"{base_url}/workbench/#pr-workbench", wait_until="load")
    page.wait_for_selector("#pr-cli-output-copy-btn")
    page.click("#pr-cli-output-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('pr-cli-output-status')?.textContent || '').trim() === 'Copied output'"
    )
    assert "1786" in _last_clipboard_write(page)

    # 7. Key Trust & Blame: Copy Manifest (lazy chunk view-trust-hosted loads, cli-drawer stays unloaded)
    page.goto(f"{base_url}/workbench/#key-trust-blame", wait_until="load")
    page.wait_for_selector("#key-manifest-copy-btn")
    page.click("#key-manifest-copy-btn")
    page.wait_for_function(
        "() => (document.getElementById('key-manifest-status')?.textContent || '').includes('Copied')"
    )
    assert "Copied Team manifest" in (page.locator("#key-trust-feedback").text_content() or "")
    assert len(_last_clipboard_write(page)) > 0

    # 8. Hosted Policy Gates: Copy Team ID (updates #hosted-sync-feedback)
    page.goto(f"{base_url}/workbench/#hosted-policy-gates", wait_until="load")
    page.wait_for_selector("#hosted-status-meta [data-copy-reveal]")
    page.locator("#hosted-status-meta [data-copy-reveal]").first.click()
    page.wait_for_function(
        "() => (document.getElementById('hosted-sync-feedback')?.textContent || '').includes('Copied Team ID')"
    )
    assert len(_last_clipboard_write(page)) > 0

    # cli-drawer chunk must remain unloaded throughout
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('cli-drawer')"), (
        "Copy controls must succeed without loading cli-drawer chunk"
    )
    assert not page_errors, f"Unexpected page errors during copy verification: {page_errors}"
    assert page.evaluate("() => (window.__ordUnhandledRejections || []).length === 0")


def _verify_live_region_attributes(page: Page, base_url: str) -> None:
    page.goto(f"{base_url}/workbench/", wait_until="load")
    for container_id in (
        "rehearsal-feedback",
        "agent-action-feedback",
        "key-trust-feedback",
        "hosted-sync-feedback",
    ):
        el = page.locator(f"#{container_id}")
        assert el.count() == 1, f"Missing feedback container #{container_id}"
        assert el.get_attribute("role") == "status", f"#{container_id} must have role='status'"
        assert el.get_attribute("aria-live") == "polite", f"#{container_id} must have aria-live='polite'"


def _verify_doctor_fresh_boot(page: Page, base_url: str, *, label: str) -> None:
    doctor_chunk_requests: list[str] = []
    page.on(
        "request",
        lambda req: doctor_chunk_requests.append(req.url)
        if "/workbench/chunks/workbench-controls-cmds" in req.url
        else None,
    )

    page.goto(f"{base_url}/workbench/", wait_until="load")
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('workbench-controls-cmds')"), (
        f"[{label}] workbench-controls-cmds should not be loaded initially"
    )
    assert page.evaluate("() => typeof window.OrdRepoDoctor === 'undefined'"), (
        f"[{label}] OrdRepoDoctor should not be defined initially"
    )

    page.click("#toggle-doctor-btn")
    page.wait_for_selector("#repo-doctor-drawer.is-open #close-doctor-btn")

    assert doctor_chunk_requests, f"[{label}] Clicking #toggle-doctor-btn must fetch workbench-controls-cmds"
    assert page.locator("#toggle-doctor-btn").get_attribute("aria-expanded") == "true"
    box = page.locator("#repo-doctor-drawer").bounding_box()
    assert box is not None and box["width"] > 0 and box["height"] > 0, (
        f"[{label}] #repo-doctor-drawer must be visibly rendered, got {box}"
    )
    focus_in_drawer = page.evaluate(
        "() => Boolean(document.getElementById('repo-doctor-drawer')?.contains(document.activeElement))"
    )
    assert focus_in_drawer, f"[{label}] Focus should move inside #repo-doctor-drawer when opened"

    # Second click must close cleanly without double-toggling
    page.click("#toggle-doctor-btn")
    page.wait_for_function(
        "() => !document.getElementById('repo-doctor-drawer')?.classList.contains('is-open')"
    )
    assert page.locator("#toggle-doctor-btn").get_attribute("aria-expanded") == "false"

    # Third click must re-open cleanly
    page.click("#toggle-doctor-btn")
    page.wait_for_selector("#repo-doctor-drawer.is-open")
    assert page.locator("#toggle-doctor-btn").get_attribute("aria-expanded") == "true"


def _verify_aborted_chunk_recovery(page: Page, base_url: str) -> None:
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"{base_url}/workbench/", wait_until="load")

    # 1. Abort chunks and switch to Pull Requests
    page.route("**/workbench/chunks/**", lambda route: route.abort())
    page.click('button.nav-tab[data-view="pr-workbench"]')
    page.wait_for_selector('#pr-workbench-root .chunk-load-error[data-chunk-error="pr-workbench"]')
    page.wait_for_selector('#pr-workbench-root button[data-chunk-retry="pr-workbench"]')
    page.wait_for_function(
        "() => (document.getElementById('ord-live-alert')?.textContent || '').includes('pr-workbench')"
    )

    # Allow chunks and click Retry -> PR workbench loads and error disappears
    page.unroute("**/workbench/chunks/**")
    page.click('#pr-workbench-root button[data-chunk-retry="pr-workbench"]')
    page.wait_for_selector("#pr-cli-output-copy-btn")
    assert page.locator('.chunk-load-error[data-chunk-error="pr-workbench"]').count() == 0

    # 2. Abort chunks and switch repository to core-sdk
    page.route("**/workbench/chunks/**", lambda route: route.abort())
    page.select_option("#repo-selector", "my-team/core-sdk@main")
    page.wait_for_selector('.chunk-load-error[data-chunk-error="repo-fixtures-core-sdk"]')
    page.wait_for_selector('button[data-chunk-retry="repo-fixtures-core-sdk"]')
    page.wait_for_function(
        "() => (document.getElementById('ord-live-alert')?.textContent || '').includes('repo-fixtures-core-sdk')"
    )

    # Allow chunks and click Retry -> core-sdk fixtures load and repo state updates
    page.unroute("**/workbench/chunks/**")
    page.click('button[data-chunk-retry="repo-fixtures-core-sdk"]')
    page.wait_for_function("() => window.OrdAppBridge.getRepoId() === 'my-team/core-sdk@main'")
    assert page.locator('.chunk-load-error[data-chunk-error="repo-fixtures-core-sdk"]').count() == 0

    # 3. Abort chunks and click #toggle-doctor-btn -> shows Retry in drawer -> Retry loads Repo Doctor
    page.route("**/workbench/chunks/**", lambda route: route.abort())
    page.click("#toggle-doctor-btn")
    page.wait_for_selector('#repo-doctor-drawer.is-open .chunk-load-error[data-chunk-error="workbench-controls-cmds"]')
    page.wait_for_function(
        "() => (document.getElementById('ord-live-alert')?.textContent || '').includes('workbench-controls-cmds')"
    )

    page.unroute("**/workbench/chunks/**")
    page.click('#repo-doctor-drawer button[data-chunk-retry="workbench-controls-cmds"]')
    page.wait_for_selector("#repo-doctor-drawer.is-open #close-doctor-btn")
    assert page.locator('.chunk-load-error[data-chunk-error="workbench-controls-cmds"]').count() == 0

    assert not page_errors, f"Unexpected page errors during chunk recovery: {page_errors}"
    rejections = page.evaluate("() => window.__ordUnhandledRejections || []")
    assert not rejections, f"Expected zero unhandled Promise rejections, got: {rejections}"


ALL_WORKBENCH_VIEWS: tuple[str, ...] = (
    "working-copy",
    "action-log",
    "conflict-resolver",
    "offline-proofs",
    "git-bridge",
    "pr-workbench",
    "rehearsal-matrix",
    "agent-guardrails",
    "op-diff-evolog",
    "key-trust-blame",
    "hosted-policy-gates",
)


def _verify_cold_load_cli_quick_chips_all_views(browser, base_url: str) -> None:
    """Cold-load every bundled /workbench/ view, open CLI drawer, and click every quick chip."""
    for view_id in ALL_WORKBENCH_VIEWS:
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        _install_clipboard_mock(page)
        page_errors: list[str] = []
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        try:
            page.goto(f"{base_url}/workbench/#{view_id}", wait_until="load")
            page.wait_for_selector(f"#view-{view_id}.is-active")

            page.click("#toggle-cli-btn")
            page.wait_for_selector("#cli-drawer.is-open #cli-quick-chips .cli-chip-btn")

            chips = page.locator("#cli-quick-chips .cli-chip-btn")
            chip_count = chips.count()
            assert chip_count > 0, f"[{view_id}] Expected at least one CLI quick chip"

            for idx in range(chip_count):
                chip = page.locator("#cli-quick-chips .cli-chip-btn").nth(idx)
                cmd = (chip.get_attribute("data-quick-cmd") or "").strip()
                before_count = page.locator("#cli-log-entries .cli-entry").count()
                chip.click()
                page.wait_for_function(
                    "(prev) => document.querySelectorAll('#cli-log-entries .cli-entry').length > prev",
                    arg=before_count,
                )
                # Allow any queued microtasks/replays to settle and verify no duplicate entry was appended
                page.wait_for_timeout(100)
                after_count = page.locator("#cli-log-entries .cli-entry").count()
                assert after_count == before_count + 1, (
                    f"[{view_id}] Expected exactly 1 CLI log entry for `{cmd}`, got {after_count - before_count}"
                )

                newest = page.locator("#cli-log-entries .cli-entry").first
                exit_code = newest.get_attribute("data-exit-code")
                output_text = newest.locator(".cli-entry-out").text_content() or ""
                assert exit_code == "0", (
                    f"[{view_id}] Quick chip `{cmd}` exited {exit_code}: {output_text!r}"
                )
                assert "Unknown command" not in output_text, (
                    f"[{view_id}] Quick chip `{cmd}` returned Unknown command: {output_text!r}"
                )

                if cmd == "ord status" and view_id in ("working-copy", "action-log", "conflict-resolver"):
                    assert "2 conflicted files" in output_text, (
                        f"[{view_id}] Expected '2 conflicted files' from `ord status`, got: {output_text!r}"
                    )
                    assert "1 parked revision" in output_text, (
                        f"[{view_id}] Expected '1 parked revision' from `ord status`, got: {output_text!r}"
                    )

            assert page.locator(".chunk-load-error").count() == 0, (
                f"[{view_id}] Unexpected chunk-load-error banner during quick chips"
            )
            assert not page_errors, f"[{view_id}] Unexpected page errors: {page_errors}"
            rejections = page.evaluate("() => window.__ordUnhandledRejections || []")
            assert not rejections, f"[{view_id}] Unexpected unhandled rejections: {rejections}"
        finally:
            ctx.close()


def _verify_cold_action_log_command_palette_status(page: Page, base_url: str) -> None:
    """Running `ord status` from #command-palette-input on cold #action-log must succeed without error banners."""
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"{base_url}/workbench/#action-log", wait_until="load")
    _wait_for_lazy_view(page, "action-log", ("proof-eval", "view-action-log"))
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('cli-drawer')"), (
        "cli-drawer should still be unloaded on cold #action-log"
    )

    page.locator("#command-palette-input").fill("ord status")
    page.click("#command-run-btn")
    page.wait_for_selector("#cli-drawer.is-open #cli-log-entries .cli-entry")
    page.wait_for_function(
        "() => document.querySelectorAll('#cli-log-entries .cli-entry').length >= 2"
    )

    newest = page.locator("#cli-log-entries .cli-entry").first
    output_text = newest.locator(".cli-entry-out").text_content() or ""
    assert newest.get_attribute("data-exit-code") == "0", f"Expected exit 0, got: {output_text!r}"
    assert "2 conflicted files" in output_text, f"Expected 2 conflicted files, got: {output_text!r}"
    assert "1 parked revision" in output_text, f"Expected 1 parked revision, got: {output_text!r}"
    assert page.locator(".chunk-load-error").count() == 0, (
        "Cold #action-log command palette `ord status` must not show a chunk load error banner"
    )
    assert not page_errors, f"Unexpected page errors on cold #action-log command palette: {page_errors}"
    rejections = page.evaluate("() => window.__ordUnhandledRejections || []")
    assert not rejections, f"Unexpected unhandled rejections: {rejections}"


def _verify_cold_working_copy_autocomplete_and_onloaded_isolation(page: Page, base_url: str) -> None:
    """Cold #working-copy autocomplete lists unloaded lazy adapter commands; onLoaded throws do not trigger chunk error banners."""
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"{base_url}/workbench/#working-copy", wait_until="load")
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('cli-drawer')")
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-agent-ops')")
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-trust-hosted')")

    page.click("#toggle-cli-btn")
    page.wait_for_selector("#cli-drawer.is-open #cli-command-input")
    page.wait_for_function(
        "() => Boolean(window.OrdCommandRouter && window.OrdCommandRouterHelp)"
    )

    # Lazy view chunks must remain unloaded when only the CLI drawer is opened
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-agent-ops')"), (
        "view-agent-ops must remain unloaded before executing agent/op commands"
    )
    assert page.evaluate("() => !window.OrdWorkbenchLoader.isLoaded('view-trust-hosted')"), (
        "view-trust-hosted must remain unloaded before executing key/hosted commands"
    )

    expected_adapters = {
        "ord agent": "agent-guardrails",
        "ord op": "op-diff-evolog",
        "ord key": "key-trust-blame",
        "ord hosted": "hosted-policy-gates",
    }
    for query, expected_adapter in expected_adapters.items():
        results = page.evaluate(
            "(q) => window.OrdCommandRouter.getAutocompleteSuggestions(q, 'working-copy', 10)",
            query,
        )
        matched = [item for item in results if item.get("adapterName") == expected_adapter]
        assert matched, f"Expected autocomplete for {query!r} to include {expected_adapter!r}, got {results!r}"

    # Verify loadChunkWithRecovery does not show a false chunk-load-error banner if opts.onLoaded throws
    threw_without_banner = page.evaluate(
        """async () => {
            let caught = false;
            try {
                await window.OrdWorkbenchCoreHelpers.loadChunkWithRecovery('command-router', {
                    errorKey: 'onloaded-isolation-test',
                    label: 'OnLoaded isolation test',
                    onLoaded: () => { throw new TypeError('synthetic onLoaded failure'); },
                });
            } catch (err) {
                caught = err instanceof TypeError && String(err.message).includes('synthetic onLoaded failure');
            }
            const bannerCount = document.querySelectorAll('.chunk-load-error[data-chunk-error="onloaded-isolation-test"]').length;
            return { caught, bannerCount };
        }"""
    )
    assert threw_without_banner["caught"], f"Expected onLoaded TypeError to propagate, got {threw_without_banner}"
    assert threw_without_banner["bannerCount"] == 0, (
        f"Post-load onLoaded exception must not render chunk-load-error banner, got {threw_without_banner}"
    )
    assert not page_errors, f"Unexpected page errors during autocomplete/isolation check: {page_errors}"


def main() -> int:
    with serve_built_worker() as port:
        base_url = f"http://127.0.0.1:{port}"
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                # Copy controls + live regions + chunk recovery (desktop)
                ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                page = ctx.new_page()
                _install_clipboard_mock(page)
                _verify_live_region_attributes(page, base_url)
                _verify_fresh_load_copy_controls(page, base_url)
                ctx.close()

                # Fresh-load Repo Doctor on desktop
                ctx_desk = browser.new_context(viewport={"width": 1280, "height": 800})
                page_desk = ctx_desk.new_page()
                _install_clipboard_mock(page_desk)
                _verify_doctor_fresh_boot(page_desk, base_url, label="desktop-1280x800")
                ctx_desk.close()

                # Fresh-load Repo Doctor on mobile
                ctx_mob = browser.new_context(viewport={"width": 375, "height": 812})
                page_mob = ctx_mob.new_page()
                _install_clipboard_mock(page_mob)
                _verify_doctor_fresh_boot(page_mob, base_url, label="mobile-375x812")
                ctx_mob.close()

                # Aborted chunk recovery with Retry
                ctx_rec = browser.new_context(viewport={"width": 1280, "height": 800})
                page_rec = ctx_rec.new_page()
                _install_clipboard_mock(page_rec)
                _verify_aborted_chunk_recovery(page_rec, base_url)
                ctx_rec.close()

                # Cold-load CLI quick chips across all 11 views
                _verify_cold_load_cli_quick_chips_all_views(browser, base_url)

                # Cold #action-log command palette `ord status`
                ctx_pal = browser.new_context(viewport={"width": 1280, "height": 800})
                page_pal = ctx_pal.new_page()
                _install_clipboard_mock(page_pal)
                _verify_cold_action_log_command_palette_status(page_pal, base_url)
                ctx_pal.close()

                # Cold #working-copy autocomplete & onLoaded error isolation
                ctx_ac = browser.new_context(viewport={"width": 1280, "height": 800})
                page_ac = ctx_ac.new_page()
                _install_clipboard_mock(page_ac)
                _verify_cold_working_copy_autocomplete_and_onloaded_isolation(page_ac, base_url)
                ctx_ac.close()
            finally:
                browser.close()

    print(
        "PASS: bundled /workbench/ clipboard, Repo Doctor boot, chunk recovery, "
        "cold-load CLI quick chips (11 views), command palette status, autocomplete, and live-region checks."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
