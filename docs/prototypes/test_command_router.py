#!/usr/bin/env python3
"""Playwright verification for shared OrdCommandRouter Working Copy behavior."""

from __future__ import annotations

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.home_workbench_live_regions import wait_for_live_text
    from docs.prototypes.prototype_cli_coverage import audit_cli_family_prototype_coverage
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes
    from home_workbench_live_regions import wait_for_live_text
    from prototype_cli_coverage import audit_cli_family_prototype_coverage


SAMPLE_ARGS_BY_VERB: dict[str, str] = {
    "agent": "ord agent show",
    "blame": "ord blame src/auth/token.rs",
    "evolog": "ord evolog",
    "git": "ord git sync",
    "hosted": "ord hosted policy status",
    "key": "ord key trust",
    "merge": "ord merge --from-rehearsal .ord/rehearsal-plan.json --wave 1",
    "op": "ord op diff",
    "pr": "ord pr list",
    "proof": "ord proof verify .ord/proofs/pcc_8f2a9c41.ocp --trust-anchors .ord/signers",
    "provenance": "ord provenance src/auth/token.rs",
    "redo": "ord redo",
    "resolve": "ord resolve --show",
    "split": "ord split -p",
    "squash": "ord squash -p",
}


def run_verification() -> None:
    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page_errors: list[str] = []
            console_errors: list[str] = []
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="networkidle")
            page.locator(".dag-node[data-id='#4091']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"

            # Unmatched undo target leaves #4091 untouched and exits 1 with assertive alert
            page.locator("#command-palette-input").fill("ord undo --run nonexistent")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "nonexistent" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            wait_for_live_text(page, "#ord-live-alert", "nonexistent")

            # Missing flag value on ord undo --run exits 1 without mutating #4091
            page.locator("#command-palette-input").fill("ord undo --run")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "missing value" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            wait_for_live_text(page, "#ord-live-alert", "missing value")

            # Explicit ord undo --run 8f2a while #4092 is selected prompts for confirmation, and --yes resolves to #4091 (not #4092)
            page.locator(".dag-node[data-id='#4092']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            page.locator("#command-palette-input").fill("ord undo --run 8f2a")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "--yes" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            page.locator("#command-palette-input").fill("ord undo --run 8f2a --yes")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "Reverted Agent Run #8f2a (#4091)" in (page.locator("#command-output-pre").text_content() or "")
            assert "is-reverted" in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")

            # Bare positional undo target is rejected (requires --run or --revision)
            page.locator("#command-palette-input").fill("ord undo #4092")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            bare_pos_out = page.locator("#command-output-pre").text_content() or ""
            assert "requires --run or --revision" in bare_pos_out
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")

            # --yes without --run, --revision, or --selective is rejected
            page.locator("#command-palette-input").fill("ord undo --yes")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "--yes requires --run, --revision, or --selective" in (
                page.locator("#command-output-pre").text_content() or ""
            )

            # --op with --yes (without --selective) is rejected
            page.locator("#command-palette-input").fill("ord undo --op op_91f3a8 --yes")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "--yes requires --run, --revision, or --selective" in (
                page.locator("#command-output-pre").text_content() or ""
            )

            # --selective without --op is rejected
            page.locator("#command-palette-input").fill("ord undo --selective")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "--selective requires --op" in (page.locator("#command-output-pre").text_content() or "")

            # --op with --selective, --yes, --force, --stat, --patch, --dry-run succeeds
            page.locator("#command-palette-input").fill(
                "ord undo --op op_91f3a8 --selective -y -f --stat -p --dry-run"
            )
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "Dry-run ready for #4092" in (page.locator("#command-output-pre").text_content() or "")

            # --parent validation: rejects 0, non-integer, and usage without --revision
            for bad_parent_cmd in (
                "ord undo --revision #4092 --parent 0",
                "ord undo --revision #4092 --parent abc",
                "ord undo --parent 1",
                "ord undo --revision",
                "ord undo --run 8f2a --exclude",
                "ord undo --op op_91f3a8 --exclude src/auth/cookie.rs",
                "ord undo --op op_91f3a8 src/auth/cookie.rs",
            ):
                page.locator("#command-palette-input").fill(bad_parent_cmd)
                page.locator("#command-run-btn").click()
                assert page.locator("#cmd-status-code").text_content() == "exit 1", (
                    f"Expected exit 1 for `{bad_parent_cmd}`"
                )

            # --revision (-r) with --parent, repeatable --exclude, and path-scoped positionals succeeds
            page.locator("#command-palette-input").fill(
                "ord undo -r #4092 --parent 1 --exclude src/auth/session.rs --exclude Cargo.toml --dry-run src/auth/cookie.rs"
            )
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "Dry-run ready for #4092" in (page.locator("#command-output-pre").text_content() or "")

            # Applying ord undo --revision #4092 --yes reverts #4092
            page.locator("#command-palette-input").fill("ord undo --revision #4092 --yes")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            assert "is-reverted" in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")

            # Empty submission returns consistent usage hint with exit 1
            page.locator("#command-palette-input").fill("")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "Usage: ord <" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "Usage: ord <")

            # Explicit help exits 0 with supported commands grouped by owning view and CLI-aligned examples
            page.locator("#command-palette-input").fill("help")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            help_out = page.locator("#command-output-pre").text_content() or ""
            assert "Supported ord commands:" in help_out and "ord diff" in help_out
            assert "ord log [--author <TEXT>]" in help_out
            assert "ord undo --run 8f2a --yes" in help_out
            assert "all|human|agent|bridge" not in help_out
            for expected_family in (
                "ord agent",
                "ord blame",
                "ord evolog",
                "ord git",
                "ord hosted",
                "ord key",
                "ord merge",
                "ord op",
                "ord provenance",
                "ord redo",
                "ord resolve",
            ):
                assert expected_family in help_out, f"Missing {expected_family!r} in help output"
            for expected_label in (
                "Working Copy",
                "Pull Requests",
                "Agent Guardrails",
                "Op Diff & Evolog",
                "Key Trust & Blame",
                "Hosted Policy Gates",
                "Conflict Resolver",
                "Git Bridge",
                "Rehearsal Matrix",
            ):
                assert expected_label in help_out, f"Missing view label {expected_label!r} in help output"

            # All 43 covered top-level commands from prototype_cli_coverage.py dispatch without Unknown command
            coverage = audit_cli_family_prototype_coverage(Path(__file__).resolve().parent)
            covered_verbs = sorted(coverage["covered"])
            assert len(covered_verbs) >= 43, f"Expected >= 43 covered verbs, got {len(covered_verbs)}"
            unknown_failures: list[str] = []
            for verb in covered_verbs:
                cmd = SAMPLE_ARGS_BY_VERB.get(verb, f"ord {verb}")
                result = page.evaluate(
                    """async (rawCmd) => {
                        const res = await window.OrdCommandRouter.dispatch(rawCmd, {
                            source: 'test-coverage',
                            logToDrawer: false,
                        });
                        return {
                            exitCode: res && typeof res.exitCode === 'number' ? res.exitCode : -1,
                            output: res && typeof res.output === 'string' ? res.output : '',
                            adapterName: res && res.adapterName ? res.adapterName : '',
                            adapterLabel: res && res.adapterLabel ? res.adapterLabel : '',
                        };
                    }""",
                    cmd,
                )
                if "Unknown command" in result["output"]:
                    unknown_failures.append(f"{cmd} -> {result['output']}")
            assert not unknown_failures, f"Covered commands returned Unknown command: {unknown_failures}"

            # Verify (verb, subcommand) specificity for `ord git`
            git_sparse_route = page.evaluate(
                "() => window.OrdCommandRouter.resolveRoute('git', ['sparse', 'list'])"
            )
            assert git_sparse_route["name"] == "working-copy", git_sparse_route
            assert git_sparse_route["label"] == "Working Copy", git_sparse_route

            for sub in ("sync", "mapping", "push", "colocate"):
                route = page.evaluate(
                    "(s) => window.OrdCommandRouter.resolveRoute('git', [s])",
                    sub,
                )
                assert route["label"] == "Git Bridge", f"ord git {sub} routed to {route}"
                assert route["matchKind"] == "subcommand", f"ord git {sub} expected subcommand route, got {route}"

            for removed_sub in ("status", "export"):
                removed_route = page.evaluate(
                    "(s) => window.OrdCommandRouter.resolveRoute('git', [s])",
                    removed_sub,
                )
                assert removed_route is None or removed_route["matchKind"] != "subcommand", (
                    f"Removed ord git {removed_sub} must not register a subcommand route: {removed_route}"
                )

            # Ensure git-bridge adapter is loaded before asserting dispatch outcomes
            page.wait_for_function(
                "() => { const a = window.OrdCommandRouter.getAdapter('git-bridge'); return a && typeof a.execute === 'function'; }"
            )

            def dispatch_git(raw_cmd: str) -> dict:
                return page.evaluate(
                    """(cmd) => {
                        const res = window.OrdCommandRouter.dispatch(cmd, {
                            source: 'test-git-routes',
                            skipCliLog: true,
                            silent: true,
                        });
                        return {
                            exitCode: res && typeof res.exitCode === 'number' ? res.exitCode : -1,
                            isError: Boolean(res && res.isError),
                            output: res && typeof res.output === 'string' ? res.output : '',
                        };
                    }""",
                    raw_cmd,
                )

            colocate_res = dispatch_git("ord git colocate")
            assert colocate_res["exitCode"] == 0 and not colocate_res["isError"], colocate_res
            assert ".ord/" in colocate_res["output"] and ".git/" in colocate_res["output"], colocate_res

            colocate_json_res = dispatch_git("ord git colocate --json")
            assert colocate_json_res["exitCode"] == 0 and not colocate_json_res["isError"], colocate_json_res
            colocate_payload = json.loads(colocate_json_res["output"])
            assert colocate_payload["command"] == "git colocate" and colocate_payload["ok"] is True, colocate_payload

            for help_cmd in ("ord git", "ord git --help"):
                help_res = dispatch_git(help_cmd)
                assert help_res["exitCode"] == 0 and not help_res["isError"], (help_cmd, help_res)
                assert "Usage: ord git <" in help_res["output"], (help_cmd, help_res)
                assert "colocate" in help_res["output"] and "sync" in help_res["output"], (help_cmd, help_res)
                assert "git-bridge:" not in help_res["output"], (help_cmd, help_res)

            for bad_git_cmd in ("ord git status", "ord git export", "ord git --json sync", "ord git bogus"):
                bad_res = dispatch_git(bad_git_cmd)
                assert bad_res["exitCode"] == 1 and bad_res["isError"] is True, (bad_git_cmd, bad_res)
                assert "Usage: ord git <" in bad_res["output"], (bad_git_cmd, bad_res)

            for valid_git_cmd in ("ord git sync", "ord git mapping --json", "ord git push --dry-run origin main", "ord git sparse list"):
                ok_res = dispatch_git(valid_git_cmd)
                assert ok_res["exitCode"] == 0 and not ok_res["isError"], (valid_git_cmd, ok_res)

            # ord log with --author <TEXT> substring routes to CLI adapter and filters entries
            page.locator("#command-palette-input").fill("ord log --author dan")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            dan_log_out = page.locator("#command-output-pre").text_content() or ""
            assert "#4092" in dan_log_out and "#4091" not in dan_log_out and "#4090" not in dan_log_out

            page.locator("#command-palette-input").fill("ord log --author refactor-bot")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            bot_log_out = page.locator("#command-output-pre").text_content() or ""
            assert "#4091" in bot_log_out and "#4092" not in bot_log_out and "#4090" not in bot_log_out

            # ord log with unknown dash-prefixed flags routes to CLI adapter and exits 1
            page.locator("#command-palette-input").fill("ord log --actor agent")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            actor_err_out = page.locator("#command-output-pre").text_content() or ""
            assert "error: unknown flag `--actor`" in actor_err_out
            assert "--author <TEXT>" in actor_err_out

            page.locator("#command-palette-input").fill("ord log --bogus-flag")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "error: unknown flag `--bogus-flag`" in (
                page.locator("#command-output-pre").text_content() or ""
            )

            assert not page_errors, f"Page errors: {page_errors}"
            assert not console_errors, f"Console errors: {console_errors}"
            page.close()

            _verify_workbench_cli_flags_hunk_sparse_and_proof_args(browser, port)
            _verify_pr_commands_on_working_copy(browser, port)
            _verify_router_undo_json_envelopes(browser, port)
            browser.close()


def _verify_workbench_cli_flags_hunk_sparse_and_proof_args(browser: object, port: int) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 900})  # type: ignore[attr-defined]
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )

    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")

    # 1. Working Copy proof verify verb button carries active bundle + trust anchors
    proof_btn = page.locator(".ord-verb-btn[data-ord-cmd^='ord proof verify ']")
    assert proof_btn.get_attribute("data-ord-cmd") == (
        "ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_8f2a9c41.ocp"
    )
    page.locator("#repo-selector").select_option("my-team/core-sdk@main")
    assert proof_btn.get_attribute("data-ord-cmd") == (
        "ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_2203c9e1.ocp"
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

    assert not page_errors, f"Page errors: {page_errors}"
    assert not console_errors, f"Console errors: {console_errors}"
    page.close()


def _verify_pr_commands_on_working_copy(browser: object, port: int) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})  # type: ignore[attr-defined]
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )

    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    page.wait_for_selector("#view-working-copy.is-active")

    # Simulate unloaded pr-workbench chunk with controllable OrdWorkbenchLoader
    page.evaluate(
        """() => {
            window.__savedPrAdapter = window.OrdCommandRouter.getAdapter('pr-workbench');
            window.OrdCommandRouter.registerAdapter('pr-workbench', {});
            window.__resolvePrChunk = null;
            window.OrdWorkbenchLoader = {
                loadChunk: function (name) {
                    return new Promise(function (resolve) {
                        if (name === 'pr-workbench') {
                            window.__resolvePrChunk = function () {
                                window.OrdCommandRouter.registerAdapter('pr-workbench', window.__savedPrAdapter);
                                resolve();
                            };
                        } else {
                            resolve();
                        }
                    });
                },
            };
        }"""
    )

    # Cold run: ord pr list shows transient loading message in #command-output-pre, then PR list output
    page.locator("#command-palette-input").fill("ord pr list")
    page.locator("#command-run-btn").click()
    assert "Loading PR workbench..." in (page.locator("#command-output-pre").text_content() or "")
    assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
    assert page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")
    assert page.evaluate("() => typeof window.__resolvePrChunk === 'function'")

    page.evaluate("() => window.__resolvePrChunk()")
    page.wait_for_function(
        "() => (document.getElementById('command-output-pre')?.textContent || '').includes('1786')"
    )
    cold_out = page.locator("#command-output-pre").text_content() or ""
    assert "1786" in cold_out and "Loading PR workbench..." not in cold_out, cold_out
    assert page.locator("#cmd-status-code").text_content() == "exit 0"
    assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
    assert page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")

    # Warm run: ord pr view 1786 updates #command-output-pre immediately and leaves #cli-drawer closed
    page.locator("#command-palette-input").fill("ord pr view 1786")
    page.locator("#command-run-btn").click()
    warm_out = page.locator("#command-output-pre").text_content() or ""
    assert "1786" in warm_out, f"Expected PR #1786 details in warm output, got: {warm_out}"
    assert page.locator("#cmd-status-code").text_content() == "exit 0"
    assert not page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")
    assert page.locator("#view-working-copy").evaluate("el => el.classList.contains('is-active')")

    assert not page_errors, f"Page errors: {page_errors}"
    assert not console_errors, f"Console errors: {console_errors}"
    page.close()


def _verify_router_undo_json_envelopes(browser: object, port: int) -> None:
    """Verify Working Copy undo emits canonical ordinality.cli.v1 envelopes when --json is passed."""
    page = browser.new_page(viewport={"width": 1280, "height": 800})  # type: ignore[attr-defined]
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )

    page.goto(f"http://127.0.0.1:{port}/index.html#working-copy", wait_until="load")
    page.wait_for_selector("#view-working-copy.is-active")

    def run_palette(cmd: str) -> tuple[str, str]:
        page.locator("#command-palette-input").fill(cmd)
        page.locator("#command-run-btn").click()
        out = (page.locator("#command-output-pre").text_content() or "").strip()
        status = (page.locator("#cmd-status-code").text_content() or "").strip()
        return out, status

    def parse_undo_env(cmd: str, expected_ok: bool) -> dict:
        out, status = run_palette(cmd)
        payload = json.loads(out)
        assert payload["schema"] == "ordinality.cli.v1", payload
        assert payload["command"] == "undo", payload
        assert payload["ok"] is expected_ok, payload
        assert status == ("exit 0" if expected_ok else "exit 1"), (cmd, status, payload)
        return payload

    dry_env = parse_undo_env("ord undo --dry-run --json", True)
    assert dry_env["data"]["schema"] == "pqvcs/undo/v1" and dry_env["data"]["dry_run"] is True

    missing_env = parse_undo_env("ord undo --op nonexistent --json", False)
    assert missing_env["error"]["kind"] == "target_not_found", missing_env

    refused_env = parse_undo_env("ord undo --run 8f2a --json", False)
    assert refused_env["error"]["kind"], refused_env

    arg_err_env = parse_undo_env("ord undo --bogus-flag --json", False)
    assert arg_err_env["error"]["kind"] == "invalid_argument", arg_err_env

    applied_env = parse_undo_env("ord undo --json", True)
    assert applied_env["data"]["schema"] == "pqvcs/undo/v1" and applied_env["data"]["dry_run"] is False

    # Plain text preserved when --json is omitted
    plain_out, plain_status = run_palette("ord undo --dry-run")
    assert plain_status == "exit 0" and not plain_out.startswith("{") and "Dry-run ready for" in plain_out

    assert not page_errors, f"Page errors: {page_errors}"
    assert not console_errors, f"Console errors: {console_errors}"
    page.close()


if __name__ == "__main__":
    run_verification()
    print("PASS: shared command router Working Copy verification passed.")
