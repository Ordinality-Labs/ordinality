#!/usr/bin/env python3
"""Playwright verification for shared OrdCommandRouter Working Copy behavior."""

from __future__ import annotations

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

            # Empty submission returns consistent usage hint with exit 1
            page.locator("#command-palette-input").fill("")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "Usage: ord <" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "Usage: ord <")

            # Explicit help exits 0 with supported commands grouped by owning view
            page.locator("#command-palette-input").fill("help")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 0"
            help_out = page.locator("#command-output-pre").text_content() or ""
            assert "Supported ord commands:" in help_out and "ord diff" in help_out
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

            for sub in ("sync", "mapping", "push", "status", "export", "colocate"):
                route = page.evaluate(
                    "(s) => window.OrdCommandRouter.resolveRoute('git', [s])",
                    sub,
                )
                assert route["label"] == "Git Bridge", f"ord git {sub} routed to {route}"

            assert not page_errors, f"Page errors: {page_errors}"
            assert not console_errors, f"Console errors: {console_errors}"
            page.close()

            _verify_workbench_cli_flags_hunk_sparse_and_proof_args(browser, port)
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

    assert not page_errors, f"Page errors: {page_errors}"
    assert not console_errors, f"Console errors: {console_errors}"
    page.close()


if __name__ == "__main__":
    run_verification()
    print("PASS: shared command router Working Copy verification passed.")
