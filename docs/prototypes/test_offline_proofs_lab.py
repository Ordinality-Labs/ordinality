#!/usr/bin/env python3
"""Playwright end-to-end verification for the Interactive Offline Proofs Verification Lab."""

from __future__ import annotations

import argparse
from pathlib import Path
import unittest

from playwright.sync_api import sync_playwright

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes


def run_offline_proofs_e2e(screenshots_dir: Path | None = None) -> dict[str, object]:
    console_errors: list[str] = []
    page_errors: list[str] = []

    with serve_prototypes() as port:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
            page.wait_for_selector("#view-offline-proofs.is-active")

            # 0. Baseline checks: 1280x800 zero horizontal overflow & diagnosticOnly: true
            overflow_1280 = page.evaluate(
                "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
            )
            assert overflow_1280 <= 0, f"Horizontal overflow at 1280x800: {overflow_1280}px"

            verdict_initial = page.locator("#proof-detail-verdict").text_content().strip()
            assert verdict_initial == "ACCEPTED (EXIT 0)", f"Unexpected initial verdict: {verdict_initial}"

            json_text = page.locator("#proof-json-viewer").text_content()
            assert '"schema": "ordinality.cli.v1"' in json_text, "Missing ordinality.cli.v1 envelope"
            assert '"schema":"pqvcs/change-proof/v1"' in json_text or '"schema": "pqvcs/change-proof/v1"' in json_text, "Missing pqvcs/change-proof/v1 schema"
            assert '"diagnostic_only": true' in json_text, "Missing diagnostic_only: true"
            assert '"present_unverified"' in json_text, "Missing present_unverified evidence_statuses"
            assert '"sha384:' in json_text, "Missing sha384: digest prefix"

            envelope_check_text = page.locator('.proof-check-row[data-check-key="envelope"]').text_content() or ""
            assert "268,435,456" in envelope_check_text and "256 MiB" in envelope_check_text, (
                f"Expected 268,435,456 (256 MiB) envelope limit, got: {envelope_check_text}"
            )
            assert "1,048,576" not in envelope_check_text

            detail_cmd = page.locator("#proof-detail-cmd").text_content() or ""
            assert "--trust-anchors .ord/signers" in detail_cmd and "--evaluation-time" in detail_cmd, (
                f"Expected --trust-anchors and --evaluation-time in warranted proof cmd: {detail_cmd}"
            )

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "offline-proofs-accepted.png"), full_page=True)

            # 1. Fault Simulator: Out-of-scope path -> Re-verify Offline -> REFUSED (EXIT 1)
            page.click('#proof-fault-simulator .fault-chip[data-fault="scope"]')
            page.click("#rerun-proof-verify-btn")

            verdict_refused = page.locator("#proof-detail-verdict").text_content().strip()
            assert verdict_refused == "REFUSED (EXIT 1)", f"Expected REFUSED (EXIT 1), got {verdict_refused}"

            warrant_check = page.locator('.proof-check-row[data-check-key="warrantScope"]')
            assert "is-refused" in (warrant_check.get_attribute("class") or ""), "Warrant check should be refused"
            assert "REFUSED" in warrant_check.text_content(), "Warrant check badge should say REFUSED"

            json_refused = page.locator("#proof-json-viewer").text_content()
            assert '"ERR_ACW_SCOPE"' in json_refused, "first_refusal missing ERR_ACW_SCOPE"
            assert '"producer_status_claim": "refused"' in json_refused, "producer_status_claim should be refused"

            cli_text = page.locator("#cli-log-entries").text_content()
            assert (
                "ord proof verify --trust-anchors .ord/signers --evaluation-time 1797868330000 .ord/proofs/pcc_8f2a9c41.ocp --json"
                in cli_text
            ), f"Unexpected CLI log text: {cli_text}"
            assert "REFUSED (exit 1)" in cli_text

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "offline-proofs-refused.png"), full_page=True)

            # 2. Fault Simulator: Corrupt SHA-384 digest
            page.click("#reset-faults-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "ACCEPTED (EXIT 0)"

            page.click('#proof-fault-simulator .fault-chip[data-fault="digest"]')
            page.click("#rerun-proof-verify-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "REFUSED (EXIT 1)"
            assert '"ERR_PCC_DIGEST_MISMATCH"' in page.locator("#proof-json-viewer").text_content()

            # 3. Fault Simulator: Missing parent object -> INCOMPLETE (EXIT 3)
            page.click("#reset-faults-btn")
            page.click('#proof-fault-simulator .fault-chip[data-fault="parent"]')
            page.click("#rerun-proof-verify-btn")
            verdict_inc = page.locator("#proof-detail-verdict").text_content().strip()
            assert verdict_inc == "INCOMPLETE (EXIT 3)", f"Expected INCOMPLETE (EXIT 3), got {verdict_inc}"
            assert "INCOMPLETE (exit 3)" in (page.locator("#cli-log-entries").text_content() or "")
            json_inc = page.locator("#proof-json-viewer").text_content()
            assert '"missing_dependencies"' in json_inc and '"obj_parent_4a91e0c"' in json_inc
            assert '"producer_status_claim": "incomplete"' in json_inc

            page.click("#reset-faults-btn")

            # 4. Warrant Scope Path Tester: in-scope & out-of-scope immediate feedback + JSON highlight
            scope_input = page.locator("#scope-path-input")
            scope_input.fill("src/auth/token.rs")
            scope_res_in = page.locator("#scope-test-result").text_content().strip()
            assert "IN SCOPE" in scope_res_in, f"Expected IN SCOPE, got: {scope_res_in}"

            scope_input.fill("src/billing/charge.rs")
            scope_res_out = page.locator("#scope-test-result").text_content().strip()
            assert "OUT OF SCOPE" in scope_res_out and "ERR_ACW_SCOPE" in scope_res_out, (
                f"Expected OUT OF SCOPE with ERR_ACW_SCOPE, got: {scope_res_out}"
            )
            warrant_json_cls = (
                page.locator('#proof-json-viewer .json-field-btn[data-json-key="warrant_scope"]').get_attribute("class")
                or ""
            )
            assert "is-highlighted" in warrant_json_cls, "warrant_scope JSON field should be highlighted"

            # 5. Bidirectional checklist <-> JSON highlighting
            page.click('.proof-check-row[data-check-key="treeHash"]')
            tree_json_cls = (
                page.locator('#proof-json-viewer .json-field-btn[data-json-key="publication"]').get_attribute("class")
                or ""
            )
            assert "is-highlighted" in tree_json_cls, "publication JSON field should be highlighted on treeHash check click"

            page.click('#proof-json-viewer .json-field-btn[data-json-key="ids"]')
            sig_row_pressed = page.locator('.proof-check-row[data-check-key="signature"]').get_attribute("aria-pressed")
            assert sig_row_pressed == "true", "Clicking ids JSON field should highlight signature check"

            # 6. Local signer Untrust persists across pcc_8f2a9c41 and pcc_7c1b02e8 (agent-runner-04)
            page.click("#toggle-signer-trust-btn")
            assert "ord key untrust agent-runner-04" in page.locator("#cli-log-entries").text_content()
            assert page.locator("#proof-signer-trust-badge").text_content().strip() == "Untrusted"

            page.click("#rerun-proof-verify-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "REFUSED (EXIT 1)"
            assert '"ERR_PCC_ACTION_SIGNATURE_INVALID"' in page.locator("#proof-json-viewer").text_content()

            # Switch to pcc_7c1b02e8 (also signed by agent-runner-04)
            page.click('#proof-bundles-list button[data-proof-id="pcc_7c1b02e8"]')
            assert page.locator("#proof-signer-trust-badge").text_content().strip() == "Untrusted"
            page.click("#rerun-proof-verify-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "REFUSED (EXIT 1)"
            assert '"ERR_PCC_ACTION_SIGNATURE_INVALID"' in page.locator("#proof-json-viewer").text_content()

            # Switch to pcc_1b049a12 (signed by human-local-4092, still trusted)
            page.click('#proof-bundles-list button[data-proof-id="pcc_1b049a12"]')
            assert page.locator("#proof-signer-trust-badge").text_content().strip() == "Trusted"
            page.click("#rerun-proof-verify-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "ACCEPTED (EXIT 0)"

            # Restore trust for agent-runner-04 on pcc_8f2a9c41
            page.click('#proof-bundles-list button[data-proof-id="pcc_8f2a9c41"]')
            page.click("#toggle-signer-trust-btn")
            assert "ord key trust agent-runner-04" in page.locator("#cli-log-entries").text_content()
            page.click("#rerun-proof-verify-btn")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "ACCEPTED (EXIT 0)"

            # 7. Cross-links: Change ID -> #action-log with matching revision, Git Bridge -> #git-bridge
            page.click("#proof-link-change-id")
            page.wait_for_selector("#view-action-log.is-active")
            assert page.locator("#inspector-action-id").text_content().strip() == "#4091"
            assert page.locator("#inspector-action-title").text_content().strip() == "Agent Run #8f2a"

            # Return to Offline Proofs and click Git Bridge link
            page.click('button.nav-tab[data-view="offline-proofs"]')
            page.wait_for_selector("#view-offline-proofs.is-active")
            page.click("#proof-link-git-bridge")
            page.wait_for_selector("#view-git-bridge.is-active")
            assert "ord-change-3e90" in page.locator("#inspector-subtitle").text_content()

            # 8. Verify interactive controls count inside #view-offline-proofs
            page.click('button.nav-tab[data-view="offline-proofs"]')
            page.wait_for_selector("#view-offline-proofs.is-active")
            interactive_counts = page.evaluate(
                """() => {
                    const root = document.getElementById('view-offline-proofs');
                    const metaInteractive = document.querySelectorAll('#proof-detail-meta button, #proof-detail-meta a').length;
                    const checkButtons = document.querySelectorAll('#proof-checks-list button.proof-check-row').length;
                    const jsonButtons = document.querySelectorAll('#proof-json-viewer button.json-field-btn').length;
                    return {
                        totalInteractive: root.querySelectorAll('button, a, input').length,
                        metaInteractive,
                        checkButtons,
                        jsonButtons,
                    };
                }"""
            )
            assert interactive_counts["metaInteractive"] >= 7, interactive_counts
            assert interactive_counts["checkButtons"] == 5, interactive_counts
            assert interactive_counts["jsonButtons"] >= 8, interactive_counts

            # 8b. History Bundles (.ordb) air-gapped transfer mode E2E
            page.click("#proof-mode-ordb-btn")
            page.wait_for_selector("#proof-ordb-center:not(.is-hidden)")
            assert page.locator("#proof-mode-ordb-btn").get_attribute("aria-pressed") == "true"
            assert "is-hidden" in (page.locator("#proof-ocp-center").get_attribute("class") or "")

            overflow_ordb = page.evaluate(
                "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
            )
            assert overflow_ordb <= 0, f"Horizontal overflow in .ordb mode at 1280x800: {overflow_ordb}px"

            assert page.locator("#ordb-bundles-count").text_content().strip() == "3"
            assert page.locator("#ordb-detail-title").text_content().strip() == "release-v2.4.ordb"
            assert page.locator("#ordb-detail-verdict").text_content().strip() == "VERIFIED (EXIT 0)"

            refs_text = page.locator("#ordb-refs-tbody").text_content() or ""
            assert "feat/auth-v2 -> incoming/feat/auth-v2" in refs_text, refs_text
            assert "v2.4.0-rc1" in refs_text and "(Trusted)" in refs_text, refs_text

            ordb_json_list = page.locator("#ordb-json-viewer").text_content() or ""
            assert '"command": "bundle list-refs"' in ordb_json_list, ordb_json_list
            assert '"version": "ordinality-bundle/v2"' in ordb_json_list, ordb_json_list

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "ordb-trusted-bundle.png"), full_page=False)

            # Multi-tip --revision targeting enables only when --branch is set
            assert page.locator("#ordb-revision-select").is_disabled(), "--revision should be disabled when --branch is empty"
            page.fill("#ordb-branch-input", "review/release-2.4")
            assert not page.locator("#ordb-revision-select").is_disabled(), "--revision should be enabled for multi-tip bundle when --branch is set"
            page.select_option("#ordb-revision-select", "ord-chg-8e10c7")
            page.check("#ordb-import-no-tags")
            page.check("#ordb-import-force")
            import_cmd_preview = page.locator("#ordb-import-cmd-preview").text_content() or ""
            assert "--branch review/release-2.4" in import_cmd_preview and "--revision ord-chg-8e10c7" in import_cmd_preview, import_cmd_preview
            assert "--no-tags" in import_cmd_preview and "--force" in import_cmd_preview, import_cmd_preview

            page.click("#ordb-simulate-import-btn")
            assert "IMPORTED (exit 0)" in (page.locator("#ordb-action-feedback").text_content() or "")
            assert "ord bundle import release-v2.4.ordb" in (page.locator("#cli-log-entries").text_content() or "")

            page.click("#ordb-reverify-btn")
            ordb_json_verify = page.locator("#ordb-json-viewer").text_content() or ""
            assert '"command": "bundle verify"' in ordb_json_verify, ordb_json_verify
            assert "ord bundle verify release-v2.4.ordb --trusted-only --json" in (page.locator("#cli-log-entries").text_content() or "")

            # Untrusted signer bundle: blocked until --allow-untrusted or Trust Key
            page.click('#ordb-bundles-list button[data-ordb-id="agent-auth-handoff.ordb"]')
            assert page.locator("#ordb-detail-verdict").text_content().strip() == "UNTRUSTED (EXIT 1)"
            assert not page.locator("#ordb-flag-allow-untrusted").is_disabled()
            page.click("#ordb-simulate-import-btn")
            assert "IMPORT REFUSED (exit 1)" in (page.locator("#ordb-action-feedback").text_content() or "")

            page.click("#ordb-flag-allow-untrusted")
            assert "--allow-untrusted" in (page.locator("#ordb-import-cmd-preview").text_content() or "")
            page.click("#ordb-simulate-import-btn")
            assert "IMPORTED (exit 0)" in (page.locator("#ordb-action-feedback").text_content() or "")

            page.locator("#ordb-signers-list .ordb-trust-key-btn").first.click()
            assert page.locator("#ordb-detail-verdict").text_content().strip() == "VERIFIED (EXIT 0)"
            assert "ord key import .ord/signers/contractor-ws-02.pub --local --yes" in (page.locator("#cli-log-entries").text_content() or "")

            # Revoked signer bundle: fail-closed, --allow-untrusted disabled
            page.click('#ordb-bundles-list button[data-ordb-id="untrusted-vendor.ordb"]')
            assert page.locator("#ordb-detail-verdict").text_content().strip() == "REVOKED (EXIT 1)"
            assert page.locator("#ordb-flag-allow-untrusted").is_disabled(), "--allow-untrusted must be disabled for revoked signers"
            page.click("#ordb-simulate-import-btn")
            assert "IMPORT REFUSED (exit 1)" in (page.locator("#ordb-action-feedback").text_content() or "")
            page.click("#ordb-reverify-btn")
            assert '"revoked_signer"' in (page.locator("#ordb-json-viewer").text_content() or "")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "ordb-revoked-bundle.png"), full_page=False)

            # + Create builder: ord bundle create
            page.click("#ordb-create-toggle-btn")
            page.fill("#ordb-create-revset", "main..airgap-patch")
            page.fill("#ordb-create-output", "airgap-patch.ordb")
            page.check("#ordb-create-no-tags")
            create_preview = page.locator("#ordb-create-cmd-preview").text_content() or ""
            assert create_preview == "ord bundle create main..airgap-patch --output airgap-patch.ordb --no-tags --json", create_preview

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "ordb-create-builder.png"), full_page=False)

            page.click("#ordb-create-submit-btn")
            assert page.locator("#ordb-bundles-count").text_content().strip() == "4"
            assert page.locator("#ordb-detail-title").text_content().strip() == "airgap-patch.ordb"
            assert "ord bundle create main..airgap-patch --output airgap-patch.ordb --no-tags --json" in (page.locator("#cli-log-entries").text_content() or "")

            # Switch back to Change Proofs (.ocp) cleanly
            page.click("#proof-mode-ocp-btn")
            page.wait_for_selector("#proof-ocp-center:not(.is-hidden)")
            assert page.locator("#proof-detail-verdict").text_content().strip() == "ACCEPTED (EXIT 0)"

            # 9. Verify shared OrdCliBuilders PR #7361 defaults, --no-auto-repo refusal, ms timestamps, and subcommand routing
            precondition_checks = page.evaluate(
                """() => ({
                    pccMaxBytes: window.OrdCliBuilders.PCC_MAX_BYTES,
                    defaultEvalTime: window.OrdCliBuilders.DEFAULT_EVALUATION_TIME,
                    resolvedEvalTime: window.OrdCliBuilders.resolveEvaluationTime({ recordedAt: '2026-12-21T15:52:10Z' }),
                    autoRepoVerify: window.OrdCliBuilders.validateProofVerifyInvocation('ord proof verify .ord/proofs/pcc_8f2a9c41.ocp', { acwId: 'acw_4092_8f2a' }),
                    noAutoRepo: window.OrdCliBuilders.validateProofVerifyInvocation('ord proof verify --no-auto-repo .ord/proofs/pcc_8f2a9c41.ocp', { acwId: 'acw_4092_8f2a' }),
                    explicitAnchorsDefaultTime: window.OrdCliBuilders.validateProofVerifyInvocation('ord proof verify --trust-anchors .ord/signers .ord/proofs/pcc_8f2a9c41.ocp', { acwId: 'acw_4092_8f2a' }),
                    windowRefusal: window.OrdCliBuilders.validateProofVerifyInvocation('ord proof verify --evaluation-time 1797868000000 .ord/proofs/pcc_8f2a9c41.ocp', { acwId: 'acw_4092_8f2a', warrantNotBefore: 1797868330000, warrantExpiry: 1797871930000 }),
                    undoHuman: window.OrdCliBuilders.evaluateUndoRunInvocation('ord undo --run 8f2a'),
                    undoJsonNoYes: window.OrdCliBuilders.evaluateUndoRunInvocation('ord undo --run 8f2a --json'),
                    undoJsonWithYes: window.OrdCliBuilders.evaluateUndoRunInvocation('ord undo --run 8f2a --yes --json'),
                })"""
            )
            assert precondition_checks["pccMaxBytes"] == 268435456, precondition_checks
            assert precondition_checks["defaultEvalTime"] == 1797868330000, precondition_checks
            assert precondition_checks["resolvedEvalTime"] == "1797868330000", precondition_checks
            assert precondition_checks["autoRepoVerify"]["exitCode"] == 0
            assert precondition_checks["autoRepoVerify"]["autoDiscoveredRepo"] is True
            assert precondition_checks["autoRepoVerify"]["evaluationTime"] > 1_000_000_000_000
            assert precondition_checks["noAutoRepo"]["exitCode"] == 1
            assert precondition_checks["noAutoRepo"]["code"] == "ERR_PCC_ACTION_SIGNATURE_INVALID"
            assert precondition_checks["noAutoRepo"]["field"] == "authorization.signature"
            assert "trust anchors are required" in precondition_checks["noAutoRepo"]["hint"]
            assert precondition_checks["explicitAnchorsDefaultTime"]["exitCode"] == 0
            assert precondition_checks["explicitAnchorsDefaultTime"]["evaluationTime"] > 1_000_000_000_000
            assert precondition_checks["windowRefusal"]["code"] == "ERR_ACW_NOT_YET_VALID"
            assert "[1797868330000, 1797871930000] ms" in precondition_checks["windowRefusal"]["hint"]
            assert precondition_checks["undoHuman"]["requiresConfirmation"] is True
            assert precondition_checks["undoJsonNoYes"]["exitCode"] == 1
            assert precondition_checks["undoJsonNoYes"]["code"] == "confirmation_required"
            assert precondition_checks["undoJsonWithYes"]["status"] == "execute"

            # 10. Verify live proof subcommand routing in CLI drawer and home workbench
            page.locator("#toggle-cli-btn").click()
            def run_drawer(cmd: str) -> tuple[str, str]:
                page.locator("#cli-command-input").fill(cmd)
                page.locator("#cli-run-btn").click()
                entry = page.locator("#cli-log-entries .cli-entry").first
                return (entry.locator(".cli-entry-out").text_content() or "").strip(), (entry.get_attribute("data-exit-code") or "")

            drawer_verify_out, drawer_verify_code = run_drawer("ord proof verify .ord/proofs/pcc_8f2a9c41.ocp")
            assert drawer_verify_code == "0" and "ACCEPTED (EXIT 0)" in drawer_verify_out, (drawer_verify_code, drawer_verify_out)
            drawer_no_auto_out, drawer_no_auto_code = run_drawer("ord proof verify --no-auto-repo .ord/proofs/pcc_8f2a9c41.ocp")
            assert drawer_no_auto_code == "1" and "ERR_PCC_ACTION_SIGNATURE_INVALID" in drawer_no_auto_out, (drawer_no_auto_code, drawer_no_auto_out)
            drawer_show_out, drawer_show_code = run_drawer("ord proof show .ord/proofs/pcc_8f2a9c41.ocp --json")
            assert drawer_show_code == "0" and '"command":"proof show"' in drawer_show_out and '"diagnostic_only":true' in drawer_show_out, (drawer_show_code, drawer_show_out)
            for sub_cmd, needle in (
                ("ord proof create", "proof create"),
                ("ord proof warrant", "proof warrant"),
                ("ord proof protect", "proof protect"),
            ):
                sub_out, sub_code = run_drawer(sub_cmd)
                assert sub_code == "0" and needle in sub_out and "static preview" in sub_out, (sub_cmd, sub_code, sub_out)
            bad_out, bad_code = run_drawer("ord proof unknown")
            assert bad_code == "2" and "create|warrant|verify|protect|show" in bad_out, (bad_code, bad_out)

            # Verify home workbench surface routing as well
            page.locator("#close-cli-btn").click()
            page.click('button.nav-tab[data-view="working-copy"]')
            page.wait_for_selector("#view-working-copy.is-active")
            def run_wb(cmd: str) -> tuple[str, str]:
                page.locator("#command-palette-input").fill(cmd)
                page.locator("#command-palette-form button[type='submit']").click()
                return (page.locator("#command-output-pre").text_content() or "").strip(), (page.locator("#cmd-status-code").text_content() or "").strip()

            wb_verify_out, wb_verify_code = run_wb("ord proof verify .ord/proofs/pcc_8f2a9c41.ocp")
            assert wb_verify_code == "exit 0" and "Proof OK (offline)" in wb_verify_out, (wb_verify_code, wb_verify_out)
            wb_no_auto_out, wb_no_auto_code = run_wb("ord proof verify --no-auto-repo .ord/proofs/pcc_8f2a9c41.ocp")
            assert wb_no_auto_code == "exit 1" and "ERR_PCC_ACTION_SIGNATURE_INVALID" in wb_no_auto_out, (wb_no_auto_code, wb_no_auto_out)
            wb_show_out, wb_show_code = run_wb("ord proof show .ord/proofs/pcc_8f2a9c41.ocp --json")
            assert wb_show_code == "exit 0" and '"command":"proof show"' in wb_show_out and '"diagnostic_only":true' in wb_show_out, (wb_show_code, wb_show_out)
            for sub_cmd, needle in (
                ("ord proof create", "proof create"),
                ("ord proof warrant", "proof warrant"),
                ("ord proof protect", "proof protect"),
            ):
                sub_out, sub_code = run_wb(sub_cmd)
                assert sub_code == "exit 0" and needle in sub_out and "static preview" in sub_out, (sub_cmd, sub_code, sub_out)
            wb_bad_out, wb_bad_code = run_wb("ord proof")
            assert wb_bad_code == "exit 2" and "create|warrant|verify|protect|show" in wb_bad_out, (wb_bad_code, wb_bad_out)

            browser.close()

    assert not console_errors, f"Console errors: {console_errors}"
    assert not page_errors, f"Page errors: {page_errors}"
    return interactive_counts


class OfflineProofsLabTest(unittest.TestCase):
    def test_offline_proofs_interactive_lab_end_to_end(self) -> None:
        counts = run_offline_proofs_e2e(screenshots_dir=None)
        self.assertEqual(counts["checkButtons"], 5)
        self.assertGreaterEqual(counts["jsonButtons"], 8)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Offline Proofs interactive lab Playwright E2E test.")
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args, remaining = parser.parse_known_args()
    if args.screenshots_dir is not None:
        result = run_offline_proofs_e2e(screenshots_dir=args.screenshots_dir)
        print("E2E PASSED:", result)
    else:
        unittest.main(argv=[__file__, *remaining])
