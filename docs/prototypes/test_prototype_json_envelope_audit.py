#!/usr/bin/env python3
"""Unit tests for prototype CLI JSON envelope audit (`prototype_json_envelope_audit.py`)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

try:
    from docs.prototypes.browser_test_harness import serve_prototypes
    from docs.prototypes.prototype_content_audit import audit_json_envelopes
    from docs.prototypes.prototype_json_envelope_audit import (
        RUST_CLI_METADATA_RS,
        parse_rust_unsupported_json_commands,
    )
except ModuleNotFoundError:
    from browser_test_harness import serve_prototypes
    from prototype_content_audit import audit_json_envelopes
    from prototype_json_envelope_audit import (
        RUST_CLI_METADATA_RS,
        parse_rust_unsupported_json_commands,
    )

PROTOTYPE_DIR = Path(__file__).resolve().parent


class PrototypeJsonEnvelopeAuditTest(unittest.TestCase):
    def test_real_prototypes_pass_json_envelope_audit(self) -> None:
        report = audit_json_envelopes(PROTOTYPE_DIR)
        self.assertTrue(report["passed"], f"Expected prototype JSON envelope audit to pass: {report}")
        self.assertTrue(report["node_contract_checked"])
        self.assertEqual(report["error_count"], 0)

    def test_flags_invented_proof_draft_and_overlay_cap_mib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad.js").write_text(
                "var a = 'ord/proof-show/v1-draft';\n"
                "var b = { overlay_cap_mib: 64 };\n"
                "var c = JSON.stringify({ ok: true, command: 'git mapping', data: {} });\n"
                "appendCliLog('$ ord key trust k1', cliEnvelope('key list', []));\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("invented_proof_show_draft_schema", rules)
            self.assertIn("rehearse_overlay_cap_mib_unit_drift", rules)
            self.assertIn("unwrapped_cli_json_missing_schema", rules)
            self.assertIn("key_trust_logged_as_key_list", rules)

    def test_flags_variable_bound_payload_and_mixed_text_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_var.js").write_text(
                "function run() {\n"
                "  var payload = { command: 'ord save -p', revision: '#4093' };\n"
                "  var summary = 'Saved 1 hunk';\n"
                "  return summary + '\\n' + JSON.stringify(payload);\n"
                "}\n",
                encoding="utf-8",
            )
            (tmp_dir / "safe_clone.js").write_text(
                "function cloneValue(obj) {\n"
                "  var payload = { command: 'ord save -p' };\n"
                "  return JSON.parse(JSON.stringify(payload));\n"
                "}\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules_by_file = {(err.get("file"), err.get("rule")) for err in report["errors"]}
            self.assertIn(("bad_var.js", "mixed_text_and_json_stringify_output"), rules_by_file)
            self.assertIn(("bad_var.js", "unwrapped_cli_json_var_missing_schema"), rules_by_file)
            self.assertFalse(any(err.get("file") == "safe_clone.js" for err in report["errors"]))

    def test_flags_missing_cli_envelope_script_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text("<html></html>", encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(any("index.html must load cli-envelope.js" in e["error"] for e in report["errors"]))

    def test_flags_inline_agent_compare_promote_and_merge_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad.js").write_text(
                "ctx.cliEnvelope('agent compare', { base_aligned: true });\n"
                "ctx.cliEnvelope('agent promote', { winner_run_id: 'r1' });\n"
                "b.cliEnvelope('merge', { from_rehearsal: '.ord/plan.json', conflicts: 0 });\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("inline_agent_compare_payload", rules)
            self.assertIn("inline_agent_promote_payload", rules)
            self.assertIn("inline_merge_payload", rules)

    def test_flags_unwrapped_set_output_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "unwrapped.js").write_text(
                "setOutput('ord pr view 1', { forge: 'github', number: 1 });\n"
                "ctx.setOutput('ord pr reply 1', { forge: 'github', thread_id: 'c-1' });\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            bare_errs = [e for e in report["errors"] if e.get("rule") == "bare_pr_or_cmd_json_output"]
            self.assertEqual(len(bare_errs), 2, bare_errs)

    def test_flags_fabricated_proof_verify_contract_and_max_envelope_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "drifted.js").write_text(
                "var c = 'pqvcs/proof-verify/v1';\n"
                "var b = { max_envelope_bytes: 1048576 };\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("fabricated_proof_verify_contract", rules)
            self.assertIn("fabricated_max_envelope_bytes", rules)

    def test_flags_drifted_proof_verify_and_invented_doctor_fields_in_builder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8")
            drifted_env = env_text.replace(
                "var PROOF_VERIFY_CONTRACT = 'pqvcs/read-only-verifier-contract/v1';",
                "var PROOF_VERIFY_CONTRACT = 'pqvcs/drifted-verifier/v1';",
            ).replace(
                "schema: 'ordinality.doctor.v1',",
                "schema: 'ordinality.doctor.v1', strict: false, orphan_count: 0,",
            )
            (tmp_dir / "cli-envelope.js").write_text(drifted_env, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(report["node_contract_checked"])
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("proof verify contract mismatch" in m for m in messages), messages)
            self.assertTrue(any("doctor must not emit fabricated key strict" in m for m in messages), messages)
            self.assertTrue(any("doctor must not emit fabricated key orphan_count" in m for m in messages), messages)

    def test_flags_proof_verify_fabricated_keys_wrong_kind_non_array_scope_and_pascal_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text(
                '<script src="./cli-envelope.js"></script>\n'
                '<code id="wf-proof-json">{"schema":"ordinality.cli.v1","command":"proof verify","ok":true,'
                '"data":{"accepted":true,"code":"OK","bundle":"change.ocp","signature_profile":"mldsa87-strict",'
                '"run_id":"8f2a","scope_match":true,"verified_offline":true}}</code>\n'
                '<code id="wf-proof-refused">{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,'
                '"error":{"kind":"SCOPE_VIOLATION","message":"bad","code":"AcwScope","expected_scope":"charts/**"}}</code>\n',
                encoding="utf-8",
            )
            (tmp_dir / "bad_builders.js").write_text(
                "var err = { kind: 'DIGEST_MISMATCH', code: 'PccActionSignatureInvalid', next: 'AcwNotYetValid', undo: 'NeedsYes' };\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("proof_verify_fabricated_key", rules)
            self.assertIn("proof_verify_error_kind", rules)
            self.assertIn("proof_verify_refusal_code", rules)
            self.assertIn("proof_verify_expected_scope_type", rules)
            self.assertIn("fabricated_proof_verify_error_kind", rules)
            self.assertIn("pascal_case_refusal_code", rules)

    def test_flags_unlisted_command_tags_and_merge_refused_in_emit_pr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_tags.js").write_text(
                "var a = cliEnvelope('blame', { path: 'src/a.rs' });\n"
                "var b = env.cliErrorEnvelope('split -p', 'json_unsupported', 'no json');\n"
                "emitPr(cmd, 'merge', { forge: 'github', action: 'merge_refused', status: 'refused' });\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("unlisted_cli_envelope_command", rules)
            self.assertIn("merge_refused_in_success_envelope", rules)
            unlisted = [e for e in report["errors"] if e.get("rule") == "unlisted_cli_envelope_command"]
            self.assertEqual(len(unlisted), 2, unlisted)

    def test_flags_drifted_canonical_commands_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8")
            drifted_env = env_text.replace("'file annotate',", "'blame',", 1)
            (tmp_dir / "cli-envelope.js").write_text(drifted_env, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(report["node_contract_checked"])
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("missing Rust command(s): file annotate" in m for m in messages), messages)
            self.assertTrue(any("extra non-Rust command(s): blame" in m for m in messages), messages)

    def test_workbench_rehearse_refused_merge_and_blame_envelopes_playwright(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("playwright not installed")

        console_errors: list[str] = []
        page_errors: list[str] = []

        def parse_pr_output(text: str) -> dict:
            lines = text.strip().splitlines()
            body = "\n".join(lines[1:]) if lines and lines[0].startswith("$ ") else text.strip()
            env = json.loads(body)
            self.assertEqual(env.get("schema"), "ordinality.cli.v1")
            return env

        with serve_prototypes(PROTOTYPE_DIR) as port:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                page.on("pageerror", lambda err: page_errors.append(str(err)))

                def ensure_cli_drawer_open() -> None:
                    if not page.locator("#cli-drawer.is-open").is_visible():
                        page.locator("#toggle-cli-btn").click()

                # 1. Rehearse subcommands in pr-workbench-cli.js emit distinct canonical command tags
                page.goto(f"http://127.0.0.1:{port}/index.html#pr-workbench", wait_until="load")
                ensure_cli_drawer_open()
                for cmd, expected_tag in [
                    ("ord rehearse pairs --base main", "rehearse pairs"),
                    ("ord rehearse plan --base main", "rehearse plan"),
                    ("ord rehearse inventory", "rehearse inventory"),
                    ("ord rehearse pr 1786", "rehearse pr"),
                ]:
                    page.locator("#cli-command-input").fill(cmd)
                    page.locator("#cli-run-btn").click()
                    out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                    env = json.loads(out.strip())
                    self.assertEqual(env.get("schema"), "ordinality.cli.v1")
                    self.assertEqual(env.get("command"), expected_tag, f"{cmd}: {env}")
                    self.assertIs(env.get("ok"), True, f"{cmd}: {env}")

                # 2. Refused ord pr merge emits ok: false in both pr-workbench-cli.js and pr-workbench.js
                page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
                page.locator("#key-revoke-reason-input").fill("lost-device")
                page.locator('#key-trust-list [data-key-revoke="8f2a9c8f2a30"]').click()
                page.locator('.unified-header .nav-tab[data-view="pr-workbench"]').click()
                page.wait_for_selector("#view-pr-workbench.is-active")
                ensure_cli_drawer_open()
                page.locator("#cli-command-input").fill("ord pr merge 1786")
                page.locator("#cli-run-btn").click()
                cli_merge_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                cli_merge_env = json.loads(cli_merge_out.strip())
                self.assertEqual(cli_merge_env.get("schema"), "ordinality.cli.v1")
                self.assertEqual(cli_merge_env.get("command"), "pr merge")
                self.assertIs(cli_merge_env.get("ok"), False)
                self.assertTrue(cli_merge_env.get("error") and cli_merge_env["error"].get("kind") == "merge_refused")

                # Trigger pr-workbench.js runPreviewedCommand merge path directly
                page.evaluate("const btn = document.getElementById('pr-merge-btn'); btn.disabled = false; btn.click();")
                ui_merge_env = parse_pr_output(page.locator("#pr-cli-output-pre").text_content() or "")
                self.assertEqual(ui_merge_env.get("command"), "pr merge")
                self.assertIs(ui_merge_env.get("ok"), False)
                self.assertTrue(ui_merge_env.get("error") and ui_merge_env["error"].get("kind") == "merge_refused")

                # 3. All three blame entry points emit command: "file annotate"
                page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
                # 3a. view-trust-hosted-events.js (#blame-file-select change)
                page.locator("#blame-file-select").select_option("src/session/store.rs")
                ev_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                ev_env = json.loads(ev_out.strip())
                self.assertEqual(ev_env.get("command"), "file annotate")
                self.assertIs(ev_env.get("ok"), True)

                # 3b. view-trust-hosted-cli.js (CLI drawer `ord blame ...`)
                ensure_cli_drawer_open()
                page.locator("#cli-command-input").fill("ord blame src/auth/token.rs --json")
                page.locator("#cli-run-btn").click()
                cli_blame_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                cli_blame_env = json.loads(cli_blame_out.strip())
                self.assertEqual(cli_blame_env.get("command"), "file annotate")
                self.assertIs(cli_blame_env.get("ok"), True)

                # 3c. view-agent-ops.js (Op Diff path jump to blame)
                page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
                page.locator('#opdiff-path-stats button[data-opdiff-blame-path="src/session/store.rs"]').click()
                op_blame_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
                op_blame_env = json.loads(op_blame_out.strip())
                self.assertEqual(op_blame_env.get("command"), "file annotate")
                self.assertIs(op_blame_env.get("ok"), True)

                browser.close()

        self.assertEqual(console_errors, [])
        self.assertEqual(page_errors, [])

    def test_parses_real_rust_metadata_supports_json(self) -> None:
        unsupported = parse_rust_unsupported_json_commands(RUST_CLI_METADATA_RS)
        self.assertEqual(
            unsupported,
            ["agent", "completions", "git lfs", "git submodule", "split --patch", "split -p"],
        )

    def test_flags_synthetic_rust_metadata_added_unsupported_arm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            synthetic_meta = tmp_dir / "metadata.rs"
            meta_text = RUST_CLI_METADATA_RS.read_text(encoding="utf-8").replace(
                "Command::Tag(_) => true,",
                "Command::Tag(_) => false,",
            )
            synthetic_meta.write_text(meta_text, encoding="utf-8")
            report = audit_json_envelopes(tmp_dir, metadata_rs=synthetic_meta)
            self.assertFalse(report["passed"])
            self.assertTrue(report["node_contract_checked"])
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("supportsJson(tag) must be false" in m for m in messages), messages)

    def test_flags_synthetic_rust_metadata_removed_unsupported_arm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            synthetic_meta = tmp_dir / "metadata.rs"
            meta_text = RUST_CLI_METADATA_RS.read_text(encoding="utf-8").replace(
                "Command::Completions(_) => false,",
                "Command::Completions(_) => true,",
            )
            synthetic_meta.write_text(meta_text, encoding="utf-8")
            report = audit_json_envelopes(tmp_dir, metadata_rs=synthetic_meta)
            self.assertFalse(report["passed"])
            self.assertTrue(report["node_contract_checked"])
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("completions" in m for m in messages), messages)

    def test_flags_drifted_cli_envelope_reblocking_supported_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8").replace(
                "completions: true,",
                "completions: true,\n    'file show': true,\n    'hosted enable-sync': true,",
            )
            (tmp_dir / "cli-envelope.js").write_text(env_text, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(report["node_contract_checked"])
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("file show" in m for m in messages), messages)
            self.assertTrue(any("hosted enable-sync" in m for m in messages), messages)

    def test_view_trust_hosted_cli_handlers_emit_ok_true_envelopes(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is required to execute prototype JS handlers")
        script = r"""
const fs = require('fs');
const vm = require('vm');
const env = require(process.argv[1]);
const cliSrc = fs.readFileSync(process.argv[2], 'utf8');

const adapters = {};
const sandbox = {
  window: {
    OrdCliEnvelope: env,
    OrdCommandRouter: {
      registerAdapter(name, adapter) { adapters[name] = adapter; }
    }
  },
  document: { getElementById() { return null; } },
  Object, Array, String, Number, Boolean, JSON
};
vm.runInNewContext(cliSrc, sandbox);

const state = {
  selectedKeyShortId: 'bbbbbbbbbbbb',
  selectedHostedPreset: 'strict-evidence',
  selectedHostedRelease: 'policy-release-v4-draft.rec',
  hostedDisabledItems: {},
  data: {
    keyTrustBlame: {
      keys: [
        { short_id: 'aaaaaaaaaaaa', key_id: 'aaaaaaaaaaaaaaaa', label: 'dev-device', active_device: true, trusted: true, revoked: false, scope: 'global' },
        { short_id: 'bbbbbbbbbbbb', key_id: 'bbbbbbbbbbbbbbbb', label: 'ci-signer', active_device: false, trusted: true, revoked: false, scope: 'local' }
      ],
      blameFiles: {},
      provenanceByRevset: {}
    },
    hostedPolicy: {
      status: { enrolled: true, sync_enabled: true, target: 'refs/heads/main', active_policy_version: 3 },
      previewPresets: { 'strict-evidence': { target: 'refs/heads/main', preview_digest: 'sha384:abcd' } },
      policyReleases: [{ id: 'policy-release-v4-draft.rec', version: 4, activated: false }]
    }
  }
};

sandbox.window.OrdTrustHostedCli.register({
  getState: () => state,
  cliEnvelope: env.cliEnvelope,
  computeHostedPreviewDigest: () => 'sha384:abcd',
  renderKeyTrustBlame: () => {},
  renderHostedPolicy: () => {}
});

const trustExec = adapters['key-trust-blame'].execute;
const hostedExec = adapters['hosted-policy-gates'].execute;

const cases = [
  ['key rotate', () => trustExec({ verb: 'key', args: ['rotate', '--label', 'dev-next'] })],
  ['key revoke', () => trustExec({ verb: 'key', args: ['revoke', 'bbbbbbbbbbbb', '--reason', 'rotated'] })],
  ['key label', () => trustExec({ verb: 'key', args: ['label', 'bbbbbbbbbbbb', '--label', 'ci-v2'] })],
  ['key export', () => trustExec({ verb: 'key', args: ['export'] })],
  ['key trust', () => trustExec({ verb: 'key', args: ['trust', 'bbbbbbbbbbbb', '--local', '--json'] })],
  ['key untrust', () => trustExec({ verb: 'key', args: ['untrust', 'bbbbbbbbbbbb', '--json'] })],
  ['hosted enable-sync', () => hostedExec({ verb: 'hosted', args: ['enable-sync'] })],
  ['hosted disable-sync', () => hostedExec({ verb: 'hosted', args: ['disable-sync'] })],
  ['hosted enroll', () => hostedExec({ verb: 'hosted', args: ['enroll'] })],
  ['hosted unenroll', () => hostedExec({ verb: 'hosted', args: ['unenroll'] })],
  ['hosted trust-publisher', () => hostedExec({ verb: 'hosted', args: ['trust-publisher'] })]
];

const results = cases.map(([expectedCmd, run]) => {
  const res = run();
  const parsed = JSON.parse(res.output);
  return { expectedCmd, exitCode: res.exitCode, schema: parsed.schema, command: parsed.command, ok: parsed.ok, hasData: 'data' in parsed };
});
console.log(JSON.stringify(results));
"""
        proc = subprocess.run(
            [
                "node",
                "-e",
                script,
                str(PROTOTYPE_DIR / "cli-envelope.js"),
                str(PROTOTYPE_DIR / "view-trust-hosted-cli.js"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        results = json.loads(proc.stdout)
        self.assertEqual(len(results), 11)
        for item in results:
            self.assertEqual(item["exitCode"], 0, item)
            self.assertEqual(item["schema"], "ordinality.cli.v1", item)
            self.assertEqual(item["command"], item["expectedCmd"], item)
            self.assertIs(item["ok"], True, item)
            self.assertIs(item["hasData"], True, item)


if __name__ == "__main__":
    unittest.main()
