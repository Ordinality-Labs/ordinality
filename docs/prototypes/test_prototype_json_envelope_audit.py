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
    from docs.prototypes.prototype_content_audit import audit_json_envelopes
    from docs.prototypes.prototype_json_envelope_audit import (
        RUST_CLI_METADATA_RS,
        parse_rust_unsupported_json_commands,
    )
except ModuleNotFoundError:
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

    def test_parses_real_rust_metadata_supports_json(self) -> None:
        unsupported = parse_rust_unsupported_json_commands(RUST_CLI_METADATA_RS)
        self.assertEqual(
            unsupported,
            ["completions", "git lfs", "git submodule", "split --patch", "split -p"],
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

    def test_flags_inline_clone_and_pull_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad.js").write_text(
                "cloneEnv.cliEnvelope('clone', { directory: 'repo', dry_run: true });\n"
                "pullEnv.cliEnvelope('pull', { repo: 'org/repo', fast_forward: true });\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("inline_clone_payload", rules)
            self.assertIn("inline_pull_payload", rules)

    def test_cli_drawer_clone_and_pull_handlers_emit_canonical_envelopes(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is required to execute prototype JS handlers")
        script = r"""
const fs = require('fs');
const vm = require('vm');
const env = require(process.argv[1]);
const drawerSrc = fs.readFileSync(process.argv[2], 'utf8');

const adapters = {};
const sandbox = {
  window: {
    OrdCliEnvelope: env,
    OrdCommandRouter: {
      registerAdapter(name, adapter) { adapters[name] = adapter; }
    }
  },
  document: { getElementById() { return null; } },
  navigator: {},
  Object, Array, String, Number, Boolean, JSON, Math, parseInt, isFinite
};
vm.runInNewContext(drawerSrc, sandbox);

const state = {
  activeView: 'action-log',
  data: { repo: { name: 'my-team/app-repo', branch: 'main' } }
};
sandbox.window.OrdCliDrawer.create({
  getState: () => state,
  announceAlert: () => {},
  announceStatus: () => {},
  appendCliLog: () => {},
  cliEnvelope: env.cliEnvelope,
  escapeHtml: (s) => String(s),
  evaluateProofBundle: () => null,
  formatActionStreamAnnouncement: () => '',
  getParkedCount: () => 0,
  getSelectedActionLogEntry: () => null,
  matchesActionLogFilters: () => true,
  preserveFocus: (fn) => fn()
});

const exec = adapters['cli-drawer'].execute;
const out = {
  cloneDefault: exec({ verb: 'clone', args: ['https://github.com/my-team/app-repo.git', '--json'], displayCmd: '$ ord clone' }),
  cloneFlags: exec({ verb: 'clone', args: ['https://github.com/my-team/app-repo.git', 'custom-dir', '--branch', 'dev', '--depth', '1', '--filter', 'blob:none', '--sparse', '--single-branch', '--recursive', '--json'], displayCmd: '$ ord clone' }),
  cloneDryJson: exec({ verb: 'clone', args: ['https://github.com/my-team/app-repo.git', '--dry-run', '--json'], displayCmd: '$ ord clone --dry-run --json' }),
  cloneDryText: exec({ verb: 'clone', args: ['https://github.com/my-team/app-repo.git', '--dry-run'], displayCmd: '$ ord clone --dry-run' }),
  pullDry: exec({ verb: 'pull', args: ['--dry-run', '--json'], displayCmd: '$ ord pull --dry-run --json' }),
  pullStack: exec({ verb: 'pull', args: ['--stack', '--dry-run', '--json'], displayCmd: '$ ord pull --stack --dry-run --json' }),
  pullRebase: exec({ verb: 'pull', args: ['--rebase', 'upstream', 'release', '--json'], displayCmd: '$ ord pull --rebase upstream release --json' })
};
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            [
                "node",
                "-e",
                script,
                str(PROTOTYPE_DIR / "cli-envelope.js"),
                str(PROTOTYPE_DIR / "cli-drawer.js"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        res = json.loads(proc.stdout)

        c_def = json.loads(res["cloneDefault"]["output"])
        self.assertEqual(res["cloneDefault"]["exitCode"], 0)
        self.assertTrue(c_def["ok"])
        self.assertEqual(c_def["data"]["schema"], "pqvcs/clone/v1")
        self.assertEqual(c_def["data"]["root"], "app-repo")
        self.assertIsNone(c_def["data"]["branch"])
        self.assertIsNone(c_def["data"]["depth"])
        self.assertIsNone(c_def["data"]["filter"])
        self.assertTrue(c_def["data"]["colocated"])
        for bad in ("directory", "dry_run", "network_writes"):
            self.assertNotIn(bad, c_def["data"])

        c_flg = json.loads(res["cloneFlags"]["output"])
        self.assertEqual(c_flg["data"]["root"], "custom-dir")
        self.assertEqual(c_flg["data"]["branch"], "dev")
        self.assertEqual(c_flg["data"]["depth"], 1)
        self.assertEqual(c_flg["data"]["filter"], "blob:none")
        self.assertTrue(c_flg["data"]["sparse"])
        self.assertTrue(c_flg["data"]["single_branch"])
        self.assertTrue(c_flg["data"]["recursive"])

        c_dry_json = json.loads(res["cloneDryJson"]["output"])
        self.assertEqual(res["cloneDryJson"]["exitCode"], 1)
        self.assertFalse(c_dry_json["ok"])
        self.assertEqual(c_dry_json["error"]["kind"], "invalid_argument")

        self.assertEqual(res["cloneDryText"]["exitCode"], 1)
        self.assertTrue(res["cloneDryText"]["isError"])
        self.assertIn("--dry-run", res["cloneDryText"]["output"])

        p_dry = json.loads(res["pullDry"]["output"])
        self.assertEqual(p_dry["data"]["schema"], "pqvcs/pull/v1")
        self.assertEqual(p_dry["data"]["action"], "fast_forward")
        self.assertTrue(p_dry["data"]["dry_run"])
        self.assertEqual(p_dry["data"]["remote"], "origin")
        self.assertEqual(p_dry["data"]["branch"], "main")
        self.assertEqual(p_dry["data"]["upstream"], "origin/main")
        self.assertIsNone(p_dry["data"]["revision"])
        for bad in ("repo", "fast_forward", "upstream_commits", "conflicts", "objects_written", "stack_branches"):
            self.assertNotIn(bad, p_dry["data"])

        p_stk = json.loads(res["pullStack"]["output"])
        self.assertEqual(p_stk["data"]["schema"], "pqvcs/pull/v1")
        self.assertEqual(p_stk["data"]["action"], "stack_rebase")
        self.assertEqual(p_stk["data"]["stack_branches"], ["main"])
        self.assertEqual(p_stk["data"]["rebased_count"], 0)
        self.assertEqual(p_stk["data"]["auto_resolved"], [])
        self.assertEqual(p_stk["data"]["pruned_branches"], [])
        self.assertEqual(p_stk["data"]["skipped_prune_branches"], [])

        p_reb = json.loads(res["pullRebase"]["output"])
        self.assertEqual(p_reb["data"]["action"], "rebase")
        self.assertFalse(p_reb["data"]["dry_run"])
        self.assertEqual(p_reb["data"]["remote"], "upstream")
        self.assertEqual(p_reb["data"]["branch"], "release")
        self.assertEqual(p_reb["data"]["upstream"], "upstream/release")


if __name__ == "__main__":
    unittest.main()
