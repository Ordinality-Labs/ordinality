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
        parse_rust_hosted_enums,
        parse_rust_hosted_inner_schemas,
        parse_rust_unsupported_json_commands,
    )
except ModuleNotFoundError:
    from prototype_content_audit import audit_json_envelopes
    from prototype_json_envelope_audit import (
        RUST_CLI_METADATA_RS,
        parse_rust_hosted_enums,
        parse_rust_hosted_inner_schemas,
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
  selectedProvenanceRevset: 'main..@',
  selectedHostedPreset: 'strict-evidence',
  selectedHostedRelease: 'policy-release-v4-draft.rec',
  hostedDisabledItems: {},
  data: {
    keyTrustBlame: {
      keys: [
        { short_id: 'aaaaaaaaaaaa', key_id: 'aaaaaaaaaaaaaaaa1111222233334444', label: 'dev-device', active_device: true, trusted: true, in_repository: true, revoked: false, revocation_reason: null, scope: 'global' },
        { short_id: 'bbbbbbbbbbbb', key_id: 'bbbbbbbbbbbbbbbb5555666677778888', label: 'ci-signer', active_device: false, trusted: true, in_repository: true, revoked: false, revocation_reason: null, scope: 'local' }
      ],
      blameFiles: {},
      provenanceByRevset: {
        'main..@': {
          revset: 'main..@',
          verified_offline: true,
          advisory_note: "Git author fields and Git trailers are advisory claims until verified offline by 'ord verify' or 'ord proof verify'.",
          human_signers: [
            { key_short: 'aaaaaaaaaaaa', label: 'dev-device', revisions: 2, files: ['src/auth/token.rs'] }
          ],
          agent_runs: [
            { run_prefix: 'dc1b867b', workload: 'local:coder', revisions: 1, files: ['tests/auth/ttl.rs'] }
          ]
        }
      }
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
  ['provenance', () => trustExec({ verb: 'provenance', args: ['main..@', '--format', 'json'] })],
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
  return { expectedCmd, exitCode: res.exitCode, schema: parsed.schema, command: parsed.command, ok: parsed.ok, hasData: 'data' in parsed, data: parsed.data };
});
const textTrust = trustExec({ verb: 'key', args: ['trust', 'bbbbbbbbbbbb', '--local'] }).output;
const textUntrust = trustExec({ verb: 'key', args: ['untrust', 'bbbbbbbbbbbb'] }).output;
console.log(JSON.stringify({ results, textTrust, textUntrust }));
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
        payload = json.loads(proc.stdout)
        results = payload["results"]
        self.assertEqual(len(results), 12)
        by_cmd = {}
        for item in results:
            self.assertEqual(item["exitCode"], 0, item)
            self.assertEqual(item["schema"], "ordinality.cli.v1", item)
            self.assertEqual(item["command"], item["expectedCmd"], item)
            self.assertIs(item["ok"], True, item)
            self.assertIs(item["hasData"], True, item)
            by_cmd[item["expectedCmd"]] = item["data"]

        prov = by_cmd["provenance"]
        self.assertEqual(
            set(prov.keys()),
            {"revset", "verification", "warnings", "advisory_note", "summary", "human_signers", "agent_runs"},
        )
        self.assertNotIn("provenance", prov)
        self.assertEqual(prov["revset"], "main..@")
        self.assertEqual(prov["verification"]["status"], "verified")
        self.assertIsInstance(prov["verification"]["operations"], int)
        self.assertIsInstance(prov["verification"]["signers"], int)
        self.assertIsInstance(prov["verification"]["objects"], int)
        self.assertIsInstance(prov["verification"]["unknown_kind_objects"], int)
        self.assertIsInstance(prov["verification"]["unrecovered_tail_bytes"], int)
        self.assertIsInstance(prov["warnings"], list)
        self.assertIsInstance(prov["advisory_note"], str)
        self.assertEqual(prov["summary"]["total_revisions"], 3)
        self.assertEqual(prov["summary"]["human_revisions"], 2)
        self.assertEqual(prov["summary"]["agent_revisions"], 1)
        self.assertEqual(prov["summary"]["human_signers"], 1)
        self.assertEqual(prov["summary"]["agent_runs"], 1)
        hs0 = prov["human_signers"][0]
        self.assertEqual(
            set(hs0.keys()),
            {
                "key_id", "key_id_prefix", "is_local_device", "label", "trusted",
                "revoked", "revocation_reason", "trust_status", "revision_count",
                "changed_files", "revisions",
            },
        )
        self.assertIsInstance(hs0["revisions"], list)
        self.assertEqual(len(hs0["revisions"]), 2)
        ar0 = prov["agent_runs"][0]
        self.assertEqual(
            set(ar0.keys()),
            {
                "run_id", "run_id_prefix", "key_id", "key_id_prefix", "workload",
                "delegator", "revision_count", "changed_files", "revisions",
            },
        )
        self.assertEqual(
            set(ar0["delegator"].keys()),
            {"key_id", "key_id_prefix", "label", "trusted", "revoked", "revocation_reason", "trust_status"},
        )

        trust = by_cmd["key trust"]
        self.assertEqual(set(trust.keys()), {"key_id", "scope", "trusted", "label", "installed_in_repository"})
        self.assertIsInstance(trust["key_id"], str)
        self.assertEqual(trust["scope"], "local")
        self.assertIs(trust["trusted"], True)
        self.assertIsInstance(trust["installed_in_repository"], bool)

        untrust = by_cmd["key untrust"]
        self.assertEqual(set(untrust.keys()), {"key_id", "scope", "trusted"})
        self.assertIsInstance(untrust["key_id"], str)
        self.assertIsInstance(untrust["scope"], str)
        self.assertIs(untrust["trusted"], False)

        rotate = by_cmd["key rotate"]
        self.assertEqual(
            set(rotate.keys()),
            {"key_id", "previous_key_id", "archive_entry", "label", "scope", "installed_in_repository", "key_store_dir"},
        )
        self.assertNotIn("active_key", rotate)
        self.assertIsInstance(rotate["key_id"], str)
        self.assertIsInstance(rotate["installed_in_repository"], bool)
        self.assertIsInstance(rotate["key_store_dir"], str)

        revoke = by_cmd["key revoke"]
        self.assertEqual(set(revoke.keys()), {"key_id", "scope", "revoked", "reason"})
        self.assertNotIn("label", revoke)
        self.assertIsInstance(revoke["key_id"], str)
        self.assertIsInstance(revoke["scope"], str)
        self.assertIs(revoke["revoked"], True)
        self.assertEqual(revoke["reason"], "rotated")

        label = by_cmd["key label"]
        self.assertEqual(set(label.keys()), {"key_id", "label", "scope"})
        self.assertIsInstance(label["key_id"], str)
        self.assertEqual(label["label"], "ci-v2")
        self.assertIsInstance(label["scope"], str)

        self.assertTrue(payload["textTrust"].startswith("trusted bbbbbbbbbbbb ("))
        self.assertTrue(payload["textUntrust"].startswith("untrusted bbbbbbbbbbbb ("))

    def test_flags_inline_provenance_and_key_mutation_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8").replace(
                "reason: optVal(s.reason) };",
                "reason: optVal(s.reason), label: 'drifted' };",
            )
            (tmp_dir / "cli-envelope.js").write_text(env_text, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_trust.js").write_text(
                "cliEnvelope('provenance', { revset: 'main..@', provenance: {} });\n"
                "cliEnvelope('key rotate', { active_key: 'abc' });\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("inline_provenance_payload", rules)
            self.assertIn("inline_key_mutation_payload", rules)
            self.assertIn("drifted_key_rotate_active_key", rules)
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("key revoke must not emit label" in m for m in messages), messages)

    def test_parses_rust_hosted_enums_and_inner_schemas(self) -> None:
        enums = parse_rust_hosted_enums()
        self.assertEqual(
            enums["TransferKind"],
            ["policy-distribution", "witness-operations", "evidence-retention", "review-sharing"],
        )
        self.assertIn("enrolled-reader", enums["HostedGrant"])
        self.assertIn("audit-reader", enums["HostedGrant"])
        self.assertIn("accepted-proof-bytes", enums["EvidenceClass"])
        self.assertEqual(enums["SyncHealth"], ["never-synced", "synced", "unavailable"])

        schemas = parse_rust_hosted_inner_schemas()
        self.assertEqual(schemas["hosted preview"], "ordinality.hosted-enrollment-preview.v1")
        self.assertEqual(schemas["hosted policy-import"], "ordinality.hosted-policy-import.v1")
        self.assertEqual(schemas["hosted policy-pull"], "ordinality.hosted-policy-import.v1")
        self.assertEqual(schemas["hosted login"], "ordinality.hosted-login.v1")
        self.assertEqual(schemas["hosted proof-push"], "ordinality.hosted-proof-push.v1")
        self.assertEqual(schemas["hosted sync-status"], "ordinality.hosted-sync-status.v1")

    def test_flags_hosted_policy_pull_schema_and_snake_case_enum_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8").replace(
                "'hosted policy-pull': 'ordinality.hosted-policy-import.v1'",
                "'hosted policy-pull': 'ordinality.hosted-policy-pull.v1'",
            )
            (tmp_dir / "cli-envelope.js").write_text(env_text, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_hosted.js").write_text(
                "var g = ['enrolled_reader', 'policy_distribution', 'accepted_proof_bytes'];\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("invented_hosted_policy_pull_schema", rules)
            self.assertIn("hosted_snake_case_enum_drift", rules)
            self.assertIn("hosted_runtime_contract", rules)

    def test_view_trust_hosted_cli_hosted_subcommands_and_preview_flag_validation(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is required to execute prototype JS handlers")
        script = r"""
const fs = require('fs'), vm = require('vm'), env = require(process.argv[1]);
const cliSrc = fs.readFileSync(process.argv[2], 'utf8');
const adapters = {};
const sandbox = {
  window: { OrdCliEnvelope: env, OrdCommandRouter: { registerAdapter(name, a) { adapters[name] = a; } } },
  document: { getElementById() { return null; } },
  Object, Array, String, Number, Boolean, JSON
};
vm.runInNewContext(cliSrc, sandbox);

const state = {
  selectedKeyShortId: 'bbbbbbbbbbbb', selectedProvenanceRevset: 'main..@',
  selectedHostedPreset: 'strict-evidence', selectedHostedRelease: 'policy-release-v4-draft.rec', hostedDisabledItems: {},
  data: {
    keyTrustBlame: { keys: [], blameFiles: {}, provenanceByRevset: {} },
    hostedPolicy: {
      status: {
        enrolled: true, sync_enabled: true, target: 'refs/heads/main',
        team: '00112233445566778899aabbccddeeff', repository: '112233445566778899aabbccddeeff00',
        active_policy_version: 3, last_sync: 'synced', credentials_present: true, identity: 'dev@ordinality.dev'
      },
      previewPresets: {
        'strict-evidence': {
          target: 'refs/heads/main', team: '00112233445566778899aabbccddeeff',
          repository: '112233445566778899aabbccddeeff00', authority_journal: '2233445566778899aabbccddeeff0011',
          target_log: '33445566778899aabbccddeeff001122', trusted_policy_publisher: 'a'.repeat(96),
          witness_roster_digest: 'b'.repeat(96), preview_digest: 'c'.repeat(96),
          requested_grants: ['enrolled-reader', 'policy-publisher'],
          transfer_choices: ['policy-distribution', 'witness-operations'],
          evidence_classes: ['enrollment-metadata', 'accepted-proof-bytes'],
          retention_days: 90, cancellation_export_days: 14
        }
      },
      policyReleases: [
        { id: 'policy-release-v4-draft.rec', version: 4, policy_id: 'd'.repeat(96), digest: 'e'.repeat(96), activated: false, rules: ['require-witness-quorum=2/3'] }
      ]
    }
  }
};

sandbox.window.OrdTrustHostedCli.register({
  getState: () => state, cliEnvelope: env.cliEnvelope, computeHostedPreviewDigest: () => 'c'.repeat(96),
  renderKeyTrustBlame: () => {}, renderHostedPolicy: () => {}
});

const hostedExec = adapters['hosted-policy-gates'].execute;
const barePreview = hostedExec({ verb: 'hosted', args: ['preview', '--json'] });
const bundlePreview = hostedExec({ verb: 'hosted', args: ['preview', '--from-bundle', 'enrollment-bundle.txt', '--json'] });
const explicitPreview = hostedExec({
  verb: 'hosted',
  args: [
    'preview', '--team', '00112233445566778899aabbccddeeff', '--authority-journal', '2233445566778899aabbccddeeff0011',
    '--target-log', '33445566778899aabbccddeeff001122', '--target', 'refs/heads/main',
    '--trusted-policy-publisher', 'a'.repeat(96), '--grant', 'enrolled-reader', '--transfer', 'policy-distribution',
    '--evidence', 'enrollment-metadata', '--retention-ms', '7776000000', '--cancellation-export-ms', '1209600000',
    '--witness-roster-digest', 'b'.repeat(96), '--json'
  ]
});
const cmds = [
  ['status', ['status', '--json']], ['policy-import', ['policy-import', 'policy-release-v4-draft.rec', '--dry-run', '--json']],
  ['policy-pull', ['policy-pull', '--json']], ['login', ['login', '--json']],
  ['proof-push', ['proof-push', '--json']], ['sync-status', ['sync-status', '--json']], ['logout', ['logout', '--json']]
].map(([sub, args]) => {
  const res = hostedExec({ verb: 'hosted', args });
  return { sub, exitCode: res.exitCode, parsed: JSON.parse(res.output) };
});

console.log(JSON.stringify({
  barePreview: { exitCode: barePreview.exitCode, parsed: JSON.parse(barePreview.output) },
  bundlePreview: { exitCode: bundlePreview.exitCode, parsed: JSON.parse(bundlePreview.output) },
  explicitPreview: { exitCode: explicitPreview.exitCode, parsed: JSON.parse(explicitPreview.output) },
  cmds
}));
"""
        proc = subprocess.run(
            ["node", "-e", script, str(PROTOTYPE_DIR / "cli-envelope.js"), str(PROTOTYPE_DIR / "view-trust-hosted-cli.js")],
            capture_output=True, text=True, check=True,
        )
        out = json.loads(proc.stdout)
        self.assertNotEqual(out["barePreview"]["exitCode"], 0)
        self.assertIs(out["barePreview"]["parsed"]["ok"], False)
        self.assertEqual(out["barePreview"]["parsed"]["error"]["kind"], "cli_error")
        self.assertIn("--from-bundle", out["barePreview"]["parsed"]["error"]["message"])

        for label in ("bundlePreview", "explicitPreview"):
            res = out[label]
            self.assertEqual(res["exitCode"], 0, res)
            self.assertIs(res["parsed"]["ok"], True, res)
            data = res["parsed"]["data"]
            self.assertEqual(data["schema"], "ordinality.hosted-enrollment-preview.v1")
            self.assertEqual(len(data["preview_digest"]), 96)
            self.assertIn("retention_ms", data["retention"])
            self.assertNotIn("retention_days", data)

        by_sub = {item["sub"]: item for item in out["cmds"]}
        self.assertEqual(by_sub["policy-pull"]["parsed"]["data"]["schema"], "ordinality.hosted-policy-import.v1")
        self.assertNotIn("active_policy_version", by_sub["status"]["parsed"]["data"])
        self.assertNotIn("authenticated", by_sub["login"]["parsed"]["data"])
        self.assertNotIn("pushed_proofs", by_sub["proof-push"]["parsed"]["data"])
        self.assertNotIn("local_policy_version", by_sub["sync-status"]["parsed"]["data"])
        self.assertIs(by_sub["logout"]["parsed"]["data"]["logged_out"], True)

    def test_pr_workbench_cli_handlers_emit_canonical_pr_and_rehearse_pr_envelopes(self) -> None:
        if not shutil.which("node"):
            self.skipTest("node is required to execute prototype JS handlers")
        script = r"""
const fs = require('fs');
const vm = require('vm');
const env = require(process.argv[1]);
const fixturesSrc = fs.readFileSync(process.argv[2], 'utf8');
const cliSrc = fs.readFileSync(process.argv[3], 'utf8');

const sandbox = { window: { OrdCliEnvelope: env }, Object, Array, String, Number, Boolean, JSON };
sandbox.globalThis = sandbox.window;
vm.runInNewContext(fixturesSrc, sandbox);
vm.runInNewContext(cliSrc, sandbox);

const repoData = sandbox.window.ORD_PR_FIXTURES_BY_REPO['my-team/app-repo@main'];
const forge = repoData.forges.github;
let lastOutput = '';
let lastAnnouncement = '';
const ctrl = sandbox.window.OrdPrWorkbenchCli.create({
  getRepoData: () => repoData,
  getForge: () => forge,
  getSelectedPr: () => forge.items[0],
  getDefaultProof: () => ({ path: '.ord/proofs/pcc_8f2a9c41.ocp' }),
  relDiffPath: (s) => String(s || '').replace(/^[A-Z]\s+/, ''),
  setOutput: (_cmd, body) => { lastOutput = body; },
  announce: (msg) => { lastAnnouncement = msg; },
  renderAllPr: () => {}
});

function run(cmd) {
  lastOutput = '';
  lastAnnouncement = '';
  ctrl.executeCommand(cmd);
  return { env: JSON.parse(lastOutput), announcement: lastAnnouncement };
}

console.log(JSON.stringify({
  rehearsePr: run('ord rehearse pr 1786'),
  prList: run('ord pr list'),
  prView: run('ord pr view 1786'),
  prChecks: run('ord pr checks 1786'),
  prMerge: run('ord pr merge 1786 --squash --dry-run'),
  prCheckout: run('ord pr checkout 1786 --dry-run')
}));
"""
        proc = subprocess.run(
            [
                "node",
                "-e",
                script,
                str(PROTOTYPE_DIR / "cli-envelope.js"),
                str(PROTOTYPE_DIR / "pr-fixtures.js"),
                str(PROTOTYPE_DIR / "pr-workbench-cli.js"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)

        rpr = out["rehearsePr"]["env"]
        self.assertEqual(rpr["command"], "rehearse pr")
        self.assertIs(rpr["ok"], True)
        self.assertIn("`ord rehearse pr` is deprecated; use `ord pr view` instead.", rpr["data"]["warnings"])
        self.assertIn("ord pr view", out["rehearsePr"]["announcement"])
        for key in ("state", "author", "base_ref", "head_ref", "head_oid", "url", "body", "draft", "diff"):
            self.assertIn(key, rpr["data"])
        for bad in ("read_only", "clean_merge", "conflicts", "objects_written", "summary"):
            self.assertNotIn(bad, rpr["data"])

        plist = out["prList"]["env"]
        self.assertEqual(plist["command"], "pr list")
        self.assertEqual(set(plist["data"].keys()), {"forge", "repo", "state", "requests"})
        self.assertGreater(len(plist["data"]["requests"]), 0)
        self.assertEqual(
            set(plist["data"]["requests"][0].keys()),
            {"number", "title", "state", "author", "base_ref", "head_ref", "head_oid", "url"},
        )

        pview = out["prView"]["env"]
        self.assertEqual(pview["command"], "pr view")
        self.assertEqual(
            set(pview["data"].keys()),
            {"forge", "repo", "number", "title", "state", "author", "base_ref", "head_ref", "head_oid", "url", "body", "draft", "diff"},
        )

        pchecks = out["prChecks"]["env"]
        self.assertEqual(pchecks["command"], "pr checks")
        self.assertEqual(set(pchecks["data"].keys()), {"forge", "repo", "number", "summary", "checks"})
        self.assertEqual(pchecks["data"]["summary"]["summary"], "pass")
        self.assertEqual(set(pchecks["data"]["checks"][0].keys()), {"name", "state", "bucket", "url", "job_id", "run_id"})

        pmerge = out["prMerge"]["env"]
        self.assertEqual(pmerge["command"], "pr merge")
        self.assertEqual(
            set(pmerge["data"].keys()),
            {"forge", "repo", "number", "method", "delete_branch", "auto", "queue", "dry_run", "command"},
        )
        self.assertEqual(pmerge["data"]["method"], "squash")
        self.assertIs(pmerge["data"]["dry_run"], True)

        pco = out["prCheckout"]["env"]
        self.assertEqual(pco["command"], "pr checkout")
        self.assertEqual(
            set(pco["data"].keys()),
            {"forge", "repo", "number", "dry_run", "isolated", "workspace", "workspace_path", "colocated_synced", "warnings", "command"},
        )

    def test_flags_drifted_pr_builders_and_fabricated_pr_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8").replace(
                "forge: String(s.forge || 'github'), repo: String(s.repo || ''), state: String(s.state || 'open'),",
                "forge: String(s.forge || 'github'), repo: String(s.repo || ''), state: String(s.state || 'open'), prs: [],",
            )
            (tmp_dir / "cli-envelope.js").write_text(env_text, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_pr.js").write_text(
                "var x = { action: 'merge_dry_run', target_base: 'main', clean_merge: true, colocated_sync: 'planned' };\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("fabricated_pr_payload_keys", rules)
            messages = [str(err.get("error", "")) for err in report["errors"]]
            self.assertTrue(any("pr list must not emit fabricated key prs" in m for m in messages), messages)


if __name__ == "__main__":
    unittest.main()
