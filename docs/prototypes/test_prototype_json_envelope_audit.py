#!/usr/bin/env python3
"""Unit tests for prototype CLI JSON envelope audit (`prototype_json_envelope_audit.py`)."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest

try:
    from docs.prototypes.prototype_content_audit import audit_json_envelopes
except ModuleNotFoundError:
    from prototype_content_audit import audit_json_envelopes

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

    def test_flags_supports_json_mismatch_with_rust_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            env_text = (PROTOTYPE_DIR / "cli-envelope.js").read_text(encoding="utf-8")
            drifted_env = env_text.replace(
                "    'split --patch': true",
                "    'split --patch': true,\n    'file show': true",
            )
            self.assertNotEqual(env_text, drifted_env)
            (tmp_dir / "cli-envelope.js").write_text(drifted_env, encoding="utf-8")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("supportsJson(file show) must be true" in str(e.get("error", "")) for e in report["errors"]),
                report["errors"],
            )

    def test_flags_invalid_command_tag_not_in_command_name_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "bad_cmd.js").write_text(
                "cliEnvelope('blame', { lines: [] });\n"
                "var x = { schema: 'ordinality.cli.v1', command: 'not-a-real-cmd', ok: true, data: {} };\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("invalid_cli_envelope_command", rules)
            self.assertIn("invalid_inline_cli_v1_command", rules)

    def test_flags_fabricated_wf_proof_json_in_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "HowItWorks.html").write_text(
                '<pre><code id="wf-proof-json">'
                '{"schema":"ordinality.cli.v1","command":"proof verify","ok":true,'
                '"data":{"bundle":"p.ocp","signature_profile":"ml-dsa","run_id":"r1","scope_match":true,"verified_offline":true}}'
                "</code></pre>",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any(
                    e.get("rule") == "html_json_envelope_schema" and "fabricated key" in str(e.get("error", ""))
                    for e in report["errors"]
                ),
                report["errors"],
            )

    def test_flags_passthrough_pr_and_adhoc_cli_envelope_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            shutil.copy(PROTOTYPE_DIR / "cli-envelope.js", tmp_dir / "cli-envelope.js")
            (tmp_dir / "index.html").write_text('<script src="./cli-envelope.js"></script>', encoding="utf-8")
            (tmp_dir / "drifted_calls.js").write_text(
                "emitPr('ord pr merge 1 --json', 'merge', { action: 'merge_refused', objects_written: 0 });\n"
                "emitPr('ord pr create --json', 'create', { planned_requests: ['main'] });\n"
                "buildRehearsePr({ objects_written: 0 });\n"
                "cliEnvelope('op log', { mutations_written: 0, read_only: true, recent_ops: 3 });\n"
                "cliEnvelope('agent policy', { warrant_scope: 'src/**', bundle_id: 'b1' });\n"
                "cliEnvelope(verb, { revision: rev, dry_run: true });\n"
                "var fallback = { schema: 'ordinality.cli.v1', command: verb, ok: true, data: { revision: rev } };\n",
                encoding="utf-8",
            )
            report = audit_json_envelopes(tmp_dir)
            self.assertFalse(report["passed"])
            rules = {err.get("rule") for err in report["errors"]}
            self.assertIn("passthrough_pr_payload_drift", rules)
            self.assertIn("adhoc_cli_envelope_schema_drift", rules)
            self.assertIn("unvalidated_dynamic_cli_envelope", rules)
            self.assertIn("unvalidated_inline_cli_v1_envelope", rules)

    def test_warranted_proof_commands_require_evaluation_time_and_warrant_flags(self) -> None:
        import sys

        repo_root = PROTOTYPE_DIR.parent.parent
        scripts_dir = str(repo_root / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import cli_contract_audit
        try:
            from docs.prototypes import prototype_content_audit
        except ModuleNotFoundError:
            import prototype_content_audit

        proto_global, proto_cmds = prototype_content_audit.load_ord_cli_schema()
        err_proto = prototype_content_audit.validate_ord_command(
            "ord proof verify .ord/proofs/agent-warrant-01.ocp --trust-anchors .ord/signers",
            proto_global,
            proto_cmds,
        )
        self.assertIsNotNone(err_proto)
        self.assertIn("--evaluation-time", str(err_proto))

        ok_proto = prototype_content_audit.validate_ord_command(
            "ord proof verify .ord/proofs/agent-warrant-01.ocp --trust-anchors .ord/signers --evaluation-time 1760000000",
            proto_global,
            proto_cmds,
        )
        self.assertIsNone(ok_proto)

        err_create = prototype_content_audit.validate_ord_command(
            "ord proof create --json",
            proto_global,
            proto_cmds,
            warranted=True,
        )
        self.assertIsNotNone(err_create)
        self.assertIn("--warrant", str(err_create))

        script_global, script_cmds = cli_contract_audit.load_ord_cli_schema()
        err_script = cli_contract_audit.validate_ord_command(
            "ord proof verify .ord/proofs/agent-warrant-01.ocp --trust-anchors .ord/signers",
            script_global,
            script_cmds,
        )
        self.assertIsNotNone(err_script)
        self.assertIn("--evaluation-time", str(err_script))

        ok_script = cli_contract_audit.validate_ord_command(
            "ord proof verify .ord/proofs/agent-warrant-01.ocp --trust-anchors .ord/signers --evaluation-time 1760000000",
            script_global,
            script_cmds,
        )
        self.assertIsNone(ok_script)


if __name__ == "__main__":
    unittest.main()
