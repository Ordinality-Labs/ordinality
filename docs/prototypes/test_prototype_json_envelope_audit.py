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


if __name__ == "__main__":
    unittest.main()
