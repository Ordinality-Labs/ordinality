#!/usr/bin/env python3
"""Regression tests for inner `ord proof verify --json` validation in site and CLI contract audits."""

from __future__ import annotations

import json
from pathlib import Path
import site as py_site
import sys
import tempfile
import unittest

import site_audit_try


class ProofVerifyAuditContractTest(unittest.TestCase):
    def test_site_audit_rejects_fabricated_keys_wrong_kind_non_array_scope_and_pascal_code(self) -> None:
        fabricated_accepted = {
            "schema": "ordinality.cli.v1",
            "command": "proof verify",
            "ok": True,
            "data": {
                "accepted": True,
                "code": "OK",
                "bundle": "change.ocp",
                "signature_profile": "composite-mldsa87-p384",
                "run_id": "8f2a",
                "scope_match": True,
                "verified_offline": True,
            },
        }
        errs = site_audit_try._validate_cli_v1_envelope(fabricated_accepted, "test-accepted")
        self.assertTrue(any("fabricated proof verify key 'bundle'" in e for e in errs), errs)
        self.assertTrue(any("fabricated proof verify key 'signature_profile'" in e for e in errs), errs)
        self.assertTrue(any("contract" in e for e in errs), errs)

        bad_refusal = {
            "schema": "ordinality.cli.v1",
            "command": "proof verify",
            "ok": False,
            "error": {
                "kind": "SCOPE_VIOLATION",
                "message": "out of scope",
                "contract": "pqvcs/read-only-verifier-contract/v1",
                "accepted": False,
                "status": "refused",
                "code": "AcwScope",
                "field": "warrant.scope",
                "next_action": "narrow-change-or-reissue",
                "expected_scope": "charts/**",
                "evidence": {
                    k: {"status": "verified"}
                    for k in (
                        "repository",
                        "proposal",
                        "policy",
                        "warrant",
                        "authorization",
                        "integration",
                        "durability",
                        "publication",
                    )
                },
                "missing_dependencies": [],
                "resource_budget": {},
                "evaluation_time": 1797868330,
                "input": {},
            },
        }
        ref_errs = site_audit_try._validate_cli_v1_envelope(bad_refusal, "test-refusal")
        self.assertTrue(any("error.kind must be 'proof_refused'" in e for e in ref_errs), ref_errs)
        self.assertTrue(any("canonical ERR_PCC_*/ERR_ACW_*" in e for e in ref_errs), ref_errs)
        self.assertTrue(any("expected_scope must be a JSON array" in e for e in ref_errs), ref_errs)

    def test_cli_contract_json_rejects_proof_verify_drift_and_pascal_codes(self) -> None:
        repo_root_str = str(site_audit_try.REPO_ROOT.resolve())
        if repo_root_str not in sys.path:
            py_site.addsitedir(repo_root_str)
        from scripts.cli_contract_json import audit_json_and_wire_contracts, load_json_contract

        contract = load_json_contract(site_audit_try.REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            html_file = tmp_dir / "bad.html"
            html_file.write_text(
                '<pre><code>'
                + json.dumps(
                    {
                        "schema": "ordinality.cli.v1",
                        "command": "proof verify",
                        "ok": False,
                        "error": {
                            "kind": "SCOPE_VIOLATION",
                            "message": "bad",
                            "code": "AcwNotYetValid",
                            "expected_scope": "charts/**",
                            "bundle": "change.ocp",
                        },
                    }
                )
                + "</code></pre>",
                encoding="utf-8",
            )
            js_file = tmp_dir / "bad.js"
            js_file.write_text(
                "var x = { code: 'PccActionSignatureInvalid', undo: 'NeedsYes' };\n",
                encoding="utf-8",
            )
            report = audit_json_and_wire_contracts(tmp_dir, [html_file, js_file], contract)
            rules = {e.get("rule") for e in report["errors"]}
            self.assertIn("proof_verify_fabricated_key", rules)
            self.assertIn("proof_verify_error_kind", rules)
            self.assertIn("proof_verify_refusal_code", rules)
            self.assertIn("proof_verify_expected_scope_type", rules)
            self.assertIn("pascal_case_refusal_code", rules)


if __name__ == "__main__":
    unittest.main()
