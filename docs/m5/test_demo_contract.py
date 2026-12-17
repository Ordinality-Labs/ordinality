#!/usr/bin/env python3
"""Contract and harness self-tests for M5-0.1."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "docs" / "m5"))

import demo_contract  # noqa: E402

MANIFEST_PATH = REPO / "docs" / "m5" / "demo-contract-manifest.json"
DOC_PATH = REPO / "docs" / "m5" / "demo-contract.md"
RUNNER_PATH = REPO / "docs" / "m5" / "demo_contract.py"
SH_PATH = REPO / "scripts" / "m5-demo-contract.sh"
PS1_PATH = REPO / "scripts" / "m5-demo-contract.ps1"


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


class ContractManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()

    def test_manifest_identity_and_budget(self) -> None:
        self.assertEqual(self.manifest["schema"], demo_contract.CONTRACT_SCHEMA)
        self.assertEqual(self.manifest["task"], "M5-0.1")
        self.assertEqual(self.manifest["status"], "frozen-review-oracle")
        self.assertEqual(self.manifest["timeBudgetSeconds"], demo_contract.TIME_BUDGET_SECONDS)

    def test_six_required_steps_in_order(self) -> None:
        steps = self.manifest["steps"]
        self.assertEqual([step["id"] for step in steps], [1, 2, 3, 4, 5, 6])
        self.assertTrue(all(step["required"] for step in steps))
        self.assertIn("fresh repository", steps[0]["name"])
        self.assertIn("positive in-scope", steps[1]["name"])
        self.assertIn("proof-producing", steps[2]["name"])
        self.assertIn("fresh-process", steps[3]["name"])
        self.assertIn("out-of-scope refusal", steps[4]["name"])
        self.assertIn("network unavailable", steps[5]["name"])

    def test_actor_and_warrant_scope(self) -> None:
        actor = self.manifest["actor"]
        self.assertEqual(actor["agentName"], "demo")
        self.assertEqual(actor["positivePath"], demo_contract.ALLOWED_PATH)
        self.assertEqual(actor["outOfScopePath"], demo_contract.OUT_OF_SCOPE_PATH)
        refusal = self.manifest["steps"][4]["expectedRefusal"]
        self.assertEqual(refusal["code"], "ERR_ACW_SCOPE")
        self.assertEqual(refusal["field"], "warrant.paths")
        self.assertEqual(refusal["path"], demo_contract.OUT_OF_SCOPE_PATH)
        self.assertEqual(refusal["expected_scope"], [demo_contract.ALLOWED_PATH])

    def test_evidence_and_zero_mutation_fields_match_runner(self) -> None:
        step4 = self.manifest["steps"][3]
        self.assertEqual(tuple(step4["evidenceCategories"]), demo_contract.EVIDENCE_CATEGORIES)
        zero = self.manifest["zeroMutationFields"]
        self.assertEqual(tuple(zero["durableAcceptance"]), demo_contract.ZERO_DURABLE_FIELDS)
        self.assertEqual(tuple(zero["gitPublication"]), demo_contract.ZERO_GIT_FIELDS)

    def test_wire_schemas_match_runner(self) -> None:
        wires = self.manifest["wireContracts"]
        self.assertEqual(wires["proofBundle"], "pqvcs/change-proof/v1")
        self.assertEqual(wires["agentChangeWarrant"], "pqvcs/agent-change-warrant/v1")
        self.assertEqual(wires["proofCreateResult"], demo_contract.CREATE_SCHEMA)
        self.assertEqual(wires["proofRefusal"], demo_contract.REFUSAL_SCHEMA)
        self.assertEqual(wires["proofVerifyResult"], demo_contract.VERIFY_SCHEMA)
        self.assertEqual(wires["harnessResult"], demo_contract.RESULT_SCHEMA)

    def test_no_committed_key_or_nonce_literals(self) -> None:
        manifest_text = MANIFEST_PATH.read_text(encoding="utf-8")
        runner_text = RUNNER_PATH.read_text(encoding="utf-8")
        for forbidden in ("BEGIN PRIVATE KEY", "BEGIN ML-DSA", "hard-coded nonce"):
            self.assertNotIn(forbidden, manifest_text)
            self.assertNotIn(forbidden, runner_text)


class HarnessValidationTests(unittest.TestCase):
    def valid_refusal(self) -> dict:
        return {
            "schema": demo_contract.REFUSAL_SCHEMA,
            "accepted": False,
            "code": "ERR_ACW_SCOPE",
            "field": "warrant.paths",
            "path": demo_contract.OUT_OF_SCOPE_PATH,
            "rule": "canonical-path-coverage",
            "expected_scope": [demo_contract.ALLOWED_PATH],
            "next_action": demo_contract.EXPECTED_NEXT_ACTION,
            "evidence": {
                "repository": {"status": "verified"},
                "proposal": {"status": "verified"},
                "policy": {"status": "verified"},
                "warrant": {"status": "refused"},
                "authorization": {"status": "not_checked"},
                "integration": {"status": "not_checked"},
                "durability": {"status": "not_checked"},
                "publication": {"status": "not_checked"},
            },
        }

    def test_expected_refusal_is_accepted(self) -> None:
        demo_contract.validate_refusal(self.valid_refusal())

    def test_wrong_refusal_code_fails_closed(self) -> None:
        refusal = self.valid_refusal()
        refusal["code"] = "ERR_ACW_ONE_USE"
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.validate_refusal(refusal)
        self.assertEqual(raised.exception.code, "ERR_M5_NEGATIVE_REFUSAL")

    def test_success_shaped_refusal_fails_closed(self) -> None:
        refusal = self.valid_refusal()
        refusal["proof_path"] = ".sor/proofs/fake.ocp"
        with self.assertRaises(demo_contract.HarnessFailure):
            demo_contract.validate_refusal(refusal)

    def test_zero_mutation_comparison(self) -> None:
        before = {
            "ordinal_head_revision": "revision-a",
            "save_operations": 1,
            "proof_tree_digest": "digest-a",
            "object_tree_digest": "objects-a",
            "git_head": "git-a",
            "git_refs_digest": "refs-a",
            "git_commit_count": 2,
            "git_mapping_digest": "mapping-a",
            "git_export_operations": 1,
            "operation_type_counts": {"save": 1, "git export": 1},
        }
        after = dict(before)
        after["operation_type_counts"] = {
            "save": 1,
            "git export": 1,
            "run end": 1,
        }
        self.assertEqual(
            demo_contract.assert_zero_mutations(before, after),
            {"durable_acceptance": [], "git_publication": []},
        )
        after["operation_type_counts"]["snapshot"] = 1
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")
        del after["operation_type_counts"]["snapshot"]
        after["operation_type_counts"]["save"] = 2
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")
        after["operation_type_counts"]["save"] = 1
        after["git_commit_count"] = 3
        with self.assertRaises(demo_contract.HarnessFailure) as raised:
            demo_contract.assert_zero_mutations(before, after)
        self.assertEqual(raised.exception.code, "ERR_M5_ZERO_MUTATION")


class HarnessArtifactTests(unittest.TestCase):
    def test_scripts_exist_and_reference_runner(self) -> None:
        shell = SH_PATH.read_text(encoding="utf-8")
        powershell = PS1_PATH.read_text(encoding="utf-8")
        self.assertIn("docs/m5/demo_contract.py", shell)
        self.assertIn("docs/m5/demo_contract.py", powershell)
        self.assertIn("set -euo pipefail", shell)
        self.assertIn('$ErrorActionPreference = "Stop"', powershell)

    def test_embedded_agent_helper_is_valid_python(self) -> None:
        compile(demo_contract.AGENT_HELPER, "agent_action.py", "exec")

    def test_text_artifacts_use_lf_and_portable_relative_paths(self) -> None:
        for path in (MANIFEST_PATH, DOC_PATH, RUNNER_PATH, SH_PATH, PS1_PATH):
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())
        self.assertNotIn("docs\\m5", SH_PATH.read_text(encoding="utf-8"))

    def test_documentation_freezes_required_contract_terms(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        for required in (
            "ERR_ACW_SCOPE",
            "zero-mutation",
            "network access actually removed",
            "production_evidence: false",
            "300-second",
            "twelve-section capsule",
            ".m5*",
        ):
            self.assertIn(required, text)

    def test_self_test_mode_passes_and_is_not_product_evidence(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "--mode", "self-test", "--json"],
            cwd=REPO,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["schema"], demo_contract.RESULT_SCHEMA)
        self.assertTrue(result["passed"])
        self.assertFalse(result["production_evidence"])
        self.assertEqual(result["negative_code"], "ERR_ACW_SCOPE")
        self.assertEqual(result["zero_mutations"], {"durable_acceptance": [], "git_publication": []})
        self.assertTrue(result["offline_identical"])
        self.assertEqual(
            sorted(result["initial_state"]),
            ["authoritative_revision", "authoritative_tree", "policy_digest", "repository_id"],
        )
        self.assertEqual([step["step"] for step in result["steps"]], [1, 2, 3, 4, 5, 6])
        self.assertLessEqual(result["elapsed_seconds"], demo_contract.TIME_BUDGET_SECONDS)

    def test_missing_implementation_fails_closed_with_stable_code(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PATH), "--ord", "definitely-not-an-ord-binary", "--json"],
            cwd=REPO,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        result = json.loads(proc.stderr)
        self.assertEqual(result["schema"], demo_contract.RESULT_SCHEMA)
        self.assertFalse(result["passed"])
        self.assertEqual(result["code"], "ERR_M5_COMMAND_MISSING")


if __name__ == "__main__":
    unittest.main()
