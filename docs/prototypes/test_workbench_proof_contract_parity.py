#!/usr/bin/env python3
"""Offline Rust-to-JS contract parity tests for workbench proof refusal and exit codes."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

PROTOTYPES_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROTOTYPES_DIR.parent.parent
REFUSAL_RS = REPO_ROOT / "crates" / "pqvcs-wire-proofs" / "src" / "change_proof" / "refusal.rs"
PROOF_VERIFY_RS = REPO_ROOT / "crates" / "pqvcs-cli-proof" / "src" / "commands" / "proof_verify.rs"

REMOVED_INVENTED_REFUSAL_CODES = (
    "ENVELOPE_SIZE_EXCEEDED",
    "UNTRUSTED_SIGNER_KEY",
    "SHA384_TREE_HASH_MISMATCH",
    "WARRANT_SCOPE_VIOLATION",
)

_ERR_CODE_RE = re.compile(r"['\"](ERR_(?:PCC|ACW)_[A-Z0-9_]+)['\"]")
_VERDICT_EXIT_RE = re.compile(r"\b(ACCEPTED|REFUSED|INCOMPLETE)\s*\((?:EXIT|exit)\s+(\d+)\)")
_REFUSAL_OBJ_CODE_RE = re.compile(
    r"refusal\s*:\s*[^;\n]*?\{[^{}]*?code\s*:\s*['\"]([A-Z0-9_]+)['\"]",
    re.DOTALL,
)
_INCOMPLETE_EXIT_CODE_RE = re.compile(
    r"verdict\s*:\s*['\"]incomplete['\"][^{}]*?exitCode\s*:\s*(\d+)",
    re.DOTALL,
)
_DRAWER_INCOMPLETE_EXIT_RE = re.compile(
    r"verification\.verdict\s*===\s*['\"]incomplete['\"]\s*\)\s*\{\s*proofExitCode\s*=\s*(\d+)\s*;",
    re.DOTALL,
)


def parse_canonical_refusal_codes(refusal_rs_text: str) -> set[str]:
    match = re.search(
        r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{(?P<body>.*?)\n    \}",
        refusal_rs_text,
        re.DOTALL,
    )
    if not match:
        raise ValueError("Could not locate RefusalCode::as_str in refusal.rs")
    codes = set(re.findall(r'"(ERR_(?:PCC|ACW)_[A-Z0-9_]+)"', match.group("body")))
    if not codes:
        raise ValueError("Parsed zero canonical refusal codes from RefusalCode::as_str")
    return codes


def parse_rust_proof_verify_exit_codes(proof_verify_rs_text: str) -> dict[str, int]:
    incomplete_match = re.search(
        r"ProofVerdict::Incomplete\([^)]*\)\s*=>\s*\{?.*?proof_output::verify_error\(.*?,\s*(\d+)\s*,\s*(?:ctx\.is_json\(\)|is_json)",
        proof_verify_rs_text,
        re.DOTALL,
    )
    if not incomplete_match:
        raise ValueError("Could not parse ProofVerdict::Incomplete exit code from proof_verify.rs")
    refused_match = re.search(
        r"ProofVerdict::Refused\([^)]*\)\s*=>\s*\{.*?proof_output::verify_error\(.*?,\s*(\d+)\s*,\s*(?:ctx\.is_json\(\)|is_json)",
        proof_verify_rs_text,
        re.DOTALL,
    )
    if not refused_match:
        raise ValueError("Could not parse ProofVerdict::Refused exit code from proof_verify.rs")
    return {
        "ACCEPTED": 0,
        "REFUSED": int(refused_match.group(1)),
        "INCOMPLETE": int(incomplete_match.group(1)),
    }


def audit_workbench_js_proof_contract(
    js_sources: dict[str, str],
    canonical_codes: set[str],
    expected_exit_codes: dict[str, int],
) -> list[str]:
    errors: list[str] = []
    expected_incomplete = expected_exit_codes["INCOMPLETE"]

    for filename, text in sorted(js_sources.items()):
        for invented in REMOVED_INVENTED_REFUSAL_CODES:
            if invented in text:
                errors.append(f"{filename}: contains removed invented refusal code '{invented}'")

        for code in _ERR_CODE_RE.findall(text):
            if code not in canonical_codes:
                errors.append(f"{filename}: refusal code '{code}' is not in Rust RefusalCode::as_str")

        for verdict, exit_str in _VERDICT_EXIT_RE.findall(text):
            exit_num = int(exit_str)
            expected_num = expected_exit_codes[verdict]
            if exit_num != expected_num:
                errors.append(
                    f"{filename}: {verdict} reports exit {exit_num}, expected Rust verifier exit {expected_num}"
                )

        if filename == "view-offline-proofs-eval.js":
            refusal_codes = _REFUSAL_OBJ_CODE_RE.findall(text)
            if not refusal_codes:
                errors.append(f"{filename}: failed to find refusal code entries in evaluateProofBundle")
            for code in refusal_codes:
                if code not in canonical_codes:
                    errors.append(f"{filename}: refusal object code '{code}' is not in Rust RefusalCode::as_str")

            incomplete_exits = [int(v) for v in _INCOMPLETE_EXIT_CODE_RE.findall(text)]
            if not incomplete_exits:
                errors.append(f"{filename}: failed to find incomplete verdict exitCode")
            for code_num in incomplete_exits:
                if code_num != expected_incomplete:
                    errors.append(
                        f"{filename}: incomplete verdict exitCode is {code_num}, expected {expected_incomplete}"
                    )

        if filename == "cli-drawer.js":
            drawer_exits = [int(v) for v in _DRAWER_INCOMPLETE_EXIT_RE.findall(text)]
            if not drawer_exits:
                errors.append(f"{filename}: failed to find incomplete verdict proofExitCode")
            for code_num in drawer_exits:
                if code_num != expected_incomplete:
                    errors.append(
                        f"{filename}: incomplete verdict proofExitCode is {code_num}, expected {expected_incomplete}"
                    )

    return errors


def run_repo_workbench_proof_contract_audit() -> list[str]:
    canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
    expected_exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
    js_sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(PROTOTYPES_DIR.glob("*.js"))
    }
    return audit_workbench_js_proof_contract(js_sources, canonical_codes, expected_exit_codes)


class WorkbenchProofContractParityTest(unittest.TestCase):
    def test_rust_contract_sources_parse_expected_codes_and_exit_statuses(self) -> None:
        canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
        for required in (
            "ERR_PCC_RESOURCE_LIMIT",
            "ERR_PCC_ACTION_SIGNATURE_INVALID",
            "ERR_PCC_DIGEST_MISMATCH",
            "ERR_PCC_MISSING_OBJECT",
            "ERR_ACW_SCOPE",
            "ERR_ACW_NOT_YET_VALID",
        ):
            self.assertIn(required, canonical_codes)

        exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
        self.assertEqual(exit_codes, {"ACCEPTED": 0, "REFUSED": 1, "INCOMPLETE": 3})

    def test_workbench_js_matches_rust_proof_verifier_contract(self) -> None:
        errors = run_repo_workbench_proof_contract_audit()
        self.assertEqual(errors, [], "\n".join(errors))

    def test_parity_audit_rejects_invented_codes_and_wrong_incomplete_exit_code(self) -> None:
        canonical_codes = parse_canonical_refusal_codes(REFUSAL_RS.read_text(encoding="utf-8"))
        exit_codes = parse_rust_proof_verify_exit_codes(PROOF_VERIFY_RS.read_text(encoding="utf-8"))
        bad_sources = {
            "view-offline-proofs-eval.js": (
                "refusal: { source: 'offline_verifier', code: 'WARRANT_SCOPE_VIOLATION' };\n"
                "return { verdict: 'incomplete', exitCode: 2, badgeText: 'INCOMPLETE (EXIT 2)' };\n"
            ),
            "cli-drawer.js": (
                "if (verification.verdict === 'incomplete') { proofExitCode = 1; "
                "code = 'ERR_PCC_MISSING_DEPENDENCY'; }\n"
            ),
        }
        errors = audit_workbench_js_proof_contract(bad_sources, canonical_codes, exit_codes)
        self.assertTrue(any("WARRANT_SCOPE_VIOLATION" in err for err in errors), errors)
        self.assertTrue(any("ERR_PCC_MISSING_DEPENDENCY" in err for err in errors), errors)
        self.assertTrue(any("INCOMPLETE reports exit 2, expected Rust verifier exit 3" in err for err in errors), errors)
        self.assertTrue(any("incomplete verdict exitCode is 2, expected 3" in err for err in errors), errors)
        self.assertTrue(any("incomplete verdict proofExitCode is 1, expected 3" in err for err in errors), errors)


if __name__ == "__main__":
    unittest.main()
