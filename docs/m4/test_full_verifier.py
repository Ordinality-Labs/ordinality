#!/usr/bin/env python3
"""DF-09 full-verifier conformance tests."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import full_verifier  # noqa: E402
import python_reader  # noqa: E402
import python_trust  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = Path(__file__).resolve().parent / "df09-vectors" / "manifest.json"


def load_manifest():
    manifest, digest = full_verifier.load_manifest(MANIFEST_PATH)
    return copy.deepcopy(manifest), digest


class FailingPrimitiveBoundary(python_trust.PrimitiveBoundary):
    def agreement(self):
        raise python_trust.BoundaryError("test boundary unavailable")

    def digest(self, algorithm, data):
        raise python_trust.BoundaryError("test boundary unavailable")

    def verify(self, algorithm, typed_key, payload, signature):
        raise python_trust.BoundaryError("test boundary unavailable")


def refresh_conformance(manifest):
    cases = manifest["cases"]
    manifest["conformance"]["vectorHashes"] = {
        case["id"]: full_verifier.canonical_case_hash(case) for case in cases
    }
    manifest["conformance"]["negativeMutations"] = {
        case["id"]: dict(case["mutation"]) for case in cases if "mutation" in case
    }


class ManifestShapeTests(unittest.TestCase):
    def test_manifest_schema_and_unique_cases(self):
        manifest, digest = full_verifier.load_manifest(MANIFEST_PATH)
        self.assertEqual(full_verifier.MANIFEST_SCHEMA, manifest["schema"])
        self.assertEqual(64, len(digest))
        ids = [case["id"] for case in manifest["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 140)

    def test_every_decode_positive_is_length_and_hash_pinned(self):
        manifest, _ = load_manifest()
        positives = [case for case in manifest["cases"] if case["family"] == "decode-positive"]
        self.assertEqual(set(python_reader.known_record_types()), {case["recordType"] for case in positives})
        for case in positives:
            data = bytes.fromhex(case["bytesHex"])
            self.assertEqual(case["byteLength"], len(data), case["id"])
            import hashlib

            self.assertEqual(case["sha384"], hashlib.sha384(data).hexdigest(), case["id"])

    def test_every_decode_positive_has_required_negative_mutations(self):
        manifest, _ = load_manifest()
        negatives = [case for case in manifest["cases"] if case["family"] == "decode-negative"]
        for record_type in python_reader.known_record_types():
            kinds = {
                case.get("mutation", {}).get("kind")
                for case in negatives
                if case.get("recordType") == record_type
            }
            self.assertIn("single-field", kinds, record_type)
            self.assertIn("truncation", kinds, record_type)

    def test_generator_declares_independence_and_primitive_boundary(self):
        manifest, _ = load_manifest()
        generator = manifest["generator"]
        self.assertIn("no production Rust parser", generator["implementation"])
        self.assertEqual("aws-lc-rs", generator["primitiveBoundary"]["provider"])
        self.assertIn("sha384", generator["primitiveBoundary"]["digests"])
        self.assertIn("ML-DSA-87", generator["primitiveBoundary"]["algorithms"])


class NegativeHandlingUnitTests(unittest.TestCase):
    def decode_only_manifest(self):
        manifest, digest = load_manifest()
        manifest["cases"] = [case for case in manifest["cases"] if case["family"] in {"decode-positive", "decode-negative"}]
        return manifest, digest

    def test_negative_vector_accepted_is_invalid_never_success(self):
        manifest, digest = load_manifest()
        positive = next(case for case in manifest["cases"] if case["id"] == "decode-positive/rootdigest/v2")
        negative = next(case for case in manifest["cases"] if case["id"] == "decode-negative/rootdigest/v2/tag-single-field")
        negative = copy.deepcopy(negative)
        negative["bytesHex"] = positive["bytesHex"]
        negative["byteLength"] = positive["byteLength"]
        negative["sha384"] = positive["sha384"]
        manifest["cases"] = [negative]
        refresh_conformance(manifest)
        report = full_verifier.verify_manifest(manifest, python_trust.SubprocessPrimitiveBoundary(), digest)
        result = report.results[0]
        self.assertFalse(result.ok)
        self.assertEqual("accepted-negative", result.actual)
        self.assertEqual("invalid", report.status)
        self.assertEqual(full_verifier.EXIT_INVALID, full_verifier.report_exit_code(report))

    def test_wrong_expected_error_position_is_invalid(self):
        manifest, digest = load_manifest()
        negative = copy.deepcopy(next(case for case in manifest["cases"] if case["id"] == "decode-negative/rootdigest/v2/tag-single-field"))
        negative["expect"]["offset"] += 1
        manifest["cases"] = [negative]
        refresh_conformance(manifest)
        report = full_verifier.verify_manifest(manifest, python_trust.SubprocessPrimitiveBoundary(), digest)
        self.assertFalse(report.results[0].ok)
        self.assertEqual("wrong-error", report.results[0].actual)
        self.assertEqual("invalid", report.status)

    def test_truncated_positive_is_not_a_pass(self):
        manifest, digest = load_manifest()
        positive = copy.deepcopy(next(case for case in manifest["cases"] if case["id"] == "decode-positive/rootdigest/v2"))
        positive["bytesHex"] = positive["bytesHex"][:-2]
        positive["byteLength"] -= 1
        manifest["cases"] = [positive]
        refresh_conformance(manifest)
        report = full_verifier.verify_manifest(manifest, python_trust.SubprocessPrimitiveBoundary(), digest)
        self.assertFalse(report.results[0].ok)
        self.assertEqual("rejected", report.results[0].actual)
        self.assertEqual("invalid", report.status)

    def test_missing_signature_key_reference_is_unverified_not_invalid(self):
        manifest, digest = load_manifest()
        case = copy.deepcopy(next(case for case in manifest["cases"] if case["id"] == "signed-positive/identity-v2-enrollment"))
        case["signerKeyRef"] = "missing-key"
        manifest["cases"] = [case]
        refresh_conformance(manifest)
        report = full_verifier.verify_manifest(manifest, python_trust.SubprocessPrimitiveBoundary(), digest)
        self.assertFalse(report.results[0].ok)
        self.assertEqual("incomplete", report.results[0].actual)
        self.assertEqual("unverified", report.status)
        self.assertEqual(full_verifier.EXIT_UNVERIFIED, full_verifier.report_exit_code(report))

    def test_malformed_manifest_schema_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.json"
            path.write_text('{"schema":"wrong","cases":[]}', encoding="utf-8")
            with self.assertRaises(full_verifier.ManifestError):
                full_verifier.load_manifest(path)

    def test_cli_reports_unverified_for_incomplete_coverage(self):
        manifest, _ = load_manifest()
        positive = next(case for case in manifest["cases"] if case["id"] == "decode-positive/rootdigest/v2")
        small = {key: manifest[key] for key in ("schema", "generator", "keyReferences")}
        small["cases"] = [positive]
        small["conformance"] = copy.deepcopy(manifest["conformance"])
        refresh_conformance(small)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "small.json"
            path.write_text(json.dumps(small), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("full_verifier.py")), str(path)],
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
        self.assertEqual(full_verifier.EXIT_UNVERIFIED, proc.returncode, proc.stderr)
        self.assertIn("incomplete", proc.stdout)

    def test_tampered_conformance_hash_is_unverified_before_case_execution(self):
        manifest, digest = load_manifest()
        first = next(iter(manifest["conformance"]["vectorHashes"]))
        manifest["conformance"]["vectorHashes"][first] = "0" * 96
        report = full_verifier.verify_manifest(manifest, python_trust.SubprocessPrimitiveBoundary(), digest)
        self.assertEqual("unverified", report.status)
        self.assertFalse(report.results)
        self.assertTrue(any("vector hashes" in item for item in report.missing))


    def test_primitive_boundary_failure_is_unverified_not_a_crash_or_pass(self):
        manifest, digest = load_manifest()
        case = copy.deepcopy(next(case for case in manifest["cases"] if case["id"] == "signed-positive/identity-v2-enrollment"))
        manifest["cases"] = [case]
        refresh_conformance(manifest)
        report = full_verifier.verify_manifest(manifest, FailingPrimitiveBoundary(), digest)
        self.assertEqual("unverified", report.status)
        self.assertEqual("unverified", report.results[0].actual)
        self.assertFalse(report.results[0].ok)
        self.assertEqual(full_verifier.EXIT_UNVERIFIED, full_verifier.report_exit_code(report))



@unittest.skipUnless(os.environ.get("PQVCS_RUN_AWS_LC_INTEGRATION", "1") != "0", "AWS-LC integration disabled")
class PinnedVectorIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest, cls.manifest_digest = load_manifest()
        cls.boundary = python_trust.SubprocessPrimitiveBoundary()
        cls.report = full_verifier.verify_manifest(cls.manifest, cls.boundary, cls.manifest_digest)

    @classmethod
    def tearDownClass(cls):
        cls.boundary.close()

    def test_pinned_manifest_verifies_end_to_end(self):
        self.assertEqual("verified", self.report.status, json.dumps(self.report.plain(), indent=2)[:4000])
        self.assertEqual(full_verifier.EXIT_VERIFIED, full_verifier.report_exit_code(self.report))
        self.assertFalse(self.report.missing)
        self.assertTrue(all(result.ok for result in self.report.results))

    def test_report_is_machine_readable_and_covers_all_families(self):
        plain = self.report.plain()
        self.assertEqual(full_verifier.REPORT_SCHEMA, plain["schema"])
        self.assertEqual(len(self.manifest["cases"]), plain["caseCount"])
        expected = {
            "decode-positive",
            "decode-negative",
            "reserved-refusal",
            "admission-refusal",
            "signed-record",
            "certificate-package",
            "checkpoint",
            "prefix",
            "identity",
            "merge",
            "redaction",
        }
        self.assertEqual(expected, set(plain["familyCounts"]))
        self.assertEqual(35, plain["familyCounts"]["decode-positive"])
        self.assertEqual(72, plain["familyCounts"]["decode-negative"])
        self.assertEqual(14, plain["familyCounts"]["reserved-refusal"])

    def test_wire_table_pin_is_reported(self):
        import hashlib

        expected = hashlib.sha256((Path(__file__).resolve().parent / "approved-wire-table.json").read_bytes()).hexdigest()
        self.assertEqual(expected, self.report.wire_table_sha256)

    def test_replay_vectors_include_exact_pinned_outcomes(self):
        by_id = {case["id"]: case for case in self.manifest["cases"]}
        for case_id in (
            "prefix-positive/two-entry-chain",
            "identity-positive/enrollment",
            "merge-positive/exact-record",
            "redaction-positive/authorized-lifecycle",
        ):
            self.assertIn("expectedOutcome", by_id[case_id], case_id)
            self.assertTrue(by_id[case_id]["expectedOutcome"], case_id)

    def test_signature_negative_used_real_detached_signature_mutation(self):
        by_id = {case["id"]: case for case in self.manifest["cases"]}
        positive = by_id["signed-positive/identity-v2-enrollment"]
        negative = by_id["signed-negative/identity-v2-enrollment/signature-byte"]
        self.assertEqual(positive["payloadHex"], negative["payloadHex"])
        self.assertNotEqual(positive["signatureHex"], negative["signatureHex"])
        differing = sum(a != b for a, b in zip(positive["signatureHex"], negative["signatureHex"]))
        self.assertGreaterEqual(differing, 1)
        self.assertEqual("invalid", negative["expect"]["status"])


if __name__ == "__main__":
    unittest.main()
