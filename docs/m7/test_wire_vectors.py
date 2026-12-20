#!/usr/bin/env python3
"""Independent checks for the pinned M7 wire-vector corpus."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
M4 = HERE.parent / "m4"
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(M4))

import m7_wire as wire  # noqa: E402
import python_trust  # noqa: E402

MANIFEST = HERE / "wire-vectors" / "manifest.json"


def load_manifest():
    return json.loads(MANIFEST.read_text())


def obj_bytes(obj):
    return bytes.fromhex(obj["bytesHex"])


class CorpusShapeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = load_manifest()
        cls.objects = cls.manifest["objects"]
        cls.cases = {case["id"]: case for case in cls.manifest["cases"]}

    def test_manifest_schema_counts_and_required_positive_coverage(self):
        self.assertEqual("m7-wire-vector-corpus/v1", self.manifest["schema"])
        self.assertGreaterEqual(len(self.objects), 50)
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                self.assertIn(f"positive/{profile}/protected-proof-epoch{epoch}", self.cases)
            for epoch in (1, 2):
                self.assertIn(f"positive/{profile}/signed-transition-epoch{epoch}", self.cases)
        self.assertIn("positive/chain/64-transitions-at-bound", self.cases)
        self.assertIn("negative/chain/65-transitions-over-bound", self.cases)

    def test_every_object_hash_and_length_is_exact(self):
        for object_id, obj in self.objects.items():
            data = obj_bytes(obj)
            self.assertEqual(len(data), obj["byteLength"], object_id)
            self.assertEqual(wire.sha384(data).hex(), obj["sha384"], object_id)
            self.assertEqual(wire.sha256(data).hex(), obj["sha256"], object_id)

    def test_legacy_pins_match_unmodified_repository_bytes(self):
        by_id = {pin["id"]: pin for pin in self.manifest["legacyPins"]}
        self.assertIn("legacy/m5-positive-agent-change-ocp", by_id)
        for pin in self.manifest["legacyPins"]:
            data = (ROOT / pin["path"]).read_bytes()
            self.assertEqual(wire.sha256(data).hex(), pin["sha256"], pin["id"])
            self.assertEqual(wire.sha384(data).hex(), pin["sha384"], pin["id"])
        legacy = obj_bytes(self.objects["legacy/change-proof-v1"])
        self.assertEqual(legacy, (ROOT / "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp").read_bytes())
        self.assertIn("accepted=true", by_id["legacy/m5-positive-agent-change-ocp"]["outcome"])

    def test_roster_shape_and_hf_wit_07_key_rotation_scenario(self):
        scenario = self.manifest["scenario"]
        self.assertEqual("HF-WIT-07", scenario["name"])
        self.assertEqual("WIT-A-04", scenario["rotation"]["epoch1RotatedOperator"])
        self.assertEqual("WIT-A-02", scenario["rotation"]["epoch2ReplacementOperator"])
        self.assertEqual((4, 3, 1), (scenario["rotation"]["n"], scenario["rotation"]["q"], scenario["rotation"]["f"]))
        for profile in ("strict", "composite"):
            decoded = {}
            for epoch in (0, 1, 2):
                roster = obj_bytes(self.objects[f"{profile}/roster/epoch{epoch}"])
                decoded[epoch] = wire.decode_roster(roster)
                self.assertEqual(epoch, decoded[epoch]["epoch"])
                self.assertEqual(4, len(decoded[epoch]["operators"]))
                self.assertEqual(3, decoded[epoch]["quorum"])
                self.assertEqual(1, decoded[epoch]["faultF"])
                for operator in decoded[epoch]["operators"]:
                    monitor = python_trust.parse_typed_public_key(operator["monitorTypedPK"])
                    if profile == "strict":
                        strict = python_trust.parse_typed_public_key(operator["strictTypedPK"])
                        self.assertEqual(python_trust.ALG_STRICT, strict.algorithm)
                        self.assertEqual(python_trust.ALG_STRICT, monitor.algorithm)
                        self.assertNotEqual(operator["strictTypedPK"], operator["monitorTypedPK"])
                    else:
                        self.assertEqual(b"", operator["strictTypedPK"])
                        self.assertIn(monitor.algorithm, (python_trust.ALG_COMPOSITE_RFC, python_trust.ALG_COMPOSITE_INTERIM))
            op4 = [decoded[e]["operators"][3]["c2spNoteKeys"][0] for e in (0, 1, 2)]
            self.assertNotEqual(op4[0], op4[1], "WIT-A-04 rotates one note key at epoch 1")
            op2 = [decoded[e]["operators"][1]["c2spNoteKeys"][0] for e in (0, 1, 2)]
            self.assertEqual(op2[0], op2[1])
            self.assertNotEqual(op2[1], op2[2], "a distinct authorized replacement is demonstrated at epoch 2")

    def test_transition_payloads_decode_and_cut_bindings_are_exact(self):
        for profile in ("strict", "composite"):
            previous = wire.ZERO48
            for epoch in (1, 2):
                payload = obj_bytes(self.objects[f"{profile}/transition-payload/epoch{epoch}"])
                decoded = wire.decode_transition_payload(payload)
                self.assertEqual(epoch - 1, decoded["fromEpoch"])
                self.assertEqual(epoch, decoded["toEpoch"])
                self.assertEqual(previous, decoded["previousTransition"])
                old_receipt = obj_bytes(self.objects[f"{profile}/witness-receipt/epoch{epoch - 1}"])
                self.assertEqual(wire.sha384(old_receipt), decoded["lastOldReceipt"])
                self.assertEqual(wire.sha384(payload).hex(), self.objects[f"{profile}/transition-payload/epoch{epoch}"]["transitionID"])
                previous = wire.sha384(payload)

    def test_descriptor_positive_structure_and_epoch_chain_links(self):
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                data = obj_bytes(self.objects[f"{profile}/witness-evidence/epoch{epoch}"])
                decoded = wire.decode_evidence_descriptor(data)
                kinds = {(x["kindName"], x["index"]) for x in decoded["entries"]}
                for required in (("anchor", 0), ("request", 0), ("receipt", 0), ("roster", 0), ("policy-chain", 0), ("checkpoint", 0), ("strict-item", 0), ("git-mapping", 0), ("live-check", 0)):
                    self.assertIn(required, kinds)
                self.assertEqual(epoch, decoded["epoch"])
                self.assertEqual(epoch != 0, ("transition", 0) in kinds)
                self.assertEqual(epoch != 0, ("chain-link", 0) in kinds)
                self.assertEqual(epoch + 1, len([x for x in decoded["entries"] if x["kindName"] == "policy-chain"]))
                self.assertEqual(epoch + 1, len([x for x in decoded["entries"] if x["kindName"] == "roster"]))
                self.assertEqual(epoch, len([x for x in decoded["entries"] if x["kindName"] == "transition"]))
                chain_entries = [x for x in decoded["entries"] if x["kindName"] == "chain-link"]
                self.assertEqual(epoch, len(chain_entries))
                for index, chain_entry in enumerate(chain_entries):
                    prior = obj_bytes(self.objects[f"{profile}/witness-receipt/epoch{index}"])
                    self.assertEqual(index, chain_entry["index"])
                    self.assertEqual(wire.sha384(prior), chain_entry["contentID"])

    def test_witnessstate_v2_positive_structure(self):
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                data = obj_bytes(self.objects[f"{profile}/witness-state/epoch{epoch}"])
                decoded = wire.decode_witness_state(data)
                self.assertEqual(epoch, decoded["epoch"])
                self.assertEqual(3, len(decoded["countedOperators"]))
                self.assertEqual(bytes.fromhex(self.objects[f"{profile}/roster/epoch{epoch}"]["sha384"]), decoded["rosterDigest"])
                self.assertEqual(bytes.fromhex(self.objects[f"{profile}/witness-receipt/epoch{epoch}"]["sha384"]), decoded["receiptDigest"])
                self.assertEqual(data, wire.encode_witness_state(
                    scope=decoded["scope"], publication_log=decoded["publicationLog"], origin=decoded["origin"], epoch=epoch,
                    roster_digest=decoded["rosterDigest"], transition_id=decoded["transitionID"], size=decoded["size"], root=decoded["root"],
                    receipt_digest=decoded["receiptDigest"], counted_operators=decoded["countedOperators"], fence=decoded["fence"],
                ))

    def test_protected_v2_proofs_reencode_and_use_v2_digest_domains(self):
        legacy = obj_bytes(self.objects["legacy/change-proof-v1"])
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                proof = obj_bytes(self.objects[f"{profile}/change-proof-v2/epoch{epoch}"])
                parsed = wire.split_pcc(proof)
                self.assertEqual(wire.CHANGE_PROOF_V2, parsed["tag"])
                self.assertEqual(proof, wire.encode_pcc(parsed["records"], 2))
                header = wire.record_by_kind(parsed["records"], 1)
                self.assertEqual(b"pqvcs/change-proof/v2", wire.get_field(header, 1).payload)
                publication = wire.record_by_kind(parsed["records"], 9)
                self.assertEqual(wire.TYPE_BYTES, wire.get_field(publication, 13).kind)
                descriptor = obj_bytes(self.objects[f"{profile}/witness-evidence/epoch{epoch}"])
                self.assertEqual(descriptor, wire.get_field(publication, 13).payload)
                pub_digest = wire.digest_domain(wire.PUBLICATION_DIGEST_V2, wire.pcc_record_body_without(publication, [14]))
                self.assertEqual(pub_digest, wire.get_field(publication, 14).payload)
                result = wire.record_by_kind(parsed["records"], 11)
                self.assertEqual(pub_digest, wire.get_field(result, 13).payload)
                prefix = bytearray(wire.CHANGE_PROOF_V2) + wire.n32(len(parsed["records"]))
                for record in parsed["records"]:
                    prefix += wire.b_bytes(wire.encode_pcc_record(int(record["kind"]), list(record["fields"])))
                    if int(record["kind"]) == 10:
                        break
                self.assertEqual(wire.digest_domain(wire.ENVELOPE_DIGEST_V2, bytes(prefix)), wire.get_field(result, 6).payload)
                self.assertEqual(wire.sha384(bytes(prefix)), parsed["transportDigest"])
                self.assertNotEqual(proof, legacy)

    def test_negative_cases_have_exact_bytes_or_explicit_scenario_expectations(self):
        required = [
            "negative/transition/epoch-gap",
            "negative/transition/epoch-overflow",
            "negative/transition/previous-nonzero-at-genesis",
            "negative/transition/cut-receipt",
            "negative/transition/bad-signature",
            "negative/transition/old-key-replayed-after-cut",
            "negative/transition/mixed-epoch-evidence",
            "negative/descriptor/missing-request",
            "negative/descriptor/duplicate-kind-index",
            "negative/descriptor/unknown-kind",
            "negative/descriptor/inline-content-conflict",
            "negative/mixed-version/v1-read-as-v2",
            "negative/mixed-version/v2-read-as-v1",
            "negative/pcc/publication-field13-list-shape",
            "negative/pcc/publication-v1-digest-domain",
            "negative/pcc/required-evidence-missing",
            "negative/pcc/stripped-required-flag",
            "negative/quorum/strict-native-head-missing",
        ]
        for case_id in required:
            self.assertIn(case_id, self.cases)
        structural = [
            ("negative-object/transition/epoch-gap", "MonotonicityViolation"),
            ("negative-object/transition/epoch-overflow", "MonotonicityViolation"),
            ("negative-object/transition/successor-roster-digest", "DigestMismatch"),
        ]
        for object_id, kind in structural:
            with self.assertRaises(wire.WireError) as caught:
                wire.decode_transition_payload(obj_bytes(self.objects[object_id]))
            self.assertEqual(kind, caught.exception.kind)
        with self.assertRaises(wire.WireError):
            wire.decode_evidence_descriptor(obj_bytes(self.objects["negative-object/descriptor/unknown-kind"]))
        with self.assertRaises(wire.WireError):
            wire.decode_evidence_descriptor(obj_bytes(self.objects["negative-object/descriptor/duplicate-kind-index"]))
        with self.assertRaises(wire.WireError):
            wire.decode_evidence_descriptor(obj_bytes(self.objects["negative-object/descriptor/inline-content-conflict"]))

    def test_hf_wit_07_replay_rollback_and_intersection_cases_are_pinned(self):
        for profile in ("strict", "composite"):
            replay = self.cases[f"positive/scenario/{profile}/epoch-zero-proof-replay-after-two-transitions"]
            self.assertEqual(2, replay["expect"]["transitionsTraversed"])
            self.assertIn(f"{profile}/change-proof-v2/epoch0", replay["inputObjects"])
            rollback = self.cases[f"negative/scenario/{profile}/rollback-cannot-reactivate-epoch-zero-pointer"]
            self.assertEqual("ERR_POLICY_ROLLBACK_REACTIVATION", rollback["expect"]["code"])
            fork = self.cases[f"negative/transition/{profile}/same-epoch-fork"]
            self.assertEqual("ERR_TRANSITION_FORK", fork["expect"]["code"])
            self.assertEqual(2, len(fork["inputObjects"]))
            intersection_case = self.cases[f"positive/scenario/{profile}/two-id-intersection-across-cut"]
            receipts = [wire.decode_witness_receipt(obj_bytes(self.objects[x])) for x in intersection_case["inputObjects"]]
            intersection = set(receipts[0]["operators"]).intersection(receipts[1]["operators"])
            self.assertGreaterEqual(len(intersection), receipts[0]["roster"]["faultF"] + 1)
            self.assertEqual(len(intersection), intersection_case["expect"]["actualIntersection"])

    def test_chain_bound_cases_are_linked_and_end_at_exact_bound(self):
        positive = self.cases["positive/chain/64-transitions-at-bound"]
        negative = self.cases["negative/chain/65-transitions-over-bound"]
        self.assertEqual(64, len(positive["chain"]))
        self.assertEqual(65, len(negative["chain"]))
        for chain in (positive["chain"], negative["chain"]):
            previous = wire.ZERO48.hex()
            for index, link in enumerate(chain):
                self.assertEqual(index, link["fromEpoch"])
                self.assertEqual(index + 1, link["toEpoch"])
                self.assertEqual(previous, link["previousTransition"])
                previous = link["transitionID"]
        self.assertEqual(64, negative["expect"]["offset"])

    def test_no_circular_digest_dependency_graph(self):
        by_digest = {obj["sha384"]: object_id for object_id, obj in self.objects.items()}
        edges = {}
        for object_id, obj in self.objects.items():
            data = obj_bytes(obj)
            deps = set()
            if obj["kind"] == "witness-evidence-descriptor":
                for entry in wire.decode_evidence_descriptor(data)["entries"]:
                    digest = entry["contentID"].hex()
                    if digest in by_digest:
                        deps.add(by_digest[digest])
            if obj["kind"] == "transition-payload":
                previous = wire.decode_transition_payload(data)["previousTransition"].hex()
                if previous in by_digest:
                    deps.add(by_digest[previous])
            if obj["kind"] == "policy-release-payload":
                transition = wire.decode_policy_release_payload(data)["transitionID"].hex()
                if transition in by_digest:
                    deps.add(by_digest[transition])
            if obj["kind"] == "change-proof-v2":
                descriptor = wire.get_field(wire.record_by_kind(wire.split_pcc(data)["records"], 9), 13).payload
                digest = wire.sha384(descriptor).hex()
                if digest in by_digest:
                    deps.add(by_digest[digest])
            edges[object_id] = deps

        visiting = set()
        done = set()

        def visit(node):
            if node in done:
                return
            if node in visiting:
                self.fail(f"circular digest dependency at {node}")
            visiting.add(node)
            for dep in edges.get(node, ()):
                visit(dep)
            visiting.remove(node)
            done.add(node)

        for node in edges:
            visit(node)


class SignatureVerificationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = load_manifest()
        cls.objects = cls.manifest["objects"]
        cls.boundary_context = python_trust.SubprocessPrimitiveBoundary()
        cls.boundary = cls.boundary_context.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.boundary_context.__exit__(None, None, None)

    def verify(self, profile: str, payload: bytes, algorithm: bytes, signature: bytes) -> str:
        key = self.manifest["publicKeys"]["publisherStrict" if profile == "strict" else "publisherComposite"]
        result = self.boundary.verify(algorithm, bytes.fromhex(key["typedKey"]), payload, signature)
        return result.outcome

    def test_transition_and_policy_signatures_verify_through_aws_lc_boundary(self):
        for profile in ("strict", "composite"):
            for epoch in (1, 2):
                package = obj_bytes(self.objects[f"{profile}/transition-package/epoch{epoch}"])
                decoded = wire.decode_transition_package(package)
                self.assertEqual("true", self.verify(profile, decoded["payload"], decoded["algorithm"], decoded["signature"]))
            for epoch in (0, 1, 2):
                package = obj_bytes(self.objects[f"{profile}/policy-release/epoch{epoch}"])
                decoded = wire.decode_policy_release_package(package)
                self.assertEqual("true", self.verify(profile, decoded["payload"], decoded["algorithm"], decoded["signature"]))

    def test_bad_transition_signature_is_rejected_through_aws_lc_boundary(self):
        package = obj_bytes(self.objects["negative-object/transition/bad-signature"])
        decoded = wire.decode_transition_package(package)
        self.assertEqual("false", self.verify("strict", decoded["payload"], decoded["algorithm"], decoded["signature"]))


if __name__ == "__main__":
    unittest.main()
