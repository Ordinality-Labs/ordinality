#!/usr/bin/env python3
"""Contract tests for the M8-1.2 independent compatibility reader and corpus."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]

from docs.m8 import (
    generate_compatibility_vectors as generator,
    independent_reader as reader,
)

CORPUS_PATH = HERE / "compatibility-vectors" / "manifest.json"
WIRE_PATH = REPO / "docs/m7/wire-vectors/manifest.json"
ROSTER_PATH = REPO / "docs/m7/roster-transition-vectors/manifest.json"
ROSTER_DIR = ROSTER_PATH.parent


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


class CorpusData:
    manifest = load_json(CORPUS_PATH)
    wire = load_json(WIRE_PATH)
    roster = load_json(ROSTER_PATH)
    wire_objects = wire["objects"]
    wire_cases = {case["id"]: case for case in wire["cases"]}
    cases = {case["id"]: case for case in manifest["cases"]}

    @classmethod
    def obj(cls, object_id: str) -> bytes:
        return bytes.fromhex(str(cls.wire_objects[object_id]["bytesHex"]))

    @classmethod
    def closure_resolver(cls):
        by_digest = {}
        for object_id, obj in cls.wire_objects.items():
            by_digest.setdefault(bytes.fromhex(str(obj["sha384"])), cls.obj(object_id))
        return lambda digest: by_digest.get(digest)


def roster_case_pins(manifest: dict, case: dict) -> dict:
    pins = copy.deepcopy(manifest["pins"])
    pins["policy"] = copy.deepcopy(case["policy"])
    pins["policySignerKeyIds"] = list(case["policySignerKeyIds"])
    pins["profiles"] = list(case.get("profiles", pins["profiles"]))
    return pins


class IndependentCorpusTests(unittest.TestCase):
    def test_corpus_is_frozen_and_boundary_is_explicit(self) -> None:
        self.assertEqual(0, generator.write_corpus(check=True))
        manifest = CorpusData.manifest
        self.assertEqual("pqvcs/m8-compatibility-vectors/v1", manifest["schema"])
        self.assertEqual("M8-1.2", manifest["task"])
        self.assertEqual("SCRUM-293", manifest["scrum"])
        boundary = manifest["boundary"]
        self.assertTrue(boundary["syntheticOnly"])
        self.assertFalse(boundary["externalTenantData"])
        self.assertFalse(boundary["externalServiceDependency"])
        self.assertFalse(boundary["formatFreeze"])
        self.assertEqual("closed", boundary["g1ExternalAdmission"])
        self.assertTrue(boundary["roundTripIsNotAuthority"])
        self.assertNotIn(b"\r\n", CORPUS_PATH.read_bytes())

    def test_source_and_object_pins_resolve_exactly(self) -> None:
        manifest = CorpusData.manifest
        for source in manifest["sources"].values():
            data = (REPO / source["path"]).read_bytes()
            self.assertEqual(source["bytes"], len(data), source["path"])
            self.assertEqual(source["sha256"], hashlib.sha256(data).hexdigest(), source["path"])
            self.assertEqual(source["sha384"], sha384(data), source["path"])
        entries = {entry["id"]: entry for entry in manifest["objects"]}
        self.assertEqual(76, len([entry for entry in entries.values() if entry["source"] == "m7-wire"]))
        self.assertEqual(29, len([entry for entry in entries.values() if entry["source"] == "m7-roster-file"]))
        for object_id, obj in CorpusData.wire_objects.items():
            entry = entries[f"m7-wire/{object_id}"]
            raw = CorpusData.obj(object_id)
            self.assertEqual(entry["byteLength"], len(raw), object_id)
            self.assertEqual(entry["sha256"], hashlib.sha256(raw).hexdigest(), object_id)
            self.assertEqual(entry["sha384"], sha384(raw), object_id)
            self.assertEqual(entry["sha384"], obj["sha384"], object_id)
        roster_files = sorted(ROSTER_DIR.glob("*.bin"))
        self.assertEqual(29, len(roster_files))
        for path in roster_files:
            entry = entries[f"m7-roster-file/{path.name}"]
            raw = path.read_bytes()
            self.assertEqual(entry["byteLength"], len(raw), path.name)
            self.assertEqual(entry["sha384"], sha384(raw), path.name)

    def test_coverage_claims_match_the_case_inventory(self) -> None:
        manifest = CorpusData.manifest
        cases = manifest["cases"]
        by_type = {}
        for case in cases:
            by_type[case["type"]] = by_type.get(case["type"], 0) + 1
        self.assertEqual(6, by_type["pcc-v2-positive"])
        self.assertEqual(1, by_type["pcc-v1-positive"])
        self.assertEqual(6, by_type["descriptor-positive"])
        self.assertEqual(4, by_type["transition-positive"])
        self.assertEqual(6, by_type["witness-positive"])
        self.assertEqual(2, by_type["chain-bound"])
        self.assertEqual(2, by_type["authority-distinction"])
        self.assertEqual(28, len(manifest["rosterCases"]))
        profiles = {case["expect"]["profile"] for case in cases if "profile" in case.get("expect", {})}
        self.assertEqual({"strict", "composite"}, profiles)
        pcc_epochs = {case["expect"]["epoch"] for case in cases if case["type"] == "pcc-v2-positive"}
        self.assertEqual({0, 1, 2}, pcc_epochs)
        self.assertEqual([64, 65], manifest["coverage"]["chainBoundaries"])
        self.assertEqual({str(x) for x in range(1, 12)}, set(manifest["coverage"]["evidenceKinds"]))


class IndependentReaderPositiveTests(unittest.TestCase):
    def test_protected_pcc_v2_matrix_roundtrips_and_preimages(self) -> None:
        seen = set()
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "pcc-v2-positive":
                continue
            with self.subTest(case=case["id"]):
                raw = CorpusData.obj(case["object"])
                parsed = reader.parse_pcc(raw, expected_version=2)
                expect = case["expect"]
                self.assertEqual(raw, parsed["canonicalBytes"])
                self.assertEqual(expect["reencode"], "byte-exact")
                publication = reader.record_by_kind(parsed["records"], 9)
                result = reader.record_by_kind(parsed["records"], 11)
                reduced = reader.encode_pcc_record_body(publication, [14])
                publication_digest = reader.domain_digest(reader.DOMAIN_PUBLICATION_V2, reduced)
                self.assertEqual(publication_digest, reader.bytes_field(publication, 14))
                self.assertEqual(publication_digest.hex(), expect["publicationDigest"])
                self.assertEqual(publication_digest, reader.bytes_field(result, 13))
                self.assertEqual(reader.domain_digest(reader.DOMAIN_ENVELOPE_V2, parsed["prefix"]), reader.bytes_field(result, 6))
                self.assertEqual(reader.sha384(parsed["prefix"]), parsed["transportDigest"])
                self.assertEqual(reader.PCC_BYTES, reader.field_by_id(publication, 13)["type"])
                self.assertEqual(expect["descriptorOffset"], reader.field_by_id(publication, 13)["payloadOffset"])
                self.assertEqual(expect["publicationDigestOffset"], reader.field_by_id(publication, 14)["payloadOffset"])
                self.assertEqual(expect["field15Offset"], reader.field_by_id(publication, 15)["payloadOffset"])
                protection = reader.evaluate_pcc_v2_protection(
                    parsed,
                    require_reconciliation=False,
                    expected_strict=(expect["profile"] == "strict"),
                    resolver=CorpusData.closure_resolver(),
                )
                self.assertEqual(expect["requiredWitness"], protection["required"])
                self.assertEqual(expect["strictWitness"], protection["strict"])
                descriptor_bytes = CorpusData.obj(f"{expect['profile']}/witness-evidence/epoch{expect['epoch']}")
                self.assertEqual(descriptor_bytes, reader.bytes_field(publication, 13))
                self.assertEqual(expect["descriptorEntryCount"], len(protection["descriptor"]["entries"]))
                # These M7 positives are explicit codec controls derived from a
                # legacy template.  The corpus records empty field 15 rather than
                # claiming a completed M8 reconciliation journey.
                self.assertEqual(0, len(protection["field15"]))
                self.assertEqual("not-claimed-empty-reconciliation", expect["semanticAuthority"])
                with self.assertRaises(reader.WireError) as semantic:
                    reader.evaluate_pcc_v2_protection(
                        parsed,
                        expected_strict=(expect["profile"] == "strict"),
                        resolver=CorpusData.closure_resolver(),
                    )
                self.assertEqual("ERR_WITNESS_RECONCILIATION_REQUIRED", semantic.exception.code)
                self.assertEqual("publication.witnessIntakeReconciliation", semantic.exception.field)
                seen.add((expect["profile"], expect["epoch"]))
        self.assertEqual({(profile, epoch) for profile in ("strict", "composite") for epoch in (0, 1, 2)}, seen)

    def test_legacy_v1_positive_roundtrip_projects_historical_transport_digest(self) -> None:
        case = CorpusData.cases["pcc/legacy-v1/historical-roundtrip"]
        raw = CorpusData.obj(case["object"])
        parsed = reader.parse_pcc(raw, expected_version=1)
        expect = case["expect"]
        self.assertEqual(raw, parsed["canonicalBytes"])
        self.assertEqual("byte-exact", expect["reencode"])
        self.assertEqual(1, parsed["version"])
        self.assertEqual(expect["envelopeDigest"], parsed["envelopeDigest"].hex())
        self.assertEqual(expect["transportDigest"], parsed["transportDigest"].hex())
        self.assertEqual(parsed["transportDigest"], parsed["envelopeDigest"])
        self.assertTrue(expect["envelopeDigestEqualsTransport"])
        publication = reader.record_by_kind(parsed["records"], 9)
        result = reader.record_by_kind(parsed["records"], 11)
        reduced = reader.encode_pcc_record_body(publication, [14])
        publication_digest = reader.domain_digest(reader.DOMAIN_PUBLICATION_V1, reduced)
        self.assertEqual(publication_digest, reader.bytes_field(publication, 14))
        self.assertEqual(expect["publicationDigest"], publication_digest.hex())
        self.assertEqual(expect["resultEnvelopeDigest"], reader.bytes_field(result, 6).hex())
        self.assertEqual(reader.bytes_field(result, 6), parsed["envelopeDigest"])
        self.assertEqual(expect["field13Type"], reader.field_by_id(publication, 13)["type"])
        self.assertEqual(expect["field15Bytes"], len(reader.bytes_field(publication, 15)))

    def test_descriptor_matrix_canonical_offsets_kinds_and_closure(self) -> None:
        aggregate_kinds = set()
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "descriptor-positive":
                continue
            with self.subTest(case=case["id"]):
                raw = CorpusData.obj(case["object"])
                parsed = reader.parse_evidence_descriptor(raw)
                expect = case["expect"]
                self.assertEqual(raw, reader.encode_evidence_descriptor(parsed))
                reader.validate_descriptor_requirements(parsed)
                reader.validate_descriptor_closure(parsed, CorpusData.closure_resolver())
                counts = {str(kind): 0 for kind in range(1, 12)}
                first_offsets = {}
                previous = None
                by_kind = {}
                for entry in parsed["entries"]:
                    key = (entry["kind"], entry["index"])
                    if previous is not None:
                        self.assertLess(previous, key)
                    previous = key
                    kind = str(entry["kind"])
                    counts[kind] += 1
                    first_offsets.setdefault(kind, entry["offset"])
                    by_kind.setdefault(entry["kind"], []).append(entry["index"])
                    aggregate_kinds.add(entry["kind"])
                    if entry["inline"]:
                        self.assertEqual(reader.sha384(entry["inline"]), entry["contentID"])
                for indices in by_kind.values():
                    self.assertEqual(list(range(len(indices))), indices)
                self.assertEqual(expect["kindCounts"], counts)
                self.assertEqual(expect["firstKindOffsets"], first_offsets)
                epoch = expect["epoch"]
                self.assertEqual(epoch + 1, counts["2"])
                self.assertEqual(epoch, counts["3"])
                self.assertEqual(epoch + 1, counts["4"])
                self.assertEqual(epoch, counts["9"])
                if epoch == 0:
                    self.assertEqual(0, counts["3"])
                    self.assertEqual(0, counts["9"])
                else:
                    self.assertEqual(set(range(1, 12)), {int(kind) for kind, count in counts.items() if count})
        self.assertEqual(set(range(1, 12)), aggregate_kinds)

    def test_transition_payload_positives_roundtrip_and_offsets(self) -> None:
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "transition-positive":
                continue
            with self.subTest(case=case["id"]):
                raw = CorpusData.obj(case["object"])
                parsed = reader.parse_transition_payload(raw)
                self.assertEqual(raw, reader.encode_transition_payload(parsed))
                reader.validate_transition_payload_internals(parsed)
                self.assertEqual(case["expect"]["transitionID"], reader.sha384(raw).hex())
                self.assertEqual(case["expect"]["offsets"], parsed["offsets"])

    def test_matrix_runner_fails_closed_for_incomplete_explicit_binary_pins(self) -> None:
        env = os.environ.copy()
        existing_pythonpath = env.get("PYTHONPATH")
        env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(REPO)
        completed = subprocess.run(
            [sys.executable, "scripts/m8_matrix.py", "--historical-binary", "/bin/true"],
            cwd=REPO,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
        self.assertEqual(b"", completed.stdout)
        self.assertNotEqual(0, completed.returncode)
        error = json.loads(completed.stderr.decode("utf-8"))
        self.assertEqual("pqvcs/m8-matrix-error/v1", error["schema"])
        self.assertEqual("ERR_M8_MATRIX_BINARY_PIN", error["code"], completed.stderr.decode("utf-8"))
        self.assertIn("explicit SHA-384 pin", error["message"])

    def test_matrix_runner_emits_structured_json_for_manifest_error(self) -> None:
        from scripts import m8_matrix

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                m8_matrix.compatibility,
                "validate_manifest",
                side_effect=m8_matrix.compatibility.ManifestError("synthetic manifest mismatch"),
            ),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = m8_matrix.main([])
        self.assertEqual("", stdout.getvalue())
        self.assertEqual(1, rc)
        error = json.loads(stderr.getvalue())
        self.assertEqual("pqvcs/m8-matrix-error/v1", error["schema"])
        self.assertEqual("ERR_M8_MATRIX_MANIFEST", error["code"])
        self.assertEqual("$.manifest", error["path"])
        self.assertIn("synthetic manifest mismatch", error["message"])

    def test_witness_objects_and_rosters_roundtrip_and_bind_digests(self) -> None:
        seen = set()
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "witness-positive":
                continue
            with self.subTest(case=case["id"]):
                expect = case["expect"]
                object_ids = case["objects"]
                request_raw = CorpusData.obj(object_ids["request"])
                receipt_raw = CorpusData.obj(object_ids["receipt"])
                state_raw = CorpusData.obj(object_ids["state"])
                roster_raw = CorpusData.obj(object_ids["roster"])
                request = reader.parse_witness_request(request_raw)
                receipt = reader.parse_witness_receipt(receipt_raw)
                state = reader.parse_witness_state(state_raw)
                roster = reader.parse_roster(roster_raw)
                self.assertEqual(request_raw, reader.encode_witness_request(request))
                self.assertEqual(receipt_raw, reader.encode_witness_receipt(receipt))
                self.assertEqual(state_raw, reader.encode_witness_state(state))
                self.assertEqual(roster_raw, reader.encode_roster(roster))
                self.assertEqual(expect["requestDigest"], request["digest"].hex())
                self.assertEqual(expect["receiptDigest"], receipt["digest"].hex())
                self.assertEqual(expect["stateDigest"], state["digest"].hex())
                self.assertEqual(request["digest"], receipt["requestDigest"])
                self.assertEqual(expect["receiptRequestDigest"], receipt["requestDigest"].hex())
                self.assertEqual(expect["rosterDigest"], reader.sha384(roster_raw).hex())
                self.assertEqual(expect["epoch"], request["roster"]["epoch"])
                self.assertEqual(expect["epoch"], receipt["roster"]["epoch"])
                self.assertEqual(expect["epoch"], state["epoch"])
                self.assertEqual(expect["epoch"], roster["epoch"])
                self.assertEqual(expect["countedOperators"], len(receipt["operators"]))
                self.assertEqual(expect["stateCountedOperators"], len(state["countedOperators"]))
                self.assertEqual(expect["rosterOperators"], len(roster["operators"]))
                self.assertEqual(expect["strictItems"], len(receipt["strictItems"]))
                self.assertEqual(expect["chainLinkEvidence"], len(receipt["chainLinkEvidence"]))
                self.assertEqual(expect["stateOffsets"], state["offsets"])
                seen.add((expect["profile"], expect["epoch"]))
        self.assertEqual({(profile, epoch) for profile in ("strict", "composite") for epoch in (0, 1, 2)}, seen)

    def test_policy_release_packages_parse_and_reconstruct_digests(self) -> None:
        for profile in ("strict", "composite"):
            for epoch in (0, 1, 2):
                object_id = f"{profile}/policy-release/epoch{epoch}"
                with self.subTest(object=object_id):
                    raw = CorpusData.obj(object_id)
                    package = reader.parse_policy_release_package(raw)
                    payload = package["decodedPayload"]
                    self.assertEqual(epoch, payload["policyEpoch"])
                    self.assertEqual(reader.domain_digest(reader.DOMAIN_POLICY_V1, payload["policyBytes"]), payload["policyDigest"])
                    self.assertEqual(package["payload"], raw[4:4 + len(package["payload"])])


class IndependentReaderNegativeTests(unittest.TestCase):
    def run_negative_operation(self, case: dict, raw: bytes) -> None:
        operation = case["operation"]
        if operation == "pcc-v2-only":
            reader.parse_pcc(raw, expected_version=2)
        elif operation == "pcc-v1-only":
            reader.parse_pcc(raw, expected_version=1)
        elif operation == "pcc-v2-parse":
            reader.parse_pcc(raw, expected_version=2)
        elif operation == "pcc-protection":
            parsed = reader.parse_pcc(raw, expected_version=2)
            reader.evaluate_pcc_v2_protection(parsed, expected_strict=True)
        elif operation == "descriptor-parse":
            reader.parse_evidence_descriptor(raw)
        elif operation == "descriptor-requirements":
            parsed = reader.parse_evidence_descriptor(raw)
            reader.validate_descriptor_requirements(parsed)
        elif operation == "transition-payload":
            parsed = reader.parse_transition_payload(raw)
            reader.validate_transition_payload_internals(parsed)
        else:
            raise AssertionError(f"unknown negative operation {operation}")

    def test_negative_vectors_refuse_at_pinned_code_field_and_offset(self) -> None:
        count = 0
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "negative":
                continue
            count += 1
            with self.subTest(case=case["id"]):
                raw = CorpusData.obj(case["object"])
                with self.assertRaises(reader.WireError) as caught:
                    self.run_negative_operation(case, raw)
                exc = caught.exception
                expect = case["expect"]
                self.assertEqual(expect["code"], exc.code)
                if "offset" in expect:
                    self.assertEqual(expect["offset"], exc.offset)
                if "field" in expect:
                    self.assertEqual(expect["field"], exc.field)
                if "readerOffset" in expect:
                    self.assertEqual(expect["readerOffset"], exc.offset)
                if "readerField" in expect:
                    self.assertEqual(expect["readerField"], exc.field)
        self.assertEqual(14, count)

    def test_cut_mutations_are_raw_semantic_inputs_not_local_codec_failures(self) -> None:
        count = 0
        for case in CorpusData.manifest["cases"]:
            if case["type"] != "mutation-inventory":
                continue
            count += 1
            with self.subTest(case=case["id"]):
                base = CorpusData.obj(case["baseObject"])
                mutated = CorpusData.obj(case["object"])
                self.assertEqual(len(base), len(mutated))
                differing = [index for index, pair in enumerate(zip(base, mutated)) if pair[0] != pair[1]]
                self.assertEqual([case["expect"]["offset"]], differing)
                parsed = reader.parse_transition_payload(mutated)
                reader.validate_transition_payload_internals(parsed)
        self.assertEqual(2, count)

    def test_chain_64_passes_and_65_refuses_at_path_index(self) -> None:
        positive = CorpusData.cases["chain/64-transitions-at-bound"]
        negative = CorpusData.cases["chain/65-transitions-over-bound"]
        reader.check_transition_path_bound(positive["chain"])
        self.assertEqual(64, len(positive["chain"]))
        self.assertEqual(65, len(negative["chain"]))
        with self.assertRaises(reader.WireError) as caught:
            reader.check_transition_path_bound(negative["chain"])
        self.assertEqual("ERR_TRANSITION_CHAIN_BOUND", caught.exception.code)
        self.assertEqual(64, caught.exception.offset)

    def test_roundtrip_is_not_digest_or_transition_authority(self) -> None:
        pcc_case = CorpusData.cases["authority/pcc/roundtrip-is-not-digest-authority"]
        raw = CorpusData.obj(pcc_case["object"])
        structural = reader.parse_pcc(raw, verify_bindings=False, expected_version=2)
        self.assertEqual(raw, structural["canonicalBytes"])
        with self.assertRaises(reader.WireError) as caught:
            reader.verify_pcc_bindings(structural)
        self.assertEqual(pcc_case["expect"]["code"], caught.exception.code)
        self.assertEqual(pcc_case["expect"]["field"], caught.exception.field)

        transition_case = CorpusData.cases["authority/transition/roundtrip-is-not-authority"]
        self.assertTrue(transition_case["sameBytes"])
        accept_raw = (ROSTER_DIR / transition_case["acceptFile"]).read_bytes()
        authority_raw = (ROSTER_DIR / transition_case["authorityFile"]).read_bytes()
        self.assertEqual(accept_raw, authority_raw)
        package = reader.parse_transition_package(authority_raw)
        self.assertEqual(package["payload"], reader.encode_transition_payload(package["transition"]))

        roster_manifest = CorpusData.roster
        accept_source = next(case for case in roster_manifest["cases"] if case["id"] == "accept-epoch-1")
        reject_source = next(case for case in roster_manifest["cases"] if case["id"] == "reject-missing-authority")
        genesis = (ROSTER_DIR / roster_manifest["genesis"]["rosterFile"]).read_bytes()
        state = reader.genesis_state(genesis, roster_manifest["pins"])
        accepted = reader.verify_transition_authority(
            accept_raw,
            copy.deepcopy(state),
            roster_case_pins(roster_manifest, accept_source),
            copy.deepcopy(accept_source["facts"]),
        )
        self.assertEqual(1, accepted["epoch"])
        with self.assertRaises(reader.TransitionVectorError) as refusal:
            reader.verify_transition_authority(
                authority_raw,
                copy.deepcopy(state),
                roster_case_pins(roster_manifest, reject_source),
                copy.deepcopy(reject_source["facts"]),
            )
        self.assertEqual(transition_case["expect"]["kind"], refusal.exception.kind)
        self.assertEqual(transition_case["expect"]["field"], refusal.exception.field)
        self.assertEqual(transition_case["expect"]["offset"], refusal.exception.offset)

    def test_transition_package_signature_size_boundaries(self) -> None:
        from docs.m7 import roster_transition_reader as m7_reader

        base_raw = (ROSTER_DIR / "accept-epoch-1.bin").read_bytes()
        base = reader.parse_transition_package(base_raw)
        prefix = reader.frame_bytes(base["payload"]) + reader.frame_bytes(base["signatureAlgorithm"])
        suffix = reader.frame_bytes(base["authorityEvidence"]) + reader.frame_bytes(base["policyCommitEvidence"])
        sig_len_offset = len(prefix)

        for size in (16_385, 65_536):
            with self.subTest(size=size):
                sig = bytes([0xA5]) * size
                pkg = prefix + reader.frame_bytes(sig) + suffix
                parsed = reader.parse_transition_package(pkg)
                self.assertEqual(size, len(parsed["signature"]))
                self.assertEqual(sig, parsed["signature"])
                m7_parsed = m7_reader.decode_package(pkg)
                self.assertEqual(size, len(m7_parsed["signature"]))
                self.assertEqual(sig, m7_parsed["signature"])

        oversized = prefix + reader.frame_bytes(bytes([0xA5]) * 65_537) + suffix
        with self.assertRaises(reader.TransitionVectorError) as caught:
            reader.parse_transition_package(oversized)
        self.assertEqual("Malformed", caught.exception.kind)
        self.assertEqual("S.signature", caught.exception.field)
        self.assertEqual(sig_len_offset, caught.exception.offset)

        with self.assertRaises(m7_reader.VectorError) as m7_caught:
            m7_reader.decode_package(oversized)
        self.assertEqual("Malformed", m7_caught.exception.kind)
        self.assertEqual("S.signature", m7_caught.exception.field)
        self.assertEqual(sig_len_offset, m7_caught.exception.offset)

        empty_sig = prefix + reader.frame_bytes(b"") + suffix
        with self.assertRaises(reader.TransitionVectorError) as empty_caught:
            reader.parse_transition_package(empty_sig)
        self.assertEqual("InvalidValue", empty_caught.exception.kind)
        self.assertEqual("S.signature", empty_caught.exception.field)
        self.assertEqual(sig_len_offset + 4, empty_caught.exception.offset)

        with self.assertRaises(m7_reader.VectorError) as m7_empty_caught:
            m7_reader.decode_package(empty_sig)
        self.assertEqual("InvalidValue", m7_empty_caught.exception.kind)
        self.assertEqual("S.signature", m7_empty_caught.exception.field)
        self.assertEqual(sig_len_offset + 4, m7_empty_caught.exception.offset)

    def test_policy_release_package_signature_size_boundaries(self) -> None:
        base_raw = CorpusData.obj("strict/policy-release/epoch0")
        base = reader.parse_policy_release_package(base_raw)
        prefix = reader.frame_bytes(base["payload"]) + reader.frame_bytes(base["algorithm"])
        sig_len_offset = len(prefix)

        for size in (16_385, 65_536):
            with self.subTest(size=size):
                sig = bytes([0x5A]) * size
                pkg = prefix + reader.frame_bytes(sig)
                parsed = reader.parse_policy_release_package(pkg)
                self.assertEqual(size, len(parsed["signature"]))
                self.assertEqual(sig, parsed["signature"])

        oversized = prefix + reader.frame_bytes(bytes([0x5A]) * 65_537)
        with self.assertRaises(reader.WireError) as caught:
            reader.parse_policy_release_package(oversized)
        self.assertEqual("ERR_POLICY_RELEASE_MALFORMED", caught.exception.code)
        self.assertEqual("S.signature", caught.exception.field)
        self.assertEqual(sig_len_offset, caught.exception.offset)


class IndependentRosterAuthorityTests(unittest.TestCase):
    def test_all_roster_authority_vectors_match_kind_field_and_offset(self) -> None:
        manifest = CorpusData.roster
        genesis_bytes = (ROSTER_DIR / manifest["genesis"]["rosterFile"]).read_bytes()
        self.assertEqual(manifest["genesis"]["rosterSha384"], reader.sha384(genesis_bytes).hex())
        states = {"genesis": reader.genesis_state(genesis_bytes, manifest["pins"])}
        accepts = 0
        rejects = 0
        overlay_cases = {case["sourceCase"]: case for case in CorpusData.manifest["rosterCases"]}
        for source_case in manifest["cases"]:
            with self.subTest(case=source_case["id"]):
                self.assertIn(source_case["id"], overlay_cases)
                overlay = overlay_cases[source_case["id"]]
                package_bytes = (ROSTER_DIR / source_case["file"]).read_bytes()
                self.assertEqual(overlay["sha384"], sha384(package_bytes))
                pins = roster_case_pins(manifest, source_case)
                base_state = copy.deepcopy(states[source_case["base"]])
                base_state.update(copy.deepcopy(source_case.get("stateOverride", {})))
                try:
                    new_state = reader.verify_transition_authority(
                        package_bytes,
                        base_state,
                        pins,
                        copy.deepcopy(source_case["facts"]),
                    )
                except reader.TransitionVectorError as exc:
                    rejects += 1
                    expected = source_case["expect"]
                    self.assertEqual("reject", expected["status"])
                    self.assertEqual(expected["kind"], exc.kind)
                    self.assertEqual(expected["field"], exc.field)
                    self.assertEqual(expected["offset"], exc.offset)
                    self.assertEqual(expected, overlay["expect"])
                else:
                    accepts += 1
                    expected = source_case["expect"]
                    self.assertEqual("accept", expected["status"])
                    self.assertEqual(expected["transitionId"], new_state["transitionId"].hex())
                    self.assertEqual(expected["toRoster"], new_state["rosterDigest"].hex())
                    self.assertEqual(expected["rosterSha384"], reader.sha384(new_state["rosterBytes"]).hex())
                    states[source_case["id"]] = new_state
        self.assertEqual(3, accepts)
        self.assertEqual(25, rejects)


if __name__ == "__main__":
    unittest.main()
