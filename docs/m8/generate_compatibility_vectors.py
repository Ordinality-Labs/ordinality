#!/usr/bin/env python3
"""Generate the frozen M8-1.2 independent-reader compatibility corpus.

The corpus is an overlay beside the immutable M7 corpora, not a copy of their
byte payloads.  Every referenced byte string is pinned by length, SHA-256 and
SHA-384; the tests resolve those pins only through the pinned immutable inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Mapping

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import independent_reader as reader  # noqa: E402

OUT = HERE / "compatibility-vectors" / "manifest.json"
WIRE_MANIFEST = ROOT / "docs/m7/wire-vectors/manifest.json"
ROSTER_MANIFEST = ROOT / "docs/m7/roster-transition-vectors/manifest.json"
COMPATIBILITY_MANIFEST = HERE / "compatibility-manifest.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def pin_file(path: Path, role: str) -> dict[str, Any]:
    data = path.read_bytes()
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "role": role,
        "bytes": len(data),
        "sha256": sha256(data),
        "sha384": sha384(data),
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def wire_bytes(objects: Mapping[str, Any], object_id: str) -> bytes:
    return bytes.fromhex(str(objects[object_id]["bytesHex"]))


def wire_case(cases: Mapping[str, Any], case_id: str) -> dict[str, Any]:
    return dict(cases[case_id])


def copy_expect(case: Mapping[str, Any]) -> dict[str, Any]:
    return dict(case.get("expect", {}))


def object_pin(source: str, source_id: str, kind: str, data: bytes, **extra: Any) -> dict[str, Any]:
    out = {
        "id": f"{source}/{source_id}",
        "source": source,
        "sourceId": source_id,
        "kind": kind,
        "byteLength": len(data),
        "sha256": sha256(data),
        "sha384": sha384(data),
    }
    out.update(extra)
    return out


def build() -> dict[str, Any]:
    wire = load_json(WIRE_MANIFEST)
    roster = load_json(ROSTER_MANIFEST)
    objects = wire["objects"]
    cases_by_id = {case["id"]: case for case in wire["cases"]}
    object_entries = []
    for object_id in sorted(objects):
        obj = objects[object_id]
        data = wire_bytes(objects, object_id)
        object_entries.append(object_pin(
            "m7-wire",
            object_id,
            str(obj["kind"]),
            data,
            profile=obj.get("profile"),
            epoch=obj.get("epoch"),
        ))
    roster_dir = ROSTER_MANIFEST.parent
    for path in sorted(roster_dir.glob("*.bin")):
        data = path.read_bytes()
        object_entries.append(object_pin(
            "m7-roster-file",
            path.name,
            "roster-transition-package" if path.name != "genesis-roster.bin" else "witness-roster",
            data,
            path=f"docs/m7/roster-transition-vectors/{path.name}",
        ))

    closure_bytes = {}
    for object_id, obj in objects.items():
        closure_bytes.setdefault(bytes.fromhex(str(obj["sha384"])), wire_bytes(objects, object_id))

    def closure_resolver(digest: bytes):
        return closure_bytes.get(digest)

    vector_cases: list[dict[str, Any]] = []

    def add(case: dict[str, Any]) -> None:
        vector_cases.append(case)

    # Positive PCC matrix: two signature profiles across epochs 0, 1 and 2.
    for profile in ("strict", "composite"):
        for epoch in (0, 1, 2):
            object_id = f"{profile}/change-proof-v2/epoch{epoch}"
            raw = wire_bytes(objects, object_id)
            parsed = reader.parse_pcc(raw, expected_version=2)
            protection = reader.evaluate_pcc_v2_protection(
                parsed,
                require_reconciliation=False,
                expected_strict=(profile == "strict"),
                resolver=closure_resolver,
            )
            publication = reader.record_by_kind(parsed["records"], 9)
            descriptor = protection["descriptor"]
            add({
                "id": f"pcc/{profile}/epoch{epoch}/protected-roundtrip",
                "type": "pcc-v2-positive",
                "operation": "parse-v2-verify-bindings-codec-control",
                "object": object_id,
                "expect": {
                    "outcome": "accept",
                    "reencode": "byte-exact",
                    "profile": profile,
                    "epoch": epoch,
                    "field13Type": reader.PCC_BYTES,
                    "requiredWitness": protection["required"],
                    "strictWitness": protection["strict"],
                    "descriptorEpoch": epoch,
                    "descriptorEntryCount": len(descriptor["entries"]),
                    "descriptorOffset": protection["descriptorOffset"],
                    "publicationDigestOffset": protection["field14Offset"],
                    "field15Offset": protection["field15Offset"],
                    "field15Bytes": len(protection["field15"]),
                    "semanticAuthority": "not-claimed-empty-reconciliation",
                    "publicationDigest": reader.bytes_field(publication, 14).hex(),
                    "envelopeDigest": parsed["envelopeDigest"].hex(),
                    "transportDigest": parsed["transportDigest"].hex(),
                },
            })

    # Historical v1 positive control: the independent reader must parse the
    # original proof as v1, project the historical transport digest directly,
    # and reconstruct every v1 digest preimage without relabeling it as v2.
    legacy_id = "legacy/change-proof-v1"
    legacy_raw = wire_bytes(objects, legacy_id)
    legacy_parsed = reader.parse_pcc(legacy_raw, expected_version=1)
    legacy_publication = reader.record_by_kind(legacy_parsed["records"], 9)
    legacy_result = reader.record_by_kind(legacy_parsed["records"], 11)
    add({
        "id": "pcc/legacy-v1/historical-roundtrip",
        "type": "pcc-v1-positive",
        "operation": "parse-v1-verify-historical-bindings",
        "object": legacy_id,
        "expect": {
            "outcome": "accept",
            "reencode": "byte-exact",
            "schema": "pqvcs/change-proof/v1",
            "envelopeDigest": legacy_parsed["envelopeDigest"].hex(),
            "transportDigest": legacy_parsed["transportDigest"].hex(),
            "publicationDigest": reader.bytes_field(legacy_publication, 14).hex(),
            "resultEnvelopeDigest": reader.bytes_field(legacy_result, 6).hex(),
            "field13Type": reader.PCC_BYTES_LIST,
            "field15Bytes": len(reader.bytes_field(legacy_publication, 15)),
            "envelopeDigestEqualsTransport": legacy_parsed["envelopeDigest"] == legacy_parsed["transportDigest"],
        },
    })

    # Single-version dispatch and protected-proof negative controls.  The
    # immutable M7 expectation is copied verbatim; readerOffset is additive
    # when the source oracle did not pin an offset for that case.
    pcc_negatives = [
        ("negative/mixed-version/v1-read-as-v2", "legacy/change-proof-v1", "pcc-v2-only"),
        ("negative/mixed-version/v2-read-as-v1", "strict/change-proof-v2/epoch1", "pcc-v1-only"),
        ("negative/pcc/publication-field13-list-shape", "negative-object/pcc/publication-field13-list-shape", "pcc-v2-parse"),
        ("negative/pcc/publication-v1-digest-domain", "negative-object/pcc/publication-v1-digest-domain", "pcc-v2-parse"),
        ("negative/pcc/required-evidence-missing", "negative-object/pcc/required-evidence-missing", "pcc-protection"),
        ("negative/pcc/stripped-required-flag", "negative-object/pcc/stripped-required-flag", "pcc-protection"),
    ]
    for case_id, object_id, operation in pcc_negatives:
        source = wire_case(cases_by_id, case_id)
        expect = copy_expect(source)
        raw = wire_bytes(objects, object_id)
        try:
            if operation == "pcc-v2-only":
                reader.parse_pcc(raw, expected_version=2)
            elif operation == "pcc-v1-only":
                reader.parse_pcc(raw, expected_version=1)
            elif operation == "pcc-v2-parse":
                reader.parse_pcc(raw, expected_version=2)
            else:
                parsed = reader.parse_pcc(raw, expected_version=2)
                reader.evaluate_pcc_v2_protection(parsed, expected_strict=True)
        except reader.WireError as exc:
            expect.setdefault("readerField", exc.field)
            expect.setdefault("readerOffset", exc.offset)
        add({
            "id": case_id.replace("negative/", "pcc-negative/"),
            "type": "negative",
            "operation": operation,
            "object": object_id,
            "sourceCase": case_id,
            "expect": expect,
        })

    # Descriptor positives pin canonical ordering, all eleven kind coverage
    # across the epoch matrix, and exact first-entry offsets per kind.
    for profile in ("strict", "composite"):
        for epoch in (0, 1, 2):
            object_id = f"{profile}/witness-evidence/epoch{epoch}"
            parsed = reader.parse_evidence_descriptor(wire_bytes(objects, object_id))
            counts = {str(kind): 0 for kind in range(1, 12)}
            first_offsets = {}
            for entry in parsed["entries"]:
                kind = int(entry["kind"])
                counts[str(kind)] += 1
                first_offsets.setdefault(str(kind), int(entry["offset"]))
            add({
                "id": f"descriptor/{profile}/epoch{epoch}/canonical",
                "type": "descriptor-positive",
                "operation": "descriptor-parse-requirements",
                "object": object_id,
                "expect": {
                    "outcome": "accept",
                    "reencode": "byte-exact",
                    "profile": profile,
                    "epoch": epoch,
                    "kindCounts": counts,
                    "firstKindOffsets": first_offsets,
                    "digestOffsets": dict(parsed["offsets"]),
                },
            })

    for case_id, object_id, operation in (
        ("negative/descriptor/missing-request", "negative-object/descriptor/missing-request", "descriptor-requirements"),
        ("negative/descriptor/duplicate-kind-index", "negative-object/descriptor/duplicate-kind-index", "descriptor-parse"),
        ("negative/descriptor/unknown-kind", "negative-object/descriptor/unknown-kind", "descriptor-parse"),
        ("negative/descriptor/inline-content-conflict", "negative-object/descriptor/inline-content-conflict", "descriptor-parse"),
    ):
        source = wire_case(cases_by_id, case_id)
        add({
            "id": case_id.replace("negative/", "descriptor-negative/"),
            "type": "negative",
            "operation": operation,
            "object": object_id,
            "sourceCase": case_id,
            "expect": copy_expect(source),
        })

    # Witness request/receipt/state and canonical roster positives complete the
    # external evidence-object formats referenced by the descriptor closure.
    for profile in ("strict", "composite"):
        for epoch in (0, 1, 2):
            request_id = f"{profile}/witness-request/epoch{epoch}"
            receipt_id = f"{profile}/witness-receipt/epoch{epoch}"
            state_id = f"{profile}/witness-state/epoch{epoch}"
            roster_id = f"{profile}/roster/epoch{epoch}"
            request = reader.parse_witness_request(wire_bytes(objects, request_id))
            receipt = reader.parse_witness_receipt(wire_bytes(objects, receipt_id))
            state = reader.parse_witness_state(wire_bytes(objects, state_id))
            roster_parsed = reader.parse_roster(wire_bytes(objects, roster_id))
            add({
                "id": f"witness/{profile}/epoch{epoch}/canonical-closure-objects",
                "type": "witness-positive",
                "operation": "witness-request-receipt-state-roster",
                "objects": {
                    "request": request_id,
                    "receipt": receipt_id,
                    "state": state_id,
                    "roster": roster_id,
                },
                "expect": {
                    "outcome": "accept",
                    "reencode": "byte-exact",
                    "profile": profile,
                    "epoch": epoch,
                    "requestDigest": request["digest"].hex(),
                    "receiptDigest": receipt["digest"].hex(),
                    "stateDigest": state["digest"].hex(),
                    "receiptRequestDigest": receipt["requestDigest"].hex(),
                    "rosterDigest": reader.sha384(wire_bytes(objects, roster_id)).hex(),
                    "countedOperators": len(receipt["operators"]),
                    "stateCountedOperators": len(state["countedOperators"]),
                    "rosterOperators": len(roster_parsed["operators"]),
                    "strictItems": len(receipt["strictItems"]),
                    "chainLinkEvidence": len(receipt["chainLinkEvidence"]),
                    "stateOffsets": dict(state["offsets"]),
                },
            })

    # Standalone transition payload positives and byte-local negatives.
    for profile in ("strict", "composite"):
        for epoch in (1, 2):
            object_id = f"{profile}/transition-payload/epoch{epoch}"
            raw = wire_bytes(objects, object_id)
            parsed = reader.parse_transition_payload(raw)
            add({
                "id": f"transition/{profile}/epoch{epoch}/canonical-payload",
                "type": "transition-positive",
                "operation": "transition-payload",
                "object": object_id,
                "expect": {
                    "outcome": "accept",
                    "reencode": "byte-exact",
                    "profile": profile,
                    "fromEpoch": epoch - 1,
                    "toEpoch": epoch,
                    "transitionID": sha384(raw),
                    "offsets": {key: int(value) for key, value in parsed["offsets"].items()},
                },
            })

    for case_id, object_id in (
        ("negative/transition/epoch-gap", "negative-object/transition/epoch-gap"),
        ("negative/transition/epoch-overflow", "negative-object/transition/epoch-overflow"),
        ("negative/transition/previous-nonzero-at-genesis", "negative-object/transition/previous-nonzero-at-genesis"),
        ("negative/transition/successor-roster-digest", "negative-object/transition/successor-roster-digest"),
    ):
        source = wire_case(cases_by_id, case_id)
        add({
            "id": case_id.replace("negative/", "transition-negative/"),
            "type": "negative",
            "operation": "transition-payload",
            "object": object_id,
            "sourceCase": case_id,
            "expect": copy_expect(source),
        })

    # Cut mutations are semantic inputs, not internally invalid payloads.  Pin
    # the exact mutation locations while authority replay is represented by the
    # executable roster cases below.
    for case_id, object_id in (
        ("negative/transition/cut-receipt", "negative-object/transition/cut-receipt"),
        ("negative/transition/cut-root-target", "negative-object/transition/cut-root-target"),
    ):
        source = wire_case(cases_by_id, case_id)
        add({
            "id": case_id.replace("negative/", "transition-mutation/"),
            "type": "mutation-inventory",
            "operation": "compare-mutation-offset",
            "object": object_id,
            "baseObject": "strict/transition-payload/epoch1",
            "sourceCase": case_id,
            "expect": copy_expect(source),
        })

    # Chain-bound cases are logical path vectors.  Copy the exact chain links so
    # this overlay can be evaluated without rederiving the recipe.
    for source_id in ("positive/chain/64-transitions-at-bound", "negative/chain/65-transitions-over-bound"):
        source = wire_case(cases_by_id, source_id)
        add({
            "id": source_id.replace("positive/chain/", "chain/").replace("negative/chain/", "chain/"),
            "type": "chain-bound",
            "operation": "chain-path-bound",
            "sourceCase": source_id,
            "chain": source["chain"],
            "expect": copy_expect(source),
        })

    # Round-trip is not authority, in both wire families.
    add({
        "id": "authority/pcc/roundtrip-is-not-digest-authority",
        "type": "authority-distinction",
        "operation": "pcc-roundtrip-then-bindings",
        "object": "negative-object/pcc/publication-v1-digest-domain",
        "expect": {
            "structuralOutcome": "accept",
            "structuralReencode": "byte-exact",
            "bindingOutcome": "refusal",
            "code": "ERR_PCC_DIGEST_MISMATCH",
            "field": "publication.publicationDigest",
        },
    })
    accept_file = "accept-epoch-1.bin"
    reject_file = "reject-missing-authority.bin"
    accept_bytes = (roster_dir / accept_file).read_bytes()
    reject_bytes = (roster_dir / reject_file).read_bytes()
    reject_case = next(case for case in roster["cases"] if case["id"] == "reject-missing-authority")
    add({
        "id": "authority/transition/roundtrip-is-not-authority",
        "type": "authority-distinction",
        "operation": "transition-roundtrip-then-authority",
        "acceptFile": accept_file,
        "authorityFile": reject_file,
        "sameBytes": accept_bytes == reject_bytes,
        "expect": {
            "structuralOutcome": "accept",
            "authorityOutcome": "reject",
            "kind": reject_case["expect"]["kind"],
            "field": reject_case["expect"]["field"],
            "offset": reject_case["expect"]["offset"],
        },
    })

    roster_cases = []
    for case in roster["cases"]:
        file_data = (roster_dir / case["file"]).read_bytes()
        roster_cases.append({
            "id": f"roster/{case['id']}",
            "sourceCase": case["id"],
            "file": f"docs/m7/roster-transition-vectors/{case['file']}",
            "byteLength": len(file_data),
            "sha256": sha256(file_data),
            "sha384": sha384(file_data),
            "base": case["base"],
            "expect": dict(case["expect"]),
        })

    return {
        "schema": "pqvcs/m8-compatibility-vectors/v1",
        "task": "M8-1.2",
        "scrum": "SCRUM-293",
        "status": "synthetic local independent-reader corpus; not a wire freeze",
        "boundary": {
            "syntheticOnly": True,
            "externalTenantData": False,
            "externalServiceDependency": False,
            "formatFreeze": False,
            "g1ExternalAdmission": "closed",
            "m7Vectors": "immutable input oracle; this corpus is an overlay beside them",
            "m7ProtectedProofs": "codec controls derived from the legacy template; empty field 15 is recorded, not claimed as a completed M8 reconciliation journey",
            "roundTripIsNotAuthority": True,
        },
        "sources": {
            "wireVectors": pin_file(WIRE_MANIFEST, "immutable M7 wire vector manifest"),
            "rosterTransitionVectors": pin_file(ROSTER_MANIFEST, "immutable M7 roster-transition vector manifest"),
            "compatibilityManifest": pin_file(COMPATIBILITY_MANIFEST, "M8-0.1 compatibility inventory"),
        },
        "limits": {
            "transitionsPerVerificationPath": reader.MAX_TRANSITIONS_PER_PATH,
            "descriptorEntries": reader.MAX_DESCRIPTOR_ENTRIES,
            "descriptorBytes": reader.MAX_DESCRIPTOR_BYTES,
            "evidenceObjectBytes": reader.MAX_EVIDENCE_OBJECT_BYTES,
            "canonicalRosterTransitionEvidenceBytes": reader.MAX_TRANSITION_RECORD_BYTES,
            "candidateTransitionPackageBytes": reader.MAX_UNIT_PACKAGE_BYTES,
            "historicalStandalonePackageBytes": reader.MAX_HISTORICAL_PACKAGE_BYTES,
            "v2PccBytes": reader.MAX_V2_PCC_BYTES,
            "operatorsPerRoster": reader.MAX_OPERATORS,
        },
        "coverage": {
            "profiles": ["strict", "composite"],
            "epochs": [0, 1, 2],
            "transitionEpochs": [1, 2],
            "evidenceKinds": {str(kind): name for kind, name in reader.EVIDENCE_KIND_NAMES.items()},
            "positivePccCases": 6,
            "positiveLegacyPccCases": 1,
            "positiveDescriptorCases": 6,
            "positiveTransitionPayloadCases": 4,
            "positiveWitnessObjectCases": 6,
            "rosterAuthorityCases": len(roster_cases),
            "chainBoundaries": [64, 65],
            "wireObjectReferences": 76,
        },
        "objects": object_entries,
        "cases": vector_cases,
        "rosterCases": roster_cases,
    }


def render(manifest: Mapping[str, Any]) -> str:
    return json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def write_corpus(check: bool = False) -> int:
    rendered = render(build())
    if check:
        ok = OUT.is_file() and OUT.read_text(encoding="utf-8") == rendered
        print("m8 compatibility vectors: frozen" if ok else "m8 compatibility vectors: stale")
        return 0 if ok else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {OUT} with {len(json.loads(rendered)['cases'])} cases")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="verify that the frozen corpus is current")
    args = parser.parse_args()
    return write_corpus(check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
