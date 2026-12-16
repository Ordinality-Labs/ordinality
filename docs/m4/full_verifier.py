#!/usr/bin/env python3
"""DF-09 independent full verifier for the approved M4 wire format.

The verifier consumes a pinned JSON vector manifest containing exact bytes,
key references, expected positive outcomes and expected negative error
positions.  It does not import or invoke the production Rust parser or replay
implementation.  Byte structure is checked with the standalone Python reader,
semantic replay with the independent Python replay reducers, and every digest
or signature decision with the approved AWS-LC primitive boundary.

Exit statuses are intentionally distinct: 0 means every required positive and
negative vector passed; 1 means a vector was invalid or a negative was
accepted; 7 means verification is incomplete or cryptographic agreement is
unavailable.  A missing input is never a pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:
    from . import python_reader, python_replay, python_trust
except ImportError:  # direct script/unittest discovery use
    import python_reader  # type: ignore[no-redef]
    import python_replay  # type: ignore[no-redef]
    import python_trust  # type: ignore[no-redef]

MANIFEST_SCHEMA = "m4-df09-verifier-manifest/v1"
REPORT_SCHEMA = "m4-df09-verifier-report/v1"
EXIT_VERIFIED = 0
EXIT_INVALID = 1
EXIT_UNVERIFIED = 7

REPLAY_FAMILIES = ("prefix", "identity", "merge", "redaction")
RESERVED_TYPE_NAMES = (
    "tag/v1",
    "coauthorattestation/v1",
    "deppointer/v1",
    "logfreeze/v1",
    "segmentgenesis/v1",
    "hashtranslation/v1",
    "hashmigration/v1",
    "workspace/v1",
    "workattempt/v1",
    "workcheckpoint/v1",
    "localop/v2",
)
UNALLOCATED_TYPE_NAMES = (
    "review-comments",
    "artifact-provenance-ref",
    "namespace-event",
)


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class CaseResult:
    case_id: str
    family: str
    expected: str
    actual: str
    ok: bool
    detail: str = ""
    offset: Optional[int] = None

    def plain(self) -> Mapping[str, Any]:
        out: Dict[str, Any] = {
            "id": self.case_id,
            "family": self.family,
            "expected": self.expected,
            "actual": self.actual,
            "ok": self.ok,
            "detail": self.detail,
        }
        if self.offset is not None:
            out["offset"] = self.offset
        return out


@dataclass(frozen=True)
class VerificationReport:
    status: str
    results: Tuple[CaseResult, ...]
    missing: Tuple[str, ...] = ()
    manifest_sha256: str = ""
    wire_table_sha256: str = ""
    detail: str = ""

    def plain(self) -> Mapping[str, Any]:
        counts: Dict[str, int] = {}
        for result in self.results:
            counts[result.family] = counts.get(result.family, 0) + 1
        return {
            "schema": REPORT_SCHEMA,
            "status": self.status,
            "detail": self.detail,
            "manifestSha256": self.manifest_sha256,
            "wireTableSha256": self.wire_table_sha256,
            "caseCount": len(self.results),
            "familyCounts": dict(sorted(counts.items())),
            "missing": list(self.missing),
            "results": [result.plain() for result in self.results],
        }


def _hex(data: bytes) -> str:
    return data.hex()


def _sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def _required_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ManifestError(f"{name} must be an object")
    return value


def _required_string(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{name} must be a nonempty string")
    return value


def _hex_field(container: Mapping[str, Any], name: str, allow_empty: bool = True) -> bytes:
    value = container.get(name)
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ManifestError(f"{name} must be lowercase hexadecimal")
    if len(value) % 2 or value.lower() != value:
        raise ManifestError(f"{name} must be even lowercase hexadecimal")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ManifestError(f"{name} must be hexadecimal") from exc


def _case_bytes(case: Mapping[str, Any], *names: str) -> bytes:
    for name in names:
        if name in case:
            return _hex_field(case, name)
    raise ManifestError(f"case {case.get('id', '?')} lacks one of {', '.join(names)}")


def _expect(case: Mapping[str, Any]) -> Mapping[str, Any]:
    return _required_mapping(case.get("expect"), f"case {case.get('id', '?')} expect")


def _expect_status(case: Mapping[str, Any]) -> str:
    return _required_string(_expect(case).get("status"), f"case {case.get('id', '?')} expect.status")


def _result(case: Mapping[str, Any], actual: str, ok: bool, detail: str = "", offset: Optional[int] = None) -> CaseResult:
    return CaseResult(
        str(case.get("id", "?")),
        str(case.get("family", "?")),
        _expect_status(case),
        actual,
        ok,
        detail,
        offset,
    )


def _decode_error_result(case: Mapping[str, Any], exc: python_reader.DecodeError) -> CaseResult:
    exp = _expect(case)
    expected_kind = exp.get("error")
    expected_field = exp.get("field")
    expected_offset = exp.get("offset")
    problems: List[str] = []
    if expected_kind is not None and exc.kind != expected_kind:
        problems.append(f"error kind {exc.kind} != {expected_kind}")
    if expected_field is not None and exc.field != expected_field:
        problems.append(f"error field {exc.field} != {expected_field}")
    if expected_offset is not None and exc.offset != expected_offset:
        problems.append(f"error offset {exc.offset} != {expected_offset}")
    if problems:
        return _result(case, "wrong-error", False, "; ".join(problems), exc.offset)
    return _result(case, "rejected", True, f"{exc.kind} in {exc.field} at byte {exc.offset}", exc.offset)


def verify_decode_positive(case: Mapping[str, Any]) -> CaseResult:
    data = _case_bytes(case, "bytesHex", "payloadHex")
    try:
        record = python_reader.decode_any(data, str(case.get("profile", "either")))
        encoded = python_reader.encode_record(record)
    except python_reader.DecodeError as exc:
        return _result(case, "rejected", False, f"{exc.kind}: {exc}", exc.offset)
    except (python_reader.SpecError, ValueError) as exc:
        return _result(case, "spec-error", False, str(exc), 0)
    if encoded != data:
        return _result(case, "accepted", False, "decoded model did not re-encode byte-for-byte", 0)
    expected_type = case.get("recordType")
    if expected_type is not None and record.record_type != expected_type:
        return _result(case, "accepted", False, f"decoded {record.record_type}, expected {expected_type}", 0)
    if "byteLength" in case and len(data) != int(case["byteLength"]):
        return _result(case, "accepted", False, "byteLength pin differs", 0)
    if "sha384" in case and _sha384(data).hex() != str(case["sha384"]):
        return _result(case, "accepted", False, "SHA-384 pin differs", 0)
    return _result(case, "accepted", True, f"{record.record_type} re-encoded byte-exactly")


def verify_decode_negative(case: Mapping[str, Any]) -> CaseResult:
    data = _case_bytes(case, "bytesHex", "payloadHex")
    try:
        record = python_reader.decode_any(data, str(case.get("profile", "either")))
        encoded = python_reader.encode_record(record)
    except python_reader.DecodeError as exc:
        return _decode_error_result(case, exc)
    except (python_reader.SpecError, ValueError) as exc:
        return _result(case, "spec-error", False, str(exc), 0)
    detail = f"negative vector was accepted as {record.record_type}"
    if encoded != data:
        detail += " but did not round-trip"
    return _result(case, "accepted-negative", False, detail, 0)


def verify_reserved_refusal(case: Mapping[str, Any]) -> CaseResult:
    data = _case_bytes(case, "bytesHex", "payloadHex")
    try:
        record_type = python_reader.detect_record_type(data)
    except python_reader.DecodeError as exc:
        return _decode_error_result(case, exc)
    return _result(case, "accepted-negative", False, f"reserved/unallocated name detected as {record_type}", 0)


def verify_admission_refusal(case: Mapping[str, Any], activations: Mapping[str, str]) -> CaseResult:
    record_type = _required_string(case.get("recordType"), f"case {case.get('id', '?')} recordType")
    activation = activations.get(record_type)
    if activation is None:
        return _result(case, "unregistered", False, "record type is absent from the standalone registry", 0)
    data = _case_bytes(case, "bytesHex", "payloadHex")
    try:
        record = python_reader.decode_any(data, str(case.get("profile", "either")))
        if python_reader.encode_record(record) != data:
            return _result(case, "noncanonical", False, "admission input does not re-encode exactly", 0)
    except python_reader.DecodeError as exc:
        return _result(case, "malformed-input", False, f"admission vector is not a canonical record: {exc}", exc.offset)

    admitted = activation == "core"
    if "kind 3" in activation or "kind 2 only" in activation:
        kind = record.fields.get("kind")
        if isinstance(kind, python_reader.UIntValue):
            admitted = (record_type == "agentrun/v1" and kind.value == 3) or (record_type == "capsule/v1" and kind.value == 2)
    if admitted:
        return _result(case, "admitted", False, f"{record_type} is active for this exact kind/profile", 0)

    exp = _expect(case)
    problems: List[str] = []
    if exp.get("error", "NotEnabled") != "NotEnabled":
        problems.append(f"expected error {exp.get('error')} is not the admission refusal NotEnabled")
    if exp.get("field", "tag") != "tag":
        problems.append(f"expected field {exp.get('field')} is not tag")
    if exp.get("offset", 0) != 0:
        problems.append(f"expected offset {exp.get('offset')} is not 0")
    detail = f"{record_type} activation is {activation}; exact refusal NotEnabled/tag/0"
    return _result(case, "refused" if not problems else "wrong-error", not problems, detail, 0)


def verify_signed_case(case: Mapping[str, Any], verifier: python_trust.TrustVerifier, keys: Mapping[str, bytes]) -> CaseResult:
    payload = _case_bytes(case, "payloadHex")
    signature = _case_bytes(case, "signatureHex")
    algorithm = _case_bytes(case, "signatureAlgorithmHex", "algorithmHex")
    key_ref = _required_string(case.get("signerKeyRef"), f"case {case.get('id', '?')} signerKeyRef")
    typed_key = keys.get(key_ref)
    if typed_key is None:
        return _result(case, "incomplete", False, f"missing key reference {key_ref}")
    report = verifier.verify_signed_payload(
        payload,
        algorithm,
        signature,
        typed_key,
        str(case.get("recordType")) if case.get("recordType") else None,
    )
    expected = _expect_status(case)
    ok = report.status == expected
    return _result(case, report.status, ok, report.detail, report.checks[-1].offset if report.checks else None)


def verify_certificate_case(case: Mapping[str, Any], verifier: python_trust.TrustVerifier, keys: Mapping[str, bytes]) -> CaseResult:
    package = _case_bytes(case, "packageHex")
    root_keys: Dict[bytes, bytes] = {}
    root_key_map = _required_mapping(case.get("rootKeys"), f"case {case.get('id', '?')} rootKeys")
    for root_id_hex, ref in root_key_map.items():
        typed = keys.get(str(ref))
        if typed is None:
            return _result(case, "incomplete", False, f"missing root key reference {ref}")
        root_keys[bytes.fromhex(str(root_id_hex))] = typed
    report = verifier.verify_certificate_package(package, root_keys)
    expected = _expect_status(case)
    return _result(case, report.status, report.status == expected, report.detail, report.checks[-1].offset if report.checks else None)


def verify_checkpoint_case(case: Mapping[str, Any], verifier: python_trust.TrustVerifier, keys: Mapping[str, bytes]) -> CaseResult:
    payload = _case_bytes(case, "payloadHex")
    signature = _case_bytes(case, "signatureHex")
    algorithm = _case_bytes(case, "signatureAlgorithmHex", "algorithmHex")
    package = _case_bytes(case, "certificatePackageHex")
    root_keys: Dict[bytes, bytes] = {}
    root_key_map = _required_mapping(case.get("rootKeys"), f"case {case.get('id', '?')} rootKeys")
    for root_id_hex, ref in root_key_map.items():
        typed = keys.get(str(ref))
        if typed is None:
            return _result(case, "incomplete", False, f"missing root key reference {ref}")
        root_keys[bytes.fromhex(str(root_id_hex))] = typed
    report = verifier.verify_checkpoint(payload, algorithm, signature, package, root_keys)
    expected = _expect_status(case)
    return _result(case, report.status, report.status == expected, report.detail, report.checks[-1].offset if report.checks else None)


def _pins(cls: Any, value: Any) -> Any:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ManifestError("pins must be an object")
    def convert(item: Any) -> Any:
        if isinstance(item, str):
            return bytes.fromhex(item)
        if isinstance(item, (list, tuple)):
            return tuple(convert(x) for x in item)
        return item

    converted = {key: convert(item) for key, item in value.items()}
    return cls(**converted)


def _object_tuple(value: Mapping[str, Any]) -> Tuple[bytes, bytes]:
    return (str(value["algorithm"]).encode("ascii"), bytes.fromhex(str(value["digest"])))


def _replay_failure(case: Mapping[str, Any], exc: python_replay.ReplayError) -> CaseResult:
    exp = _expect(case)
    problems: List[str] = []
    for key, actual in (("error", exc.kind), ("family", exc.family), ("position", exc.position), ("offset", exc.offset)):
        if key in exp and exp[key] != actual:
            problems.append(f"{key} {actual!r} != {exp[key]!r}")
    if problems:
        return _result(case, "wrong-error", False, "; ".join(problems), exc.offset)
    return _result(case, "rejected", True, str(exc), exc.offset)


def verify_prefix_case(case: Mapping[str, Any], boundary: python_trust.PrimitiveBoundary) -> CaseResult:
    rows = case.get("entries")
    if not isinstance(rows, list):
        raise ManifestError(f"case {case.get('id', '?')} entries must be a list")
    entries = []
    for row in rows:
        row = _required_mapping(row, "prefix entry")
        entries.append(
            python_replay.PrefixEntry(
                _hex_field(row, "envelopeHex"),
                _hex_field(row, "payloadHex"),
                _hex_field(row, "signatureHex") if "signatureHex" in row else b"",
                bool(row.get("generatedPolicyOutput", False)),
            )
        )
    pins = _pins(python_replay.PrefixPins, case.get("pins")) if case.get("pins") is not None else None
    try:
        outcome = python_replay.replay_prefix(entries, boundary, str(case.get("hashAlgorithm", "sha384")).encode("ascii"), pins)
    except python_replay.ReplayError as exc:
        return _replay_failure(case, exc)
    if _expect_status(case) != "accepted":
        return _result(case, "accepted-negative", False, "prefix vector was accepted")
    expected_outcome = case.get("expectedOutcome")
    if expected_outcome is not None:
        try:
            python_replay.compare_plain(outcome.plain(), _required_mapping(expected_outcome, "expectedOutcome"), "prefix")
        except python_replay.ReplayError as exc:
            return _result(case, "outcome-mismatch", False, str(exc), exc.offset)
    return _result(case, "accepted", True, "prefix replay matched the pinned outcome")


def verify_identity_case(case: Mapping[str, Any], boundary: python_trust.PrimitiveBoundary, keys: Mapping[str, bytes]) -> CaseResult:
    rows = case.get("records")
    if not isinstance(rows, list):
        raise ManifestError(f"case {case.get('id', '?')} records must be a list")
    inputs = []
    for row in rows:
        row = _required_mapping(row, "identity record")
        inputs.append(
            python_replay.SignedRecordInput(
                _hex_field(row, "payloadHex"),
                _hex_field(row, "signatureHex"),
                int(row.get("atMs", 0)),
            )
        )
    key_refs = case.get("typedKeyRefs", [])
    if not isinstance(key_refs, list):
        raise ManifestError("typedKeyRefs must be a list")
    typed_keys = []
    for ref in key_refs:
        typed = keys.get(str(ref))
        if typed is None:
            return _result(case, "incomplete", False, f"missing typed key reference {ref}")
        typed_keys.append(typed)
    pins = _pins(python_replay.IdentityPins, case.get("pins")) if case.get("pins") is not None else None
    replayer = python_replay.IdentityReplayer(
        boundary,
        typed_keys,
        pins=pins,
        hash_algorithm=str(case.get("hashAlgorithm", "sha384")).encode("ascii"),
        verify_signatures=bool(case.get("verifySignatures", True)),
    )
    try:
        outcome = replayer.replay(inputs)
    except python_replay.ReplayError as exc:
        return _replay_failure(case, exc)
    if _expect_status(case) != "accepted":
        return _result(case, "accepted-negative", False, "identity vector was accepted")
    expected_outcome = case.get("expectedOutcome")
    if expected_outcome is not None:
        try:
            python_replay.compare_plain(outcome.plain(), _required_mapping(expected_outcome, "expectedOutcome"), "identity")
        except python_replay.ReplayError as exc:
            return _result(case, "outcome-mismatch", False, str(exc), exc.offset)
    return _result(case, "accepted", True, "identity replay matched the pinned outcome")


def verify_merge_case(case: Mapping[str, Any]) -> CaseResult:
    facts_map = _required_mapping(case.get("facts"), f"case {case.get('id', '?')} facts")
    facts = python_replay.MergeFacts(
        repo=bytes.fromhex(str(facts_map["repo"])),
        actual_head=bytes.fromhex(str(facts_map["actualHead"])),
        source=bytes.fromhex(str(facts_map["source"])),
        recomputed_bases=tuple(bytes.fromhex(x) for x in facts_map["recomputedBases"]),
        policy_id=bytes.fromhex(str(facts_map["policyID"])),
        resolution_ids=tuple(_object_tuple(x) for x in facts_map["resolutionIDs"]),
        result_tree_id=_object_tuple(_required_mapping(facts_map["resultTreeID"], "resultTreeID")),
        engine_id=str(facts_map.get("engineID", python_replay.MERGE_ENGINE_ID.decode("ascii"))).encode("ascii"),
        engine_version=int(facts_map.get("engineVersion", python_replay.MERGE_ENGINE_VERSION)),
    )
    try:
        outcome = python_replay.replay_merge(_case_bytes(case, "recordHex", "payloadHex"), facts)
    except python_replay.ReplayError as exc:
        return _replay_failure(case, exc)
    if _expect_status(case) != "accepted":
        return _result(case, "accepted-negative", False, "merge vector was accepted")
    expected_outcome = case.get("expectedOutcome")
    if expected_outcome is not None:
        try:
            python_replay.compare_plain(outcome.plain(), _required_mapping(expected_outcome, "expectedOutcome"), "merge")
        except python_replay.ReplayError as exc:
            return _result(case, "outcome-mismatch", False, str(exc), exc.offset)
    return _result(case, "accepted", True, "merge replay matched the pinned outcome")


def verify_redaction_case(case: Mapping[str, Any], boundary: python_trust.PrimitiveBoundary) -> CaseResult:
    rows = case.get("payloads")
    if not isinstance(rows, list):
        raise ManifestError(f"case {case.get('id', '?')} payloads must be a list")
    original_headers: Dict[bytes, Tuple[bytes, bytes]] = {}
    for key, value in _required_mapping(case.get("originalHeaders", {}), "originalHeaders").items():
        original_headers[bytes.fromhex(str(key))] = _object_tuple(_required_mapping(value, "originalHeaders entry"))
    replayer = python_replay.RedactionReplayer(
        boundary,
        str(case.get("hashAlgorithm", "sha384")).encode("ascii"),
        original_headers,
    )
    try:
        outcome = replayer.replay([bytes.fromhex(str(row)) for row in rows])
    except python_replay.ReplayError as exc:
        return _replay_failure(case, exc)
    if _expect_status(case) != "accepted":
        return _result(case, "accepted-negative", False, "redaction vector was accepted")
    expected_outcome = case.get("expectedOutcome")
    if expected_outcome is not None:
        try:
            python_replay.compare_plain(outcome.plain(), _required_mapping(expected_outcome, "expectedOutcome"), "redaction")
        except python_replay.ReplayError as exc:
            return _result(case, "outcome-mismatch", False, str(exc), exc.offset)
    return _result(case, "accepted", True, "redaction replay matched the pinned outcome")


def wire_table_activations() -> Dict[str, str]:
    return {
        name: str(spec.get("activation", ""))
        for name, spec in python_reader.FORMATS.items()
    }


def load_manifest(path: Path) -> Tuple[Mapping[str, Any], str]:
    raw = path.read_bytes()
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"manifest is not valid UTF-8 JSON: {exc}") from exc
    manifest = _required_mapping(manifest, "manifest")
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError(f"manifest schema must be {MANIFEST_SCHEMA}")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ManifestError("manifest cases must be a nonempty list")
    seen: set[str] = set()
    for index, case in enumerate(cases):
        case = _required_mapping(case, f"case {index}")
        case_id = _required_string(case.get("id"), f"case {index} id")
        if case_id in seen:
            raise ManifestError(f"duplicate case id {case_id}")
        seen.add(case_id)
        _required_string(case.get("family"), f"case {case_id} family")
        _expect_status(case)
    return manifest, hashlib.sha256(raw).hexdigest()


def load_wire_table_pin() -> Tuple[str, str]:
    path = Path(__file__).with_name("approved-wire-table.json")
    raw = path.read_bytes()
    return hashlib.sha256(raw).hexdigest(), str(json.loads(raw.decode("utf-8")).get("schema", ""))


def key_inventory(manifest: Mapping[str, Any]) -> Dict[str, bytes]:
    keys: Dict[str, bytes] = {}
    rows = manifest.get("keyReferences", [])
    if not isinstance(rows, list):
        raise ManifestError("keyReferences must be a list")
    for row in rows:
        row = _required_mapping(row, "key reference")
        name = _required_string(row.get("name"), "key reference name")
        if name in keys:
            raise ManifestError(f"duplicate key reference {name}")
        keys[name] = _hex_field(row, "typedPublicKeyHex", allow_empty=False)
    return keys


def coverage_missing(manifest: Mapping[str, Any], results: Sequence[CaseResult]) -> Tuple[str, ...]:
    by_id = {result.case_id: result for result in results}
    cases = [_required_mapping(case, "case") for case in manifest.get("cases", [])]
    passed = [case for case in cases if case["id"] in by_id and by_id[case["id"]].ok]
    missing: List[str] = []
    positive_types = {
        str(case.get("recordType"))
        for case in passed
        if case.get("family") == "decode-positive" and case.get("recordType")
    }
    for record_type in python_reader.known_record_types():
        if record_type not in positive_types:
            missing.append(f"missing passing decode-positive vector for {record_type}")
        negative_kinds = {
            str(_required_mapping(case.get("mutation", {}), "mutation").get("kind", ""))
            for case in passed
            if case.get("family") == "decode-negative" and case.get("recordType") == record_type
        }
        for required in ("single-field", "truncation"):
            if required not in negative_kinds:
                missing.append(f"missing passing {required} negative for {record_type}")
    refused_names = {
        str(case.get("recordType"))
        for case in passed
        if case.get("family") in {"reserved-refusal", "admission-refusal"} and case.get("recordType")
    }
    for name in RESERVED_TYPE_NAMES + UNALLOCATED_TYPE_NAMES:
        if name not in refused_names:
            missing.append(f"missing passing exact refusal for {name}")
    signed_statuses = {
        (str(case.get("family")), _expect_status(case))
        for case in passed
        if str(case.get("family")) in {"signed-record", "certificate-package", "checkpoint"}
    }
    if ("signed-record", "verified") not in signed_statuses:
        missing.append("missing passing cryptographically verified signed-record positive")
    if not any(family == "signed-record" and status in {"invalid", "unverified"} for family, status in signed_statuses):
        missing.append("missing passing signed-record negative")
    for family in REPLAY_FAMILIES:
        outcomes = {
            _expect_status(case)
            for case in passed
            if str(case.get("family")) == family
        }
        if "accepted" not in outcomes:
            missing.append(f"missing passing {family} replay positive")
        if "rejected" not in outcomes:
            missing.append(f"missing passing {family} replay negative")
    return tuple(missing)



def canonical_case_hash(case: Mapping[str, Any]) -> str:
    encoded = json.dumps(case, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def conformance_problems(manifest: Mapping[str, Any], wire_table_sha256: str) -> Tuple[str, ...]:
    conformance = manifest.get("conformance")
    if not isinstance(conformance, Mapping):
        return ("missing conformance manifest section",)
    problems: List[str] = []
    if conformance.get("wireTableSha256") != wire_table_sha256:
        problems.append("conformance wireTableSha256 does not match approved-wire-table.json")
    cases = [_required_mapping(case, "case") for case in manifest.get("cases", [])]
    expected_hashes = {str(case["id"]): canonical_case_hash(case) for case in cases}
    if conformance.get("vectorHashes") != expected_hashes:
        problems.append("conformance vector hashes do not exactly match the pinned cases")
    expected_mutations = {
        str(case["id"]): dict(_required_mapping(case.get("mutation"), "mutation"))
        for case in cases
        if "mutation" in case
    }
    if conformance.get("negativeMutations") != expected_mutations:
        problems.append("conformance negative mutation list does not exactly match the pinned cases")
    supported = conformance.get("supportedTags")
    if not isinstance(supported, Mapping):
        problems.append("conformance supportedTags is missing")
    else:
        for record_type in python_reader.known_record_types():
            if record_type not in supported:
                problems.append(f"conformance supportedTags omits {record_type}")
    errors = set(conformance.get("canonicalErrors", []))
    for required in ("UnknownRecord", "NotEnabled", "Truncated", "TrailingBytes", "Malformed", "InvalidValue", "Incomplete"):
        if required not in errors:
            problems.append(f"conformance canonicalErrors omits {required}")
    return tuple(problems)

def verify_manifest(
    manifest: Mapping[str, Any],
    boundary: python_trust.PrimitiveBoundary,
    manifest_sha256: str = "",
) -> VerificationReport:
    wire_sha256, _wire_schema = load_wire_table_pin()
    conformance_issues = conformance_problems(manifest, wire_sha256)
    if conformance_issues:
        return VerificationReport(
            "unverified",
            (),
            conformance_issues,
            manifest_sha256,
            wire_sha256,
            "conformance manifest pins are missing or inconsistent",
        )
    keys = key_inventory(manifest)
    verifier = python_trust.TrustVerifier(boundary)
    activations = wire_table_activations()
    results: List[CaseResult] = []
    boundary_unverified = False
    for raw_case in manifest.get("cases", []):
        case = _required_mapping(raw_case, "case")
        family = str(case.get("family"))
        try:
            if family == "decode-positive":
                result = verify_decode_positive(case)
            elif family == "decode-negative":
                result = verify_decode_negative(case)
            elif family == "reserved-refusal":
                result = verify_reserved_refusal(case)
            elif family == "admission-refusal":
                result = verify_admission_refusal(case, activations)
            elif family == "signed-record":
                result = verify_signed_case(case, verifier, keys)
            elif family == "certificate-package":
                result = verify_certificate_case(case, verifier, keys)
            elif family == "checkpoint":
                result = verify_checkpoint_case(case, verifier, keys)
            elif family == "prefix":
                result = verify_prefix_case(case, boundary)
            elif family == "identity":
                result = verify_identity_case(case, boundary, keys)
            elif family == "merge":
                result = verify_merge_case(case)
            elif family == "redaction":
                result = verify_redaction_case(case, boundary)
            else:
                result = _result(case, "unsupported-family", False, f"unsupported vector family {family}")
        except python_trust.BoundaryError as exc:
            result = _result(case, python_trust.STATUS_UNVERIFIED, False, f"approved primitive boundary unavailable: {exc}")
        except (ManifestError, KeyError, TypeError, ValueError) as exc:
            result = _result(case, "incomplete", False, f"malformed vector or missing input: {exc}")
        if result.actual == python_trust.STATUS_UNVERIFIED:
            boundary_unverified = True
        results.append(result)

    missing = coverage_missing(manifest, results)
    incomplete_results = any(result.actual in {"incomplete", python_trust.STATUS_UNVERIFIED} and not result.ok for result in results)
    invalid_results = any(not result.ok and not (result.actual in {"incomplete", python_trust.STATUS_UNVERIFIED}) for result in results)
    if invalid_results:
        status = "invalid"
        detail = "one or more vectors failed or a negative vector was accepted"
    elif incomplete_results or boundary_unverified:
        status = "unverified"
        detail = "a required input or approved primitive agreement was unavailable"
    elif missing:
        status = "incomplete"
        detail = "required full-verifier coverage is missing"
    else:
        status = "verified"
        detail = "all pinned positive and negative vectors passed"
    return VerificationReport(
        status,
        tuple(results),
        missing,
        manifest_sha256,
        wire_sha256,
        detail,
    )


def report_exit_code(report: VerificationReport) -> int:
    if report.status == "verified":
        return EXIT_VERIFIED
    if report.status == "invalid":
        return EXIT_INVALID
    return EXIT_UNVERIFIED


def verify_file(path: Path, boundary: Optional[python_trust.PrimitiveBoundary] = None) -> VerificationReport:
    manifest, manifest_sha256 = load_manifest(path)
    owns_boundary = boundary is None
    boundary = boundary or python_trust.SubprocessPrimitiveBoundary()
    try:
        return verify_manifest(manifest, boundary, manifest_sha256)
    finally:
        if owns_boundary:
            boundary.close()


def _cli(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="pinned DF-09 vector manifest JSON")
    parser.add_argument("--json", action="store_true", help="print the complete machine-readable report")
    args = parser.parse_args(argv)
    try:
        report = verify_file(args.manifest)
    except (ManifestError, OSError) as exc:
        print(f"ERR_UNVERIFIED: {exc}", file=sys.stderr)
        return EXIT_UNVERIFIED
    if args.json:
        print(json.dumps(report.plain(), sort_keys=True, indent=2))
    else:
        print(f"{report.status}: {report.detail}; cases={len(report.results)} missing={len(report.missing)}")
    return report_exit_code(report)


if __name__ == "__main__":
    raise SystemExit(_cli())
