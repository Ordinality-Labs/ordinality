#!/usr/bin/env python3
"""Independent stdlib-only compatibility reader for the M8 wire corpus.

This module deliberately shares no implementation with ``docs/m7/m7_wire.py``
or the Rust decoder.  It is a byte reader and semantic checker written directly
from the M8 wire contract: it parses exact frames, records decisive offsets,
constructs digest preimages itself, and keeps transport round-trip separate
from authority or evidence replay.
"""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

ZERO48 = b"\x00" * 48
CHANGE_PROOF_V1_TAG = b"pqvcs/change-proof/v1\x00"
CHANGE_PROOF_V2_TAG = b"pqvcs/change-proof/v2\x00"
TRANSITION_TAG = b"pqvcs/rostertransition/v1\x00"
POLICY_RELEASE_TAG = b"pqvcs/hosted-policy-release/v2\x00"
WITNESS_REQUEST_TAG = b"pqvcs/hosted-witness/request/v1\x00"
WITNESS_RECEIPT_TAG = b"pqvcs/hosted-witness/receipt/v1\x00"
WITNESS_STATE_TAG = b"pqvcs/witnessstate/v2\x00"
WITNESS_EVIDENCE_TAG = b"pqvcs/witnessevidence/v1\x00"
SHA384_ALG = b"sha384"

DOMAIN_ENVELOPE_V2 = b"pqvcs/change-proof/envelope-digest/v2\x00"
DOMAIN_PROPOSAL_V1 = b"pqvcs/change-proof/proposal-digest/v1\x00"
DOMAIN_POLICY_V1 = b"pqvcs/change-proof/policy-digest/v1\x00"
DOMAIN_WARRANT_V1 = b"pqvcs/change-proof/warrant-digest/v1\x00"
DOMAIN_AUTHORIZATION_V1 = b"pqvcs/change-proof/authorization-digest/v1\x00"
DOMAIN_INTEGRATION_V1 = b"pqvcs/change-proof/integration-digest/v1\x00"
DOMAIN_DURABILITY_V1 = b"pqvcs/change-proof/durability-digest/v1\x00"
DOMAIN_PUBLICATION_V1 = b"pqvcs/change-proof/publication-digest/v1\x00"
DOMAIN_PUBLICATION_V2 = b"pqvcs/change-proof/publication-digest/v2\x00"

MAX_PCC_BYTES = 268_435_456
MAX_V2_PCC_BYTES = 16_777_216
MAX_DESCRIPTOR_BYTES = 1_048_576
MAX_DESCRIPTOR_ENTRIES = 1_024
MAX_EVIDENCE_OBJECT_BYTES = 1_048_576
MAX_TRANSITIONS_PER_PATH = 64
MAX_UNIT_PACKAGE_BYTES = 262_144
MAX_HISTORICAL_PACKAGE_BYTES = 1_048_576
MAX_TRANSITION_RECORD_BYTES = 262_144
MAX_TARGET_BYTES = 4_096
MAX_ORIGIN_BYTES = 1_024
MAX_NOTE_KEY_BYTES = 512
MAX_OPERATORS = 64
MAX_SIG_ALG_BYTES = 64
MAX_SIGNATURE_BYTES = 16_384

PROFILE_STRICT = b"pqvcs-profile-strict-v1"
PROFILE_DEFAULT = b"pqvcs-profile-default-v1"
ALG_STRICT = b"ML-DSA-87"
ALG_COMPOSITES = {
    b"id-MLDSA87-ECDSA-P384-SHA512",
    b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
}

EVIDENCE_KIND_NAMES = {
    1: "anchor",
    2: "policy-chain",
    3: "transition",
    4: "roster",
    5: "request",
    6: "receipt",
    7: "checkpoint",
    8: "strict-item",
    9: "chain-link",
    10: "git-mapping",
    11: "live-check",
}


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big", signed=False)


def u64(value: int) -> bytes:
    return value.to_bytes(8, "big", signed=False)


def frame_bytes(data: bytes) -> bytes:
    return u32(len(data)) + data


def domain_digest(domain: bytes, preimage: bytes) -> bytes:
    return sha384(domain + preimage)


class PrimitiveError(Exception):
    def __init__(self, kind: str, field: str, offset: int):
        super().__init__(f"{kind} at {field} byte {offset}")
        self.kind = kind
        self.field = field
        self.offset = offset


class WireError(Exception):
    """High-level wire-vector refusal; offsets are relative to the object."""

    def __init__(self, code: str, field: str, offset: int, detail: str = ""):
        message = f"{code} at {field} byte {offset}"
        if detail:
            message += f": {detail}"
        super().__init__(message)
        self.code = code
        self.field = field
        self.offset = offset
        self.detail = detail


class TransitionVectorError(Exception):
    """Roster-transition vector refusal in the M7 kind/field/offset vocabulary."""

    def __init__(self, kind: str, field: str, offset: int):
        super().__init__(f"{kind} at {field} byte {offset}")
        self.kind = kind
        self.field = field
        self.offset = offset


def transition_error(kind: str, field: str, offset: int) -> TransitionVectorError:
    return TransitionVectorError(kind, field, offset)


class Cursor:
    def __init__(self, data: bytes, base: int = 0):
        self.data = data
        self.pos = 0
        self.base = base

    def absolute(self) -> int:
        return self.base + self.pos

    def take(self, count: int, field: str) -> tuple[bytes, int]:
        start = self.pos
        end = start + count
        if end > len(self.data):
            raise PrimitiveError("Truncated", field, self.base + len(self.data))
        self.pos = end
        return self.data[start:end], self.base + start

    def tag(self, expected: bytes, field: str = "tag") -> int:
        got, start = self.take(len(expected), field)
        if got != expected:
            raise PrimitiveError("UnknownRecord", field, start)
        return start

    def uint32(self, field: str) -> tuple[int, int]:
        raw, start = self.take(4, field)
        return int.from_bytes(raw, "big"), start

    def uint64(self, field: str) -> tuple[int, int]:
        raw, start = self.take(8, field)
        return int.from_bytes(raw, "big"), start

    def bytes_field(self, field: str, maximum: Optional[int] = None) -> tuple[bytes, int, int]:
        length, length_at = self.uint32(field)
        if maximum is not None and length > maximum:
            raise PrimitiveError("Malformed", field, length_at)
        end = self.pos + length
        if end > len(self.data):
            raise PrimitiveError("Truncated", field, length_at)
        data_at = self.base + self.pos
        self.pos = end
        return self.data[end - length:end], length_at, data_at

    def fixed_bytes(self, field: str, width: int) -> tuple[bytes, int]:
        data, length_at, data_at = self.bytes_field(field)
        if len(data) != width:
            raise PrimitiveError("Malformed", field, length_at)
        return data, data_at

    def finish(self, field: str) -> None:
        if self.pos != len(self.data):
            raise PrimitiveError("TrailingBytes", field, self.absolute())


def primitive_as_wire(exc: PrimitiveError, prefix: str) -> WireError:
    if exc.kind == "UnknownRecord":
        code = f"ERR_{prefix}_SCHEMA_VERSION"
    elif exc.kind == "Truncated":
        code = f"ERR_{prefix}_TRUNCATED"
    elif exc.kind == "TrailingBytes":
        code = f"ERR_{prefix}_TRAILING_BYTES"
    else:
        code = f"ERR_{prefix}_MALFORMED"
    return WireError(code, exc.field, exc.offset)


# PCC field type numbers.  Boolean payloads are the canonical u64 values 0/1.
PCC_UINT = 1
PCC_BOOL = 2
PCC_BYTES = 3
PCC_BYTES_LIST = 4
PCC_RECORD_COUNT = 11
PCC_MAX_FRAMED_ITEMS = 65_536
PCC_MAX_PATHS = 4_096
PCC_MAX_OBJECTS = 4_096
PCC_MAX_PROOF_WORK = 65_536


def _spec(ident: int, kind: int, width: Any = None, max_items: int = PCC_MAX_FRAMED_ITEMS,
          path_list: bool = False, name: str = "") -> dict[str, Any]:
    return {
        "id": ident,
        "kind": kind,
        "width": width,
        "maxItems": max_items,
        "pathList": path_list,
        "name": name,
    }


def _bs(ident: int, width: Any, name: str) -> dict[str, Any]:
    return _spec(ident, PCC_BYTES, width, name=name)


def _us(ident: int, name: str) -> dict[str, Any]:
    return _spec(ident, PCC_UINT, name=name)


def _bool_spec(ident: int, name: str) -> dict[str, Any]:
    return _spec(ident, PCC_BOOL, name=name)


def _ls(ident: int, max_items: int, name: str, path_list: bool = False) -> dict[str, Any]:
    return _spec(ident, PCC_BYTES_LIST, None, max_items, path_list, name)


PCC_SCHEMAS_V1: dict[int, list[dict[str, Any]]] = {
    1: [
        _bs(1, None, "header.schema"), _bs(2, 48, "header.bundleId"),
        _bs(3, 16, "header.repositoryId"), _us(4, "header.format"),
        _bs(5, None, "header.hashAlgorithm"), _bs(6, None, "header.profile"),
        _us(7, "header.createdAtClaim"), _bs(8, None, "header.producerBuildId"),
    ],
    2: [
        _bs(1, 16, "repository.authorityDomain"), _bs(2, 16, "repository.repositoryId"),
        _bs(3, 16, "repository.authorityJournalId"), _bs(4, 16, "repository.targetLogId"),
        _bs(5, 48, "repository.previous.revision"), _bs(6, 48, "repository.previous.view"),
        _bs(7, 48, "repository.previous.tree"), _us(8, "repository.previous.logPosition"),
        _bool_spec(9, "repository.gitObservation.present"),
        _bs(10, None, "repository.gitObservation.objectFormat"),
        _bs(11, None, "repository.gitObservation.branch"),
        _bs(12, None, "repository.gitObservation.head"),
        _bs(13, None, "repository.gitObservation.mappingRecord"),
        _bs(14, None, "repository.gitObservation.ordinalRevision"),
        _bs(15, None, "repository.gitObservation.conversion"),
    ],
    3: [
        _bs(1, 48, "proposal.changeId"), _ls(2, PCC_MAX_OBJECTS, "proposal.parentIds"),
        _ls(3, PCC_MAX_PATHS, "proposal.paths", True),
        _ls(4, PCC_MAX_OBJECTS, "proposal.inputObjectIds"),
        _ls(5, PCC_MAX_OBJECTS, "proposal.outputObjectIds"),
        _bs(6, 48, "proposal.intentDigest"), _bs(7, None, "proposal.agentRunId"),
        _bs(8, 48, "proposal.delegationId"), _bs(9, 48, "proposal.proposalDigest"),
    ],
    4: [
        _bs(1, 48, "policy.policyId"), _us(2, "policy.epoch"), _us(3, "policy.version"),
        _bs(4, None, "policy.bytes"), _bs(5, None, "policy.evidenceObjectId"),
        _ls(6, PCC_MAX_FRAMED_ITEMS, "policy.ruleDecisions"),
        _bs(7, 48, "policy.policyDigest"),
    ],
    5: [
        _bool_spec(1, "warrant.present"), _bs(2, None, "warrant.schema"),
        _bs(3, 48, "warrant.warrantId"), _bs(4, (16, 64), "warrant.nonce"),
        _bs(5, 16, "warrant.repositoryId"), _bs(6, None, "warrant.branchOrTarget"),
        _bs(7, None, "warrant.runId"), _bs(8, 48, "warrant.delegationId"),
        _bs(9, 48, "warrant.agentKeyId"), _bs(10, 48, "warrant.delegatorKeyId"),
        _bs(11, None, "warrant.action"), _us(12, "warrant.actionCode"),
        _ls(13, PCC_MAX_PATHS, "warrant.paths", True),
        _bs(14, 48, "warrant.previousRevision"), _bs(15, 48, "warrant.previousTree"),
        _bs(16, 48, "warrant.proposalDigest"), _bs(17, 48, "warrant.policyDigest"),
        _us(18, "warrant.policyEpoch"), _us(19, "warrant.notBefore"),
        _us(20, "warrant.expiry"), _us(21, "warrant.maximumOneUseWindow"),
        _bs(22, 48, "warrant.useKeyId"), _bs(23, None, "warrant.signedAcwBytes"),
        _bs(24, None, "warrant.deviceSignatureBytes"), _bs(25, 48, "warrant.warrantDigest"),
    ],
    6: [
        _bs(1, None, "authorization.signedActionBytes"),
        _bs(2, None, "authorization.action.actionType"),
        _us(3, "authorization.action.actionCode"),
        _bs(4, 48, "authorization.action.actorKeyId"),
        _bs(5, None, "authorization.action.agentRunId"),
        _bs(6, 48, "authorization.delegationId"),
        _ls(7, PCC_MAX_PATHS, "authorization.action.paths", True),
        _ls(8, PCC_MAX_OBJECTS, "authorization.action.inputObjectIds"),
        _ls(9, PCC_MAX_OBJECTS, "authorization.action.outputObjectIds"),
        _bs(10, 48, "authorization.signerKeyId"),
        _bs(11, None, "authorization.signature.algorithm"),
        _bs(12, None, "authorization.signature.bytes"),
        _bs(13, None, "authorization.delegationBytes"),
        _bs(14, None, "authorization.decision"),
        _ls(15, PCC_MAX_FRAMED_ITEMS, "authorization.reasonSet"),
        _bs(16, 48, "authorization.authorizationDigest"),
    ],
    7: [
        _bs(1, None, "integration.mergeEngineId"), _us(2, "integration.mergeEngineVersion"),
        _ls(3, PCC_MAX_OBJECTS, "integration.maximalBases"),
        _bs(4, 48, "integration.baseTree"), _bs(5, 48, "integration.mainTree"),
        _bs(6, 48, "integration.sourceTree"),
        _ls(7, PCC_MAX_FRAMED_ITEMS, "integration.conflictSet"),
        _bs(8, 48, "integration.integratedTree"),
        _bs(9, 48, "integration.integratedResultId"),
        _bs(10, 48, "integration.integrationDigest"),
    ],
    8: [
        _bs(1, 48, "durability.operationId"), _us(2, "durability.operationPosition"),
        _ls(3, PCC_MAX_OBJECTS, "durability.objectIds"),
        _bs(4, 48, "durability.appendReceipt.operationId"),
        _us(5, "durability.appendReceipt.journalSequence"),
        _bs(6, 48, "durability.appendReceipt.reread"),
        _bs(7, None, "durability.appendReceipt.status"),
        _bs(8, 48, "durability.generationReceipt.writer"),
        _us(9, "durability.generationReceipt.generation"),
        _us(10, "durability.generationReceipt.fence"),
        _bool_spec(11, "durability.generationReceipt.compared"),
        _bool_spec(12, "durability.dataSync"), _bool_spec(13, "durability.directorySync"),
        _bs(14, 48, "durability.stagedReread"), _bs(15, 48, "durability.publishedReread"),
        _bs(16, 48, "durability.durabilityDigest"),
    ],
    9: [
        _bs(1, None, "publication.kind"), _bs(2, None, "publication.targetRef"),
        _bs(3, None, "publication.beforeGitHead"), _bs(4, None, "publication.afterGitCommit"),
        _bs(5, None, "publication.gitTree"), _bs(6, 48, "publication.ordinalHead"),
        _bs(7, 48, "publication.mappingRecord"), _bs(8, None, "publication.publicationReceipt"),
        _bool_spec(9, "publication.publicationReread"), _bs(10, None, "publication.publicationStatus"),
        _bool_spec(11, "publication.witnessRequirement.required"),
        _bool_spec(12, "publication.witnessRequirement.strictRequired"),
        _ls(13, PCC_MAX_FRAMED_ITEMS, "publication.witnessResults"),
        _bs(14, 48, "publication.publicationDigest"),
        _bs(15, None, "publication.witnessIntakeReconciliation"),
    ],
    10: [
        _us(1, "capsule.kind"), _bs(2, None, "capsule.manifestBytes"),
        _bs(3, 48, "capsule.manifestHash"), _bs(4, None, "capsule.bytes"),
        _bs(5, 48, "capsule.capsuleDigest"), _bs(6, None, "capsule.requestedProfile"),
    ],
    11: [
        _bool_spec(1, "result.accepted"), _bs(2, None, "result.code"),
        _bs(3, None, "result.firstFailedField"),
        _ls(4, PCC_MAX_FRAMED_ITEMS, "result.missingDependencies"),
        _bs(5, None, "result.orthogonalVerifierStatus"),
        _bs(6, 48, "result.digests.changeProofEnvelopeDigest"),
        _bs(7, 48, "result.digests.proposalDigest"),
        _bs(8, 48, "result.digests.policyDigest"),
        _bs(9, 48, "result.digests.warrantDigest"),
        _bs(10, 48, "result.digests.authorizationDigest"),
        _bs(11, 48, "result.digests.integrationDigest"),
        _bs(12, 48, "result.digests.durabilityDigest"),
        _bs(13, 48, "result.digests.publicationDigest"),
        _bs(14, 48, "result.digests.capsuleDigest"),
    ],
}

PCC_SCHEMAS_V2 = {kind: list(fields) for kind, fields in PCC_SCHEMAS_V1.items()}
PCC_SCHEMAS_V2[9] = [
    _bs(1, None, "publication.kind"), _bs(2, None, "publication.targetRef"),
    _bs(3, None, "publication.beforeGitHead"), _bs(4, None, "publication.afterGitCommit"),
    _bs(5, None, "publication.gitTree"), _bs(6, 48, "publication.ordinalHead"),
    _bs(7, 48, "publication.mappingRecord"), _bs(8, None, "publication.publicationReceipt"),
    _bool_spec(9, "publication.publicationReread"), _bs(10, None, "publication.publicationStatus"),
    _bool_spec(11, "publication.witnessRequirement.required"),
    _bool_spec(12, "publication.witnessRequirement.strictRequired"),
    _bs(13, None, "publication.evidenceDescriptor"),
    _bs(14, 48, "publication.publicationDigest"),
    _bs(15, None, "publication.witnessIntakeReconciliation"),
]


def valid_wire_path(path: bytes) -> bool:
    if not path or len(path) > 4096:
        return False
    for segment in path.split(b"/"):
        if not segment or len(segment) > 255 or segment in (b".", b".."):
            return False
        if any(not (48 <= x <= 57 or 65 <= x <= 90 or 97 <= x <= 122 or x in b"._-") for x in segment):
            return False
    return True


def width_valid(width: Any, length: int) -> bool:
    if width is None:
        return True
    if isinstance(width, int):
        return length == width
    return width[0] <= length <= width[1]


def charge_pcc_work(work: list[int], amount: int, offset: int, limit: int = PCC_MAX_PROOF_WORK) -> None:
    work[0] += amount
    if work[0] > limit:
        raise WireError("ERR_PCC_RESOURCE_LIMIT", "envelope.proofWork", offset)


def decode_list_payload(payload: bytes, base: int, spec: Mapping[str, Any],
                        work: Optional[list[int]] = None, work_limit: int = PCC_MAX_PROOF_WORK) -> list[bytes]:
    cursor = Cursor(payload, base)
    try:
        count, count_at = cursor.uint32(spec["name"])
        if count > int(spec["maxItems"]):
            raise WireError("ERR_PCC_RESOURCE_LIMIT", spec["name"], base, "list item count")
        if work is not None:
            charge_pcc_work(work, count, count_at, work_limit)
        items = []
        previous: Optional[bytes] = None
        for _ in range(count):
            item, _, item_at = cursor.bytes_field(spec["name"])
            if previous is not None and previous >= item:
                raise WireError("ERR_PCC_NONCANONICAL", spec["name"], item_at, "list is not strictly ordered")
            if spec.get("pathList") and not valid_wire_path(item):
                raise WireError("ERR_PCC_NONCANONICAL", spec["name"], item_at, "invalid wire path")
            previous = item
            items.append(item)
        cursor.finish(spec["name"])
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "PCC") from None
    return items


def parse_pcc_record(body: bytes, base: int, version: int,
                     work: Optional[list[int]] = None, work_limit: int = PCC_MAX_PROOF_WORK) -> dict[str, Any]:
    cursor = Cursor(body, base)
    try:
        kind, kind_at = cursor.uint64("record.kind")
        field_set, field_set_len_at, field_set_at = cursor.bytes_field("record.fieldSet")
        cursor.finish("record")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "PCC") from None
    schemas = PCC_SCHEMAS_V2 if version == 2 else PCC_SCHEMAS_V1
    schema = schemas.get(kind)
    if schema is None:
        raise WireError("ERR_PCC_NONCANONICAL", "envelope.recordOrder", kind_at, "unknown record kind")
    fc = Cursor(field_set, field_set_at)
    fields: list[dict[str, Any]] = []
    try:
        count, count_at = fc.uint32("record.fieldCount")
        if count > PCC_MAX_FRAMED_ITEMS:
            raise WireError("ERR_PCC_RESOURCE_LIMIT", "record.fieldCount", count_at)
        if work is not None:
            charge_pcc_work(work, count, count_at, work_limit)
        for _ in range(count):
            field_start = fc.absolute()
            ident, ident_at = fc.uint64("field.id")
            declared, type_at = fc.uint64("field.type")
            payload, payload_len_at, payload_at = fc.bytes_field("field.value")
            matching = next((item for item in schema if item["id"] == ident), None)
            if matching is None:
                raise WireError("ERR_PCC_UNKNOWN_FIELD", f"record{kind}.field{ident}", ident_at)
            if declared != matching["kind"]:
                code = "ERR_PCC_PUBLICATION_SHAPE" if version == 2 and kind == 9 and ident == 13 else "ERR_PCC_NONCANONICAL"
                raise WireError(code, matching["name"], type_at, "field type does not match the closed schema")
            if work is not None:
                charge_pcc_work(work, 1, payload_at, work_limit)
            if matching["kind"] in (PCC_UINT, PCC_BOOL):
                if len(payload) != 8:
                    raise WireError("ERR_PCC_NONCANONICAL", matching["name"], payload_at, "scalar payload width")
                scalar = int.from_bytes(payload, "big")
                if matching["kind"] == PCC_BOOL and scalar not in (0, 1):
                    raise WireError("ERR_PCC_NONCANONICAL", matching["name"], payload_at, "noncanonical boolean")
            elif matching["kind"] == PCC_BYTES:
                if not width_valid(matching["width"], len(payload)):
                    raise WireError("ERR_PCC_NONCANONICAL", matching["name"], payload_at, "byte width")
            else:
                decode_list_payload(payload, payload_at, matching, work, work_limit)
            fields.append({
                "id": ident,
                "type": declared,
                "payload": payload,
                "name": matching["name"],
                "offset": field_start,
                "idOffset": ident_at,
                "typeOffset": type_at,
                "payloadLengthOffset": payload_len_at,
                "payloadOffset": payload_at,
            })
        fc.finish("record.fieldSet")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "PCC") from None
    ids = [field["id"] for field in fields]
    expected = [item["id"] for item in schema]
    if ids != expected:
        where = fields[0]["offset"] if fields else field_set_at
        raise WireError("ERR_PCC_NONCANONICAL", f"record{kind}.fields", where, "field set is not the exact ordered closed schema")
    raw = u64(kind) + frame_bytes(field_set)
    if raw != body:
        raise WireError("ERR_PCC_NONCANONICAL", f"record{kind}.bytes", base, "noncanonical record framing")
    return {
        "kind": kind,
        "kindOffset": kind_at,
        "fields": fields,
        "raw": body,
        "offset": base,
        "fieldSetOffset": field_set_at,
        "fieldSetLengthOffset": field_set_len_at,
    }


def encode_pcc_field(field: Mapping[str, Any]) -> bytes:
    return u64(int(field["id"])) + u64(int(field["type"])) + frame_bytes(bytes(field["payload"]))


def encode_pcc_record_body(record: Mapping[str, Any], exclude: Iterable[int] = ()) -> bytes:
    excluded = set(exclude)
    selected = [field for field in record["fields"] if int(field["id"]) not in excluded]
    return u64(int(record["kind"])) + frame_bytes(u32(len(selected)) + b"".join(encode_pcc_field(field) for field in selected))


def field_by_id(record: Mapping[str, Any], ident: int) -> dict[str, Any]:
    for field in record["fields"]:
        if int(field["id"]) == ident:
            return field
    raise KeyError(f"missing field {ident}")


def uint_field(record: Mapping[str, Any], ident: int) -> int:
    return int.from_bytes(bytes(field_by_id(record, ident)["payload"]), "big")


def bool_field(record: Mapping[str, Any], ident: int) -> bool:
    return uint_field(record, ident) == 1


def bytes_field(record: Mapping[str, Any], ident: int) -> bytes:
    return bytes(field_by_id(record, ident)["payload"])


def record_by_kind(records: Sequence[Mapping[str, Any]], kind: int) -> Mapping[str, Any]:
    return records[kind - 1]


def encode_pcc_envelope(records: Sequence[Mapping[str, Any]], version: int) -> bytes:
    tag = CHANGE_PROOF_V2_TAG if version == 2 else CHANGE_PROOF_V1_TAG
    prefix = bytearray(tag + u32(PCC_RECORD_COUNT))
    for record in records:
        body = encode_pcc_record_body(record)
        prefix += frame_bytes(body)
        if int(record["kind"]) == 10:
            checksum = sha384(bytes(prefix))
    return bytes(prefix) + frame_bytes(checksum)


def parse_pcc(data: bytes, verify_bindings: bool = True, expected_version: Optional[int] = None,
              work_limit: int = PCC_MAX_PROOF_WORK) -> dict[str, Any]:
    if work_limit <= 0 or work_limit > PCC_MAX_PROOF_WORK:
        raise WireError("ERR_PCC_RESOURCE_LIMIT", "envelope.proofWork", 0)
    if len(data) < len(CHANGE_PROOF_V1_TAG):
        raise WireError("ERR_PCC_TRUNCATED", "tag", len(data))
    tag = data[:len(CHANGE_PROOF_V1_TAG)]
    if tag == CHANGE_PROOF_V1_TAG:
        version = 1
    elif tag == CHANGE_PROOF_V2_TAG:
        version = 2
    else:
        raise WireError("ERR_PCC_SCHEMA_VERSION", "tag", 0, "outer tag selects exactly one parser")
    if expected_version is not None and version != expected_version:
        raise WireError("ERR_PCC_SCHEMA_VERSION", "tag", 0, "single-version parser refusal")
    maximum = MAX_V2_PCC_BYTES if version == 2 else MAX_PCC_BYTES
    if len(data) > maximum:
        raise WireError("ERR_PCC_RESOURCE_LIMIT", "envelope.bytes", 0)
    cursor = Cursor(data)
    try:
        cursor.take(len(tag), "tag")
        count, count_at = cursor.uint32("envelope.recordCount")
        if count != PCC_RECORD_COUNT:
            raise WireError("ERR_PCC_NONCANONICAL", "envelope.recordCount", count_at)
        records = []
        record_frames = []
        work = [0]
        for _ in range(count):
            body, length_at, body_at = cursor.bytes_field("envelope.record")
            records.append(parse_pcc_record(body, body_at, version, work, work_limit))
            record_frames.append({"lengthOffset": length_at, "bodyOffset": body_at, "length": len(body)})
        trailer, trailer_len_at, trailer_at = cursor.bytes_field("envelope.transportDigest")
        if len(trailer) != 48:
            raise WireError("ERR_PCC_NONCANONICAL", "envelope.transportDigest", trailer_at, "SHA-384 width")
        cursor.finish("envelope")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "PCC") from None
    for index, record in enumerate(records, 1):
        if int(record["kind"]) != index:
            raise WireError("ERR_PCC_NONCANONICAL", "envelope.recordOrder", int(record["kindOffset"]))
    header_schema = bytes_field(record_by_kind(records, 1), 1)
    expected_schema = b"pqvcs/change-proof/v2" if version == 2 else b"pqvcs/change-proof/v1"
    if header_schema != expected_schema:
        raise WireError("ERR_PCC_SCHEMA_VERSION", "header.schema", field_by_id(record_by_kind(records, 1), 1)["payloadOffset"])
    canonical = encode_pcc_envelope(records, version)
    if canonical != data:
        raise WireError("ERR_PCC_TRANSPORT_CHECKSUM", "envelope.transportDigest", trailer_at, "transport checksum or envelope framing mismatch")
    prefix = tag + u32(PCC_RECORD_COUNT) + b"".join(frame_bytes(bytes(record["raw"])) for record in records[:10])
    transport = sha384(prefix)
    envelope_digest = transport if version == 1 else domain_digest(DOMAIN_ENVELOPE_V2, prefix)
    parsed = {
        "version": version,
        "tag": tag,
        "records": records,
        "recordFrames": record_frames,
        "transportDigest": trailer,
        "transportDigestOffset": trailer_at,
        "prefix": prefix,
        "computedTransportDigest": transport,
        "envelopeDigest": envelope_digest,
        "canonicalBytes": canonical,
        "proofWork": work[0],
    }
    if verify_bindings:
        verify_pcc_bindings(parsed)
    return parsed


def pcc_digest_preimage(record: Mapping[str, Any], digest_field: int) -> bytes:
    return encode_pcc_record_body(record, [digest_field])


def compute_pcc_evidence_digest(records: Sequence[Mapping[str, Any]], kind: int, version: int,
                                policy_bytes_override: Optional[bytes] = None) -> bytes:
    record = record_by_kind(records, kind)
    if kind == 3:
        return domain_digest(DOMAIN_PROPOSAL_V1, pcc_digest_preimage(record, 9))
    if kind == 4:
        policy_bytes = bytes_field(record, 4) or policy_bytes_override
        if policy_bytes is None:
            raise WireError("ERR_PCC_POLICY_MISSING", "policy.bytes", field_by_id(record, 4)["payloadOffset"])
        return domain_digest(DOMAIN_POLICY_V1, policy_bytes)
    if kind == 5:
        return domain_digest(DOMAIN_WARRANT_V1, encode_pcc_record_body(record, [23, 24, 25]))
    if kind == 6:
        preimage = (
            frame_bytes(bytes_field(record, 1))
            + frame_bytes(bytes_field(record, 6))
            + frame_bytes(bytes_field(record, 13))
        )
        return domain_digest(DOMAIN_AUTHORIZATION_V1, preimage)
    if kind == 7:
        return domain_digest(DOMAIN_INTEGRATION_V1, pcc_digest_preimage(record, 10))
    if kind == 8:
        return domain_digest(DOMAIN_DURABILITY_V1, pcc_digest_preimage(record, 16))
    if kind == 9:
        domain = DOMAIN_PUBLICATION_V2 if version == 2 else DOMAIN_PUBLICATION_V1
        return domain_digest(domain, pcc_digest_preimage(record, 14))
    if kind == 10:
        return sha384(bytes_field(record, 4))
    raise ValueError(f"unsupported PCC digest kind {kind}")


def verify_pcc_bindings(parsed: Mapping[str, Any], policy_bytes_override: Optional[bytes] = None) -> dict[str, bytes]:
    records = parsed["records"]
    version = int(parsed["version"])
    digest_fields = {3: 9, 4: 7, 5: 25, 6: 16, 7: 10, 8: 16, 9: 14, 10: 5}
    computed: dict[int, bytes] = {}
    for kind, digest_field in digest_fields.items():
        digest = compute_pcc_evidence_digest(records, kind, version, policy_bytes_override)
        computed[kind] = digest
        record = record_by_kind(records, kind)
        field = field_by_id(record, digest_field)
        if bytes(field["payload"]) != digest:
            raise WireError(
                "ERR_PCC_DIGEST_MISMATCH",
                str(field["name"]),
                int(field["payloadOffset"]),
                "stored record digest does not match the independently constructed preimage",
            )
    result = record_by_kind(records, 11)
    result_expectations = [
        (6, bytes(parsed["envelopeDigest"]), "result.digests.changeProofEnvelopeDigest"),
        (7, computed[3], "result.digests.proposalDigest"),
        (8, computed[4], "result.digests.policyDigest"),
        (9, computed[5], "result.digests.warrantDigest"),
        (10, computed[6], "result.digests.authorizationDigest"),
        (11, computed[7], "result.digests.integrationDigest"),
        (12, computed[8], "result.digests.durabilityDigest"),
        (13, computed[9], "result.digests.publicationDigest"),
        (14, computed[10], "result.digests.capsuleDigest"),
    ]
    for ident, expected, name in result_expectations:
        field = field_by_id(result, ident)
        if bytes(field["payload"]) != expected:
            raise WireError("ERR_PCC_DIGEST_MISMATCH", name, int(field["payloadOffset"]))
    return {
        "envelope": bytes(parsed["envelopeDigest"]),
        "proposal": computed[3],
        "policy": computed[4],
        "warrant": computed[5],
        "authorization": computed[6],
        "integration": computed[7],
        "durability": computed[8],
        "publication": computed[9],
        "capsule": computed[10],
    }


def encode_evidence_entry(entry: Mapping[str, Any]) -> bytes:
    return (
        u64(int(entry["kind"]))
        + u64(int(entry["index"]))
        + frame_bytes(bytes(entry["contentID"]))
        + frame_bytes(bytes(entry["inline"]))
    )


def encode_evidence_descriptor(parsed: Mapping[str, Any]) -> bytes:
    out = bytearray(WITNESS_EVIDENCE_TAG)
    out += u64(int(parsed["epoch"]))
    for key in ("rosterDigest", "transitionID", "policyDigest", "requestDigest", "receiptDigest"):
        out += frame_bytes(bytes(parsed[key]))
    entries = list(parsed["entries"])
    out += u32(len(entries))
    for entry in entries:
        out += encode_evidence_entry(entry)
    return bytes(out)


def parse_evidence_descriptor(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_DESCRIPTOR_BYTES:
        raise WireError("ERR_WITNESS_EVIDENCE_BOUND", "witnessevidence.bytes", 0)
    cursor = Cursor(data)
    try:
        try:
            cursor.tag(WITNESS_EVIDENCE_TAG)
        except PrimitiveError as exc:
            if exc.kind == "UnknownRecord":
                raise WireError("ERR_WITNESS_EVIDENCE_SCHEMA", "tag", 0) from None
            raise
        epoch, epoch_at = cursor.uint64("epoch")
        roster, roster_at = cursor.fixed_bytes("rosterDigest", 48)
        transition, transition_at = cursor.fixed_bytes("transitionID", 48)
        policy, policy_at = cursor.fixed_bytes("policyDigest", 48)
        request, request_at = cursor.fixed_bytes("requestDigest", 48)
        receipt, receipt_at = cursor.fixed_bytes("receiptDigest", 48)
        count, count_at = cursor.uint32("entries")
        if count > MAX_DESCRIPTOR_ENTRIES:
            raise WireError("ERR_WITNESS_EVIDENCE_BOUND", "entries", count_at)
        entries = []
        seen = set()
        previous_key: Optional[tuple[int, int]] = None
        for _ in range(count):
            kind, kind_at = cursor.uint64("entry.kind")
            index, index_at = cursor.uint64("entry.index")
            content, content_len_at, content_at = cursor.bytes_field("entry.contentID")
            if len(content) != 48:
                raise WireError("ERR_WITNESS_EVIDENCE_CONTENT", "entry.contentID", content_len_at)
            inline, inline_len_at, inline_at = cursor.bytes_field("entry.inline")
            if len(inline) > MAX_EVIDENCE_OBJECT_BYTES:
                raise WireError("ERR_WITNESS_EVIDENCE_BOUND", "entry.inline", inline_len_at)
            if kind not in EVIDENCE_KIND_NAMES:
                raise WireError("ERR_WITNESS_EVIDENCE_KIND", "entry.kind", kind_at)
            key = (kind, index)
            if key in seen:
                raise WireError("ERR_WITNESS_EVIDENCE_DUPLICATE", "entry.kind", kind_at)
            if previous_key is not None and key <= previous_key:
                raise WireError("ERR_WITNESS_EVIDENCE_ORDER", "entries", kind_at)
            seen.add(key)
            previous_key = key
            if inline and sha384(inline) != content:
                raise WireError("ERR_WITNESS_EVIDENCE_CONTENT", "entry.contentID", content_len_at)
            entries.append({
                "kind": kind,
                "kindName": EVIDENCE_KIND_NAMES[kind],
                "index": index,
                "contentID": content,
                "inline": inline,
                "offset": kind_at,
                "indexOffset": index_at,
                "contentOffset": content_at,
                "inlineOffset": inline_at,
            })
        cursor.finish("witnessevidence")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "WITNESS_EVIDENCE") from None
    by_kind: dict[int, list[int]] = {}
    for entry in entries:
        by_kind.setdefault(int(entry["kind"]), []).append(int(entry["index"]))
    for kind, indices in by_kind.items():
        if indices != list(range(len(indices))):
            first = next(entry for entry in entries if int(entry["kind"]) == kind)
            raise WireError("ERR_WITNESS_EVIDENCE_INDEX", "entry.index", int(first["indexOffset"]))
    parsed = {
        "epoch": epoch,
        "rosterDigest": roster,
        "transitionID": transition,
        "policyDigest": policy,
        "requestDigest": request,
        "receiptDigest": receipt,
        "entries": entries,
        "offsets": {
            "epoch": epoch_at,
            "rosterDigest": roster_at,
            "transitionID": transition_at,
            "policyDigest": policy_at,
            "requestDigest": request_at,
            "receiptDigest": receipt_at,
            "entriesCount": count_at,
        },
    }
    if encode_evidence_descriptor(parsed) != data:
        raise WireError("ERR_WITNESS_EVIDENCE_ENCODING", "witnessevidence", 0)
    return parsed


def validate_descriptor_requirements(parsed: Mapping[str, Any]) -> None:
    """Check the explicit historical closure shape used by the pinned corpus."""
    epoch = int(parsed["epoch"])
    counts = {kind: 0 for kind in EVIDENCE_KIND_NAMES}
    for entry in parsed["entries"]:
        counts[int(entry["kind"])] += 1
    required_single = (1, 5, 6, 7, 8, 10, 11)
    for kind in required_single:
        if counts[kind] != 1:
            code = "ERR_WITNESS_REQUEST_MISSING" if kind == 5 else "ERR_WITNESS_EVIDENCE_COVERAGE"
            raise WireError(code, f"evidence.kind.{EVIDENCE_KIND_NAMES[kind]}", int(parsed["offsets"]["entriesCount"]))
    expected = {
        2: epoch + 1,
        3: epoch,
        4: epoch + 1,
        9: epoch,
    }
    for kind, want in expected.items():
        if counts[kind] != want:
            raise WireError("ERR_WITNESS_EVIDENCE_COVERAGE", f"evidence.kind.{EVIDENCE_KIND_NAMES[kind]}", int(parsed["offsets"]["entriesCount"]))


def validate_descriptor_closure(parsed: Mapping[str, Any], resolver: Callable[[bytes], Optional[bytes]]) -> None:
    for entry in parsed["entries"]:
        inline = bytes(entry["inline"])
        content = bytes(entry["contentID"])
        if inline:
            supplied = inline
        else:
            supplied = resolver(content)
            if supplied is None:
                raise WireError("ERR_WITNESS_EVIDENCE_MISSING", "entry.contentID", int(entry["contentOffset"]))
            if len(supplied) > MAX_EVIDENCE_OBJECT_BYTES:
                raise WireError("ERR_WITNESS_EVIDENCE_BOUND", "entry.contentID", int(entry["contentOffset"]))
        if sha384(supplied) != content:
            raise WireError("ERR_WITNESS_EVIDENCE_CONTENT", "entry.contentID", int(entry["contentOffset"]))


def evaluate_pcc_v2_protection(
    parsed: Mapping[str, Any],
    *,
    require_descriptor: bool = True,
    require_reconciliation: bool = True,
    expected_strict: Optional[bool] = None,
    resolver: Optional[Callable[[bytes], Optional[bytes]]] = None,
) -> dict[str, Any]:
    if int(parsed["version"]) != 2:
        raise WireError("ERR_PCC_SCHEMA_VERSION", "tag", 0)
    publication = record_by_kind(parsed["records"], 9)
    required_field = field_by_id(publication, 11)
    strict_field = field_by_id(publication, 12)
    descriptor_field = field_by_id(publication, 13)
    reconciliation_field = field_by_id(publication, 15)
    required = bool_field(publication, 11)
    strict = bool_field(publication, 12)
    descriptor_bytes = bytes_field(publication, 13)
    if require_descriptor and not required:
        raise WireError(
            "ERR_WITNESS_EVIDENCE_REQUIRED",
            "publication.requiredWitnessEvidence",
            int(required_field["payloadOffset"]),
        )
    if require_descriptor and not descriptor_bytes:
        raise WireError(
            "ERR_WITNESS_EVIDENCE_REQUIRED",
            "publication.evidenceDescriptor",
            int(descriptor_field["payloadOffset"]),
        )
    if require_reconciliation and not bytes_field(publication, 15):
        raise WireError(
            "ERR_WITNESS_RECONCILIATION_REQUIRED",
            "publication.witnessIntakeReconciliation",
            int(reconciliation_field["payloadOffset"]),
        )
    if expected_strict is not None and strict != expected_strict:
        raise WireError(
            "ERR_WITNESS_EVIDENCE_POLICY",
            "publication.strictWitnessEvidence",
            int(strict_field["payloadOffset"]),
        )
    descriptor = parse_evidence_descriptor(descriptor_bytes) if descriptor_bytes else None
    if descriptor is not None:
        validate_descriptor_requirements(descriptor)
        if resolver is not None:
            validate_descriptor_closure(descriptor, resolver)
    return {
        "required": required,
        "strict": strict,
        "descriptor": descriptor,
        "descriptorOffset": int(descriptor_field["payloadOffset"]),
        "field13Type": int(descriptor_field["type"]),
        "field14Offset": int(field_by_id(publication, 14)["payloadOffset"]),
        "field15": bytes_field(publication, 15),
        "field15Offset": int(reconciliation_field["payloadOffset"]),
    }


# ---- rostertransition/v1 and hosted-policy-release/v2 readers ----


def _as_transition_error(exc: PrimitiveError) -> TransitionVectorError:
    kind = exc.kind if exc.kind in {"UnknownRecord", "Truncated", "TrailingBytes", "Malformed", "InvalidValue"} else "Malformed"
    return TransitionVectorError(kind, exc.field, exc.offset)


def encode_signed_header(header: Mapping[str, Any]) -> bytes:
    profile = PROFILE_STRICT if header["profile"] == "strict" else PROFILE_DEFAULT
    out = frame_bytes(profile) + frame_bytes(bytes(header["algorithm"]))
    key_ids = list(header["keyIds"])
    out += u32(len(key_ids))
    for key_id in key_ids:
        out += frame_bytes(bytes(key_id))
    return out


def parse_signed_header(cursor: Cursor) -> dict[str, Any]:
    profile_bytes, _, profile_at = cursor.bytes_field("SH.profile")
    if profile_bytes == PROFILE_STRICT:
        profile = "strict"
    elif profile_bytes == PROFILE_DEFAULT:
        profile = "default"
    else:
        raise transition_error("InvalidValue", "SH.profile", profile_at)
    algorithm, _, algorithm_at = cursor.bytes_field("SH.algorithm", MAX_SIG_ALG_BYTES)
    count, count_at = cursor.uint32("SH.keyIds")
    if count > 16:
        raise transition_error("Malformed", "SH.keyIds", count_at)
    key_ids = []
    key_offsets = []
    for _ in range(count):
        key, key_at = cursor.fixed_bytes("SH.keyId", 48)
        key_ids.append(key)
        key_offsets.append(key_at)
    if profile == "strict":
        shape_valid = count == 1 and algorithm == ALG_STRICT
    else:
        shape_valid = count == 2 and algorithm in ALG_COMPOSITES
    if not shape_valid:
        raise transition_error("InvalidValue", "SH.profile", profile_at)
    return {
        "profile": profile,
        "profileBytes": profile_bytes,
        "algorithm": algorithm,
        "keyIds": key_ids,
        "offsets": {
            "profile": profile_at,
            "algorithm": algorithm_at,
            "count": count_at,
            "keyIds": key_offsets[0] if key_offsets else count_at,
        },
    }


def encode_ctx(ctx: Mapping[str, Any]) -> bytes:
    return (
        frame_bytes(bytes(ctx["domain"]))
        + frame_bytes(bytes(ctx["journal"]))
        + frame_bytes(bytes(ctx["repository"] or b""))
        + frame_bytes(bytes(ctx["targetLog"]))
        + u64(int(ctx["policyEpoch"]))
    )


def parse_ctx(cursor: Cursor) -> dict[str, Any]:
    domain, domain_at = cursor.fixed_bytes("CTX.domain", 16)
    journal, journal_at = cursor.fixed_bytes("CTX.journal", 16)
    repository, repository_len_at, repository_at = cursor.bytes_field("CTX.repo")
    target_log, target_log_at = cursor.fixed_bytes("CTX.targetLog", 16)
    policy_epoch, policy_epoch_at = cursor.uint64("CTX.policyEpoch")
    return {
        "domain": domain,
        "journal": journal,
        "repository": repository or None,
        "targetLog": target_log,
        "policyEpoch": policy_epoch,
        "offsets": {
            "domain": domain_at,
            "journal": journal_at,
            "repository": repository_at,
            "targetLog": target_log_at,
            "policyEpoch": policy_epoch_at,
        },
    }


def typed_public_key_parts(data: bytes, offset: int) -> tuple[str, list[bytes]]:
    cursor = Cursor(data, offset)
    try:
        algorithm, _, _ = cursor.bytes_field("typedPK.alg")
        public, _, _ = cursor.bytes_field("typedPK.public")
        cursor.finish("typedPK")
    except PrimitiveError:
        raise transition_error("InvalidValue", "typedPK", offset) from None
    if algorithm == ALG_STRICT:
        if len(public) != 2592:
            raise transition_error("InvalidValue", "typedPK", offset)
        return "strict", [public]
    if algorithm in ALG_COMPOSITES:
        if len(public) != 2592 + 97:
            raise transition_error("InvalidValue", "typedPK", offset)
        return "default", [public[:2592], public[2592:]]
    raise transition_error("InvalidValue", "typedPK", offset)


def encode_roster(roster: Mapping[str, Any]) -> bytes:
    out = (
        frame_bytes(bytes(roster["publicationLog"]))
        + frame_bytes(bytes(roster["origin"]))
        + u64(int(roster["epoch"]))
        + u64(int(roster["f"]))
        + u64(int(roster["q"]))
        + u32(len(roster["operators"]))
    )
    for operator in roster["operators"]:
        out += frame_bytes(bytes(operator["id"]))
        out += u32(len(operator["noteKeys"]))
        for note in operator["noteKeys"]:
            out += frame_bytes(bytes(note))
        out += frame_bytes(bytes(operator["strict"] or b""))
        out += frame_bytes(bytes(operator["monitor"]))
    return out


def parse_roster(data: bytes, base: int = 0) -> dict[str, Any]:
    if len(data) > MAX_TRANSITION_RECORD_BYTES:
        raise transition_error("Malformed", "nextRosterBytes.roster", base)
    cursor = Cursor(data, base)
    try:
        publication_log, log_at = cursor.fixed_bytes("roster.publicationLog", 16)
        origin, _, origin_at = cursor.bytes_field("roster.origin", MAX_ORIGIN_BYTES)
        if not origin:
            raise transition_error("InvalidValue", "roster.origin", origin_at)
        epoch, epoch_at = cursor.uint64("roster.epoch")
        fault_f, f_at = cursor.uint64("roster.f")
        quorum, q_at = cursor.uint64("roster.q")
        count, count_at = cursor.uint32("roster.operators")
        if count == 0:
            raise transition_error("InvalidValue", "roster.operators", count_at)
        if count > MAX_OPERATORS:
            raise transition_error("Malformed", "roster.operators", count_at)
        operators = []
        key_uses: dict[bytes, tuple[bytes, str, int]] = {}
        key_parts: set[bytes] = set()
        previous_operator = None
        for _ in range(count):
            operator_prefix = cursor.absolute()
            operator_id, operator_id_at = cursor.fixed_bytes("roster.operator.id", 16)
            if previous_operator is not None and previous_operator >= operator_id:
                raise transition_error("InvalidValue", "roster.operator.id", operator_id_at)
            previous_operator = operator_id
            note_count, note_count_at = cursor.uint32("roster.operator.noteKeys")
            if note_count == 0 or note_count > 64:
                raise transition_error("InvalidValue", "roster.operator.noteKeys", note_count_at)
            notes = []
            for _note_index in range(note_count):
                note, _, note_at = cursor.bytes_field("roster.operator.noteKey", MAX_NOTE_KEY_BYTES)
                if not note or (notes and notes[-1] >= note) or note in key_uses:
                    raise transition_error("InvalidValue", "roster.operator.noteKey", note_at)
                key_uses[note] = (operator_id, "note", note_at)
                notes.append(note)
            strict_bytes, strict_len_at, strict_at = cursor.bytes_field("roster.operator.strictKey")
            strict_parts: list[bytes] = []
            strict_value = strict_bytes or None
            if strict_value is not None:
                strict_profile, strict_parts = typed_public_key_parts(strict_value, strict_at)
                if strict_profile != "strict" or strict_value in key_uses:
                    raise transition_error("InvalidValue", "roster.operator.strictKey", strict_at)
                key_uses[strict_value] = (operator_id, "strict", strict_at)
            monitor, monitor_len_at, monitor_at = cursor.bytes_field("roster.operator.monitorKey")
            if not monitor:
                raise transition_error("InvalidValue", "roster.operator.monitorKey", monitor_at)
            monitor_profile, monitor_parts = typed_public_key_parts(monitor, monitor_at)
            if monitor in key_uses:
                raise transition_error("InvalidValue", "roster.operator.monitorKey", monitor_at)
            key_uses[monitor] = (operator_id, "monitor", monitor_at)
            for part in strict_parts + monitor_parts:
                if part in key_parts:
                    where = strict_at if part in strict_parts else monitor_at
                    raise transition_error("InvalidValue", "roster.operator.keyComponent", where)
                key_parts.add(part)
            operators.append({
                "id": operator_id,
                "idAt": operator_id_at,
                "noteKeys": notes,
                "strict": strict_value,
                "strictAt": strict_at,
                "monitor": monitor,
                "monitorAt": monitor_at,
                "monitorProfile": monitor_profile,
                "prefix": operator_prefix,
            })
        cursor.finish("roster")
    except PrimitiveError as exc:
        raise _as_transition_error(exc) from None
    count = len(operators)
    if not (1 <= quorum <= count and fault_f < quorum and 2 * quorum > count + fault_f):
        raise transition_error("InvalidValue", "roster.q", q_at + 7)
    roster = {
        "publicationLog": publication_log,
        "origin": origin,
        "epoch": epoch,
        "f": fault_f,
        "q": quorum,
        "operators": operators,
        "keys": key_uses,
        "positions": {
            "publicationLog": log_at,
            "origin": origin_at,
            "epoch": epoch_at + 7,
            "f": f_at + 7,
            "q": q_at + 7,
            "operatorCountPrefix": count_at,
        },
        "raw": data,
    }
    if encode_roster(roster) != data:
        raise transition_error("Malformed", "nextRosterBytes.roster", base)
    return roster


def parse_typed_id(cursor: Cursor, field: str) -> dict[str, Any]:
    algorithm, algorithm_len_at, algorithm_at = cursor.bytes_field(field + ".alg")
    width = 48 if algorithm == SHA384_ALG else 64 if algorithm == b"sha512" else 0
    if width == 0:
        raise transition_error("InvalidValue", field, algorithm_at)
    digest, digest_len_at, digest_at = cursor.bytes_field(field + ".digest")
    if len(digest) != width:
        raise transition_error("Malformed", field, digest_len_at)
    return {"algorithm": algorithm, "digest": digest, "offset": algorithm_at, "digestOffset": digest_at}


def encode_transition_payload(parsed: Mapping[str, Any]) -> bytes:
    out = bytearray(TRANSITION_TAG)
    out += encode_signed_header(parsed["header"])
    out += encode_ctx(parsed["ctx"])
    for key in ("team", "target", "publicationLog", "origin", "priorPolicyDigest"):
        out += frame_bytes(bytes(parsed[key]))
    out += u64(int(parsed["fromEpoch"]))
    out += frame_bytes(bytes(parsed["fromRosterDigest"]))
    out += frame_bytes(bytes(parsed["previousTransition"]))
    out += u64(int(parsed["toEpoch"]))
    out += frame_bytes(bytes(parsed["toRosterDigest"]))
    out += frame_bytes(bytes(parsed["nextRosterBytes"]))
    out += u64(int(parsed["lastOldSize"]))
    out += frame_bytes(bytes(parsed["lastOldRoot"]["algorithm"]))
    out += frame_bytes(bytes(parsed["lastOldRoot"]["digest"]))
    out += frame_bytes(bytes(parsed["lastOldReceipt"]))
    return bytes(out)


def parse_transition_payload(data: bytes, base: int = 0) -> dict[str, Any]:
    if len(data) > MAX_TRANSITION_RECORD_BYTES:
        raise transition_error("Malformed", "transition", base)
    cursor = Cursor(data, base)
    try:
        cursor.tag(TRANSITION_TAG)
        header = parse_signed_header(cursor)
        ctx = parse_ctx(cursor)
        team, team_at = cursor.fixed_bytes("team", 16)
        target, target_len_at, target_at = cursor.bytes_field("target", MAX_TARGET_BYTES)
        if not target:
            raise transition_error("InvalidValue", "target", target_at)
        publication_log, publication_log_at = cursor.fixed_bytes("publicationLog", 16)
        origin, origin_len_at, origin_at = cursor.bytes_field("origin", MAX_ORIGIN_BYTES)
        if not origin:
            raise transition_error("InvalidValue", "origin", origin_at)
        prior_policy, prior_policy_at = cursor.fixed_bytes("priorPolicyDigest", 48)
        from_epoch, from_epoch_at = cursor.uint64("fromEpoch")
        from_roster, from_roster_at = cursor.fixed_bytes("fromRoster", 48)
        previous, previous_at = cursor.fixed_bytes("previousTransition", 48)
        to_epoch, to_epoch_at = cursor.uint64("toEpoch")
        to_roster, to_roster_at = cursor.fixed_bytes("toRoster", 48)
        next_roster, next_roster_len_at, next_roster_at = cursor.bytes_field("nextRosterBytes", MAX_TRANSITION_RECORD_BYTES)
        if not next_roster:
            raise transition_error("InvalidValue", "nextRosterBytes", next_roster_at)
        last_size, last_size_at = cursor.uint64("lastOldSize")
        root = parse_typed_id(cursor, "lastOldRoot")
        receipt, receipt_at = cursor.fixed_bytes("lastOldReceipt", 48)
        cursor.finish("transition")
    except PrimitiveError as exc:
        raise _as_transition_error(exc) from None
    parsed = {
        "header": header,
        "ctx": ctx,
        "team": team,
        "target": target,
        "publicationLog": publication_log,
        "origin": origin,
        "priorPolicyDigest": prior_policy,
        "fromEpoch": from_epoch,
        "fromRosterDigest": from_roster,
        "previousTransition": previous,
        "toEpoch": to_epoch,
        "toRosterDigest": to_roster,
        "nextRosterBytes": next_roster,
        "lastOldSize": last_size,
        "lastOldRoot": root,
        "lastOldReceipt": receipt,
        "offsets": {
            "team": team_at,
            "target": target_at,
            "publicationLog": publication_log_at,
            "origin": origin_at,
            "priorPolicyDigest": prior_policy_at,
            "fromEpoch": from_epoch_at,
            "fromRoster": from_roster_at,
            "previousTransition": previous_at,
            "toEpoch": to_epoch_at,
            "toRoster": to_roster_at,
            "nextRosterBytes": next_roster_at,
            "lastOldSize": last_size_at,
            "lastOldRoot": root["digestOffset"],
            "lastOldReceipt": receipt_at,
        },
        "raw": data,
    }
    if encode_transition_payload(parsed) != data:
        raise transition_error("Malformed", "transition", base)
    return parsed


def validate_transition_payload_internals(parsed: Mapping[str, Any]) -> None:
    """Apply byte-local transition invariants using the M7 wire-case vocabulary."""
    offsets = parsed["offsets"]
    from_epoch = int(parsed["fromEpoch"])
    to_epoch = int(parsed["toEpoch"])
    if from_epoch == 0xFFFFFFFFFFFFFFFF:
        raise WireError("ERR_TRANSITION_EPOCH_OVERFLOW", "toEpoch", int(offsets["toEpoch"]))
    if to_epoch != from_epoch + 1:
        raise WireError("ERR_TRANSITION_EPOCH_GAP", "toEpoch", int(offsets["toEpoch"]))
    if (bytes(parsed["previousTransition"]) == ZERO48) != (from_epoch == 0):
        raise WireError("ERR_TRANSITION_PREVIOUS", "previousTransition", int(offsets["previousTransition"]))
    if int(parsed["ctx"]["policyEpoch"]) != to_epoch:
        raise WireError("ERR_TRANSITION_POLICY_EPOCH", "CTX.policyEpoch", int(parsed["ctx"]["offsets"]["policyEpoch"]))
    if sha384(bytes(parsed["nextRosterBytes"])) != bytes(parsed["toRosterDigest"]):
        raise WireError("ERR_TRANSITION_DIGEST", "toRoster", int(offsets["toRoster"]))


def parse_transition_package(data: bytes, *, candidate_unit: bool = True) -> dict[str, Any]:
    ceiling = MAX_UNIT_PACKAGE_BYTES if candidate_unit else MAX_HISTORICAL_PACKAGE_BYTES
    if len(data) > ceiling:
        raise transition_error("Malformed", "transitionPackage", 0)
    cursor = Cursor(data)
    try:
        payload, payload_len_at, payload_at = cursor.bytes_field("S.payload", MAX_TRANSITION_RECORD_BYTES)
        try:
            transition = parse_transition_payload(payload, payload_at)
        except TransitionVectorError as exc:
            raise TransitionVectorError(exc.kind, exc.field, exc.offset) from None
        algorithm, algorithm_len_at, algorithm_at = cursor.bytes_field("S.signatureAlgorithm", MAX_SIG_ALG_BYTES)
        if not algorithm:
            raise transition_error("InvalidValue", "S.signatureAlgorithm", algorithm_at)
        signature, signature_len_at, signature_at = cursor.bytes_field("S.signature", MAX_SIGNATURE_BYTES)
        if not signature:
            raise transition_error("InvalidValue", "S.signature", signature_at)
        authority, authority_len_at, authority_at = cursor.bytes_field("authorityEvidence", MAX_TRANSITION_RECORD_BYTES)
        if not authority:
            raise transition_error("InvalidValue", "authorityEvidence", authority_at)
        commit, commit_len_at, commit_at = cursor.bytes_field("policyCommitEvidence", MAX_TRANSITION_RECORD_BYTES)
        if not commit:
            raise transition_error("InvalidValue", "policyCommitEvidence", commit_at)
        cursor.finish("transitionPackage")
    except PrimitiveError as exc:
        mapped = _as_transition_error(exc)
        if mapped.kind == "Truncated":
            mapped = transition_error("Malformed", mapped.field, mapped.offset)
        raise mapped from None
    return {
        "payload": payload,
        "transition": transition,
        "signatureAlgorithm": algorithm,
        "signature": signature,
        "authorityEvidence": authority,
        "policyCommitEvidence": commit,
        "positions": {
            "payload": payload_at,
            "payloadLength": payload_len_at,
            "signatureAlgorithm": algorithm_at,
            "signature": signature_at,
            "authorityEvidence": authority_at,
            "policyCommitEvidence": commit_at,
        },
        "candidateUnit": candidate_unit,
    }


def transition_decisive_offsets(parsed: Mapping[str, Any]) -> dict[str, int]:
    """Decisive offsets used by the roster vector vocabulary.

    Byte strings use the first content byte.  UInt64 fields use the final byte,
    matching the mutation-oriented M7 transition vectors.
    """
    offsets = dict(parsed["offsets"])
    out = dict(offsets)
    for key in ("fromEpoch", "toEpoch", "lastOldSize"):
        out[key] = int(offsets[key]) + 7
    ctx_offsets = dict(parsed["ctx"]["offsets"])
    out.update({
        "ctxDomain": int(ctx_offsets["domain"]),
        "ctxJournal": int(ctx_offsets["journal"]),
        "ctxRepo": int(ctx_offsets["repository"]),
        "ctxTargetLog": int(ctx_offsets["targetLog"]),
        "ctxPolicyEpoch": int(ctx_offsets["policyEpoch"]) + 7,
        "headerProfile": int(parsed["header"]["offsets"]["profile"]),
        "headerKeyIds": int(parsed["header"]["offsets"]["keyIds"]),
    })
    return out


def _h(value: Any) -> bytes:
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value)


def _scope_from_pins(pins: Mapping[str, Any]) -> dict[str, bytes]:
    return {
        "authorityDomain": _h(pins["authorityDomain"]),
        "journal": _h(pins["journal"]),
        "repository": _h(pins["repository"]),
        "team": _h(pins["team"]),
        "target": _h(pins["target"]),
        "publicationLog": _h(pins["publicationLog"]),
        "origin": _h(pins["origin"]),
    }


def _same_scope(left: Mapping[str, Any], pins: Mapping[str, Any]) -> bool:
    want = _scope_from_pins(pins)
    return all(_h(left[key]) == want[key] for key in want)


def _same_policy(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return (
        _h(left["policyId"]) == _h(right["policyId"])
        and _h(left["digest"]) == _h(right["digest"])
        and int(left["epoch"]) == int(right["epoch"])
    )


def _validate_roster_scope(roster: Mapping[str, Any], pins: Mapping[str, Any]) -> None:
    positions = roster["positions"]
    if bytes(roster["publicationLog"]) != _h(pins["publicationLog"]):
        raise transition_error("ScopeMismatch", "nextRosterBytes.roster.publicationLog", int(positions["publicationLog"]))
    if bytes(roster["origin"]) != _h(pins["origin"]):
        raise transition_error("ScopeMismatch", "nextRosterBytes.roster.origin", int(positions["origin"]))


def _validate_roster_keys(roster: Mapping[str, Any], pins: Mapping[str, Any]) -> None:
    publisher = _h(pins["witnessPublisherNoteKey"])
    profiles = set(pins.get("profiles", ["default", "strict"]))
    for operator in roster["operators"]:
        if "strict" in profiles and operator["strict"] is None:
            raise transition_error("InvalidValue", "nextRosterBytes.roster.admission", int(operator["strictAt"]))
        if operator["monitorProfile"] not in profiles:
            raise transition_error("NotEnabled", "nextRosterBytes.roster.admission", int(operator["monitorAt"]))
        for note in operator["noteKeys"]:
            if note == publisher:
                _op, _kind, offset = roster["keys"][note]
                raise transition_error("ScopeMismatch", "nextRosterBytes.roster.publisher", offset)


def _validate_key_rotation(prior: Mapping[str, Any], new: Mapping[str, Any], retired: set[bytes]) -> None:
    old_ids = [operator["id"] for operator in prior["operators"]]
    new_ids = [operator["id"] for operator in new["operators"]]
    if len(old_ids) != len(new_ids):
        raise transition_error("ScopeMismatch", "nextRosterBytes.roster.operators", int(new["positions"]["operatorCountPrefix"]))
    for old_id, operator in zip(old_ids, new["operators"]):
        if old_id != operator["id"]:
            raise transition_error("ScopeMismatch", "nextRosterBytes.roster.operator.id", int(operator["idAt"]))
    for key in sorted(new["keys"]):
        operator_id, use_kind, offset = new["keys"][key]
        if key in retired:
            raise transition_error("InvalidValue", "nextRosterBytes.roster.retiredKey", offset)
        old_use = prior["keys"].get(key)
        if old_use is not None and old_use[:2] != (operator_id, use_kind):
            raise transition_error("ScopeMismatch", "nextRosterBytes.roster.keyBinding", offset)


def verify_transition_authority(
    package_bytes: bytes,
    state: Mapping[str, Any],
    pins: Mapping[str, Any],
    facts: Mapping[str, Any],
) -> dict[str, Any]:
    """Replay one signed transition against pinned state and typed facts.

    Canonical parsing is deliberately not authority: this function performs the
    separate scope, policy, key-rotation, cut and evidence decisions.
    """
    if int(state["transitionsSinceAnchor"]) >= MAX_TRANSITIONS_PER_PATH:
        raise transition_error("Malformed", "chain", 0)
    package = parse_transition_package(package_bytes)
    transition = package["transition"]
    positions = transition_decisive_offsets(transition)
    def at(name: str) -> int:
        # Payload parsing is done with the package-absolute base, so these
        # positions already include the four-byte outer length prefix.
        return int(positions[name])

    state_policy = state["policy"]
    case_policy = pins["policy"]
    if _h(case_policy["policyId"]) != _h(state_policy["policyId"]):
        raise transition_error("ScopeMismatch", "priorPolicyDigest", at("priorPolicyDigest"))
    if int(case_policy["epoch"]) < int(state_policy["epoch"]):
        raise transition_error("MonotonicityViolation", "priorPolicyDigest", at("priorPolicyDigest"))
    if int(case_policy["epoch"]) == int(state_policy["epoch"]) and _h(case_policy["digest"]) != _h(state_policy["digest"]):
        raise transition_error("ScopeMismatch", "priorPolicyDigest", at("priorPolicyDigest"))
    if set(pins.get("profiles", ["default", "strict"])) != set(state.get("profiles", pins.get("profiles", ["default", "strict"]))):
        raise transition_error("ScopeMismatch", "profile", at("headerProfile"))
    if transition["header"]["profile"] not in pins.get("profiles", ["default", "strict"]):
        raise transition_error("NotEnabled", "SH.profile", at("headerProfile"))
    if list(transition["header"]["keyIds"]) != [_h(x) for x in pins["policySignerKeyIds"]]:
        raise transition_error("ScopeMismatch", "SH.keyIds", at("headerKeyIds"))
    if bytes(transition["header"]["algorithm"]) != bytes(package["signatureAlgorithm"]):
        raise transition_error("ScopeMismatch", "S.signatureAlgorithm", int(package["positions"]["signatureAlgorithm"]))
    if not facts.get("signatureValid", False):
        raise transition_error("NotEnabled", "S.signature", int(package["positions"]["signature"]))

    from_epoch = int(transition["fromEpoch"])
    to_epoch = int(transition["toEpoch"])
    if from_epoch >= 0xFFFFFFFFFFFFFFFF or to_epoch != from_epoch + 1:
        raise transition_error("MonotonicityViolation", "toEpoch", at("toEpoch"))
    if from_epoch != int(state["epoch"]):
        raise transition_error("MonotonicityViolation", "fromEpoch", at("fromEpoch"))
    if bytes(transition["fromRosterDigest"]) != _h(state["rosterDigest"]):
        raise transition_error("ScopeMismatch", "fromRoster", at("fromRoster"))
    if bytes(transition["previousTransition"]) != _h(state["transitionId"]):
        raise transition_error("ScopeMismatch", "previousTransition", at("previousTransition"))
    if int(transition["lastOldSize"]) == 0:
        raise transition_error("InvalidValue", "lastOldSize", at("lastOldSize"))
    if int(transition["lastOldSize"]) < int(state.get("continuityFloor", 0)):
        raise transition_error("MonotonicityViolation", "lastOldSize", at("lastOldSize"))

    ctx = transition["ctx"]
    if bytes(ctx["domain"]) != _h(pins["authorityDomain"]):
        raise transition_error("ScopeMismatch", "CTX.domain", at("ctxDomain"))
    if bytes(ctx["journal"]) != _h(pins["journal"]):
        raise transition_error("ScopeMismatch", "CTX.journal", at("ctxJournal"))
    if ctx["repository"] != _h(pins["repository"]):
        raise transition_error("ScopeMismatch", "CTX.repo", at("ctxRepo"))
    if bytes(ctx["targetLog"]) != _h(pins["publicationLog"]) or bytes(ctx["targetLog"]) != bytes(transition["publicationLog"]):
        raise transition_error("ScopeMismatch", "CTX.targetLog", at("ctxTargetLog"))
    for field, pin_key in (("team", "team"), ("target", "target"), ("publicationLog", "publicationLog"), ("origin", "origin")):
        if bytes(transition[field]) != _h(pins[pin_key]):
            raise transition_error("ScopeMismatch", field, at(field))
    if bytes(transition["priorPolicyDigest"]) != _h(pins["policy"]["digest"]):
        raise transition_error("ScopeMismatch", "priorPolicyDigest", at("priorPolicyDigest"))

    if sha384(bytes(transition["nextRosterBytes"])) != bytes(transition["toRosterDigest"]):
        raise transition_error("ScopeMismatch", "toRoster", at("toRoster"))
    roster_base = at("nextRosterBytes")
    try:
        roster = parse_roster(bytes(transition["nextRosterBytes"]), roster_base)
    except TransitionVectorError as exc:
        raise TransitionVectorError(exc.kind, "nextRosterBytes.roster", exc.offset) from None
    _validate_roster_scope(roster, pins)
    _validate_roster_keys(roster, pins)
    if int(roster["epoch"]) != to_epoch:
        raise transition_error("MonotonicityViolation", "nextRosterBytes.roster.epoch", int(roster["positions"]["epoch"]))
    prior_roster = parse_roster(_h(state["rosterBytes"]), 0)
    if int(roster["f"]) != int(prior_roster["f"]):
        raise transition_error("ScopeMismatch", "nextRosterBytes.roster.f", int(roster["positions"]["f"]))
    if int(roster["q"]) != int(prior_roster["q"]):
        raise transition_error("ScopeMismatch", "nextRosterBytes.roster.q", int(roster["positions"]["q"]))
    retired = {_h(x) for x in state.get("retiredKeys", [])}
    _validate_key_rotation(prior_roster, roster, retired)

    transition_id = sha384(bytes(package["payload"]))
    authority = facts.get("authority")
    if authority is None:
        raise transition_error("NotEnabled", "authorityEvidence", int(package["positions"]["authorityEvidence"]))
    if (
        not _same_scope(authority["scope"], pins)
        or not _same_policy(authority["policy"], pins["policy"])
        or [_h(x) for x in authority["signerKeyIds"]] != [_h(x) for x in pins["policySignerKeyIds"]]
    ):
        raise transition_error("ScopeMismatch", "authorityEvidence.scope", int(package["positions"]["authorityEvidence"]))
    if int(authority["fromEpoch"]) != from_epoch:
        raise transition_error("ScopeMismatch", "fromEpoch", at("fromEpoch"))
    if _h(authority["fromRoster"]) != bytes(transition["fromRosterDigest"]):
        raise transition_error("ScopeMismatch", "fromRoster", at("fromRoster"))
    if _h(authority["previousTransition"]) != bytes(transition["previousTransition"]):
        raise transition_error("ScopeMismatch", "previousTransition", at("previousTransition"))
    if int(authority["cut"]["lastOldSize"]) != int(transition["lastOldSize"]):
        raise transition_error("ScopeMismatch", "lastOldSize", at("lastOldSize"))
    if _h(authority["cut"]["lastOldRoot"]["digest"]) != bytes(transition["lastOldRoot"]["digest"]):
        raise transition_error("ScopeMismatch", "lastOldRoot", at("lastOldRoot"))
    if _h(authority["cut"]["lastOldReceipt"]) != bytes(transition["lastOldReceipt"]):
        raise transition_error("ScopeMismatch", "lastOldReceipt", at("lastOldReceipt"))

    commit = facts.get("policyCommit")
    if commit is None:
        raise transition_error("NotEnabled", "policyCommitEvidence", int(package["positions"]["policyCommitEvidence"]))
    if not _same_scope(commit["scope"], pins) or not _same_policy(commit["priorPolicy"], pins["policy"]):
        raise transition_error("ScopeMismatch", "policyCommitEvidence.scope", int(package["positions"]["policyCommitEvidence"]))
    successor = commit["successorPolicy"]
    if _h(successor["policyId"]) != _h(pins["policy"]["policyId"]):
        raise transition_error("ScopeMismatch", "policyCommitEvidence.policyId", int(package["positions"]["policyCommitEvidence"]))
    expected_policy_epoch = int(pins["policy"]["epoch"]) + 1
    if int(successor["epoch"]) != expected_policy_epoch or int(ctx["policyEpoch"]) != expected_policy_epoch:
        raise transition_error("MonotonicityViolation", "CTX.policyEpoch", at("ctxPolicyEpoch"))
    if _h(commit["transitionId"]) != transition_id:
        raise transition_error("ScopeMismatch", "policyCommitEvidence.transitionId", int(package["positions"]["policyCommitEvidence"]))
    if _h(commit["toRoster"]) != bytes(transition["toRosterDigest"]):
        raise transition_error("ScopeMismatch", "toRoster", at("toRoster"))
    cut = commit["cut"]
    if int(cut["lastOldSize"]) != int(transition["lastOldSize"]):
        raise transition_error("ScopeMismatch", "lastOldSize", at("lastOldSize"))
    if _h(cut["lastOldRoot"]["digest"]) != bytes(transition["lastOldRoot"]["digest"]):
        raise transition_error("ScopeMismatch", "lastOldRoot", at("lastOldRoot"))
    if _h(cut["lastOldReceipt"]) != bytes(transition["lastOldReceipt"]):
        raise transition_error("ScopeMismatch", "lastOldReceipt", at("lastOldReceipt"))

    new_retired = set(retired)
    for key in prior_roster["keys"]:
        if key not in roster["keys"]:
            new_retired.add(key)
    return {
        "epoch": int(roster["epoch"]),
        "rosterBytes": bytes(transition["nextRosterBytes"]),
        "rosterDigest": bytes(transition["toRosterDigest"]),
        "transitionId": transition_id,
        "policy": successor,
        "retiredKeys": sorted(new_retired),
        "transitionsSinceAnchor": int(state["transitionsSinceAnchor"]) + 1,
        "continuityFloor": int(transition["lastOldSize"]),
        "profiles": list(pins.get("profiles", ["default", "strict"])),
    }


def genesis_state(roster_bytes: bytes, pins: Mapping[str, Any]) -> dict[str, Any]:
    roster = parse_roster(roster_bytes, 0)
    _validate_roster_scope(roster, pins)
    _validate_roster_keys(roster, pins)
    if int(roster["epoch"]) != 0:
        raise transition_error("InvalidValue", "roster.epoch", int(roster["positions"]["epoch"]))
    return {
        "epoch": 0,
        "rosterBytes": roster_bytes,
        "rosterDigest": sha384(roster_bytes),
        "transitionId": ZERO48,
        "policy": pins["policy"],
        "retiredKeys": [],
        "transitionsSinceAnchor": 0,
        "continuityFloor": 0,
        "profiles": list(pins.get("profiles", ["default", "strict"])),
    }


def check_transition_path_bound(chain: Sequence[Mapping[str, Any]]) -> None:
    """Check the path-level 64-transition ceiling and exact previous links."""
    previous = ZERO48.hex()
    for index, entry in enumerate(chain):
        if index >= MAX_TRANSITIONS_PER_PATH:
            raise WireError("ERR_TRANSITION_CHAIN_BOUND", "chain", index)
        if str(entry["previousTransition"]) != previous:
            raise WireError("ERR_TRANSITION_CHAIN_LINK", "chain", index)
        if int(entry["toEpoch"]) != int(entry["fromEpoch"]) + 1:
            raise WireError("ERR_TRANSITION_EPOCH_GAP", "chain", index)
        previous = str(entry["transitionID"])


def parse_policy_release_payload(data: bytes) -> dict[str, Any]:
    if len(data) > MAX_TRANSITION_RECORD_BYTES:
        raise WireError("ERR_POLICY_RELEASE_BOUND", "hosted-policy-release", 0)
    cursor = Cursor(data)
    try:
        try:
            cursor.tag(POLICY_RELEASE_TAG)
        except PrimitiveError as exc:
            if exc.kind == "UnknownRecord":
                raise WireError("ERR_POLICY_RELEASE_SCHEMA", "tag", 0) from None
            raise
        header = parse_signed_header(cursor)
        ctx = parse_ctx(cursor)
        team, team_at = cursor.fixed_bytes("team", 16)
        target, _, target_at = cursor.bytes_field("target", MAX_TARGET_BYTES)
        policy_id, policy_id_at = cursor.fixed_bytes("policyID", 48)
        policy_digest, policy_digest_at = cursor.fixed_bytes("policyDigest", 48)
        epoch, epoch_at = cursor.uint64("policyEpoch")
        version, version_at = cursor.uint64("policyVersion")
        predecessor, predecessor_at = cursor.fixed_bytes("predecessorPolicyDigest", 48)
        policy_bytes, _, policy_bytes_at = cursor.bytes_field("policyBytes")
        transition_id, transition_at = cursor.fixed_bytes("transitionID", 48)
        roster_digest, roster_at = cursor.fixed_bytes("toRosterDigest", 48)
        effective_cut, cut_at = cursor.uint64("effectiveCut")
        cursor.finish("hosted-policy-release")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "POLICY_RELEASE") from None
    if int(ctx["policyEpoch"]) != epoch:
        raise WireError("ERR_POLICY_RELEASE_EPOCH", "policyEpoch", epoch_at)
    if domain_digest(DOMAIN_POLICY_V1, policy_bytes) != policy_digest:
        raise WireError("ERR_POLICY_RELEASE_DIGEST", "policyDigest", policy_digest_at)
    return {
        "header": header,
        "ctx": ctx,
        "team": team,
        "target": target,
        "policyID": policy_id,
        "policyDigest": policy_digest,
        "policyEpoch": epoch,
        "policyVersion": version,
        "predecessorPolicyDigest": predecessor,
        "policyBytes": policy_bytes,
        "transitionID": transition_id,
        "toRosterDigest": roster_digest,
        "effectiveCut": effective_cut,
        "offsets": {
            "team": team_at,
            "target": target_at,
            "policyID": policy_id_at,
            "policyDigest": policy_digest_at,
            "policyEpoch": epoch_at,
            "policyVersion": version_at,
            "predecessorPolicyDigest": predecessor_at,
            "policyBytes": policy_bytes_at,
            "transitionID": transition_at,
            "toRosterDigest": roster_at,
            "effectiveCut": cut_at,
        },
    }


def parse_policy_release_package(data: bytes) -> dict[str, Any]:
    cursor = Cursor(data)
    try:
        payload, _, payload_at = cursor.bytes_field("S.payload", MAX_TRANSITION_RECORD_BYTES)
        algorithm, _, algorithm_at = cursor.bytes_field("S.signatureAlgorithm", MAX_SIG_ALG_BYTES)
        signature, _, signature_at = cursor.bytes_field("S.signature", MAX_SIGNATURE_BYTES)
        cursor.finish("policyReleasePackage")
    except PrimitiveError as exc:
        raise primitive_as_wire(exc, "POLICY_RELEASE") from None
    decoded = parse_policy_release_payload(payload)
    if algorithm != bytes(decoded["header"]["algorithm"]):
        raise WireError("ERR_POLICY_RELEASE_SIGNATURE_ALGORITHM", "S.signatureAlgorithm", algorithm_at)
    return {
        "payload": payload,
        "payloadOffset": payload_at,
        "algorithm": algorithm,
        "signature": signature,
        "signatureOffset": signature_at,
        "decodedPayload": decoded,
    }


# ---- hosted witness request/receipt v1 and witnessstate/v2 readers ----


def _primitive_witness(exc: PrimitiveError, prefix: str) -> WireError:
    return primitive_as_wire(exc, prefix)


def parse_policy_pin(cursor: Cursor) -> dict[str, Any]:
    policy_id, policy_id_at = cursor.fixed_bytes("policyPin.policyID", 48)
    digest, digest_at = cursor.fixed_bytes("policyPin.policyDigest", 48)
    epoch, epoch_at = cursor.uint64("policyPin.epoch")
    version, version_at = cursor.uint64("policyPin.version")
    return {
        "policyID": policy_id,
        "policyDigest": digest,
        "epoch": epoch,
        "version": version,
        "offsets": {"policyID": policy_id_at, "policyDigest": digest_at, "epoch": epoch_at, "version": version_at},
    }


def encode_policy_pin(pin: Mapping[str, Any]) -> bytes:
    return (
        frame_bytes(bytes(pin["policyID"]))
        + frame_bytes(bytes(pin["policyDigest"]))
        + u64(int(pin["epoch"]))
        + u64(int(pin["version"]))
    )


def parse_roster_pin(cursor: Cursor) -> dict[str, Any]:
    digest, digest_at = cursor.fixed_bytes("rosterPin.rosterDigest", 48)
    epoch, epoch_at = cursor.uint64("rosterPin.epoch")
    quorum, quorum_at = cursor.uint64("rosterPin.quorum")
    fault, fault_at = cursor.uint64("rosterPin.faultF")
    count, count_at = cursor.uint32("rosterPin.operators")
    if count > MAX_OPERATORS:
        raise WireError("ERR_WITNESS_ROSTER_PIN_BOUND", "rosterPin.operators", count_at)
    operators = []
    previous = None
    for _ in range(count):
        operator, operator_at = cursor.fixed_bytes("rosterPin.operator", 16)
        if previous is not None and operator <= previous:
            raise WireError("ERR_WITNESS_ROSTER_PIN_ORDER", "rosterPin.operator", operator_at)
        previous = operator
        operators.append(operator)
    if not (1 <= quorum <= count and fault < quorum and 2 * quorum > count + fault):
        raise WireError("ERR_WITNESS_ROSTER_PIN_QUORUM", "rosterPin.quorum", quorum_at)
    return {
        "rosterDigest": digest,
        "epoch": epoch,
        "quorum": quorum,
        "faultF": fault,
        "operators": operators,
        "offsets": {"rosterDigest": digest_at, "epoch": epoch_at, "quorum": quorum_at, "faultF": fault_at, "operators": count_at},
    }


def encode_roster_pin(pin: Mapping[str, Any]) -> bytes:
    operators = [bytes(x) for x in pin["operators"]]
    return (
        frame_bytes(bytes(pin["rosterDigest"]))
        + u64(int(pin["epoch"]))
        + u64(int(pin["quorum"]))
        + u64(int(pin["faultF"]))
        + u32(len(operators))
        + b"".join(frame_bytes(x) for x in operators)
    )


def parse_publication_pin(cursor: Cursor) -> dict[str, Any]:
    origin, _, origin_at = cursor.bytes_field("publicationPin.origin", MAX_ORIGIN_BYTES)
    size, size_at = cursor.uint64("publicationPin.treeSize")
    root, root_len_at, root_at = cursor.bytes_field("publicationPin.treeRoot")
    if not origin or size == 0 or len(root) != 32:
        raise WireError("ERR_WITNESS_PUBLICATION_PIN", "publicationPin", root_at if root else root_len_at)
    count, count_at = cursor.uint32("publicationPin.strictHeads")
    if count > 32:
        raise WireError("ERR_WITNESS_PUBLICATION_PIN_BOUND", "publicationPin.strictHeads", count_at)
    heads = []
    previous = None
    for _ in range(count):
        typed = parse_typed_id(cursor, "publicationPin.strictHead")
        if typed["algorithm"] != SHA384_ALG or len(typed["digest"]) != 48:
            raise WireError("ERR_WITNESS_PUBLICATION_PIN", "publicationPin.strictHead", typed["offset"])
        digest = bytes(typed["digest"])
        if previous is not None and digest <= previous:
            raise WireError("ERR_WITNESS_PUBLICATION_PIN_ORDER", "publicationPin.strictHead", typed["digestOffset"])
        previous = digest
        heads.append(digest)
    return {
        "origin": origin,
        "treeSize": size,
        "treeRoot": root,
        "strictHeads": heads,
        "offsets": {"origin": origin_at, "treeSize": size_at, "treeRoot": root_at, "strictHeads": count_at},
    }


def encode_publication_pin(pin: Mapping[str, Any]) -> bytes:
    out = frame_bytes(bytes(pin["origin"])) + u64(int(pin["treeSize"])) + frame_bytes(bytes(pin["treeRoot"]))
    heads = [bytes(x) for x in pin["strictHeads"]]
    out += u32(len(heads))
    for head in heads:
        out += frame_bytes(SHA384_ALG) + frame_bytes(head)
    return out


def encode_witness_request(parsed: Mapping[str, Any]) -> bytes:
    return (
        WITNESS_REQUEST_TAG
        + u64(1)
        + frame_bytes(bytes(parsed["requestID"]))
        + encode_policy_pin(parsed["policy"])
        + encode_roster_pin(parsed["roster"])
        + encode_publication_pin(parsed["publication"])
    )


def parse_witness_request(data: bytes) -> dict[str, Any]:
    cursor = Cursor(data)
    try:
        try:
            cursor.tag(WITNESS_REQUEST_TAG)
        except PrimitiveError as exc:
            if exc.kind == "UnknownRecord":
                raise WireError("ERR_WITNESS_REQUEST_SCHEMA", "tag", 0) from None
            raise
        version, version_at = cursor.uint64("request.version")
        if version != 1:
            raise WireError("ERR_WITNESS_REQUEST_VERSION", "request.version", version_at)
        request_id, _, request_at = cursor.bytes_field("request.requestID")
        if not request_id or len(request_id) > 128:
            raise WireError("ERR_WITNESS_REQUEST_ID", "request.requestID", request_at)
        policy = parse_policy_pin(cursor)
        roster = parse_roster_pin(cursor)
        publication = parse_publication_pin(cursor)
        cursor.finish("witness-request")
    except PrimitiveError as exc:
        raise _primitive_witness(exc, "WITNESS_REQUEST") from None
    parsed = {
        "requestID": request_id,
        "policy": policy,
        "roster": roster,
        "publication": publication,
        "digest": sha384(data),
        "offsets": {"requestID": request_at},
    }
    if encode_witness_request(parsed) != data:
        raise WireError("ERR_WITNESS_REQUEST_ENCODING", "witness-request", 0)
    return parsed


def encode_witness_receipt(parsed: Mapping[str, Any]) -> bytes:
    out = bytearray(WITNESS_RECEIPT_TAG)
    out += u64(1) + frame_bytes(bytes(parsed["requestDigest"]))
    out += encode_policy_pin(parsed["policy"]) + encode_roster_pin(parsed["roster"]) + encode_publication_pin(parsed["publication"])
    operators = [bytes(x) for x in parsed["operators"]]
    out += u32(len(operators)) + b"".join(frame_bytes(x) for x in operators)
    out += frame_bytes(bytes(parsed["signedNote"]))
    strict_items = [bytes(x) for x in parsed["strictItems"]]
    out += u32(len(strict_items)) + b"".join(frame_bytes(x) for x in strict_items)
    links = [bytes(x) for x in parsed["chainLinkEvidence"]]
    out += u32(len(links)) + b"".join(frame_bytes(x) for x in links)
    return bytes(out)


def parse_witness_receipt(data: bytes) -> dict[str, Any]:
    cursor = Cursor(data)
    try:
        try:
            cursor.tag(WITNESS_RECEIPT_TAG)
        except PrimitiveError as exc:
            if exc.kind == "UnknownRecord":
                raise WireError("ERR_WITNESS_RECEIPT_SCHEMA", "tag", 0) from None
            raise
        version, version_at = cursor.uint64("receipt.version")
        if version != 1:
            raise WireError("ERR_WITNESS_RECEIPT_VERSION", "receipt.version", version_at)
        request_digest, request_at = cursor.fixed_bytes("receipt.requestDigest", 48)
        policy = parse_policy_pin(cursor)
        roster = parse_roster_pin(cursor)
        publication = parse_publication_pin(cursor)
        op_count, op_count_at = cursor.uint32("receipt.countedOperators")
        operators = []
        previous = None
        for _ in range(op_count):
            operator, operator_at = cursor.fixed_bytes("receipt.countedOperator", 16)
            if previous is not None and operator <= previous:
                raise WireError("ERR_WITNESS_RECEIPT_OPERATOR_ORDER", "receipt.countedOperator", operator_at)
            previous = operator
            operators.append(operator)
        signed_note, _, note_at = cursor.bytes_field("receipt.signedNote")
        strict_count, strict_count_at = cursor.uint32("receipt.strictItems")
        if strict_count > 32 * 128:
            raise WireError("ERR_WITNESS_RECEIPT_BOUND", "receipt.strictItems", strict_count_at)
        strict_items = []
        for _ in range(strict_count):
            item, _, _ = cursor.bytes_field("receipt.strictItem")
            strict_items.append(item)
        link_count, link_count_at = cursor.uint32("receipt.chainLinkEvidence")
        if link_count > 32 * 128:
            raise WireError("ERR_WITNESS_RECEIPT_BOUND", "receipt.chainLinkEvidence", link_count_at)
        links = []
        for _ in range(link_count):
            item, _, _ = cursor.bytes_field("receipt.chainLink")
            links.append(item)
        cursor.finish("witness-receipt")
    except PrimitiveError as exc:
        raise _primitive_witness(exc, "WITNESS_RECEIPT") from None
    parsed = {
        "requestDigest": request_digest,
        "policy": policy,
        "roster": roster,
        "publication": publication,
        "operators": operators,
        "signedNote": signed_note,
        "strictItems": strict_items,
        "chainLinkEvidence": links,
        "digest": sha384(data),
        "offsets": {
            "requestDigest": request_at,
            "countedOperators": op_count_at,
            "signedNote": note_at,
            "strictItems": strict_count_at,
            "chainLinkEvidence": link_count_at,
        },
    }
    if encode_witness_receipt(parsed) != data:
        raise WireError("ERR_WITNESS_RECEIPT_ENCODING", "witness-receipt", 0)
    return parsed


def encode_witness_state(parsed: Mapping[str, Any]) -> bytes:
    counted = [bytes(x) for x in parsed["countedOperators"]]
    return (
        WITNESS_STATE_TAG
        + frame_bytes(bytes(parsed["scope"]))
        + frame_bytes(bytes(parsed["publicationLog"]))
        + frame_bytes(bytes(parsed["origin"]))
        + u64(int(parsed["epoch"]))
        + frame_bytes(bytes(parsed["rosterDigest"]))
        + frame_bytes(bytes(parsed["transitionID"]))
        + u64(int(parsed["size"]))
        + frame_bytes(SHA384_ALG)
        + frame_bytes(bytes(parsed["root"]))
        + frame_bytes(bytes(parsed["receiptDigest"]))
        + u32(len(counted))
        + b"".join(frame_bytes(x) for x in counted)
        + u64(int(parsed["fence"]))
    )


def parse_witness_state(data: bytes) -> dict[str, Any]:
    cursor = Cursor(data)
    try:
        try:
            cursor.tag(WITNESS_STATE_TAG)
        except PrimitiveError as exc:
            if exc.kind == "UnknownRecord":
                raise WireError("ERR_WITNESS_STATE_SCHEMA", "tag", 0) from None
            raise
        scope, _, scope_at = cursor.bytes_field("witnessState.scope")
        publication_log, log_at = cursor.fixed_bytes("witnessState.publicationLog", 16)
        origin, _, origin_at = cursor.bytes_field("witnessState.origin", MAX_ORIGIN_BYTES)
        epoch, epoch_at = cursor.uint64("witnessState.epoch")
        roster, roster_at = cursor.fixed_bytes("witnessState.rosterDigest", 48)
        transition, transition_at = cursor.fixed_bytes("witnessState.transitionID", 48)
        size, size_at = cursor.uint64("witnessState.size")
        root = parse_typed_id(cursor, "witnessState.root")
        if root["algorithm"] != SHA384_ALG or len(root["digest"]) != 48:
            raise WireError("ERR_WITNESS_STATE_ROOT", "witnessState.root", root["offset"])
        receipt, receipt_at = cursor.fixed_bytes("witnessState.receiptDigest", 48)
        count, count_at = cursor.uint32("witnessState.countedOperators")
        if count > 32:
            raise WireError("ERR_WITNESS_STATE_BOUND", "witnessState.countedOperators", count_at)
        counted = []
        previous = None
        for _ in range(count):
            operator, operator_at = cursor.fixed_bytes("witnessState.countedOperator", 16)
            if previous is not None and operator <= previous:
                raise WireError("ERR_WITNESS_STATE_OPERATOR_ORDER", "witnessState.countedOperator", operator_at)
            previous = operator
            counted.append(operator)
        fence, fence_at = cursor.uint64("witnessState.fence")
        cursor.finish("witness-state")
    except PrimitiveError as exc:
        raise _primitive_witness(exc, "WITNESS_STATE") from None
    parsed = {
        "scope": scope,
        "publicationLog": publication_log,
        "origin": origin,
        "epoch": epoch,
        "rosterDigest": roster,
        "transitionID": transition,
        "size": size,
        "root": bytes(root["digest"]),
        "receiptDigest": receipt,
        "countedOperators": counted,
        "fence": fence,
        "digest": sha384(data),
        "offsets": {
            "scope": scope_at,
            "publicationLog": log_at,
            "origin": origin_at,
            "epoch": epoch_at,
            "rosterDigest": roster_at,
            "transitionID": transition_at,
            "size": size_at,
            "root": root["digestOffset"],
            "receiptDigest": receipt_at,
            "countedOperators": count_at,
            "fence": fence_at,
        },
    }
    if encode_witness_state(parsed) != data:
        raise WireError("ERR_WITNESS_STATE_ENCODING", "witness-state", 0)
    return parsed
