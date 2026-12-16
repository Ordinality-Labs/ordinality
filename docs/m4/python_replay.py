#!/usr/bin/env python3
"""Independent Python replay conformance for M4 authority artifacts.

This module is deliberately sans-I/O.  A vector supplies exact bytes, exact
external pins, and (when a signature is part of the vector) exact detached
signature bytes.  This file never imports or invokes the production Rust
replay machinery.  It uses the task-6.4 standalone byte reader for decoding
and the task-6.5 trust boundary for every digest or signature decision.

The replay surface covered here is the conformance slice owned by task 6.6:

* envelope/v2 prefix shape, hash chaining, duplicate and merge-carrier checks;
* identity/v2 and approval/v2 ordering, generation, lifecycle and role rules;
* merge-record/v1 outcome comparison against independently supplied DAG,
  policy, resolution and result-tree facts;
* redaction/v1 lifecycle chaining plus redacted/v1 marker outcome binding.

Errors carry both a logical position (entry, base, resolution or transition
number) and the decisive byte offset inside the offending record whenever the
failure is byte-local.  The byte convention is the approved-table FD-15 rule:
last byte of a U, first content byte of B/D/K, first byte of an N prefix, and
first content byte of an object-ID algorithm name.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

try:
    from . import python_reader, python_trust
except ImportError:  # direct unittest discovery/script use
    import python_reader  # type: ignore[no-redef]
    import python_trust  # type: ignore[no-redef]

HASH_WIDTHS = {b"sha384": 48, b"sha512": 64}
MERGE_ENGINE_ID = b"pqvcs-exact-merge"
MERGE_ENGINE_VERSION = 1

STATUS_ACTIVE = "active"
STATUS_PENDING = "pending"
STATUS_SUSPENDED = "suspended"
STATUS_EXPIRED = "expired"
STATUS_REVOKED = "revoked"

ROLE_ORG_ADMIN = 1
ROLE_ACCOUNT_DEVICE = 2
ROLE_RECOVERY = 3
ROLE_NOTICE = 4
DECISION_APPROVE = 1
DECISION_CANCEL = 2
DECISION_DELIVERED = 3
DECISION_OWNER_RELEASE = 4

REDACTION_TRANSITIONS = {
    None: frozenset((1,)),
    1: frozenset((2, 4, 6, 7)),
    2: frozenset((3, 4, 5)),
    3: frozenset((2, 4, 5, 6, 7)),
    4: frozenset((3, 6, 7)),
    5: frozenset(),
    6: frozenset(),
    7: frozenset(),
}
TERMINAL_REDACTION_PHASES = frozenset((5, 6, 7))


@dataclass(frozen=True)
class ReplayError(Exception):
    """Exact first replay refusal."""

    family: str
    kind: str
    position: int
    detail: str
    offset: Optional[int] = None

    def plain(self) -> Mapping[str, Any]:
        out: Dict[str, Any] = {
            "family": self.family,
            "kind": self.kind,
            "position": self.position,
            "detail": self.detail,
        }
        if self.offset is not None:
            out["offset"] = self.offset
        return out

    def __str__(self) -> str:
        if self.offset is None:
            return f"{self.family}/{self.kind} at position {self.position}: {self.detail}"
        return (
            f"{self.family}/{self.kind} at position {self.position}, "
            f"byte {self.offset}: {self.detail}"
        )


@dataclass(frozen=True)
class FieldSpan:
    start: int
    content: int
    end: int
    decisive: int


def _need(data: bytes, end: int, field: str) -> None:
    if end > len(data):
        raise ReplayError("decode", "Truncated", len(data), f"{field} extends beyond input", len(data))


def _read_b(data: bytes, pos: int) -> Tuple[bytes, int, int]:
    _need(data, pos + 4, "B length")
    size = int.from_bytes(data[pos : pos + 4], "big")
    start = pos + 4
    end = start + size
    _need(data, end, "B content")
    return data[start:end], end, start


def _scan_sh(data: bytes, pos: int) -> int:
    _profile, pos, _ = _read_b(data, pos)
    _algorithm, pos, _ = _read_b(data, pos)
    _need(data, pos + 4, "SH key count")
    count = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    for _ in range(count):
        _key, pos, _ = _read_b(data, pos)
    return pos


def _scan_ctx(data: bytes, pos: int) -> int:
    for _ in range(4):
        _item, pos, _ = _read_b(data, pos)
    _need(data, pos + 8, "CTX time")
    return pos + 8


def _scan_id(data: bytes, pos: int) -> int:
    _alg, pos, _ = _read_b(data, pos)
    _digest, pos, _ = _read_b(data, pos)
    return pos


def _scan_list_copy_rows(data: bytes, pos: int) -> int:
    _need(data, pos + 4, "copyRows count")
    count = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    for _ in range(count):
        for _fixed in range(2):
            _item, pos, _ = _read_b(data, pos)
        _need(data, pos + 8, "copy outcome")
        pos += 8
        _ack, pos, _ = _read_b(data, pos)
    return pos


def scan_field_spans(record_type: str, data: bytes) -> Dict[str, FieldSpan]:
    """Return byte spans for the scalar replay fields of a supported record.

    This scanner is small by design; it is not a second parser.  It follows
    only the approved top-level layouts needed to name exact error positions,
    while acceptance remains the job of ``python_reader.decode_any``.
    """

    spec = python_reader.spec_for(record_type)
    pos = len(python_reader.tag_bytes(spec))
    spans: Dict[str, FieldSpan] = {}
    for row in list(spec.get("layout", []))[1:]:
        name = str(row.get("field", "field"))
        encoding = " ".join(str(row.get("encoding", "")).split())
        start = pos
        try:
            if encoding in {"U", "U(0..=255)"} or encoding.startswith("U("):
                _need(data, pos + 8, name)
                end = pos + 8
                spans[name] = FieldSpan(start, start, end, end - 1)
                pos = end
            elif encoding in {"N", "N(1)"} or encoding.startswith("N("):
                _need(data, pos + 4, name)
                end = pos + 4
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding in {"B", "B(ASCII)", "B(48)", "B(16)"} or encoding.startswith("B("):
                _value, end, content = _read_b(data, pos)
                spans[name] = FieldSpan(start, content, end, content)
                pos = end
            elif encoding == "D" or encoding.startswith("D("):
                _value, end, content = _read_b(data, pos)
                spans[name] = FieldSpan(start, content, end, content)
                pos = end
            elif encoding == "K" or encoding.startswith("K("):
                _value, end, content = _read_b(data, pos)
                spans[name] = FieldSpan(start, content, end, content)
                pos = end
            elif encoding == "ID" or encoding.startswith("ID("):
                id_start = pos
                _alg, after_alg, alg_content = _read_b(data, pos)
                pos = after_alg
                _digest, end, _digest_content = _read_b(data, pos)
                spans[name] = FieldSpan(id_start, alg_content, end, alg_content)
                pos = end
            elif encoding == "SH":
                end = _scan_sh(data, pos)
                # The first key content byte is the role/signer binding used by
                # scoped redacted markers.  Absent keys are impossible in SH.
                probe = pos
                _profile, probe, _ = _read_b(data, probe)
                _algorithm, probe, _ = _read_b(data, probe)
                probe += 4
                _key, _after, key_content = _read_b(data, probe)
                spans[name] = FieldSpan(start, key_content, end, key_content)
                pos = end
            elif encoding == "CTX":
                end = _scan_ctx(data, pos)
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding == "16 raw bytes":
                _need(data, pos + 16, name)
                end = pos + 16
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding.startswith("L(B("):
                _need(data, pos + 4, name)
                count = int.from_bytes(data[pos : pos + 4], "big")
                end = pos + 4
                for _ in range(count):
                    _item, end, _content = _read_b(data, end)
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding.startswith("L(ID("):
                _need(data, pos + 4, name)
                count = int.from_bytes(data[pos : pos + 4], "big")
                end = pos + 4
                for _ in range(count):
                    end = _scan_id(data, end)
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding.startswith("L(D(copyID)"):
                end = _scan_list_copy_rows(data, pos)
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding == "00 | 01 || 16 bytes":
                _need(data, pos + 1, name)
                size = 1 + (16 if data[pos] == 1 else 0)
                end = pos + size
                _need(data, end, name)
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            elif encoding == "rules" or encoding.startswith("kind 8:") or encoding.startswith("L("):
                # Generic nested lists are not needed for scalar positions.  The
                # count prefix is enough to continue over the empty suffix used
                # by atomic identity transitions.  Non-empty suffixes are fully
                # decoded by python_reader but are outside this small scanner.
                _need(data, pos + 4, name)
                count = int.from_bytes(data[pos : pos + 4], "big")
                if count != 0:
                    break
                end = pos + 4
                spans[name] = FieldSpan(start, start, end, start)
                pos = end
            else:
                break
        except ReplayError:
            raise
    return spans


def field_offset(record_type: str, data: bytes, field: str, default: int = 0) -> int:
    return scan_field_spans(record_type, data).get(field, FieldSpan(default, default, default, default)).decisive


def _decode_exact(payload: bytes, family: str, position: int) -> python_reader.DecodedRecord:
    try:
        record = python_reader.decode_any(payload)
        if python_reader.encode_record(record) != payload:
            raise ReplayError(family, "Malformed", position, "accepted bytes do not re-encode exactly", 0)
        return record
    except python_reader.DecodeError as exc:
        raise ReplayError(family, exc.kind, position, str(exc), exc.offset) from exc
    except python_reader.SpecError as exc:
        raise ReplayError(family, "Malformed", position, str(exc), 0) from exc


def _uint(record: python_reader.DecodedRecord, name: str) -> int:
    value = record.fields[name]
    if not isinstance(value, python_reader.UIntValue):
        raise TypeError(f"{name} is not a U field")
    return value.value


def _bytes(record: python_reader.DecodedRecord, name: str) -> bytes:
    value = record.fields[name]
    if not isinstance(value, python_reader.BytesValue):
        raise TypeError(f"{name} is not a B field")
    return value.data


def _object_id(value: python_reader.Value) -> Tuple[bytes, bytes]:
    if not isinstance(value, python_reader.SequenceValue) or len(value.items) != 2:
        raise TypeError("value is not an object ID")
    alg, digest = value.items
    if not isinstance(alg, python_reader.BytesValue) or not isinstance(digest, python_reader.BytesValue):
        raise TypeError("object ID items are not bytes")
    return alg.data, digest.data


def _object_id_field(record: python_reader.DecodedRecord, name: str) -> Tuple[bytes, bytes]:
    return _object_id(record.fields[name])


def _list_bytes(record: python_reader.DecodedRecord, name: str) -> List[bytes]:
    value = record.fields[name]
    if not isinstance(value, python_reader.ListValue):
        raise TypeError(f"{name} is not a list")
    out: List[bytes] = []
    for item in value.items:
        if not isinstance(item, python_reader.BytesValue):
            raise TypeError(f"{name} item is not bytes")
        out.append(item.data)
    return out


def _list_object_ids(record: python_reader.DecodedRecord, name: str) -> List[Tuple[bytes, bytes]]:
    value = record.fields[name]
    if not isinstance(value, python_reader.ListValue):
        raise TypeError(f"{name} is not a list")
    return [_object_id(item) for item in value.items]


def _digest(boundary: python_trust.PrimitiveBoundary, algorithm: bytes, data: bytes) -> bytes:
    try:
        return boundary.digest(algorithm.decode("ascii"), data)
    except (python_trust.BoundaryError, UnicodeDecodeError) as exc:
        raise ReplayError("primitive", "Incomplete", 0, f"digest agreement unavailable: {exc}") from exc


@dataclass(frozen=True)
class PrefixEntry:
    """One exact log-entry triple. Payload and signature remain outside the envelope."""

    envelope: bytes
    payload: bytes
    signature: bytes = b""
    generated_policy_output: bool = False


@dataclass(frozen=True)
class PrefixPins:
    """Independent log pins for envelope scope and projection comparison."""

    domain: bytes
    journal: bytes
    repo: bytes
    seqs: Optional[Tuple[int, ...]] = None
    identity_positions: Optional[Tuple[int, ...]] = None
    identity_sizes: Optional[Tuple[int, ...]] = None
    identity_roots: Optional[Tuple[bytes, ...]] = None


@dataclass(frozen=True)
class PrefixEntryOutcome:
    position: int
    entry_id: bytes
    payload_type: str
    identity_position: int
    identity_size: int
    has_merge_record: bool

    def plain(self) -> Mapping[str, Any]:
        return {
            "position": self.position,
            "entryID": self.entry_id.hex(),
            "payloadType": self.payload_type,
            "identityPosition": self.identity_position,
            "identitySize": self.identity_size,
            "hasMergeRecord": self.has_merge_record,
        }


@dataclass(frozen=True)
class PrefixOutcome:
    entries: Tuple[PrefixEntryOutcome, ...]
    head_envelope_hash: bytes
    merge_positions: Tuple[int, ...]

    def plain(self) -> Mapping[str, Any]:
        return {
            "entries": [entry.plain() for entry in self.entries],
            "headEnvelopeHash": self.head_envelope_hash.hex(),
            "mergePositions": list(self.merge_positions),
        }


def replay_prefix(
    entries: Sequence[PrefixEntry],
    boundary: python_trust.PrimitiveBoundary,
    hash_algorithm: bytes = b"sha384",
    pins: Optional[PrefixPins] = None,
) -> PrefixOutcome:
    """Replay an envelope/v2 prefix and compare every committed hash.

    The function treats a missing payload preimage as incompleteness and never
    as an empty payload.  It does not trust the payload type named by a vector;
    the type is decoded independently from exact bytes.
    """

    width = HASH_WIDTHS.get(hash_algorithm)
    if width is None:
        raise ValueError("hash_algorithm must be sha384 or sha512")
    seen: set[bytes] = set()
    outcomes: List[PrefixEntryOutcome] = []
    merge_positions: List[int] = []
    previous_envelope_hash = bytes(width)
    head = bytes(width)

    for position, item in enumerate(entries):
        family = "prefix"
        record = _decode_exact(item.envelope, family, position)
        if record.record_type != "envelope/v2":
            raise ReplayError(family, "UnknownRecord", position, f"prefix entry is {record.record_type}", 0)
        spans = scan_field_spans("envelope/v2", item.envelope)

        def fail(kind: str, field_name: str, detail: str) -> ReplayError:
            return ReplayError(family, kind, position, detail, spans.get(field_name, FieldSpan(0, 0, 0, 0)).decisive)

        index = _uint(record, "index")
        if index != position:
            raise fail("InvalidValue", "index", f"envelope index {index} is not prefix position {position}")

        prev_hash = _bytes(record, "prevEntryHash")
        if len(prev_hash) != width:
            raise fail("Malformed", "prevEntryHash", f"previous-entry hash width {len(prev_hash)} is not {width}")
        if prev_hash != previous_envelope_hash:
            raise fail("ScopeMismatch", "prevEntryHash", "previous envelope hash does not match the accepted prefix")

        entry_id = _bytes(record, "entryID")
        actual_entry_id = _digest(boundary, hash_algorithm, item.payload)
        if entry_id != actual_entry_id:
            raise fail("ScopeMismatch", "entryID", "entry ID is not H(payload)")
        if entry_id in seen:
            raise fail("InvalidValue", "entryID", "duplicate Entry_ID in one prefix")
        seen.add(entry_id)

        signature_hash = _bytes(record, "signatureHash")
        if not signature_hash:
            if not item.generated_policy_output:
                raise fail("InvalidValue", "signatureHash", "empty signature hash is reserved for generated policy output")
            if item.signature:
                raise fail("ScopeMismatch", "signatureHash", "generated policy output carries detached signature bytes")
        else:
            if len(signature_hash) != width:
                raise fail("Malformed", "signatureHash", f"signature hash width {len(signature_hash)} is not {width}")
            actual_signature_hash = _digest(boundary, hash_algorithm, item.signature)
            if signature_hash != actual_signature_hash:
                raise fail("ScopeMismatch", "signatureHash", "signature hash is not H(signature bytes)")

        identity_position = _uint(record, "identityPosition")
        identity_size = _uint(record, "identitySize")

        if pins is not None:
            if _bytes(record, "domain") != pins.domain:
                raise fail("ScopeMismatch", "domain", "envelope domain differs from the independent pin")
            if _bytes(record, "journal") != pins.journal:
                raise fail("ScopeMismatch", "journal", "envelope journal differs from the independent pin")
            if _bytes(record, "repo") != pins.repo:
                raise fail("ScopeMismatch", "repo", "envelope repository differs from the independent pin")
            pin_series = (
                ("seq", pins.seqs, _uint(record, "seq")),
                ("identityPosition", pins.identity_positions, identity_position),
                ("identitySize", pins.identity_sizes, identity_size),
            )
            for field_name, series, actual in pin_series:
                if series is None:
                    continue
                if position >= len(series):
                    raise ReplayError(family, "Incomplete", position, f"independent {field_name} pin series ends before the prefix")
                if actual != series[position]:
                    raise fail("ScopeMismatch", field_name, f"envelope {field_name} differs from the independent projection pin")
            if pins.identity_roots is not None:
                if position >= len(pins.identity_roots):
                    raise ReplayError(family, "Incomplete", position, "independent identity root pin series ends before the prefix")
                if _bytes(record, "identityRoot") != pins.identity_roots[position]:
                    raise fail("ScopeMismatch", "identityRoot", "envelope identity root differs from the independent projection pin")

        if _bytes(record, "m1Reserved"):
            raise fail("InvalidValue", "m1Reserved", "legacy merge slot must be empty")

        if identity_position > identity_size:
            raise fail("MonotonicityViolation", "identityPosition", "identity position is after the projected identity size")
        if len(_bytes(record, "identityRoot")) != width:
            raise fail("Malformed", "identityRoot", "identity root width differs from the native hash width")

        payload_record = _decode_exact(item.payload, family, position)
        merge_bytes = _bytes(record, "mergeRecord")
        has_merge = bool(merge_bytes)
        if has_merge:
            merge_record = _decode_exact(merge_bytes, "merge", position)
            if merge_record.record_type != "merge-record/v1":
                raise fail("InvalidValue", "mergeRecord", "inline merge carrier is not merge-record/v1")
            merge_positions.append(position)

        outcomes.append(
            PrefixEntryOutcome(
                position=position,
                entry_id=entry_id,
                payload_type=payload_record.record_type,
                identity_position=identity_position,
                identity_size=identity_size,
                has_merge_record=has_merge,
            )
        )
        head = _digest(boundary, hash_algorithm, item.envelope)
        previous_envelope_hash = head

    return PrefixOutcome(tuple(outcomes), head, tuple(merge_positions))


@dataclass(frozen=True)
class IdentityPins:
    """Independent authority-log pins for identity replay."""

    domain: bytes
    identity_log: bytes
    epoch: Optional[int] = None


@dataclass(frozen=True)
class SignedRecordInput:
    payload: bytes
    signature: bytes
    at_ms: int = 0


@dataclass(frozen=True)
class LineageOutcome:
    lineage: bytes
    account: bytes
    key: bytes
    generation: int
    status: str
    principal_kind: int
    purposes: int
    not_after_ms: int

    def plain(self) -> Mapping[str, Any]:
        return {
            "lineage": self.lineage.hex(),
            "account": self.account.hex(),
            "key": self.key.hex(),
            "generation": self.generation,
            "status": self.status,
            "principalKind": self.principal_kind,
            "purposes": self.purposes,
            "notAfterMs": self.not_after_ms,
        }


@dataclass(frozen=True)
class ApprovalOutcome:
    position: int
    account: bytes
    approver: bytes
    proposal: Tuple[bytes, bytes]
    generation: int
    role: int
    decision: int
    counts_as_vote: bool

    def plain(self) -> Mapping[str, Any]:
        return {
            "position": self.position,
            "account": self.account.hex(),
            "approver": self.approver.hex(),
            "proposal": {"algorithm": self.proposal[0].decode("ascii"), "digest": self.proposal[1].hex()},
            "generation": self.generation,
            "role": self.role,
            "decision": self.decision,
            "countsAsVote": self.counts_as_vote,
        }


@dataclass
class _Lineage:
    account: bytes
    key: bytes
    generation: int
    status: str
    principal_kind: int
    purposes: int
    not_after_ms: int
    components: Tuple[bytes, ...]

    def outcome(self, lineage: bytes) -> LineageOutcome:
        return LineageOutcome(
            lineage, self.account, self.key, self.generation, self.status,
            self.principal_kind, self.purposes, self.not_after_ms,
        )


@dataclass(frozen=True)
class IdentityReplayOutcome:
    lineages: Tuple[LineageOutcome, ...]
    approvals: Tuple[ApprovalOutcome, ...]
    verified_payloads: int

    def plain(self) -> Mapping[str, Any]:
        return {
            "lineages": [x.plain() for x in self.lineages],
            "approvals": [x.plain() for x in self.approvals],
            "verifiedPayloads": self.verified_payloads,
        }


class IdentityReplayer:
    """Order-sensitive identity/role reducer used by the conformance vectors."""

    def __init__(
        self,
        boundary: python_trust.PrimitiveBoundary,
        typed_keys: Sequence[bytes],
        role_pins: Optional[Mapping[bytes, int]] = None,
        pins: Optional[IdentityPins] = None,
        hash_algorithm: bytes = b"sha384",
        verify_signatures: bool = True,
    ):
        if hash_algorithm not in HASH_WIDTHS:
            raise ValueError("hash_algorithm must be sha384 or sha512")
        self.boundary = boundary
        self.hash_algorithm = hash_algorithm
        self.verify_signatures = verify_signatures
        self.verifier = python_trust.TrustVerifier(boundary)
        self.role_pins = dict(role_pins or {})
        self.pins = pins
        self.keys_by_components: Dict[Tuple[bytes, ...], bytes] = {}
        self.key_ids: Dict[bytes, bytes] = {}
        self.component_owner: Dict[bytes, bytes] = {}
        for typed in typed_keys:
            parsed = python_trust.parse_typed_public_key(typed)
            components = python_trust.component_key_ids(boundary, parsed)
            key_id = python_trust.key_id_for_typed_key(boundary, typed)
            self.keys_by_components[components] = typed
            self.key_ids[key_id] = typed
            for component in components:
                self.component_owner[component] = key_id
        self.lineages: Dict[bytes, _Lineage] = {}
        self.by_key: Dict[bytes, bytes] = {}
        self.used_keys: set[bytes] = set()
        self.used_components: set[bytes] = set()
        self.pending: Dict[bytes, Tuple[int, bytes, bytes]] = {}
        self.proposal_lines: Dict[bytes, bytes] = {}
        self.approvals: List[ApprovalOutcome] = []
        self.verified_payloads = 0

    def _typed_for_header(self, record: python_reader.DecodedRecord, position: int) -> bytes:
        try:
            _profile, _algorithm, components = python_trust.signed_header_parts(record)
        except ValueError as exc:
            raise ReplayError("identity", "Malformed", position, str(exc), 0) from exc
        typed = self.keys_by_components.get(tuple(components))
        if typed is None:
            raise ReplayError("identity", "Incomplete", position, "typed public key preimage for signed header is missing")
        return typed

    def _verify(self, item: SignedRecordInput, expected_type: str, position: int) -> python_reader.DecodedRecord:
        record = _decode_exact(item.payload, "identity", position)
        if record.record_type != expected_type:
            raise ReplayError("identity", "UnknownRecord", position, f"expected {expected_type}, decoded {record.record_type}", 0)
        if self.pins is not None:
            if _bytes(record, "domain") != self.pins.domain:
                raise ReplayError("identity", "ScopeMismatch", position, "identity record domain differs from the independent pin", field_offset(expected_type, item.payload, "domain"))
            if _bytes(record, "identityLog") != self.pins.identity_log:
                raise ReplayError("identity", "ScopeMismatch", position, "identity record log differs from the independent pin", field_offset(expected_type, item.payload, "identityLog"))
            if self.pins.epoch is not None and _uint(record, "epoch") != self.pins.epoch:
                raise ReplayError("identity", "InvalidValue", position, "identity record epoch is stale or future for the pin", field_offset(expected_type, item.payload, "epoch"))
        if not self.verify_signatures:
            return record
        typed = self._typed_for_header(record, position)
        try:
            _profile, algorithm, _components = python_trust.signed_header_parts(record)
        except ValueError as exc:
            raise ReplayError("identity", "Malformed", position, str(exc), 0) from exc
        report = self.verifier.verify_signed_payload(item.payload, algorithm, item.signature, typed, expected_type)
        if report.status == python_trust.STATUS_INVALID:
            offset = report.checks[-1].offset if report.checks else 0
            raise ReplayError("identity", "SignatureInvalid", position, report.detail, offset)
        if report.status == python_trust.STATUS_UNVERIFIED:
            raise ReplayError("identity", "Incomplete", position, report.detail)
        self.verified_payloads += 1
        return record

    def _fail(self, kind: str, position: int, record_type: str, payload: bytes, field_name: str, detail: str) -> ReplayError:
        return ReplayError("identity", kind, position, detail, field_offset(record_type, payload, field_name))

    def _active_signer(self, tx: python_reader.DecodedRecord, position: int, at_ms: int) -> Tuple[bytes, _Lineage]:
        try:
            _profile, _algorithm, components = python_trust.signed_header_parts(tx)
        except ValueError as exc:
            raise ReplayError("identity", "Malformed", position, str(exc), 0) from exc
        owners = {self.component_owner.get(component) for component in components}
        owners.discard(None)
        if len(owners) != 1:
            raise ReplayError("identity", "ScopeMismatch", position, "signed header does not resolve to one enrolled lineage key", field_offset("identity/v2", python_reader.encode_record(tx), "SH"))
        key = next(iter(owners))
        assert key is not None
        lineage_id = self.by_key.get(key)
        lineage = self.lineages.get(lineage_id or b"")
        if lineage is None:
            raise ReplayError("identity", "ScopeMismatch", position, "signer key is not enrolled", 0)
        account = _bytes(tx, "account")
        if lineage.account != account:
            raise ReplayError("identity", "ScopeMismatch", position, "signer account differs from record account", field_offset("identity/v2", python_reader.encode_record(tx), "account"))
        if lineage.status != STATUS_ACTIVE or at_ms >= lineage.not_after_ms:
            raise ReplayError("identity", "InvalidValue", position, "signer is not active at the request prefix", field_offset("identity/v2", python_reader.encode_record(tx), "SH"))
        return lineage_id or b"", lineage

    def _new_key(
        self,
        tx: python_reader.DecodedRecord,
        position: int,
        allow_existing_key: Optional[bytes] = None,
    ) -> Tuple[bytes, Tuple[bytes, ...]]:
        payload = python_reader.encode_record(tx)
        typed = _bytes(tx, "newTypedPK")
        principal = _uint(tx, "principalKind")
        purposes = _uint(tx, "purposes")
        not_after = _uint(tx, "notAfterMs")
        if not typed:
            if principal != 0:
                raise self._raise("InvalidValue", position, "identity/v2", payload, "principalKind", "principal kind is nonzero when no new key is carried")
            if purposes != 0:
                raise self._raise("InvalidValue", position, "identity/v2", payload, "purposes", "purpose bits are nonzero when no new key is carried")
            if not_after != 0:
                raise self._raise("InvalidValue", position, "identity/v2", payload, "notAfterMs", "lifetime is nonzero when no new key is carried")
            raise self._raise("InvalidValue", position, "identity/v2", payload, "newTypedPK", "transition requires a new typed public key")
        if principal not in (1, 2, 3):
            raise self._raise("InvalidValue", position, "identity/v2", payload, "principalKind", "principal kind is outside 1..3")
        if purposes == 0 or purposes & ~0x7F:
            raise self._raise("InvalidValue", position, "identity/v2", payload, "purposes", "purpose bits are empty or outside the closed bitset")
        if not_after == 0:
            raise self._raise("InvalidValue", position, "identity/v2", payload, "notAfterMs", "new-key lifetime must be nonzero")
        try:
            parsed = python_trust.parse_typed_public_key(typed)
            key = python_trust.key_id_for_typed_key(self.boundary, typed)
            components = python_trust.component_key_ids(self.boundary, parsed)
        except (ValueError, python_trust.BoundaryError) as exc:
            raise self._raise("InvalidValue", position, "identity/v2", payload, "newTypedPK", str(exc)) from exc
        reused_key = key in self.used_keys and key != allow_existing_key
        allowed_components = set(components) if key == allow_existing_key else set()
        reused_component = any(
            component in self.used_components and component not in allowed_components
            for component in components
        )
        if reused_key or reused_component:
            raise self._raise("InvalidValue", position, "identity/v2", payload, "newTypedPK", "new key or one of its components was already used")
        return key, components

    def _raise(self, kind: str, position: int, record_type: str, payload: bytes, field_name: str, detail: str) -> ReplayError:
        return ReplayError("identity", kind, position, detail, field_offset(record_type, payload, field_name))

    def _require_approval(self, tx: python_reader.DecodedRecord, position: int) -> None:
        payload = python_reader.encode_record(tx)
        lineage_id = _bytes(tx, "lineage")
        pending = self.pending.get(lineage_id)
        if pending is None:
            raise self._raise("InvalidValue", position, "identity/v2", payload, "requestID", "no pending guarded transition for lineage")
        kind, proposal_digest, _proposer = pending
        if kind != _uint(tx, "kind") or _bytes(tx, "requestID") != proposal_digest:
            raise self._raise("ScopeMismatch", position, "identity/v2", payload, "requestID", "target request does not match the pending proposal")
        generation = _uint(tx, "generation")
        approved = any(
            approval.account == _bytes(tx, "account")
            and approval.proposal[1] == proposal_digest
            and approval.generation == generation
            and approval.decision == DECISION_APPROVE
            and approval.counts_as_vote
            and approval.position < position
            for approval in self.approvals
        )
        if not approved:
            raise ReplayError("identity", "Incomplete", position, "no prior counted approval for this exact request")

    def _install_new(
        self,
        lineage_id: bytes,
        tx: python_reader.DecodedRecord,
        status: str,
        generation: int,
        position: int,
        allow_existing_key: Optional[bytes] = None,
    ) -> None:
        key, components = self._new_key(tx, position, allow_existing_key)
        target = _bytes(tx, "targetKeyID")
        if target != key:
            raise self._raise("ScopeMismatch", position, "identity/v2", python_reader.encode_record(tx), "targetKeyID", "target Key_ID is not the new typed key")
        self.lineages[lineage_id] = _Lineage(
            account=_bytes(tx, "account"),
            key=key,
            generation=generation,
            status=status,
            principal_kind=_uint(tx, "principalKind"),
            purposes=_uint(tx, "purposes"),
            not_after_ms=_uint(tx, "notAfterMs"),
            components=components,
        )
        self.by_key[key] = lineage_id
        self.used_keys.add(key)
        self.used_components.update(components)

    def apply_identity(self, item: SignedRecordInput, position: int) -> None:
        tx = self._verify(item, "identity/v2", position)
        kind = _uint(tx, "kind")
        phase = _uint(tx, "phase")
        lineage_id = _bytes(tx, "lineage")
        generation = _uint(tx, "generation")
        payload_id = _digest(self.boundary, self.hash_algorithm, item.payload)
        encoded = python_reader.encode_record(tx)

        if (kind, phase) == (1, 2):
            if generation != 0 or lineage_id in self.lineages:
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "generation", "first enrollment must start at generation zero with a fresh lineage")
            account = _bytes(tx, "account")
            if any(lineage.account == account for lineage in self.lineages.values()):
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "account", "first-device enrollment names an account that already has keys")
            key, components = self._new_key(tx, position)
            try:
                _profile, _algorithm, header_components = python_trust.signed_header_parts(tx)
            except ValueError as exc:
                raise ReplayError("identity", "Malformed", position, str(exc), 0) from exc
            if tuple(header_components) != tuple(components) or _bytes(tx, "targetKeyID") != key:
                raise self._raise("ScopeMismatch", position, "identity/v2", encoded, "SH", "first-device enrollment is not self-signed by its subject key")
            self._install_new(lineage_id, tx, STATUS_ACTIVE, 1, position)
            return

        if (kind, phase) == (2, 1):
            self._active_signer(tx, position, item.at_ms)
            if generation != 0 or lineage_id in self.lineages:
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "generation", "device addition proposal must be generation zero with a fresh lineage")
            self._install_new(lineage_id, tx, STATUS_PENDING, 0, position)
            self.pending[lineage_id] = (kind, payload_id, lineage_id)
            self.proposal_lines[payload_id] = lineage_id
            return

        if (kind, phase) == (2, 2):
            self._active_signer(tx, position, item.at_ms)
            prior = self.lineages.get(lineage_id)
            if prior is None or prior.status != STATUS_PENDING:
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "lineage", "device addition target is not pending")
            self._require_approval(tx, position)
            self.pending.pop(lineage_id, None)
            self._install_new(lineage_id, tx, STATUS_ACTIVE, 1, position, allow_existing_key=prior.key)
            return

        if (kind, phase) == (3, 2):
            signer_lineage, prior = self._active_signer(tx, position, item.at_ms)
            if signer_lineage != lineage_id:
                raise self._raise("ScopeMismatch", position, "identity/v2", encoded, "lineage", "rotation signer must be the rotated lineage")
            if prior.status != STATUS_ACTIVE or prior.purposes != _uint(tx, "purposes"):
                raise self._raise("ScopeMismatch", position, "identity/v2", encoded, "purposes", "rotation changes purposes or names a non-active lineage")
            if generation != prior.generation:
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "generation", "rotation generation is stale")
            key, components = self._new_key(tx, position)
            if _bytes(tx, "targetKeyID") != prior.key:
                raise self._raise("ScopeMismatch", position, "identity/v2", encoded, "targetKeyID", "rotation target must be the current key")
            self.by_key.pop(prior.key, None)
            self.lineages[lineage_id] = _Lineage(
                prior.account, key, prior.generation + 1, STATUS_ACTIVE,
                _uint(tx, "principalKind"), _uint(tx, "purposes"), _uint(tx, "notAfterMs"), components,
            )
            self.by_key[key] = lineage_id
            self.used_keys.add(key)
            self.used_components.update(components)
            return

        if (kind, phase) == (4, 2):
            self._active_signer(tx, position, item.at_ms)
            self._set_status(tx, STATUS_SUSPENDED, position, remember=True, payload_id=payload_id)
            return

        if (kind, phase) == (7, 2):
            self._active_signer(tx, position, item.at_ms)
            self._set_status(tx, STATUS_EXPIRED, position)
            return

        if kind in (5, 6) and phase in (1, 2, 3):
            self._active_signer(tx, position, item.at_ms)
            if lineage_id not in self.lineages:
                raise self._raise("InvalidValue", position, "identity/v2", encoded, "lineage", "target lineage does not exist")
            if phase == 1:
                if generation != self.lineages[lineage_id].generation:
                    raise self._raise("InvalidValue", position, "identity/v2", encoded, "generation", "guarded transition generation is stale")
                self.pending[lineage_id] = (kind, payload_id, lineage_id)
                self.proposal_lines[payload_id] = lineage_id
                if kind == 6 and self.lineages[lineage_id].status == STATUS_ACTIVE:
                    self.lineages[lineage_id].status = STATUS_SUSPENDED
                return
            if phase == 3:
                self.pending.pop(lineage_id, None)
                return
            self._require_approval(tx, position)
            self.pending.pop(lineage_id, None)
            self._set_status(tx, STATUS_ACTIVE if kind == 5 else STATUS_REVOKED, position)
            return

        if kind == 8:
            raise ReplayError("identity", "Incomplete", position, "kind-8 recovery requires external recovery authorization evidence")

        raise self._raise("InvalidValue", position, "identity/v2", encoded, "phase", "identity kind/phase pair is not an atomic or guarded transition")

    def _set_status(self, tx: python_reader.DecodedRecord, status: str, position: int, remember: bool = False, payload_id: bytes = b"") -> None:
        encoded = python_reader.encode_record(tx)
        lineage_id = _bytes(tx, "lineage")
        lineage = self.lineages.get(lineage_id)
        if lineage is None:
            raise self._raise("InvalidValue", position, "identity/v2", encoded, "lineage", "target lineage does not exist")
        if _bytes(tx, "targetKeyID") != lineage.key:
            raise self._raise("ScopeMismatch", position, "identity/v2", encoded, "targetKeyID", "target Key_ID is not the lineage key at this prefix")
        if _uint(tx, "generation") != lineage.generation:
            raise self._raise("InvalidValue", position, "identity/v2", encoded, "generation", "generation is stale")
        lineage.status = status
        lineage.generation += 1

    def apply_approval(self, item: SignedRecordInput, position: int) -> None:
        approval = self._verify(item, "approval/v2", position)
        encoded = python_reader.encode_record(approval)
        approver = _bytes(approval, "approver")
        try:
            _profile, _algorithm, header_components = python_trust.signed_header_parts(approval)
        except ValueError as exc:
            raise ReplayError("identity", "Malformed", position, str(exc), 0) from exc
        header_owners = {self.component_owner.get(component) for component in header_components}
        header_owners.discard(None)
        if len(header_owners) != 1 or next(iter(header_owners)) != approver:
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "approver", "signed header does not bind the named approver key")
        lineage_id = self.by_key.get(approver)
        lineage = self.lineages.get(lineage_id or b"")
        if lineage is None:
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "approver", "approver is not enrolled")
        if lineage.account != _bytes(approval, "account"):
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "account", "approval account differs from approver account")
        if lineage.status != STATUS_ACTIVE or item.at_ms >= lineage.not_after_ms:
            raise self._raise("InvalidValue", position, "approval/v2", encoded, "approver", "approver is not active at the request prefix")
        proposal = _object_id_field(approval, "proposal")
        proposal_lineage = self.proposal_lines.get(proposal[1])
        if proposal_lineage is None:
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "proposal", "approval names no prior pending proposal")
        target_lineage = self.lineages[proposal_lineage]
        if target_lineage.account != _bytes(approval, "account"):
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "account", "approval is replayed across accounts")
        if _uint(approval, "generation") != target_lineage.generation:
            raise self._raise("InvalidValue", position, "approval/v2", encoded, "generation", "approval generation is stale for the target request prefix")
        expected_role = self.role_pins.get(approver, ROLE_ACCOUNT_DEVICE)
        role = _uint(approval, "role")
        if role != expected_role:
            raise self._raise("ScopeMismatch", position, "approval/v2", encoded, "role", "approver is enrolled under another role")
        decision = _uint(approval, "decision")
        if decision in (DECISION_APPROVE, DECISION_CANCEL) and role == ROLE_NOTICE:
            raise self._raise("InvalidValue", position, "approval/v2", encoded, "decision", "a Notice credential never votes")
        if decision in (DECISION_DELIVERED, DECISION_OWNER_RELEASE) and role != ROLE_NOTICE:
            raise self._raise("InvalidValue", position, "approval/v2", encoded, "decision", "only a Notice credential reports delivery or owner release")
        self.approvals.append(
            ApprovalOutcome(
                position=position,
                account=_bytes(approval, "account"),
                approver=approver,
                proposal=proposal,
                generation=_uint(approval, "generation"),
                role=role,
                decision=decision,
                counts_as_vote=decision in (DECISION_APPROVE, DECISION_CANCEL) and role != ROLE_NOTICE,
            )
        )

    def replay(self, items: Sequence[SignedRecordInput]) -> IdentityReplayOutcome:
        for position, item in enumerate(items):
            try:
                record_type = python_reader.detect_record_type(item.payload)
            except python_reader.DecodeError as exc:
                raise ReplayError("identity", exc.kind, position, str(exc), exc.offset) from exc
            if record_type == "identity/v2":
                self.apply_identity(item, position)
            elif record_type == "approval/v2":
                self.apply_approval(item, position)
            else:
                raise ReplayError("identity", "UnknownRecord", position, f"identity log does not carry {record_type}", 0)
        lineages = tuple(self.lineages[lineage].outcome(lineage) for lineage in sorted(self.lineages))
        return IdentityReplayOutcome(lineages, tuple(self.approvals), self.verified_payloads)


@dataclass(frozen=True)
class MergeFacts:
    """Independent oracle facts for one Tier-2 merge outcome."""

    repo: bytes
    actual_head: bytes
    source: bytes
    recomputed_bases: Tuple[bytes, ...]
    policy_id: bytes
    resolution_ids: Tuple[Tuple[bytes, bytes], ...]
    result_tree_id: Tuple[bytes, bytes]
    engine_id: bytes = MERGE_ENGINE_ID
    engine_version: int = MERGE_ENGINE_VERSION


@dataclass(frozen=True)
class MergeOutcome:
    bases: Tuple[bytes, ...]
    resolution_ids: Tuple[Tuple[bytes, bytes], ...]
    result_tree_id: Tuple[bytes, bytes]

    def plain(self) -> Mapping[str, Any]:
        return {
            "bases": [x.hex() for x in self.bases],
            "resolutionIDs": [
                {"algorithm": alg.decode("ascii"), "digest": digest.hex()}
                for alg, digest in self.resolution_ids
            ],
            "resultTreeID": {
                "algorithm": self.result_tree_id[0].decode("ascii"),
                "digest": self.result_tree_id[1].hex(),
            },
        }


def _merge_error(kind: str, position_label: str, index: int, detail: str, offset: Optional[int] = None) -> ReplayError:
    return ReplayError("merge", kind, index, f"{position_label}: {detail}", offset)


def replay_merge(record_bytes: bytes, facts: MergeFacts) -> MergeOutcome:
    """Compare a merge-record/v1 outcome with independent replay facts."""

    record = _decode_exact(record_bytes, "merge", 0)
    if record.record_type != "merge-record/v1":
        raise ReplayError("merge", "UnknownRecord", 0, f"expected merge-record/v1, decoded {record.record_type}", 0)
    spans = scan_field_spans("merge-record/v1", record_bytes)

    def span(name: str) -> int:
        return spans.get(name, FieldSpan(0, 0, 0, 0)).decisive

    if _bytes(record, "engineID") != facts.engine_id:
        raise _merge_error("EngineMismatch", "Record", 0, "record names another merge engine", span("engineID"))
    if _uint(record, "engineVersion") != facts.engine_version:
        raise _merge_error("EngineMismatch", "Record", 0, "record names another merge engine version", span("engineVersion"))
    if _bytes(record, "repo") != facts.repo:
        raise _merge_error("MalformedRecord", "Record", 0, "repository pin differs", span("repo"))
    if _bytes(record, "policyID") != facts.policy_id:
        raise _merge_error("PolicyMismatch", "Policy", 0, "record policy binding differs from the signed policy", span("policyID"))
    if _bytes(record, "actualHead") != facts.actual_head:
        raise _merge_error("MalformedRecord", "ActualHead", 0, "record actual main differs from the trusted pre-state", span("actualHead"))
    if _bytes(record, "source") != facts.source:
        raise _merge_error("MalformedRecord", "Source", 0, "record source differs from the trusted source", span("source"))

    bases = tuple(_list_bytes(record, "bases"))
    expected_bases = tuple(facts.recomputed_bases)
    if bases != expected_bases:
        index = next((i for i, pair in enumerate(zip(bases, expected_bases)) if pair[0] != pair[1]), min(len(bases), len(expected_bases)))
        raise _merge_error("BaseMismatch", "Base", index, "record base list differs from independent DAG recomputation", span("bases"))
    if tuple(sorted(set(bases))) != bases:
        index = next((i for i in range(1, len(bases)) if bases[i - 1] >= bases[i]), 0)
        raise _merge_error("BaseMismatch", "Base", index, "base list is not strictly sorted and unique", span("bases"))

    resolutions = tuple(_list_object_ids(record, "resolutions"))
    if resolutions != tuple(facts.resolution_ids):
        index = next((i for i, pair in enumerate(zip(resolutions, facts.resolution_ids)) if pair[0] != pair[1]), min(len(resolutions), len(facts.resolution_ids)))
        raise _merge_error("ResolutionEvidenceMismatch", "Resolution", index, "resolution IDs differ from exact authorized evidence", span("resolutions"))
    result_tree = _object_id_field(record, "resultTree")
    if result_tree != facts.result_tree_id:
        raise _merge_error("ResultTreeMismatch", "ResultTree", 0, "independently recomputed result-tree ID differs from the record", span("resultTree"))
    return MergeOutcome(bases, resolutions, result_tree)


@dataclass(frozen=True)
class RedactionStateOutcome:
    original: Tuple[bytes, bytes]
    original_seq: int
    generation: int
    phase: int
    status_digest: bytes
    copy_outcomes: Tuple[int, ...]

    def plain(self) -> Mapping[str, Any]:
        return {
            "original": {"algorithm": self.original[0].decode("ascii"), "digest": self.original[1].hex()},
            "originalSeq": self.original_seq,
            "generation": self.generation,
            "phase": self.phase,
            "statusDigest": self.status_digest.hex(),
            "copyOutcomes": list(self.copy_outcomes),
        }


@dataclass(frozen=True)
class RedactedOutcome:
    original: Tuple[bytes, bytes]
    generation: int
    status: int
    reason: int
    region: bytes

    def plain(self) -> Mapping[str, Any]:
        return {
            "original": {"algorithm": self.original[0].decode("ascii"), "digest": self.original[1].hex()},
            "generation": self.generation,
            "status": self.status,
            "reason": self.reason,
            "region": self.region.decode("ascii"),
        }


@dataclass(frozen=True)
class RedactionReplayOutcome:
    states: Tuple[RedactionStateOutcome, ...]
    markers: Tuple[RedactedOutcome, ...]

    def plain(self) -> Mapping[str, Any]:
        return {
            "states": [state.plain() for state in self.states],
            "markers": [marker.plain() for marker in self.markers],
        }


class _CopyRowFacts(NamedTuple):
    copy_id: bytes
    ack_key: bytes
    outcome: int
    ack: bytes


class _RedactionLifecycle:
    def __init__(
        self,
        original: Tuple[bytes, bytes],
        original_seq: int,
        generation: int,
        phase: int,
        region: bytes,
        authorization_digest: bytes,
        last_status_digest: bytes,
        rows: Sequence[_CopyRowFacts],
    ):
        self.original = original
        self.original_seq = original_seq
        self.generation = generation
        self.phase = phase
        self.region = region
        self.authorization_digest = authorization_digest
        self.last_status_digest = last_status_digest
        self.copy_inventory = tuple((row.copy_id, row.ack_key) for row in rows)
        self.copy_outcomes = {row.copy_id: row.outcome for row in rows}

    def outcome(self) -> RedactionStateOutcome:
        return RedactionStateOutcome(
            self.original,
            self.original_seq,
            self.generation,
            self.phase,
            self.last_status_digest,
            tuple(self.copy_outcomes[copy_id] for copy_id, _ack_key in self.copy_inventory),
        )


class RedactionReplayer:
    """Lifecycle reducer for redaction/v1 plus outcome binding for redacted/v1.

    The reducer follows the ordered purge-state rules: status records in one
    generation reuse that generation, ``authDigestRef`` binds the phase-1
    authorization payload, and ``prevStatusDigest`` chains the immediately
    preceding accepted status payload.  A phase-1 replacement is possible only
    after phase 7 and increments the generation; other terminal phases are
    immutable.  Missing status evidence is incompleteness, never success.
    """

    def __init__(
        self,
        boundary: python_trust.PrimitiveBoundary,
        hash_algorithm: bytes = b"sha384",
        original_headers: Optional[Mapping[bytes, Tuple[bytes, bytes]]] = None,
    ):
        if hash_algorithm not in HASH_WIDTHS:
            raise ValueError("hash_algorithm must be sha384 or sha512")
        self.boundary = boundary
        self.hash_algorithm = hash_algorithm
        self.original_headers = dict(original_headers or {})
        self.lifecycle: Dict[Tuple[bytes, bytes, int], _RedactionLifecycle] = {}
        self.authorization_payloads: Dict[Tuple[bytes, bytes, int], bytes] = {}
        self.markers: List[RedactedOutcome] = []

    @property
    def states(self) -> Dict[Tuple[bytes, bytes], RedactionStateOutcome]:
        """Latest public state by object ID, for exact vector inspection."""
        return {
            (key[0], key[1]): lifecycle.outcome()
            for key, lifecycle in self.lifecycle.items()
        }

    def _copy_rows(self, record: python_reader.DecodedRecord) -> Tuple[_CopyRowFacts, ...]:
        value = record.fields["copyRows"]
        if not isinstance(value, python_reader.ListValue):
            raise TypeError("copyRows is not a list")
        rows: List[_CopyRowFacts] = []
        for item in value.items:
            if not isinstance(item, python_reader.SequenceValue) or len(item.items) != 4:
                raise TypeError("copy row is not the approved four-field sequence")
            copy_id, ack_key, outcome, ack = item.items
            if not isinstance(copy_id, python_reader.BytesValue) or not isinstance(ack_key, python_reader.BytesValue):
                raise TypeError("copy row identifiers are malformed")
            if not isinstance(outcome, python_reader.UIntValue) or not isinstance(ack, python_reader.BytesValue):
                raise TypeError("copy row outcome/ack is malformed")
            rows.append(_CopyRowFacts(copy_id.data, ack_key.data, outcome.value, ack.data))
        return tuple(rows)

    def _fail(self, kind: str, position: int, record_type: str, payload: bytes, field_name: str, detail: str) -> ReplayError:
        return ReplayError("redaction", kind, position, detail, field_offset(record_type, payload, field_name))

    def _validate_inventory(
        self,
        lifecycle: _RedactionLifecycle,
        rows: Sequence[_CopyRowFacts],
        payload: bytes,
        position: int,
    ) -> None:
        inventory = tuple((row.copy_id, row.ack_key) for row in rows)
        if inventory != lifecycle.copy_inventory:
            raise self._fail(
                "ScopeMismatch",
                position,
                "redaction/v1",
                payload,
                "copyRows",
                "copy inventory differs from the authorized generation inventory",
            )

    def _validate_phase_rows(
        self,
        lifecycle: _RedactionLifecycle,
        record: python_reader.DecodedRecord,
        rows: Sequence[_CopyRowFacts],
        payload: bytes,
        position: int,
    ) -> None:
        phase = _uint(record, "phase")
        if phase == 1 and any(row.outcome != 0 or row.ack for row in rows):
            raise self._fail(
                "InvalidValue",
                position,
                "redaction/v1",
                payload,
                "copyRows",
                "initial authorization rows must all be registered with empty acknowledgements",
            )
        if phase == 3:
            any_failure = any(row.outcome in (4, 5) for row in rows)
            any_removed = any(row.outcome == 2 for row in rows)
            any_not_removed = any(row.outcome != 2 for row in rows)
            if not (any_failure or (any_removed and any_not_removed)):
                raise self._fail(
                    "InvalidValue",
                    position,
                    "redaction/v1",
                    payload,
                    "copyRows",
                    "partial status rows do not show partial removal or failure",
                )
        if phase == 5 and any(row.outcome != 2 for row in rows):
            raise self._fail(
                "InvalidValue",
                position,
                "redaction/v1",
                payload,
                "copyRows",
                "complete status requires every copy outcome to be removed",
            )
        if phase == 7 and _uint(record, "reason") != 4:
            raise self._fail(
                "InvalidValue",
                position,
                "redaction/v1",
                payload,
                "reason",
                "superseded status must carry the superseded reason",
            )
        for row in rows:
            if lifecycle.copy_outcomes.get(row.copy_id) == 2 and row.outcome != 2:
                raise self._fail(
                    "InvalidValue",
                    position,
                    "redaction/v1",
                    payload,
                    "copyRows",
                    "a removed copy outcome regressed",
                )

    def apply_redaction(self, payload: bytes, position: int) -> RedactionStateOutcome:
        record = _decode_exact(payload, "redaction", position)
        if record.record_type != "redaction/v1":
            raise ReplayError("redaction", "UnknownRecord", position, f"expected redaction/v1, decoded {record.record_type}", 0)
        original = _object_id_field(record, "original")
        original_seq = _uint(record, "originalSeq")
        key = (original[0], original[1], original_seq)
        generation = _uint(record, "generation")
        phase = _uint(record, "phase")
        digest = _digest(self.boundary, self.hash_algorithm, payload)
        rows = self._copy_rows(record)
        lifecycle = self.lifecycle.get(key)
        phase_offset = field_offset("redaction/v1", payload, "phase")

        if lifecycle is None:
            if phase != 1:
                raise ReplayError("redaction", "InvalidValue", position, f"phase transition Live -> {phase} is outside the allowed graph", phase_offset)
            if generation != 1:
                raise self._fail("MonotonicityViolation", position, "redaction/v1", payload, "generation", "first authorization generation is not one")
            if _bytes(record, "prevStatusDigest") or _bytes(record, "authDigestRef"):
                raise self._fail("InvalidValue", position, "redaction/v1", payload, "prevStatusDigest", "first authorization carries a prior digest")
            empty = _RedactionLifecycle(original, original_seq, 0, 0, b"", b"", b"", ())
            self._validate_phase_rows(empty, record, rows, payload, position)
            lifecycle = _RedactionLifecycle(
                original,
                original_seq,
                generation,
                phase,
                _bytes(record, "region"),
                digest,
                digest,
                rows,
            )
            self.lifecycle[key] = lifecycle
            self.authorization_payloads[key] = payload
            return lifecycle.outcome()

        if phase == 1:
            if lifecycle.phase != 7:
                raise ReplayError("redaction", "InvalidValue", position, "a new authorization is valid only after superseded phase 7", phase_offset)
            if generation != lifecycle.generation + 1:
                raise self._fail("MonotonicityViolation", position, "redaction/v1", payload, "generation", "replacement authorization does not increment the superseded generation")
            if _bytes(record, "prevStatusDigest") != lifecycle.last_status_digest:
                raise self._fail("ScopeMismatch", position, "redaction/v1", payload, "prevStatusDigest", "replacement previous status digest does not match the superseded lifecycle")
            if _bytes(record, "region") != lifecycle.region:
                raise self._fail("ScopeMismatch", position, "redaction/v1", payload, "region", "replacement region differs from the superseded generation")
            if _uint(record, "reason") != 1:
                raise self._fail("InvalidValue", position, "redaction/v1", payload, "reason", "replacement authorization must carry the policy-request reason")
            self._validate_inventory(lifecycle, rows, payload, position)
            self._validate_phase_rows(lifecycle, record, rows, payload, position)
            lifecycle.generation = generation
            lifecycle.phase = phase
            lifecycle.authorization_digest = digest
            lifecycle.last_status_digest = digest
            lifecycle.copy_outcomes = {row.copy_id: row.outcome for row in rows}
            self.authorization_payloads[key] = payload
            return lifecycle.outcome()

        if lifecycle.phase in TERMINAL_REDACTION_PHASES:
            raise ReplayError("redaction", "InvalidValue", position, "terminal redaction phases are immutable", phase_offset)
        if phase not in REDACTION_TRANSITIONS[lifecycle.phase]:
            raise ReplayError("redaction", "InvalidValue", position, f"phase transition {lifecycle.phase} -> {phase} is outside the allowed graph", phase_offset)
        if generation != lifecycle.generation:
            raise self._fail("MonotonicityViolation", position, "redaction/v1", payload, "generation", "status generation differs from the authorized generation")
        if _bytes(record, "region") != lifecycle.region:
            raise self._fail("ScopeMismatch", position, "redaction/v1", payload, "region", "status region differs from the authorized generation")
        if _bytes(record, "prevStatusDigest") != lifecycle.last_status_digest:
            raise self._fail("ScopeMismatch", position, "redaction/v1", payload, "prevStatusDigest", "previous status digest does not match the accepted lifecycle")
        if _bytes(record, "authDigestRef") != lifecycle.authorization_digest:
            raise self._fail("ScopeMismatch", position, "redaction/v1", payload, "authDigestRef", "authorization reference does not bind the phase-1 payload")
        self._validate_inventory(lifecycle, rows, payload, position)
        self._validate_phase_rows(lifecycle, record, rows, payload, position)
        lifecycle.phase = phase
        lifecycle.last_status_digest = digest
        for row in rows:
            lifecycle.copy_outcomes[row.copy_id] = row.outcome
        return lifecycle.outcome()

    def apply_redacted(self, payload: bytes, position: int) -> RedactedOutcome:
        record = _decode_exact(payload, "redaction", position)
        if record.record_type != "redacted/v1":
            raise ReplayError("redaction", "UnknownRecord", position, f"expected redacted/v1, decoded {record.record_type}", 0)
        original = _object_id_field(record, "original")
        key = (original[0], original[1], _uint(record, "originalJSeq"))
        lifecycle = self.lifecycle.get(key)
        if lifecycle is None:
            raise ReplayError("redaction", "Incomplete", position, "redacted marker has no accepted authorization lifecycle")
        generation = _uint(record, "tombstoneGeneration")
        if generation != lifecycle.generation:
            raise ReplayError("redaction", "MonotonicityViolation", position, "marker generation does not match the latest redaction generation", field_offset("redacted/v1", payload, "tombstoneGeneration"))
        expected_header = self.original_headers.get(original[1])
        if expected_header is None:
            raise ReplayError("redaction", "Incomplete", position, "original log-header evidence is missing")
        if _object_id_field(record, "originalHeader") != expected_header:
            raise ReplayError("redaction", "ScopeMismatch", position, "marker original header differs from authenticated log evidence", field_offset("redacted/v1", payload, "originalHeader"))
        authorization_payload = self.authorization_payloads.get(key)
        if authorization_payload is None:
            raise ReplayError("redaction", "Incomplete", position, "phase-1 authorization payload evidence is missing")
        auth = _object_id_field(record, "redactionAuthorization")
        auth_digest = _digest(self.boundary, self.hash_algorithm, authorization_payload)
        if auth[1] != auth_digest or auth[0] != self.hash_algorithm:
            raise ReplayError("redaction", "ScopeMismatch", position, "marker authorization ID does not bind the accepted phase-1 redaction payload", field_offset("redacted/v1", payload, "redactionAuthorization"))
        outcome = RedactedOutcome(
            original=original,
            generation=generation,
            status=_uint(record, "status"),
            reason=_uint(record, "reasonCode"),
            region=_bytes(record, "region"),
        )
        self.markers.append(outcome)
        return outcome

    def replay(self, payloads: Sequence[bytes]) -> RedactionReplayOutcome:
        for position, payload in enumerate(payloads):
            try:
                record_type = python_reader.detect_record_type(payload)
            except python_reader.DecodeError as exc:
                raise ReplayError("redaction", exc.kind, position, str(exc), exc.offset) from exc
            if record_type == "redaction/v1":
                self.apply_redaction(payload, position)
            elif record_type == "redacted/v1":
                self.apply_redacted(payload, position)
            else:
                raise ReplayError("redaction", "UnknownRecord", position, f"redaction log does not carry {record_type}", 0)
        return RedactionReplayOutcome(
            tuple(self.lifecycle[key].outcome() for key in sorted(self.lifecycle)),
            tuple(self.markers),
        )


def compare_plain(actual: Mapping[str, Any], expected: Mapping[str, Any], family: str, position: int = 0) -> None:
    """Compare canonical vector JSON and raise an exact first mismatch."""

    if actual == expected:
        return

    def walk(a: Any, e: Any, path: str) -> str:
        if type(a) is not type(e):
            return f"{path}: type {type(a).__name__} != {type(e).__name__}"
        if isinstance(a, Mapping):
            if set(a) != set(e):
                return f"{path}: keys {sorted(a)} != {sorted(e)}"
            for key in sorted(a):
                if a[key] != e[key]:
                    return walk(a[key], e[key], f"{path}.{key}" if path else str(key))
        elif isinstance(a, list):
            if len(a) != len(e):
                return f"{path}: length {len(a)} != {len(e)}"
            for index, (aa, ee) in enumerate(zip(a, e)):
                if aa != ee:
                    return walk(aa, ee, f"{path}[{index}]")
        return f"{path}: {a!r} != {e!r}"

    raise ReplayError(family, "VectorMismatch", position, walk(actual, expected, "$"), None)
