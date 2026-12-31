#!/usr/bin/env python3
"""Build and validate the private M4 standalone-format publication.

The publication is evidence, not activation or public release authorization.  It
pins the approved byte chapters, the machine registry, proof-section grammars,
independent DF-09 fixtures and the canonical error map by exact SHA-256 hashes.
The builder is deterministic and stdlib-only; bytes are never normalized for a
host platform, so the same tree produces the same publication on Linux and
Windows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PUBLICATION_SCHEMA = "m4-standalone-format-manifest/v1"
REGISTRY_SCHEMA = "m4-standalone-registry/v1"
ERROR_MAP_SCHEMA = "m4-standalone-error-map/v1"
PROOF_SCHEMA = "m4-standalone-proof-sections/v1"
FIXTURE_SCHEMA = "m4-standalone-fixture-pin/v1"
PUBLICATION_DIR = Path("docs/m4/standalone-format")
WIRE_MD = Path("docs/m4/approved-wire-table.md")
WIRE_JSON = Path("docs/m4/approved-wire-table.json")
FIXTURE_MANIFEST = Path("docs/m4/df09-vectors/manifest.json")
PREREQUISITE_SOURCES: tuple[tuple[str, str], ...] = (
    ("1.48", "crates/pqvcs-server-qualification/src/conformance_index.rs"),
    ("4.11", "crates/pqvcs-server-proofs-change/src/offline_bundle.rs"),
    ("4.32", "crates/pqvcs-server-hosted-lifecycle/src/artifact_warm.rs"),
    ("4.32-test", "crates/pqvcs-server-sim/tests/integration/at06_at18_warm_artifact.rs"),
)

REQUIRED_CANONICAL_ERRORS = (
    "UnknownRecord",
    "NotEnabled",
    "Truncated",
    "TrailingBytes",
    "Malformed",
    "InvalidValue",
    "ScopeMismatch",
    "MonotonicityViolation",
    "BaseOrdering",
    "NonAdjacentSeal",
    "StaleNonce",
    "StaleResolution",
    "RunAlreadyConsumed",
    "Incomplete",
)

CHAPTERS: tuple[tuple[str, str, str | None], ...] = (
    ("primitives-rules", "# M4 approved wire table", "## 4. Formats"),
    ("record-formats", "## 4. Formats", "## 5. Supporting and reserved formats"),
    ("supporting-proof-formats", "## 5. Supporting and reserved formats", "## 6. Decisions"),
    ("decisions-open-items", "## 6. Decisions", None),
)

# The grammars below are the standalone statement of the kind-2 proof capsule
# sections.  `evidence` names the verifier implementation whose tests pin the
# same grammar; it is provenance, not a substitute for the byte grammar.
PROOF_SECTIONS: tuple[Mapping[str, Any], ...] = (
    {
        "section": 1,
        "name": "subject receipt",
        "grammar": "land subject: exactly one S(land-receipt/v1); artifact subject: empty",
        "canonicalOrder": "single optional item selected by manifest subjectKind",
        "binding": "receipt entry/tree/sequence/index are exactly the manifest subject/result/seq/index and the adjacent type-10 issuance seal",
        "evidence": "crates/pqvcs-server-proofs-core/src/manifest_subject_replay.rs",
    },
    {
        "section": 2,
        "name": "subject projection",
        "grammar": "exactly one B(storedProjectedRecord) || B(Jheader); storedProjectedRecord = B(envelope/v2) || B(subjectPayload) || L(package)",
        "canonicalOrder": "exactly one pair",
        "binding": "the stored projection hashes to the manifest subject and is byte-equal to its selected form-1 section-6 preimage",
        "evidence": "crates/pqvcs-server-proofs-core/src/manifest_subject_replay.rs",
    },
    {
        "section": 3,
        "name": "native signed heads",
        "grammar": "item = U(role) || D(log) || U(pubPos) || B(signedNativeHead); signedNativeHead = B(checkpoint/v2 payload) || B(sigAlg) || B(sig)",
        "canonicalOrder": "strictly increasing encoded item order: byte length first, then lexicographic bytes",
        "binding": "role-specific log, certificate usage, checkpoint kind, exact signature and publication position must match caller-pinned scope",
        "evidence": "crates/pqvcs-server-proofs-core/src/native_role_paths.rs",
    },
    {
        "section": 4,
        "name": "native inclusion and consistency paths",
        "grammar": "item = U(role) || U(kind) || ID(toHeadPayload) || B(fromCommitment) || B(proof); Path = D(log) || U(index) || U(size) || L(B(sibling_digest)); Cons = D(log) || U(oldSize) || U(newSize) || L(B(sibling_digest))",
        "canonicalOrder": "strictly increasing encoded item order: byte length first, then lexicographic bytes; inclusion paths are capped at 64 nodes and RFC 9162 consistency proofs at 65 nodes (including seed)",
        "binding": "role, kind, endpoints, log, index/size, source commitment and destination head payload ID must match the exact section-3 census",
        "evidence": "crates/pqvcs-server-proofs-core/src/native_role_paths.rs",
    },
    {
        "section": 5,
        "name": "authority journal suffix",
        "grammar": "item = U(seq) || B(header)",
        "canonicalOrder": "strictly contiguous journal sequence order, at most 65,536 rows",
        "binding": "rows hash-chain from the authenticated cold genesis or warm cut and expose exact positions consumed by section 6",
        "evidence": "crates/pqvcs-server-proofs-core/src/suffix_preimages.rs",
    },
    {
        "section": 6,
        "name": "proof preimage dictionary",
        "grammar": "item = U(seq) || U(form) || ID(subject) || B(payload) || B(envelope) || L(package) || L(ID(evidence)); form5 payload = L(ID(object)) || B(decisionTuple) || B(timeMaterial) || B(policyPayload)",
        "canonicalOrder": "sorted by (seq, form, encoded ID); empty B/L values are encoded, never omitted",
        "binding": "exact occurrence census: missing input is Incomplete, absent manifest registry input is RegistryIncomplete, and orphan input is UnusedInput",
        "evidence": "crates/pqvcs-server-proofs-core/src/proof_preimage.rs",
    },
    {
        "section": 7,
        "name": "cold trust chain",
        "grammar": "item = U(kind) || B(body); kind 0 bootstrap package; kind 1 body = B(certPackage) || U(activationSeq) || B(lifecycleHeaderHash); kind 2 body = U(seq) || ID(type11Header) || K(oldRoot) || K(newRoot) || U(nextEpoch)",
        "canonicalOrder": "kind, then certificate payload ID for kind 1, then transition sequence for kind 2",
        "binding": "kind-1 certificates bind exact type-7 activations and kind-2 transitions bind exact type-11 events in ascending journal sequence",
        "evidence": "crates/pqvcs-server-proofs-core/src/cold_trust.rs and crates/pqvcs-server-identity/src/root_transition.rs",
    },
    {
        "section": 8,
        "name": "notes, witness and time material",
        "grammar": "item = U(variant) || B(body); variants: 1 prior note, 2 covering note, 3 roster, 4 time material, 5 monitor/intake evidence, 6 reserved-refused, 7 root-transition note",
        "canonicalOrder": "sorted by (variant, exact body bytes)",
        "binding": "publisher and witness quorum are counted by distinct roster operator; monitor items bind signed intake responses, tickets, inclusion paths and consistency nodes",
        "evidence": "crates/pqvcs-server-proofs-core/src/note_time.rs",
    },
    {
        "section": 9,
        "name": "publication suffix",
        "grammar": "item = U(pos) || B(S(checkpoint/v2 payload))",
        "canonicalOrder": "contiguous origin-specific publication positions",
        "binding": "every position belongs to the pinned origin/log and links the exact authorized suffix used for warm or cold coverage",
        "evidence": "crates/pqvcs-server-proofs-core/src/publication_roles.rs",
    },
    {
        "section": 10,
        "name": "publication leaf and extension proofs",
        "grammar": "item = U(role) || B(origin) || D(pubLog) || B(oldNoteBodyDigest) || B(newNoteBodyDigest) || B(Path or Cons); role 1 leaf inclusion, role 2 note-to-note extension; Path/Cons use SHA-256 RFC-9162 32-byte nodes",
        "canonicalOrder": "section wire order after strict decoding; inclusion paths are capped at 64 nodes and RFC 9162 consistency proofs at 65 nodes (including seed)",
        "binding": "proof endpoints name SHA-256 digests of unsigned note bodies verified in section 8; unused or cross-scope proofs are invalid",
        "evidence": "crates/pqvcs-server-proofs-core/src/publication_roles.rs",
    },
    {
        "section": 11,
        "name": "strict native-head witness statements",
        "grammar": "item = B(strict-witness/v1 payload) || B(sigAlg) || B(sig)",
        "canonicalOrder": "strictly increasing encoded item order: byte length first, then lexicographic bytes",
        "binding": "each statement binds the exact native head payload, tree/cut roots, origin and publication position; distinct roster operators count independently",
        "evidence": "crates/pqvcs-server-proofs-core/src/strict_heads.rs",
    },
    {
        "section": 12,
        "name": "raw and redacted object closure",
        "grammar": "item = ID(original) || U(variant) || B(content)",
        "canonicalOrder": "sorted by encoded original object ID",
        "binding": "the manifest object set closes exactly: raw content hashes to its object ID; markers are authenticated redacted/v1 commitments and never prove raw content or global erasure",
        "evidence": "crates/pqvcs-server-proofs-core/src/object_role_closure.rs and crates/pqvcs-server-proofs-core/src/proof_preimage.rs",
    },
)

PROOF_ERROR_NAMESPACES: tuple[Mapping[str, str], ...] = (
    {"family": "sections 1/2 subject replay", "prefix": "ERR_SUBJECT_REPLAY_"},
    {"family": "sections 3/4 native roles", "prefix": "ERR_NATIVE_ROLE_"},
    {"family": "sections 5/6 journal history", "prefix": "ERR_HISTORY_"},
    {"family": "section 6/12 preimage census", "prefix": "ERR_PREIMAGE_"},
    {"family": "section 7 cold trust bootstrap", "prefix": "ERR_BOOTSTRAP_"},
    {"family": "section 7 cold trust chain", "prefix": "ERR_COLD_TRUST_"},
    {"family": "section 8 note/time", "prefix": "ERR_NOTE_TIME_"},
    {"family": "sections 9/10 publication roles", "prefix": "ERR_PUBLICATION_ROLE_"},
    {"family": "section 11 strict heads", "prefix": "ERR_STRICT_HEAD_"},
    {"family": "section 12 object closure", "prefix": "ERR_OBJECT_CLOSURE_"},
)


@dataclass
class PublicationError(Exception):
    """Exact validation refusal with a stable kind, field and byte/logical offset."""

    kind: str
    field: str
    offset: int
    detail: str

    def __str__(self) -> str:
        return f"{self.kind} in {self.field} at byte {self.offset}: {self.detail}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def read_required(root: Path, rel: Path) -> bytes:
    path = root / rel
    try:
        return path.read_bytes()
    except OSError as exc:
        raise PublicationError("MissingInput", rel.as_posix(), 0, str(exc)) from exc


def load_json_bytes(raw: bytes, field: str) -> Mapping[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PublicationError("Malformed", field, 0, f"not canonical UTF-8 JSON: {exc}") from exc
    if not isinstance(value, Mapping):
        raise PublicationError("Malformed", field, 0, "top-level JSON value is not an object")
    return value


def marker_range(data: bytes, marker: str, whole: str) -> int:
    encoded = marker.encode("utf-8")
    at = data.find(encoded)
    if at < 0:
        raise PublicationError("RegistryIncomplete", whole, 0, f"missing chapter marker {marker!r}")
    if data.find(encoded, at + 1) >= 0:
        raise PublicationError("InvalidValue", whole, at, f"duplicate chapter marker {marker!r}")
    return at


def extract_chapters(markdown: bytes) -> list[dict[str, Any]]:
    positions: list[tuple[str, int, int]] = []
    for index, (name, start, end) in enumerate(CHAPTERS):
        start_at = 0 if index == 0 else marker_range(markdown, start, "byteChapters")
        end_at = len(markdown) if end is None else marker_range(markdown, end, "byteChapters")
        if end_at <= start_at:
            raise PublicationError("InvalidValue", "byteChapters", start_at, f"chapter {name} is empty or inverted")
        positions.append((name, start_at, end_at))
    for before, after in zip(positions, positions[1:]):
        if before[2] != after[1]:
            raise PublicationError(
                "RegistryIncomplete",
                "byteChapters",
                before[2],
                f"gap or overlap between {before[0]} and {after[0]}",
            )
    if positions[0][1] != 0 or positions[-1][2] != len(markdown):
        raise PublicationError("RegistryIncomplete", "byteChapters", 0, "chapters do not cover the source byte table exactly")
    out = []
    for name, start_at, end_at in positions:
        body = markdown[start_at:end_at]
        out.append(
            {
                "id": name,
                "sourcePath": WIRE_MD.as_posix(),
                "startByte": start_at,
                "endByte": end_at,
                "byteLength": len(body),
                "sha256": sha256(body),
            }
        )
    return out


def activation_counts(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        activation = str(row.get("activation", ""))
        counts[activation] = counts.get(activation, 0) + 1
    return dict(sorted(counts.items()))


def build_registry(wire_json: bytes, wire_sha256: str) -> dict[str, Any]:
    table = load_json_bytes(wire_json, "registry.source")
    formats = table.get("formats")
    supporting = table.get("supporting")
    errors = table.get("errors")
    if not isinstance(formats, list) or not isinstance(supporting, list) or not isinstance(errors, list):
        raise PublicationError("Malformed", "registry.source", 0, "wire table lacks formats, supporting rows or errors")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for class_name, source_rows in (("format", formats), ("supporting", supporting)):
        for row in source_rows:
            if not isinstance(row, Mapping):
                raise PublicationError("Malformed", "registry.rows", 0, f"{class_name} row is not an object")
            record_id = row.get("id")
            if not isinstance(record_id, str) or not record_id:
                raise PublicationError("Malformed", "registry.rows", 0, f"{class_name} row lacks an id")
            if record_id in seen:
                raise PublicationError("InvalidValue", "registry.rows", 0, f"duplicate registry id {record_id}")
            seen.add(record_id)
            rows.append(
                {
                    "id": record_id,
                    "rowClass": class_name,
                    "task": row.get("task"),
                    "activation": row.get("activation"),
                    "carrier": row.get("carrier"),
                    "signer": row.get("signer"),
                    "tag": row.get("tag"),
                    "tagBytes": row.get("tag_bytes"),
                    "byteLayoutChapter": "record-formats" if class_name == "format" else "supporting-proof-formats",
                    "source": row.get("src"),
                    "sourceRowSha256": hashlib.sha256(
                        json.dumps(row, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest(),
                }
            )
    return {
        "schema": REGISTRY_SCHEMA,
        "status": "private-candidate",
        "sourceWireTable": {
            "path": WIRE_JSON.as_posix(),
            "schema": table.get("schema"),
            "specRevision": table.get("spec_revision"),
            "sha256": wire_sha256,
        },
        "rowCount": len(rows),
        "activationCounts": activation_counts(rows),
        "globalRules": table.get("global_rules"),
        "bounds": table.get("bounds"),
        "reservedRefused": table.get("reserved_refused"),
        "rows": rows,
    }


def validate_registry(registry: Mapping[str, Any]) -> None:
    rows = registry.get("rows")
    if registry.get("schema") != REGISTRY_SCHEMA or not isinstance(rows, list) or not rows:
        raise PublicationError("RegistryIncomplete", "registry.rows", 0, "registry is missing or has no rows")
    ids: set[str] = set()
    tasks: set[str] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise PublicationError("Malformed", "registry.rows", 0, f"row {index} is not an object")
        record_id = row.get("id")
        activation = row.get("activation")
        if not isinstance(record_id, str) or record_id in ids:
            raise PublicationError("InvalidValue", "registry.rows", 0, f"duplicate or missing id at row {index}")
        if not isinstance(activation, str) or not activation:
            raise PublicationError("RegistryIncomplete", "registry.rows", 0, f"row {record_id} lacks explicit activation")
        source_hash = row.get("sourceRowSha256")
        if not isinstance(source_hash, str) or len(source_hash) != 64:
            raise PublicationError("RegistryIncomplete", "registry.rows", 0, f"row {record_id} lacks an exact source-row pin")
        if row.get("byteLayoutChapter") not in {"record-formats", "supporting-proof-formats"}:
            raise PublicationError("RegistryIncomplete", "registry.rows", 0, f"row {record_id} lacks a byte-chapter reference")
        ids.add(record_id)
        task = row.get("task")
        if isinstance(task, str):
            tasks.add(task)
    for required in ("1.10", "1.41"):
        if required not in tasks:
            raise PublicationError("RegistryIncomplete", "registry.rows", 0, f"required wire task row {required} is absent")
    if "capsule/v1 (kind 2 only)" not in ids:
        raise PublicationError("RegistryIncomplete", "registry.rows", 0, "kind-2 proof capsule supporting row is absent")
    if registry.get("rowCount") != len(rows):
        raise PublicationError("InvalidValue", "registry.rowCount", 0, "rowCount does not equal the exact row inventory")


def build_error_map(wire_json: bytes, wire_sha256: str) -> dict[str, Any]:
    table = load_json_bytes(wire_json, "errorMap.source")
    errors = table.get("errors")
    if not isinstance(errors, list):
        raise PublicationError("Malformed", "errorMap.errors", 0, "wire table errors are not a list")
    return {
        "schema": ERROR_MAP_SCHEMA,
        "status": "private-candidate",
        "sourceWireTable": {"path": WIRE_JSON.as_posix(), "sha256": wire_sha256},
        "positionRule": table.get("position_rule"),
        "canonicalErrors": errors,
        "proofErrorNamespaces": list(PROOF_ERROR_NAMESPACES),
        "stateErrorRule": "semantic/state refusals without an authenticated byte offset use offset 0 and a stable field/predicate name; they never carry payload bytes",
    }


def validate_error_map(error_map: Mapping[str, Any]) -> None:
    rows = error_map.get("canonicalErrors")
    if error_map.get("schema") != ERROR_MAP_SCHEMA or not isinstance(rows, list):
        raise PublicationError("RegistryIncomplete", "errorMap.canonicalErrors", 0, "canonical error list is absent")
    names = {str(row.get("name")) for row in rows if isinstance(row, Mapping)}
    for required in REQUIRED_CANONICAL_ERRORS:
        if required not in names:
            raise PublicationError("RegistryIncomplete", "errorMap.canonicalErrors", 0, f"required error {required} is absent")
    namespaces = error_map.get("proofErrorNamespaces")
    if not isinstance(namespaces, list) or len(namespaces) != len(PROOF_ERROR_NAMESPACES):
        raise PublicationError("RegistryIncomplete", "errorMap.proofErrorNamespaces", 0, "proof error namespace inventory is incomplete")


def build_proof_sections() -> dict[str, Any]:
    return {
        "schema": PROOF_SCHEMA,
        "status": "private-candidate",
        "capsule": {
            "tag": "pqvcs/capsule/v1\\0",
            "kind": 2,
            "manifest": "U(subject_kind) || D(domain) || D(repo) || ID(subject) || ID(result) || U(seq) || U(index) || L(ID(object)) || L(ID(statement))",
            "framing": "tag || U(2) || B(manifest) || K(SHA-384(manifest)) || L(U(type) || B(L(B(item)))) with exactly types 1..12 ascending",
            "maxBytes": 268435456,
            "maxEventsOrItems": 65536,
            "maxInclusionProofNodes": 64,
            "maxConsistencyProofNodes": 65,
        },
        "verificationOrder": [
            "sections 1/2 subject replay",
            "sections 3/4 native roles",
            "sections 5/6 journal suffix and preimages",
            "section 7 cold trust",
            "section 8 notes/time",
            "sections 9/10 publication roles",
            "section 11 strict heads",
            "section 12 object closure",
        ],
        "sections": list(PROOF_SECTIONS),
    }


def validate_proof_sections(proofs: Mapping[str, Any]) -> None:
    rows = proofs.get("sections")
    if proofs.get("schema") != PROOF_SCHEMA or not isinstance(rows, list):
        raise PublicationError("RegistryIncomplete", "proofSections.sections", 0, "proof-section inventory is absent")
    numbers = [row.get("section") for row in rows if isinstance(row, Mapping)]
    if numbers != list(range(1, 13)):
        raise PublicationError("RegistryIncomplete", "proofSections.sections", 0, "sections must be exactly 1 through 12 in ascending order")
    for row in rows:
        if not isinstance(row, Mapping):
            raise PublicationError("Malformed", "proofSections.sections", 0, "section row is not an object")
        for key in ("name", "grammar", "canonicalOrder", "binding", "evidence"):
            if not isinstance(row.get(key), str) or not row[key]:
                raise PublicationError("RegistryIncomplete", "proofSections.sections", 0, f"section {row.get('section')} lacks {key}")


def canonical_case_hash(case: Mapping[str, Any]) -> str:
    encoded = json.dumps(case, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def fixture_summary(fixture_bytes: bytes, wire_sha256: str) -> dict[str, Any]:
    manifest = load_json_bytes(fixture_bytes, "fixtures.manifest")
    cases = manifest.get("cases")
    conformance = manifest.get("conformance")
    if not isinstance(cases, list) or not cases or not isinstance(conformance, Mapping):
        raise PublicationError("RegistryIncomplete", "fixtures.manifest", 0, "fixture manifest lacks cases or conformance")
    family_counts: dict[str, int] = {}
    positive_types: set[str] = set()
    mutation_count = 0
    for case in cases:
        if not isinstance(case, Mapping):
            raise PublicationError("Malformed", "fixtures.cases", 0, "case row is not an object")
        family = str(case.get("family"))
        family_counts[family] = family_counts.get(family, 0) + 1
        if family == "decode-positive" and isinstance(case.get("recordType"), str):
            positive_types.add(str(case["recordType"]))
        if "mutation" in case:
            mutation_count += 1
    expected_hashes = {str(case["id"]): canonical_case_hash(case) for case in cases if isinstance(case, Mapping) and "id" in case}
    if conformance.get("wireTableSha256") != wire_sha256:
        raise PublicationError("PinMismatch", "fixtures.conformance.wireTableSha256", 0, "fixture wire-table hash does not match the approved table")
    if conformance.get("vectorHashes") != expected_hashes:
        raise PublicationError("PinMismatch", "fixtures.conformance.vectorHashes", 0, "fixture vector hashes do not exactly match their cases")
    return {
        "schema": FIXTURE_SCHEMA,
        "status": "private-candidate",
        "fixtureManifest": {
            "path": FIXTURE_MANIFEST.as_posix(),
            "schema": manifest.get("schema"),
            "sha256": sha256(fixture_bytes),
            "byteLength": len(fixture_bytes),
        },
        "generator": manifest.get("generator"),
        "caseCount": len(cases),
        "familyCounts": dict(sorted(family_counts.items())),
        "decodePositiveRecordTypeCount": len(positive_types),
        "negativeMutationCount": mutation_count,
        "keyReferenceCount": len(manifest.get("keyReferences", [])) if isinstance(manifest.get("keyReferences"), list) else 0,
        "conformance": {
            "wireTableSha256": conformance.get("wireTableSha256"),
            "vectorHashAlgorithm": conformance.get("vectorHashAlgorithm"),
            "canonicalErrors": conformance.get("canonicalErrors"),
            "supportedTagCount": len(conformance.get("supportedTags", {})) if isinstance(conformance.get("supportedTags"), Mapping) else 0,
            "reservedNames": conformance.get("reservedNames"),
            "unallocatedNames": conformance.get("unallocatedNames"),
        },
    }


def validate_fixture_summary(summary: Mapping[str, Any]) -> None:
    if summary.get("schema") != FIXTURE_SCHEMA:
        raise PublicationError("Malformed", "fixtures.schema", 0, "wrong fixture pin schema")
    family_counts = summary.get("familyCounts")
    if not isinstance(family_counts, Mapping):
        raise PublicationError("RegistryIncomplete", "fixtures.familyCounts", 0, "family counts are absent")
    required = {
        "decode-positive": 35,
        "decode-negative": 72,
        "reserved-refusal": 13,
        "admission-refusal": 9,
        "signed-record": 2,
        "certificate-package": 2,
        "checkpoint": 2,
        "prefix": 2,
        "identity": 2,
        "merge": 2,
        "redaction": 2,
    }
    for family, minimum in required.items():
        if int(family_counts.get(family, 0)) < minimum:
            raise PublicationError("RegistryIncomplete", "fixtures.familyCounts", 0, f"fixture family {family} has fewer than {minimum} cases")
    if int(summary.get("decodePositiveRecordTypeCount", 0)) != 35:
        raise PublicationError("RegistryIncomplete", "fixtures.decodePositiveRecordTypeCount", 0, "not every registered type has a positive independent fixture")
    errors = summary.get("conformance", {}).get("canonicalErrors", []) if isinstance(summary.get("conformance"), Mapping) else []
    missing = [name for name in REQUIRED_CANONICAL_ERRORS if name not in errors and not (name == "RunAlreadyConsumed" and "RunAlreadyConsumed" in errors)]
    if missing:
        raise PublicationError("RegistryIncomplete", "fixtures.conformance.canonicalErrors", 0, f"fixture error map omits {missing[0]}")


def proof_markdown(proofs: Mapping[str, Any]) -> bytes:
    lines = [
        "# M4 kind-2 proof capsule sections (private candidate)",
        "",
        "This chapter is generated by `docs/m4/standalone_format.py`. It is a private candidate byte-format artifact: it is not a public release, activation evidence, or authorization to enable a profile.",
        "",
        f"Capsule framing: `{proofs['capsule']['framing']}`.",
        "",
        "| Section | Name | Byte grammar | Canonical order | Binding |",
        "|---|---|---|---|---|",
    ]
    for row in proofs["sections"]:
        lines.append(
            "| {section} | {name} | `{grammar}` | {canonicalOrder} | {binding} |".format(
                section=row["section"],
                name=row["name"],
                grammar=str(row["grammar"]).replace("|", "\\|"),
                canonicalOrder=str(row["canonicalOrder"]).replace("|", "\\|"),
                binding=str(row["binding"]).replace("|", "\\|"),
            )
        )
    lines.extend(
        [
            "",
            "All integers, byte strings, lists, identifiers and tags use the primitive encodings and exact error positions pinned in `error-mapping.json`. A missing required proof input is `Incomplete`; malformed or wrong-scope bytes are refusals, never partial success.",
            "",
        ]
    )
    return "\n".join(lines).encode("utf-8")


def build_readme(source_pins: Mapping[str, Any]) -> bytes:
    wire_md = source_pins["wireTableMarkdown"]["sha256"]
    wire_json = source_pins["wireTableJson"]["sha256"]
    fixture = source_pins["independentFixtureManifest"]["sha256"]
    text = f"""# M4 standalone format — private candidate

This directory is the task-6.7 private candidate publication. It pins exact bytes; it does **not** publish the format publicly, activate a profile, close DF-10, or grant implementation/deployment authorization.

## Pinned inputs

| Input | SHA-256 |
|---|---|
| `docs/m4/approved-wire-table.md` | `{wire_md}` |
| `docs/m4/approved-wire-table.json` | `{wire_json}` |
| `docs/m4/df09-vectors/manifest.json` | `{fixture}` |

## Published artifacts

- `manifest.json` — task, status, logical byte-chapter pins, source pins and exact artifact pins. The manifest cannot contain its own hash; validation therefore compares it byte-for-byte with a deterministic rebuild.
- `registry.json` — closed standalone admission registry projected exactly from the approved machine table, with every source row pinned by SHA-256.
- `proof-sections.json` and `proof-sections.md` — standalone byte grammars and canonical ordering/binding rules for kind-2 proof capsule sections 1 through 12.
- `independent-fixtures.json` — case/family/coverage counts and exact pins for the independent DF-09 positive and negative fixture manifest.
- `error-mapping.json` — canonical byte error labels, exact positions, domain-error mapping and proof verifier error namespaces.

Validate or rebuild deterministically from the repository root:

```sh
python3 docs/m4/standalone_format.py --check
python3 docs/m4/standalone_format.py --write
```

The builder uses byte I/O and LF-preserving deterministic JSON. It has no network access, no clock input, no host-specific path separator in artifact content, and no production Rust parser dependency.
"""
    return text.encode("utf-8")


def source_artifact(path: Path, data: bytes) -> dict[str, Any]:
    return {"path": path.as_posix(), "byteLength": len(data), "sha256": sha256(data)}


def prerequisite_evidence(root: Path) -> dict[str, Any]:
    rows = []
    for task, rel_text in PREREQUISITE_SOURCES:
        rel = Path(rel_text)
        data = read_required(root, rel)
        row = source_artifact(rel, data)
        row["task"] = task
        rows.append(row)
    return {
        "tasks": ["1.48", "4.11", "4.32"],
        "note": "input evidence only; exact source hashes pin the prerequisite registry, offline bundle and warm-artifact implementations without naming a self-referential publication commit",
        "sources": rows,
    }


def build_publication(root: Path) -> dict[str, bytes]:
    wire_md_bytes = read_required(root, WIRE_MD)
    wire_json_bytes = read_required(root, WIRE_JSON)
    fixture_bytes = read_required(root, FIXTURE_MANIFEST)
    wire_json_hash = sha256(wire_json_bytes)
    chapters = extract_chapters(wire_md_bytes)
    registry = build_registry(wire_json_bytes, wire_json_hash)
    validate_registry(registry)
    errors = build_error_map(wire_json_bytes, wire_json_hash)
    validate_error_map(errors)
    proofs = build_proof_sections()
    validate_proof_sections(proofs)
    fixtures = fixture_summary(fixture_bytes, wire_json_hash)
    validate_fixture_summary(fixtures)

    source_pins = {
        "wireTableMarkdown": source_artifact(WIRE_MD, wire_md_bytes),
        "wireTableJson": source_artifact(WIRE_JSON, wire_json_bytes),
        "independentFixtureManifest": source_artifact(FIXTURE_MANIFEST, fixture_bytes),
    }
    generated: dict[str, bytes] = {
        "README.md": build_readme(source_pins),
        "registry.json": canonical_json(registry),
        "proof-sections.json": canonical_json(proofs),
        "proof-sections.md": proof_markdown(proofs),
        "independent-fixtures.json": canonical_json(fixtures),
        "error-mapping.json": canonical_json(errors),
    }
    artifact_pins = [
        {
            "path": (PUBLICATION_DIR / name).as_posix(),
            "byteLength": len(data),
            "sha256": sha256(data),
        }
        for name, data in sorted(generated.items())
    ]
    prerequisites = prerequisite_evidence(root)
    digest_material = {
        "task": "6.7",
        "requirements": ["2.6", "14.3"],
        "evidence": ["AT-C21", "AT-13"],
        "status": "private-candidate",
        "notAuthorizedFor": ["public-release", "profile-activation", "df10-closure", "deployment"],
        "byteChapters": chapters,
        "sourceArtifacts": source_pins,
        "artifacts": artifact_pins,
        "prerequisites": prerequisites,
    }
    publication_digest = sha256(canonical_json(digest_material))
    manifest = {
        "schema": PUBLICATION_SCHEMA,
        "task": "6.7",
        "requirements": ["2.6", "14.3"],
        "evidence": ["AT-C21", "AT-13"],
        "prerequisites": prerequisites,
        "status": "private-candidate",
        "notAuthorizedFor": ["public-release", "profile-activation", "df10-closure", "deployment"],
        "publicationDigest": publication_digest,
        "byteChapters": chapters,
        "sourceArtifacts": source_pins,
        "artifacts": artifact_pins,
        "proofSectionCount": len(PROOF_SECTIONS),
        "canonicalErrorCount": len(errors["canonicalErrors"]),
        "independentFixtureCaseCount": fixtures["caseCount"],
    }
    generated["manifest.json"] = canonical_json(manifest)
    return generated


def first_difference(expected: bytes, actual: bytes) -> int:
    shared = min(len(expected), len(actual))
    for index in range(shared):
        if expected[index] != actual[index]:
            return index
    return shared


def compare_tree(root: Path, expected: Mapping[str, bytes]) -> None:
    directory = root / PUBLICATION_DIR
    if not directory.is_dir():
        raise PublicationError("MissingInput", PUBLICATION_DIR.as_posix(), 0, "publication directory is absent")
    actual_files = sorted(path for path in directory.iterdir() if path.is_file())
    actual_names = {path.name for path in actual_files}
    expected_names = set(expected)
    for name in sorted(expected_names - actual_names):
        raise PublicationError("MissingInput", (PUBLICATION_DIR / name).as_posix(), 0, "published artifact is absent")
    for name in sorted(actual_names - expected_names):
        raise PublicationError("UnusedInput", (PUBLICATION_DIR / name).as_posix(), 0, "unexpected file in publication directory")
    for name, expected_bytes in sorted(expected.items()):
        rel = PUBLICATION_DIR / name
        actual_bytes = read_required(root, rel)
        if actual_bytes != expected_bytes:
            at = first_difference(expected_bytes, actual_bytes)
            raise PublicationError("PinMismatch", rel.as_posix(), at, "published bytes differ from deterministic candidate bytes")


def validate_manifest(root: Path, expected: Mapping[str, bytes]) -> None:
    manifest = load_json_bytes(expected["manifest.json"], "manifest.json")
    if manifest.get("schema") != PUBLICATION_SCHEMA:
        raise PublicationError("Malformed", "manifest.schema", 0, "wrong publication schema")
    chapters = manifest.get("byteChapters")
    if not isinstance(chapters, list) or len(chapters) != len(CHAPTERS):
        raise PublicationError("RegistryIncomplete", "manifest.byteChapters", 0, "byte chapter inventory incomplete")
    source_md = read_required(root, WIRE_MD)
    actual_chapters = extract_chapters(source_md)
    if chapters != actual_chapters:
        raise PublicationError("PinMismatch", "manifest.byteChapters", 0, "byte chapter pins differ from approved-wire-table.md")
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise PublicationError("Malformed", "manifest.artifacts", 0, "artifact pin list is absent")
    expected_pins = {
        (PUBLICATION_DIR / name).as_posix(): {"path": (PUBLICATION_DIR / name).as_posix(), "byteLength": len(data), "sha256": sha256(data)}
        for name, data in expected.items()
        if name != "manifest.json"
    }
    actual_pins = {str(row.get("path")): row for row in artifacts if isinstance(row, Mapping)}
    if actual_pins != expected_pins:
        raise PublicationError("PinMismatch", "manifest.artifacts", 0, "artifact hash or length pins do not exactly match")
    registry = load_json_bytes(expected["registry.json"], "registry.json")
    validate_registry(registry)
    error_map = load_json_bytes(expected["error-mapping.json"], "error-mapping.json")
    validate_error_map(error_map)
    proofs = load_json_bytes(expected["proof-sections.json"], "proof-sections.json")
    validate_proof_sections(proofs)
    fixtures = load_json_bytes(expected["independent-fixtures.json"], "independent-fixtures.json")
    validate_fixture_summary(fixtures)


def validate_publication(root: Path) -> None:
    expected = build_publication(root)
    compare_tree(root, expected)
    validate_manifest(root, expected)


def write_publication(root: Path) -> list[Path]:
    expected = build_publication(root)
    directory = root / PUBLICATION_DIR
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, data in sorted(expected.items()):
        path = directory / name
        path.write_bytes(data)
        written.append(path)
    return written


def repository_root(start: Path) -> Path:
    return start.resolve()


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository root (default: current directory)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="validate exact deterministic publication bytes (default)")
    group.add_argument("--write", action="store_true", help="write deterministic publication artifacts")
    args = parser.parse_args(argv)
    root = repository_root(args.root)
    try:
        if args.write:
            written = write_publication(root)
            validate_publication(root)
            print(f"standalone-format: wrote and verified {len(written)} artifacts")
        else:
            validate_publication(root)
            manifest = load_json_bytes((root / PUBLICATION_DIR / "manifest.json").read_bytes(), "manifest.json")
            print(
                "standalone-format: verified private candidate "
                f"digest={manifest.get('publicationDigest')} pinnedArtifacts={len(manifest.get('artifacts', []))}+manifest"
            )
    except PublicationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"I/O error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
