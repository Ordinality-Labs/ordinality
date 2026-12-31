#!/usr/bin/env python3
"""Validation helpers for the M8-0.1 compatibility manifest.

The validator is deliberately fail-closed: a missing pin, a changed digest or
byte length, an unpinned corpus file, or a mismatch with the pinned M7 oracle
raises ManifestError before any compatibility inventory is accepted.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

from docs.m8.manifest_common import bind_manifest_helpers, sha384_bytes

MANIFEST_REL = Path("docs/m8/compatibility-manifest.json")
PIN_DIGEST_RE = re.compile(r"^sha384:[0-9a-f]{96}$")

WIRE_CODEC_CASES = {
    "positive/strict/protected-proof-epoch0",
    "positive/strict/protected-proof-epoch1",
    "positive/strict/protected-proof-epoch2",
    "positive/composite/protected-proof-epoch0",
    "positive/composite/protected-proof-epoch1",
    "positive/composite/protected-proof-epoch2",
    "negative/descriptor/duplicate-kind-index",
    "negative/descriptor/unknown-kind",
    "negative/descriptor/inline-content-conflict",
    "negative/mixed-version/v1-read-as-v2",
    "negative/mixed-version/v2-read-as-v1",
    "negative/pcc/publication-field13-list-shape",
    "negative/pcc/publication-v1-digest-domain",
    "positive/chain/64-transitions-at-bound",
    "negative/chain/65-transitions-over-bound",
}

ROSTER_CODEC_CASES = {
    "reject-unknown-transition-tag",
    "reject-truncated-package",
    "reject-trailing-package",
}

EXPECTED_GOLDEN_PIN_IDS = {
    "wireVectorManifest": "golden/wire-vector-manifest",
    "rosterTransitionVectorManifest": "golden/roster-transition-vector-manifest",
    "candidateWireTableJson": "golden/candidate-wire-table-json",
    "candidateWireTableMarkdown": "golden/candidate-wire-table-markdown",
    "rosterTransitionWireTable": "golden/roster-transition-wire-table",
}

EXPECTED_KERNEL_OPEN_POINTS = {
    "kernel-open-log-key-cert-scope",
    "kernel-open-identity-position",
    "kernel-open-fastcdc-reference",
}

EXPECTED_CANDIDATE_TAGS = {
    "none-inherited-m4-bootstrap-package",
    "pqvcs/hosted-witness/request/v1",
    "pqvcs/hosted-witness/receipt/v1",
    "pqvcs/hosted-policy-release/v2",
    "pqvcs/rostertransition/v1",
    "pqvcs/witnessstate/v2",
    "pqvcs/witnessevidence/v1",
    "pqvcs/change-proof/v2",
}

TAG_STATUSES = {
    "enabled-core",
    "enabled-constrained",
    "enabled-legacy-replay",
    "enabled-local",
    "enabled-contract-schema",
    "proposed-candidate-not-frozen",
    "disabled-companion-gated",
    "disabled-reserved-refused",
    "disabled-inactive-kind",
    "disabled-unallocated-refused",
}


class ManifestError(ValueError):
    """Raised when the compatibility manifest or one of its pins is invalid."""


_MANIFEST_HELPERS = bind_manifest_helpers(
    manifest_rel=MANIFEST_REL,
    error_cls=ManifestError,
    path_label="pin path",
)
fail = _MANIFEST_HELPERS["fail"]
require = _MANIFEST_HELPERS["require"]
load_json = _MANIFEST_HELPERS["load_json"]
load_manifest = _MANIFEST_HELPERS["load_manifest"]
_validate_relative_path = _MANIFEST_HELPERS["_validate_relative_path"]


def validate_pin(root: Path, pin: dict, section: str) -> None:
    require(isinstance(pin, dict), f"{section}: pin must be an object")
    context = f"{section}:{pin.get('id', '<missing id>')}"
    for key in ("id", "path", "role", "required", "bytes", "sha384"):
        require(key in pin, f"{context}: missing key {key}")
    require(isinstance(pin["id"], str) and pin["id"], f"{context}: empty pin id")
    path = _validate_relative_path(pin["path"], context)
    require(pin["required"] is True, f"{context}: optional pins are not permitted")
    require(isinstance(pin["bytes"], int) and pin["bytes"] >= 0, f"{context}: invalid byte length")
    require(isinstance(pin["sha384"], str) and PIN_DIGEST_RE.fullmatch(pin["sha384"]), f"{context}: invalid SHA-384 pin syntax")
    target = root / path
    if not target.is_file():
        fail(f"missing pin target: {path} ({context})")
    data = target.read_bytes()
    if len(data) != pin["bytes"]:
        fail(f"changed pin byte length: {path} expected {pin['bytes']} got {len(data)}")
    digest = sha384_bytes(data)
    if pin["sha384"] != "sha384:" + digest:
        fail(f"changed pin digest: {path}")


def _pin_map(manifest: dict, section: str) -> dict[str, dict]:
    pins = manifest.get(section)
    require(isinstance(pins, list) and bool(pins), f"{section} must be a nonempty list")
    by_id = {}
    paths = set()
    for pin in pins:
        require(isinstance(pin, dict), f"{section}: pin must be an object")
        require(pin.get("id") not in by_id, f"{section}: duplicate pin id {pin.get('id')}")
        require(pin.get("path") not in paths, f"{section}: duplicate pin path {pin.get('path')}")
        by_id[pin.get("id")] = pin
        paths.add(pin.get("path"))
    return by_id


def _expect_equal(actual, expected, context: str) -> None:
    require(actual == expected, f"{context}: expected {expected!r}, got {actual!r}")


def _validate_header_and_boundary(manifest: dict) -> None:
    _expect_equal(manifest.get("schema"), "pqvcs/m8-compatibility-manifest/v1", "schema")
    _expect_equal(manifest.get("task"), "M8-0.1", "task")
    _expect_equal(manifest.get("scrum"), "SCRUM-287", "scrum")
    _expect_equal(manifest.get("acceptanceCriteria"), ["AC-08", "AC-14"], "acceptanceCriteria")
    boundary = manifest.get("boundary")
    require(isinstance(boundary, dict), "boundary must be an object")
    _expect_equal(boundary.get("syntheticOnly"), True, "boundary.syntheticOnly")
    _expect_equal(boundary.get("externalTenantData"), False, "boundary.externalTenantData")
    _expect_equal(boundary.get("externalServiceDependency"), False, "boundary.externalServiceDependency")
    _expect_equal(boundary.get("g2ApprovalClaimed"), False, "boundary.g2ApprovalClaimed")
    _expect_equal(boundary.get("formatFreeze"), False, "boundary.formatFreeze")
    _expect_equal(boundary.get("publicRelease"), False, "boundary.publicRelease")
    require("not a freeze" in manifest.get("status", ""), "status must deny a freeze")
    require("not inside this artifact" in boundary.get("selfReference", ""), "self-reference boundary missing")


def _validate_dossier_consistency(root: Path, manifest: dict, pins: dict[str, dict]) -> dict:
    dossier_path = pins["dossier/machine"]["path"]
    dossier = load_json(root / dossier_path)
    _expect_equal(dossier.get("schema"), "pqvcs/m8-wire-dossier/v1", "dossier schema")
    golden = dossier.get("goldenInputs", {})
    for key, pin_id in EXPECTED_GOLDEN_PIN_IDS.items():
        require(key in golden, f"dossier goldenInputs missing {key}")
        pin = pins.get(pin_id)
        require(pin is not None, f"manifest missing dossier golden pin {pin_id}")
        row = golden[key]
        _expect_equal(pin["path"], row["path"], f"{pin_id}.path")
        _expect_equal(pin["sha384"], row["sha384"], f"{pin_id}.sha384")
        _expect_equal(pin["bytes"], row["bytes"], f"{pin_id}.bytes")
    _expect_equal(golden.get("objectCount"), 76, "dossier objectCount")
    _expect_equal(golden.get("caseCount"), 47, "dossier caseCount")
    _expect_equal(golden.get("positiveCases"), 21, "dossier positiveCases")
    _expect_equal(golden.get("negativeCases"), 26, "dossier negativeCases")
    _expect_equal(golden.get("rosterCaseCount"), 28, "dossier rosterCaseCount")
    _expect_equal(golden.get("rosterAcceptCases"), 3, "dossier rosterAcceptCases")
    _expect_equal(golden.get("rosterRejectCases"), 25, "dossier rosterRejectCases")
    for legacy in golden.get("legacyPins", []):
        pin = pins.get(legacy["id"])
        require(pin is not None, f"missing dossier legacy pin {legacy['id']}")
        _expect_equal(pin["path"], legacy["path"], f"{legacy['id']}.path")
        _expect_equal(pin["sha384"], legacy["sha384"], f"{legacy['id']}.sha384")
    _expect_equal(manifest["base"].get("m7ImplementationMergeRevision"), dossier["candidate"]["implementationMergeRevision"], "M7 implementation revision")
    _expect_equal(manifest["base"].get("m7AuditedImplementationRevision"), dossier["candidate"]["auditedImplementationRevision"], "M7 audited revision")
    _expect_equal(manifest.get("unresolvedFreezeDecisions"), dossier.get("unresolvedFreezeDecisions"), "unresolved freeze decisions")
    _expect_equal(manifest["refusalOracles"].get("wireRefusedOffsets"), dossier["compatibility"]["refusedOffsets"], "wire refusal oracle")
    _expect_equal(manifest["refusalOracles"].get("rosterTransitionRefusals"), dossier["compatibility"]["rosterRefusedOffsets"], "roster refusal oracle")
    require(len(manifest.get("unresolvedFreezeDecisions", [])) == 10, "exactly ten unresolved freeze decisions must remain mapped")
    return dossier


def _validate_directory_completeness(root: Path, pins: dict[str, dict]) -> None:
    pinned_paths = {pin["path"] for pin in pins.values()}

    roster_files = {p.relative_to(root).as_posix() for p in (root / "docs/m7/roster-transition-vectors").glob("*.bin")}
    require(roster_files <= pinned_paths, "unpinned roster transition .bin input: " + ",".join(sorted(roster_files - pinned_paths)))
    require(len(roster_files) == 29, f"expected 29 roster transition .bin files, found {len(roster_files)}")

    fixture_files = {p.relative_to(root).as_posix() for p in (root / "docs/m5/proof-fixtures").glob("*.json")}
    require(fixture_files <= pinned_paths, "unpinned M5 proof-fixture JSON input: " + ",".join(sorted(fixture_files - pinned_paths)))
    require(len(fixture_files) == 11, f"expected manifest plus ten M5 fixture JSON files, found {len(fixture_files)}")

    standalone_files = {p.relative_to(root).as_posix() for p in (root / "docs/m4/standalone-format").iterdir() if p.is_file()}
    require(standalone_files <= pinned_paths, "unpinned M4 standalone-format input: " + ",".join(sorted(standalone_files - pinned_paths)))


def _validate_wire_vectors(root: Path, manifest: dict) -> None:
    wire = load_json(root / "docs/m7/wire-vectors/manifest.json")
    corpus = manifest["corpora"]["wireVectors"]
    _expect_equal(wire.get("schema"), corpus.get("schema"), "wire vector schema")
    _expect_equal(len(wire.get("objects", {})), 76, "wire object count")
    _expect_equal(len(wire.get("cases", [])), 47, "wire case count")
    _expect_equal(corpus.get("objectCount"), 76, "manifest wire object count")
    _expect_equal(corpus.get("caseCount"), 47, "manifest wire case count")
    _expect_equal(corpus.get("positiveCases"), 21, "manifest wire positive count")
    _expect_equal(corpus.get("negativeCases"), 26, "manifest wire negative count")

    objects = wire["objects"]
    require(isinstance(objects, dict), "wire objects must be a keyed object")
    for object_id, obj in objects.items():
        _expect_equal(obj.get("id"), object_id, f"wire object id mismatch for {object_id}")
        data_hex = obj.get("bytesHex", "")
        require(isinstance(data_hex, str) and re.fullmatch(r"[0-9a-f]+", data_hex or "") is not None, f"{object_id}: bytesHex must be lowercase hex")
        require(len(data_hex) % 2 == 0, f"{object_id}: odd bytesHex length")
        data = bytes.fromhex(data_hex)
        _expect_equal(len(data), obj.get("byteLength"), f"{object_id}.byteLength")
        _expect_equal(hashlib.sha256(data).hexdigest(), obj.get("sha256"), f"{object_id}.sha256")
        _expect_equal(sha384_bytes(data), obj.get("sha384"), f"{object_id}.sha384")

    legacy_base = root / corpus["legacyBaseProof"]
    require(legacy_base.is_file(), "missing legacy base proof bytes")
    legacy_obj = objects.get("legacy/change-proof-v1")
    require(legacy_obj is not None, "wire corpus missing legacy/change-proof-v1")
    _expect_equal(bytes.fromhex(legacy_obj["bytesHex"]), legacy_base.read_bytes(), "legacy base proof bytes differ from embedded wire object")

    for legacy in wire.get("legacyPins", []):
        path = root / legacy["path"]
        require(path.is_file(), f"missing wire legacy pin target {legacy['path']}")
        data = path.read_bytes()
        _expect_equal(hashlib.sha256(data).hexdigest(), legacy["sha256"], f"{legacy['id']} sha256")
        _expect_equal(sha384_bytes(data), legacy["sha384"], f"{legacy['id']} sha384")

    cases = {case["id"]: case for case in wire["cases"]}
    require(len(cases) == len(wire["cases"]), "duplicate wire case id")
    classified = {case["id"]: case for case in manifest["caseClassification"]["wireCases"]}
    _expect_equal(set(classified), set(cases), "wire case classification inventory does not match corpus")
    for case_id, case in cases.items():
        row = classified[case_id]
        expected_class = "codec" if case_id in WIRE_CODEC_CASES else "semantic"
        _expect_equal(row.get("class"), expected_class, f"{case_id} class")
        _expect_equal(row.get("type"), case.get("type"), f"{case_id} type")
        expect = case.get("expect", {})
        _expect_equal(row.get("expectedOutcome"), expect.get("outcome"), f"{case_id} outcome")
        _expect_equal(row.get("expectedCode"), expect.get("code"), f"{case_id} code")
        _expect_equal(row.get("expectedOffset"), expect.get("offset"), f"{case_id} offset")
        _expect_equal(row.get("oracleObject"), case.get("object"), f"{case_id} object")
        require(isinstance(row.get("basis"), str) and row["basis"], f"{case_id} classification basis missing")
    counts = manifest["caseClassification"]["wireCounts"]
    _expect_equal(counts.get("total"), 47, "wire classification total")
    _expect_equal(counts.get("codec"), 15, "wire classification codec count")
    _expect_equal(counts.get("semantic"), 32, "wire classification semantic count")
    _expect_equal(counts.get("positive"), 21, "wire classification positive count")
    _expect_equal(counts.get("negative"), 26, "wire classification negative count")


def _validate_roster_vectors(root: Path, manifest: dict, pins: dict[str, dict]) -> None:
    roster = load_json(root / "docs/m7/roster-transition-vectors/manifest.json")
    corpus = manifest["corpora"]["rosterTransitionVectors"]
    _expect_equal(roster.get("schema"), corpus.get("schema"), "roster vector schema")
    _expect_equal(len(roster.get("cases", [])), 28, "roster case count")
    _expect_equal(corpus.get("caseCount"), 28, "manifest roster case count")
    _expect_equal(corpus.get("acceptCases"), 3, "manifest roster accept count")
    _expect_equal(corpus.get("rejectCases"), 25, "manifest roster reject count")
    _expect_equal(roster["format"].get("maximumTransitionsPerPath"), 64, "roster maximum transitions")
    _expect_equal(roster["format"].get("package"), "S(T) || B(authorityEvidence) || B(policyCommitEvidence)", "roster package layout")
    _expect_equal(roster["format"].get("transitionTag"), "pqvcs/rostertransition/v1", "roster transition tag")
    _expect_equal(corpus.get("zeroTransitionId"), "00" * 48, "zero transition ID")

    genesis_path = root / "docs/m7/roster-transition-vectors" / roster["genesis"]["rosterFile"]
    require(genesis_path.is_file(), "missing genesis roster bytes")
    _expect_equal(sha384_bytes(genesis_path.read_bytes()), roster["genesis"]["rosterSha384"], "genesis roster SHA-384")
    _expect_equal(corpus.get("genesisRosterSha384"), roster["genesis"]["rosterSha384"], "manifest genesis roster SHA-384")

    cases = {case["id"]: case for case in roster["cases"]}
    require(len(cases) == len(roster["cases"]), "duplicate roster transition case id")
    classified = {case["id"]: case for case in manifest["caseClassification"]["rosterTransitionCases"]}
    _expect_equal(set(classified), set(cases), "roster case classification inventory does not match corpus")
    for case_id, case in cases.items():
        require(f"roster-transition-vector/{case_id}" in pins, f"missing pin for roster case bytes {case_id}")
        row = classified[case_id]
        expected_class = "codec" if case_id in ROSTER_CODEC_CASES else "semantic"
        _expect_equal(row.get("class"), expected_class, f"{case_id} roster class")
        expect = case.get("expect", {})
        _expect_equal(row.get("expectedStatus"), expect.get("status"), f"{case_id} roster status")
        _expect_equal(row.get("expectedKind"), expect.get("kind"), f"{case_id} roster kind")
        _expect_equal(row.get("expectedField"), expect.get("field"), f"{case_id} roster field")
        _expect_equal(row.get("expectedOffset"), expect.get("offset"), f"{case_id} roster offset")
        _expect_equal(row.get("expectedTransitionId"), expect.get("transitionId"), f"{case_id} roster transition ID")
        _expect_equal(row.get("expectedRosterSha384"), expect.get("rosterSha384"), f"{case_id} roster SHA-384")
        _expect_equal(row.get("expectedToRoster"), expect.get("toRoster"), f"{case_id} roster successor digest")
        require(isinstance(row.get("basis"), str) and row["basis"], f"{case_id} roster classification basis missing")
    counts = manifest["caseClassification"]["rosterTransitionCounts"]
    _expect_equal(counts.get("total"), 28, "roster classification total")
    _expect_equal(counts.get("codec"), 3, "roster classification codec count")
    _expect_equal(counts.get("semantic"), 25, "roster classification semantic count")
    _expect_equal(counts.get("accept"), 3, "roster classification accept count")
    _expect_equal(counts.get("reject"), 25, "roster classification reject count")


def _parse_kernel_domain_tags(root: Path) -> list[str]:
    encoding_path = root / "crates/pqvcs-kernel/src/encoding.rs"
    require(encoding_path.is_file(), "missing kernel encoding source: crates/pqvcs-kernel/src/encoding.rs")
    src = encoding_path.read_text(encoding="utf-8")
    consts = dict(re.findall(r'pub const ([A-Z0-9_]+): Self = Self\("([^"]+)"\);', src))
    all_match = re.search(r"pub const ALL: \[Self; (\d+)\] = \[(.*?)\];", src, re.S)
    require(all_match is not None, "could not parse DomainTag::ALL from crates/pqvcs-kernel/src/encoding.rs")
    declared_len = int(all_match.group(1))
    all_names = re.findall(r"Self::([A-Z0-9_]+)", all_match.group(2))
    _expect_equal(len(all_names), declared_len, "DomainTag::ALL parsed length")
    tags = []
    for name in all_names:
        require(name in consts, f"DomainTag::ALL references unknown constant Self::{name}")
        tags.append(consts[name])
    return tags


def _validate_tags(root: Path, manifest: dict) -> None:
    entries = manifest["tagInventory"].get("entries", [])
    require(isinstance(entries, list) and entries, "tag inventory must be nonempty")
    ids = set()
    for entry in entries:
        for key in ("id", "wireTag", "nulTerminated", "family", "status", "activation", "readReplay", "newAuthorityAdmission", "source"):
            require(key in entry, f"tag entry missing {key}: {entry.get('id')}")
        require(entry["id"] not in ids, f"duplicate tag inventory id {entry['id']}")
        ids.add(entry["id"])
        require(entry["status"] in TAG_STATUSES, f"unknown tag status {entry['status']} for {entry['id']}")
        require(isinstance(entry["nulTerminated"], bool), f"nulTerminated must be boolean for {entry['id']}")
        if entry["wireTag"].startswith("none-"):
            require(entry["nulTerminated"] is False, f"untagged format cannot be NUL-terminated: {entry['id']}")
        else:
            require(entry["wireTag"].startswith("pqvcs/"), f"wire tag must use pqvcs namespace: {entry['id']}")
            require("\x00" not in entry["wireTag"], f"wireTag stores text without the NUL byte: {entry['id']}")
    by_wire_tag = {}
    for entry in entries:
        by_wire_tag.setdefault(entry["wireTag"], []).append(entry["id"])
        require((root / entry["source"]).is_file(), f"tag source missing for {entry['id']}: {entry['source']}")
    for wire_tag, owners in by_wire_tag.items():
        if len(owners) > 1:
            _expect_equal(sorted(owners), ["capsule/v1 (kind 2 only)", "inactive-capsule-kinds"], f"unexpected duplicate wire tag {wire_tag}")
    _expect_equal(len(entries), 110, "tag inventory entry count")
    actual_counts = {}
    for entry in entries:
        actual_counts[entry["status"]] = actual_counts.get(entry["status"], 0) + 1
    _expect_equal(manifest["tagInventory"].get("statusCounts"), dict(sorted(actual_counts.items())), "tag inventory status counts")

    approved = load_json(root / "docs/m4/approved-wire-table.json")
    by_id = {entry["id"]: entry for entry in entries}
    for source in approved["formats"] + approved["supporting"]:
        row = by_id.get(source["id"])
        require(row is not None, f"approved wire-table tag missing from inventory: {source['id']}")
        match = re.search(r"pqvcs/[A-Za-z0-9][A-Za-z0-9/_-]*/v\d+", source.get("domsep", ""))
        require(match is not None, f"approved wire-table tag unparsable: {source['id']}")
        _expect_equal(row["wireTag"], match.group(0), f"{source['id']} approved tag")
        _expect_equal(row["activation"], source["activation"], f"{source['id']} activation")

    candidate_tags = {entry["wireTag"] for entry in entries if entry["family"] == "m7-proposed-compatibility-unit"}
    _expect_equal(candidate_tags, EXPECTED_CANDIDATE_TAGS, "candidate compatibility-unit tags")
    require(any(entry["status"] == "enabled-core" for entry in entries), "enabled core tag inventory missing")
    require(any(entry["status"] == "disabled-companion-gated" for entry in entries), "companion-gated disabled inventory missing")
    require(any(entry["status"] == "disabled-reserved-refused" for entry in entries), "reserved disabled inventory missing")
    require(any(entry["status"] == "disabled-unallocated-refused" for entry in entries), "unallocated disabled inventory missing")
    for companion in ("release-manifest/v1", "review-verdict/v1", "checkstmt/v1", "evidencemanifest/v1", "rulemanifest/v1", "scanevidence/v1", "intent/v1"):
        _expect_equal(by_id[companion]["status"], "disabled-companion-gated", f"{companion} companion-gated status")

    df09 = load_json(root / "docs/m4/df09-vectors/manifest.json")
    refusal_cases = {case.get("recordType"): case for case in df09.get("cases", []) if case.get("family") == "reserved-refusal"}
    reserved_names = ("coauthorattestation/v1", "deppointer/v1", "logfreeze/v1", "segmentgenesis/v1", "hashtranslation/v1", "hashmigration/v1", "workspace/v1", "workattempt/v1", "workcheckpoint/v1", "localop/v2")
    unallocated_names = ("review-comments", "artifact-provenance-ref", "namespace-event")
    for name in reserved_names + unallocated_names:
        case = refusal_cases.get(name)
        require(case is not None, f"df09 reserved-refusal case missing for {name}")
        expected_bytes = b"pqvcs/" + name.encode("ascii") + b"\x00"
        _expect_equal(bytes.fromhex(case.get("bytesHex", "")), expected_bytes, f"df09 bytes for {name}")
        _expect_equal(case.get("expect", {}).get("error"), "UnknownRecord", f"df09 error for {name}")
        _expect_equal(case.get("expect", {}).get("offset"), 0, f"df09 offset for {name}")
        inventory_id = ("reserved-" + name) if name in reserved_names else ("unallocated-" + name)
        require(inventory_id in by_id, f"reserved/unallocated inventory entry missing for {name}")
        _expect_equal(by_id[inventory_id]["wireTag"], "pqvcs/" + name, f"inventory wire name for {name}")

    kernel_tags = _parse_kernel_domain_tags(root)
    for tag in kernel_tags:
        owners = by_wire_tag.get(tag)
        require(bool(owners), f"active kernel DomainTag::ALL entry missing from tagInventory: {tag}")
        for owner_id in owners:
            row = by_id[owner_id]
            require(
                not row["status"].startswith("disabled-") and row["readReplay"] != "disabled",
                f"active kernel DomainTag::ALL entry cannot be disabled/refused in tagInventory: {tag} ({owner_id}: {row['status']})",
            )


def _validate_limits_profiles_and_open_points(root: Path, manifest: dict) -> None:
    candidate = load_json(root / "docs/m7/candidate-wire-table.json")
    bounds = manifest["limits"]["inclusiveBounds"]
    for key, value in candidate["bounds"].items():
        require(key in bounds, f"candidate bound {key} missing from manifest")
        _expect_equal(bounds[key], value, f"candidate bound {key}")
    expected_extra = {
        "witnessEvidenceDescriptorBytes": 1048576,
        "witnessEvidenceObjectBytes": 1048576,
        "authorityEvidenceBytes": 262144,
        "policyCommitEvidenceBytes": 262144,
    }
    for key, value in expected_extra.items():
        _expect_equal(bounds.get(key), value, f"inclusive bound {key}")
    discrepancy = manifest["limits"]["packageDiscrepancy"]
    _expect_equal(discrepancy.get("candidateUnitBytes"), 262144, "candidate package ceiling")
    _expect_equal(discrepancy.get("standaloneHistoricalDecoderBytes"), 1048576, "standalone package ceiling")
    _expect_equal(discrepancy.get("boundaryProbeValues"), [262144, 262145, 1048576, 1048577], "package boundary probes")
    fragment = load_json(root / "docs/m7/roster-transition-wire-table.json")
    _expect_equal(fragment["records"]["rostertransition/v1"]["limits"]["packageBytes"], 1048576, "fragment package ceiling")
    rust = (root / "crates/pqvcs-wire/src/roster_transition.rs").read_text(encoding="utf-8")
    require("pub const MAX_TRANSITION_PACKAGE_BYTES: usize = 1_048_576;" in rust, "Rust standalone package ceiling changed or missing")

    defaults = manifest["limits"].get("mixedWriterDefaults", [])
    _expect_equal([row.get("kind") for row in defaults], list(range(1, 12)), "mixed-writer kinds")
    _expect_equal([row.get("default") for row in defaults], ["inline", "external", "external", "external", "external", "external", "inline", "inline", "external", "inline", "inline"], "mixed-writer defaults")

    profiles = {row["id"]: row for row in manifest.get("signatureProfiles", [])}
    require(set(profiles) == {"pqvcs-profile-default-v1", "pqvcs-profile-strict-v1"}, "signature profile inventory mismatch")
    _expect_equal(profiles["pqvcs-profile-default-v1"].get("byteLength"), 24, "default profile byte length")
    _expect_equal(profiles["pqvcs-profile-strict-v1"].get("byteLength"), 23, "strict profile byte length")
    default_algs = {row["id"] for row in profiles["pqvcs-profile-default-v1"]["algorithms"]}
    _expect_equal(default_algs, {"id-MLDSA87-ECDSA-P384-SHA512", "pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"}, "default profile algorithm inventory")
    require(any("never relabel" in row.get("status", "") for row in profiles["pqvcs-profile-default-v1"]["algorithms"]), "interim algorithm no-relabel rule missing")

    digest = manifest.get("digestDomains", {})
    _expect_equal(len(digest.get("pccV1", [])), 9, "v1 digest-domain count")
    _expect_equal(len(digest.get("pccV2", [])), 2, "v2 digest-domain count")
    change_proof = (root / "crates/pqvcs-wire-proofs/src/change_proof/types.rs").read_text(encoding="utf-8")
    for domain in digest.get("pccV1", []) + digest.get("pccV2", []):
        require(domain in change_proof, f"digest domain absent from pinned Rust implementation: {domain}")

    open_points = manifest.get("kernelOpenPoints", [])
    _expect_equal({row.get("id") for row in open_points}, EXPECTED_KERNEL_OPEN_POINTS, "kernel open-point inventory")
    require(all(row.get("status") == "open; mapped, not resolved" for row in open_points), "kernel open points must remain open")
    fastcdc = next(row for row in open_points if row["id"] == "kernel-open-fastcdc-reference")
    _expect_equal(fastcdc.get("requiredInputPin"), "kernel/fastcdc-boundary-vector", "fastcdc required input pin")


def _validate_verification(manifest: dict) -> None:
    verification = manifest.get("verification", {})
    _expect_equal(verification.get("PINS"), "python -m unittest docs/m8/test_compatibility_manifest.py", "PINS command")
    _expect_equal(verification.get("LEGACY"), [
        "python docs/m4/gen_wire_table.py --check",
        "python -m unittest docs/m4/test_standalone_format.py docs/m5/test_proof_fixtures.py docs/m5/test_demo_contract.py docs/m5/test_verifier_contract.py docs/m6/test_local_baseline.py",
    ], "LEGACY commands")
    _expect_equal(verification.get("VECTORS"), [
        "python -m unittest discover -s docs/m7 -p 'test_wire_*.py'",
        "python -m unittest docs/m7/test_roster_transition_vectors.py",
    ], "VECTORS commands")
    require("workspaceCheckIntentionallyNotRun" in verification, "workspace-check exclusion rationale missing")


def validate_manifest(manifest: dict, root: Path) -> None:
    """Validate the manifest and every pinned input beneath root.

    Raises ManifestError on the first inconsistency. The function is read-only.
    """
    root = Path(root)
    require(isinstance(manifest, dict), "manifest must be a JSON object")
    _validate_header_and_boundary(manifest)
    input_pins = _pin_map(manifest, "inputPins")
    oracle_pins = _pin_map(manifest, "oraclePins")
    require(len(input_pins) == 96, f"input pin inventory count changed: expected 96, got {len(input_pins)}")
    require(len(oracle_pins) == 37, f"oracle pin inventory count changed: expected 37, got {len(oracle_pins)}")
    require(not set(input_pins) & set(oracle_pins), "input and oracle pin identifiers overlap")
    for pin in manifest["inputPins"]:
        validate_pin(root, pin, "inputPins")
    for pin in manifest["oraclePins"]:
        validate_pin(root, pin, "oraclePins")
    _validate_directory_completeness(root, input_pins)
    _validate_dossier_consistency(root, manifest, input_pins)
    _validate_wire_vectors(root, manifest)
    _validate_roster_vectors(root, manifest, input_pins)
    _validate_tags(root, manifest)
    _validate_limits_profiles_and_open_points(root, manifest)
    _validate_verification(manifest)
