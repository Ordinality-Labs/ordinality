#!/usr/bin/env python3
"""Strict reader for the M5 wave-0 proof fixture corpus.

The corpus is an adapter-level semantic fixture set. JSON is the diagnostic
projection used before the M5 canonical outer wire exists; it is never the
signed or hashed canonical representation. The reader is stdlib-only and
checks strict shape, deterministic fixture bytes, exact one-field mutations,
M4 capsule framing, and stable refusal-code mapping.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Mapping

FIXTURE_SCHEMA = "m5-proof-fixture/v1"
MANIFEST_SCHEMA = "m5-proof-fixture-manifest/v1"
PROOF_SCHEMA = "pqvcs/change-proof/v1"
WARRANT_SCHEMA = "pqvcs/agent-change-warrant/v1"
CAPSULE_TAG = b"pqvcs/capsule/v1\0"
DIGEST_DOMAINS = [
    "changeProofEnvelopeDigest",
    "proposalDigest",
    "policyDigest",
    "warrantDigest",
    "authorizationDigest",
    "integrationDigest",
    "durabilityDigest",
    "publicationDigest",
    "capsuleDigest",
]
RECORD_ORDER = [
    "header",
    "repository",
    "proposal",
    "policy",
    "warrant",
    "authorization",
    "integration",
    "durability",
    "publication",
    "capsule",
    "result",
]
SECTION_NAMES = [
    "subject receipt",
    "subject projection",
    "native signed heads",
    "native inclusion and consistency paths",
    "authority journal suffix",
    "proof preimage dictionary",
    "cold trust chain",
    "notes, witness and time material",
    "publication suffix",
    "publication leaf and extension proofs",
    "strict native-head witness statements",
    "raw and redacted object closure",
]


class FixtureError(ValueError):
    """A deterministic corpus validation failure."""


def canonical_json(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def strict_json(raw: bytes, path: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out:
                raise FixtureError(f"{path}: duplicate JSON field {key}")
            out[key] = value
        return out

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, FixtureError) as exc:
        raise FixtureError(f"{path}: invalid strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise FixtureError(f"{path}: top-level JSON value is not an object")
    return value


def require_keys(value: Mapping[str, Any], path: str, keys: list[str]) -> None:
    missing = sorted(set(keys) - set(value))
    unknown = sorted(set(value) - set(keys))
    if missing or unknown:
        parts = []
        if missing:
            parts.append("missing " + ",".join(missing))
        if unknown:
            parts.append("unknown " + ",".join(unknown))
        raise FixtureError(f"{path}: {'; '.join(parts)}")


def require_hex(value: Any, path: str, byte_len: int | None = None) -> str:
    if not isinstance(value, str) or not value or len(value) % 2:
        raise FixtureError(f"{path}: expected nonempty even-length hex")
    if any(ch not in "0123456789abcdef" for ch in value):
        raise FixtureError(f"{path}: expected lowercase hex")
    if byte_len is not None and len(value) != byte_len * 2:
        raise FixtureError(f"{path}: expected {byte_len} bytes")
    return value


def require_int(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise FixtureError(f"{path}: expected nonnegative integer")
    return value


def require_text(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value or "\0" in value:
        raise FixtureError(f"{path}: expected nonempty text without NUL")
    return value


def validate_paths(paths: Any, path: str) -> None:
    if not isinstance(paths, list) or not paths:
        raise FixtureError(f"{path}: expected nonempty path list")
    for index, item in enumerate(paths):
        if not isinstance(item, str) or not item:
            raise FixtureError(f"{path}[{index}]: expected nonempty path")
        if item.startswith("/") or "\\" in item or any(part in ("", ".", "..") for part in item.split("/")):
            raise FixtureError(f"{path}[{index}]: not repository-relative canonical bytes")
    encoded = [item.encode("utf-8") for item in paths]
    if encoded != sorted(encoded) or len(set(encoded)) != len(encoded):
        raise FixtureError(f"{path}: paths are not byte-wise sorted and unique")


def scan_forbidden_key_names(value: Any, path: str = "$") -> None:
    forbidden = ("private", "secret", "password", "seed")
    if isinstance(value, Mapping):
        for key, child in value.items():
            lowered = key.lower()
            if any(word in lowered for word in forbidden):
                raise FixtureError(f"{path}.{key}: forbidden key-material field name")
            scan_forbidden_key_names(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            scan_forbidden_key_names(child, f"{path}[{index}]")
    elif isinstance(value, str) and "PRIVATE KEY" in value:
        raise FixtureError(f"{path}: private-key marker is forbidden")


def read_u64(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 8 > len(data):
        raise FixtureError("capsule: truncated u64")
    return struct.unpack_from(">Q", data, offset)[0], offset + 8


def read_bytes(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise FixtureError("capsule: truncated length")
    size = struct.unpack_from(">I", data, offset)[0]
    offset += 4
    if size > len(data) - offset:
        raise FixtureError("capsule: length exceeds remaining input")
    return data[offset : offset + size], offset + size


def read_count(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise FixtureError("capsule: truncated list count")
    count = struct.unpack_from(">I", data, offset)[0]
    if count > 65536:
        raise FixtureError("capsule: list count exceeds M4 bound")
    return count, offset + 4


def decode_capsule(data: bytes) -> dict[str, Any]:
    """Decode the M4 kind-2 capsule framing without semantic section verdicts."""
    if len(data) > 268435456:
        raise FixtureError("capsule: exceeds 256 MiB M4 bound")
    if not data.startswith(CAPSULE_TAG):
        raise FixtureError("capsule: wrong tag")
    offset = len(CAPSULE_TAG)
    kind, offset = read_u64(data, offset)
    if kind != 2:
        raise FixtureError("capsule: kind is not 2")
    manifest, offset = read_bytes(data, offset)
    manifest_hash, offset = read_bytes(data, offset)
    if len(manifest_hash) != 48:
        raise FixtureError("capsule: manifest hash is not SHA-384 width")
    count, offset = read_count(data, offset)
    if count != 12:
        raise FixtureError("capsule: section count is not 12")
    sections = []
    for _ in range(count):
        section_kind, offset = read_u64(data, offset)
        body, offset = read_bytes(data, offset)
        item_count, body_offset = read_count(body, 0)
        items = []
        for _ in range(item_count):
            item, body_offset = read_bytes(body, body_offset)
            items.append(item)
        if body_offset != len(body):
            raise FixtureError("capsule: trailing bytes in section body")
        sections.append({"kind": section_kind, "items": items})
    if offset != len(data):
        raise FixtureError("capsule: trailing bytes")
    if [row["kind"] for row in sections] != list(range(1, 13)):
        raise FixtureError("capsule: sections are not exactly 1..12 ascending")
    return {"manifest": manifest, "manifestHash": manifest_hash, "sections": sections}


def leaf_diffs(left: Any, right: Any, path: str) -> list[str]:
    if type(left) is not type(right):
        return [path]
    if isinstance(left, Mapping):
        if set(left) != set(right):
            return [path]
        out: list[str] = []
        for key in sorted(left):
            out.extend(leaf_diffs(left[key], right[key], f"{path}.{key}"))
        return out
    if isinstance(left, list):
        if len(left) != len(right):
            return [path]
        out = []
        for index, (a, b) in enumerate(zip(left, right)):
            out.extend(leaf_diffs(a, b, f"{path}[{index}]"))
        return out
    return [] if left == right else [path]


def _hex_list(value: Any, path: str, byte_len: int) -> None:
    if not isinstance(value, list) or not value:
        raise FixtureError(f"{path}: expected nonempty hex list")
    for index, item in enumerate(value):
        require_hex(item, f"{path}[{index}]", byte_len)


def validate_shape(data: Mapping[str, Any], path: str) -> None:
    """Validate closed schema and portable types for positive or mutant input."""
    require_keys(data, path, ["schema", "fixture", "bundle"])
    if data["schema"] != FIXTURE_SCHEMA:
        raise FixtureError(f"{path}.schema: wrong fixture schema")
    meta = data["fixture"]
    require_keys(meta, f"{path}.fixture", ["id", "kind", "base", "mutation", "expected"])
    require_text(meta["id"], f"{path}.fixture.id")
    if meta["kind"] not in ("positive", "one-field-mutant"):
        raise FixtureError(f"{path}.fixture.kind: unknown kind")
    expected = meta["expected"]
    require_keys(expected, f"{path}.fixture.expected", ["accepted", "code", "field", "path", "nextAction"])
    if not isinstance(expected["accepted"], bool):
        raise FixtureError(f"{path}.fixture.expected.accepted: expected boolean")
    require_text(expected["code"], f"{path}.fixture.expected.code")
    require_text(expected["nextAction"], f"{path}.fixture.expected.nextAction")
    scan_forbidden_key_names(data)

    bundle = data["bundle"]
    require_keys(bundle, f"{path}.bundle", RECORD_ORDER)
    header = bundle["header"]
    require_keys(header, f"{path}.header", ["schema", "bundleIdHex", "repositoryIdHex", "format", "hashAlgorithm", "profile", "createdAtClaim", "producerBuildId"])
    if header["schema"] != PROOF_SCHEMA or header["format"] != 1 or header["hashAlgorithm"] != "sha384" or header["profile"] != "pqvcs-profile-strict-v1":
        raise FixtureError(f"{path}.header: wrong schema, format, hash algorithm, or profile")
    require_hex(header["bundleIdHex"], f"{path}.header.bundleIdHex", 48)
    require_hex(header["repositoryIdHex"], f"{path}.header.repositoryIdHex", 16)
    require_int(header["createdAtClaim"], f"{path}.header.createdAtClaim")
    require_text(header["producerBuildId"], f"{path}.header.producerBuildId")

    repository = bundle["repository"]
    require_keys(repository, f"{path}.repository", ["authorityDomainHex", "repositoryIdHex", "authorityJournalIdHex", "targetLogIdHex", "previous", "gitObservation"])
    for field in ("authorityDomainHex", "repositoryIdHex", "authorityJournalIdHex", "targetLogIdHex"):
        require_hex(repository[field], f"{path}.repository.{field}", 16)
    previous = repository["previous"]
    require_keys(previous, f"{path}.repository.previous", ["revisionHex", "viewHex", "treeHex", "logPosition"])
    for field in ("revisionHex", "viewHex", "treeHex"):
        require_hex(previous[field], f"{path}.repository.previous.{field}", 48)
    require_int(previous["logPosition"], f"{path}.repository.previous.logPosition")
    git = repository["gitObservation"]
    require_keys(git, f"{path}.repository.gitObservation", ["present", "objectFormat", "branch", "headHex", "mappingRecordHex", "ordinalRevisionHex", "conversion"])
    if git["objectFormat"] != "sha256":
        raise FixtureError(f"{path}.repository.gitObservation.objectFormat: expected sha256")
    require_hex(git["headHex"], f"{path}.repository.gitObservation.headHex", 32)
    require_hex(git["mappingRecordHex"], f"{path}.repository.gitObservation.mappingRecordHex", 48)
    require_hex(git["ordinalRevisionHex"], f"{path}.repository.gitObservation.ordinalRevisionHex", 48)

    proposal = bundle["proposal"]
    require_keys(proposal, f"{path}.proposal", ["changeIdHex", "parentIdsHex", "paths", "inputObjectIdsHex", "outputObjectIdsHex", "intentDigestHex", "agentRunIdHex", "delegationIdHex", "proposalDigestHex"])
    for field in ("changeIdHex", "intentDigestHex", "delegationIdHex", "proposalDigestHex"):
        require_hex(proposal[field], f"{path}.proposal.{field}", 48)
    for field in ("parentIdsHex", "inputObjectIdsHex", "outputObjectIdsHex"):
        _hex_list(proposal[field], f"{path}.proposal.{field}", 48)
    validate_paths(proposal["paths"], f"{path}.proposal.paths")
    require_hex(proposal["agentRunIdHex"], f"{path}.proposal.agentRunIdHex")

    policy = bundle["policy"]
    require_keys(policy, f"{path}.policy", ["policyIdHex", "epoch", "version", "bytesHex", "evidenceObjectIdHex", "ruleDecisions", "policyDigestHex"])
    for field in ("policyIdHex", "policyDigestHex"):
        require_hex(policy[field], f"{path}.policy.{field}", 48)
    require_int(policy["epoch"], f"{path}.policy.epoch")
    require_int(policy["version"], f"{path}.policy.version")
    require_hex(policy["bytesHex"], f"{path}.policy.bytesHex")
    if not isinstance(policy["ruleDecisions"], list) or not policy["ruleDecisions"]:
        raise FixtureError(f"{path}.policy.ruleDecisions: expected nonempty list")

    warrant = bundle["warrant"]
    require_keys(warrant, f"{path}.warrant", ["present", "schema", "warrantIdHex", "nonceHex", "repositoryIdHex", "branchOrTarget", "runIdHex", "delegationIdHex", "agentKeyIdHex", "delegatorKeyIdHex", "action", "actionCode", "paths", "previousRevisionHex", "previousTreeHex", "proposalDigestHex", "policyDigestHex", "policyEpoch", "notBefore", "expiry", "maximumOneUseWindow", "useKeyIdHex", "signedAcwBytesHex", "deviceSignatureBytesHex", "warrantDigestHex"])
    if warrant["present"] is not True or warrant["schema"] != WARRANT_SCHEMA:
        raise FixtureError(f"{path}.warrant: wrong schema or absent ACW")
    for field in ("warrantIdHex", "agentKeyIdHex", "delegatorKeyIdHex", "previousRevisionHex", "previousTreeHex", "proposalDigestHex", "policyDigestHex", "useKeyIdHex", "warrantDigestHex"):
        require_hex(warrant[field], f"{path}.warrant.{field}", 48)
    require_hex(warrant["repositoryIdHex"], f"{path}.warrant.repositoryIdHex", 16)
    require_hex(warrant["runIdHex"], f"{path}.warrant.runIdHex")
    require_hex(warrant["delegationIdHex"], f"{path}.warrant.delegationIdHex", 48)
    nonce_len = len(require_hex(warrant["nonceHex"], f"{path}.warrant.nonceHex")) // 2
    if not 16 <= nonce_len <= 64:
        raise FixtureError(f"{path}.warrant.nonceHex: outside 16..64 byte bound")
    validate_paths(warrant["paths"], f"{path}.warrant.paths")
    require_int(warrant["actionCode"], f"{path}.warrant.actionCode")
    require_int(warrant["notBefore"], f"{path}.warrant.notBefore")
    require_int(warrant["expiry"], f"{path}.warrant.expiry")
    require_int(warrant["maximumOneUseWindow"], f"{path}.warrant.maximumOneUseWindow")
    require_hex(warrant["signedAcwBytesHex"], f"{path}.warrant.signedAcwBytesHex")
    require_hex(warrant["deviceSignatureBytesHex"], f"{path}.warrant.deviceSignatureBytesHex")

    authorization = bundle["authorization"]
    require_keys(authorization, f"{path}.authorization", ["signedActionBytesHex", "action", "signerKeyIdHex", "signature", "delegationIdHex", "delegationBytesHex", "decision", "reasonSet", "authorizationDigestHex"])
    require_hex(authorization["signedActionBytesHex"], f"{path}.authorization.signedActionBytesHex")
    require_hex(authorization["signerKeyIdHex"], f"{path}.authorization.signerKeyIdHex", 48)
    require_hex(authorization["delegationIdHex"], f"{path}.authorization.delegationIdHex", 48)
    require_hex(authorization["delegationBytesHex"], f"{path}.authorization.delegationBytesHex")
    require_hex(authorization["authorizationDigestHex"], f"{path}.authorization.authorizationDigestHex", 48)

    integration = bundle["integration"]
    require_keys(integration, f"{path}.integration", ["mergeEngineId", "mergeEngineVersion", "maximalBasesHex", "baseTreeHex", "mainTreeHex", "sourceTreeHex", "conflictSet", "integratedTreeHex", "integratedResultIdHex", "integrationDigestHex"])
    for field in ("baseTreeHex", "mainTreeHex", "sourceTreeHex", "integratedTreeHex", "integratedResultIdHex", "integrationDigestHex"):
        require_hex(integration[field], f"{path}.integration.{field}", 48)
    _hex_list(integration["maximalBasesHex"], f"{path}.integration.maximalBasesHex", 48)
    if integration["conflictSet"] != []:
        raise FixtureError(f"{path}.integration.conflictSet: positive-shape corpus carries no conflicts")

    durability = bundle["durability"]
    require_keys(durability, f"{path}.durability", ["operationIdHex", "operationPosition", "objectIdsHex", "appendReceipt", "generationReceipt", "dataSync", "directorySync", "stagedRereadHex", "publishedRereadHex", "durabilityDigestHex"])
    require_hex(durability["operationIdHex"], f"{path}.durability.operationIdHex", 48)
    require_int(durability["operationPosition"], f"{path}.durability.operationPosition")
    _hex_list(durability["objectIdsHex"], f"{path}.durability.objectIdsHex", 48)
    require_hex(durability["stagedRereadHex"], f"{path}.durability.stagedRereadHex", 48)
    require_hex(durability["publishedRereadHex"], f"{path}.durability.publishedRereadHex", 48)
    require_hex(durability["durabilityDigestHex"], f"{path}.durability.durabilityDigestHex", 48)

    publication = bundle["publication"]
    require_keys(publication, f"{path}.publication", ["kind", "targetRef", "beforeGitHeadHex", "afterGitCommitHex", "gitTreeHex", "ordinalHeadHex", "mappingRecordHex", "publicationReceipt", "witnessRequirement", "witnessResults", "publicationDigestHex"])
    for field in ("beforeGitHeadHex", "afterGitCommitHex", "gitTreeHex"):
        require_hex(publication[field], f"{path}.publication.{field}", 32)
    for field in ("ordinalHeadHex", "mappingRecordHex", "publicationDigestHex"):
        require_hex(publication[field], f"{path}.publication.{field}", 48)

    capsule = bundle["capsule"]
    require_keys(capsule, f"{path}.capsule", ["kind", "manifestBytesHex", "manifestHashHex", "bytesHex", "capsuleDigestHex", "requestedProfile", "sections"])
    if capsule["kind"] != 2 or capsule["requestedProfile"] != "pqvcs-profile-strict-v1":
        raise FixtureError(f"{path}.capsule: wrong kind or requested profile")
    require_hex(capsule["manifestBytesHex"], f"{path}.capsule.manifestBytesHex")
    require_hex(capsule["manifestHashHex"], f"{path}.capsule.manifestHashHex", 48)
    require_hex(capsule["capsuleDigestHex"], f"{path}.capsule.capsuleDigestHex", 48)
    capsule_bytes = bytes.fromhex(require_hex(capsule["bytesHex"], f"{path}.capsule.bytesHex"))
    decoded = decode_capsule(capsule_bytes)
    if len(capsule["sections"]) != 12:
        raise FixtureError(f"{path}.capsule.sections: expected 12 projections")
    for index, row in enumerate(capsule["sections"], 1):
        require_keys(row, f"{path}.capsule.sections[{index - 1}]", ["section", "name", "itemsHex"])
        if row["section"] != index or row["name"] != SECTION_NAMES[index - 1]:
            raise FixtureError(f"{path}.capsule.sections[{index - 1}]: wrong section projection")
        if not isinstance(row["itemsHex"], list):
            raise FixtureError(f"{path}.capsule.sections[{index - 1}].itemsHex: expected list")
        for item in row["itemsHex"]:
            require_hex(item, f"{path}.capsule.sections[{index - 1}].itemsHex[]")
    if len(decoded["sections"]) != 12:
        raise FixtureError(f"{path}.capsule.bytesHex: decoded section count mismatch")

    result = bundle["result"]
    require_keys(result, f"{path}.result", ["accepted", "code", "firstFailedField", "orthogonalVerifierStatus", "missingDependencies", "digests"])
    require_keys(result["digests"], f"{path}.result.digests", DIGEST_DOMAINS)
    for name in DIGEST_DOMAINS:
        require_hex(result["digests"][name], f"{path}.result.digests.{name}", 48)


def validate_positive_bindings(bundle: Mapping[str, Any], path: str = "positive.bundle") -> None:
    """Validate positive-only cross-record pins and computable digest pins."""
    header = bundle["header"]
    repository = bundle["repository"]
    proposal = bundle["proposal"]
    policy = bundle["policy"]
    warrant = bundle["warrant"]
    authorization = bundle["authorization"]
    integration = bundle["integration"]
    durability = bundle["durability"]
    publication = bundle["publication"]
    capsule = bundle["capsule"]
    result = bundle["result"]

    def equal(actual: Any, wanted: Any, field: str) -> None:
        if actual != wanted:
            raise FixtureError(f"{path}.{field}: positive binding mismatch")

    equal(repository["repositoryIdHex"], header["repositoryIdHex"], "repository.repositoryIdHex")
    equal(warrant["repositoryIdHex"], header["repositoryIdHex"], "warrant.repositoryIdHex")
    equal(warrant["runIdHex"], proposal["agentRunIdHex"], "warrant.runIdHex")
    equal(warrant["delegationIdHex"], proposal["delegationIdHex"], "warrant.delegationIdHex")
    equal(warrant["paths"], proposal["paths"], "warrant.paths")
    equal(warrant["previousRevisionHex"], repository["previous"]["revisionHex"], "warrant.previousRevisionHex")
    equal(warrant["previousTreeHex"], repository["previous"]["treeHex"], "warrant.previousTreeHex")
    equal(warrant["proposalDigestHex"], proposal["proposalDigestHex"], "warrant.proposalDigestHex")
    equal(warrant["policyDigestHex"], policy["policyDigestHex"], "warrant.policyDigestHex")
    equal(warrant["policyEpoch"], policy["epoch"], "warrant.policyEpoch")
    use_key = hashlib.sha384(
        bytes.fromhex(header["repositoryIdHex"])
        + bytes.fromhex(warrant["warrantIdHex"])
        + bytes.fromhex(warrant["proposalDigestHex"])
    ).hexdigest()
    equal(use_key, warrant["useKeyIdHex"], "warrant.useKeyIdHex")
    equal(authorization["delegationIdHex"], proposal["delegationIdHex"], "authorization.delegationIdHex")
    equal(authorization["action"]["agentRunIdHex"], proposal["agentRunIdHex"], "authorization.action.agentRunIdHex")
    equal(authorization["action"]["paths"], proposal["paths"], "authorization.action.paths")
    equal(integration["baseTreeHex"], repository["previous"]["treeHex"], "integration.baseTreeHex")
    equal(integration["integratedResultIdHex"], proposal["changeIdHex"], "integration.integratedResultIdHex")
    equal(publication["ordinalHeadHex"], integration["integratedResultIdHex"], "publication.ordinalHeadHex")
    equal(publication["mappingRecordHex"], repository["gitObservation"]["mappingRecordHex"], "publication.mappingRecordHex")
    if result["accepted"] is not True or result["code"] != "OK" or result["missingDependencies"] != []:
        raise FixtureError(f"{path}.result: positive result is not accepted and complete")

    policy_bytes = bytes.fromhex(policy["bytesHex"])
    equal(hashlib.sha384(policy_bytes).hexdigest(), policy["policyDigestHex"], "policy.policyDigestHex")
    manifest = bytes.fromhex(capsule["manifestBytesHex"])
    capsule_bytes = bytes.fromhex(capsule["bytesHex"])
    equal(hashlib.sha384(manifest).hexdigest(), capsule["manifestHashHex"], "capsule.manifestHashHex")
    equal(hashlib.sha384(capsule_bytes).hexdigest(), capsule["capsuleDigestHex"], "capsule.capsuleDigestHex")
    decoded = decode_capsule(capsule_bytes)
    equal(decoded["manifest"], manifest, "capsule decoded manifest")
    equal(decoded["manifestHash"].hex(), capsule["manifestHashHex"], "capsule decoded manifest hash")
    for index, row in enumerate(capsule["sections"], 1):
        projected = [bytes.fromhex(item) for item in row["itemsHex"]]
        equal(projected, decoded["sections"][index - 1]["items"], f"capsule.sections[{index - 1}].itemsHex")
    equal(result["digests"]["policyDigest"], policy["policyDigestHex"], "result.digests.policyDigest")
    equal(result["digests"]["capsuleDigest"], capsule["capsuleDigestHex"], "result.digests.capsuleDigest")


def load_fixture(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    data = strict_json(raw, str(path))
    if raw != canonical_json(data):
        raise FixtureError(f"{path}: fixture bytes are not deterministic canonical JSON")
    validate_shape(data, str(path))
    return data


def load_corpus(directory: Path) -> dict[str, dict[str, Any]]:
    manifest_path = directory / "manifest.json"
    manifest_raw = manifest_path.read_bytes()
    manifest = strict_json(manifest_raw, str(manifest_path))
    if manifest_raw != canonical_json(manifest):
        raise FixtureError(f"{manifest_path}: manifest bytes are not deterministic canonical JSON")
    require_keys(manifest, str(manifest_path), ["schema", "status", "proofSchema", "warrantSchema", "digestAlgorithm", "digestDomains", "recordOrder", "resourceBounds", "baseFixture", "fixtures", "refusalCodes"])
    if manifest["schema"] != MANIFEST_SCHEMA or manifest["proofSchema"] != PROOF_SCHEMA or manifest["warrantSchema"] != WARRANT_SCHEMA:
        raise FixtureError(f"{manifest_path}: wrong schema pins")
    if manifest["digestAlgorithm"] != "SHA-384" or manifest["digestDomains"] != DIGEST_DOMAINS or manifest["recordOrder"] != RECORD_ORDER:
        raise FixtureError(f"{manifest_path}: digest domain or record order mismatch")

    fixtures: dict[str, dict[str, Any]] = {}
    rows = manifest["fixtures"]
    if not isinstance(rows, list) or not rows:
        raise FixtureError("manifest.fixtures: expected nonempty list")
    for row in rows:
        require_keys(row, "manifest.fixtures[]", ["id", "path", "kind", "expectedCode", "mutationField"])
        fixture = load_fixture(directory / row["path"])
        meta = fixture["fixture"]
        if meta["id"] != row["id"] or row["path"] != row["id"] + ".json":
            raise FixtureError(f"{row['path']}: fixture id/path mismatch")
        if meta["kind"] != row["kind"] or meta["expected"]["code"] != row["expectedCode"]:
            raise FixtureError(f"{row['path']}: expected outcome mismatch")
        fixtures[row["id"]] = fixture

    base_id = manifest["baseFixture"]
    if base_id not in fixtures:
        raise FixtureError("manifest: missing base fixture")
    validate_positive_bindings(fixtures[base_id]["bundle"])
    base_bundle = fixtures[base_id]["bundle"]
    for row in rows:
        fixture = fixtures[row["id"]]
        meta = fixture["fixture"]
        if row["kind"] == "positive":
            if row["mutationField"] is not None or meta["mutation"] is not None:
                raise FixtureError(f"{row['path']}: positive carries a mutation")
            continue
        diffs = leaf_diffs(base_bundle, fixture["bundle"], "bundle")
        if diffs != [row["mutationField"]]:
            raise FixtureError(f"{row['path']}: one-field mutation mismatch {diffs!r}")
        if meta["base"] != base_id or not isinstance(meta["mutation"], Mapping) or meta["mutation"]["field"] != row["mutationField"]:
            raise FixtureError(f"{row['path']}: mutation metadata mismatch")
        if meta["expected"]["accepted"] is not False or not meta["expected"]["code"].startswith(("ERR_PCC_", "ERR_ACW_")):
            raise FixtureError(f"{row['path']}: mutant does not map to a stable refusal code")
    positive = fixtures[base_id]["fixture"]
    if positive["expected"]["accepted"] is not True or positive["expected"]["code"] != "OK":
        raise FixtureError("positive fixture does not expect acceptance")
    return fixtures
