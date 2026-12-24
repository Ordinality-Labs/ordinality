#!/usr/bin/env python3
"""Generate the pinned DF-09 verifier manifest without production codecs.

The structural positives come from the independent Python expression encoder
used by task 6.4.  Cryptographic positives are signed through the approved
AWS-LC primitive-boundary helper with ephemeral test keys; private keys never
leave the helper process and are not part of the committed corpus.  The output
manifest is the pinned artifact consumed by ``full_verifier.py``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, MutableSequence, Sequence
from pathlib import Path
from typing import Any

try:
    from docs.m4 import (
        python_reader,
        python_replay,
        python_trust,
        test_python_reader as reader_vectors,
        test_python_replay as replay_vectors,
        test_python_trust as trust_vectors,
    )
except ModuleNotFoundError:
    import python_reader
    import python_replay
    import python_trust
    import test_python_reader as reader_vectors
    import test_python_replay as replay_vectors
    import test_python_trust as trust_vectors

SCHEMA = "m4-df09-verifier-manifest/v1"
GENERATOR = "docs/m4/df09_vector_generator.py"
STRUCTURAL_SEED = "m4-df09-structural-v1"
REPLAY_SEED = "m4-df09-replay-v1"
KEY_NOTE = "ephemeral AWS-LC test key; only the pinned public key and signature are corpus inputs"

RESERVED_NAMES = (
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
UNALLOCATED_NAMES = (
    "review-comments",
    "artifact-provenance-ref",
    "namespace-event",
)


def sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def mutate(data: bytes, offset: int, xor: int = 1) -> bytes:
    out = bytearray(data)
    out[offset] ^= xor
    return bytes(out)


def decode_error(data: bytes) -> python_reader.DecodeError:
    try:
        python_reader.decode_any(data)
    except python_reader.DecodeError as exc:
        return exc
    raise AssertionError("generated negative unexpectedly decodes")


def decode_positive(case_id: str, record_type: str, data: bytes) -> dict[str, Any]:
    return {
        "id": case_id,
        "family": "decode-positive",
        "recordType": record_type,
        "bytesHex": data.hex(),
        "byteLength": len(data),
        "sha384": sha384(data),
        "input": {
            "builder": "docs/m4/test_python_reader.py expression encoder",
            "seed": STRUCTURAL_SEED,
            "hashAlgorithm": "SHA-384",
            "endian": "big",
        },
        "expect": {"status": "accepted", "reencode": "byte-exact"},
    }


def decode_negative(case_id: str, record_type: str, data: bytes, mutation: Mapping[str, Any]) -> dict[str, Any]:
    exc = decode_error(data)
    return {
        "id": case_id,
        "family": "decode-negative",
        "recordType": record_type,
        "bytesHex": data.hex(),
        "byteLength": len(data),
        "sha384": sha384(data),
        "input": {"seed": STRUCTURAL_SEED, "hashAlgorithm": "SHA-384"},
        "mutation": dict(mutation),
        "expect": {"status": "rejected", "error": exc.kind, "field": exc.field, "offset": exc.offset},
    }


def replay_expect_error(exc: python_replay.ReplayError) -> dict[str, Any]:
    return {
        "status": "rejected",
        "family": exc.family,
        "error": exc.kind,
        "position": exc.position,
        "offset": exc.offset,
    }


def pins_plain(obj: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in obj.__dict__.items():
        if isinstance(value, bytes):
            out[key] = value.hex()
        elif isinstance(value, tuple):
            out[key] = [x.hex() if isinstance(x, bytes) else x for x in value]
        else:
            out[key] = value
    return out


def entry_plain(entry: python_replay.PrefixEntry) -> dict[str, Any]:
    return {
        "envelopeHex": entry.envelope.hex(),
        "payloadHex": entry.payload.hex(),
        "signatureHex": entry.signature.hex(),
        "generatedPolicyOutput": entry.generated_policy_output,
    }


def object_id_plain(item: tuple[bytes, bytes]) -> dict[str, str]:
    return {"algorithm": item[0].decode("ascii"), "digest": item[1].hex()}


def merge_facts_plain(facts: python_replay.MergeFacts) -> dict[str, Any]:
    return {
        "repo": facts.repo.hex(),
        "actualHead": facts.actual_head.hex(),
        "source": facts.source.hex(),
        "recomputedBases": [x.hex() for x in facts.recomputed_bases],
        "policyID": facts.policy_id.hex(),
        "resolutionIDs": [object_id_plain(x) for x in facts.resolution_ids],
        "resultTreeID": object_id_plain(facts.result_tree_id),
        "engineID": facts.engine_id.decode("ascii"),
        "engineVersion": facts.engine_version,
    }


def add_structural_cases(cases: MutableSequence[dict[str, Any]]) -> None:
    positives = reader_vectors.positive_vectors()
    for record_type in sorted(positives):
        data = positives[record_type]
        positive_id = f"decode-positive/{record_type}"
        cases.append(decode_positive(positive_id, record_type, data))

        tag_mutant = mutate(data, 0)
        cases.append(
            decode_negative(
                f"decode-negative/{record_type}/tag-single-field",
                record_type,
                tag_mutant,
                {
                    "kind": "single-field",
                    "base": positive_id,
                    "field": "tag",
                    "offset": 0,
                    "operation": "xor-first-tag-byte-0x01",
                    "description": "one byte in the exact NUL-terminated tag field is mutated",
                },
            )
        )

        truncated = data[:-1]
        cases.append(
            decode_negative(
                f"decode-negative/{record_type}/valid-prefix-truncation",
                record_type,
                truncated,
                {
                    "kind": "truncation",
                    "base": positive_id,
                    "truncateTo": len(truncated),
                    "description": "the final byte is removed, leaving a valid prefix of the positive vector",
                },
            )
        )

    capsule = positives["capsule/v1"]
    kind_offset = python_replay.field_offset("capsule/v1", capsule, "kind")
    inactive = bytearray(capsule)
    inactive[kind_offset] = 1
    cases.append(
        decode_negative(
            "decode-negative/capsule-v1/inactive-kind-1",
            "capsule/v1",
            bytes(inactive),
            {
                "kind": "single-field",
                "base": "decode-positive/capsule/v1",
                "field": "kind",
                "offset": kind_offset,
                "operation": "set-kind-1",
                "description": "registered capsule kind 1 is reserved but inactive; only kind 2 is admitted",
            },
        )
    )

    agentrun = positives["agentrun/v1"]
    agentrun_kind_offset = python_replay.field_offset("agentrun/v1", agentrun, "kind")
    extended = bytearray(agentrun)
    extended[agentrun_kind_offset] = 4
    cases.append(
        decode_negative(
            "decode-negative/agentrun-v1/extended-kind-4",
            "agentrun/v1",
            bytes(extended),
            {
                "kind": "single-field",
                "base": "decode-positive/agentrun/v1",
                "field": "kind",
                "offset": agentrun_kind_offset,
                "operation": "set-kind-4",
                "description": "extended agentrun outcome kinds are companion-gated in M4",
            },
        )
    )


def add_refusal_cases(cases: MutableSequence[dict[str, Any]]) -> None:
    for name in RESERVED_NAMES + UNALLOCATED_NAMES:
        data = b"pqvcs/" + name.encode("ascii") + b"\0"
        exc = decode_error(data)
        cases.append(
            {
                "id": f"refusal/{name}",
                "family": "reserved-refusal",
                "recordType": name,
                "bytesHex": data.hex(),
                "byteLength": len(data),
                "sha384": sha384(data),
                "input": {"seed": STRUCTURAL_SEED, "name": name},
                "mutation": {"kind": "reserved-or-unallocated-name", "description": "exact registered-but-inactive or unallocated wire name"},
                "expect": {"status": "rejected", "error": exc.kind, "field": exc.field, "offset": exc.offset},
            }
        )
    positives = reader_vectors.positive_vectors()
    for record_type in sorted(python_reader.FORMATS):
        activation = str(python_reader.FORMATS[record_type].get("activation", ""))
        kind_dependent = "kind 3" in activation or "kind 2 only" in activation
        if activation != "core" and not kind_dependent:
            data = positives[record_type]
            cases.append(
                {
                    "id": f"admission-refusal/{record_type}",
                    "family": "admission-refusal",
                    "recordType": record_type,
                    "bytesHex": data.hex(),
                    "byteLength": len(data),
                    "sha384": sha384(data),
                    "input": {"seed": STRUCTURAL_SEED, "activation": activation, "baseVector": f"decode-positive/{record_type}"},
                    "mutation": {"kind": "inactive-profile", "description": "registered format is not active for M4 admission"},
                    "expect": {"status": "rejected", "error": "NotEnabled", "field": "tag", "offset": 0},
                }
            )


def add_crypto_cases(cases: MutableSequence[dict[str, Any]], keys: dict[str, dict[str, str]], boundary: python_trust.SubprocessPrimitiveBoundary) -> dict[str, bytes]:
    root = boundary.generate_ephemeral_key("composite")
    log = boundary.generate_ephemeral_key("strict")
    enrollment_key = boundary.generate_ephemeral_key("strict")
    for name, generated in (("root-composite", root), ("log-strict", log), ("identity-strict", enrollment_key)):
        keys[name] = {
            "name": name,
            "typedPublicKeyHex": generated["typedkey"].hex(),
            "keyIDHex": generated["keyid"].hex(),
            "algorithmHex": generated["alg"].hex(),
            "provenance": KEY_NOTE,
        }

    # A strict signed enrollment doubles as the primitive signature positive.
    lineage = bytes([0x71]) * 16
    enrollment = replay_vectors.identity_payload(
        enrollment_key["keyid"],
        lineage,
        1,
        2,
        0,
        enrollment_key["keyid"],
        new_typed_key=enrollment_key["typedkey"],
    )
    enrollment_sig = boundary.sign_ephemeral(enrollment_key["keyid"], enrollment)
    signed_base = {
        "family": "signed-record",
        "recordType": "identity/v2",
        "payloadHex": enrollment.hex(),
        "signatureAlgorithmHex": enrollment_sig["alg"].hex(),
        "signatureHex": enrollment_sig["signature"].hex(),
        "signerKeyRef": "identity-strict",
        "input": {"seed": REPLAY_SEED, "keyRef": "identity-strict", "hashAlgorithm": "SHA-384"},
    }
    cases.append({**signed_base, "id": "signed-positive/identity-v2-enrollment", "expect": {"status": "verified"}})
    bad_sig = mutate(enrollment_sig["signature"], len(enrollment_sig["signature"]) - 1)
    cases.append(
        {
            **signed_base,
            "id": "signed-negative/identity-v2-enrollment/signature-byte",
            "signatureHex": bad_sig.hex(),
            "mutation": {
                "kind": "single-field",
                "base": "signed-positive/identity-v2-enrollment",
                "field": "detached-signature",
                "offset": len(bad_sig) - 1,
                "operation": "xor-final-signature-byte-0x01",
                "description": "one byte of the detached ML-DSA signature is mutated",
            },
            "expect": {"status": "invalid"},
        }
    )

    # Complete certificate chain and checkpoint signed through AWS-LC.
    root_id = python_trust.key_id_for_typed_key(boundary, root["typedkey"])
    log_id = python_trust.key_id_for_typed_key(boundary, log["typedkey"])
    cert = trust_vectors.certificate_payload(root_id, log_id, log["typedkey"], root_profile=python_reader.PROFILE_DEFAULT_ID)
    root_message = boundary.digest("sha384", python_trust.rootdigest_v2(1, cert))
    root_sig = boundary.sign_ephemeral(root["keyid"], root_message)
    package = trust_vectors.cert_package(cert, root_sig["alg"], b"", root_sig["signature"])
    cert_base = {
        "family": "certificate-package",
        "packageHex": package.hex(),
        "rootKeys": {root_id.hex(): "root-composite"},
        "input": {"seed": REPLAY_SEED, "rootKeyRef": "root-composite", "logKeyRef": "log-strict"},
    }
    cases.append({**cert_base, "id": "certificate-positive/logkeycert-v2-chain", "expect": {"status": "verified"}})
    bad_package_sig = mutate(package, len(package) - 1)
    cases.append(
        {
            **cert_base,
            "id": "certificate-negative/logkeycert-v2-chain/root-signature-byte",
            "packageHex": bad_package_sig.hex(),
            "mutation": {
                "kind": "single-field",
                "base": "certificate-positive/logkeycert-v2-chain",
                "field": "root-signature",
                "offset": len(package) - 1,
                "operation": "xor-final-package-byte-0x01",
                "description": "one byte of the root authorizer signature is mutated",
            },
            "expect": {"status": "invalid"},
        }
    )

    cert_id = boundary.digest("sha384", cert)
    log_components = python_trust.component_key_ids(boundary, python_trust.parse_typed_public_key(log["typedkey"]))
    checkpoint = trust_vectors.checkpoint_payload(trust_vectors.sh_strict(log_components[0]), cert_id=cert_id)
    checkpoint_sig = boundary.sign_ephemeral(log["keyid"], checkpoint)
    checkpoint_base = {
        "family": "checkpoint",
        "payloadHex": checkpoint.hex(),
        "signatureAlgorithmHex": checkpoint_sig["alg"].hex(),
        "signatureHex": checkpoint_sig["signature"].hex(),
        "certificatePackageHex": package.hex(),
        "rootKeys": {root_id.hex(): "root-composite"},
        "input": {"seed": REPLAY_SEED, "certificate": "certificate-positive/logkeycert-v2-chain"},
    }
    cases.append({**checkpoint_base, "id": "checkpoint-positive/checkpoint-v2-chain", "expect": {"status": "verified"}})
    bad_checkpoint_sig = mutate(checkpoint_sig["signature"], len(checkpoint_sig["signature"]) - 1)
    cases.append(
        {
            **checkpoint_base,
            "id": "checkpoint-negative/checkpoint-v2-chain/signature-byte",
            "signatureHex": bad_checkpoint_sig.hex(),
            "mutation": {
                "kind": "single-field",
                "base": "checkpoint-positive/checkpoint-v2-chain",
                "field": "detached-signature",
                "offset": len(bad_checkpoint_sig) - 1,
                "operation": "xor-final-signature-byte-0x01",
                "description": "one byte of the checkpoint log signature is mutated",
            },
            "expect": {"status": "invalid"},
        }
    )
    return {"enrollment": enrollment, "enrollmentSignature": enrollment_sig["signature"], "lineage": lineage}


def add_replay_cases(cases: MutableSequence[dict[str, Any]], boundary: python_trust.SubprocessPrimitiveBoundary, identity_material: Mapping[str, bytes], key_rows: Sequence[Mapping[str, str]]) -> None:
    # Prefix chaining positive and a pin/prefix negative.
    payloads = [replay_vectors.rootdigest_payload(3, b"alpha"), replay_vectors.rootdigest_payload(3, b"beta")]
    entries = replay_vectors.prefix_entries(payloads)
    pins = python_replay.PrefixPins(replay_vectors.DOMAIN, replay_vectors.JOURNAL, replay_vectors.REPO)
    outcome = python_replay.replay_prefix(entries, boundary, pins=pins)
    cases.append(
        {
            "id": "prefix-positive/two-entry-chain",
            "family": "prefix",
            "entries": [entry_plain(x) for x in entries],
            "pins": pins_plain(pins),
            "input": {"seed": REPLAY_SEED, "payloads": ["alpha", "beta"], "hashAlgorithm": "SHA-384"},
            "expectedOutcome": outcome.plain(),
            "expect": {"status": "accepted"},
        }
    )
    bad_entries = list(entries)
    bad_env = mutate(entries[1].envelope, python_replay.field_offset("envelope/v2", entries[1].envelope, "prevEntryHash"))
    bad_entries[1] = python_replay.PrefixEntry(bad_env, entries[1].payload, entries[1].signature, entries[1].generated_policy_output)
    try:
        python_replay.replay_prefix(bad_entries, boundary, pins=pins)
        raise AssertionError("prefix negative unexpectedly passed")
    except python_replay.ReplayError as exc:
        negative_expect = replay_expect_error(exc)
    cases.append(
        {
            "id": "prefix-negative/two-entry-chain/prev-hash",
            "family": "prefix",
            "entries": [entry_plain(x) for x in bad_entries],
            "pins": pins_plain(pins),
            "input": {"seed": REPLAY_SEED},
            "mutation": {
                "kind": "single-field",
                "base": "prefix-positive/two-entry-chain",
                "field": "prevEntryHash",
                "offset": python_replay.field_offset("envelope/v2", entries[1].envelope, "prevEntryHash"),
                "operation": "xor-prevEntryHash-byte-0x01",
                "description": "the second envelope no longer chains to the first envelope hash",
            },
            "expect": negative_expect,
        }
    )

    # Enrollment-only identity lifecycle with a genuine AWS-LC signature.
    enrollment = identity_material["enrollment"]
    enrollment_sig = identity_material["enrollmentSignature"]
    typed = bytes.fromhex(next(row["typedPublicKeyHex"] for row in key_rows if row["name"] == "identity-strict"))
    pins_identity = python_replay.IdentityPins(replay_vectors.DOMAIN, replay_vectors.IDENTITY_LOG, epoch=0)
    replayer = python_replay.IdentityReplayer(boundary, [typed], pins=pins_identity)
    identity_outcome = replayer.replay([python_replay.SignedRecordInput(enrollment, enrollment_sig)])
    identity_base = {
        "family": "identity",
        "records": [{"payloadHex": enrollment.hex(), "signatureHex": enrollment_sig.hex(), "atMs": 0}],
        "typedKeyRefs": ["identity-strict"],
        "verifySignatures": True,
        "pins": pins_plain(pins_identity),
        "input": {"seed": REPLAY_SEED, "keyRef": "identity-strict"},
    }
    cases.append({**identity_base, "id": "identity-positive/enrollment", "expectedOutcome": identity_outcome.plain(), "expect": {"status": "accepted"}})
    bad_identity_sig = mutate(enrollment_sig, len(enrollment_sig) - 1)
    try:
        replayer.replay([python_replay.SignedRecordInput(enrollment, bad_identity_sig)])
        raise AssertionError("identity negative unexpectedly passed")
    except python_replay.ReplayError as exc:
        identity_negative_expect = replay_expect_error(exc)
    bad_record = dict(identity_base["records"][0])
    bad_record["signatureHex"] = bad_identity_sig.hex()
    cases.append(
        {
            **identity_base,
            "id": "identity-negative/enrollment/signature-byte",
            "records": [bad_record],
            "mutation": {
                "kind": "single-field",
                "base": "identity-positive/enrollment",
                "field": "detached-signature",
                "offset": len(bad_identity_sig) - 1,
                "operation": "xor-final-signature-byte-0x01",
                "description": "the enrollment self-signature is invalid",
            },
            "expect": identity_negative_expect,
        }
    )

    # Exact merge comparison positive/negative.
    merge_record = replay_vectors.merge_record_payload()
    facts = replay_vectors.merge_facts()
    merge_outcome = python_replay.replay_merge(merge_record, facts)
    merge_base = {
        "family": "merge",
        "recordHex": merge_record.hex(),
        "facts": merge_facts_plain(facts),
        "input": {"seed": REPLAY_SEED, "engine": facts.engine_id.decode("ascii"), "engineVersion": facts.engine_version},
    }
    cases.append({**merge_base, "id": "merge-positive/exact-record", "expectedOutcome": merge_outcome.plain(), "expect": {"status": "accepted"}})
    wrong_facts = python_replay.MergeFacts(**{**facts.__dict__, "result_tree_id": (b"sha384", bytes([0x96]) * 48)})
    try:
        python_replay.replay_merge(merge_record, wrong_facts)
        raise AssertionError("merge negative unexpectedly passed")
    except python_replay.ReplayError as exc:
        merge_negative_expect = replay_expect_error(exc)
    cases.append(
        {
            **merge_base,
            "id": "merge-negative/exact-record/result-tree-oracle",
            "facts": merge_facts_plain(wrong_facts),
            "mutation": {
                "kind": "oracle-mismatch",
                "base": "merge-positive/exact-record",
                "field": "resultTree",
                "description": "independent merge oracle result tree differs from the record claim",
            },
            "expect": merge_negative_expect,
        }
    )

    # Redaction lifecycle positive/negative.
    original_digest = hashlib.sha384(b"original-object").digest()
    original_header = (b"sha384", bytes([0x61]) * 48)
    first = replay_vectors.redaction_payload(original_digest, 1, 1, rows=(replay_vectors.copy_row(0x80, 0),))
    first_digest = hashlib.sha384(first).digest()
    second = replay_vectors.redaction_payload(
        original_digest, 2, 1, prev_status=first_digest, auth_ref=first_digest, rows=(replay_vectors.copy_row(0x80, 1),)
    )
    marker = replay_vectors.redacted_payload(original_digest, 1, first_digest, original_header_digest=original_header[1])
    original_headers = {original_digest.hex(): object_id_plain(original_header)}
    redaction_replayer = python_replay.RedactionReplayer(boundary, original_headers={original_digest: original_header})
    redaction_outcome = redaction_replayer.replay([first, second, marker])
    redaction_base = {
        "family": "redaction",
        "payloads": [first.hex(), second.hex(), marker.hex()],
        "originalHeaders": original_headers,
        "input": {"seed": REPLAY_SEED, "hashAlgorithm": "SHA-384"},
    }
    cases.append({**redaction_base, "id": "redaction-positive/authorized-lifecycle", "expectedOutcome": redaction_outcome.plain(), "expect": {"status": "accepted"}})
    bad_second = mutate(second, python_replay.field_offset("redaction/v1", second, "prevStatusDigest"))
    try:
        python_replay.RedactionReplayer(boundary, original_headers={original_digest: original_header}).replay([first, bad_second, marker])
        raise AssertionError("redaction negative unexpectedly passed")
    except python_replay.ReplayError as exc:
        redaction_negative_expect = replay_expect_error(exc)
    cases.append(
        {
            **redaction_base,
            "id": "redaction-negative/authorized-lifecycle/prev-status",
            "payloads": [first.hex(), bad_second.hex(), marker.hex()],
            "mutation": {
                "kind": "single-field",
                "base": "redaction-positive/authorized-lifecycle",
                "field": "prevStatusDigest",
                "offset": python_replay.field_offset("redaction/v1", second, "prevStatusDigest"),
                "operation": "xor-prevStatusDigest-byte-0x01",
                "description": "the second redaction status no longer chains to the first status digest",
            },
            "expect": redaction_negative_expect,
        }
    )



def canonical_case_hash(case: Mapping[str, Any]) -> str:
    encoded = json.dumps(case, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(encoded).hexdigest()


def build_conformance(cases: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    table_path = Path(__file__).with_name("approved-wire-table.json")
    table_raw = table_path.read_bytes()
    table = json.loads(table_raw.decode("utf-8"))
    formats = list(table.get("formats", [])) + list(table.get("supporting", []))
    supported = {}
    for row in sorted(formats, key=lambda item: str(item.get("id", "")).split(" ")[0]):
        record_type = str(row.get("id", "")).split(" ")[0]
        supported[record_type] = {
            "tagHex": str(row.get("tag", "")).encode("utf-8").decode("unicode_escape").encode("latin1").hex(),
            "activation": row.get("activation", ""),
            "carrier": row.get("carrier", ""),
            "enumSets": row.get("discr", ""),
            "canonicalRefusals": row.get("refusals", ""),
        }
    negative_mutations = {
        str(case["id"]): dict(case["mutation"])
        for case in cases
        if "mutation" in case
    }
    return {
        "wireTableSchema": table.get("schema", ""),
        "wireTableSha256": hashlib.sha256(table_raw).hexdigest(),
        "profiles": {
            "default": {"signatureAlgorithms": ["pqvcs-interim-MLDSA87-ECDSA-P384-SHA512", "id-MLDSA87-ECDSA-P384-SHA512"], "era": "m4-native-a"},
            "strict": {"signatureAlgorithms": ["ML-DSA-87"], "era": "m4-native-a"},
        },
        "eras": {
            "m4-native-a": {
                "ballot": "1A",
                "headerLength": 16,
                "headerHex": "50515643534c000100000000cb027352",
                "active": True,
            },
            "native-B-contingency": {"ballot": "1B", "headerLength": 17, "active": False},
        },
        "featureFloors": {
            "hashAlgorithms": ["sha384", "sha512"],
            "defaultNativeHash": "sha384",
            "integerEncoding": "big-endian",
            "allocationBoundMultipleOfInput": 8,
            "genericNestingDepthLimit": 32,
            "objectCeilingBytes": 268435456,
        },
        "supportedTags": supported,
        "reservedNames": list(RESERVED_NAMES),
        "unallocatedNames": list(UNALLOCATED_NAMES),
        "canonicalErrors": [str(row.get("name", "")) for row in table.get("errors", [])],
        "vectorHashAlgorithm": "SHA-384(canonical-case-json)",
        "vectorHashes": {str(case["id"]): canonical_case_hash(case) for case in cases},
        "negativeMutations": negative_mutations,
    }

def generate() -> dict[str, Any]:
    cases: MutableSequence[dict[str, Any]] = []
    keys: dict[str, dict[str, str]] = {}
    with python_trust.SubprocessPrimitiveBoundary() as boundary:
        agreement = boundary.agreement()
        add_structural_cases(cases)
        add_refusal_cases(cases)
        identity_material = add_crypto_cases(cases, keys, boundary)
        key_rows = [keys[name] for name in sorted(keys)]
        add_replay_cases(cases, boundary, identity_material, key_rows)
    return {
        "schema": SCHEMA,
        "generator": {
            "name": GENERATOR,
            "implementation": "independent Python; no production Rust parser, encoder or replay code",
            "structuralSeed": STRUCTURAL_SEED,
            "replaySeed": REPLAY_SEED,
            "primitiveBoundary": {
                "provider": agreement.provider,
                "providerVersion": agreement.provider_version,
                "sysVersion": agreement.sys_version,
                "backend": agreement.backend,
                "algorithms": sorted(x.decode("utf-8") for x in agreement.algorithms),
                "digests": sorted(agreement.digests),
                "hss": agreement.hss.decode("utf-8") if agreement.hss else None,
            },
        },
        "keyReferences": key_rows,
        "conformance": build_conformance(list(cases)),
        "cases": list(cases),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, nargs="?", default=Path(__file__).with_name("df09-vectors") / "manifest.json")
    args = parser.parse_args()
    manifest = generate()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.output} with {len(manifest['cases'])} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
