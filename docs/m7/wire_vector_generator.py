#!/usr/bin/env python3
"""Generate the pinned M7 epoch/protected-proof vector corpus.

The generator uses the approved AWS-LC boundary for real ML-DSA/composite
signatures.  Private key bytes never leave the boundary process; only public
keys, signatures and canonical objects are written to the manifest.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, Mapping, MutableMapping, Sequence

HERE = Path(__file__).resolve().parent
M4 = HERE.parent / "m4"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(M4))

import m7_wire as wire  # noqa: E402
import python_trust  # noqa: E402

ROOT = HERE.parent.parent
OUT = HERE / "wire-vectors" / "manifest.json"
LEGACY_PROOF = ROOT / "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp"


def hx(data: bytes) -> str:
    return data.hex()


def mutate(data: bytes, offset: int) -> bytes:
    out = bytearray(data)
    out[offset] ^= 1
    return bytes(out)


def obj(objects: MutableMapping[str, Mapping[str, object]], object_id: str, kind: str, data: bytes, **extra: object) -> None:
    objects[object_id] = {
        "id": object_id,
        "kind": kind,
        "byteLength": len(data),
        "sha256": hx(wire.sha256(data)),
        "sha384": hx(wire.sha384(data)),
        "bytesHex": hx(data),
        **extra,
    }


def key_metadata(boundary: python_trust.PrimitiveBoundary, generated: Mapping[str, bytes], profile: bytes) -> Mapping[str, object]:
    parsed = python_trust.parse_typed_public_key(generated["typedkey"])
    components = python_trust.component_key_ids(boundary, parsed)
    return {
        "keyID": hx(generated["keyid"]),
        "typedKey": hx(generated["typedkey"]),
        "algorithm": generated["alg"].decode("ascii"),
        "profile": profile.decode("ascii"),
        "componentKeyIDs": [hx(x) for x in components],
    }


def make_key(boundary: python_trust.PrimitiveBoundary, kind: str) -> Mapping[str, object]:
    generated = boundary.generate_ephemeral_key(kind)
    profile = wire.PROFILE_STRICT if kind == "strict" else wire.PROFILE_DEFAULT
    return {"generated": generated, "meta": key_metadata(boundary, generated, profile)}


def sign(boundary: python_trust.PrimitiveBoundary, key: Mapping[str, object], payload: bytes) -> Mapping[str, bytes]:
    return boundary.sign_ephemeral(bytes(key["generated"]["keyid"]), payload)


def make_rosters(strict_pairs: Sequence[tuple[Mapping[str, object], Mapping[str, object]]], profile: str, publication_log: bytes, origin: bytes) -> Dict[int, bytes]:
    rosters: Dict[int, bytes] = {}
    for epoch in (0, 1, 2):
        operators = []
        for index, pair in enumerate(strict_pairs, 1):
            note_version = 0
            if index == 4 and epoch >= 1:
                note_version = 1
            if index == 2 and epoch >= 2:
                note_version = 1
            note = f"c2sp-note-{profile}-op{index}-v{note_version}".encode("ascii")
            strict_key, monitor_key = pair
            strict_pk = bytes(strict_key["generated"]["typedkey"]) if profile == "strict" else b""
            monitor_pk = bytes(monitor_key["generated"]["typedkey"])
            operators.append(
                {
                    "operatorID": bytes([0xA0 + index]) + bytes(15),
                    "strictTypedPK": strict_pk,
                    "monitorTypedPK": monitor_pk,
                    "c2spNoteKeys": [note],
                    "quorum": 3,
                    "faultF": 1,
                }
            )
        rosters[epoch] = wire.encode_roster(epoch, operators, publication_log=publication_log, origin=origin)
    return rosters


def operator_ids() -> Sequence[bytes]:
    return [bytes([0xA0 + index]) + bytes(15) for index in range(1, 5)]


def make_witness_pair(
    epoch: int,
    roster: bytes,
    policy_id: bytes,
    policy_digest: bytes,
    origin: bytes,
    publication_root32: bytes,
    strict_head_digest: bytes,
    size: int,
    prior_receipt: bytes | None,
) -> tuple[bytes, bytes]:
    ids = operator_ids()
    policy_pin = {"policyID": policy_id, "policyDigest": policy_digest, "epoch": epoch, "version": epoch + 1}
    roster_pin = {"rosterDigest": wire.sha384(roster), "epoch": epoch, "quorum": 3, "faultF": 1, "operators": ids}
    publication_pin = {"origin": origin, "treeSize": size, "treeRoot": publication_root32, "strictHeads": [strict_head_digest]}
    request_id = f"m7-witness-request-{epoch}".encode("ascii")
    request = wire.encode_witness_request(
        request_id=request_id,
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
    )
    receipt = wire.encode_witness_receipt(
        request_bytes=request,
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
        counted_operators=ids[:3],
        signed_note=f"m7-c2sp-note-epoch-{epoch}".encode("ascii"),
        strict_items=[f"m7-strict-item-epoch-{epoch}".encode("ascii")],
        chain_link_evidence=[] if prior_receipt is None else [prior_receipt],
    )
    return request, receipt


def descriptor_entries(epoch: int, series: Mapping[str, Sequence[str]], objects: Mapping[str, Mapping[str, object]], strict_item: bytes) -> list[Mapping[str, object]]:
    def external(kind: str, index: int, object_id: str) -> Mapping[str, object]:
        data = bytes.fromhex(str(objects[object_id]["bytesHex"]))
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": b""}

    def inline(kind: str, index: int, data: bytes) -> Mapping[str, object]:
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": data}

    entries = [
        inline("anchor", 0, f"m7-anchor-epoch-{epoch}".encode("ascii")),
        external("request", 0, series["request"][0]),
        external("receipt", 0, series["receipt"][0]),
        inline("checkpoint", 0, f"m7-checkpoint-epoch-{epoch}".encode("ascii")),
        inline("strict-item", 0, strict_item),
        inline("git-mapping", 0, f"m7-git-mapping-epoch-{epoch}".encode("ascii")),
        inline("live-check", 0, f"m7-live-check-epoch-{epoch}".encode("ascii")),
    ]
    # The historical closure is explicit: every intervening policy release,
    # roster and transition is present once, contiguous from index zero in
    # epoch order.  Chain links retain each prior exact receipt needed to
    # replay continuity without contacting operators.
    for index, object_id in enumerate(series["policy-chain"]):
        entries.append(external("policy-chain", index, object_id))
    for index, object_id in enumerate(series["roster"]):
        entries.append(external("roster", index, object_id))
    for index, object_id in enumerate(series["transition"]):
        entries.append(external("transition", index, object_id))
    for index, object_id in enumerate(series["chain-link"]):
        entries.append(external("chain-link", index, object_id))
    return entries


def build() -> Mapping[str, object]:
    objects: Dict[str, Mapping[str, object]] = {}
    cases = []
    keys_public = {}
    legacy_bytes = LEGACY_PROOF.read_bytes()

    with python_trust.SubprocessPrimitiveBoundary() as boundary:
        strict_publisher = make_key(boundary, "strict")
        composite_publisher = make_key(boundary, "composite")
        strict_operator_pairs = [(make_key(boundary, "strict"), make_key(boundary, "strict")) for _ in range(4)]
        composite_operator_pairs = [(make_key(boundary, "composite"), make_key(boundary, "composite")) for _ in range(4)]
        keys_public = {
            "publisherStrict": strict_publisher["meta"],
            "publisherComposite": composite_publisher["meta"],
            "operatorsStrict": [[pair[0]["meta"], pair[1]["meta"]] for pair in strict_operator_pairs],
            "operatorsComposite": [[pair[0]["meta"], pair[1]["meta"]] for pair in composite_operator_pairs],
        }

        parsed_legacy = wire.split_pcc(legacy_bytes)
        policy_record = wire.record_by_kind(parsed_legacy["records"], 4)
        policy_bytes = wire.get_field(policy_record, 4).payload
        policy_digest = wire.canonical_policy_digest(policy_bytes)
        policy_id = wire.sha384(b"m7-vector-policy-id")
        team = bytes([0x11]) + bytes(15)
        scope = bytes([0x22]) + bytes(15)
        journal = bytes([0x33]) + bytes(15)
        repository = b"acme/widgets"
        target_log = bytes([0x44]) + bytes(15)
        publication_log = bytes([0x55]) + bytes(15)
        target = b"refs/heads/main"
        publication_record = wire.record_by_kind(parsed_legacy["records"], 9)
        ordinal_root48 = wire.get_field(publication_record, 6).payload
        publication_root32 = wire.sha256(b"m7-c2sp-publication-root")
        strict_head_digest = wire.sha384(b"m7-strict-native-head")
        origin = b"https://witness.example.invalid/log"

        for profile, publisher, operator_keys in (
            ("strict", strict_publisher, strict_operator_pairs),
            ("composite", composite_publisher, composite_operator_pairs),
        ):
            rosters = make_rosters(operator_keys, profile, publication_log, origin)
            requests: Dict[int, bytes] = {}
            receipts: Dict[int, bytes] = {}
            sizes = {0: 17, 1: 23, 2: 29}
            for epoch in (0, 1, 2):
                request, receipt = make_witness_pair(
                    epoch,
                    rosters[epoch],
                    policy_id,
                    policy_digest,
                    origin,
                    publication_root32,
                    strict_head_digest,
                    sizes[epoch],
                    None if epoch == 0 else receipts[epoch - 1],
                )
                requests[epoch] = request
                receipts[epoch] = receipt
                obj(objects, f"{profile}/roster/epoch{epoch}", "canonical-roster", rosters[epoch], profile=profile, epoch=epoch)
                obj(objects, f"{profile}/witness-request/epoch{epoch}", "witness-request", request, profile=profile, epoch=epoch)
                obj(objects, f"{profile}/witness-receipt/epoch{epoch}", "witness-receipt", receipt, profile=profile, epoch=epoch)

            transitions: Dict[int, tuple[bytes, bytes, bytes]] = {}
            previous_transition = wire.ZERO48
            for epoch in (1, 2):
                payload = wire.encode_transition_payload(
                    team=team,
                    target=target,
                    publication_log=publication_log,
                    origin=origin,
                    prior_policy_digest=policy_digest,
                    from_epoch=epoch - 1,
                    from_roster_digest=wire.sha384(rosters[epoch - 1]),
                    previous_transition=previous_transition,
                    to_epoch=epoch,
                    to_roster_digest=wire.sha384(rosters[epoch]),
                    next_roster_bytes=rosters[epoch],
                    last_old_size=sizes[epoch - 1],
                    last_old_root=ordinal_root48,
                    last_old_receipt=wire.sha384(receipts[epoch - 1]),
                    profile=wire.PROFILE_STRICT if profile == "strict" else wire.PROFILE_DEFAULT,
                    algorithm=bytes(publisher["generated"]["alg"]),
                    component_key_ids=[bytes.fromhex(x) for x in publisher["meta"]["componentKeyIDs"]],
                    domain=scope,
                    journal=journal,
                    repository=repository,
                    target_log=target_log,
                )
                signature = sign(boundary, publisher, payload)
                package = wire.encode_transition_package(
                    payload,
                    signature["alg"],
                    signature["signature"],
                    f"m7-authority-evidence-{profile}-{epoch}".encode("ascii"),
                    f"m7-policy-commit-{profile}-{epoch}".encode("ascii"),
                )
                transition_id = wire.sha384(payload)
                transitions[epoch] = (payload, package, transition_id)
                previous_transition = transition_id
                obj(objects, f"{profile}/transition-payload/epoch{epoch}", "transition-payload", payload, profile=profile, epoch=epoch, transitionID=hx(transition_id))
                obj(objects, f"{profile}/transition-package/epoch{epoch}", "transition-package", package, profile=profile, epoch=epoch, transitionID=hx(transition_id), signerKeyID=publisher["meta"]["keyID"])

            # A same-epoch fork is a fully signed alternative successor for
            # the identical cut.  It must conflict rather than replace the
            # first authorized transition.
            fork_roster = bytearray(rosters[1])
            note_at = bytes(fork_roster).find(f"c2sp-note-{profile}-op1".encode("ascii"))
            if note_at < 0:
                raise ValueError("fork note key not found")
            fork_roster[note_at + len(f"c2sp-note-{profile}-op")] = ord("9")
            fork_roster = bytes(fork_roster)
            fork_payload = wire.encode_transition_payload(
                team=team,
                target=target,
                publication_log=publication_log,
                origin=origin,
                prior_policy_digest=policy_digest,
                from_epoch=0,
                from_roster_digest=wire.sha384(rosters[0]),
                previous_transition=wire.ZERO48,
                to_epoch=1,
                to_roster_digest=wire.sha384(fork_roster),
                next_roster_bytes=fork_roster,
                last_old_size=sizes[0],
                last_old_root=ordinal_root48,
                last_old_receipt=wire.sha384(receipts[0]),
                profile=wire.PROFILE_STRICT if profile == "strict" else wire.PROFILE_DEFAULT,
                algorithm=bytes(publisher["generated"]["alg"]),
                component_key_ids=[bytes.fromhex(x) for x in publisher["meta"]["componentKeyIDs"]],
                domain=scope,
                journal=journal,
                repository=repository,
                target_log=target_log,
            )
            fork_signature = sign(boundary, publisher, fork_payload)
            fork_package = wire.encode_transition_package(
                fork_payload,
                fork_signature["alg"],
                fork_signature["signature"],
                f"m7-authority-evidence-{profile}-fork".encode("ascii"),
                f"m7-policy-commit-{profile}-fork".encode("ascii"),
            )
            obj(objects, f"{profile}/transition-package/epoch1-fork", "transition-package", fork_package, profile=profile, epoch=1, transitionID=hx(wire.sha384(fork_payload)), signerKeyID=publisher["meta"]["keyID"])
            obj(objects, f"{profile}/transition-payload/epoch1-fork", "transition-payload", fork_payload, profile=profile, epoch=1, transitionID=hx(wire.sha384(fork_payload)))
            cases.append(
                {
                    "id": f"negative/transition/{profile}/same-epoch-fork",
                    "type": "scenario-negative",
                    "inputObjects": [f"{profile}/transition-package/epoch1", f"{profile}/transition-package/epoch1-fork"],
                    "expect": {"outcome": "refusal", "code": "ERR_TRANSITION_FORK", "fromEpoch": 0, "toEpoch": 1},
                }
            )

            policy_releases: Dict[int, bytes] = {}
            predecessor = wire.ZERO48
            for epoch in (0, 1, 2):
                transition_id = wire.ZERO48 if epoch == 0 else transitions[epoch][2]
                release_payload = wire.encode_policy_release_payload(
                    team=team,
                    target=target,
                    policy_id=policy_id,
                    policy_digest=policy_digest,
                    policy_epoch=epoch,
                    policy_version=epoch + 1,
                    predecessor_policy_digest=predecessor,
                    policy_bytes=policy_bytes,
                    transition_id=transition_id,
                    to_roster_digest=wire.sha384(rosters[epoch]),
                    effective_cut=0 if epoch == 0 else sizes[epoch - 1],
                    profile=wire.PROFILE_STRICT if profile == "strict" else wire.PROFILE_DEFAULT,
                    algorithm=bytes(publisher["generated"]["alg"]),
                    component_key_ids=[bytes.fromhex(x) for x in publisher["meta"]["componentKeyIDs"]],
                    domain=scope,
                    journal=journal,
                    repository=repository,
                    target_log=target_log,
                )
                signature = sign(boundary, publisher, release_payload)
                package = wire.encode_policy_release_package(release_payload, signature["alg"], signature["signature"])
                policy_releases[epoch] = package
                predecessor = policy_digest
                obj(objects, f"{profile}/policy-release-payload/epoch{epoch}", "policy-release-payload", release_payload, profile=profile, epoch=epoch)
                obj(objects, f"{profile}/policy-release/epoch{epoch}", "policy-release", package, profile=profile, epoch=epoch, fixtureLabel=f"POL-A-{epoch + 1:03d}", signerKeyID=publisher["meta"]["keyID"])

            descriptors: Dict[int, bytes] = {}
            for epoch in (0, 1, 2):
                series = {
                    "policy-chain": [f"{profile}/policy-release/epoch{x}" for x in range(0, epoch + 1)],
                    "roster": [f"{profile}/roster/epoch{x}" for x in range(0, epoch + 1)],
                    "transition": [f"{profile}/transition-package/epoch{x}" for x in range(1, epoch + 1)],
                    "chain-link": [f"{profile}/witness-receipt/epoch{x}" for x in range(0, epoch)],
                    "request": [f"{profile}/witness-request/epoch{epoch}"],
                    "receipt": [f"{profile}/witness-receipt/epoch{epoch}"],
                }
                strict_item = f"m7-strict-item-epoch-{epoch}".encode("ascii")
                entries = descriptor_entries(epoch, series, objects, strict_item)
                descriptor = wire.encode_evidence_descriptor(
                    epoch=epoch,
                    roster_digest=wire.sha384(rosters[epoch]),
                    transition_id=wire.ZERO48 if epoch == 0 else transitions[epoch][2],
                    policy_digest=policy_digest,
                    request_digest=wire.sha384(requests[epoch]),
                    receipt_digest=wire.sha384(receipts[epoch]),
                    entries=entries,
                )
                descriptors[epoch] = descriptor
                obj(objects, f"{profile}/witness-evidence/epoch{epoch}", "witness-evidence-descriptor", descriptor, profile=profile, epoch=epoch)
                state = wire.encode_witness_state(
                    scope=scope,
                    publication_log=publication_log,
                    origin=origin,
                    epoch=epoch,
                    roster_digest=wire.sha384(rosters[epoch]),
                    transition_id=wire.ZERO48 if epoch == 0 else transitions[epoch][2],
                    size=sizes[epoch],
                    root=ordinal_root48,
                    receipt_digest=wire.sha384(receipts[epoch]),
                    counted_operators=operator_ids()[:3],
                    fence=100 + epoch,
                )
                obj(objects, f"{profile}/witness-state/epoch{epoch}", "witnessstate-v2", state, profile=profile, epoch=epoch)
                proof, digests = wire.make_protected_v2(legacy_bytes, descriptor, required=True, strict=(profile == "strict"))
                obj(
                    objects,
                    f"{profile}/change-proof-v2/epoch{epoch}",
                    "change-proof-v2",
                    proof,
                    profile=profile,
                    epoch=epoch,
                    publicationDigest=hx(digests["publicationDigest"]),
                    envelopeDigest=hx(digests["envelopeDigest"]),
                    transportChecksum=hx(digests["transportDigest"]),
                )
                cases.append(
                    {
                        "id": f"positive/{profile}/protected-proof-epoch{epoch}",
                        "type": "positive",
                        "object": f"{profile}/change-proof-v2/epoch{epoch}",
                        "expect": {"outcome": "decode-reencode-byte-exact", "epoch": epoch, "requiredWitnessEvidence": True, "strictNativeHeads": profile == "strict"},
                    }
                )

        # Signature-positive cases for both profiles and both transitions.
        for profile in ("strict", "composite"):
            for epoch in (1, 2):
                cases.append(
                    {
                        "id": f"positive/{profile}/signed-transition-epoch{epoch}",
                        "type": "positive",
                        "object": f"{profile}/transition-package/epoch{epoch}",
                        "expect": {"outcome": "signature-valid", "transitionID": objects[f"{profile}/transition-package/epoch{epoch}"]["transitionID"], "profile": profile},
                    }
                )
            for policy_epoch in (0, 1, 2):
                cases.append(
                    {
                        "id": f"positive/{profile}/policy-release-epoch{policy_epoch}",
                        "type": "positive",
                        "object": f"{profile}/policy-release/epoch{policy_epoch}",
                        "expect": {"outcome": "signature-valid", "profile": profile, "policyEpoch": policy_epoch},
                    }
                )

        # HF-WIT-07 scenario-level pins: historical epoch-zero replay remains
        # byte-stable after both cuts, while a rollback-shaped POL-A-003 cannot
        # reactivate the epoch-zero writer/pointer.
        for profile in ("strict", "composite"):
            cases.append(
                {
                    "id": f"positive/scenario/{profile}/epoch-zero-proof-replay-after-two-transitions",
                    "type": "scenario-positive",
                    "inputObjects": [
                        f"{profile}/change-proof-v2/epoch0",
                        f"{profile}/transition-package/epoch1",
                        f"{profile}/transition-package/epoch2",
                        f"{profile}/policy-release/epoch0",
                        f"{profile}/policy-release/epoch1",
                        f"{profile}/policy-release/epoch2",
                    ],
                    "expect": {"outcome": "historical-replay-byte-stable", "epoch": 0, "transitionsTraversed": 2},
                }
            )
            cases.append(
                {
                    "id": f"negative/scenario/{profile}/rollback-cannot-reactivate-epoch-zero-pointer",
                    "type": "scenario-negative",
                    "inputObjects": [f"{profile}/policy-release/epoch0", f"{profile}/policy-release/epoch2", f"{profile}/transition-package/epoch2"],
                    "expect": {"outcome": "refusal", "code": "ERR_POLICY_ROLLBACK_REACTIVATION"},
                }
            )
            cases.append(
                {
                    "id": f"positive/scenario/{profile}/two-id-intersection-across-cut",
                    "type": "scenario-positive",
                    "inputObjects": [f"{profile}/witness-receipt/epoch0", f"{profile}/witness-receipt/epoch1"],
                    "expect": {"outcome": "intersection-at-least-f-plus-one", "minimumIntersection": 2, "actualIntersection": 3},
                }
            )

        # Exact-offset transition negatives.  Decode precedes signature verification.
        strict_t1 = bytes.fromhex(str(objects["strict/transition-payload/epoch1"]["bytesHex"]))
        decoded_t1 = wire.decode_transition_payload(strict_t1)
        offsets = decoded_t1["offsets"]
        gap = bytearray(strict_t1)
        to_at = int(offsets["toEpoch"])
        gap[to_at:to_at + 8] = (2).to_bytes(8, "big")
        obj(objects, "negative-object/transition/epoch-gap", "negative-transition-payload", bytes(gap), base="strict/transition-payload/epoch1", mutationOffset=to_at)
        cases.append({"id": "negative/transition/epoch-gap", "type": "negative", "object": "negative-object/transition/epoch-gap", "expect": {"outcome": "refusal", "code": "ERR_TRANSITION_EPOCH_GAP", "offset": to_at}})
        transition_negatives = [
            ("negative/transition/previous-nonzero-at-genesis", strict_t1, int(offsets["previousTransition"]), "ERR_TRANSITION_PREVIOUS", int(offsets["previousTransition"])),
            ("negative/transition/successor-roster-digest", strict_t1, int(offsets["toRosterDigest"]), "ERR_TRANSITION_DIGEST", int(offsets["toRosterDigest"])),
            ("negative/transition/cut-receipt", strict_t1, int(offsets["lastOldReceipt"]), "ERR_TRANSITION_CUT", int(offsets["lastOldReceipt"])),
            ("negative/transition/cut-root-target", strict_t1, int(offsets["lastOldRoot"]), "ERR_TRANSITION_CUT", int(offsets["lastOldRoot"])),
        ]
        for case_id, base, mutation_offset, code, decisive in transition_negatives:
            oid = case_id.replace("negative/", "negative-object/")
            bad = mutate(base, mutation_offset)
            obj(objects, oid, "negative-transition-payload", bad, base="strict/transition-payload/epoch1", mutationOffset=mutation_offset)
            cases.append({"id": case_id, "type": "negative", "object": oid, "expect": {"outcome": "refusal", "code": code, "offset": decisive}})

        overflow = bytearray(strict_t1)
        from_at = int(offsets["fromEpoch"])
        to_at = int(offsets["toEpoch"])
        overflow[from_at:from_at + 8] = b"\xff" * 8
        overflow[to_at:to_at + 8] = bytes(8)
        obj(objects, "negative-object/transition/epoch-overflow", "negative-transition-payload", bytes(overflow), base="strict/transition-payload/epoch1", mutationOffsets=[from_at, to_at])
        cases.append({"id": "negative/transition/epoch-overflow", "type": "negative", "object": "negative-object/transition/epoch-overflow", "expect": {"outcome": "refusal", "code": "ERR_TRANSITION_EPOCH_OVERFLOW", "offset": to_at}})

        # Transition package signature and authority negatives.
        package = bytes.fromhex(str(objects["strict/transition-package/epoch1"]["bytesHex"]))
        parsed_package = wire.decode_transition_package(package)
        sig_offset = int(parsed_package["signatureOffset"]) + len(bytes(parsed_package["signature"])) - 1
        bad_sig = mutate(package, sig_offset)
        obj(objects, "negative-object/transition/bad-signature", "negative-transition-package", bad_sig, mutationOffset=sig_offset)
        cases.append({"id": "negative/transition/bad-signature", "type": "negative", "object": "negative-object/transition/bad-signature", "expect": {"outcome": "refusal", "code": "ERR_SIGNATURE_INVALID", "offset": sig_offset}})
        cases.extend(
            [
                {"id": "negative/transition/old-key-replayed-after-cut", "type": "scenario-negative", "inputObjects": ["strict/transition-package/epoch1", "strict/witness-receipt/epoch0", "strict/witness-receipt/epoch2"], "expect": {"outcome": "refusal", "code": "ERR_EPOCH_RETIRED_KEY"}},
                {"id": "negative/transition/mixed-epoch-evidence", "type": "scenario-negative", "inputObjects": ["strict/witness-evidence/epoch1", "strict/witness-receipt/epoch2"], "expect": {"outcome": "refusal", "code": "ERR_EPOCH_MIXED"}},
                {"id": "negative/transition/missing-authority", "type": "scenario-negative", "inputObjects": ["strict/transition-package/epoch1"], "expect": {"outcome": "refusal", "code": "ERR_TRANSITION_AUTHORITY"}},
                {"id": "negative/quorum/strict-native-head-missing", "type": "scenario-negative", "inputObjects": ["strict/change-proof-v2/epoch1"], "expect": {"outcome": "refusal", "code": "ERR_STRICT_NATIVE_HEAD_QUORUM"}},
            ]
        )

        # Descriptor negatives generated from the epoch-1 strict positive.
        descriptor = bytes.fromhex(str(objects["strict/witness-evidence/epoch1"]["bytesHex"]))
        decoded_descriptor = wire.decode_evidence_descriptor(descriptor)
        entries = [
            {"kind": entry["kind"], "index": entry["index"], "contentID": entry["contentID"], "inline": entry["inline"]}
            for entry in decoded_descriptor["entries"]
        ]
        base_fields = {
            "epoch": 1,
            "roster_digest": bytes.fromhex(str(objects["strict/roster/epoch1"]["sha384"])),
            "transition_id": bytes.fromhex(str(objects["strict/transition-payload/epoch1"]["transitionID"])),
            "policy_digest": policy_digest,
            "request_digest": bytes.fromhex(str(objects["strict/witness-request/epoch1"]["sha384"])),
            "receipt_digest": bytes.fromhex(str(objects["strict/witness-receipt/epoch1"]["sha384"])),
        }
        missing_request_entries = [x for x in entries if not (x["kind"] == wire.EVIDENCE_KIND["request"] and x["index"] == 0)]
        missing_request = wire.encode_evidence_descriptor(**base_fields, entries=missing_request_entries)
        obj(objects, "negative-object/descriptor/missing-request", "negative-witness-evidence", missing_request)
        cases.append({"id": "negative/descriptor/missing-request", "type": "negative", "object": "negative-object/descriptor/missing-request", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_REQUEST_MISSING"}})

        # encode_evidence_descriptor refuses duplicates; construct the byte-level duplicate explicitly.
        sorted_entries = sorted(entries, key=lambda x: (int(x["kind"]), int(x["index"])))
        dup_entries = sorted_entries + [sorted_entries[0]]
        prefix = wire.WITNESS_EVIDENCE_TAG + wire.u64(1) + wire.k48(base_fields["roster_digest"]) + wire.k48(base_fields["transition_id"]) + wire.k48(base_fields["policy_digest"]) + wire.k48(base_fields["request_digest"]) + wire.k48(base_fields["receipt_digest"])
        dup_blob = b"".join(wire.encode_evidence_entry(int(x["kind"]), int(x["index"]), bytes(x["contentID"]), bytes(x.get("inline", b""))) for x in dup_entries)
        duplicate = prefix + wire.n32(len(dup_entries)) + dup_blob
        obj(objects, "negative-object/descriptor/duplicate-kind-index", "negative-witness-evidence", duplicate)
        dup_offset = len(prefix) + 4 + len(dup_blob) - len(wire.encode_evidence_entry(int(sorted_entries[0]["kind"]), int(sorted_entries[0]["index"]), bytes(sorted_entries[0]["contentID"]), bytes(sorted_entries[0].get("inline", b""))))
        cases.append({"id": "negative/descriptor/duplicate-kind-index", "type": "negative", "object": "negative-object/descriptor/duplicate-kind-index", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_EVIDENCE_DUPLICATE", "offset": dup_offset}})

        first = decoded_descriptor["entries"][0]
        unknown = mutate(descriptor, int(first["offset"]) + 7)
        obj(objects, "negative-object/descriptor/unknown-kind", "negative-witness-evidence", unknown, mutationOffset=int(first["offset"]) + 7)
        cases.append({"id": "negative/descriptor/unknown-kind", "type": "negative", "object": "negative-object/descriptor/unknown-kind", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_EVIDENCE_KIND", "offset": int(first["offset"])}})

        strict_entry = next(x for x in decoded_descriptor["entries"] if x["kindName"] == "strict-item")
        inline_mut = mutate(descriptor, int(strict_entry["offset"]) + 16 + 52 + 4)
        obj(objects, "negative-object/descriptor/inline-content-conflict", "negative-witness-evidence", inline_mut)
        cases.append({"id": "negative/descriptor/inline-content-conflict", "type": "negative", "object": "negative-object/descriptor/inline-content-conflict", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_EVIDENCE_CONTENT", "offset": int(strict_entry["offset"]) + 16}})

        # PCC mixed-version, digest-domain, flag and missing-evidence negatives.
        obj(objects, "legacy/change-proof-v1", "change-proof-v1", legacy_bytes)
        cases.append({"id": "negative/mixed-version/v1-read-as-v2", "type": "negative", "object": "legacy/change-proof-v1", "expect": {"outcome": "refusal", "code": "ERR_PCC_SCHEMA_VERSION", "offset": 0}})
        cases.append({"id": "negative/mixed-version/v2-read-as-v1", "type": "negative", "object": "strict/change-proof-v2/epoch1", "reader": "legacy-v1", "expect": {"outcome": "refusal", "code": "ERR_PCC_SCHEMA_VERSION", "offset": 0}})

        positive_proof = bytes.fromhex(str(objects["strict/change-proof-v2/epoch1"]["bytesHex"]))
        parsed_v2 = wire.split_pcc(positive_proof)
        records_v2 = [dict(kind=r["kind"], fields=list(r["fields"])) for r in parsed_v2["records"]]
        publication = wire.record_by_kind(records_v2, 9)
        original_v1_pub = wire.record_by_kind(wire.split_pcc(legacy_bytes)["records"], 9)
        wire.replace_field(publication, 13, wire.TYPE_BYTES_LIST, wire.get_field(original_v1_pub, 13).payload)
        list_shape = wire.encode_pcc(records_v2, 2)
        obj(objects, "negative-object/pcc/publication-field13-list-shape", "negative-change-proof-v2", list_shape)
        cases.append({"id": "negative/pcc/publication-field13-list-shape", "type": "negative", "object": "negative-object/pcc/publication-field13-list-shape", "expect": {"outcome": "refusal", "code": "ERR_PCC_PUBLICATION_SHAPE"}})

        # v1-domain publication digest: recompute the publication digest with the forbidden v1 domain.
        records_v1digest = [dict(kind=r["kind"], fields=list(r["fields"])) for r in parsed_v2["records"]]
        publication2 = wire.record_by_kind(records_v1digest, 9)
        wrong_pub_digest = wire.digest_domain(wire.PUBLICATION_DIGEST_V1, wire.pcc_record_body_without(publication2, [14]))
        wire.replace_field(publication2, 14, wire.TYPE_BYTES, wrong_pub_digest)
        wrong_domain_proof = wire.encode_pcc(records_v1digest, 2)
        obj(objects, "negative-object/pcc/publication-v1-digest-domain", "negative-change-proof-v2", wrong_domain_proof)
        cases.append({"id": "negative/pcc/publication-v1-digest-domain", "type": "negative", "object": "negative-object/pcc/publication-v1-digest-domain", "expect": {"outcome": "refusal", "code": "ERR_PCC_DIGEST_MISMATCH", "field": "publication.publicationDigest"}})

        missing_desc, _ = wire.make_protected_v2(legacy_bytes, b"", required=True, strict=True)
        obj(objects, "negative-object/pcc/required-evidence-missing", "negative-change-proof-v2", missing_desc)
        cases.append({"id": "negative/pcc/required-evidence-missing", "type": "negative", "object": "negative-object/pcc/required-evidence-missing", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_EVIDENCE_REQUIRED", "field": "publication.evidenceDescriptor"}})
        stripped, _ = wire.make_protected_v2(legacy_bytes, bytes.fromhex(str(objects["strict/witness-evidence/epoch1"]["bytesHex"])), required=False, strict=True)
        obj(objects, "negative-object/pcc/stripped-required-flag", "negative-change-proof-v2", stripped)
        cases.append({"id": "negative/pcc/stripped-required-flag", "type": "negative", "object": "negative-object/pcc/stripped-required-flag", "expect": {"outcome": "refusal", "code": "ERR_WITNESS_EVIDENCE_REQUIRED", "field": "publication.requiredWitnessEvidence"}})

    # Chain-bound expansion recipes: deterministic logical references, linked by previousTransition.
    chain_entries = []
    previous = wire.ZERO48.hex()
    for index in range(65):
        transition_id = wire.sha384(f"m7-chain-bound-link-{index}".encode("ascii")).hex()
        chain_entries.append({"index": index, "fromEpoch": index, "toEpoch": index + 1, "transitionID": transition_id, "previousTransition": previous})
        previous = transition_id
    cases.append({"id": "positive/chain/64-transitions-at-bound", "type": "chain-positive", "chain": chain_entries[:64], "expect": {"outcome": "within-resource-bound", "transitionCount": 64}})
    cases.append({"id": "negative/chain/65-transitions-over-bound", "type": "chain-negative", "chain": chain_entries, "expect": {"outcome": "refusal", "code": "ERR_TRANSITION_CHAIN_BOUND", "offset": 64, "transitionCount": 65}})

    legacy_pins = [
        {
            "id": "legacy/m4-approved-wire-table",
            "path": "docs/m4/approved-wire-table.md",
            "sha256": hx(wire.sha256((ROOT / "docs/m4/approved-wire-table.md").read_bytes())),
            "sha384": hx(wire.sha384((ROOT / "docs/m4/approved-wire-table.md").read_bytes())),
            "outcome": "unchanged input; M7 does not mutate the approved table",
        },
        {
            "id": "legacy/m5-positive-agent-change-ocp",
            "path": "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
            "sha256": hx(wire.sha256(legacy_bytes)),
            "sha384": hx(wire.sha384(legacy_bytes)),
            "outcome": "pqvcs proof-verify exits 0 and reports accepted=true, code=OK under the unchanged v1 verifier",
        },
        {
            "id": "legacy/m5-proof-fixture-manifest",
            "path": "docs/m5/proof-fixtures/manifest.json",
            "sha256": hx(wire.sha256((ROOT / "docs/m5/proof-fixtures/manifest.json").read_bytes())),
            "sha384": hx(wire.sha384((ROOT / "docs/m5/proof-fixtures/manifest.json").read_bytes())),
            "outcome": "unchanged machine-readable M5 fixture meanings",
        },
        {
            "id": "legacy/m6-hosted-fixture-contract",
            "path": "docs/m6/hosted-fixture-contract.md",
            "sha256": hx(wire.sha256((ROOT / "docs/m6/hosted-fixture-contract.md").read_bytes())),
            "sha384": hx(wire.sha384((ROOT / "docs/m6/hosted-fixture-contract.md").read_bytes())),
            "outcome": "unchanged M6 hosted fixture contract; HF-WIT-07 extends it",
        },
    ]

    scenario = {
        "name": "HF-WIT-07",
        "operators": [
            {"label": f"WIT-A-{index:02d}", "operatorID": operator.hex()}
            for index, operator in enumerate(operator_ids(), 1)
        ],
        "policyFixtureLabels": {"0": "POL-A-001", "1": "POL-A-002", "2": "POL-A-003"},
        "rotation": {"epoch1RotatedOperator": "WIT-A-04", "epoch2ReplacementOperator": "WIT-A-02", "n": 4, "q": 3, "f": 1},
    }
    return {
        "schema": "m7-wire-vector-corpus/v1",
        "status": "pinned engineering corpus for M7-0.5; not an M4 amendment",
        "sourceTask": "SCRUM-264 / M7-0.5",
        "legacyBaseProof": "crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
        "scenario": scenario,
        "legacyPins": legacy_pins,
        "publicKeys": keys_public,
        "objects": objects,
        "cases": cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    manifest = build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"wrote {args.out} with {len(manifest['objects'])} objects and {len(manifest['cases'])} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
