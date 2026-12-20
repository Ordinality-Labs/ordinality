#!/usr/bin/env python3
"""Generate synthetic, dynamically chained M7 protected-proof evidence.

This helper is test tooling only.  It binds the portable witness request to the
exact Git publication evidence bytes supplied by the caller, then produces a
v2 protected PCC and a content-addressed object root for the offline verifier.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import m7_wire as wire  # noqa: E402

ZERO = bytes(48)
PROFILE = wire.PROFILE_STRICT
ALG = b"ML-DSA-87"
DOMAIN = bytes([0xD0]) * 16
JOURNAL = bytes([0x33]) * 16
REPOSITORY = bytes([0x44]) * 16
TEAM = bytes([0x55]) * 16
TARGET = b"refs/heads/main"
PUBLICATION_LOG = bytes([0x77]) * 16
ORIGIN = b"m7-protected-journey/publication-log"
POLICY_ID = bytes([31]) * 48
POLICY_BYTES = b"m7 protected journey policy: witness evidence required\n"
POLICY_DIGEST = wire.canonical_policy_digest(POLICY_BYTES)
ANCHOR_BYTES = b"pqvcs/m7-journey-anchor/v1\x00pinned"
PUBLISHER_NOTE_KEY_NAME = b"m7-journey-publisher"
WITNESS_TRUST_ANCHORS_TAG = b"pqvcs/witness-trust-anchors/v1\x00"
STRICT_WITNESS_TAG = b"pqvcs/strict-witness/v1\x00"
NOTE_ALG_ED25519 = 1


def seed32(label: str) -> bytes:
    return hashlib.sha256(b"pqvcs/m7-journey-key-seed/v1\x00" + label.encode("ascii")).digest()


def mldsa_keypair(label: str) -> tuple[MLDSA87PrivateKey, bytes]:
    sk = MLDSA87PrivateKey.from_seed_bytes(seed32(label))
    pk = sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return sk, pk


def ed25519_keypair(label: str) -> tuple[Ed25519PrivateKey, bytes]:
    sk = Ed25519PrivateKey.from_private_bytes(seed32(label))
    pk = sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return sk, pk


def component_key_id(alg: bytes, pk: bytes) -> bytes:
    return wire.sha384(wire.b_bytes(alg) + wire.b_bytes(pk))


def typed_pk(alg: bytes, pk: bytes) -> bytes:
    return wire.b_bytes(alg) + wire.b_bytes(pk)


POLICY_PUBLISHER_SK, POLICY_PUBLISHER_PK = mldsa_keypair("policy-publisher")
SIGNER = component_key_id(ALG, POLICY_PUBLISHER_PK)
PUBLISHER_NOTE_SK, PUBLISHER_NOTE_PK = ed25519_keypair("publisher-note")


def put_obj(root: Path, data: bytes) -> str:
    name = wire.sha384(data).hex()
    path = root / name
    if not path.exists():
        path.write_bytes(data)
    elif path.read_bytes() != data:
        raise ValueError(f"object root collision at {name}")
    return name


def operator_version(index: int, epoch: int) -> int:
    # Rotate operator 4 at epoch 1 and operator 2 at epoch 2.
    if index == 4 and epoch >= 1:
        return 1
    if index == 2 and epoch >= 2:
        return 1
    return 0


def operator_note_key_name(index: int, version: int) -> bytes:
    return f"note-op{index}-v{version}".encode("ascii")


def operator_keys(index: int, version: int) -> tuple[MLDSA87PrivateKey, bytes, bytes, Ed25519PrivateKey, bytes]:
    strict_sk, strict_pk = mldsa_keypair(f"op{index}-strict-v{version}")
    _, monitor_pk = mldsa_keypair(f"op{index}-monitor-v{version}")
    note_sk, note_pk = ed25519_keypair(f"op{index}-note-v{version}")
    return strict_sk, strict_pk, monitor_pk, note_sk, note_pk


def operators(epoch: int) -> list[dict[str, object]]:
    out = []
    for index in range(1, 5):
        version = operator_version(index, epoch)
        operator_id = bytes([0xA0 + index]) + bytes(15)
        _, strict_pk, monitor_pk, _, _ = operator_keys(index, version)
        out.append(
            {
                "operatorID": operator_id,
                "strictTypedPK": typed_pk(ALG, strict_pk),
                "monitorTypedPK": typed_pk(ALG, monitor_pk),
                "c2spNoteKeys": [operator_note_key_name(index, version)],
                "quorum": 3,
                "faultF": 1,
            }
        )
    return out


def operator_ids() -> list[bytes]:
    return [bytes([0xA0 + index]) + bytes(15) for index in range(1, 5)]


def sign_c2sp_note(
    origin: bytes,
    tree_size: int,
    tree_root: bytes,
    signers: list[tuple[bytes, Ed25519PrivateKey, bytes]],
) -> tuple[bytes, bytes]:
    root_b64 = base64.b64encode(tree_root).decode("ascii")
    note_text = f"{origin.decode('ascii')}\n{tree_size}\n{root_b64}\n".encode("utf-8")
    out = bytearray(note_text)
    out += b"\n"
    for key_name, sk, pk in signers:
        key_hash = hashlib.sha256(key_name + b"\n\x01" + pk).digest()[:4]
        sig = sk.sign(note_text)
        sig_b64 = base64.b64encode(key_hash + sig).decode("ascii")
        out += f"\u2014 {key_name.decode('ascii')} {sig_b64}\n".encode("utf-8")
    return note_text, bytes(out)


def encode_strict_item(
    *,
    operator_id: bytes,
    strict_sk: MLDSA87PrivateKey,
    strict_pk: bytes,
    roster_epoch: int,
    tree_size: int,
    strict_head: bytes,
    note_text: bytes,
) -> bytes:
    key_id = component_key_id(ALG, strict_pk)
    payload = bytearray(STRICT_WITNESS_TAG)
    payload += wire.signed_header(PROFILE, ALG, [key_id])
    payload += wire.d16(operator_id)
    payload += wire.u64(roster_epoch)
    payload += wire.d16(DOMAIN)
    payload += wire.d16(PUBLICATION_LOG)
    payload += wire.u64(1)
    payload += wire.u64(tree_size)
    payload += wire.id384(wire.SHA384_ALG, strict_head)
    payload += wire.u64(0)
    payload += wire.id384(wire.SHA384_ALG, ZERO)
    payload += wire.id384(wire.SHA384_ALG, strict_head)
    payload += wire.b_bytes(ORIGIN)
    payload += wire.u64(tree_size)
    payload += wire.b_bytes(wire.sha384(note_text))
    payload_bytes = bytes(payload)
    signature = strict_sk.sign(payload_bytes)
    return wire.signature_carrier(payload_bytes, ALG, signature)


def encode_witness_trust_anchors(genesis_roster_digest: bytes) -> bytes:
    note_keys: dict[bytes, bytes] = {PUBLISHER_NOTE_KEY_NAME: PUBLISHER_NOTE_PK}
    for index in range(1, 5):
        for version in (0, 1):
            _, _, _, _, note_pk = operator_keys(index, version)
            note_keys[operator_note_key_name(index, version)] = note_pk

    out = bytearray(WITNESS_TRUST_ANCHORS_TAG)
    out += wire.k48(genesis_roster_digest)
    out += wire.k48(wire.sha384(ANCHOR_BYTES))
    out += wire.u64(2)  # Profile::Strict
    out += wire.n32(1)
    out += wire.b_bytes(ALG) + wire.b_bytes(POLICY_PUBLISHER_PK)
    out += wire.b_bytes(PUBLISHER_NOTE_KEY_NAME)
    sorted_names = sorted(note_keys.keys())
    out += wire.n32(len(sorted_names))
    for name in sorted_names:
        out += wire.b_bytes(name)
        out += wire.u64(NOTE_ALG_ED25519)
        out += wire.b_bytes(note_keys[name])
    return bytes(out)


def build(args: argparse.Namespace) -> dict[str, object]:
    epoch = args.epoch
    if not 0 <= epoch <= 2:
        raise ValueError("this journey helper supports epochs 0, 1 and 2")
    if len(args.prior_receipt or []) != epoch:
        raise ValueError("exactly one final prior receipt is required per prior epoch")
    v1_proof = Path(args.v1_proof).read_bytes()
    git_evidence = Path(args.git_evidence).read_bytes()
    prior_receipts = [Path(x).read_bytes() for x in (args.prior_receipt or [])]

    outdir = Path(args.output_dir)
    objects = outdir / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    if args.object_source:
        source = Path(args.object_source)
        for fanout in sorted(source.iterdir()):
            if not fanout.is_dir():
                continue
            for leaf in sorted(fanout.iterdir()):
                if not leaf.is_file():
                    continue
                object_id = fanout.name + leaf.name
                data = leaf.read_bytes()
                if len(object_id) != 96 or wire.sha384(data).hex() != object_id:
                    raise ValueError(f"source object digest mismatch: {leaf}")
                put_obj(objects, data)

    rosters = [wire.encode_roster(x, operators(x), publication_log=PUBLICATION_LOG, origin=ORIGIN) for x in range(epoch + 1)]
    roster_digests = [wire.sha384(x) for x in rosters]

    transition_payloads: list[bytes] = []
    transition_ids = [ZERO]
    previous_transition = ZERO
    for to_epoch in range(1, epoch + 1):
        final_receipt = prior_receipts[to_epoch - 1]
        payload = wire.encode_transition_payload(
            team=TEAM,
            target=TARGET,
            publication_log=PUBLICATION_LOG,
            origin=ORIGIN,
            prior_policy_digest=POLICY_DIGEST,
            from_epoch=to_epoch - 1,
            from_roster_digest=roster_digests[to_epoch - 1],
            previous_transition=previous_transition,
            to_epoch=to_epoch,
            to_roster_digest=roster_digests[to_epoch],
            next_roster_bytes=rosters[to_epoch],
            last_old_size=args.cut_sizes[to_epoch - 1],
            last_old_root=wire.sha384(final_receipt),
            last_old_receipt=wire.sha384(final_receipt),
            profile=PROFILE,
            algorithm=ALG,
            component_key_ids=[SIGNER],
            domain=DOMAIN,
            journal=JOURNAL,
            repository=REPOSITORY,
            target_log=PUBLICATION_LOG,
        )
        transition_payloads.append(payload)
        previous_transition = wire.sha384(payload)
        transition_ids.append(previous_transition)

    policy_releases: list[bytes] = []
    predecessor = ZERO
    for policy_epoch in range(epoch + 1):
        payload = wire.encode_policy_release_payload(
            team=TEAM,
            target=TARGET,
            policy_id=POLICY_ID,
            policy_digest=POLICY_DIGEST,
            policy_epoch=policy_epoch,
            policy_version=policy_epoch + 1,
            predecessor_policy_digest=predecessor,
            policy_bytes=POLICY_BYTES,
            transition_id=transition_ids[policy_epoch],
            to_roster_digest=roster_digests[policy_epoch],
            effective_cut=0 if policy_epoch == 0 else args.cut_sizes[policy_epoch - 1],
            profile=PROFILE,
            algorithm=ALG,
            component_key_ids=[SIGNER],
            domain=DOMAIN,
            journal=JOURNAL,
            repository=REPOSITORY,
            target_log=PUBLICATION_LOG,
        )
        policy_sig = POLICY_PUBLISHER_SK.sign(payload)
        policy_releases.append(wire.encode_policy_release_package(payload, ALG, policy_sig))
        predecessor = POLICY_DIGEST

    transitions: list[bytes] = []
    for to_epoch in range(1, epoch + 1):
        payload = transition_payloads[to_epoch - 1]
        transition_sig = POLICY_PUBLISHER_SK.sign(payload)
        package = wire.encode_transition_package(
            payload,
            ALG,
            transition_sig,
            prior_receipts[to_epoch - 1],
            policy_releases[to_epoch],
        )
        transitions.append(package)

    ids = operator_ids()
    policy_pin = {"policyID": POLICY_ID, "policyDigest": POLICY_DIGEST, "epoch": epoch, "version": epoch + 1}
    roster_pin = {"rosterDigest": roster_digests[epoch], "epoch": epoch, "quorum": 3, "faultF": 1, "operators": ids}
    strict_head = wire.sha384(b"strict-head-" + git_evidence)
    tree_root = wire.sha256(git_evidence)
    publication_pin = {
        "origin": ORIGIN,
        "treeSize": args.tree_size,
        "treeRoot": tree_root,
        "strictHeads": [strict_head],
    }
    request = wire.encode_witness_request(
        request_id=f"m7-journey-e{epoch}-s{args.tree_size}".encode("ascii"),
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
    )
    note_signers: list[tuple[bytes, Ed25519PrivateKey, bytes]] = [
        (PUBLISHER_NOTE_KEY_NAME, PUBLISHER_NOTE_SK, PUBLISHER_NOTE_PK)
    ]
    strict_items: list[bytes] = []
    for index in range(1, 4):
        version = operator_version(index, epoch)
        _, _, _, note_sk, note_pk = operator_keys(index, version)
        note_signers.append((operator_note_key_name(index, version), note_sk, note_pk))
    note_text, signed_note = sign_c2sp_note(ORIGIN, args.tree_size, tree_root, note_signers)
    for index in range(1, 4):
        version = operator_version(index, epoch)
        strict_sk, strict_pk, _, _, _ = operator_keys(index, version)
        strict_items.append(
            encode_strict_item(
                operator_id=ids[index - 1],
                strict_sk=strict_sk,
                strict_pk=strict_pk,
                roster_epoch=epoch,
                tree_size=args.tree_size,
                strict_head=strict_head,
                note_text=note_text,
            )
        )
    chain_links = prior_receipts[-1:] if epoch else []
    receipt = wire.encode_witness_receipt(
        request_bytes=request,
        policy_pin=policy_pin,
        roster_pin=roster_pin,
        publication_pin=publication_pin,
        counted_operators=ids[:3],
        signed_note=signed_note,
        strict_items=strict_items,
        chain_link_evidence=chain_links,
    )

    def external(kind: str, index: int, data: bytes) -> dict[str, object]:
        if args.self_contained:
            return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": data}
        put_obj(objects, data)
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": b""}

    def inline(kind: str, index: int, data: bytes) -> dict[str, object]:
        return {"kind": wire.EVIDENCE_KIND[kind], "index": index, "contentID": wire.sha384(data), "inline": data}

    entries = [
        inline("anchor", 0, ANCHOR_BYTES),
        inline("checkpoint", 0, signed_note),
        inline("git-mapping", 0, git_evidence),
        inline("live-check", 0, b"journey live check " + git_evidence),
        external("request", 0, request),
        external("receipt", 0, receipt),
    ]
    for index, item in enumerate(strict_items):
        entries.append(inline("strict-item", index, item))
    for index, data in enumerate(policy_releases):
        entries.append(external("policy-chain", index, data))
    for index, data in enumerate(rosters):
        entries.append(external("roster", index, data))
    for index, data in enumerate(transitions):
        entries.append(external("transition", index, data))
    # The descriptor carries the final receipt of every closed epoch.  For the
    # active receipt the portable replay accepts the immediate predecessor as
    # the receipt's chain-link evidence.
    for index, data in enumerate(prior_receipts):
        entries.append(external("chain-link", index, data))

    descriptor = wire.encode_evidence_descriptor(
        epoch=epoch,
        roster_digest=roster_digests[epoch],
        transition_id=transition_ids[epoch],
        policy_digest=POLICY_DIGEST,
        request_digest=wire.sha384(request),
        receipt_digest=wire.sha384(receipt),
        entries=entries,
    )
    reconciliation = wire.encode_reconciliation_state(
        roster_digest=roster_digests[epoch],
        roster_epoch=epoch,
        operators=ids,
        origin=ORIGIN,
        git_evidence=git_evidence,
        tree_size=args.tree_size,
        evaluation_time=args.evaluation_time,
    )
    proof, digests = wire.make_protected_v2(
        v1_proof,
        descriptor,
        required=True,
        strict=True,
        reconciliation=reconciliation,
    )
    trust_anchors = encode_witness_trust_anchors(roster_digests[0])
    (outdir / "proof.ocp").write_bytes(proof)
    (outdir / "descriptor.bin").write_bytes(descriptor)
    (outdir / "reconciliation.bin").write_bytes(reconciliation)
    (outdir / "request.bin").write_bytes(request)
    (outdir / "receipt.bin").write_bytes(receipt)
    (outdir / "trust-anchors.bin").write_bytes(trust_anchors)
    metadata = {
        "epoch": epoch,
        "treeSize": args.tree_size,
        "requestDigest": wire.sha384(request).hex(),
        "receiptDigest": wire.sha384(receipt).hex(),
        "publicationDigest": digests["publicationDigest"].hex(),
        "envelopeDigest": digests["envelopeDigest"].hex(),
        "gitEvidenceDigest": wire.sha384(git_evidence).hex(),
        "trustAnchorsDigest": wire.sha384(trust_anchors).hex(),
        "evaluationTimeMs": args.evaluation_time,
        "objectCount": len(list(objects.iterdir())),
    }
    (outdir / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def build_substituted(args: argparse.Namespace) -> dict[str, object]:
    """Bind donor request/receipt evidence into a base proof with coherent outer pins."""
    v1_proof = Path(args.v1_proof).read_bytes()
    base_descriptor = Path(args.base_descriptor).read_bytes()
    donor_request = Path(args.donor_request).read_bytes()
    donor_receipt = Path(args.donor_receipt).read_bytes()
    decoded = wire.decode_evidence_descriptor(base_descriptor)
    entries = []
    for entry in decoded["entries"]:
        item = {"kind": int(entry["kind"]), "index": int(entry["index"]), "contentID": bytes(entry["contentID"]), "inline": bytes(entry.get("inline", b""))}
        if item["kind"] == wire.EVIDENCE_KIND["request"] and item["index"] == 0:
            item["contentID"] = wire.sha384(donor_request)
            item["inline"] = b""
        if item["kind"] == wire.EVIDENCE_KIND["receipt"] and item["index"] == 0:
            item["contentID"] = wire.sha384(donor_receipt)
            item["inline"] = b""
        entries.append(item)
    descriptor = wire.encode_evidence_descriptor(
        epoch=int(decoded["epoch"]),
        roster_digest=bytes(decoded["rosterDigest"]),
        transition_id=bytes(decoded["transitionID"]),
        policy_digest=bytes(decoded["policyDigest"]),
        request_digest=wire.sha384(donor_request),
        receipt_digest=wire.sha384(donor_receipt),
        entries=entries,
    )
    reconciliation = Path(args.base_reconciliation).read_bytes()
    proof, digests = wire.make_protected_v2(
        v1_proof,
        descriptor,
        required=True,
        strict=True,
        reconciliation=reconciliation,
    )
    outdir = Path(args.output_dir)
    objects = outdir / "objects"
    objects.mkdir(parents=True, exist_ok=True)
    if args.source_objects:
        for leaf in sorted(Path(args.source_objects).iterdir()):
            if leaf.is_file():
                data = leaf.read_bytes()
                if leaf.name != wire.sha384(data).hex():
                    raise ValueError(f"source object digest mismatch: {leaf}")
                put_obj(objects, data)
    put_obj(objects, donor_request)
    put_obj(objects, donor_receipt)
    (outdir / "proof.ocp").write_bytes(proof)
    (outdir / "descriptor.bin").write_bytes(descriptor)
    base_trust_anchors = Path(args.base_descriptor).parent / "trust-anchors.bin"
    if base_trust_anchors.is_file():
        shutil.copy2(base_trust_anchors, outdir / "trust-anchors.bin")
    metadata = {
        "substituted": True,
        "evaluationTimeMs": args.evaluation_time,
        "requestDigest": wire.sha384(donor_request).hex(),
        "receiptDigest": wire.sha384(donor_receipt).hex(),
        "publicationDigest": digests["publicationDigest"].hex(),
        "envelopeDigest": digests["envelopeDigest"].hex(),
    }
    (outdir / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--v1-proof", required=True)
    parser.add_argument("--git-evidence", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--tree-size", type=int, required=True)
    parser.add_argument("--evaluation-time", type=int, default=150)
    parser.add_argument("--object-source")
    parser.add_argument("--self-contained", action="store_true")
    parser.add_argument("--substitute", action="store_true")
    parser.add_argument("--base-descriptor")
    parser.add_argument("--base-reconciliation")
    parser.add_argument("--donor-request")
    parser.add_argument("--donor-receipt")
    parser.add_argument("--source-objects")
    parser.add_argument("--cut-size", dest="cut_sizes", type=int, action="append", default=[])
    parser.add_argument("--prior-receipt", action="append", default=[])
    args = parser.parse_args()
    while len(args.cut_sizes) < 2:
        args.cut_sizes.append(0)
    try:
        if args.substitute:
            for required in (args.base_descriptor, args.base_reconciliation, args.donor_request, args.donor_receipt, args.source_objects):
                if not required:
                    raise ValueError("substitute mode requires base descriptor, donor evidence and source objects")
            metadata = build_substituted(args)
        else:
            metadata = build(args)
    except Exception as error:  # noqa: BLE001 - test helper reports exact failure text
        print(f"protected journey evidence: {error}", file=sys.stderr)
        return 1
    print(json.dumps(metadata, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
