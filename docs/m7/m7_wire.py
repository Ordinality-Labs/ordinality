"""Independent Python model of the M7 candidate wire vectors.

This module is a specification oracle, not production verifier code.  It uses
only explicit byte constructions and SHA-384 locally; signatures are produced
or checked through the M4 AWS-LC primitive boundary by the generator/tests.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u64(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("u64 out of range")
    return value.to_bytes(8, "big")


def n32(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("u32 out of range")
    return value.to_bytes(4, "big")


def b_bytes(value: bytes) -> bytes:
    return n32(len(value)) + value


def d16(value: bytes) -> bytes:
    if len(value) != 16:
        raise ValueError("D requires 16 bytes")
    return b_bytes(value)


def k48(value: bytes) -> bytes:
    if len(value) != 48:
        raise ValueError("K requires 48 bytes")
    return b_bytes(value)


def id384(algorithm: bytes, digest: bytes) -> bytes:
    if len(digest) != 48:
        raise ValueError("ID digest requires 48 bytes")
    return b_bytes(algorithm) + b_bytes(digest)


def list_bytes(items: Sequence[bytes]) -> bytes:
    return n32(len(items)) + b"".join(b_bytes(item) for item in items)


def raw_list(items: Sequence[bytes]) -> bytes:
    return n32(len(items)) + b"".join(items)


def tag(name: str) -> bytes:
    return b"pqvcs/" + name.encode("ascii") + b"\x00"


def domain_tag(name: str) -> bytes:
    return tag(name)


ZERO16 = b"\x00" * 16
ZERO48 = b"\x00" * 48
SHA384_ALG = b"sha384"
PROFILE_STRICT = b"pqvcs-profile-strict-v1"
PROFILE_DEFAULT = b"pqvcs-profile-default-v1"
ALG_STRICT = b"ML-DSA-87"
ALG_COMPOSITE = b"id-MLDSA87-ECDSA-P384-SHA512"


class WireError(ValueError):
    def __init__(self, kind: str, offset: int, detail: str):
        super().__init__(f"{kind} at {offset}: {detail}")
        self.kind = kind
        self.offset = offset
        self.detail = detail


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, count: int, what: str = "bytes") -> Tuple[bytes, int]:
        start = self.pos
        end = start + count
        if end > len(self.data):
            raise WireError("Truncated", start, what)
        self.pos = end
        return self.data[start:end], start

    def exact_tag(self, expected: bytes) -> int:
        start = self.pos
        got, _ = self.take(len(expected), "tag")
        if got != expected:
            raise WireError("UnknownRecord", start, "tag")
        return start

    def u32(self) -> Tuple[int, int]:
        raw, start = self.take(4, "u32")
        return int.from_bytes(raw, "big"), start

    def u64(self) -> Tuple[int, int]:
        raw, start = self.take(8, "u64")
        return int.from_bytes(raw, "big"), start

    def b(self, maximum: int = 0xFFFFFFFF) -> Tuple[bytes, int, int]:
        length, len_at = self.u32()
        if length > maximum:
            raise WireError("ResourceLimit", len_at, "length")
        raw, data_at = self.take(length, "B")
        return raw, len_at, data_at

    def d(self) -> Tuple[bytes, int]:
        raw, _, data_at = self.b()
        if len(raw) != 16:
            raise WireError("InvalidValue", data_at, "D length")
        return raw, data_at

    def k(self) -> Tuple[bytes, int]:
        raw, _, data_at = self.b()
        if len(raw) != 48:
            raise WireError("InvalidValue", data_at, "K length")
        return raw, data_at

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise WireError("InvalidValue", self.pos, "trailing bytes")


def signed_header(profile: bytes, algorithm: bytes, component_key_ids: Sequence[bytes]) -> bytes:
    if algorithm == ALG_STRICT:
        if profile != PROFILE_STRICT or len(component_key_ids) != 1:
            raise ValueError("strict signed header shape")
    elif len(component_key_ids) != 2:
        raise ValueError("composite signed header shape")
    for key_id in component_key_ids:
        if len(key_id) != 48:
            raise ValueError("component key ID length")
    return b_bytes(profile) + b_bytes(algorithm) + list_bytes(list(component_key_ids))


def decode_signed_header(reader: Reader) -> Mapping[str, object]:
    profile, _, profile_at = reader.b()
    algorithm, _, algorithm_at = reader.b()
    count, count_at = reader.u32()
    key_ids: List[bytes] = []
    key_offsets: List[int] = []
    expected_count = 1 if algorithm == ALG_STRICT else 2
    expected_profile = PROFILE_STRICT if algorithm == ALG_STRICT else PROFILE_DEFAULT
    if algorithm not in {ALG_STRICT, ALG_COMPOSITE} or profile != expected_profile or count != expected_count:
        raise WireError("InvalidValue", count_at, "signed header shape")
    for _ in range(count):
        key_id, _, key_at = reader.b()
        if len(key_id) != 48:
            raise WireError("InvalidValue", key_at, "component Key_ID length")
        key_ids.append(key_id)
        key_offsets.append(key_at)
    return {
        "profile": profile,
        "profileOffset": profile_at,
        "algorithm": algorithm,
        "algorithmOffset": algorithm_at,
        "keyIDs": key_ids,
        "keyOffsets": key_offsets,
        "countOffset": count_at,
    }


def ctx(domain: bytes, journal: bytes, repository: bytes, target_log: bytes, policy_epoch: int) -> bytes:
    return d16(domain) + d16(journal) + b_bytes(repository) + d16(target_log) + u64(policy_epoch)


def signature_carrier(payload: bytes, algorithm: bytes, signature: bytes) -> bytes:
    return b_bytes(payload) + b_bytes(algorithm) + b_bytes(signature)


# M7 candidate signed record tags.
POLICY_RELEASE_TAG = tag("hosted-policy-release/v2")
TRANSITION_TAG = tag("rostertransition/v1")
WITNESS_STATE_TAG = tag("witnessstate/v2")
WITNESS_EVIDENCE_TAG = tag("witnessevidence/v1")
ROSTER_TAG = tag("witness-roster/v1")

PUBLICATION_DIGEST_V1 = domain_tag("change-proof/publication-digest/v1")
PUBLICATION_DIGEST_V2 = domain_tag("change-proof/publication-digest/v2")
ENVELOPE_DIGEST_V2 = domain_tag("change-proof/envelope-digest/v2")
POLICY_DIGEST_V1 = domain_tag("change-proof/policy-digest/v1")
CHANGE_PROOF_V1 = tag("change-proof/v1")
CHANGE_PROOF_V2 = tag("change-proof/v2")


def digest_domain(domain: bytes, preimage: bytes) -> bytes:
    return sha384(domain + preimage)


def canonical_policy_digest(policy_bytes: bytes) -> bytes:
    return digest_domain(POLICY_DIGEST_V1, policy_bytes)


def encode_roster(
    epoch: int,
    operators: Sequence[Mapping[str, object]],
    *,
    publication_log: bytes,
    origin: bytes,
) -> bytes:
    """Encode the M4 signer-roster bootstrap package exactly.

    roster = D(publicationLog) || B(origin) || U(epoch) || U(f) || U(q) || L(operator)
    operator = D(operatorID) || L(B(noteVerifierKey)) || B(strictTypedPK) || B(monitorTypedPK)
    """
    if not 1 <= len(operators) <= 64:
        raise ValueError("roster operator bound")
    if not origin or len(origin) > 1024:
        raise ValueError("roster origin bound")
    ordered = sorted(operators, key=lambda item: bytes(item["operatorID"]))
    if len({bytes(item["operatorID"]) for item in ordered}) != len(ordered):
        raise ValueError("duplicate operator")
    quorum = int(ordered[0]["quorum"])
    fault = int(ordered[0]["faultF"])
    if not (1 <= quorum <= len(ordered) and fault < quorum and 2 * quorum > len(ordered) + fault):
        raise ValueError("quorum invariant")
    seen_notes = set()
    seen_key_parts = set()
    body = bytearray()
    body += d16(publication_log) + b_bytes(origin) + u64(epoch) + u64(fault) + u64(quorum) + n32(len(ordered))
    for operator in ordered:
        operator_id = bytes(operator["operatorID"])
        if len(operator_id) != 16:
            raise ValueError("operator ID length")
        notes = sorted(bytes(x) for x in operator["c2spNoteKeys"])
        if not notes or len(notes) != len(set(notes)) or any(not x or len(x) > 512 for x in notes):
            raise ValueError("note key shape")
        strict_pk = bytes(operator["strictTypedPK"])
        monitor_pk = bytes(operator["monitorTypedPK"])
        if not monitor_pk:
            raise ValueError("monitor key required")
        for note in notes:
            if note in seen_notes:
                raise ValueError("note key reused")
            seen_notes.add(note)
        # Component uniqueness is enforced for exact public-key bytes in this
        # specification oracle.  The production reader decomposes typed keys.
        for part in (strict_pk, monitor_pk):
            if part:
                if part in seen_key_parts:
                    raise ValueError("typed key reused")
                seen_key_parts.add(part)
        body += d16(operator_id)
        body += n32(len(notes)) + b"".join(b_bytes(note) for note in notes)
        body += b_bytes(strict_pk) + b_bytes(monitor_pk)
    if len(body) > 262_144:
        raise ValueError("canonical roster bound")
    return bytes(body)


def decode_roster(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    log, log_at = r.d()
    origin, _, origin_at = r.b()
    if not origin or len(origin) > 1024:
        raise WireError("InvalidValue", origin_at, "origin")
    epoch, epoch_at = r.u64()
    fault, fault_at = r.u64()
    quorum, quorum_at = r.u64()
    count, count_at = r.u32()
    operators = []
    previous = b""
    seen_notes = set()
    seen_key_parts = set()
    for _ in range(count):
        operator_id, operator_at = r.d()
        note_count, note_count_at = r.u32()
        if note_count == 0:
            raise WireError("InvalidValue", note_count_at, "empty note key set")
        notes = []
        note_offsets = []
        previous_note = b""
        for _ in range(note_count):
            note, _, note_at = r.b()
            if not note or len(note) > 512 or (notes and note <= previous_note) or note in seen_notes:
                raise WireError("InvalidValue", note_at, "note key")
            seen_notes.add(note)
            previous_note = note
            notes.append(note)
            note_offsets.append(note_at)
        strict_pk, _, strict_at = r.b()
        monitor_pk, _, monitor_at = r.b()
        if not monitor_pk:
            raise WireError("InvalidValue", monitor_at, "monitor key required")
        for part, part_at in ((strict_pk, strict_at), (monitor_pk, monitor_at)):
            if part:
                if part in seen_key_parts:
                    raise WireError("InvalidValue", part_at, "typed key reused")
                seen_key_parts.add(part)
        if operators and operator_id <= previous:
            raise WireError("InvalidValue", operator_at, "operator ordering")
        previous = operator_id
        operators.append(
            {
                "operatorID": operator_id,
                "operatorOffset": operator_at,
                "c2spNoteKeys": notes,
                "noteOffsets": note_offsets,
                "strictTypedPK": strict_pk,
                "strictOffset": strict_at,
                "monitorTypedPK": monitor_pk,
                "monitorOffset": monitor_at,
            }
        )
    r.finish()
    if not (1 <= quorum <= count and fault < quorum and 2 * quorum > count + fault):
        raise WireError("InvalidValue", quorum_at + 7, "quorum invariant")
    return {"publicationLog": log, "origin": origin, "epoch": epoch, "epochOffset": epoch_at, "quorum": quorum, "faultF": fault, "operators": operators}


def encode_transition_payload(
    *,
    team: bytes,
    target: bytes,
    publication_log: bytes,
    origin: bytes,
    prior_policy_digest: bytes,
    from_epoch: int,
    from_roster_digest: bytes,
    previous_transition: bytes,
    to_epoch: int,
    to_roster_digest: bytes,
    next_roster_bytes: bytes,
    last_old_size: int,
    last_old_root: bytes,
    last_old_receipt: bytes,
    profile: bytes,
    algorithm: bytes,
    component_key_ids: Sequence[bytes],
    domain: bytes,
    journal: bytes,
    repository: bytes,
    target_log: bytes,
) -> bytes:
    if to_epoch != from_epoch + 1:
        raise ValueError("transition epoch adjacency")
    if len(target) > 4096:
        raise ValueError("target bound")
    if sha384(next_roster_bytes) != to_roster_digest:
        raise ValueError("successor roster digest")
    if len(last_old_root) != 48:
        raise ValueError("sha384 root width")
    out = bytearray(TRANSITION_TAG)
    out += signed_header(profile, algorithm, component_key_ids)
    out += ctx(domain, journal, repository, target_log, to_epoch)
    out += d16(team) + b_bytes(target) + d16(publication_log) + b_bytes(origin) + k48(prior_policy_digest)
    out += u64(from_epoch) + k48(from_roster_digest) + k48(previous_transition)
    out += u64(to_epoch) + k48(to_roster_digest) + b_bytes(next_roster_bytes)
    out += u64(last_old_size) + id384(SHA384_ALG, last_old_root) + k48(last_old_receipt)
    if len(out) > 262_144:
        raise ValueError("transition payload bound")
    return bytes(out)


def decode_transition_payload(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(TRANSITION_TAG)
    header = decode_signed_header(r)
    domain, domain_at = r.d()
    journal, journal_at = r.d()
    repository, _, repo_at = r.b()
    target_log, target_log_at = r.d()
    policy_epoch, policy_epoch_at = r.u64()
    team, team_at = r.d()
    target, _, target_at = r.b()
    publication_log, publication_log_at = r.d()
    origin, _, origin_at = r.b()
    prior_policy, prior_policy_at = r.k()
    from_epoch, from_at = r.u64()
    from_roster, from_roster_at = r.k()
    previous, previous_at = r.k()
    to_epoch, to_at = r.u64()
    to_roster, to_roster_at = r.k()
    next_roster_bytes, _, next_roster_at = r.b()
    last_size, last_size_at = r.u64()
    root_alg, _, root_alg_at = r.b()
    root_digest, _, root_at = r.b()
    if root_alg != SHA384_ALG or len(root_digest) != 48:
        raise WireError("InvalidValue", root_alg_at, "lastOldRoot Object_ID")
    last_receipt, last_receipt_at = r.k()
    r.finish()
    if to_epoch != from_epoch + 1:
        raise WireError("MonotonicityViolation", to_at, "toEpoch is not exactly fromEpoch + 1")
    if (previous == ZERO48) != (from_epoch == 0):
        raise WireError("InvalidValue", previous_at, "genesis predecessor marker")
    if len(target) > 4096:
        raise WireError("ResourceLimit", target_at, "target bound")
    if policy_epoch != to_epoch:
        raise WireError("InvalidValue", policy_epoch_at, "CTX is not successor policy epoch")
    if sha384(next_roster_bytes) != to_roster:
        raise WireError("DigestMismatch", to_roster_at, "successor roster digest")
    return {
        "header": header,
        "domain": domain,
        "journal": journal,
        "repository": repository,
        "targetLog": target_log,
        "policyEpoch": policy_epoch,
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
        "nextRosterBytes": next_roster_bytes,
        "lastOldSize": last_size,
        "lastOldRoot": root_digest,
        "lastOldReceipt": last_receipt,
        "offsets": {
            "team": team_at,
            "target": target_at,
            "publicationLog": publication_log_at,
            "origin": origin_at,
            "priorPolicyDigest": prior_policy_at,
            "fromEpoch": from_at,
            "fromRosterDigest": from_roster_at,
            "previousTransition": previous_at,
            "toEpoch": to_at,
            "toRosterDigest": to_roster_at,
            "nextRosterBytes": next_roster_at,
            "lastOldSize": last_size_at,
            "lastOldRoot": root_at,
            "lastOldReceipt": last_receipt_at,
        },
    }


def encode_transition_package(payload: bytes, algorithm: bytes, signature: bytes, authority_evidence: bytes, policy_commit_evidence: bytes) -> bytes:
    out = signature_carrier(payload, algorithm, signature) + b_bytes(authority_evidence) + b_bytes(policy_commit_evidence)
    if len(out) > 262_144:
        raise ValueError("transition package bound")
    return out


def decode_transition_package(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    payload, _, payload_at = r.b()
    algorithm, _, algorithm_at = r.b()
    signature, _, signature_at = r.b()
    authority, _, authority_at = r.b()
    policy_commit, _, policy_at = r.b()
    r.finish()
    decoded = decode_transition_payload(payload)
    if algorithm != decoded["header"]["algorithm"]:
        raise WireError("InvalidValue", algorithm_at, "carrier/header algorithm mismatch")
    return {
        "payload": payload,
        "payloadOffset": payload_at,
        "algorithm": algorithm,
        "algorithmOffset": algorithm_at,
        "signature": signature,
        "signatureOffset": signature_at,
        "authorityEvidence": authority,
        "authorityOffset": authority_at,
        "policyCommitEvidence": policy_commit,
        "policyCommitOffset": policy_at,
        "decodedPayload": decoded,
    }


def encode_policy_release_payload(
    *,
    team: bytes,
    target: bytes,
    policy_id: bytes,
    policy_digest: bytes,
    policy_epoch: int,
    policy_version: int,
    predecessor_policy_digest: bytes,
    policy_bytes: bytes,
    transition_id: bytes,
    to_roster_digest: bytes,
    effective_cut: int,
    profile: bytes,
    algorithm: bytes,
    component_key_ids: Sequence[bytes],
    domain: bytes,
    journal: bytes,
    repository: bytes,
    target_log: bytes,
) -> bytes:
    if sha384(policy_bytes) == policy_digest:
        raise ValueError("policy digest must use canonical policy-digest/v1, not raw SHA-384")
    if canonical_policy_digest(policy_bytes) != policy_digest:
        raise ValueError("policy digest mismatch")
    out = bytearray(POLICY_RELEASE_TAG)
    out += signed_header(profile, algorithm, component_key_ids)
    out += ctx(domain, journal, repository, target_log, policy_epoch)
    out += d16(team) + b_bytes(target) + k48(policy_id) + k48(policy_digest)
    out += u64(policy_epoch) + u64(policy_version) + k48(predecessor_policy_digest)
    out += b_bytes(policy_bytes) + k48(transition_id) + k48(to_roster_digest) + u64(effective_cut)
    if len(out) > 262_144:
        raise ValueError("policy release bound")
    return bytes(out)


def decode_policy_release_payload(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(POLICY_RELEASE_TAG)
    header = decode_signed_header(r)
    domain, domain_at = r.d()
    journal, journal_at = r.d()
    repository, _, repository_at = r.b()
    target_log, target_log_at = r.d()
    ctx_epoch, ctx_epoch_at = r.u64()
    team, team_at = r.d()
    target, _, target_at = r.b()
    policy_id, policy_id_at = r.k()
    policy_digest, policy_digest_at = r.k()
    epoch, epoch_at = r.u64()
    version, version_at = r.u64()
    predecessor, predecessor_at = r.k()
    policy_bytes, _, policy_bytes_at = r.b()
    transition_id, transition_at = r.k()
    roster_digest, roster_at = r.k()
    effective_cut, cut_at = r.u64()
    r.finish()
    if ctx_epoch != epoch:
        raise WireError("InvalidValue", epoch_at, "CTX/policy epoch mismatch")
    if canonical_policy_digest(policy_bytes) != policy_digest:
        raise WireError("DigestMismatch", policy_digest_at, "canonical policy digest")
    return {
        "header": header,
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
            "policyEpoch": epoch_at,
            "policyDigest": policy_digest_at,
            "predecessorPolicyDigest": predecessor_at,
            "transitionID": transition_at,
            "toRosterDigest": roster_at,
            "effectiveCut": cut_at,
        },
    }


def encode_policy_release_package(payload: bytes, algorithm: bytes, signature: bytes) -> bytes:
    return signature_carrier(payload, algorithm, signature)


def decode_policy_release_package(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    payload, _, payload_at = r.b()
    algorithm, _, algorithm_at = r.b()
    signature, _, signature_at = r.b()
    r.finish()
    decoded = decode_policy_release_payload(payload)
    if algorithm != decoded["header"]["algorithm"]:
        raise WireError("InvalidValue", algorithm_at, "carrier/header algorithm mismatch")
    return {"payload": payload, "algorithm": algorithm, "signature": signature, "decodedPayload": decoded}


# Exact M6 hosted-witness request/receipt wire model, mirrored for corpus generation.
def put_policy_pin(pin: Mapping[str, object]) -> bytes:
    return k48(bytes(pin["policyID"])) + k48(bytes(pin["policyDigest"])) + u64(int(pin["epoch"])) + u64(int(pin["version"]))


def put_roster_pin(pin: Mapping[str, object]) -> bytes:
    operators = sorted(bytes(x) for x in pin["operators"])
    return (
        k48(bytes(pin["rosterDigest"]))
        + u64(int(pin["epoch"]))
        + u64(int(pin["quorum"]))
        + u64(int(pin["faultF"]))
        + n32(len(operators))
        + b"".join(b_bytes(x) for x in operators)
    )


def put_publication_pin(pin: Mapping[str, object]) -> bytes:
    root = bytes(pin["treeRoot"])
    if len(root) != 32:
        raise ValueError("M6 publication tree root is 32 bytes")
    heads = list(pin.get("strictHeads", []))
    out = b_bytes(bytes(pin["origin"])) + u64(int(pin["treeSize"])) + b_bytes(root) + n32(len(heads))
    for head in heads:
        digest = bytes(head)
        if len(digest) != 48:
            raise ValueError("strict head digest width")
        out += id384(SHA384_ALG, digest)
    return out


def encode_witness_request(
    *,
    request_id: bytes,
    policy_pin: Mapping[str, object],
    roster_pin: Mapping[str, object],
    publication_pin: Mapping[str, object],
) -> bytes:
    if not request_id or len(request_id) > 128:
        raise ValueError("request id bound")
    return (
        tag("hosted-witness/request/v1")
        + u64(1)
        + b_bytes(request_id)
        + put_policy_pin(policy_pin)
        + put_roster_pin(roster_pin)
        + put_publication_pin(publication_pin)
    )


def encode_witness_receipt(
    *,
    request_bytes: bytes,
    policy_pin: Mapping[str, object],
    roster_pin: Mapping[str, object],
    publication_pin: Mapping[str, object],
    counted_operators: Sequence[bytes],
    signed_note: bytes,
    strict_items: Sequence[bytes],
    chain_link_evidence: Sequence[bytes],
) -> bytes:
    operators = sorted(bytes(x) for x in counted_operators)
    if len(operators) != len(set(operators)):
        raise ValueError("duplicate counted operator")
    out = bytearray(tag("hosted-witness/receipt/v1"))
    out += u64(1) + k48(sha384(request_bytes))
    out += put_policy_pin(policy_pin) + put_roster_pin(roster_pin) + put_publication_pin(publication_pin)
    out += n32(len(operators)) + b"".join(b_bytes(x) for x in operators)
    out += b_bytes(signed_note) + n32(len(strict_items))
    for item in strict_items:
        out += b_bytes(item)
    out += n32(len(chain_link_evidence))
    for item in chain_link_evidence:
        out += b_bytes(item)
    return bytes(out)


def read_typed_id_head(r: Reader) -> bytes:
    alg, _, alg_at = r.b()
    digest, _, digest_at = r.b()
    if alg != SHA384_ALG or len(digest) != 48:
        raise WireError("InvalidValue", alg_at, "strict head Object_ID")
    return digest


def decode_publication_pin(r: Reader) -> Mapping[str, object]:
    origin, _, origin_at = r.b()
    size, size_at = r.u64()
    root, _, root_at = r.b()
    if not origin or size == 0 or len(root) != 32:
        raise WireError("InvalidValue", root_at, "publication pin")
    count, count_at = r.u32()
    heads = [read_typed_id_head(r) for _ in range(count)]
    if heads != sorted(heads) or len(heads) != len(set(heads)):
        raise WireError("InvalidValue", count_at, "strict head ordering")
    return {"origin": origin, "treeSize": size, "treeRoot": root, "strictHeads": heads}


def decode_policy_pin(r: Reader) -> Mapping[str, object]:
    policy_id, _ = r.k()
    digest, _ = r.k()
    epoch, _ = r.u64()
    version, _ = r.u64()
    return {"policyID": policy_id, "policyDigest": digest, "epoch": epoch, "version": version}


def decode_roster_pin(r: Reader) -> Mapping[str, object]:
    digest, _ = r.k()
    epoch, _ = r.u64()
    quorum, _ = r.u64()
    fault, _ = r.u64()
    count, count_at = r.u32()
    operators = []
    previous = b""
    for _ in range(count):
        operator, operator_at = r.d()
        if operators and operator <= previous:
            raise WireError("InvalidValue", operator_at, "operator ordering")
        previous = operator
        operators.append(operator)
    if not (1 <= quorum <= count and fault < quorum and 2 * quorum > count + fault):
        raise WireError("InvalidValue", count_at, "roster pin quorum")
    return {"rosterDigest": digest, "epoch": epoch, "quorum": quorum, "faultF": fault, "operators": operators}


def decode_witness_request(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(tag("hosted-witness/request/v1"))
    version, version_at = r.u64()
    if version != 1:
        raise WireError("InvalidValue", version_at, "request version")
    request_id, _, request_at = r.b()
    if not request_id or len(request_id) > 128:
        raise WireError("InvalidValue", request_at, "request id")
    policy = decode_policy_pin(r)
    roster = decode_roster_pin(r)
    publication = decode_publication_pin(r)
    r.finish()
    return {"requestID": request_id, "policy": policy, "roster": roster, "publication": publication, "digest": sha384(data)}


def decode_witness_receipt(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(tag("hosted-witness/receipt/v1"))
    version, version_at = r.u64()
    if version != 1:
        raise WireError("InvalidValue", version_at, "receipt version")
    request_digest, request_at = r.k()
    policy = decode_policy_pin(r)
    roster = decode_roster_pin(r)
    publication = decode_publication_pin(r)
    op_count, op_count_at = r.u32()
    operators = []
    previous = b""
    for _ in range(op_count):
        operator, operator_at = r.d()
        if operators and operator <= previous:
            raise WireError("InvalidValue", operator_at, "counted operator ordering")
        previous = operator
        operators.append(operator)
    note, _, note_at = r.b()
    strict_count, strict_count_at = r.u32()
    strict_items = []
    for _ in range(strict_count):
        item, _, _ = r.b()
        strict_items.append(item)
    link_count, link_count_at = r.u32()
    links = []
    for _ in range(link_count):
        item, _, _ = r.b()
        links.append(item)
    r.finish()
    return {
        "requestDigest": request_digest,
        "policy": policy,
        "roster": roster,
        "publication": publication,
        "operators": operators,
        "signedNote": note,
        "strictItems": strict_items,
        "chainLinkEvidence": links,
        "digest": sha384(data),
    }


EVIDENCE_KIND = {
    "anchor": 1,
    "policy-chain": 2,
    "transition": 3,
    "roster": 4,
    "request": 5,
    "receipt": 6,
    "checkpoint": 7,
    "strict-item": 8,
    "chain-link": 9,
    "git-mapping": 10,
    "live-check": 11,
}
EVIDENCE_KIND_NAME = {value: key for key, value in EVIDENCE_KIND.items()}


def encode_evidence_entry(kind: int, index: int, content_id: bytes, inline: bytes) -> bytes:
    if inline and sha384(inline) != content_id:
        raise ValueError("inline content ID mismatch")
    return u64(kind) + u64(index) + k48(content_id) + b_bytes(inline)


def encode_evidence_descriptor(
    *,
    epoch: int,
    roster_digest: bytes,
    transition_id: bytes,
    policy_digest: bytes,
    request_digest: bytes,
    receipt_digest: bytes,
    entries: Sequence[Mapping[str, object]],
) -> bytes:
    normalized = []
    for item in entries:
        kind = int(item["kind"])
        index = int(item["index"])
        content_id = bytes(item["contentID"])
        inline = bytes(item.get("inline", b""))
        if kind not in EVIDENCE_KIND_NAME:
            raise ValueError("unknown evidence kind")
        normalized.append((kind, index, content_id, inline))
    if len(normalized) != len({(x[0], x[1]) for x in normalized}):
        raise ValueError("duplicate evidence kind/index")
    normalized.sort(key=lambda x: (x[0], x[1]))
    by_kind: Dict[int, List[int]] = {}
    for kind, index, _, _ in normalized:
        by_kind.setdefault(kind, []).append(index)
    if any(indices != list(range(len(indices))) for indices in by_kind.values()):
        raise ValueError("noncontiguous evidence indices")
    out = bytearray(WITNESS_EVIDENCE_TAG)
    out += u64(epoch) + k48(roster_digest) + k48(transition_id) + k48(policy_digest) + k48(request_digest) + k48(receipt_digest)
    entries_blob = b"".join(encode_evidence_entry(*item) for item in normalized)
    out += n32(len(normalized)) + entries_blob
    return bytes(out)


def decode_evidence_descriptor(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(WITNESS_EVIDENCE_TAG)
    epoch, epoch_at = r.u64()
    roster, roster_at = r.k()
    transition, transition_at = r.k()
    policy, policy_at = r.k()
    request, request_at = r.k()
    receipt, receipt_at = r.k()
    count, count_at = r.u32()
    entries = []
    seen = set()
    for _ in range(count):
        kind, kind_at = r.u64()
        index, index_at = r.u64()
        content_id, content_at = r.k()
        inline, _, inline_at = r.b()
        if kind not in EVIDENCE_KIND_NAME:
            raise WireError("InvalidValue", kind_at, "unknown evidence kind")
        if (kind, index) in seen:
            raise WireError("InvalidValue", kind_at, "duplicate evidence kind/index")
        seen.add((kind, index))
        if inline and sha384(inline) != content_id:
            raise WireError("DigestMismatch", content_at, "inline content ID")
        entries.append({"kind": kind, "kindName": EVIDENCE_KIND_NAME[kind], "index": index, "contentID": content_id, "inline": inline, "offset": kind_at})
    r.finish()
    keys = [(x["kind"], x["index"]) for x in entries]
    if keys != sorted(keys):
        raise WireError("InvalidValue", count_at, "evidence entries out of canonical order")
    by_kind = {}
    for entry in entries:
        by_kind.setdefault(entry["kind"], []).append(entry)
    for kind, group in by_kind.items():
        indices = [entry["index"] for entry in group]
        if indices != list(range(len(group))):
            raise WireError("InvalidValue", int(group[0]["offset"]), "evidence kind indices are not contiguous from zero")
    return {
        "epoch": epoch,
        "rosterDigest": roster,
        "transitionID": transition,
        "policyDigest": policy,
        "requestDigest": request,
        "receiptDigest": receipt,
        "entries": entries,
        "offsets": {"epoch": epoch_at, "rosterDigest": roster_at, "transitionID": transition_at, "policyDigest": policy_at, "requestDigest": request_at, "receiptDigest": receipt_at, "entriesCount": count_at},
    }


def encode_witness_state(
    *,
    scope: bytes,
    publication_log: bytes,
    origin: bytes,
    epoch: int,
    roster_digest: bytes,
    transition_id: bytes,
    size: int,
    root: bytes,
    receipt_digest: bytes,
    counted_operators: Sequence[bytes],
    fence: int,
) -> bytes:
    ordered = sorted(bytes(x) for x in counted_operators)
    if len(ordered) != len(set(ordered)):
        raise ValueError("duplicate counted operator")
    out = bytearray(WITNESS_STATE_TAG)
    out += b_bytes(scope) + d16(publication_log) + b_bytes(origin) + u64(epoch) + k48(roster_digest) + k48(transition_id)
    out += u64(size) + id384(SHA384_ALG, root) + k48(receipt_digest) + raw_list([d16(x) for x in ordered]) + u64(fence)
    return bytes(out)


def decode_witness_state(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    r.exact_tag(WITNESS_STATE_TAG)
    scope, _, scope_at = r.b()
    publication_log, log_at = r.d()
    origin, _, origin_at = r.b()
    epoch, epoch_at = r.u64()
    roster, roster_at = r.k()
    transition, transition_at = r.k()
    size, size_at = r.u64()
    alg, _, alg_at = r.b()
    root_digest, _, root_at = r.b()
    if alg != SHA384_ALG or len(root_digest) != 48:
        raise WireError("InvalidValue", alg_at, "root Object_ID")
    receipt, receipt_at = r.k()
    count, count_at = r.u32()
    counted = []
    offsets = []
    previous = b""
    for _ in range(count):
        op, op_at = r.d()
        if counted and op <= previous:
            raise WireError("InvalidValue", op_at, "counted operator ordering")
        previous = op
        counted.append(op)
        offsets.append(op_at)
    fence, fence_at = r.u64()
    r.finish()
    return {
        "scope": scope,
        "publicationLog": publication_log,
        "origin": origin,
        "epoch": epoch,
        "rosterDigest": roster,
        "transitionID": transition,
        "size": size,
        "root": root_digest,
        "receiptDigest": receipt,
        "countedOperators": counted,
        "fence": fence,
        "offsets": {"epoch": epoch_at, "rosterDigest": roster_at, "transitionID": transition_at, "size": size_at, "root": root_at, "receiptDigest": receipt_at, "countedOperators": count_at, "fence": fence_at},
    }


# PCC v1/v2 structural reader/writer.  Type constants match change_proof.rs.
TYPE_UINT = 1
TYPE_BOOL = 2
TYPE_BYTES = 3
TYPE_BYTES_LIST = 4
RECORD_COUNT = 11


@dataclass
class PccField:
    ident: int
    kind: int
    payload: bytes

    def encode(self) -> bytes:
        return u64(self.ident) + u64(self.kind) + b_bytes(encode_pcc_payload(self.kind, self.payload))


def encode_pcc_payload(kind: int, payload: bytes) -> bytes:
    return payload


def decode_list_payload(payload: bytes) -> List[bytes]:
    r = Reader(payload)
    count, _ = r.u32()
    out = []
    for _ in range(count):
        item, _, _ = r.b()
        out.append(item)
    r.finish()
    return out


def encode_list_payload(items: Sequence[bytes]) -> bytes:
    return list_bytes(items)


def encode_pcc_field_set(fields: Sequence[PccField]) -> bytes:
    ordered = sorted(fields, key=lambda field: field.ident)
    if len({x.ident for x in ordered}) != len(ordered):
        raise ValueError("duplicate PCC field")
    return n32(len(ordered)) + b"".join(field.encode() for field in ordered)


def encode_pcc_record(kind: int, fields: Sequence[PccField]) -> bytes:
    return u64(kind) + b_bytes(encode_pcc_field_set(fields))


def decode_pcc_record(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    kind, _ = r.u64()
    field_set, _, _ = r.b()
    r.finish()
    fr = Reader(field_set)
    count, _ = fr.u32()
    fields = []
    for _ in range(count):
        ident, _ = fr.u64()
        field_kind, _ = fr.u64()
        payload, _, _ = fr.b()
        fields.append(PccField(ident, field_kind, payload))
    fr.finish()
    return {"kind": kind, "fields": fields, "bytes": data}


def split_pcc(data: bytes) -> Mapping[str, object]:
    r = Reader(data)
    version_tag, tag_at = r.take(len(CHANGE_PROOF_V1), "outer tag")
    count, count_at = r.u32()
    records = []
    spans = []
    for _ in range(count):
        body, len_at, data_at = r.b()
        records.append(decode_pcc_record(body))
        spans.append((len_at, data_at, len(body)))
    trailer, _, trailer_at = r.b()
    if len(trailer) != 48:
        raise WireError("InvalidValue", trailer_at, "transport digest length")
    r.finish()
    return {"tag": version_tag, "records": records, "transportDigest": trailer, "spans": spans, "count": count}


def encode_pcc(records: Sequence[Mapping[str, object]], version: int) -> bytes:
    proof_tag = CHANGE_PROOF_V2 if version == 2 else CHANGE_PROOF_V1
    out = bytearray(proof_tag)
    out += n32(len(records))
    digest = ZERO48
    for record in records:
        body = encode_pcc_record(int(record["kind"]), list(record["fields"]))
        out += b_bytes(body)
        if int(record["kind"]) == 10:  # Capsule: the v1/v2 transport preimage ends here.
            digest = sha384(bytes(out))
    out += b_bytes(digest)
    return bytes(out)


def record_by_kind(records: Sequence[Mapping[str, object]], kind: int) -> Mapping[str, object]:
    matches = [record for record in records if int(record["kind"]) == kind]
    if len(matches) != 1:
        raise ValueError(f"expected one PCC record kind {kind}")
    return matches[0]


def get_field(record: Mapping[str, object], ident: int) -> PccField:
    matches = [field for field in record["fields"] if field.ident == ident]
    if len(matches) != 1:
        raise ValueError(f"expected PCC field {ident}")
    return matches[0]


def replace_field(record: Mapping[str, object], ident: int, kind: int, payload: bytes) -> None:
    fields = list(record["fields"])
    for index, field in enumerate(fields):
        if field.ident == ident:
            fields[index] = PccField(ident, kind, payload)
            record["fields"] = fields
            return
    raise ValueError(f"missing PCC field {ident}")


def pcc_record_body_without(record: Mapping[str, object], excluded: Iterable[int]) -> bytes:
    excluded_set = set(excluded)
    return encode_pcc_record(int(record["kind"]), [field for field in record["fields"] if field.ident not in excluded_set])


def uint_payload(value: int) -> bytes:
    return u64(value)


def bool_payload(value: bool) -> bytes:
    return u64(1 if value else 0)


def bytes_payload(value: bytes) -> bytes:
    return value



def typed_id384(digest: bytes) -> bytes:
    if len(digest) != 48:
        raise ValueError("sha384 typed IDs require 48 digest bytes")
    return b_bytes(b"sha384") + b_bytes(digest)


def encode_reconciliation_state(
    *,
    roster_digest: bytes,
    roster_epoch: int,
    operators: List[bytes],
    origin: bytes,
    git_evidence: bytes,
    tree_size: int,
    evaluation_time: int = 150,
) -> bytes:
    """Encode a deterministic synthetic affirmative reconciliation state.

    This is test/fixture tooling.  The state is canonical and internally
    consistent, but its embedded evidence IDs are synthetic local evidence,
    not external tenant data.
    """
    if len(roster_digest) != 48:
        raise ValueError("roster digest must be SHA-384")
    operators = sorted(operators)
    if len(operators) != 4 or any(len(x) != 16 for x in operators):
        raise ValueError("the synthetic reconciliation state expects four 16-byte operators")
    domain = bytes([0xD0]) * 16
    account = bytes([0xA0]) * 16
    quorum_operators = operators[:3]
    publication_root = sha256(git_evidence)
    note_digest32 = sha256(b"journey note " + git_evidence)
    native_root = sha384(b"journey native root " + git_evidence)
    head_id = sha384(b"journey reconciliation head " + git_evidence + roster_digest)
    anchor_payload = sha384(b"journey anchor payload " + git_evidence)
    dependent_payload = sha384(b"journey dependent payload " + git_evidence)
    checkpoint_ms = evaluation_time
    covered_through_ms = evaluation_time - 10
    native_size = max(3, tree_size)

    out = bytearray(b"pqvcs/witness-intake-reconciliation/v1\0")
    out += d16(domain)
    out += d16(account)
    out += b_bytes(origin)
    out += k48(roster_digest)
    out += u64(roster_epoch)
    out += n32(len(operators))
    for operator in operators:
        out += d16(operator)
    out += u64(3)  # quorum_q
    out += u64(1)  # fault_f
    out += b_bytes(b"sha384")
    out += u64(1_000)  # pair max age
    out += u64(1_000)  # check max age

    # One witnessed complete adjacent pair head with a three-operator quorum.
    out += n32(1)
    out += typed_id384(head_id)
    out += u64(1)  # heartbeat serial
    out += u64(3)  # publication size after positions 1 and 2
    out += b_bytes(publication_root)
    out += b_bytes(note_digest32)
    out += u64(native_size)
    out += typed_id384(native_root)
    out += u64(1)  # anchor position
    out += typed_id384(anchor_payload)
    out += u64(2)  # dependent position
    out += typed_id384(dependent_payload)
    out += u64(checkpoint_ms)
    out += u64(covered_through_ms)
    out += n32(len(quorum_operators))
    for operator in quorum_operators:
        out += d16(operator)
    evidence_entries = []
    for index, operator in enumerate(quorum_operators):
        evidence_id = sha384(b"journey gossip " + bytes([index]) + head_id)
        evidence_entries.append((evidence_id, operator))
    evidence_entries.sort(key=lambda item: item[0])
    out += n32(len(evidence_entries))
    for evidence_id, operator in evidence_entries:
        out += typed_id384(evidence_id)
        out += d16(operator)

    # The complete-pair clock exactly matches the retained head.
    out += u64(1)
    out += typed_id384(head_id)
    out += u64(3)
    out += b_bytes(publication_root)
    out += u64(covered_through_ms)
    out += u64(checkpoint_ms)
    out += u64(1)
    out += u64(evaluation_time + 59_000)

    # One ticketed obligation is already covered by the same witnessed head.
    out += n32(1)
    out += d16(account)
    out += d16(bytes([0xBB]) * 16)
    out += u64(3)
    out += typed_id384(sha384(b"journey stop payload"))
    out += typed_id384(sha384(b"journey issue head"))
    out += typed_id384(sha384(b"journey policy"))
    out += u64(evaluation_time - 50)
    out += u64(evaluation_time - 40)
    out += u64(evaluation_time + 1_000)
    out += u64(1)
    out += d16(account)
    out += u64(3)
    out += typed_id384(head_id)
    out += u64(covered_through_ms)

    # Obligation clock watermark and covering head.
    out += u64(1)
    out += u64(covered_through_ms)
    out += typed_id384(head_id)

    # Fresh monitor-check quorum intersecting the witness quorum in f+1 operators.
    out += u64(1)
    out += b_bytes(note_digest32)
    out += typed_id384(sha384(b"journey journal head"))
    out += u64(native_size)
    out += typed_id384(native_root)
    out += typed_id384(sha384(b"journey policy"))
    out += u64(evaluation_time - 20)
    out += u64(evaluation_time - 10)
    out += n32(len(quorum_operators))
    for operator in quorum_operators:
        out += d16(operator)
    return bytes(out)

def make_protected_v2(v1_bytes: bytes, descriptor: bytes, required: bool, strict: bool, reconciliation: bytes = b"") -> Tuple[bytes, Mapping[str, bytes]]:
    parsed = split_pcc(v1_bytes)
    if parsed["tag"] != CHANGE_PROOF_V1:
        raise ValueError("source is not change-proof/v1")
    records = [dict(kind=record["kind"], fields=list(record["fields"])) for record in parsed["records"]]
    header = record_by_kind(records, 1)
    replace_field(header, 1, TYPE_BYTES, bytes_payload(b"pqvcs/change-proof/v2"))
    publication = record_by_kind(records, 9)
    replace_field(publication, 11, TYPE_BOOL, bool_payload(required))
    replace_field(publication, 12, TYPE_BOOL, bool_payload(strict))
    replace_field(publication, 13, TYPE_BYTES, bytes_payload(descriptor))
    if reconciliation:
        replace_field(publication, 15, TYPE_BYTES, bytes_payload(reconciliation))
    publication_preimage = pcc_record_body_without(publication, [14])
    publication_digest = digest_domain(PUBLICATION_DIGEST_V2, publication_preimage)
    replace_field(publication, 14, TYPE_BYTES, bytes_payload(publication_digest))
    result = record_by_kind(records, 11)
    replace_field(result, 13, TYPE_BYTES, bytes_payload(publication_digest))
    provisional_prefix_records = records
    # The envelope digest commits to the framed prefix through Capsule using
    # the v2 domain; the trailing checksum remains raw SHA-384 of that prefix.
    temp = bytearray(CHANGE_PROOF_V2) + n32(len(records))
    for record in provisional_prefix_records:
        body = encode_pcc_record(int(record["kind"]), list(record["fields"]))
        temp += b_bytes(body)
        if int(record["kind"]) == 10:
            break
    envelope_digest = digest_domain(ENVELOPE_DIGEST_V2, bytes(temp))
    replace_field(result, 6, TYPE_BYTES, bytes_payload(envelope_digest))
    encoded = encode_pcc(records, 2)
    transport = split_pcc(encoded)["transportDigest"]
    return encoded, {"publicationDigest": publication_digest, "envelopeDigest": envelope_digest, "transportDigest": transport}
