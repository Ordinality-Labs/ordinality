#!/usr/bin/env python3
"""AT-C21/AT-13 unit and integration conformance vectors for docs/m4/python_replay.py."""

from __future__ import annotations

import hashlib
import shutil
import sys
import unittest
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import python_reader  # noqa: E402
import python_replay  # noqa: E402
import python_trust  # noqa: E402


def b(data: bytes) -> bytes:
    return python_trust.enc_bytes(data)


def u(value: int) -> bytes:
    return python_trust.enc_u64(value)


def n(value: int) -> bytes:
    return value.to_bytes(4, "big")


def oid(digest: bytes, algorithm: bytes = b"sha384") -> bytes:
    return b(algorithm) + b(digest)


DOMAIN = bytes([0x21]) * 16
JOURNAL = bytes([0x22]) * 16
REPO = bytes([0x23]) * 16
IDENTITY_LOG = bytes([0x24]) * 16
ACCOUNT = bytes([0x25]) * 16
REGION = b"test-region"
ZERO48 = bytes(48)


def sha384(data: bytes) -> bytes:
    return hashlib.sha384(data).digest()


class FakeBoundary(python_trust.PrimitiveBoundary):
    """Deterministic primitive oracle for structural replay vectors.

    Signature validity is deliberately cryptographic-boundary-shaped, not byte
    equality with the key.  The oracle rejects signatures ending in ``bad``;
    all other detached signatures are valid for these structural vectors.
    """

    def agreement(self) -> python_trust.PrimitiveAgreement:
        return python_trust.PrimitiveAgreement(
            provider="aws-lc-rs",
            provider_version="1.19.0",
            sys_version="0.47.0",
            backend="python-test-oracle",
            algorithms=frozenset((python_trust.ALG_STRICT,)),
            digests=frozenset(("sha256", "sha384", "sha512")),
            hss=None,
        )

    def digest(self, algorithm: str, data: bytes) -> bytes:
        return hashlib.new(algorithm, data).digest()

    def verify(
        self, algorithm: bytes, typed_key: bytes, payload: bytes, signature: bytes
    ) -> python_trust.PrimitiveVerifyResult:
        if algorithm != python_trust.ALG_STRICT:
            return python_trust.PrimitiveVerifyResult("unavailable", "test oracle supports strict ML-DSA only")
        return python_trust.PrimitiveVerifyResult(
            "false" if signature.endswith(b"bad") else "true",
            "test oracle verdict",
        )


def strict_key(seed: bytes) -> Tuple[bytes, bytes, bytes]:
    public = (sha384(b"strict-public" + seed) * 54)[:2592]
    typed = python_trust.typed_public_key(python_trust.ALG_STRICT, public)
    key_id = sha384(b(b"ML-DSA-87") + b(public))
    return typed, key_id, public


def sh_strict(key_id: bytes) -> bytes:
    return (
        b(python_reader.PROFILE_STRICT_ID)
        + b(python_trust.ALG_STRICT)
        + n(1)
        + b(key_id)
    )


def rootdigest_payload(purpose: int, payload: bytes) -> bytes:
    return python_trust.rootdigest_v2(purpose, payload)


def envelope_payload(
    index: int,
    previous_hash: bytes,
    payload: bytes,
    signature: bytes,
    *,
    merge_record: bytes = b"",
    identity_position: int = 0,
    identity_size: int = 0,
    identity_root: bytes = ZERO48,
    generated_policy_output: bool = False,
) -> bytes:
    signature_hash = b"" if generated_policy_output else sha384(signature)
    return (
        b"pqvcs/envelope/v2\0"
        + u(index)
        + b(previous_hash)
        + b(sha384(payload))
        + b(signature_hash)
        + u(1_700_000_000_000 + index)
        + u(identity_position)
        + b(b"")
        + b(DOMAIN)
        + b(JOURNAL)
        + u(index)
        + b(REPO)
        + b(merge_record)
        + b(bytes([0x31]) * 48)
        + b(bytes([0x32]) * 48)
        + b(bytes([0x33]) * 48)
        + u(identity_size)
        + b(identity_root)
    )


def prefix_entries(
    payloads: Sequence[bytes],
    *,
    signatures: Optional[Sequence[bytes]] = None,
    merges: Optional[Sequence[bytes]] = None,
) -> List[python_replay.PrefixEntry]:
    signatures = list(signatures or [b"detached-signature"] * len(payloads))
    merges = list(merges or [b""] * len(payloads))
    entries: List[python_replay.PrefixEntry] = []
    previous = ZERO48
    for index, payload in enumerate(payloads):
        envelope = envelope_payload(
            index,
            previous,
            payload,
            signatures[index],
            merge_record=merges[index],
            identity_size=index,
        )
        entries.append(python_replay.PrefixEntry(envelope, payload, signatures[index]))
        previous = sha384(envelope)
    return entries


def identity_payload(
    signer_key: bytes,
    lineage: bytes,
    kind: int,
    phase: int,
    generation: int,
    target_key: bytes,
    *,
    new_typed_key: bytes = b"",
    request_id: bytes = b"",
    purposes: int = 1,
    not_after_ms: int = 10_000,
    account: bytes = ACCOUNT,
    domain: bytes = DOMAIN,
    epoch: int = 0,
) -> bytes:
    return (
        b"pqvcs/identity/v2\0"
        + sh_strict(signer_key)
        + b(domain)
        + b(IDENTITY_LOG)
        + b(account)
        + b(lineage)
        + u(epoch)
        + u(kind)
        + u(phase)
        + u(generation)
        + b(target_key)
        + b(new_typed_key)
        + u(1)
        + u(purposes)
        + u(not_after_ms)
        + b(request_id)
        + b(b"")
        + n(0)
        + b"\x00"
    )


def approval_payload(
    signer_key: bytes,
    approver: bytes,
    proposal_digest: bytes,
    generation: int,
    *,
    role: int = python_replay.ROLE_ACCOUNT_DEVICE,
    decision: int = python_replay.DECISION_APPROVE,
    account: bytes = ACCOUNT,
    domain: bytes = DOMAIN,
    epoch: int = 0,
) -> bytes:
    return (
        b"pqvcs/approval/v2\0"
        + sh_strict(signer_key)
        + b(domain)
        + b(IDENTITY_LOG)
        + b(account)
        + b(approver)
        + u(epoch)
        + oid(proposal_digest)
        + u(generation)
        + u(role)
        + u(decision)
    )


def merge_record_payload(
    *,
    repo: bytes = REPO,
    actual_head: bytes = bytes([0x41]) * 48,
    source: bytes = bytes([0x42]) * 48,
    bases: Sequence[bytes] = (bytes([0x43]) * 48, bytes([0x44]) * 48),
    policy_id: bytes = bytes([0x45]) * 48,
    resolutions: Sequence[Tuple[bytes, bytes]] = ((b"sha384", bytes([0x46]) * 48),),
    result_tree: Tuple[bytes, bytes] = (b"sha384", bytes([0x47]) * 48),
    engine_id: bytes = python_replay.MERGE_ENGINE_ID,
    engine_version: int = python_replay.MERGE_ENGINE_VERSION,
) -> bytes:
    encoded_bases = sorted(b(item) for item in bases)
    encoded_resolutions = sorted(oid(digest, algorithm) for algorithm, digest in resolutions)
    return (
        b"pqvcs/merge-record/v1\0"
        + b(engine_id)
        + n(engine_version)
        + repo
        + b(actual_head)
        + b(source)
        + n(len(encoded_bases))
        + b"".join(encoded_bases)
        + b(policy_id)
        + n(len(encoded_resolutions))
        + b"".join(encoded_resolutions)
        + oid(result_tree[1], result_tree[0])
    )


def merge_facts() -> python_replay.MergeFacts:
    """Independent merge oracle vector; intentionally not derived by replay code."""
    return python_replay.MergeFacts(
        repo=REPO,
        actual_head=bytes([0x41]) * 48,
        source=bytes([0x42]) * 48,
        recomputed_bases=(bytes([0x43]) * 48, bytes([0x44]) * 48),
        policy_id=bytes([0x45]) * 48,
        resolution_ids=((b"sha384", bytes([0x46]) * 48),),
        result_tree_id=(b"sha384", bytes([0x47]) * 48),
    )


def ctx_bytes() -> bytes:
    return b(DOMAIN) + b(JOURNAL) + b(REPO) + b(IDENTITY_LOG) + u(0)


def redaction_sh() -> bytes:
    return sh_strict(bytes([0x51]) * 48)


def copy_row(copy: int, outcome: int, ack: bytes = b"") -> bytes:
    return b(bytes([copy]) * 16) + b(bytes([copy + 1]) * 48) + u(outcome) + b(ack)


def redaction_payload(
    original_digest: bytes,
    phase: int,
    generation: int,
    *,
    original_seq: int = 9,
    prev_status: bytes = b"",
    auth_ref: bytes = b"",
    rows: Sequence[bytes] = (),
    observed_cut: int = 20,
    reason: int = 1,
) -> bytes:
    return (
        b"pqvcs/redaction/v1\0"
        + redaction_sh()
        + ctx_bytes()
        + oid(original_digest)
        + u(original_seq)
        + u(generation)
        + u(phase)
        + u(reason)
        + b(REGION)
        + b(prev_status)
        + b(auth_ref)
        + u(observed_cut)
        + n(len(rows))
        + b"".join(rows)
    )


def redacted_payload(
    original_digest: bytes,
    generation: int,
    authorization_digest: bytes,
    *,
    original_seq: int = 9,
    original_header_digest: bytes = bytes([0x61]) * 48,
    status: int = 3,
    reason: int = 1,
) -> bytes:
    return (
        b"pqvcs/redacted/v1\0"
        + redaction_sh()
        + ctx_bytes()
        + oid(original_digest)
        + u(original_seq)
        + oid(original_header_digest)
        + oid(authorization_digest)
        + u(generation)
        + u(status)
        + u(reason)
        + b(REGION)
    )


def expect_replay_error(test: unittest.TestCase, exc: python_replay.ReplayError, family: str, kind: str, position: int, offset: Optional[int] = None) -> None:
    test.assertEqual(family, exc.family)
    test.assertEqual(kind, exc.kind)
    test.assertEqual(position, exc.position)
    if offset is not None:
        test.assertEqual(offset, exc.offset)


class PrefixReplayVectorTests(unittest.TestCase):
    def test_positive_prefix_exact_outcome_vector(self):
        payloads = [rootdigest_payload(3, b"alpha"), rootdigest_payload(3, b"beta"), rootdigest_payload(3, b"gamma")]
        entries = prefix_entries(payloads)
        pins = python_replay.PrefixPins(
            DOMAIN,
            JOURNAL,
            REPO,
            seqs=(0, 1, 2),
            identity_positions=(0, 0, 0),
            identity_sizes=(0, 1, 2),
            identity_roots=(ZERO48, ZERO48, ZERO48),
        )
        outcome = python_replay.replay_prefix(entries, FakeBoundary(), pins=pins)
        expected = {
            "entries": [
                {
                    "position": index,
                    "entryID": sha384(payload).hex(),
                    "payloadType": "rootdigest/v2",
                    "identityPosition": 0,
                    "identitySize": index,
                    "hasMergeRecord": False,
                }
                for index, payload in enumerate(payloads)
            ],
            "headEnvelopeHash": sha384(entries[-1].envelope).hex(),
            "mergePositions": [],
        }
        python_replay.compare_plain(outcome.plain(), expected, "prefix")
        self.assertEqual(expected, outcome.plain())

    def test_positive_prefix_recognizes_exact_inline_merge_carrier(self):
        merge = merge_record_payload()
        payload = rootdigest_payload(3, b"merge-payload")
        entries = prefix_entries([payload], merges=[merge])
        outcome = python_replay.replay_prefix(entries, FakeBoundary())
        self.assertEqual([0], list(outcome.merge_positions))
        self.assertTrue(outcome.entries[0].has_merge_record)

    def test_previous_hash_mutant_reports_scope_mismatch_at_exact_field_content_byte(self):
        entries = prefix_entries([rootdigest_payload(3, b"one"), rootdigest_payload(3, b"two")])
        offset = python_replay.field_offset("envelope/v2", entries[1].envelope, "prevEntryHash")
        mutated = bytearray(entries[1].envelope)
        mutated[offset] ^= 1
        entries[1] = python_replay.PrefixEntry(bytes(mutated), entries[1].payload, entries[1].signature)
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "ScopeMismatch", 1, offset)

    def test_wrong_index_reports_decisive_last_u64_byte(self):
        payload = rootdigest_payload(3, b"one")
        entries = prefix_entries([payload])
        offset = python_replay.field_offset("envelope/v2", entries[0].envelope, "index")
        mutated = bytearray(entries[0].envelope)
        mutated[offset] = 1
        entries[0] = python_replay.PrefixEntry(bytes(mutated), payload, entries[0].signature)
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "InvalidValue", 0, offset)

    def test_duplicate_entry_id_is_first_failure_even_with_valid_chain(self):
        payload = rootdigest_payload(3, b"same")
        entries = prefix_entries([payload, payload])
        offset = python_replay.field_offset("envelope/v2", entries[1].envelope, "entryID")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "InvalidValue", 1, offset)
        self.assertIn("duplicate", caught.exception.detail)

    def test_identity_position_after_size_is_monotonicity_violation(self):
        payload = rootdigest_payload(3, b"one")
        envelope = envelope_payload(0, ZERO48, payload, b"sig", identity_position=2, identity_size=1)
        offset = python_replay.field_offset("envelope/v2", envelope, "identityPosition")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix([python_replay.PrefixEntry(envelope, payload, b"sig")], FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "MonotonicityViolation", 0, offset)

    def test_malformed_inline_merge_carrier_preserves_reader_error_and_position(self):
        payload = rootdigest_payload(3, b"one")
        entries = prefix_entries([payload], merges=[b"not-a-merge-record"])
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "InvalidValue", 0, 0)

    def test_generated_policy_output_may_have_empty_signature_hash_only_when_pinned(self):
        payload = rootdigest_payload(3, b"generated")
        envelope = envelope_payload(0, ZERO48, payload, b"", generated_policy_output=True)
        entry = python_replay.PrefixEntry(envelope, payload, b"", generated_policy_output=True)
        outcome = python_replay.replay_prefix([entry], FakeBoundary())
        self.assertEqual(1, len(outcome.entries))

        unsigned_user_entry = python_replay.PrefixEntry(envelope, payload, b"")
        offset = python_replay.field_offset("envelope/v2", envelope, "signatureHash")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix([unsigned_user_entry], FakeBoundary())
        expect_replay_error(self, caught.exception, "prefix", "InvalidValue", 0, offset)

    def test_scope_pin_mismatch_reports_exact_domain_content_byte(self):
        payload = rootdigest_payload(3, b"one")
        entries = prefix_entries([payload])
        pins = python_replay.PrefixPins(bytes([0x99]) * 16, JOURNAL, REPO)
        offset = python_replay.field_offset("envelope/v2", entries[0].envelope, "domain")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary(), pins=pins)
        expect_replay_error(self, caught.exception, "prefix", "ScopeMismatch", 0, offset)

    def test_identity_root_pin_mismatch_reports_exact_root_content_byte(self):
        entries = prefix_entries([rootdigest_payload(3, b"one"), rootdigest_payload(3, b"two")])
        wrong_roots = (ZERO48, bytes([0x91]) * 48)
        pins = python_replay.PrefixPins(DOMAIN, JOURNAL, REPO, identity_roots=wrong_roots)
        offset = python_replay.field_offset("envelope/v2", entries[1].envelope, "identityRoot")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary(), pins=pins)
        expect_replay_error(self, caught.exception, "prefix", "ScopeMismatch", 1, offset)

    def test_short_independent_pin_series_is_incomplete_never_success(self):
        entries = prefix_entries([rootdigest_payload(3, b"one"), rootdigest_payload(3, b"two")])
        pins = python_replay.PrefixPins(DOMAIN, JOURNAL, REPO, identity_roots=(ZERO48,))
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_prefix(entries, FakeBoundary(), pins=pins)
        expect_replay_error(self, caught.exception, "prefix", "Incomplete", 1)


class IdentityReplayVectorTests(unittest.TestCase):
    def setUp(self):
        self.boundary = FakeBoundary()
        self.typed_a, self.key_a, _ = strict_key(b"a")
        self.typed_b, self.key_b, _ = strict_key(b"b")
        self.typed_n, self.key_n, _ = strict_key(b"notice")
        self.lineage_a = bytes([0x71]) * 16
        self.lineage_b = bytes([0x72]) * 16
        self.lineage_n = bytes([0x73]) * 16
        self.enroll_a = identity_payload(
            self.key_a, self.lineage_a, 1, 2, 0, self.key_a, new_typed_key=self.typed_a
        )

    def signed(self, payload: bytes, signature: bytes = b"valid") -> python_replay.SignedRecordInput:
        return python_replay.SignedRecordInput(payload, signature)

    def add_device_vector(self) -> Tuple[List[python_replay.SignedRecordInput], bytes]:
        propose = identity_payload(
            self.key_a, self.lineage_b, 2, 1, 0, self.key_b, new_typed_key=self.typed_b
        )
        proposal_digest = sha384(propose)
        approval = approval_payload(self.key_a, self.key_a, proposal_digest, 0)
        apply = identity_payload(
            self.key_a,
            self.lineage_b,
            2,
            2,
            0,
            self.key_b,
            new_typed_key=self.typed_b,
            request_id=proposal_digest,
        )
        return [self.signed(self.enroll_a), self.signed(propose), self.signed(approval), self.signed(apply)], proposal_digest


    def notice_enrollment_items(self) -> List[python_replay.SignedRecordInput]:
        propose = identity_payload(
            self.key_a, self.lineage_n, 2, 1, 0, self.key_n, new_typed_key=self.typed_n
        )
        proposal_digest = sha384(propose)
        approval = approval_payload(self.key_a, self.key_a, proposal_digest, 0)
        apply = identity_payload(
            self.key_a,
            self.lineage_n,
            2,
            2,
            0,
            self.key_n,
            new_typed_key=self.typed_n,
            request_id=proposal_digest,
        )
        return [self.signed(self.enroll_a), self.signed(propose), self.signed(approval), self.signed(apply)]

    def test_positive_enroll_propose_approval_apply_exact_outcome_vector(self):
        items, proposal_digest = self.add_device_vector()
        replayer = python_replay.IdentityReplayer(
            self.boundary,
            [self.typed_a, self.typed_b],
            pins=python_replay.IdentityPins(DOMAIN, IDENTITY_LOG, epoch=0),
        )
        outcome = replayer.replay(items)
        self.assertEqual(4, outcome.verified_payloads)
        self.assertEqual(2, len(outcome.lineages))
        states = {item.lineage: item for item in outcome.lineages}
        self.assertEqual(python_replay.STATUS_ACTIVE, states[self.lineage_a].status)
        self.assertEqual(python_replay.STATUS_ACTIVE, states[self.lineage_b].status)
        self.assertEqual(1, states[self.lineage_a].generation)
        self.assertEqual(1, states[self.lineage_b].generation)
        self.assertEqual(1, len(outcome.approvals))
        approval = outcome.approvals[0]
        self.assertEqual(2, approval.position)
        self.assertEqual(self.key_a, approval.approver)
        self.assertEqual(proposal_digest, approval.proposal[1])
        self.assertEqual(0, approval.generation)
        self.assertEqual(python_replay.ROLE_ACCOUNT_DEVICE, approval.role)
        self.assertTrue(approval.counts_as_vote)

    def test_foreign_domain_is_refused_before_identity_state_change(self):
        foreign = identity_payload(
            self.key_a,
            self.lineage_a,
            1,
            2,
            0,
            self.key_a,
            new_typed_key=self.typed_a,
            domain=bytes([0x99]) * 16,
        )
        offset = python_replay.field_offset("identity/v2", foreign, "domain")
        replayer = python_replay.IdentityReplayer(
            self.boundary,
            [self.typed_a],
            pins=python_replay.IdentityPins(DOMAIN, IDENTITY_LOG, epoch=0),
        )
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(foreign)])
        expect_replay_error(self, caught.exception, "identity", "ScopeMismatch", 0, offset)
        self.assertEqual({}, replayer.lineages)

    def test_first_enrollment_must_be_self_signed_by_subject_key(self):
        foreign_signed = identity_payload(
            self.key_a, self.lineage_b, 1, 2, 0, self.key_b, new_typed_key=self.typed_b
        )
        offset = python_replay.field_offset("identity/v2", foreign_signed, "SH")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, self.typed_b])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(foreign_signed)])
        expect_replay_error(self, caught.exception, "identity", "ScopeMismatch", 0, offset)
        self.assertEqual({}, replayer.lineages)

    def test_second_first_enrollment_for_same_account_is_invalid_at_account(self):
        typed_c, key_c, _ = strict_key(b"c")
        lineage_c = bytes([0x74]) * 16
        second = identity_payload(key_c, lineage_c, 1, 2, 0, key_c, new_typed_key=typed_c)
        offset = python_replay.field_offset("identity/v2", second, "account")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, typed_c])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a), self.signed(second)])
        expect_replay_error(self, caught.exception, "identity", "InvalidValue", 1, offset)
        self.assertNotIn(lineage_c, replayer.lineages)

    def test_positive_rotation_installs_new_key_and_increments_generation(self):
        items, _proposal = self.add_device_vector()
        typed_rotated, key_rotated, _ = strict_key(b"rotated-positive")
        rotation = identity_payload(
            self.key_b,
            self.lineage_b,
            3,
            2,
            1,
            self.key_b,
            new_typed_key=typed_rotated,
        )
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, self.typed_b, typed_rotated])
        outcome = replayer.replay(items + [self.signed(rotation)])
        states = {item.lineage: item for item in outcome.lineages}
        self.assertEqual(key_rotated, states[self.lineage_b].key)
        self.assertEqual(2, states[self.lineage_b].generation)
        self.assertEqual(python_replay.STATUS_ACTIVE, states[self.lineage_b].status)

    def test_out_of_range_new_key_purpose_bits_fail_at_exact_u64_byte(self):
        bad = identity_payload(
            self.key_a,
            bytes([0x74]) * 16,
            1,
            2,
            0,
            self.key_a,
            new_typed_key=self.typed_a,
            purposes=0x80,
        )
        offset = python_replay.field_offset("identity/v2", bad, "purposes")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(bad)])
        expect_replay_error(self, caught.exception, "identity", "InvalidValue", 0, offset)
        self.assertEqual({}, replayer.lineages)

    def test_reused_new_key_is_invalid_at_new_typed_key_position(self):
        duplicate = identity_payload(
            self.key_a,
            bytes([0x75]) * 16,
            1,
            2,
            0,
            self.key_a,
            new_typed_key=self.typed_a,
            account=bytes([0x26]) * 16,
        )
        offset = python_replay.field_offset("identity/v2", duplicate, "newTypedPK")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a), self.signed(duplicate)])
        expect_replay_error(self, caught.exception, "identity", "InvalidValue", 1, offset)

    def test_stale_rotation_generation_reports_exact_u64_decisive_byte_and_no_state_change(self):
        items, _proposal = self.add_device_vector()
        rotated_key = strict_key(b"rotated")
        rotation = identity_payload(
            self.key_b,
            self.lineage_b,
            3,
            2,
            0,
            self.key_b,
            new_typed_key=rotated_key[0],
        )
        offset = python_replay.field_offset("identity/v2", rotation, "generation")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, self.typed_b, rotated_key[0]])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay(items + [self.signed(rotation)])
        expect_replay_error(self, caught.exception, "identity", "InvalidValue", 4, offset)
        self.assertIn("stale", caught.exception.detail)
        self.assertEqual(self.key_b, replayer.lineages[self.lineage_b].key)
        self.assertEqual(1, replayer.lineages[self.lineage_b].generation)

    def test_missing_prior_approval_is_incomplete_and_apply_does_not_install_active_key(self):
        propose = identity_payload(
            self.key_a, self.lineage_b, 2, 1, 0, self.key_b, new_typed_key=self.typed_b
        )
        proposal_digest = sha384(propose)
        apply = identity_payload(
            self.key_a,
            self.lineage_b,
            2,
            2,
            0,
            self.key_b,
            new_typed_key=self.typed_b,
            request_id=proposal_digest,
        )
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, self.typed_b])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a), self.signed(propose), self.signed(apply)])
        expect_replay_error(self, caught.exception, "identity", "Incomplete", 2)
        self.assertEqual(python_replay.STATUS_PENDING, replayer.lineages[self.lineage_b].status)

    def test_notice_delivery_is_logged_but_never_counts_as_vote(self):
        propose = identity_payload(
            self.key_a, self.lineage_b, 2, 1, 0, self.key_b, new_typed_key=self.typed_b
        )
        proposal_digest = sha384(propose)
        notice = approval_payload(
            self.key_n,
            self.key_n,
            proposal_digest,
            0,
            role=python_replay.ROLE_NOTICE,
            decision=python_replay.DECISION_DELIVERED,
        )
        apply = identity_payload(
            self.key_a,
            self.lineage_b,
            2,
            2,
            0,
            self.key_b,
            new_typed_key=self.typed_b,
            request_id=proposal_digest,
        )
        replayer = python_replay.IdentityReplayer(
            self.boundary,
            [self.typed_a, self.typed_b, self.typed_n],
            role_pins={self.key_n: python_replay.ROLE_NOTICE},
        )
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay(self.notice_enrollment_items() + [
                self.signed(propose),
                self.signed(notice),
                self.signed(apply),
            ])
        expect_replay_error(self, caught.exception, "identity", "Incomplete", 6)
        self.assertEqual(2, len(replayer.approvals))
        self.assertFalse(replayer.approvals[-1].counts_as_vote)
        self.assertEqual(python_replay.ROLE_NOTICE, replayer.approvals[-1].role)

    def test_notice_vote_is_invalid_at_decision_offset(self):
        propose = identity_payload(
            self.key_a, self.lineage_b, 2, 1, 0, self.key_b, new_typed_key=self.typed_b
        )
        proposal_digest = sha384(propose)
        notice_vote = approval_payload(
            self.key_n,
            self.key_n,
            proposal_digest,
            0,
            role=python_replay.ROLE_NOTICE,
            decision=python_replay.DECISION_APPROVE,
        )
        offset = python_replay.field_offset("approval/v2", notice_vote, "decision")
        replayer = python_replay.IdentityReplayer(
            self.boundary,
            [self.typed_a, self.typed_b, self.typed_n],
            role_pins={self.key_n: python_replay.ROLE_NOTICE},
        )
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay(self.notice_enrollment_items() + [self.signed(propose), self.signed(notice_vote)])
        expect_replay_error(self, caught.exception, "identity", "InvalidValue", 5, offset)
        self.assertEqual(1, len(replayer.approvals))

    def test_role_mismatch_reports_exact_role_position(self):
        items, proposal_digest = self.add_device_vector()
        wrong_role = approval_payload(
            self.key_a,
            self.key_a,
            proposal_digest,
            0,
            role=python_replay.ROLE_RECOVERY,
        )
        offset = python_replay.field_offset("approval/v2", wrong_role, "role")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a, self.typed_b])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay(items[:2] + [self.signed(wrong_role)])
        expect_replay_error(self, caught.exception, "identity", "ScopeMismatch", 2, offset)

    def test_unknown_proposal_is_scope_mismatch_at_object_id_algorithm_content(self):
        approval = approval_payload(self.key_a, self.key_a, bytes([0x99]) * 48, 0)
        offset = python_replay.field_offset("approval/v2", approval, "proposal")
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a), self.signed(approval)])
        expect_replay_error(self, caught.exception, "identity", "ScopeMismatch", 1, offset)

    def test_invalid_signature_fails_before_state_mutation(self):
        replayer = python_replay.IdentityReplayer(self.boundary, [self.typed_a])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a, b"signature-bad")])
        expect_replay_error(self, caught.exception, "identity", "SignatureInvalid", 0)
        self.assertEqual({}, replayer.lineages)

    def test_missing_typed_key_preimage_is_unverified_incomplete_not_success(self):
        replayer = python_replay.IdentityReplayer(self.boundary, [])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([self.signed(self.enroll_a)])
        expect_replay_error(self, caught.exception, "identity", "Incomplete", 0)
        self.assertIn("typed public key", caught.exception.detail)


class MergeReplayVectorTests(unittest.TestCase):
    def test_positive_merge_exact_outcome_vector(self):
        record = merge_record_payload()
        facts = merge_facts()
        outcome = python_replay.replay_merge(record, facts)
        expected = {
            "bases": sorted(item.hex() for item in facts.recomputed_bases),
            "resolutionIDs": [
                {"algorithm": algorithm.decode("ascii"), "digest": digest.hex()}
                for algorithm, digest in facts.resolution_ids
            ],
            "resultTreeID": {
                "algorithm": facts.result_tree_id[0].decode("ascii"),
                "digest": facts.result_tree_id[1].hex(),
            },
        }
        self.assertEqual(expected, outcome.plain())

    def test_policy_mutant_reports_policy_mismatch_at_policy_content_byte(self):
        record = merge_record_payload()
        facts = merge_facts()
        facts = python_replay.MergeFacts(**{**facts.__dict__, "policy_id": bytes([0x99]) * 48})
        offset = python_replay.field_offset("merge-record/v1", record, "policyID")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_merge(record, facts)
        expect_replay_error(self, caught.exception, "merge", "PolicyMismatch", 0, offset)
        self.assertIn("Policy:", caught.exception.detail)

    def test_base_mutant_reports_exact_base_index(self):
        record = merge_record_payload()
        facts = merge_facts()
        wrong = list(facts.recomputed_bases)
        wrong[1] = bytes([0x98]) * 48
        facts = python_replay.MergeFacts(**{**facts.__dict__, "recomputed_bases": tuple(wrong)})
        offset = python_replay.field_offset("merge-record/v1", record, "bases")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_merge(record, facts)
        expect_replay_error(self, caught.exception, "merge", "BaseMismatch", 1, offset)
        self.assertIn("Base:", caught.exception.detail)

    def test_resolution_evidence_mutant_reports_exact_resolution_index(self):
        record = merge_record_payload()
        facts = merge_facts()
        facts = python_replay.MergeFacts(
            **{**facts.__dict__, "resolution_ids": ((b"sha384", bytes([0x97]) * 48),)}
        )
        offset = python_replay.field_offset("merge-record/v1", record, "resolutions")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_merge(record, facts)
        expect_replay_error(self, caught.exception, "merge", "ResolutionEvidenceMismatch", 0, offset)

    def test_result_tree_mutant_reports_result_tree_mismatch_at_object_id(self):
        record = merge_record_payload()
        facts = merge_facts()
        facts = python_replay.MergeFacts(
            **{**facts.__dict__, "result_tree_id": (b"sha384", bytes([0x96]) * 48)}
        )
        offset = python_replay.field_offset("merge-record/v1", record, "resultTree")
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_merge(record, facts)
        expect_replay_error(self, caught.exception, "merge", "ResultTreeMismatch", 0, offset)

    def test_wrong_engine_is_engine_mismatch(self):
        record = merge_record_payload(engine_version=2)
        facts = merge_facts()
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.replay_merge(record, facts)
        expect_replay_error(self, caught.exception, "merge", "EngineMismatch", 0)
        self.assertIn("Record:", caught.exception.detail)


class RedactionReplayVectorTests(unittest.TestCase):
    def setUp(self):
        self.boundary = FakeBoundary()
        self.original_digest = sha384(b"original-object")
        self.original_header = (b"sha384", bytes([0x61]) * 48)
        self.registered_row = copy_row(0x80, 0)
        self.intent_row = copy_row(0x80, 1)
        self.removed_row = copy_row(0x80, 2, b"removal-ack")
        self.failed_row = copy_row(0x80, 4, b"copy-error")

    def first_redaction(self) -> bytes:
        return redaction_payload(self.original_digest, 1, 1, rows=(self.registered_row,))

    def authorized_sequence(self) -> Tuple[bytes, bytes, bytes]:
        first = self.first_redaction()
        second = redaction_payload(
            self.original_digest,
            2,
            1,
            prev_status=sha384(first),
            auth_ref=sha384(first),
            rows=(self.intent_row,),
        )
        marker = redacted_payload(
            self.original_digest,
            1,
            sha384(first),
            original_header_digest=self.original_header[1],
        )
        return first, second, marker

    def replayer(self) -> python_replay.RedactionReplayer:
        return python_replay.RedactionReplayer(
            self.boundary,
            original_headers={self.original_digest: self.original_header},
        )

    def test_positive_redaction_lifecycle_and_marker_exact_outcome_vector(self):
        first, second, marker = self.authorized_sequence()
        outcome = self.replayer().replay([first, second, marker])
        self.assertEqual(1, len(outcome.states))
        state = outcome.states[0]
        self.assertEqual(1, state.generation)
        self.assertEqual(2, state.phase)
        self.assertEqual((1,), state.copy_outcomes)
        self.assertEqual(1, len(outcome.markers))
        self.assertEqual(3, outcome.markers[0].status)
        self.assertEqual(1, outcome.markers[0].generation)
        self.assertEqual(REGION, outcome.markers[0].region)

    def test_authorization_reference_remains_phase1_across_multiple_statuses(self):
        first = self.first_redaction()
        second = redaction_payload(
            self.original_digest,
            2,
            1,
            prev_status=sha384(first),
            auth_ref=sha384(first),
            rows=(self.intent_row,),
        )
        third = redaction_payload(
            self.original_digest,
            3,
            1,
            prev_status=sha384(second),
            auth_ref=sha384(first),
            rows=(self.failed_row,),
        )
        outcome = self.replayer().replay([first, second, third])
        self.assertEqual(3, outcome.states[0].phase)
        self.assertEqual(1, outcome.states[0].generation)

        wrong_link = redaction_payload(
            self.original_digest,
            3,
            1,
            prev_status=sha384(second),
            auth_ref=sha384(second),
            rows=(self.failed_row,),
        )
        offset = python_replay.field_offset("redaction/v1", wrong_link, "authDigestRef")
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([first, second, wrong_link])
        expect_replay_error(self, caught.exception, "redaction", "ScopeMismatch", 2, offset)

    def test_initial_rows_must_be_registered_without_acknowledgements(self):
        invalid = redaction_payload(self.original_digest, 1, 1, rows=(self.removed_row,))
        offset = python_replay.field_offset("redaction/v1", invalid, "copyRows")
        replayer = self.replayer()
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([invalid])
        expect_replay_error(self, caught.exception, "redaction", "InvalidValue", 0, offset)
        self.assertEqual({}, replayer.lifecycle)

    def test_superseded_lifecycle_accepts_replacement_generation_and_rebinds_marker(self):
        first = self.first_redaction()
        second = redaction_payload(
            self.original_digest, 2, 1,
            prev_status=sha384(first), auth_ref=sha384(first), rows=(self.intent_row,),
        )
        third = redaction_payload(
            self.original_digest, 3, 1,
            prev_status=sha384(second), auth_ref=sha384(first), rows=(self.failed_row,),
        )
        superseded = redaction_payload(
            self.original_digest, 7, 1,
            prev_status=sha384(third), auth_ref=sha384(first), rows=(self.failed_row,), reason=4,
        )
        replacement = redaction_payload(
            self.original_digest, 1, 2,
            prev_status=sha384(superseded), rows=(self.registered_row,),
        )
        marker = redacted_payload(
            self.original_digest,
            2,
            sha384(replacement),
            original_header_digest=self.original_header[1],
        )
        outcome = self.replayer().replay([first, second, third, superseded, replacement, marker])
        state = outcome.states[0]
        self.assertEqual(2, state.generation)
        self.assertEqual(1, state.phase)
        self.assertEqual((0,), state.copy_outcomes)
        self.assertEqual(1, len(outcome.markers))
        self.assertEqual(2, outcome.markers[0].generation)

    def test_disallowed_transition_reports_phase_decisive_byte_and_preserves_prior_state(self):
        first = self.first_redaction()
        invalid = redaction_payload(
            self.original_digest,
            5,
            1,
            prev_status=sha384(first),
            auth_ref=sha384(first),
        )
        offset = python_replay.field_offset("redaction/v1", invalid, "phase")
        replayer = self.replayer()
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([first, invalid])
        expect_replay_error(self, caught.exception, "redaction", "InvalidValue", 1, offset)
        key = (b"sha384", self.original_digest)
        self.assertEqual(1, replayer.states[key].phase)
        self.assertEqual(1, replayer.states[key].generation)

    def test_stale_generation_reports_generation_decisive_byte(self):
        first = self.first_redaction()
        stale = redaction_payload(
            self.original_digest,
            2,
            2,
            prev_status=sha384(first),
            auth_ref=sha384(first),
        )
        offset = python_replay.field_offset("redaction/v1", stale, "generation")
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([first, stale])
        expect_replay_error(self, caught.exception, "redaction", "MonotonicityViolation", 1, offset)

    def test_wrong_previous_status_digest_reports_scope_mismatch(self):
        first = self.first_redaction()
        wrong = redaction_payload(
            self.original_digest,
            2,
            1,
            prev_status=bytes([0x94]) * 48,
            auth_ref=sha384(first),
        )
        offset = python_replay.field_offset("redaction/v1", wrong, "prevStatusDigest")
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([first, wrong])
        expect_replay_error(self, caught.exception, "redaction", "ScopeMismatch", 1, offset)

    def test_wrong_authorization_chain_reference_reports_scope_mismatch(self):
        first = self.first_redaction()
        wrong = redaction_payload(
            self.original_digest,
            2,
            1,
            prev_status=sha384(first),
            auth_ref=bytes([0x93]) * 48,
        )
        offset = python_replay.field_offset("redaction/v1", wrong, "authDigestRef")
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([first, wrong])
        expect_replay_error(self, caught.exception, "redaction", "ScopeMismatch", 1, offset)

    def test_marker_without_lifecycle_is_incomplete(self):
        marker = redacted_payload(self.original_digest, 1, bytes(48), original_header_digest=self.original_header[1])
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([marker])
        expect_replay_error(self, caught.exception, "redaction", "Incomplete", 0)

    def test_marker_wrong_authorization_reports_exact_object_id_position(self):
        first, second, _marker = self.authorized_sequence()
        marker = redacted_payload(
            self.original_digest,
            1,
            bytes([0x92]) * 48,
            original_header_digest=self.original_header[1],
        )
        offset = python_replay.field_offset("redacted/v1", marker, "redactionAuthorization")
        with self.assertRaises(python_replay.ReplayError) as caught:
            self.replayer().replay([first, second, marker])
        expect_replay_error(self, caught.exception, "redaction", "ScopeMismatch", 2, offset)

    def test_marker_requires_independent_original_header_evidence(self):
        first, second, marker = self.authorized_sequence()
        replayer = python_replay.RedactionReplayer(self.boundary)
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([first, second, marker])
        expect_replay_error(self, caught.exception, "redaction", "Incomplete", 2)
        self.assertIn("header evidence", caught.exception.detail)


class VectorComparisonTests(unittest.TestCase):
    def test_compare_plain_reports_first_nested_mismatch(self):
        with self.assertRaises(python_replay.ReplayError) as caught:
            python_replay.compare_plain(
                {"entries": [{"position": 0, "status": "active"}]},
                {"entries": [{"position": 0, "status": "pending"}]},
                "vector",
                7,
            )
        self.assertEqual("VectorMismatch", caught.exception.kind)
        self.assertEqual(7, caught.exception.position)
        self.assertIn("entries[0].status", caught.exception.detail)


@unittest.skipUnless(shutil.which("cargo"), "cargo primitive boundary command unavailable")
class AwsLcReplayIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo = Path(__file__).resolve().parents[2]
        cls.boundary = python_trust.SubprocessPrimitiveBoundary(cwd=cls.repo)
        cls.boundary._start()

    @classmethod
    def tearDownClass(cls):
        cls.boundary.close()

    def test_real_strict_signature_enrollment_verifies_and_replays(self):
        generated = self.boundary.generate_ephemeral_key("strict")
        typed = generated["typedkey"]
        key_id = python_trust.key_id_for_typed_key(self.boundary, typed)
        lineage = bytes([0x74]) * 16
        payload = identity_payload(key_id, lineage, 1, 2, 0, key_id, new_typed_key=typed)
        signed = self.boundary.sign_ephemeral(generated["keyid"], payload)
        replayer = python_replay.IdentityReplayer(self.boundary, [typed])
        outcome = replayer.replay([python_replay.SignedRecordInput(payload, signed["signature"])])
        self.assertEqual(1, outcome.verified_payloads)
        self.assertEqual(1, len(outcome.lineages))
        self.assertEqual(python_replay.STATUS_ACTIVE, outcome.lineages[0].status)
        self.assertEqual(key_id, outcome.lineages[0].key)

    def test_real_strict_signature_mutant_is_rejected_before_state_mutation(self):
        generated = self.boundary.generate_ephemeral_key("strict")
        typed = generated["typedkey"]
        key_id = python_trust.key_id_for_typed_key(self.boundary, typed)
        lineage = bytes([0x75]) * 16
        payload = identity_payload(key_id, lineage, 1, 2, 0, key_id, new_typed_key=typed)
        signed = self.boundary.sign_ephemeral(generated["keyid"], payload)
        mutant = bytearray(signed["signature"])
        mutant[-1] ^= 1
        replayer = python_replay.IdentityReplayer(self.boundary, [typed])
        with self.assertRaises(python_replay.ReplayError) as caught:
            replayer.replay([python_replay.SignedRecordInput(payload, bytes(mutant))])
        expect_replay_error(self, caught.exception, "identity", "SignatureInvalid", 0)
        self.assertEqual({}, replayer.lineages)


if __name__ == "__main__":
    unittest.main()
