use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};

use pqvcs_server_identity::certificate_lifecycle::LifecycleError;

use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};

use pqvcs_server_identity::endorsement::MAX_SIG_ALG_BYTES;

use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

use pqvcs_wire::capsule::SubjectKind;

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_proofs_core::native_role_paths::{
    encode_signed_native_head, verify_native_role_paths, CheckpointUsageVerifier,
    HistoricalExtensionNeed, HistoricalHeadNeed, HistoricalInclusionNeed, HistoricalPathNeed,
    LandPathFacts, NativeConsistencyPath, NativeHeadItem, NativeHeadRole,
    NativeHeadSignatureVerifier, NativeInclusionPath, NativeProofBody, NativeProofItem,
    NativeProofKind, NativeProofRole, NativeRolePins, RolePathError, RolePathErrorKind,
    RolePathInput, SubjectPathFacts, TrustedNativeHead, VerifiedNativeRolePaths, MAX_PROOF_NODES,
};
use pqvcs_wire::capsule;
use pqvcs_wire_test_support::wire as e;

mod helpers;
use helpers::{
    capsule_bytes_ordered, fixture, fixture_with_cut, fixture_with_index, fixture_with_options,
    heads_with_target_anchor, heads_with_target_cover, verify_capsule,
    verify_capsule_with_adapters, verify_capsule_with_priors, verify_custom_adapters,
    verify_fixture, verify_parts, Fixture,
};

// Feature: m4-server-core, Property AT-01/AT-18: native role paths bind exact index, root, head and prior pin
use std::cell::RefCell;
const DOMAIN: [u8; 16] = [0xd0; 16];

const REPO: [u8; 16] = [0xa0; 16];

const TARGET_LOG: [u8; 16] = [0x11; 16];

const IDENTITY_LOG: [u8; 16] = [0x12; 16];

const JOURNAL_LOG: [u8; 16] = [0x10; 16];

const SEQ: u64 = 4;

const INDEX: u64 = 6;

const TARGET_SIZE: usize = 8;

const JOURNAL_SIZE: usize = 8;

const PRIOR_TARGET_SIZE: usize = 4;

const PRIOR_JOURNAL_SIZE: usize = 3;

const SIG_ALG: &[u8] = b"ML-DSA-87";

const STRICT_PROFILE: &[u8] = b"pqvcs-profile-strict-v1";

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % alg.width();
        out[slot] ^= byte.rotate_left((i % 8) as u32);
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte ^= (i as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(fake_hash(alg, bytes))
    }
}

#[derive(Debug)]
struct AcceptUsage;

impl CheckpointUsageVerifier for AcceptUsage {
    fn verify_usage_at(
        &self,
        _checkpoint: &CheckpointV2,
        _repo: Option<[u8; 16]>,
        _position: u64,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }
}

#[derive(Debug)]
struct AcceptSignatures;

impl NativeHeadSignatureVerifier for AcceptSignatures {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(algorithm == SIG_ALG && !signature.is_empty())
    }
}

static HASHER: TestHasher = TestHasher;

static USAGE: AcceptUsage = AcceptUsage;

static SIGNATURES: AcceptSignatures = AcceptSignatures;

type UsageObservation = (u64, u64, Option<[u8; 16]>);

#[derive(Debug, Default)]
struct RecordUsage(RefCell<Vec<UsageObservation>>);

impl CheckpointUsageVerifier for RecordUsage {
    fn verify_usage_at(
        &self,
        checkpoint: &CheckpointV2,
        repo: Option<[u8; 16]>,
        position: u64,
    ) -> Result<(), LifecycleError> {
        self.0
            .borrow_mut()
            .push((checkpoint.cut_size, position, repo));
        Ok(())
    }
}

#[derive(Debug)]
struct RejectUsage;

impl CheckpointUsageVerifier for RejectUsage {
    fn verify_usage_at(
        &self,
        _checkpoint: &CheckpointV2,
        _repo: Option<[u8; 16]>,
        _position: u64,
    ) -> Result<(), LifecycleError> {
        Err(LifecycleError::CertificateNotActive)
    }
}

#[derive(Debug)]
struct RejectSignatures;

impl NativeHeadSignatureVerifier for RejectSignatures {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
        _algorithm: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        Some(false)
    }
}

#[derive(Debug)]
struct UnsupportedSignatures;

impl NativeHeadSignatureVerifier for UnsupportedSignatures {
    fn verify_checkpoint_signature(
        &self,
        _checkpoint: &CheckpointV2,
        _payload: &[u8],
        _algorithm: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        None
    }
}

fn leaf_hash(leaf: &[u8]) -> Vec<u8> {
    let mut input = vec![0u8];
    input.extend_from_slice(leaf);
    fake_hash(HashAlg::Sha384, &input)
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut input = vec![1u8];
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    fake_hash(HashAlg::Sha384, &input)
}

fn split_point(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

fn mth(leaves: &[Vec<u8>], start: usize, n: usize) -> Vec<u8> {
    if n == 0 {
        return fake_hash(HashAlg::Sha384, &[]);
    }
    if n == 1 {
        return leaf_hash(&leaves[start]);
    }
    let k = split_point(n);
    node_hash(&mth(leaves, start, k), &mth(leaves, start + k, n - k))
}

fn inclusion_path_rec(
    leaves: &[Vec<u8>],
    m: usize,
    start: usize,
    n: usize,
    out: &mut Vec<Vec<u8>>,
) {
    if n <= 1 {
        return;
    }
    let k = split_point(n);
    if m < k {
        inclusion_path_rec(leaves, m, start, k, out);
        out.push(mth(leaves, start + k, n - k));
    } else {
        inclusion_path_rec(leaves, m - k, start + k, n - k, out);
        out.push(mth(leaves, start, k));
    }
}

fn inclusion_path(leaves: &[Vec<u8>], index: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    inclusion_path_rec(leaves, index, 0, leaves.len(), &mut out);
    out
}

fn consistency_subproof(
    leaves: &[Vec<u8>],
    m: usize,
    start: usize,
    n: usize,
    complete: bool,
    out: &mut Vec<Vec<u8>>,
) {
    if m == n {
        if !complete {
            out.push(mth(leaves, start, n));
        }
        return;
    }
    let k = split_point(n);
    if m <= k {
        consistency_subproof(leaves, m, start, k, complete, out);
        out.push(mth(leaves, start + k, n - k));
    } else {
        consistency_subproof(leaves, m - k, start + k, n - k, false, out);
        out.push(mth(leaves, start, k));
    }
}

fn consistency_path(leaves: &[Vec<u8>], old_size: usize, new_size: usize) -> Vec<Vec<u8>> {
    if old_size == new_size {
        return Vec::new();
    }
    let mut out = Vec::new();
    consistency_subproof(leaves, old_size, 0, new_size, true, &mut out);
    out
}

fn leaves(label: &str, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| format!("{label}-{i}").into_bytes())
        .collect()
}

fn id_bytes(digest: &[u8]) -> Vec<u8> {
    let mut out = e::b(b"sha384");
    out.extend(e::b(digest));
    out
}

fn typed_id(digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest,
    }
}

fn payload_id(payload: &[u8]) -> TypedId {
    typed_id(fake_hash(HashAlg::Sha384, payload))
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_payload_with_origin(
    kind: CheckpointKind,
    log: [u8; 16],
    size: u64,
    root: &[u8],
    cut_size: u64,
    cut_root: &[u8],
    identity_size: u64,
    identity_root: &[u8],
    heartbeat: u64,
    publication_position: u64,
    anchor_payload_hash: &[u8],
    origin: &[u8],
) -> Vec<u8> {
    let mut out = checkpoint_v2::TAG.to_vec();
    out.extend(e::sh_strict(0x44));
    out.extend(e::b(&DOMAIN));
    out.extend(e::b(&log));
    out.extend(e::u(match kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }));
    out.extend(e::b(STRICT_PROFILE));
    out.extend(e::b(b"sha384"));
    out.extend(e::k(0x55));
    out.extend(e::u(3));
    out.extend(e::u(size));
    out.extend(id_bytes(root));
    out.extend(e::u(cut_size));
    out.extend(id_bytes(cut_root));
    out.extend(e::u(identity_size));
    out.extend(id_bytes(identity_root));
    out.extend(e::u(heartbeat));
    out.extend(e::u(publication_position));
    out.extend(e::b(origin));
    let anchor_index = if kind == CheckpointKind::Identity {
        0
    } else {
        publication_position - 1
    };
    out.extend(e::u(anchor_index));
    let anchor = if kind == CheckpointKind::Identity {
        Vec::new()
    } else {
        anchor_payload_hash.to_vec()
    };
    out.extend(e::b(&anchor));
    out.extend(e::u(1_700_000_000_000));
    out.extend(e::u(1_700_000_000_001));
    out
}

#[allow(clippy::too_many_arguments)]
fn checkpoint_payload(
    kind: CheckpointKind,
    log: [u8; 16],
    size: u64,
    root: &[u8],
    cut_size: u64,
    cut_root: &[u8],
    identity_size: u64,
    identity_root: &[u8],
    heartbeat: u64,
    publication_position: u64,
    anchor_payload_hash: &[u8],
) -> Vec<u8> {
    checkpoint_payload_with_origin(
        kind,
        log,
        size,
        root,
        cut_size,
        cut_root,
        identity_size,
        identity_root,
        heartbeat,
        publication_position,
        anchor_payload_hash,
        b"publication-origin",
    )
}

fn target_anchor_payload(
    fixture: &Fixture,
    cut_size: u64,
    native_size: u64,
    native_root: &[u8],
    publication_position: u64,
) -> Vec<u8> {
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    checkpoint_payload(
        CheckpointKind::Identity,
        IDENTITY_LOG,
        native_size,
        native_root,
        cut_size,
        &journal_root,
        7,
        &identity_root,
        10,
        publication_position,
        &[],
    )
}

fn target_cover_payload(
    fixture: &Fixture,
    anchor_payload_hash: &[u8],
    cut_size: u64,
    identity_size: u64,
    identity_root: &[u8],
) -> Vec<u8> {
    let target_root = mth(&fixture.target_tree, 0, TARGET_SIZE);
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    checkpoint_payload(
        fixture.pins.target_kind,
        TARGET_LOG,
        TARGET_SIZE as u64,
        &target_root,
        cut_size,
        &journal_root,
        identity_size,
        identity_root,
        11,
        11,
        anchor_payload_hash,
    )
}

fn head_item(
    role: NativeHeadRole,
    log: [u8; 16],
    publication_position: u64,
    payload: &[u8],
) -> (Vec<u8>, Vec<u8>, TypedId) {
    let signed = encode_signed_native_head(payload, SIG_ALG, &[0x66; 32]).expect("signed head");
    let item = NativeHeadItem {
        role,
        log,
        publication_position,
        signed_head: signed,
        payload: payload.to_vec(),
        signature_algorithm: SIG_ALG.to_vec(),
        signature: vec![0x66; 32],
    }
    .encode()
    .expect("head item");
    (item, payload.to_vec(), payload_id(payload))
}

fn proof_envelope(
    role: NativeProofRole,
    kind: NativeProofKind,
    to_head: TypedId,
    from_commitment: Vec<u8>,
    proof: NativeProofBody,
) -> Vec<u8> {
    NativeProofItem {
        role,
        kind,
        to_head_payload: to_head,
        from_commitment,
        proof,
    }
    .encode()
    .expect("proof item")
}

fn inclusion_item(
    role: NativeProofRole,
    to_head: TypedId,
    log: [u8; 16],
    tree: &[Vec<u8>],
    index: usize,
) -> Vec<u8> {
    proof_envelope(
        role,
        NativeProofKind::Inclusion,
        to_head,
        leaf_hash(&tree[index]),
        NativeProofBody::Inclusion(NativeInclusionPath {
            log,
            index: index as u64,
            size: tree.len() as u64,
            siblings: inclusion_path(tree, index),
        }),
    )
}

fn consistency_item(
    role: NativeProofRole,
    to_head: TypedId,
    log: [u8; 16],
    tree: &[Vec<u8>],
    old_size: usize,
    new_size: usize,
) -> Vec<u8> {
    proof_envelope(
        role,
        NativeProofKind::Consistency,
        to_head,
        mth(tree, 0, old_size),
        NativeProofBody::Consistency(NativeConsistencyPath {
            log,
            old_size: old_size as u64,
            new_size: new_size as u64,
            siblings: consistency_path(tree, old_size, new_size),
        }),
    )
}

fn manifest_bytes(kind: u64, seq: u64, index: u64) -> Vec<u8> {
    let mut manifest = e::u(kind);
    manifest.extend(e::b(&DOMAIN));
    manifest.extend(e::b(&REPO));
    manifest.extend(id_bytes(&[0x21; 48]));
    manifest.extend(id_bytes(&[0x22; 48]));
    manifest.extend(e::u(seq));
    manifest.extend(e::u(index));
    manifest.extend(e::list(&[]));
    manifest.extend(e::list(&[]));
    manifest
}

fn capsule_bytes(
    subject_kind: u64,
    seq: u64,
    index: u64,
    heads: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Vec<u8> {
    capsule_bytes_ordered(subject_kind, seq, index, heads, proofs, true)
}

struct TestAdapters<'a> {
    usage: &'a dyn CheckpointUsageVerifier,
    signatures: &'a dyn NativeHeadSignatureVerifier,
    receipt_prefix_size: Option<u64>,
}

mod part_1;
