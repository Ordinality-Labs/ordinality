// Feature: m4-server-core, Property AT-01/AT-18: native role paths bind exact index, root, head and prior pin
use std::cell::RefCell;

use super::*;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_wire::capsule;
use pqvcs_wire_test_support::wire as e;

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

fn capsule_bytes_ordered(
    subject_kind: u64,
    seq: u64,
    index: u64,
    heads: &[Vec<u8>],
    proofs: &[Vec<u8>],
    sort_items: bool,
) -> Vec<u8> {
    let land_item = if subject_kind == 1 {
        vec![b"receipt-placeholder".to_vec()]
    } else {
        Vec::new()
    };
    let section = |kind: u64, items: &[Vec<u8>]| {
        let mut wrapped: Vec<Vec<u8>> = items.iter().map(|item| e::b(item)).collect();
        if sort_items {
            wrapped.sort();
        }
        let mut out = e::u(kind);
        out.extend(e::b(&e::list(&wrapped)));
        out
    };
    let sections: Vec<Vec<u8>> = (1..=12u64)
        .map(|kind| match kind {
            1 => section(1, &land_item),
            3 => section(3, heads),
            4 => section(4, proofs),
            _ => section(kind, &[]),
        })
        .collect();
    let mut out = capsule::TAG.to_vec();
    out.extend(e::u(capsule::KIND_PROVENANCE_RECEIPT));
    out.extend(e::b(&manifest_bytes(subject_kind, seq, index)));
    out.extend(e::k(0x77));
    out.extend(e::list(&sections));
    out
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

struct Fixture {
    capsule: Vec<u8>,
    heads: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
    target_tree: Vec<Vec<u8>>,
    journal_tree: Vec<Vec<u8>>,
    target_cover_id: TypedId,
    prior_target: TrustedNativeHead,
    prior_journal: TrustedNativeHead,
    prior_target_position: u64,
    prior_target_payload: Vec<u8>,
    pins: NativeRolePins,
    profiles: ProfileSet,
}

fn fixture(same_size_target_prior: bool) -> Fixture {
    fixture_with_options(
        same_size_target_prior,
        INDEX,
        SubjectKind::Land,
        CheckpointKind::Repo,
    )
}

fn fixture_with_index(same_size_target_prior: bool, manifest_index: u64) -> Fixture {
    fixture_with_options(
        same_size_target_prior,
        manifest_index,
        SubjectKind::Land,
        CheckpointKind::Repo,
    )
}

fn fixture_with_options(
    same_size_target_prior: bool,
    manifest_index: u64,
    subject_kind: SubjectKind,
    target_kind: CheckpointKind,
) -> Fixture {
    fixture_with_cut(
        same_size_target_prior,
        manifest_index,
        subject_kind,
        target_kind,
        None,
    )
}

fn fixture_with_cut(
    same_size_target_prior: bool,
    manifest_index: u64,
    subject_kind: SubjectKind,
    target_kind: CheckpointKind,
    target_cut_size_override: Option<u64>,
) -> Fixture {
    let target_tree = leaves("target", TARGET_SIZE);
    let journal_tree = leaves("journal", JOURNAL_SIZE);
    let target_root = mth(&target_tree, 0, TARGET_SIZE);
    let journal_root = mth(&journal_tree, 0, JOURNAL_SIZE);
    let prior_target_root = mth(&target_tree, 0, PRIOR_TARGET_SIZE);
    let prior_journal_root = mth(&journal_tree, 0, PRIOR_JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let target_cut_size = target_cut_size_override.unwrap_or(JOURNAL_SIZE as u64);

    let target_anchor_payload = checkpoint_payload(
        CheckpointKind::Identity,
        IDENTITY_LOG,
        7,
        &identity_root,
        target_cut_size,
        &journal_root,
        7,
        &identity_root,
        10,
        10,
        &[],
    );
    let target_anchor_digest = fake_hash(HashAlg::Sha384, &target_anchor_payload);
    let target_cover_payload = checkpoint_payload(
        target_kind,
        TARGET_LOG,
        TARGET_SIZE as u64,
        &target_root,
        target_cut_size,
        &journal_root,
        7,
        &identity_root,
        11,
        11,
        &target_anchor_digest,
    );

    let journal_anchor_payload = checkpoint_payload(
        CheckpointKind::Identity,
        IDENTITY_LOG,
        7,
        &identity_root,
        JOURNAL_SIZE as u64,
        &journal_root,
        7,
        &identity_root,
        20,
        20,
        &[],
    );
    let journal_anchor_digest = fake_hash(HashAlg::Sha384, &journal_anchor_payload);
    let journal_cover_payload = checkpoint_payload(
        CheckpointKind::AuthorityJournal,
        JOURNAL_LOG,
        JOURNAL_SIZE as u64,
        &journal_root,
        JOURNAL_SIZE as u64,
        &journal_root,
        7,
        &identity_root,
        21,
        21,
        &journal_anchor_digest,
    );

    let filler_anchor = [0xaa; 48];
    let (prior_target_payload, prior_target_position, prior_target_size, prior_target_root) =
        if same_size_target_prior {
            (
                target_cover_payload.clone(),
                11,
                TARGET_SIZE,
                target_root.clone(),
            )
        } else {
            (
                checkpoint_payload(
                    target_kind,
                    TARGET_LOG,
                    PRIOR_TARGET_SIZE as u64,
                    &prior_target_root,
                    6,
                    &journal_root,
                    7,
                    &identity_root,
                    1,
                    3,
                    &filler_anchor,
                ),
                3,
                PRIOR_TARGET_SIZE,
                prior_target_root.clone(),
            )
        };
    let prior_journal_payload = checkpoint_payload(
        CheckpointKind::AuthorityJournal,
        JOURNAL_LOG,
        PRIOR_JOURNAL_SIZE as u64,
        &prior_journal_root,
        PRIOR_JOURNAL_SIZE as u64,
        &prior_journal_root,
        7,
        &identity_root,
        2,
        5,
        &filler_anchor,
    );

    let (prior_target_item, prior_target_payload, prior_target_id) = head_item(
        NativeHeadRole::PriorTarget,
        TARGET_LOG,
        prior_target_position,
        &prior_target_payload,
    );
    let (target_cover_item, _, target_cover_id) = head_item(
        NativeHeadRole::TargetCover,
        TARGET_LOG,
        11,
        &target_cover_payload,
    );
    let (target_anchor_item, _, _) = head_item(
        NativeHeadRole::TargetAnchor,
        IDENTITY_LOG,
        10,
        &target_anchor_payload,
    );
    let (journal_cover_item, _, journal_cover_id) = head_item(
        NativeHeadRole::JournalCover,
        JOURNAL_LOG,
        21,
        &journal_cover_payload,
    );
    let (journal_anchor_item, _, _) = head_item(
        NativeHeadRole::JournalAnchor,
        IDENTITY_LOG,
        20,
        &journal_anchor_payload,
    );
    let (prior_journal_item, _, prior_journal_id) = head_item(
        NativeHeadRole::PriorJournal,
        JOURNAL_LOG,
        5,
        &prior_journal_payload,
    );
    let heads = vec![
        prior_target_item,
        target_cover_item,
        target_anchor_item,
        journal_cover_item,
        journal_anchor_item,
        prior_journal_item,
    ];

    let target_consistency_size = if same_size_target_prior {
        TARGET_SIZE
    } else {
        PRIOR_TARGET_SIZE
    };
    let mut proofs = vec![
        inclusion_item(
            NativeProofRole::SubjectJournal,
            journal_cover_id.clone(),
            JOURNAL_LOG,
            &journal_tree,
            SEQ as usize,
        ),
        inclusion_item(
            NativeProofRole::ProjectedTarget,
            target_cover_id.clone(),
            TARGET_LOG,
            &target_tree,
            INDEX as usize,
        ),
        consistency_item(
            NativeProofRole::PriorTargetExtension,
            target_cover_id.clone(),
            TARGET_LOG,
            &target_tree,
            target_consistency_size,
            TARGET_SIZE,
        ),
        consistency_item(
            NativeProofRole::PriorJournalExtension,
            journal_cover_id.clone(),
            JOURNAL_LOG,
            &journal_tree,
            PRIOR_JOURNAL_SIZE,
            JOURNAL_SIZE,
        ),
    ];
    if subject_kind == SubjectKind::Land {
        proofs.extend([
            consistency_item(
                NativeProofRole::ReceiptPrefixExtension,
                journal_cover_id.clone(),
                JOURNAL_LOG,
                &journal_tree,
                (SEQ + 1) as usize,
                JOURNAL_SIZE,
            ),
            inclusion_item(
                NativeProofRole::AdjacentSeal,
                journal_cover_id.clone(),
                JOURNAL_LOG,
                &journal_tree,
                (SEQ + 1) as usize,
            ),
        ]);
    }
    let subject_kind_wire = match subject_kind {
        SubjectKind::Land => 1,
        SubjectKind::Artifact => 2,
    };
    let capsule = capsule_bytes(subject_kind_wire, SEQ, manifest_index, &heads, &proofs);
    Fixture {
        capsule,
        heads,
        proofs,
        target_tree,
        journal_tree,
        target_cover_id,
        prior_target: TrustedNativeHead {
            payload: prior_target_id,
            size: prior_target_size as u64,
            root: typed_id(prior_target_root),
        },
        prior_journal: TrustedNativeHead {
            payload: prior_journal_id,
            size: PRIOR_JOURNAL_SIZE as u64,
            root: typed_id(prior_journal_root),
        },
        prior_target_position,
        prior_target_payload,
        pins: NativeRolePins {
            domain: DOMAIN,
            target_log: TARGET_LOG,
            target_kind,
            identity_log: IDENTITY_LOG,
            journal_log: JOURNAL_LOG,
            native_hash: HashAlg::Sha384,
            target_repo: Some(REPO),
        },
        profiles: ProfileSet::all(),
    }
}

struct TestAdapters<'a> {
    usage: &'a dyn CheckpointUsageVerifier,
    signatures: &'a dyn NativeHeadSignatureVerifier,
    receipt_prefix_size: Option<u64>,
}

impl TestAdapters<'static> {
    fn accepting() -> Self {
        Self {
            usage: &USAGE,
            signatures: &SIGNATURES,
            receipt_prefix_size: None,
        }
    }
}

fn verify_capsule_with_adapters(
    fixture: &Fixture,
    capsule_bytes: &[u8],
    historical_heads: &[HistoricalHeadNeed],
    historical_paths: &[HistoricalPathNeed<'_>],
    prior_target: Option<&TrustedNativeHead>,
    prior_journal: Option<&TrustedNativeHead>,
    adapters: TestAdapters<'_>,
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    let capsule = capsule::decode(capsule_bytes).expect("capsule framing");
    let seq = capsule.manifest.seq;
    let journal_index = usize::try_from(seq)
        .ok()
        .filter(|index| *index < fixture.journal_tree.len())
        .unwrap_or(0);
    let seal_index = seq
        .checked_add(1)
        .and_then(|index| usize::try_from(index).ok())
        .filter(|index| *index < fixture.journal_tree.len())
        .unwrap_or(0);
    let receipt_prefix_size = adapters
        .receipt_prefix_size
        .or_else(|| seq.checked_add(1))
        .unwrap_or(0);
    let receipt_prefix_root = mth(
        &fixture.journal_tree,
        0,
        usize::try_from(receipt_prefix_size).unwrap_or(0),
    );
    let land = if capsule.manifest.subject_kind == SubjectKind::Land {
        Some(LandPathFacts {
            receipt_prefix_size,
            receipt_prefix_root: &receipt_prefix_root,
            seal_event: &fixture.journal_tree[seal_index],
        })
    } else {
        None
    };
    let input = RolePathInput {
        capsule: &capsule,
        profiles: &fixture.profiles,
        pins: fixture.pins,
        hasher: &HASHER,
        usage: adapters.usage,
        signatures: adapters.signatures,
        prior_target,
        prior_journal,
        subject: SubjectPathFacts {
            journal_event: &fixture.journal_tree[journal_index],
            projected_envelope: &fixture.target_tree[INDEX as usize],
            land,
        },
        historical_heads,
        historical_paths,
    };
    verify_native_role_paths(&input)
}

fn verify_capsule_with_priors(
    fixture: &Fixture,
    capsule_bytes: &[u8],
    historical_heads: &[HistoricalHeadNeed],
    historical_paths: &[HistoricalPathNeed<'_>],
    prior_target: Option<&TrustedNativeHead>,
    prior_journal: Option<&TrustedNativeHead>,
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    verify_capsule_with_adapters(
        fixture,
        capsule_bytes,
        historical_heads,
        historical_paths,
        prior_target,
        prior_journal,
        TestAdapters::accepting(),
    )
}

fn verify_capsule(
    fixture: &Fixture,
    capsule_bytes: &[u8],
    historical_heads: &[HistoricalHeadNeed],
    historical_paths: &[HistoricalPathNeed<'_>],
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    verify_capsule_with_priors(
        fixture,
        capsule_bytes,
        historical_heads,
        historical_paths,
        Some(&fixture.prior_target),
        Some(&fixture.prior_journal),
    )
}

fn verify_fixture(fixture: &Fixture) -> Result<VerifiedNativeRolePaths, RolePathError> {
    verify_capsule(fixture, &fixture.capsule, &[], &[])
}

fn verify_parts(
    fixture: &Fixture,
    heads: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    let capsule = capsule_bytes(1, SEQ, INDEX, heads, proofs);
    verify_capsule(fixture, &capsule, &[], &[])
}

#[test]
fn valid_land_role_paths_verify_at01_at18() {
    let fixture = fixture(false);
    let verified = verify_fixture(&fixture).expect("valid native role census");
    let decoded = capsule::decode(&fixture.capsule).unwrap();
    let binding_preimage = pqvcs_wire::capsule::stage_binding_preimage(&decoded).unwrap();
    assert_eq!(
        verified.capsule_binding,
        TypedId {
            alg: HashAlg::Sha384,
            digest: fake_hash(HashAlg::Sha384, &binding_preimage),
        }
    );
    assert_eq!(verified.target_cover.checkpoint.size, TARGET_SIZE as u64);
    assert_eq!(verified.journal_cover.checkpoint.size, JOURNAL_SIZE as u64);
    assert!(verified.prior_target.is_some());
    assert!(verified.prior_journal.is_some());
}

#[test]
fn cold_start_without_prior_pins_or_extension_proofs_verifies_at18() {
    let fixture = fixture(false);
    let heads: Vec<Vec<u8>> = fixture.heads[1..5].to_vec();
    let mut proofs = fixture.proofs.clone();
    proofs.remove(3);
    proofs.remove(2);
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &proofs);
    let verified = verify_capsule_with_priors(&fixture, &capsule, &[], &[], None, None)
        .expect("cold-start role census");
    assert!(verified.prior_target.is_none());
    assert!(verified.prior_journal.is_none());
}

#[test]
fn artifact_subject_has_no_land_paths_at01() {
    let fixture = fixture_with_options(
        false,
        INDEX,
        SubjectKind::Artifact,
        CheckpointKind::Artifact,
    );
    let verified = verify_fixture(&fixture).expect("artifact native role census");
    assert_eq!(
        verified.target_cover.checkpoint.kind,
        CheckpointKind::Artifact
    );
}

#[test]
fn foreign_covering_journal_cut_is_refused_at01() {
    let fixture = fixture_with_cut(
        false,
        INDEX,
        SubjectKind::Land,
        CheckpointKind::Repo,
        Some((JOURNAL_SIZE - 1) as u64),
    );
    let err = verify_fixture(&fixture).expect_err("foreign journal cut");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "journalCut");
}

#[test]
fn valid_path_substituted_across_role_is_refused_at18() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    let mut substituted = proofs[0].clone();
    substituted[..8].copy_from_slice(&2u64.to_be_bytes());
    proofs.remove(0);
    proofs[0] = substituted;
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("cross-role path");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "toHeadPayload");
}

#[test]
fn wrong_projected_index_is_refused_at01() {
    let fixture = fixture_with_index(false, INDEX - 1);
    let err = verify_fixture(&fixture).expect_err("wrong index");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "proof.index");
}

#[test]
fn corrupted_inclusion_root_is_refused_at01() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    let mut item = NativeProofItem::decode(&proofs[1]).expect("decode proof");
    let NativeProofBody::Inclusion(path) = &mut item.proof else {
        panic!("role 2 is inclusion");
    };
    path.siblings[0][0] ^= 1;
    proofs[1] = item.encode().expect("encode proof");
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("corrupt path");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "root");
}

#[test]
fn wrong_destination_head_is_refused_at18() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    let mut item = NativeProofItem::decode(&proofs[0]).expect("decode proof");
    item.to_head_payload = fixture.target_cover_id.clone();
    proofs[0] = item.encode().expect("encode proof");
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("wrong head");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "toHeadPayload");
}

#[test]
fn mismatched_prior_pin_is_refused_at18() {
    let mut fixture = fixture(false);
    fixture.prior_target.root.digest[0] ^= 1;
    let err = verify_fixture(&fixture).expect_err("wrong prior pin");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "priorPin");
}

#[test]
fn stale_prior_head_regressing_cover_is_refused_at18() {
    let mut fixture = fixture(false);
    let root = [0x79; 48];
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let stale_payload = checkpoint_payload(
        CheckpointKind::Repo,
        TARGET_LOG,
        (TARGET_SIZE + 1) as u64,
        &root,
        6,
        &journal_root,
        7,
        &identity_root,
        1,
        3,
        &[0xaa; 48],
    );
    let (stale_item, _, stale_id) =
        head_item(NativeHeadRole::PriorTarget, TARGET_LOG, 3, &stale_payload);
    let mut heads = fixture.heads.clone();
    heads[0] = stale_item;
    fixture.prior_target = TrustedNativeHead {
        payload: stale_id,
        size: (TARGET_SIZE + 1) as u64,
        root: typed_id(root.to_vec()),
    };
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &fixture.proofs);
    let err = verify_capsule(&fixture, &capsule, &[], &[]).expect_err("stale prior");
    assert_eq!(err.kind, RolePathErrorKind::MonotonicityViolation);
}

#[test]
fn missing_prior_extension_is_incomplete_at18() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    proofs.remove(2);
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("missing prior proof");
    assert_eq!(err.kind, RolePathErrorKind::Incomplete);
}

#[test]
fn unused_historical_path_is_refused_at18() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    let mut unused = proofs[0].clone();
    unused[..8].copy_from_slice(&7u64.to_be_bytes());
    proofs.push(unused);
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("unused path");
    assert_eq!(err.kind, RolePathErrorKind::InvalidValue);
    assert_eq!(err.field, "unusedPath");
}

#[test]
fn same_size_prior_accepts_empty_consistency_at18() {
    let fixture = fixture(true);
    verify_fixture(&fixture).expect("same-size prior extends by identity root");
}

#[test]
fn historical_head_and_inclusion_path_are_consumed_at01() {
    let fixture = fixture(false);
    let target_prefix_root = mth(&fixture.target_tree, 0, PRIOR_TARGET_SIZE);
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let historical_payload = checkpoint_payload(
        CheckpointKind::Repo,
        TARGET_LOG,
        PRIOR_TARGET_SIZE as u64,
        &target_prefix_root,
        6,
        &journal_root,
        7,
        &identity_root,
        4,
        7,
        &[0xaa; 48],
    );
    let (historical_item, _, historical_id) = head_item(
        NativeHeadRole::Historical,
        TARGET_LOG,
        7,
        &historical_payload,
    );
    let mut heads = fixture.heads.clone();
    heads.insert(5, historical_item);

    let mut proofs = fixture.proofs.clone();
    proofs.push(inclusion_item(
        NativeProofRole::Historical,
        historical_id.clone(),
        TARGET_LOG,
        &fixture.target_tree[..PRIOR_TARGET_SIZE],
        0,
    ));
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &proofs);
    let head_need = HistoricalHeadNeed {
        log: TARGET_LOG,
        kind: CheckpointKind::Repo,
        repo: Some(REPO),
        publication_position: 7,
        payload: historical_id.clone(),
    };
    let path_need = HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
        log: TARGET_LOG,
        head_payload: historical_id,
        index: 0,
        size: PRIOR_TARGET_SIZE as u64,
        leaf: &fixture.target_tree[0],
    });
    verify_capsule(&fixture, &capsule, &[head_need], &[path_need])
        .expect("historical role evidence");
}

#[test]
fn historical_path_may_use_already_present_prior_head_at01() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    proofs.push(inclusion_item(
        NativeProofRole::Historical,
        fixture.prior_target.payload.clone(),
        TARGET_LOG,
        &fixture.target_tree[..PRIOR_TARGET_SIZE],
        0,
    ));
    let capsule = capsule_bytes(1, SEQ, INDEX, &fixture.heads, &proofs);
    let path_need = HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
        log: TARGET_LOG,
        head_payload: fixture.prior_target.payload.clone(),
        index: 0,
        size: PRIOR_TARGET_SIZE as u64,
        leaf: &fixture.target_tree[0],
    });
    verify_capsule(&fixture, &capsule, &[], &[path_need])
        .expect("historical path under prior head");
}

#[test]
fn missing_historical_head_is_incomplete_at01() {
    let fixture = fixture(false);
    let head_need = HistoricalHeadNeed {
        log: TARGET_LOG,
        kind: CheckpointKind::Repo,
        repo: Some(REPO),
        publication_position: fixture.prior_target_position,
        payload: fixture.prior_target.payload.clone(),
    };
    let err = verify_capsule(&fixture, &fixture.capsule, &[head_need], &[])
        .expect_err("missing historical head");
    assert_eq!(err.kind, RolePathErrorKind::Incomplete);
}

#[test]
fn historical_repo_head_uses_need_repo_binding() {
    let fixture = fixture(false);
    let other_log = [0x99; 16];
    let other_repo = [0x77; 16];
    let target_prefix_root = mth(&fixture.target_tree, 0, PRIOR_TARGET_SIZE);
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let historical_payload = checkpoint_payload(
        CheckpointKind::Repo,
        other_log,
        PRIOR_TARGET_SIZE as u64,
        &target_prefix_root,
        6,
        &journal_root,
        7,
        &identity_root,
        4,
        7,
        &[0xaa; 48],
    );
    let (historical_item, _, historical_id) = head_item(
        NativeHeadRole::Historical,
        other_log,
        7,
        &historical_payload,
    );
    let mut heads = fixture.heads.clone();
    heads.push(historical_item);
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &fixture.proofs);
    let need = HistoricalHeadNeed {
        log: other_log,
        kind: CheckpointKind::Repo,
        repo: Some(other_repo),
        publication_position: 7,
        payload: historical_id,
    };
    let usage = RecordUsage::default();
    verify_capsule_with_adapters(
        &fixture,
        &capsule,
        &[need],
        &[],
        Some(&fixture.prior_target),
        Some(&fixture.prior_journal),
        TestAdapters {
            usage: &usage,
            signatures: &SIGNATURES,
            receipt_prefix_size: None,
        },
    )
    .expect("historical repo evidence");
    assert_eq!(
        usage
            .0
            .borrow()
            .iter()
            .filter(|(_, _, repo)| *repo == Some(other_repo))
            .count(),
        1
    );
}

fn verify_custom_adapters(
    fixture: &Fixture,
    capsule_bytes: &[u8],
    usage: &dyn CheckpointUsageVerifier,
    signatures: &dyn NativeHeadSignatureVerifier,
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    verify_capsule_with_adapters(
        fixture,
        capsule_bytes,
        &[],
        &[],
        Some(&fixture.prior_target),
        Some(&fixture.prior_journal),
        TestAdapters {
            usage,
            signatures,
            receipt_prefix_size: None,
        },
    )
}

fn heads_with_target_cover(fixture: &Fixture, payload: &[u8]) -> Vec<Vec<u8>> {
    let mut heads = fixture.heads.clone();
    heads[1] = head_item(NativeHeadRole::TargetCover, TARGET_LOG, 11, payload).0;
    heads
}

fn heads_with_target_anchor(
    fixture: &Fixture,
    payload: &[u8],
    publication_position: u64,
) -> Vec<Vec<u8>> {
    let mut heads = fixture.heads.clone();
    heads[2] = head_item(
        NativeHeadRole::TargetAnchor,
        IDENTITY_LOG,
        publication_position,
        payload,
    )
    .0;
    heads
}

#[test]
fn section_order_uses_encoded_item_bytes() {
    let fixture = fixture(false);
    let capsule = capsule_bytes_ordered(1, SEQ, INDEX, &fixture.heads, &fixture.proofs, false);
    let err = verify_capsule(&fixture, &capsule, &[], &[]).expect_err("content order only");
    assert_eq!(err.kind, RolePathErrorKind::InvalidValue);
    assert_eq!(err.field, "section3.order");
}

#[test]
fn certificate_usage_is_checked_at_last_cut_position() {
    let fixture = fixture(false);
    let usage = RecordUsage::default();
    verify_custom_adapters(&fixture, &fixture.capsule, &usage, &SIGNATURES)
        .expect("valid native role census");
    let positions = usage.0.borrow();
    assert_eq!(positions.len(), fixture.heads.len());
    assert!(positions
        .iter()
        .all(|(cut, position, _)| position + 1 == *cut));
}

#[test]
fn empty_cut_cannot_authorize_a_native_head() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let cover = target_cover_payload(&fixture, &[0xaa; 48], 0, 7, &identity_root);
    let heads = heads_with_target_cover(&fixture, &cover);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("empty cut");
    assert_eq!(err.kind, RolePathErrorKind::InvalidValue);
    assert_eq!(err.field, "cutSize");
}

#[test]
fn invalid_head_signature_is_refused() {
    let fixture = fixture(false);
    let err = verify_custom_adapters(&fixture, &fixture.capsule, &USAGE, &RejectSignatures)
        .expect_err("invalid signature");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "sig");
}

#[test]
fn unavailable_head_signature_algorithm_is_refused() {
    let fixture = fixture(false);
    let err = verify_custom_adapters(&fixture, &fixture.capsule, &USAGE, &UnsupportedSignatures)
        .expect_err("unavailable signature algorithm");
    assert_eq!(err.kind, RolePathErrorKind::NotEnabled);
    assert_eq!(err.field, "sigAlg");
}

#[test]
fn certificate_usage_refusal_is_refused() {
    let fixture = fixture(false);
    let err = verify_custom_adapters(&fixture, &fixture.capsule, &RejectUsage, &SIGNATURES)
        .expect_err("certificate usage refusal");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "certificate");
}

#[test]
fn adjacent_anchor_from_other_origin_is_refused() {
    let fixture = fixture(false);
    let journal_root = mth(&fixture.journal_tree, 0, JOURNAL_SIZE);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let anchor = checkpoint_payload_with_origin(
        CheckpointKind::Identity,
        IDENTITY_LOG,
        7,
        &identity_root,
        JOURNAL_SIZE as u64,
        &journal_root,
        7,
        &identity_root,
        10,
        10,
        &[],
        b"other-origin",
    );
    let heads = heads_with_target_anchor(&fixture, &anchor, 10);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("origin mismatch");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "origin");
}

#[test]
fn adjacent_anchor_wrong_position_is_refused() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let anchor = target_anchor_payload(&fixture, JOURNAL_SIZE as u64, 7, &identity_root, 9);
    let heads = heads_with_target_anchor(&fixture, &anchor, 9);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("anchor index");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "anchorIndex");
}

#[test]
fn adjacent_anchor_wrong_payload_hash_is_refused() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let cover = target_cover_payload(
        &fixture,
        &[0xaa; 48],
        JOURNAL_SIZE as u64,
        7,
        &identity_root,
    );
    let heads = heads_with_target_cover(&fixture, &cover);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("anchor hash");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "anchorPayloadHash");
}

#[test]
fn adjacent_anchor_cut_mismatch_is_refused() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let anchor = target_anchor_payload(&fixture, JOURNAL_SIZE as u64, 7, &identity_root, 10);
    let anchor_digest = fake_hash(HashAlg::Sha384, &anchor);
    let cover = target_cover_payload(
        &fixture,
        &anchor_digest,
        (JOURNAL_SIZE - 1) as u64,
        7,
        &identity_root,
    );
    let heads = heads_with_target_cover(&fixture, &cover);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("cut mismatch");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "cut");
}

#[test]
fn adjacent_anchor_identity_mismatch_is_refused() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let anchor = target_anchor_payload(&fixture, JOURNAL_SIZE as u64, 7, &identity_root, 10);
    let anchor_digest = fake_hash(HashAlg::Sha384, &anchor);
    let cover = target_cover_payload(
        &fixture,
        &anchor_digest,
        JOURNAL_SIZE as u64,
        6,
        &identity_root,
    );
    let heads = heads_with_target_cover(&fixture, &cover);
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("identity mismatch");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "identity");
}

#[test]
fn adjacent_anchor_must_be_exact_identity_head() {
    let fixture = fixture(false);
    let identity_root = fake_hash(HashAlg::Sha384, b"identity-head");
    let other_root = fake_hash(HashAlg::Sha384, b"other-identity-head");
    let anchor = target_anchor_payload(&fixture, JOURNAL_SIZE as u64, 8, &other_root, 10);
    let anchor_digest = fake_hash(HashAlg::Sha384, &anchor);
    let cover = target_cover_payload(
        &fixture,
        &anchor_digest,
        JOURNAL_SIZE as u64,
        7,
        &identity_root,
    );
    let mut heads = heads_with_target_cover(&fixture, &cover);
    heads[2] = head_item(NativeHeadRole::TargetAnchor, IDENTITY_LOG, 10, &anchor).0;
    let err = verify_parts(&fixture, &heads, &fixture.proofs).expect_err("identity anchor");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "identityAnchor");
}

#[test]
fn historical_inclusion_log_is_bound_to_selected_head() {
    let fixture = fixture(false);
    let wrong_log = [0x99; 16];
    let mut proofs = fixture.proofs.clone();
    proofs.push(inclusion_item(
        NativeProofRole::Historical,
        fixture.prior_target.payload.clone(),
        wrong_log,
        &fixture.target_tree[..PRIOR_TARGET_SIZE],
        0,
    ));
    let capsule = capsule_bytes(1, SEQ, INDEX, &fixture.heads, &proofs);
    let need = HistoricalPathNeed::Inclusion(HistoricalInclusionNeed {
        log: wrong_log,
        head_payload: fixture.prior_target.payload.clone(),
        index: 0,
        size: PRIOR_TARGET_SIZE as u64,
        leaf: &fixture.target_tree[0],
    });
    let err = verify_capsule(&fixture, &capsule, &[], &[need]).expect_err("wrong head log");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "proof.log");
}

#[test]
fn historical_extension_log_is_bound_to_selected_head() {
    let fixture = fixture(false);
    let wrong_log = [0x99; 16];
    let mut proofs = fixture.proofs.clone();
    proofs.push(consistency_item(
        NativeProofRole::Historical,
        fixture.target_cover_id.clone(),
        wrong_log,
        &fixture.target_tree,
        PRIOR_TARGET_SIZE,
        TARGET_SIZE,
    ));
    let capsule = capsule_bytes(1, SEQ, INDEX, &fixture.heads, &proofs);
    let need = HistoricalPathNeed::Extension(HistoricalExtensionNeed {
        log: wrong_log,
        head_payload: fixture.target_cover_id.clone(),
        old_size: PRIOR_TARGET_SIZE as u64,
        new_size: TARGET_SIZE as u64,
        old_root: mth(&fixture.target_tree, 0, PRIOR_TARGET_SIZE),
    });
    let err = verify_capsule(&fixture, &capsule, &[], &[need]).expect_err("wrong head log");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "proof.log");
}

#[test]
fn historical_head_payload_must_match_need_exactly() {
    let fixture = fixture(false);
    let (historical_item, _, _) = head_item(
        NativeHeadRole::Historical,
        TARGET_LOG,
        fixture.prior_target_position,
        &fixture.prior_target_payload,
    );
    let mut heads = fixture.heads.clone();
    heads.push(historical_item);
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &fixture.proofs);
    let need = HistoricalHeadNeed {
        log: TARGET_LOG,
        kind: CheckpointKind::Repo,
        repo: Some(REPO),
        publication_position: fixture.prior_target_position,
        payload: typed_id(vec![0xee; 48]),
    };
    let err = verify_capsule(&fixture, &capsule, &[need], &[]).expect_err("payload mismatch");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "historicalPayload");
}

#[test]
fn equal_checkpoint_payloads_must_use_identical_signed_head_bytes() {
    let fixture = fixture(false);
    let signature = vec![0x67; 32];
    let signed = encode_signed_native_head(&fixture.prior_target_payload, SIG_ALG, &signature)
        .expect("signed head");
    let historical_item = NativeHeadItem {
        role: NativeHeadRole::Historical,
        log: TARGET_LOG,
        publication_position: fixture.prior_target_position,
        signed_head: signed,
        payload: fixture.prior_target_payload.clone(),
        signature_algorithm: SIG_ALG.to_vec(),
        signature,
    }
    .encode()
    .expect("head item");
    let mut heads = fixture.heads.clone();
    heads.push(historical_item);
    let capsule = capsule_bytes(1, SEQ, INDEX, &heads, &fixture.proofs);
    let need = HistoricalHeadNeed {
        log: TARGET_LOG,
        kind: CheckpointKind::Repo,
        repo: Some(REPO),
        publication_position: fixture.prior_target_position,
        payload: fixture.prior_target.payload.clone(),
    };
    let err = verify_capsule(&fixture, &capsule, &[need], &[]).expect_err("signed bytes differ");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "signedNativeHead");
}

#[test]
fn missing_land_proof_is_incomplete() {
    let fixture = fixture(false);
    let mut proofs = fixture.proofs.clone();
    proofs.remove(4);
    let err = verify_parts(&fixture, &fixture.heads, &proofs).expect_err("missing land proof");
    assert_eq!(err.kind, RolePathErrorKind::Incomplete);
    assert_eq!(err.field, "landProof");
}

#[test]
fn receipt_prefix_size_must_cover_land_sequence() {
    let fixture = fixture(false);
    let seq = SEQ + 1;
    let journal_head = NativeProofItem::decode(&fixture.proofs[0])
        .expect("proof")
        .to_head_payload;
    let mut proofs = fixture.proofs.clone();
    proofs[0] = inclusion_item(
        NativeProofRole::SubjectJournal,
        journal_head.clone(),
        JOURNAL_LOG,
        &fixture.journal_tree,
        seq as usize,
    );
    proofs[5] = inclusion_item(
        NativeProofRole::AdjacentSeal,
        journal_head,
        JOURNAL_LOG,
        &fixture.journal_tree,
        (seq + 1) as usize,
    );
    let capsule = capsule_bytes(1, seq, INDEX, &fixture.heads, &proofs);
    let err = verify_capsule_with_adapters(
        &fixture,
        &capsule,
        &[],
        &[],
        Some(&fixture.prior_target),
        Some(&fixture.prior_journal),
        TestAdapters {
            usage: &USAGE,
            signatures: &SIGNATURES,
            receipt_prefix_size: Some(SEQ + 1),
        },
    )
    .expect_err("short receipt prefix");
    assert_eq!(err.kind, RolePathErrorKind::ScopeMismatch);
    assert_eq!(err.field, "receiptPrefix.size");
}

#[test]
fn seal_index_overflow_is_refused() {
    let fixture = fixture(false);
    let capsule = capsule_bytes(
        1,
        u64::MAX,
        INDEX,
        &fixture.heads,
        &[fixture.proofs[5].clone()],
    );
    let err = verify_capsule(&fixture, &capsule, &[], &[]).expect_err("seal overflow");
    assert_eq!(err.kind, RolePathErrorKind::InvalidValue);
    assert_eq!(err.field, "seal.index");
}

#[test]
fn malformed_head_and_proof_items_are_refused() {
    assert_eq!(
        NativeHeadItem::decode(&[]).expect_err("empty head").kind,
        RolePathErrorKind::Truncated
    );
    assert_eq!(
        NativeProofItem::decode(&[]).expect_err("empty proof").kind,
        RolePathErrorKind::Truncated
    );
}

#[test]
fn grammar_and_length_bounds_are_refused() {
    let fixture = fixture(false);
    let long_algorithm = vec![0x61; MAX_SIG_ALG_BYTES + 1];
    let signed =
        encode_signed_native_head(&fixture.prior_target_payload, &long_algorithm, &[0x66; 32])
            .expect("signed head");
    let head = NativeHeadItem {
        role: NativeHeadRole::PriorTarget,
        log: TARGET_LOG,
        publication_position: fixture.prior_target_position,
        signed_head: signed,
        payload: fixture.prior_target_payload.clone(),
        signature_algorithm: long_algorithm,
        signature: vec![0x66; 32],
    }
    .encode()
    .expect("head item");
    let err = NativeHeadItem::decode(&head).expect_err("long signature algorithm");
    assert_eq!(err.kind, RolePathErrorKind::Malformed);
    assert_eq!(err.field, "sigAlg");

    let oversized_payload = vec![0; checkpoint_v2::MAX_BYTES + 1];
    let signed =
        encode_signed_native_head(&oversized_payload, SIG_ALG, &[0x66; 32]).expect("signed head");
    let head = NativeHeadItem {
        role: NativeHeadRole::PriorTarget,
        log: TARGET_LOG,
        publication_position: fixture.prior_target_position,
        signed_head: signed,
        payload: oversized_payload,
        signature_algorithm: SIG_ALG.to_vec(),
        signature: vec![0x66; 32],
    }
    .encode()
    .expect("oversized head item");
    let err = NativeHeadItem::decode(&head).expect_err("oversized checkpoint payload");
    assert_eq!(err.kind, RolePathErrorKind::Malformed);
    assert_eq!(err.field, "payload");

    let proof = NativeProofItem {
        role: NativeProofRole::Historical,
        kind: NativeProofKind::Inclusion,
        to_head_payload: fixture.target_cover_id.clone(),
        from_commitment: vec![0; 48],
        proof: NativeProofBody::Inclusion(NativeInclusionPath {
            log: TARGET_LOG,
            index: 0,
            size: 1,
            siblings: vec![vec![0; 48]; MAX_PROOF_NODES + 1],
        }),
    }
    .encode()
    .expect("proof item");
    let err = NativeProofItem::decode(&proof).expect_err("too many siblings");
    assert_eq!(err.kind, RolePathErrorKind::Malformed);
    assert_eq!(err.field, "path");

    let mut trailing = fixture.proofs[0].clone();
    trailing.push(0);
    assert_eq!(
        NativeProofItem::decode(&trailing)
            .expect_err("trailing proof byte")
            .kind,
        RolePathErrorKind::TrailingBytes
    );

    let mut wrong_kind = NativeProofItem::decode(&fixture.proofs[0]).expect("proof");
    wrong_kind.kind = NativeProofKind::Consistency;
    let wrong_kind = wrong_kind.encode().expect("wrong-kind proof");
    assert_eq!(
        NativeProofItem::decode(&wrong_kind)
            .expect_err("role kind mismatch")
            .kind,
        RolePathErrorKind::InvalidValue
    );
}

#[test]
fn fixture_payload_is_decodable_checkpoint() {
    let fixture = fixture(false);
    let item = NativeHeadItem::decode(&fixture.heads[0]).expect("head item");
    let pin = CheckpointPin {
        domain: DOMAIN,
        log: TARGET_LOG,
        kind: CheckpointKind::Repo,
    };
    let checkpoint =
        checkpoint_v2::decode(&item.payload, &fixture.profiles, &pin).expect("checkpoint fixture");
    assert_eq!(
        checkpoint.publication_position,
        fixture.prior_target_position
    );
    assert_eq!(item.payload, fixture.prior_target_payload);
}
