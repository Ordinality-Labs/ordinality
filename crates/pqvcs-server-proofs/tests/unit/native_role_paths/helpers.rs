use super::*;

pub(super) fn consistency_item(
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

pub(super) fn manifest_bytes(kind: u64, seq: u64, index: u64) -> Vec<u8> {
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

pub(super) fn capsule_bytes_ordered(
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

pub(super) fn capsule_bytes(
    subject_kind: u64,
    seq: u64,
    index: u64,
    heads: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Vec<u8> {
    capsule_bytes_ordered(subject_kind, seq, index, heads, proofs, true)
}

pub(super) struct Fixture {
    pub(super) capsule: Vec<u8>,
    pub(super) heads: Vec<Vec<u8>>,
    pub(super) proofs: Vec<Vec<u8>>,
    pub(super) target_tree: Vec<Vec<u8>>,
    pub(super) journal_tree: Vec<Vec<u8>>,
    pub(super) target_cover_id: TypedId,
    pub(super) prior_target: TrustedNativeHead,
    pub(super) prior_journal: TrustedNativeHead,
    pub(super) prior_target_position: u64,
    pub(super) prior_target_payload: Vec<u8>,
    pub(super) pins: NativeRolePins,
    pub(super) profiles: ProfileSet,
}

pub(super) fn fixture(same_size_target_prior: bool) -> Fixture {
    fixture_with_options(
        same_size_target_prior,
        INDEX,
        SubjectKind::Land,
        CheckpointKind::Repo,
    )
}

pub(super) fn fixture_with_index(same_size_target_prior: bool, manifest_index: u64) -> Fixture {
    fixture_with_options(
        same_size_target_prior,
        manifest_index,
        SubjectKind::Land,
        CheckpointKind::Repo,
    )
}

pub(super) fn fixture_with_options(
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

pub(super) fn fixture_with_cut(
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

pub(super) struct TestAdapters<'a> {
    pub(super) usage: &'a dyn CheckpointUsageVerifier,
    pub(super) signatures: &'a dyn NativeHeadSignatureVerifier,
    pub(super) receipt_prefix_size: Option<u64>,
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

pub(super) fn verify_capsule_with_adapters(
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

pub(super) fn verify_capsule_with_priors(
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

pub(super) fn verify_capsule(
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

pub(super) fn verify_fixture(fixture: &Fixture) -> Result<VerifiedNativeRolePaths, RolePathError> {
    verify_capsule(fixture, &fixture.capsule, &[], &[])
}

pub(super) fn verify_parts(
    fixture: &Fixture,
    heads: &[Vec<u8>],
    proofs: &[Vec<u8>],
) -> Result<VerifiedNativeRolePaths, RolePathError> {
    let capsule = capsule_bytes(1, SEQ, INDEX, heads, proofs);
    verify_capsule(fixture, &capsule, &[], &[])
}

pub(super) fn verify_custom_adapters(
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

pub(super) fn heads_with_target_cover(fixture: &Fixture, payload: &[u8]) -> Vec<Vec<u8>> {
    let mut heads = fixture.heads.clone();
    heads[1] = head_item(NativeHeadRole::TargetCover, TARGET_LOG, 11, payload).0;
    heads
}

pub(super) fn heads_with_target_anchor(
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
