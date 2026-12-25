use super::*;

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
        root: TypedId::sha384(root.to_vec()),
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
        payload: TypedId::sha384(vec![0xee; 48]),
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
