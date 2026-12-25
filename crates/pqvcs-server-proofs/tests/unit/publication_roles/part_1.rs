use super::*;

#[test]
fn at02_at18_contiguous_origin_specific_publication_suffix_and_named_notes_verify() {
    let (fixture, bytes, pin, logs, notes, native) = build_case(false);
    let verified = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap();
    assert_eq!(verified.first_position, 0);
    assert_eq!(verified.covering_size, fixture.payloads.len() as u64);
    assert_eq!(verified.leaves.len(), fixture.payloads.len());
    assert_eq!(verified.dependent_pairs, 2);
    assert!(verified.prior_note_digest.is_none());
    assert_eq!(verified.leaf_proofs.len(), fixture.payloads.len());
    let expected_native_heads: BTreeSet<_> = [
        native.journal_anchor.payload_id.clone(),
        native.journal_cover.payload_id.clone(),
        native.target_anchor.payload_id.clone(),
        native.target_cover.payload_id.clone(),
    ]
    .into_iter()
    .collect();
    assert_eq!(verified.native_head_payloads, expected_native_heads);
}

#[test]
fn at18_warm_publication_pin_requires_exact_named_note_extension() {
    let (fixture, bytes, pin, logs, notes, native) = build_case(true);
    let prior_roles = verify_prior_prefix(&fixture);
    let verified =
        verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles)).unwrap();
    assert_eq!(verified.first_position, 2);
    assert_eq!(verified.leaves.len(), 4);
    assert_eq!(
        verified.prior_note_digest,
        fixture.prior.as_ref().map(|note| note.digest32)
    );
    assert_eq!(verified.extension_proofs.len(), 1);
}

#[test]
fn at18_warm_extension_without_prior_publication_census_is_incomplete() {
    let (_fixture, bytes, pin, logs, notes, native) = build_case(true);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::Incomplete, "priorPublication")
    );
}

#[test]
fn at18_warm_boundary_dependent_pairs_with_exact_prior_identity_anchor() {
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let specs = [
        (identity_log, CheckpointKind::Identity, 1, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 2, 0x51),
        (identity_log, CheckpointKind::Identity, 3, 0x44),
        (artifact_log, CheckpointKind::Artifact, 4, 0x53),
        (identity_log, CheckpointKind::Identity, 5, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 6, 0x51),
    ];
    let fixture = build_sequence_fixture(&specs, Some(3));
    let start = 3usize;
    let s9: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_leaf_in_tree(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        2,
        3,
        prior.digest32,
    ));
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        3,
        prior.digest32,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, notes) = input_parts(&fixture);
    let native = VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::JournalAnchor,
            4,
        ),
        journal_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::AuthorityJournal,
            NativeHeadRole::JournalCover,
            5,
        ),
        target_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::TargetAnchor,
            2,
        ),
        target_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Artifact,
            NativeHeadRole::TargetCover,
            3,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    };
    let prior_roles = verify_prior_prefix(&fixture);
    let verified =
        verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles)).unwrap();
    assert_eq!(verified.first_position, 3);
    assert_eq!(verified.dependent_pairs, 2);
    assert!(verified.leaf_proofs.contains(&(2, prior.digest32)));
}

#[test]
fn at18_warm_extension_rejects_regressed_previously_published_log() {
    let identity_log = [2u8; 16];
    let journal_log = [3u8; 16];
    let artifact_log = [4u8; 16];
    let other_artifact_log = [7u8; 16];
    let specs = [
        (identity_log, CheckpointKind::Identity, 1, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 2, 0x51),
        (identity_log, CheckpointKind::Identity, 3, 0x44),
        (other_artifact_log, CheckpointKind::Artifact, 10, 0x53),
        (identity_log, CheckpointKind::Identity, 5, 0x44),
        (other_artifact_log, CheckpointKind::Artifact, 5, 0x53),
        (identity_log, CheckpointKind::Identity, 7, 0x44),
        (journal_log, CheckpointKind::AuthorityJournal, 8, 0x51),
        (identity_log, CheckpointKind::Identity, 9, 0x44),
        (artifact_log, CheckpointKind::Artifact, 10, 0x54),
    ];
    let fixture = build_sequence_fixture(&specs, Some(4));
    let start = 4usize;
    let s9: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (start..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        4,
        prior.digest32,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let profiles = ProfileSet::singleton(Profile::Strict);
    let (pin, logs, notes) = input_parts(&fixture);
    let native = VerifiedNativeRolePaths {
        capsule_binding: unbound_capsule_binding(),
        journal_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::JournalAnchor,
            6,
        ),
        journal_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::AuthorityJournal,
            NativeHeadRole::JournalCover,
            7,
        ),
        target_anchor: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Identity,
            NativeHeadRole::TargetAnchor,
            8,
        ),
        target_cover: native_head(
            &fixture,
            &profiles,
            CheckpointKind::Artifact,
            NativeHeadRole::TargetCover,
            9,
        ),
        prior_target: None,
        prior_journal: None,
        historical_heads: Vec::new(),
    };
    let prior_roles = verify_prior_prefix(&fixture);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (
            PublicationRoleErrorKind::MonotonicityViolation,
            "heartbeatSerial"
        )
    );
}

#[test]
fn at18_same_leaf_at_wrong_position_fails() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let mut s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    s9[2] = PublicationLeafItem {
        position: 2,
        signed_checkpoint: signed_checkpoint(&fixture.payloads[3], b"valid-signature"),
        checkpoint_payload: fixture.payloads[3].clone(),
        signature_algorithm: ALG_STRICT.to_vec(),
        signature: b"valid-signature".to_vec(),
    }
    .encode()
    .unwrap();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(err.kind, PublicationRoleErrorKind::ScopeMismatch);
    assert_eq!(err.field, "publicationPosition");
}

#[test]
fn at02_gap_in_contiguous_publication_suffix_is_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = [0, 1, 3]
        .into_iter()
        .map(|position| leaf_item(position, &fixture.payloads[position as usize]))
        .collect();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(err.kind, PublicationRoleErrorKind::Incomplete);
}

#[test]
fn at18_cross_origin_named_proof_is_rejected() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10[0] = proof_leaf(
        b"other-origin",
        fixture.pub_log,
        &fixture.leaves32,
        0,
        fixture.covering.digest32,
    );
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "origin")
    );
}

#[test]
fn at18_valid_path_under_an_unnamed_note_is_rejected() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10[1] = proof_leaf(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        1,
        [0xee; 32],
    );
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "newNoteBodyDigest")
    );
}

#[test]
fn at02_unused_publication_proof_is_invalid_not_consumed() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    let mut s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(s10[0].clone());
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "unusedProof")
    );
}

#[test]
fn at18_unrequested_proof_for_unsourced_position_is_invalid_not_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(true);
    let prior_roles = verify_prior_prefix(&fixture);
    let s9: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let prior = fixture.prior.clone().unwrap();
    let mut s10: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    s10.push(proof_extension(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        2,
        prior.digest32,
        fixture.covering.digest32,
    ));
    s10.push(proof_leaf(
        &fixture.origin,
        fixture.pub_log,
        &fixture.leaves32,
        0,
        fixture.covering.digest32,
    ));
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "unusedProof")
    );
}

#[test]
fn at18_inclusion_path_rejects_sibling_after_root() {
    let leaf = leaf_hash32(b"single-leaf");
    let extra = [0x77u8; 32];
    let overlong_root = node_hash32(&extra, &leaf);
    let err = verify_inclusion_math(leaf, 0, 1, &[extra], &overlong_root).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::InvalidValue, "path.sibling")
    );
}

#[test]
fn at18_valid_unbalanced_inclusion_path_still_verifies() {
    let payloads: [&[u8]; 3] = [b"a", b"bb", b"ccc"];
    let leaves: Vec<[u8; 32]> = payloads
        .iter()
        .map(|payload| leaf_hash32(payload))
        .collect();
    let root = mth32(&leaves, 0, leaves.len());
    let proof = inclusion32(&leaves, 2);
    verify_inclusion_math(leaves[2], 2, leaves.len() as u64, &proof, &root).unwrap();
}

#[test]
fn at18_wrong_checkpoint_signature_never_advances_publication_suffix() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(false);
    let mut s9: Vec<Vec<u8>> = fixture
        .payloads
        .iter()
        .enumerate()
        .map(|(position, payload)| leaf_item(position as u64, payload))
        .collect();
    s9[0] = PublicationLeafItem {
        position: 0,
        signed_checkpoint: signed_checkpoint(&fixture.payloads[0], b"wrong-signature"),
        checkpoint_payload: fixture.payloads[0].clone(),
        signature_algorithm: ALG_STRICT.to_vec(),
        signature: b"wrong-signature".to_vec(),
    }
    .encode()
    .unwrap();
    let s10: Vec<Vec<u8>> = (0..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "signedHead.sig")
    );
}

#[test]
fn at18_missing_prior_to_covering_extension_is_incomplete() {
    let (fixture, _bytes, pin, logs, notes, native) = build_case(true);
    let s9: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| leaf_item(position as u64, &fixture.payloads[position]))
        .collect();
    let s10: Vec<Vec<u8>> = (2..fixture.payloads.len())
        .map(|position| {
            proof_leaf(
                &fixture.origin,
                fixture.pub_log,
                &fixture.leaves32,
                position,
                fixture.covering.digest32,
            )
        })
        .collect();
    let bytes = capsule_bytes(fixture.domain, fixture.repo, &s9, &s10);
    let prior_roles = verify_prior_prefix(&fixture);
    let err = verify_case_with_prior(&bytes, &pin, &logs, &notes, &native, Some(&prior_roles))
        .unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::Incomplete, "extensionProof")
    );
}

#[test]
fn at02_cross_domain_authorized_log_pin_is_rejected() {
    let (_fixture, bytes, pin, mut logs, notes, native) = build_case(false);
    logs[0].pin.domain = [0xee; 16];
    let err = verify_case(&bytes, &pin, &logs, &notes, &native).unwrap_err();
    assert_eq!(
        (err.kind, err.field),
        (PublicationRoleErrorKind::ScopeMismatch, "domain")
    );
}
