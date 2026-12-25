use super::*;

#[test]
fn positive_replay_authorization_and_adjacent_anchor_pair() {
    // AT-01: the exact journal prefix yields p and the recomputed native root.
    // AT-02: actor and delegator are authorized at that prefix only.
    // AT-21: the dependent checkpoint is adjacent to its native identity anchor.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    assert_eq!(prestate.journal_size, 3);
    assert_eq!(prestate.identity_size, 1);
    assert_eq!(prestate.identity_root, f.identity_root);
    assert_eq!(prestate.lineage_count(), 1);
    prestate
        .authorize_action(&KEY, &action())
        .expect("actor and delegator valid at prefix");

    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let validated = validate_two_leaves(5, &anchor, &dependent, &witness).expect("valid pair");
    assert_eq!(validated.dependent_pairs, 1);
    assert_eq!(validated.max_cut, Some(3));
}

#[test]
fn gap_in_suffix_is_monotonicity_violation_at_next_position() {
    // AT-21 mutant: a one-leaf gap in the checked publication suffix.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[witness],
        &[
            PublicationLeaf {
                position: 5,
                payload: &anchor,
            },
            PublicationLeaf {
                position: 7,
                payload: &dependent,
            },
        ],
        &digest,
    )
    .expect_err("gap must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 7);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn decreasing_identity_position_is_rejected() {
    // AT-21 mutant: identity positions decrease even though both anchors decode.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let high = identity_anchor(&witness, 5, 1);
    let mut lower_witness = witness.clone();
    lower_witness.identity_size = 0;
    lower_witness.identity_root = h(b"");
    let low = identity_anchor(&lower_witness, 6, 2);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[witness],
        &[
            PublicationLeaf {
                position: 5,
                payload: &high,
            },
            PublicationLeaf {
                position: 6,
                payload: &low,
            },
        ],
        &digest,
    )
    .expect_err("decrease must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 6);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn root_mismatch_is_scope_mismatch_at_dependent_position() {
    // AT-21 mutant: the committed identity root differs from the replayed root.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let witness = prestate.cut_witness();
    let (anchor, dependent) = pair(&witness, 5, 1);
    let mut wrong = witness.clone();
    wrong.identity_root = h(b"wrong identity root");
    let failure =
        validate_two_leaves(5, &anchor, &dependent, &wrong).expect_err("root mismatch must fail");
    assert_kind(&failure, RecordErrorKind::ScopeMismatch, 6);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn withheld_identity_delta_is_incomplete_and_input_is_unchanged() {
    // AT-01 mutant: a withheld projection delta is never success or an empty root.
    let f = fixture();
    let before = f.clone();
    let enabled = profiles();
    let config = ReplayConfig {
        domain: AuthorityDomainId::from_array(DOMAIN),
        journal_log: JLOG,
        identity_log: ILOG,
        enabled: &enabled,
        genesis_rootdigest: Some(&f.rootdigest),
    };
    let failure = replay_prefix(&config, &inputs(&f, false), 3, &digest, &key_id)
        .expect_err("withheld delta must fail");
    assert_kind(&failure, RecordErrorKind::Incomplete, 1);
    assert_eq!(
        failure.domain,
        DomainError::Storage(StorageFailure::NotFound)
    );
    assert_eq!(f, before);
}

#[test]
fn out_of_order_cut_is_rejected_even_at_equal_projected_size() {
    // AT-21 mutant: the cut moves backward while identity size p stays equal.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let cut3 = prestate.cut_witness();
    let mut cut4 = cut3.clone();
    cut4.cut_size = 4;
    cut4.journal_root = h(b"journal root at cut four");
    let (anchor4, dependent4) = pair(&cut4, 5, 1);
    let (anchor3, dependent3) = pair(&cut3, 7, 3);
    let enabled = profiles();
    let failure = validate_publication_suffix(
        &enabled,
        &pins(),
        &[cut4, cut3],
        &[
            PublicationLeaf {
                position: 5,
                payload: &anchor4,
            },
            PublicationLeaf {
                position: 6,
                payload: &dependent4,
            },
            PublicationLeaf {
                position: 7,
                payload: &anchor3,
            },
            PublicationLeaf {
                position: 8,
                payload: &dependent3,
            },
        ],
        &digest,
    )
    .expect_err("out-of-order cut must fail");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, 7);
    assert_eq!(
        failure.domain,
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn failed_authorization_leaves_replayed_state_unchanged() {
    // AT-02: refusal is pure and does not mutate the replayed pre-state.
    let f = fixture();
    let prestate = replay_fixture(&f).expect("valid replay");
    let before = prestate.clone();
    let expired = ActionEvidence {
        delegator: Some(KEY),
        lower_ms: 8_990,
        upper_ms: 9_000,
        purpose_mask: PURPOSE_LAND,
    };
    let failure = prestate
        .authorize_action(&KEY, &expired)
        .expect_err("expired interval must fail");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 3);
    assert_eq!(prestate, before);
}

#[test]
fn positive_stop_suspends_without_displacement_and_removes_delegate_power() {
    let journal = stopped_b_journal();
    let prestate = journal.replay().expect("valid stop");
    let stopped = prestate
        .replayed_lineage(&LINEAGE_B)
        .expect("stopped lineage remains enrolled");
    assert_eq!(stopped.key, KEY_B, "stop displaced the current key");
    assert_eq!(
        stopped.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(stopped.generation, 2);
    assert_eq!(stopped.stop_generation, 2);
    assert!(!stopped.account_frozen);
    let edge = prestate
        .stop_edge(&LINEAGE_A, &LINEAGE_B)
        .expect("live stop edge");
    assert_eq!(edge.generation, 2);

    let delegated = ActionEvidence {
        delegator: Some(KEY_B),
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    let failure = prestate
        .authorize_action(&KEY_A, &delegated)
        .expect_err("stopped delegator has no power");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 7);
}

#[test]
fn positive_reciprocal_stop_freezes_without_erasing_either_lineage() {
    let mut journal = stopped_b_journal();
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    let prestate = journal
        .replay()
        .expect("suspended sibling keeps stop-only power");
    for lineage in [LINEAGE_A, LINEAGE_B] {
        let replayed = prestate
            .replayed_lineage(&lineage)
            .expect("lineage retained");
        assert_eq!(
            replayed.status,
            pqvcs_server_identity::lineage_stop::LineageStatus::Suspended
        );
        assert_eq!(replayed.generation, 2);
    }
    assert!(prestate.account_frozen(&ACCOUNT_STOP));
    assert!(prestate.stop_edge(&LINEAGE_A, &LINEAGE_B).is_some());
    assert!(prestate.stop_edge(&LINEAGE_B, &LINEAGE_A).is_some());
    let action = ActionEvidence {
        delegator: None,
        lower_ms: 10,
        upper_ms: 20,
        purpose_mask: PURPOSE_LAND,
    };
    assert!(prestate.authorize_action(&KEY_A, &action).is_err());
    assert!(prestate.authorize_action(&KEY_B, &action).is_err());
}

#[test]
fn positive_restored_lineage_can_be_restopped_at_new_generation() {
    let mut journal = stopped_b_journal();
    restore_stopped_b(&mut journal);
    let restored = journal.replay().expect("valid independent restore");
    let lineage = restored.replayed_lineage(&LINEAGE_B).expect("restored B");
    assert_eq!(
        lineage.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Active
    );
    assert_eq!(lineage.generation, 3);
    assert_eq!(lineage.stop_generation, 0);
    assert!(restored.stop_edge(&LINEAGE_A, &LINEAGE_B).is_none());

    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 3, 0),
        &KEY_A,
        &LINEAGE_B,
        3,
    );
    let restopped = journal.replay().expect("re-stop at the new generation");
    let lineage = restopped.replayed_lineage(&LINEAGE_B).expect("restopped B");
    assert_eq!(
        lineage.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(lineage.generation, 4);
    assert_eq!(lineage.stop_generation, 4);
    assert_eq!(
        restopped
            .stop_edge(&LINEAGE_A, &LINEAGE_B)
            .expect("new edge")
            .generation,
        4
    );
}

#[test]
fn negative_pending_signer_has_no_stop_power() {
    let mut journal = StopJournal::new();
    journal.add_identity(enroll_a(), &KEY_A, None);
    journal.add_identity(add_b_propose(), &KEY_A, None);
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    let failure = journal
        .replay()
        .expect_err("pending signer must be refused");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 4);
}

#[test]
fn negative_stopped_signer_cannot_approve_or_restore_power() {
    let mut journal = stopped_b_journal();
    let proposal_id = h(b"stopped-signer-approval-target");
    journal.add_identity(
        approval_tx(&KEY_B, &proposal_id, 2),
        &KEY_B,
        Some(ApprovalMeta {
            proposal: proposal_id,
            generation: 2,
        }),
    );
    let failure = journal
        .replay()
        .expect_err("stopped signer must not contribute approval power");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 7);
}

#[test]
fn negative_stop_carrying_replacement_key_is_displacement_refused() {
    let mut journal = two_device_journal();
    let displacing = stop_identity_tx(&KEY_A, &LINEAGE_B, 4, 2, 1, &KEY_B, Some(&KEY_C), b"", 0);
    journal.add_identity(displacing, &KEY_A, None);
    let failure = journal
        .replay()
        .expect_err("stop must not replace or displace the key");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 5);

    let valid = two_device_journal();
    let unaffected = valid.replay().expect("unaffected valid pre-state");
    let lineage = unaffected.replayed_lineage(&LINEAGE_B).expect("B remains");
    assert_eq!(lineage.key, KEY_B);
    assert_eq!(
        lineage.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Active
    );
}

#[test]
fn negative_stale_generation_is_never_rebased_after_restore() {
    let mut journal = stopped_b_journal();
    restore_stopped_b(&mut journal);
    journal
        .replay()
        .expect("restore establishes generation three");
    let stale = stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 1);
    let stale_cause = journal.next_seq;
    journal.add_identity(stale.clone(), &KEY_A, None);
    journal.add_stop_disposition(&stale, stale_cause, &LINEAGE_B, 1);
    let failure = journal
        .replay()
        .expect_err("distinct stale-generation stop must not be rebased");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 11);
}

#[test]
fn at15_positive_recovery_applies_whole_list_and_permits_restop() {
    let mut journal = recovery_vector_journal();
    let before = journal.replay().expect("reciprocal-stop pre-state");
    assert_eq!(before.recovery_counter(&ACCOUNT_STOP), 4);
    assert!(before.account_frozen(&ACCOUNT_STOP));
    assert!(before.stop_edge(&LINEAGE_A, &LINEAGE_B).is_some());
    assert!(before.stop_edge(&LINEAGE_B, &LINEAGE_A).is_some());
    let projection = before.recovery_state(&ACCOUNT_STOP, 150);
    assert_eq!(projection.counter, 4);
    assert_eq!(projection.stop_edges.len(), 2);
    assert!(projection
        .lineages
        .values()
        .all(|lineage| !lineage.expired && !lineage.removed));

    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    let recovered = journal.replay().expect("valid recovery application");
    assert_eq!(recovered.recovery_counter(&ACCOUNT_STOP), 5);

    let revoked = recovered.replayed_lineage(&LINEAGE_A).expect("A remains");
    assert_eq!(
        revoked.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Revoked
    );
    assert_eq!(revoked.generation, 3);
    assert_eq!(revoked.stop_generation, 0);
    let restored = recovered.replayed_lineage(&LINEAGE_B).expect("B remains");
    assert_eq!(
        restored.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Active
    );
    assert_eq!(restored.generation, 3);
    assert_eq!(restored.stop_generation, 0);
    let replacement = recovered
        .replayed_lineage(&LINEAGE_D)
        .expect("replacement installed");
    assert_eq!(
        replacement.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Active
    );
    assert_eq!(replacement.key, KEY_D);
    assert_eq!(replacement.generation, 1);

    assert!(recovered.stop_edge(&LINEAGE_A, &LINEAGE_B).is_none());
    assert!(recovered.stop_edge(&LINEAGE_B, &LINEAGE_A).is_none());
    assert!(!recovered.account_frozen(&ACCOUNT_STOP));
    let projection = recovered.recovery_state(&ACCOUNT_STOP, 150);
    assert_eq!(projection.counter, 5);
    assert_eq!(
        projection.personal_credential,
        Some(typed_inner(&[0x70; 48]))
    );
    assert!(projection.stop_edges.is_empty());
    assert!(projection.used_lineages.contains(&LINEAGE_D));

    journal.install_stop(
        stop_tx(&KEY_C, &LINEAGE_B, &KEY_B, 3, 0),
        &KEY_C,
        &LINEAGE_B,
        3,
    );
    let restopped = journal.replay().expect("later re-stop at new generation");
    let lineage = restopped.replayed_lineage(&LINEAGE_B).expect("restopped B");
    assert_eq!(
        lineage.status,
        pqvcs_server_identity::lineage_stop::LineageStatus::Suspended
    );
    assert_eq!(lineage.generation, 4);
    assert_eq!(lineage.stop_generation, 4);
    assert_eq!(
        restopped
            .stop_edge(&LINEAGE_C, &LINEAGE_B)
            .expect("new stop edge")
            .generation,
        4
    );
}

#[test]
fn at15_recovery_retires_old_stop_requests_but_accepts_new_requests() {
    let mut stale_journal = recovery_vector_journal();
    let stale_request = stop_tx(&KEY_B, &LINEAGE_C, &KEY_C, 1, 0);
    let stale_cause = stale_journal.next_seq;
    stale_journal.add_identity(stale_request.clone(), &KEY_B, None);
    stale_journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    stale_journal.add_stop_disposition(&stale_request, stale_cause, &LINEAGE_C, 1);
    let failure = stale_journal
        .replay()
        .expect_err("pre-recovery request from a restored issuer is retired");
    assert_kind(
        &failure,
        RecordErrorKind::InvalidValue,
        last_position(&stale_journal),
    );

    let mut fresh_journal = recovery_vector_journal();
    fresh_journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );
    fresh_journal.replay().expect("recovery restores B");
    fresh_journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_C, &KEY_C, 1, 0),
        &KEY_B,
        &LINEAGE_C,
        1,
    );
    fresh_journal
        .replay()
        .expect("new post-recovery request is installable");
}

#[test]
fn at15_duplicate_redemption_rejects_consumed_counter() {
    let mut journal = recovery_vector_journal();
    let recovery = vector_recovery_tx(&vector_recovery_clears(), &KEY_D);
    journal.add_identity(recovery.clone(), &KEY_C, None);
    journal.add_identity(recovery, &KEY_C, None);
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("second redemption must consume no additional recovery");
    assert_kind(&failure, RecordErrorKind::MonotonicityViolation, position);
}

#[test]
fn at15_replay_requires_exact_verified_recovery_authorization() {
    let mut journal = recovery_vector_journal();
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );

    let mut missing = journal.clone();
    missing
        .items
        .last_mut()
        .expect("recovery item")
        .as_mut()
        .unwrap()
        .recovery_authorization = None;
    let failure = missing
        .replay()
        .expect_err("missing authorization fails closed");
    assert_kind(
        &failure,
        RecordErrorKind::Incomplete,
        last_position(&missing),
    );

    let mut different = recovery_vector_journal();
    different.add_identity(
        vector_recovery_tx(&vector_recovery_clears()[..1], &KEY_D),
        &KEY_C,
        None,
    );
    let mismatched_authorization = different
        .items
        .last()
        .unwrap()
        .as_ref()
        .unwrap()
        .recovery_authorization
        .clone()
        .unwrap();
    journal
        .items
        .last_mut()
        .unwrap()
        .as_mut()
        .unwrap()
        .recovery_authorization = Some(mismatched_authorization);
    let failure = journal
        .replay()
        .expect_err("authorization for another payload is refused");
    assert_kind(
        &failure,
        RecordErrorKind::ScopeMismatch,
        last_position(&journal),
    );
}

#[test]
fn at15_omitted_incident_edge_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    let mut state = prestate.identity.clone();
    let clears = vec![recovery_clear(&LINEAGE_A, &LINEAGE_B, 2)];
    let subject = vector_recovery_tx(&clears, &KEY_D);
    let tx = decode_recovery_subject(&subject);

    let failure = apply_recovery(&mut state, &tx, &key_id, 150, 0)
        .expect_err("omitted reciprocal edge must refuse the whole recovery");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_stale_row_stop_generation_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    let mut state = prestate.identity.clone();
    let rows = vec![
        recovery_row(&LINEAGE_A, &KEY_A, 2, 1),
        recovery_row(&LINEAGE_B, &KEY_B, 3, 2),
    ];
    let replacement = replacement_block(&LINEAGE_D, &KEY_D);
    let subject = recovery_tx(
        &KEY_C,
        &LINEAGE_C,
        &KEY_C,
        1,
        4,
        &rows,
        &replacement,
        &vector_recovery_clears(),
    );
    let tx = decode_recovery_subject(&subject);

    let failure = apply_recovery(&mut state, &tx, &key_id, 150, 0)
        .expect_err("stale row stop generation must refuse the whole recovery");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_expired_restore_rejects_without_mutation() {
    let journal = recovery_vector_journal();
    let prestate = journal.replay().expect("valid recovery pre-state");
    assert_eq!(
        prestate
            .replayed_lineage(&LINEAGE_B)
            .expect("B remains")
            .not_after_ms,
        9_000
    );

    let mut state = prestate.identity.clone();
    let subject = vector_recovery_tx(&vector_recovery_clears(), &KEY_D);
    let tx = decode_recovery_subject(&subject);
    let failure = apply_recovery(&mut state, &tx, &key_id, 9_000, 0)
        .expect_err("expired lineage cannot be restored");
    assert_kind(&failure, RecordErrorKind::InvalidValue, 0);
    assert_eq!(state, prestate.identity, "refusal mutated recovery state");
}

#[test]
fn at15_recovery_cancels_stale_requests_and_burns_contributed_approvals() {
    let mut journal = three_device_journal();
    for counter in 0..4 {
        journal.add_identity(counter_recovery_tx(counter), &KEY_C, None);
    }
    let propose = add_device_tx(&KEY_A, &LINEAGE_E, &KEY_E, 1, b"");
    let proposal_id = h(&propose);
    journal.add_identity(propose, &KEY_A, None);
    let stale_approval = approval_tx(&KEY_A, &proposal_id, 0);
    journal.add_identity(
        stale_approval,
        &KEY_A,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.install_stop(
        stop_tx(&KEY_A, &LINEAGE_B, &KEY_B, 1, 0),
        &KEY_A,
        &LINEAGE_B,
        1,
    );
    journal.install_stop(
        stop_tx(&KEY_B, &LINEAGE_A, &KEY_A, 1, 0),
        &KEY_B,
        &LINEAGE_A,
        1,
    );
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_D),
        &KEY_C,
        None,
    );

    let recovered = journal.replay().expect("valid recovery application");
    assert!(
        !recovered.identity.pending.contains_key(&LINEAGE_E),
        "stale proposal survived recovery"
    );
    assert!(
        !recovered
            .identity
            .approvals
            .iter()
            .any(|approval| approval.approver == KEY_A),
        "approval power contributed by revoked A survived recovery"
    );

    let replacement_approval = approval_tx(&KEY_C, &proposal_id, 0);
    journal.add_identity(
        replacement_approval,
        &KEY_C,
        Some(ApprovalMeta {
            proposal: proposal_id.clone(),
            generation: 0,
        }),
    );
    journal.add_identity(
        add_device_tx(&KEY_C, &LINEAGE_E, &KEY_E, 2, &proposal_id),
        &KEY_C,
        None,
    );
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("canceled proposal must not later activate");
    assert_kind(&failure, RecordErrorKind::InvalidValue, position);
}

#[test]
fn at15_replacement_key_must_be_fresh() {
    let mut journal = recovery_vector_journal();
    journal.add_identity(
        vector_recovery_tx(&vector_recovery_clears(), &KEY_C),
        &KEY_C,
        None,
    );
    let position = last_position(&journal);
    let failure = journal
        .replay()
        .expect_err("replacement cannot reuse an installed key");
    assert_kind(&failure, RecordErrorKind::InvalidValue, position);
}

#[test]
fn identity_merkle_frontier_matches_reference_merkle_for_0_to_257_leaves() {
    let owned_leaves: Vec<Vec<u8>> = (0..257usize)
        .map(|i| format!("identity-frontier-leaf-{i}").into_bytes())
        .collect();
    let leaf_slices: Vec<&[u8]> = owned_leaves.iter().map(Vec::as_slice).collect();

    // Verify exact equality against test reference `merkle` (sha384) and zero root merges on powers of two.
    let counter = CountingDigest::new(digest);
    let mut frontier = IdentityMerkleFrontier::default();
    assert_eq!(
        frontier.root(&counter, SHA384, 0).expect("empty root"),
        merkle(&[])
    );
    for count in 1..=257usize {
        frontier
            .push(&counter, SHA384, leaf_slices[count - 1], count as u64)
            .expect("push leaf");
        let before_root = counter.count();
        let got = frontier
            .root(&counter, SHA384, count as u64)
            .expect("frontier root");
        let root_digests = counter.count() - before_root;
        if count.is_power_of_two() {
            assert_eq!(
                root_digests, 0,
                "power-of-two count {count} must do 0 root merges"
            );
        }
        assert_eq!(
            got,
            merkle(&leaf_slices[..count]),
            "sha384 reference mismatch at leaf count {count}"
        );
    }

    // Verify exact equality against `merkle_root` with real AWS-LC sha384 and sha512.
    for algorithm in [b"sha384".as_slice(), b"sha512".as_slice()] {
        let mut frontier = IdentityMerkleFrontier::default();
        assert_eq!(
            frontier
                .root(&aws_lc_digest, algorithm, 0)
                .expect("empty aws-lc root"),
            merkle_root(&aws_lc_digest, algorithm, &[], 0).expect("ref empty root")
        );
        for count in 1..=257usize {
            frontier
                .push(
                    &aws_lc_digest,
                    algorithm,
                    leaf_slices[count - 1],
                    count as u64,
                )
                .expect("aws-lc push");
            let got = frontier
                .root(&aws_lc_digest, algorithm, count as u64)
                .expect("aws-lc root");
            let expected = merkle_root(
                &aws_lc_digest,
                algorithm,
                &leaf_slices[..count],
                count as u64,
            )
            .expect("ref merkle_root");
            assert_eq!(
                got,
                expected,
                "aws-lc {} mismatch at leaf count {count}",
                String::from_utf8_lossy(algorithm)
            );
        }
    }

    // Verify `None` from NativeDigest propagates as ReplayFailure(Incomplete) at `position`.
    let fail_all = |_: &[u8], _: &[u8]| -> Option<Vec<u8>> { None };
    let mut empty = IdentityMerkleFrontier::default();
    let err = empty
        .root(&fail_all, SHA384, 42)
        .expect_err("empty root failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 42);
    let err = empty
        .push(&fail_all, SHA384, b"leaf", 77)
        .expect_err("push failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 77);

    let mut non_pow2 = IdentityMerkleFrontier::default();
    for i in 0..3u64 {
        non_pow2
            .push(&digest, SHA384, &[i as u8], i)
            .expect("seed 3 leaves");
    }
    let err = non_pow2
        .root(&fail_all, SHA384, 99)
        .expect_err("non-power-of-two root fold failure");
    assert_kind(&err, RecordErrorKind::Incomplete, 99);
}

#[test]
fn identity_replay_merkle_frontier_digest_count_regression_m1000() {
    const M: usize = 1_000;

    // Frontier-only digest count for M=1,000: 1,000 leaf hashes + 994 push merges + 3,938 root merges = 5,932.
    let frontier_counter = CountingDigest::new(digest);
    let mut frontier = IdentityMerkleFrontier::default();
    for i in 1..=M {
        let leaf = format!("count-leaf-{i}").into_bytes();
        frontier
            .push(&frontier_counter, SHA384, &leaf, i as u64)
            .expect("push");
        let _ = frontier
            .root(&frontier_counter, SHA384, i as u64)
            .expect("root");
    }
    assert_eq!(frontier_counter.count(), 5_932);
    assert!(
        frontier_counter.count() < 10_000,
        "frontier digests {} must stay below 10,000 (1,000,000 quadratic baseline)",
        frontier_counter.count()
    );

    // End-to-end replay_prefix digest count for M=1,000 identity events.
    let journal = build_scale_journal(M, &digest);
    let enabled = profiles();
    let config = journal.config(&enabled);
    let inputs = journal.inputs();
    let cut = inputs.len() as u64;

    let replay_counter = CountingDigest::new(digest);
    replay_counter.reset();
    let prestate = replay_prefix(&config, &inputs, cut, &replay_counter, &key_id)
        .expect("M=1,000 replay succeeds");
    assert_eq!(prestate.identity_size, M as u64);
    assert_eq!(prestate.identity_root, journal.final_identity_root);
    // 2 (genesis) + 4*1000 (per-event checks) + 5932 (identity frontier) + 2001 (journal_root) = 11,935
    // vs 1,006,003 with quadratic per-event merkle_root.
    assert_eq!(replay_counter.count(), 11_935);
}

#[test]
#[ignore = "release wall-clock benchmark for replay_prefix at M=1,000 and M=10,000"]
fn bench_replay_prefix_identity_merkle_aws_lc_sha384() {
    let enabled = profiles();
    for count in [1_000usize, 10_000usize] {
        let journal = build_scale_journal(count, &aws_lc_digest);
        let config = journal.config(&enabled);
        let inputs = journal.inputs();
        let cut = inputs.len() as u64;
        let started = std::time::Instant::now();
        let prestate = replay_prefix(&config, &inputs, cut, &aws_lc_digest, &key_id)
            .expect("scale replay succeeds");
        let elapsed = started.elapsed();
        assert_eq!(prestate.identity_size, count as u64);
        assert_eq!(prestate.identity_root, journal.final_identity_root);
        println!(
            "replay_prefix M={count}: {:.2} ms",
            elapsed.as_secs_f64() * 1_000.0
        );
    }
}
