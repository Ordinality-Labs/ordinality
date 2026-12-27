use super::*;

#[test]
fn at_c18_cold_complete_mints_aligned_successor() {
    let fixture = fixture();
    let report = assess(&fixture, false, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert!(report.missing_dependencies.is_empty());
    let successor = report.successor.unwrap();
    assert_eq!(successor.locator, fixture.locator);
    assert_eq!(successor.history.first_seq, COVER_SIZE);
    assert_eq!(successor.journal.size, COVER_SIZE);
    assert_eq!(successor.publication_size, COVER_SIZE);
    assert_eq!(successor.genesis, fixture.pin.genesis);
    assert_eq!(successor.root_key_id, fixture.pin.root_id);
}

#[test]
fn at_c18_warm_snapshot_extends_same_authenticated_boundary() {
    let fixture = fixture();
    let pin = warm_pin();
    let report = assess(&fixture, true, Some(&pin), ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::WarmLocalSnapshot));
    assert!(report.missing_dependencies.is_empty());
    assert!(report.successor.is_some());
}

#[test]
fn at_c18_artifact_checkpoint_tracks_owner_repo_binding() {
    let report = assess_artifact(false, None).unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    let successor = report.successor.unwrap();
    assert_eq!(successor.target_log, ARTIFACT);
    assert_eq!(successor.target_kind, CheckpointKind::Artifact);
    assert_eq!(successor.history.bindings.get(&REPO), Some(&TARGET));

    let pin = artifact_warm_pin();
    let warm = assess_artifact(true, Some(&pin)).unwrap();
    assert_eq!(warm.completion, ProofCompletion::Complete);
    assert_eq!(warm.basis, Some(ProofCheckpointBasis::WarmLocalSnapshot));
    assert!(warm.successor.is_some());

    let mut unbound = artifact_warm_pin();
    unbound.history.bindings.remove(&REPO);
    let error = assess_artifact(true, Some(&unbound)).unwrap_err();
    expect_scope(error, "checkpoint.repositoryBinding");
}

#[test]
fn at_c18_newer_publication_census_withholds_successor_without_invalidating_proof() {
    for warm in [false, true] {
        let expected_basis = if warm {
            ProofCheckpointBasis::WarmLocalSnapshot
        } else {
            ProofCheckpointBasis::ColdComplete
        };
        for key in [
            (TARGET, CheckpointKind::Repo),
            (JOURNAL, CheckpointKind::AuthorityJournal),
        ] {
            let mut publication = publication_output(warm, true);
            publication.log_states.get_mut(&key).unwrap().size += 1;
            let prior = warm.then(|| publication_output(false, false));
            let pin = warm.then(warm_pin);
            let report =
                assess_with_publication(warm, pin.as_ref(), &publication, prior.as_ref()).unwrap();
            assert_eq!(report.completion, ProofCompletion::Complete);
            assert_eq!(report.basis, Some(expected_basis));
            assert!(report.missing_dependencies.is_empty());
            assert!(report.successor.is_none());
        }
    }
}

#[test]
fn at_c18_missing_local_snapshot_and_mixed_boundaries_are_incomplete() {
    let fixture = fixture();
    let report = assess(&fixture, true, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report
        .missing_dependencies
        .contains(&ProofCheckpointDependency::LocalSnapshot));
    assert!(report.successor.is_none());

    let pin = warm_pin();
    let native = native(false);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let mixed = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap();
    assert_eq!(mixed.completion, ProofCompletion::Incomplete);
    assert!(mixed
        .missing_dependencies
        .contains(&ProofCheckpointDependency::NativeTargetBoundary));
    assert!(mixed
        .missing_dependencies
        .contains(&ProofCheckpointDependency::NativeJournalBoundary));
    assert!(mixed.successor.is_none());
}

#[test]
fn at_c18_substituted_locator_or_trust_root_is_not_authenticated() {
    let fixture = fixture();
    let mut pin = warm_pin();
    let mut wrong_locator = pin.locator.clone();
    wrong_locator.repository = pqvcs_server_ops_core::locator::RepositoryId([9; 16]);
    pin.locator = wrong_locator;
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.repositoryBinding");

    let mut pin = warm_pin();
    pin.root_key_id = [0xee; 48];
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.roots");
}

#[test]
fn at_c18_server_cache_substitution_of_native_or_publication_state_refuses() {
    let fixture = fixture();
    let mut pin = warm_pin();
    pin.journal.root.digest[0] ^= 1;
    pin.publication_log_states
        .get_mut(&(JOURNAL, CheckpointKind::AuthorityJournal))
        .unwrap()
        .native_root
        .1[0] ^= 1;
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    macro_rules! input {
        ($pin:expr) => {
            ProofCheckpointInput {
                locator: &fixture.locator,
                pin: &fixture.pin,
                composition: &fixture.composition,
                native: &native,
                history: &history,
                note_time: &notes,
                publication: &publication,
                cold_trust: &fixture.cold_trust,
                prior_publication: Some(&prior),
                warm_pin: Some($pin),
                budget: ProofCheckpointBudget::default(),
            }
        };
    }
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.journal");

    let mut pin = warm_pin();
    pin.publication_note_digest[0] ^= 1;
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.publicationNote");

    let mut pin = warm_pin();
    pin.history.prior_header_digest[0] ^= 1;
    let error = assess_proof_checkpoint(&input!(&pin)).unwrap_err();
    expect_scope(error, "checkpoint.historyStart");
}

#[test]
fn at_c18_wrong_repository_locator_fails_at_checkpoint_scope() {
    let fixture = fixture();
    let mut pin = warm_pin();
    pin.locator.repository = pqvcs_server_ops_core::locator::RepositoryId([9; 16]);
    pin.history.bindings.remove(&REPO);
    pin.history.bindings.insert([9; 16], TARGET);
    let native = native(true);
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    expect_scope(error, "checkpoint.locator");
}

#[test]
fn at_c18_unaligned_covering_head_is_not_a_state_checkpoint() {
    let fixture = fixture();
    let mut native = native(false);
    native.journal_cover.checkpoint.size = COVER_SIZE + 1;
    let history = history(false);
    let notes = note_time(false);
    let publication = publication_output(false, true);
    let report = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: None,
        warm_pin: None,
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert_eq!(report.successor, None);
}

#[test]
fn at_c18_cold_complete_ignores_malformed_server_cache_state() {
    let fixture = fixture();
    let mut cache = warm_pin();
    cache.journal.root.digest.clear();
    let report = assess(
        &fixture,
        false,
        Some(&cache),
        ProofCheckpointBudget::default(),
    )
    .unwrap();
    assert_eq!(report.completion, ProofCompletion::Complete);
    assert_eq!(report.basis, Some(ProofCheckpointBasis::ColdComplete));
    assert!(report.successor.is_some());
}

#[test]
fn at_c18_warm_cover_cannot_regress_behind_the_local_snapshot() {
    let fixture = fixture();
    let pin = warm_pin();
    let mut native = native(true);
    native.journal_cover.checkpoint.size = PRIOR_SIZE - 1;
    let history = history(true);
    let notes = note_time(true);
    let publication = publication_output(true, true);
    let prior = publication_output(false, false);
    let error = assess_proof_checkpoint(&ProofCheckpointInput {
        locator: &fixture.locator,
        pin: &fixture.pin,
        composition: &fixture.composition,
        native: &native,
        history: &history,
        note_time: &notes,
        publication: &publication,
        cold_trust: &fixture.cold_trust,
        prior_publication: Some(&prior),
        warm_pin: Some(&pin),
        budget: ProofCheckpointBudget::default(),
    })
    .unwrap_err();
    assert_eq!(
        (error.kind, error.field, error.position),
        (
            ProofCheckpointErrorKind::MonotonicityViolation,
            "checkpoint.journal",
            0
        )
    );
}

#[test]
fn at_c18_budget_overflow_is_incomplete_not_success_or_error() {
    let fixture = fixture();
    let pin = warm_pin();
    for (budget, dimension) in [
        (
            ProofCheckpointBudget {
                max_locator_bytes: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::LocatorBytes,
        ),
        (
            ProofCheckpointBudget {
                max_warm_bindings: 0,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::WarmBindings,
        ),
        (
            ProofCheckpointBudget {
                max_warm_policies: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::WarmPolicies,
        ),
        (
            ProofCheckpointBudget {
                max_publication_logs: 1,
                ..ProofCheckpointBudget::default()
            },
            CheckpointBudgetDimension::PublicationLogs,
        ),
    ] {
        let report = assess(&fixture, true, Some(&pin), budget).unwrap();
        assert_eq!(report.completion, ProofCompletion::Incomplete);
        assert_eq!(report.basis, None);
        assert!(report
            .missing_dependencies
            .contains(&ProofCheckpointDependency::Budget(dimension)));
        assert!(report.successor.is_none());
    }
}

#[test]
fn at_c18_non_affirmative_or_incomplete_composition_never_advances_checkpoint() {
    let mut fixture = fixture();
    fixture.composition.completion = ProofCompletion::Incomplete;
    let report = assess(&fixture, false, None, ProofCheckpointBudget::default()).unwrap();
    assert_eq!(report.completion, ProofCompletion::Incomplete);
    assert!(report
        .missing_dependencies
        .contains(&ProofCheckpointDependency::CompleteProof));
    assert!(report.successor.is_none());
}
