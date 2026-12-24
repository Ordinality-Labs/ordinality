use super::*;

#[test]
fn m8_cutover_history_floor_requires_public_genesis_closure() {
    let (mut state, readiness, path) = prepared_state();
    let mut truncated = history_floor(true);
    truncated.oldest_receipt_sequence = 3;
    let before = state.clone();
    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &truncated,
                &[],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::HistoryTruncated("genesis-floor")
    );
    assert_eq!(state, before);

    let mut private = history_floor(true);
    private.requires_private_key = true;
    assert_eq!(
        state
            .commit_activation(&readiness, &path, &private, &[], 1_600, state.generation(),)
            .unwrap_err(),
        CutoverError::PrivateKeyRetentionRequired
    );
    assert_eq!(state, before);

    let mut missing_strict = history_floor(true);
    missing_strict
        .dependency_kinds
        .remove(&EvidenceKind::StrictItem);
    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &missing_strict,
                &[],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::HistoryTruncated("dependency-kinds")
    );
}

#[test]
fn m8_cutover_restore_and_uncertain_commit_are_forward_only() {
    let (mut state, readiness, path) = prepared_state();
    let pre_commit = state.clone();
    state
        .commit_activation(
            &readiness,
            &path,
            &history_floor(true),
            &[],
            1_600,
            state.generation(),
        )
        .unwrap();

    assert_eq!(
        resolve_uncertain_commit(None).unwrap_err(),
        CutoverError::MissingAuthoritativeReread
    );
    assert!(matches!(
        resolve_uncertain_commit(Some(&state)).unwrap(),
        UncertainCommitResolution::ActivatedForwardOnly(_)
    ));
    assert!(matches!(
        resolve_uncertain_commit(Some(&pre_commit)).unwrap(),
        UncertainCommitResolution::NotCommittedBeforeCut
    ));

    assert_eq!(
        evaluate_restore(None, &state),
        RestoreDisposition::Quarantined(RestoreQuarantine::MissingAuthoritativeReread)
    );
    assert_eq!(
        evaluate_restore(Some(&state), &pre_commit),
        RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
    );
    let mut missing_activation = state.clone();
    missing_activation.activation = None;
    assert_eq!(
        evaluate_restore(Some(&state), &missing_activation),
        RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
    );
    assert_eq!(
        evaluate_restore(Some(&pre_commit), &state),
        RestoreDisposition::Quarantined(RestoreQuarantine::UnexpectedActivationRollback)
    );
    assert_eq!(
        evaluate_restore(Some(&state), &state),
        RestoreDisposition::ForwardRecovered(Box::new(state.clone()))
    );
}
