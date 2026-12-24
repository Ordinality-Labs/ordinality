use super::*;

#[test]
fn m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers() {
    let (mut state, readiness, path) = prepared_state();
    assert_eq!(state.phase(), CutoverPhase::Draining);
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::TargetDrainFence
    );

    let expected_generation = state.generation();
    let record = state
        .commit_activation(
            &readiness,
            &path,
            &history_floor(true),
            &[PendingIntent::resolved([44; 48])],
            1_600,
            expected_generation,
        )
        .unwrap();
    assert_eq!(record.activation_generation, expected_generation + 1);
    assert_eq!(record.minimum_writer_version, PROTECTED_WRITER_VERSION);
    assert_eq!(record.policy, path.current_policy());
    assert_eq!(record.roster_epoch, path.current_roster_epoch());
    assert_eq!(record.roster_digest, path.current_roster_digest());
    assert_eq!(record.transition_id, path.current_transition_id());
    assert_eq!(record.cut, path.current_cut().cloned());
    assert_eq!(state.phase(), CutoverPhase::Activated);
    assert_eq!(state.writer_floor(), PROTECTED_WRITER_VERSION);
    assert_eq!(state.activation(), Some(&record));

    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: record.activation_generation - 1,
                },
                None
            )
            .unwrap_err(),
        CutoverError::StaleWriterGeneration {
            floor_generation: record.activation_generation,
            offered_generation: record.activation_generation - 1,
        }
    );
    let mut writer_caps = all_capabilities();
    writer_caps.remove(&CompatibilityCapability::ChangeProofV2);
    let partial_writer = PeerCapabilityReport::new(
        [2; 16],
        writer_caps,
        capability_digests_without(CompatibilityCapability::ChangeProofV2),
        strict_profile(),
        20,
        false,
    )
    .unwrap();
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                Some(&partial_writer)
            )
            .unwrap_err(),
        CutoverError::MissingCapability(CompatibilityCapability::ChangeProofV2)
    );
    let full_writer = report(2, PeerRole::Writer, strict_profile());
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                Some(&full_writer)
            )
            .unwrap(),
        WriteAdmission::ProtectedActivated
    );
    assert_eq!(
        state
            .admit_read(ReadClass::HistoricalV1, None, 1_700)
            .unwrap(),
        ReadAdmission::HistoricalV1
    );
    assert_eq!(
        state
            .admit_write(&WriteRequest::ExactCompletedRetry, None)
            .unwrap(),
        WriteAdmission::ExactRetryReadOnly
    );
    assert!(matches!(
        state.rollback_decision(),
        RollbackDecision::ForwardOnlyRequired {
            activation_generation
        } if activation_generation == record.activation_generation
    ));

    let restarted = state.clone();
    assert_eq!(
        restarted
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
}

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
    assert_eq!(
        evaluate_restore(Some(&pre_commit), &state),
        RestoreDisposition::Quarantined(RestoreQuarantine::UnexpectedActivationRollback)
    );
    assert_eq!(
        evaluate_restore(Some(&state), &state),
        RestoreDisposition::ForwardRecovered(Box::new(state.clone()))
    );
}
