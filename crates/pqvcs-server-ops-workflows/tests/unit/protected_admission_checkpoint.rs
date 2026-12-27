use pqvcs_server_ops_workflows::protected_admission_checkpoint::{
    qualify_protected_admission_checkpoint, ProtectedAdmissionCase, ProtectedAdmissionCaseFact,
    ProtectedAdmissionCheckpointError, ProtectedAdmissionCheckpointExecution,
    ProtectedAdmissionCheckpointIncomplete, ProtectedAdmissionCheckpointReport,
    ProtectedAdmissionObservation, PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
    REQUIRED_ARTIFACT_DIGEST_REFUSAL, REQUIRED_AUTH_STATUS, REQUIRED_BODY_CLOSURE_REFUSAL,
    REQUIRED_CONCEALED_STATUS, REQUIRED_HELD_STATUS, REQUIRED_INACTIVE_POLICY_REFUSAL,
    REQUIRED_MISSING_STOP_REFUSAL, REQUIRED_MISSING_SUFFIX_REFUSAL,
    REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL, REQUIRED_RESTRICTED_VIEWER_REFUSAL,
    REQUIRED_ROLLBACK_REFUSAL, REQUIRED_TRANSIENT_EXIT, REQUIRED_TRANSPORT_DOWNGRADE_STATUS,
    REQUIRED_VERIFY_FAILURE_EXIT,
};

fn fact(
    case: ProtectedAdmissionCase,
    observation: ProtectedAdmissionObservation,
) -> ProtectedAdmissionCaseFact {
    ProtectedAdmissionCaseFact { case, observation }
}

fn valid_facts() -> Vec<ProtectedAdmissionCaseFact> {
    vec![
        fact(
            ProtectedAdmissionCase::AuthenticatedTransportRoutes,
            ProtectedAdmissionObservation::AuthenticatedTransportRoutes {
                valid_negotiation: true,
                downgrade_status: REQUIRED_TRANSPORT_DOWNGRADE_STATUS,
                downgrade_before_routing: true,
                fresh_request_authenticated: true,
                replay_after_restart_status: REQUIRED_AUTH_STATUS,
                replay_before_lookup: true,
                authorized_hit: true,
                forbidden_absent_indistinguishable: true,
                concealed_status: REQUIRED_CONCEALED_STATUS,
                forbidden_probe_free: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::WitnessIntakeReconciliation,
            ProtectedAdmissionObservation::WitnessIntakeReconciliation {
                cold_write_refused: true,
                historical_verified: true,
                independent_clocks: true,
                quorum_intersection_size: 2,
                reconciled_write_allowed: true,
                unknown_write_mutation_free: true,
                replay_inert: true,
                restart_state_exact: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::PauseFloorRecovery,
            ProtectedAdmissionObservation::PauseFloorRecovery {
                paused_publication_allowed: true,
                paused_finality_allowed: true,
                ordinary_paused_refused: true,
                coverage_guard_mutation_free: true,
                capacity_checked: true,
                floor_reconciled: true,
                positive_reopen_open: true,
                notice_exactly_once: true,
                owner_release_required: true,
                notice_replacement_closed: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::PrivacyClosure,
            ProtectedAdmissionObservation::PrivacyClosure {
                exact_candidate_bound: true,
                rename_endpoints_compared: true,
                closure_exact: true,
                body_refusal_code: REQUIRED_BODY_CLOSURE_REFUSAL.to_owned(),
                refusal_no_promotion: true,
                regional_requires_redaction: true,
                regional_requires_restore: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::StopCoverage,
            ProtectedAdmissionObservation::StopCoverage {
                quorum_write_enabling: true,
                exact_cut_bound: true,
                expected_ticket_count: 1,
                supplied_ticket_count: 1,
                tickets_verified: true,
                drop_one_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                drop_one_before_install: true,
                census_order_enforced: true,
                restart_pin_compared: true,
                wrong_domain_scope_mismatch: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::PublicStatusErrorMapping,
            ProtectedAdmissionObservation::PublicStatusErrorMapping {
                uniform_read_dtos: true,
                a_retry_exact: true,
                b_pre_final_concealed: true,
                final_after_witness: true,
                held_status: REQUIRED_HELD_STATUS,
                held_no_receipt: true,
                media_type_exact: true,
                auth_status: REQUIRED_AUTH_STATUS,
                auth_challenge_exact: true,
                concealed_status: REQUIRED_CONCEALED_STATUS,
                verify_failure_exit: REQUIRED_VERIFY_FAILURE_EXIT,
                transient_exit: REQUIRED_TRANSIENT_EXIT,
            },
        ),
        fact(
            ProtectedAdmissionCase::WarmArtifactEvidence,
            ProtectedAdmissionObservation::WarmArtifactEvidence {
                positive_extension_verified: true,
                independent_suffix_compared: true,
                swapped_digest_refusal_code: REQUIRED_ARTIFACT_DIGEST_REFUSAL.to_owned(),
                missing_suffix_refusal_code: REQUIRED_MISSING_SUFFIX_REFUSAL.to_owned(),
                rollback_refusal_code: REQUIRED_ROLLBACK_REFUSAL.to_owned(),
                refusals_mutation_free: true,
            },
        ),
        fact(
            ProtectedAdmissionCase::ProtectedCompositionFinality,
            ProtectedAdmissionObservation::ProtectedCompositionFinality {
                honest_success: true,
                success_after_install: true,
                preinstall_guards_ordered: true,
                missing_stop_before_install: true,
                missing_stop_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                restricted_viewer_before_install: true,
                restricted_viewer_refusal_code: REQUIRED_RESTRICTED_VIEWER_REFUSAL.to_owned(),
                inactive_policy_before_install: true,
                inactive_policy_refusal_code: REQUIRED_INACTIVE_POLICY_REFUSAL.to_owned(),
                prefinal_disclosure_refused: true,
                prefinal_disclosure_refusal_code: REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL.to_owned(),
                retry_no_second_success: true,
            },
        ),
    ]
}

fn evidence(facts: &[ProtectedAdmissionCaseFact]) -> ProtectedAdmissionCheckpointExecution<'_> {
    ProtectedAdmissionCheckpointExecution {
        schema_version: PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        facts,
    }
}

fn incomplete_details(
    result: Result<ProtectedAdmissionCheckpointReport, ProtectedAdmissionCheckpointError>,
) -> ProtectedAdmissionCheckpointIncomplete {
    match result {
        Err(ProtectedAdmissionCheckpointError::Incomplete(incomplete)) => *incomplete,
        Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
    }
}

#[test]
fn positive_complete_checkpoint_evidence_passes() {
    let facts = valid_facts();
    let report = qualify_protected_admission_checkpoint(&evidence(&facts)).expect("valid evidence");
    assert_eq!(report.cases, 8);
    assert_eq!(report.observed_stops, 1);
    assert_eq!(report.quorum_intersection_size, 2);
}

#[test]
fn wrong_schema_missing_duplicate_and_mismatched_cases_fail_closed() {
    let facts = valid_facts();
    let wrong = ProtectedAdmissionCheckpointExecution {
        schema_version: "wrong",
        facts: &facts,
    };
    assert!(
        incomplete_details(qualify_protected_admission_checkpoint(&wrong)).wrong_schema_version
    );

    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
        &facts[1..],
    )));
    assert_eq!(
        incomplete.missing_cases,
        vec!["authenticated-transport-routes"]
    );

    let mut duplicated = facts.clone();
    duplicated.push(facts[0].clone());
    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
        &duplicated,
    )));
    assert_eq!(
        incomplete.duplicate_cases,
        vec!["authenticated-transport-routes"]
    );

    let mut mismatched = facts.clone();
    mismatched[0].observation = mismatched[1].observation.clone();
    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
        &mismatched,
    )));
    assert_eq!(
        incomplete.mismatched_observations,
        vec!["witness-intake-reconciliation"]
    );
}

#[test]
fn intended_mutants_fail_exactly() {
    let mut facts = valid_facts();
    let ProtectedAdmissionObservation::StopCoverage {
        supplied_ticket_count,
        ..
    } = &mut facts[4].observation
    else {
        panic!("fixture shape");
    };
    *supplied_ticket_count = 0;
    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"stop-coverage:suppliedTicketCount".to_owned()));

    let mut facts = valid_facts();
    let ProtectedAdmissionObservation::ProtectedCompositionFinality {
        prefinal_disclosure_refused,
        ..
    } = &mut facts[7].observation
    else {
        panic!("fixture shape");
    };
    *prefinal_disclosure_refused = false;
    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"protected-composition-finality:prefinalDisclosureRefused".to_owned()));

    let mut facts = valid_facts();
    let ProtectedAdmissionObservation::WarmArtifactEvidence {
        rollback_refusal_code,
        ..
    } = &mut facts[6].observation
    else {
        panic!("fixture shape");
    };
    *rollback_refusal_code = "ERR_OTHER".to_owned();
    let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"warm-artifact-evidence:rollbackRefusalCode".to_owned()));
}
