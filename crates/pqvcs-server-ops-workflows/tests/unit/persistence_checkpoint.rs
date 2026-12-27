use pqvcs_server_ops_workflows::persistence_checkpoint::{
    qualify_persistence_checkpoint, PersistenceCase, PersistenceCaseFact,
    PersistenceCheckpointError, PersistenceCheckpointExecution, PersistenceCheckpointIncomplete,
    PersistenceCheckpointReport, PersistenceObservation,
    PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION, REQUIRED_DENY_ROLLBACK_REFUSAL,
    REQUIRED_FENCE_REFUSAL, REQUIRED_HISTORY_HORIZON_REFUSAL, REQUIRED_LAND_BINDING_REFUSAL,
    REQUIRED_MISSING_FLOOR_REFUSAL, REQUIRED_PRECONDITION_REFUSAL,
    REQUIRED_RECEIPT_CHECKPOINT_REFUSAL, REQUIRED_RECOVERY_ORDER_REFUSAL,
    REQUIRED_TERMINAL_RECYCLE_REFUSAL,
};

fn fact(case: PersistenceCase, observation: PersistenceObservation) -> PersistenceCaseFact {
    PersistenceCaseFact { case, observation }
}

fn valid_facts() -> Vec<PersistenceCaseFact> {
    vec![
        fact(
            PersistenceCase::SealedLandInstall,
            PersistenceObservation::SealedLandInstall {
                frame_count: 2,
                seal_count: 1,
                adjacent_seal: true,
                preseal_checkpoint_bound: true,
                group_before_stop: true,
                stop_before_terminal_accounting: true,
                terminal_generation: 21,
                quota_committed: true,
                usage_committed: true,
                exact_retry_revalidated: true,
                retry_republished_fence: false,
                wrong_envelope_refusal_code: REQUIRED_LAND_BINDING_REFUSAL.to_owned(),
                wrong_envelope_mutation_free: true,
            },
        ),
        fact(
            PersistenceCase::NonLandFenceInstall,
            PersistenceObservation::NonLandFenceInstall {
                frame_count: 1,
                seal_count: 0,
                land_seal_absent: true,
                same_fence_used: true,
                group_before_stop: true,
                stop_before_terminal_accounting: true,
                exact_retry_revalidated: true,
                retry_republished_fence: false,
                stale_prestate_refusal_code: REQUIRED_PRECONDITION_REFUSAL.to_owned(),
                stale_prestate_mutation_free: true,
                closed_run_consumed: false,
            },
        ),
        fact(
            PersistenceCase::HwmDenyFloorJoin,
            PersistenceObservation::HwmDenyFloorJoin {
                recovery_initially_closed: true,
                empty_floor_reopen_opened: true,
                stop_won_generation: 1,
                stale_land_refusal_code: REQUIRED_FENCE_REFUSAL.to_owned(),
                stale_hwm_preserved: true,
                missing_floor_reopen_refusal_code: REQUIRED_MISSING_FLOOR_REFUSAL.to_owned(),
                missing_floor_left_closed: true,
            },
        ),
        fact(
            PersistenceCase::ReceiptFloorRecovery,
            PersistenceObservation::ReceiptFloorRecovery {
                protected_restore: true,
                whole_group_replayed: true,
                tail_quarantined: true,
                no_signing: true,
                missing_checkpoint_refusal_code: REQUIRED_RECEIPT_CHECKPOINT_REFUSAL.to_owned(),
                missing_checkpoint_mutation_free: true,
            },
        ),
        fact(
            PersistenceCase::DenyRollbackRefusal,
            PersistenceObservation::DenyRollbackRefusal {
                refusal_code: REQUIRED_DENY_ROLLBACK_REFUSAL.to_owned(),
                fail_stop: true,
                mutation_free: true,
                no_signing: true,
            },
        ),
        fact(
            PersistenceCase::CrashRecoveryMatrix,
            PersistenceObservation::CrashRecoveryMatrix {
                crash_positions: 20,
                before_positions: 10,
                after_positions: 10,
                old_abort_count: 12,
                installed_replay_count: 8,
                partial_frame_promotions: 0,
                mixed_generation_count: 0,
                recovery_failures: 0,
            },
        ),
        fact(
            PersistenceCase::UnpublishedWorkRecovery,
            PersistenceObservation::UnpublishedWorkRecovery {
                reserve_durable_before_signing: true,
                exact_retry_no_mutation: true,
                restart_replayed: true,
                earliest_unpaid_honored: true,
                out_of_order_refusal_code: REQUIRED_RECOVERY_ORDER_REFUSAL.to_owned(),
                terminal_exact_retry: true,
                recycled_terminal_refusal_code: REQUIRED_TERMINAL_RECYCLE_REFUSAL.to_owned(),
                abort_released_unpublished_lane: true,
                abort_charged_consumed_headroom: true,
            },
        ),
        fact(
            PersistenceCase::BoundedHistoryReserve,
            PersistenceObservation::BoundedHistoryReserve {
                latch_preallocated: true,
                ordinary_inhibited_before_cap: true,
                safety_lane_independent: true,
                idle_charged_without_land: true,
                monitor_charged_without_land: true,
                overflow_refusal_code: REQUIRED_HISTORY_HORIZON_REFUSAL.to_owned(),
                overflow_before_signing: true,
                overflow_mutation_free: true,
                settlement_exact_release: true,
            },
        ),
    ]
}

fn evidence(facts: &[PersistenceCaseFact]) -> PersistenceCheckpointExecution<'_> {
    PersistenceCheckpointExecution {
        schema_version: PERSISTENCE_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        facts,
    }
}

fn incomplete_details(
    result: Result<PersistenceCheckpointReport, PersistenceCheckpointError>,
) -> PersistenceCheckpointIncomplete {
    match result {
        Err(PersistenceCheckpointError::Incomplete(incomplete)) => *incomplete,
        Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
    }
}

#[test]
fn positive_complete_persistence_checkpoint_evidence_passes() {
    let facts = valid_facts();
    let report = qualify_persistence_checkpoint(&evidence(&facts)).expect("valid evidence");
    assert_eq!(report.cases, 8);
    assert_eq!(report.terminal_generation, 21);
    assert_eq!(report.crash_positions, 20);
    assert_eq!(report.old_aborts, 12);
    assert_eq!(report.installed_replays, 8);
}

#[test]
fn wrong_schema_missing_duplicate_and_mismatched_cases_fail_closed() {
    let facts = valid_facts();
    let wrong = PersistenceCheckpointExecution {
        schema_version: "wrong",
        facts: &facts,
    };
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&wrong));
    assert!(incomplete.wrong_schema_version);

    let missing = &facts[1..];
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(missing)));
    assert_eq!(incomplete.missing_cases, vec!["sealed-land-install"]);

    let mut duplicated = facts.clone();
    duplicated.push(facts[0].clone());
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&duplicated)));
    assert_eq!(incomplete.duplicate_cases, vec!["sealed-land-install"]);

    let mut mismatched = facts.clone();
    mismatched[0].observation = mismatched[1].observation.clone();
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&mismatched)));
    assert_eq!(
        incomplete.mismatched_observations,
        vec!["non-land-fence-install"]
    );
}

#[test]
fn land_install_mutants_fail_exactly() {
    for mutate in 0..5u8 {
        let mut facts = valid_facts();
        let PersistenceObservation::SealedLandInstall {
            frame_count,
            seal_count,
            adjacent_seal,
            preseal_checkpoint_bound,
            retry_republished_fence,
            ..
        } = &mut facts[0].observation
        else {
            panic!("fixture shape");
        };
        match mutate {
            0 => *frame_count = 1,
            1 => *seal_count = 0,
            2 => *adjacent_seal = false,
            3 => *preseal_checkpoint_bound = false,
            _ => *retry_republished_fence = true,
        }
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .iter()
            .any(|fact| fact.starts_with("sealed-land-install:")));
    }

    let mut facts = valid_facts();
    let PersistenceObservation::SealedLandInstall {
        wrong_envelope_refusal_code,
        ..
    } = &mut facts[0].observation
    else {
        panic!("fixture shape");
    };
    *wrong_envelope_refusal_code = "ERR_OTHER".to_owned();
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"sealed-land-install:wrongEnvelopeRefusalCode".to_owned()));
}

#[test]
fn non_land_and_floor_mutants_fail_exactly() {
    let mut facts = valid_facts();
    let PersistenceObservation::NonLandFenceInstall {
        closed_run_consumed,
        ..
    } = &mut facts[1].observation
    else {
        panic!("fixture shape");
    };
    *closed_run_consumed = true;
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"non-land-fence-install:closedRunConsumed".to_owned()));

    let mut facts = valid_facts();
    let PersistenceObservation::HwmDenyFloorJoin {
        stale_land_refusal_code,
        ..
    } = &mut facts[2].observation
    else {
        panic!("fixture shape");
    };
    *stale_land_refusal_code = "ERR_OTHER".to_owned();
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"hwm-deny-floor-join:staleLandRefusalCode".to_owned()));
}

#[test]
fn recovery_and_crash_matrix_mutants_fail_exactly() {
    let mut facts = valid_facts();
    let PersistenceObservation::ReceiptFloorRecovery {
        whole_group_replayed,
        ..
    } = &mut facts[3].observation
    else {
        panic!("fixture shape");
    };
    *whole_group_replayed = false;
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"receipt-floor-recovery:wholeGroupReplayed".to_owned()));

    let mut facts = valid_facts();
    let PersistenceObservation::DenyRollbackRefusal { fail_stop, .. } = &mut facts[4].observation
    else {
        panic!("fixture shape");
    };
    *fail_stop = false;
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"deny-rollback-refusal:failStop".to_owned()));

    for mutate in 0..4u8 {
        let mut facts = valid_facts();
        let PersistenceObservation::CrashRecoveryMatrix {
            before_positions,
            old_abort_count,
            installed_replay_count,
            partial_frame_promotions,
            ..
        } = &mut facts[5].observation
        else {
            panic!("fixture shape");
        };
        match mutate {
            0 => *before_positions = 0,
            1 => *old_abort_count = 0,
            2 => *installed_replay_count = 0,
            _ => *partial_frame_promotions = 1,
        }
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .iter()
            .any(|fact| fact.starts_with("crash-recovery-matrix:")));
    }
}

#[test]
fn unpublished_and_bounded_history_mutants_fail_exactly() {
    let mut facts = valid_facts();
    let PersistenceObservation::UnpublishedWorkRecovery {
        out_of_order_refusal_code,
        ..
    } = &mut facts[6].observation
    else {
        panic!("fixture shape");
    };
    *out_of_order_refusal_code = "ERR_OTHER".to_owned();
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"unpublished-work-recovery:outOfOrderRefusalCode".to_owned()));

    for mutate in 0..4u8 {
        let mut facts = valid_facts();
        let PersistenceObservation::BoundedHistoryReserve {
            safety_lane_independent,
            idle_charged_without_land,
            overflow_before_signing,
            settlement_exact_release,
            ..
        } = &mut facts[7].observation
        else {
            panic!("fixture shape");
        };
        match mutate {
            0 => *safety_lane_independent = false,
            1 => *idle_charged_without_land = false,
            2 => *overflow_before_signing = false,
            _ => *settlement_exact_release = false,
        }
        let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .iter()
            .any(|fact| fact.starts_with("bounded-history-reserve:")));
    }
}

#[test]
fn crash_matrix_comparison_is_overflow_free() {
    let mut facts = valid_facts();
    let PersistenceObservation::CrashRecoveryMatrix {
        crash_positions,
        before_positions,
        after_positions,
        ..
    } = &mut facts[5].observation
    else {
        panic!("fixture shape");
    };
    *crash_positions = u64::MAX;
    *before_positions = u64::MAX;
    *after_positions = 1;
    let incomplete = incomplete_details(qualify_persistence_checkpoint(&evidence(&facts)));
    assert!(incomplete
        .invalid_facts
        .contains(&"crash-recovery-matrix:positionTotal".to_owned()));
}
