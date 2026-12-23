use pqvcs_server_error::error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_hosted::root_operation_recovery::{
    BeginRootOperation, LeafBurnEvidence, RootBurnEvidenceVerifier, RootOperationError,
    RootOperationOutcome, RootOperationPolicy, RootOperationRecovery,
};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES;
use pqvcs_server_sim::{SimFs, SimStorageOperation};

fn root() -> [u8; 48] {
    [7u8; 48]
}

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

fn package(id: SignRequestId, purpose: SignPurpose, digest48: Digest48, q: u64) -> VerifiedPackage {
    package_with_remaining(id, purpose, digest48, q, Remaining::Count(1))
}

fn package_with_remaining(
    id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    q: u64,
    remaining: Remaining,
) -> VerifiedPackage {
    VerifiedPackage::new(VerifiedPackageParts {
        request_id: id,
        purpose,
        digest48,
        key_type: RootKeyType::HssL1,
        signature: vec![0x42; 128],
        verification_key: vec![0x24; 32],
        one_time_index: Some(q),
        remaining,
    })
    .expect("valid test package")
}

fn ledger(successor_reserve: u32) -> RootOperationRecovery<SimFs> {
    RootOperationRecovery::open_unqualified_for_simulation(
        SimFs::new(),
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy { successor_reserve },
    )
    .expect("open ledger")
}

struct Qualified;
impl RootBurnEvidenceVerifier for Qualified {
    fn verify_leaf_burn(&self, _evidence: &LeafBurnEvidence) -> bool {
        true
    }
}

struct Unqualified;
impl RootBurnEvidenceVerifier for Unqualified {
    fn verify_leaf_burn(&self, _evidence: &LeafBurnEvidence) -> bool {
        false
    }
}

fn finish_head_sync_case(
    ledger: &mut RootOperationRecovery<SimFs>,
    case: u8,
    id: SignRequestId,
) -> Result<(), RootOperationError> {
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(30);
    match case {
        0 => ledger.complete_success(id, package(id, purpose, digest48, 0)),
        1 => ledger.complete_definitive_failure(id, BackendErrorKind::Unavailable),
        2 => ledger.complete_exhausted(id),
        3 => ledger.reconcile_retrieved(package(id, purpose, digest48, 0)),
        4 => ledger.reconcile_burned(
            &Qualified,
            LeafBurnEvidence {
                root: root(),
                request_id: id,
                first_q: 0,
                next_q: 2,
                evidence_digest: [31; 48],
                proof: vec![1],
            },
        ),
        5 => ledger.quarantine_inflight(),
        _ => unreachable!(),
    }
}

#[test]
fn at07_pending_completion_head_sync_recovers_on_live_retry_or_replay() {
    for case in 0..6 {
        for retry_completion in [false, true] {
            let mut ledger = ledger(0);
            let id = SignRequestId::from_u64(30);
            let purpose = SignPurpose::WitnessConfiguration;
            let digest48 = digest(30);
            ledger
                .begin_operation(id, purpose, digest48)
                .expect("begin");
            ledger.storage_mut().inject_failure_after(
                SimStorageOperation::SyncDir,
                if case == 4 { 1 } else { 2 },
                StorageFailure::Cancelled,
            );
            assert_eq!(
                finish_head_sync_case(&mut ledger, case, id),
                Err(RootOperationError::Storage(StorageFailure::Cancelled)),
                "case {case}"
            );
            assert_eq!(ledger.in_flight(), Some(id));
            if retry_completion {
                finish_head_sync_case(&mut ledger, case, id)
                    .expect("identical completion recovers pending head");
            }
            let replay = ledger
                .begin_operation(id, purpose, digest48)
                .expect("replay recovers pending head");
            let BeginRootOperation::Complete(outcome) = &replay else {
                panic!("must never redispatch case {case}");
            };
            match case {
                0 | 3 => assert!(matches!(**outcome, RootOperationOutcome::Success(_))),
                1 => assert_eq!(
                    **outcome,
                    RootOperationOutcome::BackendError(BackendErrorKind::Unavailable)
                ),
                2 => assert_eq!(**outcome, RootOperationOutcome::Exhausted),
                4 => assert!(matches!(
                    **outcome,
                    RootOperationOutcome::Burned {
                        last_burned_q: 1,
                        ..
                    }
                )),
                5 => assert_eq!(**outcome, RootOperationOutcome::Quarantined),
                _ => unreachable!(),
            }
            assert!(ledger.inventory().expect("inventory").conserves_leaves());
            let mut storage = ledger.into_storage();
            storage.crash();
            let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
                storage,
                root(),
                RootKeyType::HssL1,
                RootOperationPolicy {
                    successor_reserve: 0,
                },
            )
            .expect("reopen");
            assert_eq!(reopened.begin_operation(id, purpose, digest48), Ok(replay));
            let fresh = reopened.begin_operation(SignRequestId::from_u64(31), purpose, digest(31));
            match case {
                2 => assert_eq!(fresh, Err(RootOperationError::FinalLeafExhausted)),
                5 => assert_eq!(fresh, Err(RootOperationError::Quarantined)),
                _ => assert!(matches!(fresh, Ok(BeginRootOperation::Dispatch(_)))),
            }
        }
    }
}

#[test]
fn at07_pending_reservation_never_dispatches_until_directory_sync_recovers() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(32);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(32);
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        1,
        StorageFailure::Cancelled,
    );
    assert!(ledger.begin_operation(id, purpose, digest48).is_err());
    ledger
        .storage_mut()
        .inject_failure(SimStorageOperation::SyncDir, StorageFailure::Cancelled);
    assert!(ledger.begin_operation(id, purpose, digest48).is_err());
    ledger
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    assert_eq!(
        ledger.begin_operation(id, purpose, digest(33)),
        Err(RootOperationError::ConflictingRequestId)
    );
    assert_eq!(
        ledger.begin_operation(SignRequestId::from_u64(33), purpose, digest48),
        Err(RootOperationError::InFlightConflict)
    );
    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(id, purpose, digest48)
        .expect("durable reservation dispatches once")
    else {
        panic!("must dispatch");
    };
    assert_eq!(intent.reserved_q, Some(0));
    assert_eq!(
        ledger.begin_operation(id, purpose, digest48),
        Err(RootOperationError::UnreconciledInFlight)
    );
    let mut storage = ledger.into_storage();
    storage.crash();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
    assert_eq!(
        reopened.begin_operation(id, purpose, digest48),
        Err(RootOperationError::UnreconciledInFlight)
    );
}

#[test]
fn at07_exhaustion_result_recovers_if_head_publish_failed_before_restart() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(34);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(34);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(ledger.complete_exhausted(id).is_err());
    let mut storage = ledger.into_storage();
    storage.crash();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
    assert_eq!(
        reopened.recover_inflight(),
        Ok(Some(RootOperationOutcome::Exhausted))
    );
    assert_eq!(
        reopened.begin_operation(SignRequestId::from_u64(35), purpose, digest48),
        Err(RootOperationError::FinalLeafExhausted)
    );
    let inventory = reopened.inventory().expect("inventory");
    assert_eq!(inventory.remaining, 0);
    assert_eq!(inventory.unavailable, HSS_L1_LEAVES);
    assert!(inventory.conserves_leaves());
}

#[test]
fn at07_identical_retry_returns_original_result_without_new_dispatch() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(1);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(1);
    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin")
    else {
        panic!("first request must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(0));
    ledger
        .complete_success(id, package(id, purpose, digest48, 0))
        .expect("complete");

    let retry = ledger
        .begin_operation(id, purpose, digest48)
        .expect("retry");
    assert!(
        matches!(retry, BeginRootOperation::Complete(outcome) if matches!(*outcome, RootOperationOutcome::Success(_)))
    );
    let inventory = ledger.inventory().expect("hss inventory");
    assert_eq!(
        (inventory.issued, inventory.burned, inventory.reserved),
        (1, 0, 0)
    );
    assert_eq!(inventory.remaining, HSS_L1_LEAVES - 1);
    assert!(inventory.conserves_leaves());
}

#[test]
fn at07_restart_exact_retry_reads_durable_result() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(2);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(2);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    ledger
        .complete_success(id, package(id, purpose, digest48, 0))
        .expect("complete");
    let storage = ledger.into_storage();

    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
    let retry = reopened
        .begin_operation(id, purpose, digest48)
        .expect("retry");
    assert!(
        matches!(retry, BeginRootOperation::Complete(outcome) if matches!(*outcome, RootOperationOutcome::Success(_)))
    );
    assert_eq!(reopened.inventory().expect("inventory").issued, 1);
}

#[test]
fn at07_one_inflight_per_root_and_no_blind_retry() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(3);
    ledger
        .begin_operation(id, SignPurpose::WitnessConfiguration, digest(3))
        .expect("begin");
    assert_eq!(
        ledger
            .begin_operation(
                SignRequestId::from_u64(4),
                SignPurpose::WitnessConfiguration,
                digest(4)
            )
            .expect_err("second operation"),
        RootOperationError::InFlightConflict
    );
    assert_eq!(
        ledger
            .begin_operation(id, SignPurpose::WitnessConfiguration, digest(3))
            .expect_err("same in-flight request"),
        RootOperationError::UnreconciledInFlight
    );
}

#[test]
fn at07_ambiguous_dispatch_burns_reserved_and_skipped_leaves() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(5);
    ledger
        .begin_operation(id, SignPurpose::WitnessConfiguration, digest(5))
        .expect("begin");
    let evidence = LeafBurnEvidence {
        root: root(),
        request_id: id,
        first_q: 0,
        next_q: 3,
        evidence_digest: [9u8; 48],
        proof: b"qualified-test-proof".to_vec(),
    };
    ledger.reconcile_burned(&Qualified, evidence).expect("burn");
    let inventory = ledger.inventory().expect("inventory");
    assert_eq!(
        (inventory.issued, inventory.burned, inventory.reserved),
        (0, 3, 0)
    );
    assert_eq!(inventory.remaining, HSS_L1_LEAVES - 3);
    assert!(inventory.conserves_leaves());

    let next = SignRequestId::from_u64(6);
    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(next, SignPurpose::WitnessConfiguration, digest(6))
        .expect("next begin")
    else {
        panic!("next operation must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(3));
}

#[test]
fn at07_unchanged_burn_counter_keeps_leaf_available_for_signer_result() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(15);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(15);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    let evidence = LeafBurnEvidence {
        root: root(),
        request_id: id,
        first_q: 0,
        next_q: 0,
        evidence_digest: [9u8; 48],
        proof: b"qualified-unchanged-counter".to_vec(),
    };
    assert_eq!(
        ledger
            .reconcile_burned(&Qualified, evidence)
            .expect_err("unchanged counter cannot prove consumption"),
        RootOperationError::EvidenceNotMonotone
    );
    assert_eq!(ledger.in_flight(), Some(id));
    ledger
        .complete_success(id, package(id, purpose, digest48, 0))
        .expect("the signer can still consume the reserved leaf");
    assert_eq!(ledger.inventory().expect("inventory").issued, 1);
}

#[test]
fn at07_unqualified_evidence_leaves_operation_unreconciled() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(7);
    ledger
        .begin_operation(id, SignPurpose::WitnessConfiguration, digest(7))
        .expect("begin");
    let evidence = LeafBurnEvidence {
        root: root(),
        request_id: id,
        first_q: 0,
        next_q: 1,
        evidence_digest: [9u8; 48],
        proof: Vec::new(),
    };
    assert_eq!(
        ledger
            .reconcile_burned(&Unqualified, evidence)
            .expect_err("unqualified"),
        RootOperationError::EvidenceUnqualified
    );
    assert_eq!(ledger.in_flight(), Some(id));
}

#[test]
fn at07_crash_after_result_before_head_recovers_exact_result() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(13);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(13);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(
        ledger
            .complete_success(id, package(id, purpose, digest48, 0))
            .is_err(),
        "injected publish failure must stop head promotion"
    );

    let storage = ledger.into_storage();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
    assert_eq!(reopened.in_flight(), Some(id));
    let outcome = reopened
        .recover_inflight()
        .expect("recover")
        .expect("durable result");
    assert!(matches!(outcome, RootOperationOutcome::Success(_)));
    assert_eq!(reopened.in_flight(), None);
    assert_eq!(reopened.inventory().expect("inventory").issued, 1);
}

#[test]
fn at07_unlimited_result_round_trips_on_retry_and_recovery() {
    let mut ledger = ledger(0);
    let purpose = SignPurpose::WitnessConfiguration;
    let first_id = SignRequestId::from_u64(16);
    let first_digest = digest(16);
    ledger
        .begin_operation(first_id, purpose, first_digest)
        .expect("first begin");
    let first_package =
        package_with_remaining(first_id, purpose, first_digest, 0, Remaining::Unlimited);
    ledger
        .complete_success(first_id, first_package.clone())
        .expect("first complete");
    assert_eq!(
        ledger
            .begin_operation(first_id, purpose, first_digest)
            .expect("ordinary retry"),
        BeginRootOperation::Complete(Box::new(RootOperationOutcome::Success(Box::new(
            first_package
        ))))
    );

    let recovery_id = SignRequestId::from_u64(17);
    let recovery_digest = digest(17);
    ledger
        .begin_operation(recovery_id, purpose, recovery_digest)
        .expect("recovery begin");
    let recovery_package = package_with_remaining(
        recovery_id,
        purpose,
        recovery_digest,
        1,
        Remaining::Unlimited,
    );
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(ledger
        .complete_success(recovery_id, recovery_package.clone())
        .is_err());
    assert_eq!(
        ledger.recover_inflight().expect("recover stored result"),
        Some(RootOperationOutcome::Success(Box::new(
            recovery_package.clone()
        )))
    );

    let mut storage = ledger.into_storage();
    storage.crash();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen after recovery");
    assert_eq!(
        reopened
            .begin_operation(recovery_id, purpose, recovery_digest)
            .expect("durable retry"),
        BeginRootOperation::Complete(Box::new(RootOperationOutcome::Success(Box::new(
            recovery_package
        ))))
    );
}

#[test]
fn at07_intent_is_resynced_before_dispatch_and_survives_crash() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(18);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(18);
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        0,
        StorageFailure::Cancelled,
    );
    assert!(ledger.begin_operation(id, purpose, digest48).is_err());

    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(id, purpose, digest48)
        .expect("retry syncs the visible intent before dispatch")
    else {
        panic!("retry must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(0));

    let mut storage = ledger.into_storage();
    storage.crash();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen after dispatch crash");
    reopened
        .complete_success(id, package(id, purpose, digest48, 0))
        .expect("durable intent supports completion after restart");
}

#[test]
fn at07_result_is_synced_during_recovery_before_head_promotion() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(19);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(19);
    let original = package(id, purpose, digest48, 0);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        1,
        StorageFailure::Cancelled,
    );
    assert!(ledger.complete_success(id, original.clone()).is_err());
    assert_eq!(
        ledger.recover_inflight().expect("sync and recover"),
        Some(RootOperationOutcome::Success(Box::new(original.clone())))
    );

    let mut storage = ledger.into_storage();
    storage.crash();
    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen after result recovery");
    assert_eq!(
        reopened
            .begin_operation(id, purpose, digest48)
            .expect("retry after crash"),
        BeginRootOperation::Complete(Box::new(RootOperationOutcome::Success(Box::new(original))))
    );
}

#[test]
fn at07_orphaned_intent_allows_a_fresh_reservation_after_head_advances() {
    let mut ledger = ledger(0);
    let orphan_id = SignRequestId::from_u64(20);
    let purpose = SignPurpose::WitnessConfiguration;
    let orphan_digest = digest(20);
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(ledger
        .begin_operation(orphan_id, purpose, orphan_digest)
        .is_err());
    ledger
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);

    let intervening_id = SignRequestId::from_u64(21);
    let intervening_digest = digest(21);
    ledger
        .begin_operation(intervening_id, purpose, intervening_digest)
        .expect("intervening request acquires first leaf");
    ledger
        .complete_success(
            intervening_id,
            package(intervening_id, purpose, intervening_digest, 0),
        )
        .expect("intervening request completes");

    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(orphan_id, purpose, orphan_digest)
        .expect("same request gets a fresh reservation")
    else {
        panic!("fresh attempt must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(1));
    ledger
        .complete_success(orphan_id, package(orphan_id, purpose, orphan_digest, 1))
        .expect("fresh reservation completes");
}

#[test]
fn at07_crashed_orphaned_intent_allows_a_fresh_reservation() {
    let mut ledger = ledger(0);
    let orphan_id = SignRequestId::from_u64(22);
    let purpose = SignPurpose::WitnessConfiguration;
    let orphan_digest = digest(22);
    ledger.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(ledger
        .begin_operation(orphan_id, purpose, orphan_digest)
        .is_err());
    let mut storage = ledger.into_storage();
    storage.crash();

    let mut reopened = RootOperationRecovery::open_unqualified_for_simulation(
        storage,
        root(),
        RootKeyType::HssL1,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen after intent sync");
    let intervening_id = SignRequestId::from_u64(23);
    let intervening_digest = digest(23);
    reopened
        .begin_operation(intervening_id, purpose, intervening_digest)
        .expect("intervening request acquires first leaf");
    reopened
        .complete_success(
            intervening_id,
            package(intervening_id, purpose, intervening_digest, 0),
        )
        .expect("intervening request completes");

    let BeginRootOperation::Dispatch(intent) = reopened
        .begin_operation(orphan_id, purpose, orphan_digest)
        .expect("crashed orphan gets fresh reservation")
    else {
        panic!("fresh attempt must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(1));
}

#[test]
fn at07_returned_q_mismatch_is_not_promoted() {
    let mut ledger = ledger(0);
    let id = SignRequestId::from_u64(8);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(8);
    ledger
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    assert_eq!(
        ledger
            .complete_success(id, package(id, purpose, digest48, 1))
            .expect_err("wrong q"),
        RootOperationError::ReturnedQMismatch
    );
    assert_eq!(ledger.in_flight(), Some(id));
}

#[test]
fn at07_successor_threshold_and_final_exhaustion_fail_closed() {
    let mut ledger = ledger(1);
    let id = SignRequestId::from_u64(9);
    ledger
        .begin_operation(id, SignPurpose::WitnessConfiguration, digest(9))
        .expect("begin");
    let evidence = LeafBurnEvidence {
        root: root(),
        request_id: id,
        first_q: 0,
        next_q: HSS_L1_LEAVES - 1,
        evidence_digest: [8u8; 48],
        proof: b"qualified-counter-proof".to_vec(),
    };
    ledger
        .reconcile_burned(&Qualified, evidence)
        .expect("burn to reserve floor");

    assert_eq!(
        ledger
            .begin_operation(
                SignRequestId::from_u64(10),
                SignPurpose::WitnessConfiguration,
                digest(10)
            )
            .expect_err("normal use at reserve floor"),
        RootOperationError::SuccessorReserveExhausted
    );

    let transition = SignRequestId::from_u64(11);
    let purpose = SignPurpose::AuthorityEraTransition;
    let digest48 = digest(11);
    let BeginRootOperation::Dispatch(intent) = ledger
        .begin_operation(transition, purpose, digest48)
        .expect("transition begin")
    else {
        panic!("transition must dispatch")
    };
    assert_eq!(intent.reserved_q, Some(HSS_L1_LEAVES - 1));
    ledger
        .complete_success(
            transition,
            package(transition, purpose, digest48, u64::from(HSS_L1_LEAVES - 1)),
        )
        .expect("complete transition");
    assert_eq!(
        ledger
            .begin_operation(SignRequestId::from_u64(12), purpose, digest(12))
            .expect_err("exhausted"),
        RootOperationError::FinalLeafExhausted
    );
    assert!(ledger.inventory().expect("inventory").conserves_leaves());
}
