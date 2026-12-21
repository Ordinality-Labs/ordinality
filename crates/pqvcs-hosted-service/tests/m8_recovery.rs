//! M8-2.7 recovery-coordinator integration evidence.
//!
//! These tests are synthetic/local-only composition contracts. They do not use
//! external tenant data and are not live W3 qualification evidence.

use pqvcs_hosted_service::recovery::{
    CanaryRolloutController, RecoveryCoordinator, RecoveryObjectives, RestoreJob, RestorePorts,
    RoutingPin, ServiceRecoveryError,
};
use pqvcs_hosted_store::recovery::{
    replicate_journal_before_ack, replicate_snapshot_before_ack, PendingWorkReconciler,
    ReconciliationEvidence, RecoveryError, SafetyFloor, SafetyFloors, SealedJournalEntry,
    SealedSnapshot,
};
use pqvcs_server_core::hosted_incident::{
    ChecklistItemStatus, DeploymentCutoverState, EvidenceState, HostedIncidentError, IncidentRole,
    PromotionDecision, PromotionHaltReason, PromotionStage, RecoveryApproval, RecoveryStrategy,
    RecoveryStrategyDecision,
};

#[path = "support/recovery_harness.rs"]
mod recovery_harness;

use recovery_harness::{
    sign_floors, AllowAccess, MemoryCustodian, MemoryRecoveryStore, TestFloorAuth, TestKeys,
    TestManifestAuth,
};

fn sha384(bytes: &[u8]) -> [u8; 48] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes)
        .as_ref()
        .try_into()
        .expect("sha384 length")
}
fn d48(byte: u8) -> [u8; 48] {
    [byte; 48]
}
fn scope(seed: u8) -> [u8; 48] {
    [seed; 48]
}
fn floor(revision: u64, seed: u8) -> SafetyFloor {
    SafetyFloor {
        revision,
        digest: sha384(&[seed, revision as u8]),
    }
}
fn floors(revision: u64) -> SafetyFloors {
    SafetyFloors {
        policy: floor(revision, 1),
        roster: floor(revision, 2),
        publication: floor(revision, 3),
        writer_fence: floor(revision, 4),
        deletion: floor(revision, 5),
        revocation: floor(revision, 6),
        cancellation: floor(revision, 7),
    }
}

struct MemoryReconciler {
    evidence: ReconciliationEvidence,
    snapshot_seen: Vec<u8>,
    journal_seen: Vec<Vec<u8>>,
}
impl Default for MemoryReconciler {
    fn default() -> Self {
        Self {
            evidence: ReconciliationEvidence {
                acknowledged_subjects: 0,
                pending_intents: 0,
                reconciled_pending: 0,
                state_digest: [0; 48],
            },
            snapshot_seen: Vec::new(),
            journal_seen: Vec::new(),
        }
    }
}
impl PendingWorkReconciler for MemoryReconciler {
    fn reconcile_pending_work(
        &mut self,
        _scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<ReconciliationEvidence, RecoveryError> {
        self.snapshot_seen = snapshot_state.to_vec();
        self.journal_seen = journal_records.to_vec();
        Ok(self.evidence)
    }
}

struct Fixture {
    scope: [u8; 48],
    keys: TestKeys,
    manifest_auth: TestManifestAuth,
    floor_auth: TestFloorAuth,
    store: MemoryRecoveryStore,
    custodian: MemoryCustodian,
    snapshot_id: [u8; 48],
}
fn fixture() -> Fixture {
    let scope = scope(1);
    let keys = TestKeys::new();
    let manifest_auth = TestManifestAuth;
    let mut store = MemoryRecoveryStore::new(scope);
    let custodian = MemoryCustodian::default();
    let mut previous = pqvcs_hosted_store::recovery::recovery_genesis(&scope);
    let mut snapshot = None;
    let mut snapshot_id = None;
    for sequence in 1..=2 {
        let entry = SealedJournalEntry::seal(
            scope,
            sequence,
            previous,
            1,
            floors(sequence),
            format!("committed-{sequence}").as_bytes(),
            &keys,
        )
        .expect("seal journal");
        replicate_journal_before_ack(&mut store, &custodian, &entry).expect("replicate journal");
        previous = entry.entry_hash;
        if sequence == 1 {
            let sealed = SealedSnapshot::seal(
                scope,
                sequence,
                previous,
                1,
                floors(sequence),
                b"snapshot-state",
                &keys,
                &manifest_auth,
            )
            .expect("seal snapshot");
            let id = replicate_snapshot_before_ack(&mut store, &custodian, &sealed)
                .expect("replicate snapshot");
            snapshot = Some(sealed);
            snapshot_id = Some(id);
        }
    }
    assert!(snapshot.is_some());
    *custodian.floors.borrow_mut() = Some(sign_floors(scope, floors(2)));
    Fixture {
        scope,
        keys,
        manifest_auth,
        floor_auth: TestFloorAuth,
        store,
        custodian,
        snapshot_id: snapshot_id.expect("snapshot"),
    }
}

fn incident() -> [u8; 48] {
    d48(0x30)
}
fn plan() -> [u8; 48] {
    d48(0x31)
}
fn coordinator(scope: [u8; 48]) -> RecoveryCoordinator {
    RecoveryCoordinator::new(scope, incident(), plan()).expect("coordinator")
}
fn objectives() -> RecoveryObjectives {
    RecoveryObjectives {
        expected_acknowledged_subjects: 2,
        expected_pending_intents: 1,
        declared_loss_ms: 1_000,
        readiness_verified_ms: 901_000,
        pre_recovery_writer_fence: 100,
        latest_acknowledged_sequence: 2,
        readiness_evidence_digest: d48(0x71),
        client_traffic_disabled: true,
    }
}
fn evidence() -> ReconciliationEvidence {
    ReconciliationEvidence {
        acknowledged_subjects: 2,
        pending_intents: 1,
        reconciled_pending: 1,
        state_digest: d48(0x70),
    }
}
fn restore(
    fx: &mut Fixture,
    coordinator: &mut RecoveryCoordinator,
) -> (
    Result<pqvcs_hosted_service::recovery::CoordinatedRestore, ServiceRecoveryError>,
    MemoryReconciler,
) {
    restore_with_evidence(fx, coordinator, evidence(), objectives())
}

fn restore_with_evidence(
    fx: &mut Fixture,
    coordinator: &mut RecoveryCoordinator,
    evidence: ReconciliationEvidence,
    objectives: RecoveryObjectives,
) -> (
    Result<pqvcs_hosted_service::recovery::CoordinatedRestore, ServiceRecoveryError>,
    MemoryReconciler,
) {
    let mut reconciler = MemoryReconciler {
        evidence,
        ..MemoryReconciler::default()
    };
    let result = coordinator.recover_in_quarantine(
        RestoreJob {
            scope: fx.scope,
            restore_id: b"restore-1",
            snapshot_id: fx.snapshot_id,
        },
        objectives,
        RestorePorts {
            store: &mut fx.store,
            keys: &fx.keys,
            manifest_auth: &fx.manifest_auth,
            custodian: &fx.custodian,
            floor_auth: &fx.floor_auth,
            access: &AllowAccess,
            reconciler: &mut reconciler,
        },
    );
    (result, reconciler)
}

fn dual_approvals(scope: [u8; 48]) -> Vec<RecoveryApproval> {
    vec![
        recovery_harness::approval(
            IncidentRole::RecoveryOwner,
            0x81,
            incident(),
            scope,
            plan(),
            0x81,
        ),
        recovery_harness::approval(
            IncidentRole::SecurityCustodyOwner,
            0x82,
            incident(),
            scope,
            plan(),
            0x82,
        ),
    ]
}

#[test]
fn m8_recovery_quarantined_restore_compares_floors_reconciles_one_pending_and_stays_quarantined() {
    let mut fx = fixture();
    let mut coordinator = coordinator(fx.scope);
    let (result, reconciler) = restore(&mut fx, &mut coordinator);
    let coordinated = result.expect("coordinated restore");
    assert_eq!(coordinated.receipt.sequence, 2);
    assert_eq!(coordinated.receipt.acknowledged_subjects, 2);
    assert_eq!(coordinated.receipt.pending_intents, 1);
    assert_eq!(coordinated.receipt.reconciled_pending, 1);
    assert_eq!(reconciler.snapshot_seen, b"snapshot-state");
    assert_eq!(
        reconciler.journal_seen,
        vec![b"committed-2".to_vec()],
        "only the post-snapshot journal suffix is replayed"
    );
    assert!(coordinated.independent_floors_compared);
    assert!(coordinated.zero_missing_acknowledged_effects);
    assert!(coordinated.traffic_quarantined);
    assert!(coordinated.elapsed_ms <= 3_600_000);
    assert!(coordinator.traffic_quarantined());

    let (repeat_result, repeat_reconciler) = restore(&mut fx, &mut coordinator);
    assert_eq!(
        repeat_result.expect("exact restore retry is inert"),
        coordinated
    );
    assert!(
        repeat_reconciler.snapshot_seen.is_empty(),
        "an exact completed restore retry does not replay or reissue work"
    );
    assert_eq!(
        coordinator.admit_write(
            RoutingPin {
                generation: coordinated.receipt.fence,
                writer_floor: coordinated.receipt.fence,
                authorized_pin_digest: d48(0x99),
            },
            2_000,
        ),
        Err(ServiceRecoveryError::TrafficQuarantined)
    );
}

#[test]
fn m8_recovery_acknowledged_or_pending_work_mismatch_never_marks_service_recovery_ready() {
    let mut short_ack = fixture();
    let mut short_ack_coordinator = coordinator(short_ack.scope);
    let mut wrong_ack = evidence();
    wrong_ack.acknowledged_subjects = 1;
    let (short_result, _) = restore_with_evidence(
        &mut short_ack,
        &mut short_ack_coordinator,
        wrong_ack,
        objectives(),
    );
    assert!(matches!(
        short_result,
        Err(ServiceRecoveryError::Recovery(
            RecoveryError::RestoreCheckFailed("acknowledged-subject-comparison")
        ))
    ));
    assert!(short_ack_coordinator.traffic_quarantined());
    assert!(short_ack_coordinator.restore().is_none());

    let mut unreconciled = fixture();
    let mut unreconciled_coordinator = coordinator(unreconciled.scope);
    let mut pending = evidence();
    pending.reconciled_pending = 0;
    let (pending_result, _) = restore_with_evidence(
        &mut unreconciled,
        &mut unreconciled_coordinator,
        pending,
        objectives(),
    );
    assert!(matches!(
        pending_result,
        Err(ServiceRecoveryError::Recovery(
            RecoveryError::RestoreCheckFailed("pending-intent-reconciliation")
        ))
    ));
    assert!(unreconciled_coordinator.traffic_quarantined());
    assert!(unreconciled_coordinator.restore().is_none());
}

#[test]
fn m8_recovery_corrupt_gapped_stale_or_inaccessible_backup_never_leaves_quarantine() {
    let mut outcomes = Vec::new();

    let mut corrupt = fixture();
    corrupt
        .store
        .snapshots
        .get_mut(&corrupt.snapshot_id)
        .expect("snapshot")
        .ciphertext[0] ^= 1;
    let mut corrupt_coordinator = coordinator(corrupt.scope);
    let (corrupt_result, _) = restore(&mut corrupt, &mut corrupt_coordinator);
    outcomes.push((corrupt_result, corrupt_coordinator.traffic_quarantined()));

    let mut gapped = fixture();
    gapped.store.entries.remove(&2);
    gapped.custodian.entries.borrow_mut().remove(&2);
    let mut gapped_coordinator = coordinator(gapped.scope);
    let (gapped_result, _) = restore(&mut gapped, &mut gapped_coordinator);
    outcomes.push((gapped_result, gapped_coordinator.traffic_quarantined()));

    let mut stale = fixture();
    *stale.custodian.floors.borrow_mut() = Some(sign_floors(stale.scope, floors(3)));
    let mut stale_coordinator = coordinator(stale.scope);
    let (stale_result, _) = restore(&mut stale, &mut stale_coordinator);
    outcomes.push((stale_result, stale_coordinator.traffic_quarantined()));

    let mut inaccessible = fixture();
    inaccessible
        .custodian
        .snapshots
        .borrow_mut()
        .remove(&inaccessible.snapshot_id);
    let mut inaccessible_coordinator = coordinator(inaccessible.scope);
    let (inaccessible_result, _) = restore(&mut inaccessible, &mut inaccessible_coordinator);
    outcomes.push((
        inaccessible_result,
        inaccessible_coordinator.traffic_quarantined(),
    ));

    assert_eq!(outcomes.len(), 4);
    for (result, quarantined) in outcomes {
        assert!(result.is_err());
        assert!(quarantined, "failed recovery never enables routing");
    }
}

#[test]
fn m8_recovery_missing_evidence_halts_and_two_distinct_bound_approvals_are_required() {
    let mut fx = fixture();
    let mut coordinator = coordinator(fx.scope);
    let (result, _) = restore(&mut fx, &mut coordinator);
    assert!(result.is_ok());

    let mut missing_items = recovery_harness::checklist(0x40);
    missing_items[7].status = ChecklistItemStatus::Missing;
    assert!(coordinator
        .evaluate_routing_switch(&missing_items, &dual_approvals(fx.scope), true, true, 2_000)
        .is_err());
    assert!(coordinator.traffic_quarantined());

    let one = vec![recovery_harness::approval(
        IncidentRole::RecoveryOwner,
        0x81,
        incident(),
        fx.scope,
        plan(),
        0x81,
    )];
    let one_error = coordinator
        .evaluate_routing_switch(&recovery_harness::checklist(0x40), &one, true, true, 2_000)
        .expect_err("one approval must fail");
    assert!(matches!(
        one_error,
        ServiceRecoveryError::Incident(HostedIncidentError::ApprovalMismatch(_))
    ));

    let duplicate_role = vec![
        recovery_harness::approval(
            IncidentRole::RecoveryOwner,
            0x81,
            incident(),
            fx.scope,
            plan(),
            0x81,
        ),
        recovery_harness::approval(
            IncidentRole::RecoveryOwner,
            0x83,
            incident(),
            fx.scope,
            plan(),
            0x83,
        ),
    ];
    assert!(coordinator
        .evaluate_routing_switch(
            &recovery_harness::checklist(0x40),
            &duplicate_role,
            true,
            true,
            2_000
        )
        .is_err());
    assert!(coordinator.traffic_quarantined());
}

#[test]
fn m8_recovery_dual_approved_manual_switch_activates_once_and_refuses_stale_routing() {
    let mut fx = fixture();
    let mut coordinator = coordinator(fx.scope);
    let (result, _) = restore(&mut fx, &mut coordinator);
    let restore = result.expect("restore");
    let permit = coordinator
        .evaluate_routing_switch(
            &recovery_harness::checklist(0x40),
            &dual_approvals(fx.scope),
            true,
            true,
            2_000,
        )
        .expect("dual-approved permit");
    assert!(!permit.automatic_switch);
    assert!(coordinator.traffic_quarantined());

    let routing = coordinator
        .activate_recovered_routing(&permit, d48(0x99), 2_100)
        .expect("manual activation");
    assert_eq!(routing.generation, restore.receipt.fence);
    assert!(!coordinator.traffic_quarantined());
    assert!(coordinator.admit_write(routing, 2_200).is_ok());

    let mut stale_generation = routing;
    stale_generation.generation -= 1;
    let mut stale_floor = routing;
    stale_floor.writer_floor -= 1;
    let mut stale_pin = routing;
    stale_pin.authorized_pin_digest = d48(0x98);
    for stale in [stale_generation, stale_floor, stale_pin] {
        assert!(matches!(
            coordinator.admit_write(stale, 2_300),
            Err(ServiceRecoveryError::StaleRouting(_))
        ));
    }
    assert!(matches!(
        coordinator.activate_recovered_routing(&permit, d48(0x99), 2_400),
        Err(ServiceRecoveryError::ActivationConflict(_))
    ));
}
#[test]
fn m8_recovery_canary_missing_control_evidence_halts_and_never_promotes_automatically() {
    let controller = CanaryRolloutController::new();
    let mut facts = recovery_harness::rollout_facts(0x51);
    facts.control_comparison = EvidenceState::Missing;
    let halted = controller
        .evaluate_stage(PromotionStage::Activation, &facts)
        .expect("stage evaluation");
    assert_eq!(
        halted.decision,
        PromotionDecision::Halt(PromotionHaltReason::MissingEvidence("control-comparison"))
    );
    assert!(!halted.automatic_promotion);

    let mut controller = CanaryRolloutController::new();
    let decision = controller
        .evaluate_stage(
            PromotionStage::Activation,
            &recovery_harness::rollout_facts(0x51),
        )
        .expect("complete evidence");
    assert_eq!(decision.decision, PromotionDecision::ManualApprovalRequired);
    assert!(!decision.automatic_promotion);
    assert!(controller
        .activate(
            &recovery_harness::rollout_facts(0x51),
            [0; 48],
            RoutingPin {
                generation: 2,
                writer_floor: 20,
                authorized_pin_digest: d48(0x91),
            },
            3_000,
        )
        .is_err());
    assert_eq!(
        controller.cutover_state(),
        DeploymentCutoverState::BeforeSuccessorCommit
    );
}

#[test]
fn m8_recovery_abort_is_compatible_before_activation_and_forward_only_after() {
    let facts = recovery_harness::forward_facts(0x61);
    let mut controller = CanaryRolloutController::new();
    assert_eq!(
        controller
            .abort(RecoveryStrategy::CompatibleBinaryRollback, &facts)
            .expect("pre-activation abort"),
        RecoveryStrategyDecision::CompatibleRollbackPermitted
    );

    let routing = RoutingPin {
        generation: 2,
        writer_floor: 20,
        authorized_pin_digest: d48(0x91),
    };
    let receipt = controller
        .activate(
            &recovery_harness::rollout_facts(0x51),
            d48(0x92),
            routing,
            3_000,
        )
        .expect("manual activation");
    assert!(!receipt.automatic_promotion);
    assert_eq!(
        controller.cutover_state(),
        DeploymentCutoverState::AfterSuccessorCommit
    );
    assert!(matches!(
        controller.abort(RecoveryStrategy::CompatibleBinaryRollback, &facts),
        Err(ServiceRecoveryError::Incident(
            HostedIncidentError::RollbackAfterSuccessorCommit
        ))
    ));
    assert_eq!(
        controller
            .abort(RecoveryStrategy::ForwardRecovery, &facts)
            .expect("post-activation forward recovery"),
        RecoveryStrategyDecision::ForwardRecoveryPermitted
    );
    assert!(controller.admit_write(routing, 3_100).is_ok());
    let mut stale = routing;
    stale.writer_floor = 19;
    assert!(matches!(
        controller.admit_write(stale, 3_200),
        Err(ServiceRecoveryError::StaleRouting("writer-floor"))
    ));
}
