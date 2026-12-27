use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_foundation::time::TimeIntervalMs;
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageObjectMetadata};
use pqvcs_server_proofs_witness::witness_intake_reconciliation::{
    checked_age_interval, classify_age, classify_point_age, CheckClock, DurableState, HeadEvidence,
    IntakeObligation, MonitorCheckQuorum, ObligationClock, ObligationCoverage, ObligationKey,
    ObligationRecord, PairClock, ProtectedWriteRefusal, ReconciliationClockStatus,
    ReconciliationError, ReconciliationPaths, WitnessIntakeReconciliation,
    WitnessIntakeReconciliationPin, WitnessedPairHead,
};

struct NoStorage;

impl StorageFs for NoStorage {
    fn read_at(
        &mut self,
        _path: &StoragePath,
        _offset: u64,
        _buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn create_exclusive(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        Err(StorageFailure::AlreadyExists)
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::Corrupted)
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn interval(lo: u64, hi: u64) -> TimeIntervalMs {
    TimeIntervalMs::new(lo, hi).expect("test interval")
}

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn test_pin() -> WitnessIntakeReconciliationPin {
    WitnessIntakeReconciliationPin {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        origin: b"authority.example/private-c2sp".to_vec(),
        roster_hash: [0x44; 48],
        roster_epoch: 7,
        roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    }
}

fn head(serial: u64, fill: u8) -> WitnessedPairHead {
    let anchor_position = serial.saturating_sub(1).saturating_mul(2);
    let dependent_position = anchor_position.saturating_add(1);
    let checkpoint_ms = serial.saturating_mul(1_000);
    WitnessedPairHead {
        head: id(fill),
        heartbeat_serial: serial,
        publication_size: dependent_position.saturating_add(1),
        publication_root: [fill; 32],
        publication_note_digest32: [fill.wrapping_add(9); 32],
        native_size: serial.saturating_mul(10),
        native_root: id(fill.wrapping_add(1)),
        anchor_position,
        anchor_payload: id(fill.wrapping_add(2)),
        dependent_position,
        dependent_payload: id(fill.wrapping_add(3)),
        checkpoint_ms,
        covered_through_ms: checkpoint_ms.saturating_sub(10),
    }
}

fn operators(count: usize) -> BTreeSet<[u8; 16]> {
    test_pin()
        .roster_operators
        .into_iter()
        .take(count)
        .collect()
}

fn pair_clock(head: &WitnessedPairHead) -> PairClock {
    PairClock {
        head: head.head.clone(),
        complete_tree_size: head.publication_size,
        complete_tree_root: head.publication_root,
        covered_through_ms: head.covered_through_ms,
        checkpoint_ms: head.checkpoint_ms,
        heartbeat_serial: head.heartbeat_serial,
        next_idle_tick_ms: 60_000,
    }
}

fn check_for(head: &WitnessedPairHead) -> MonitorCheckQuorum {
    MonitorCheckQuorum {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        origin: b"authority.example/private-c2sp".to_vec(),
        roster_hash: [0x44; 48],
        roster_epoch: 7,
        note_digest32: head.publication_note_digest32,
        j_head: id(0x70),
        cut_size: head.native_size,
        cut_root: head.native_root.clone(),
        policy: id(0x71),
        interval: interval(980, 990),
        operators: operators(3),
    }
}

fn evidence(head: &WitnessedPairHead) -> HeadEvidence {
    let mut objects = BTreeMap::new();
    for operator in operators(3) {
        objects.insert(id(operator[0].wrapping_add(0x20)), operator);
    }
    HeadEvidence {
        head: head.clone(),
        operators: operators(3),
        evidence: objects,
    }
}

fn obligation() -> IntakeObligation {
    IntakeObligation {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        lineage: [0xbb; 16],
        serial: 3,
        stop_payload: id(0x51),
        issue_j_head: id(0x52),
        policy: id(0x53),
        first_observation: interval(950, 960),
        coverage_deadline_ms: 2_000,
    }
}

fn coverage(head: &WitnessedPairHead) -> ObligationCoverage {
    ObligationCoverage {
        domain: [0xd0; 16],
        account: [0xa0; 16],
        serial: 3,
        covering_head: head.head.clone(),
        covered_through_ms: head.covered_through_ms,
    }
}

fn empty_state() -> DurableState {
    DurableState {
        pin: test_pin(),
        heads: Vec::new(),
        pair_clock: None,
        obligations: BTreeMap::new(),
        obligation_clock: None,
        check_clock: None,
    }
}

fn populated_state() -> DurableState {
    let head = head(1, 0x31);
    let mut obligations = BTreeMap::new();
    let obligation = obligation();
    obligations.insert(
        ObligationKey::of(&obligation),
        ObligationRecord {
            obligation,
            coverage: Some(coverage(&head)),
        },
    );
    DurableState {
        pin: test_pin(),
        heads: vec![evidence(&head)],
        pair_clock: Some(pair_clock(&head)),
        obligations,
        obligation_clock: Some(ObligationClock {
            covered_through_ms: head.covered_through_ms,
            covering_head: head.head.clone(),
        }),
        check_clock: Some(CheckClock {
            quorum: check_for(&head),
        }),
    }
}

#[test]
fn durable_state_round_trips_empty_and_populated_forms() {
    let empty = empty_state();
    let encoded = empty.encode().expect("encode empty");
    assert_eq!(DurableState::decode(&encoded).expect("decode empty"), empty);

    let populated = populated_state();
    let encoded = populated.encode().expect("encode populated");
    assert_eq!(
        DurableState::decode(&encoded).expect("decode populated"),
        populated
    );
}

#[test]
fn pin_validation_enforces_exact_quorum_intersection_shape() {
    let mut pin = test_pin();
    pin.quorum_q = 2;
    assert_eq!(
        pin.validate(),
        Err(ReconciliationError::InvalidConfig("quorumIntersection"))
    );

    let mut pin = test_pin();
    pin.fault_f = pin.quorum_q;
    assert_eq!(
        pin.validate(),
        Err(ReconciliationError::InvalidConfig("faults"))
    );

    let mut pin = test_pin();
    pin.roster_operators.push([4; 16]);
    assert_eq!(
        pin.validate(),
        Err(ReconciliationError::InvalidConfig("rosterOperators"))
    );
}

#[test]
fn witnessed_head_shape_requires_adjacent_pair_and_bounded_coverage() {
    let pin = test_pin();
    let mut bad = head(1, 0x40);
    bad.dependent_position = bad.anchor_position;
    assert_eq!(
        bad.validate_shape(&pin),
        Err(ReconciliationError::Malformed("pairPositions"))
    );

    let mut bad = head(1, 0x40);
    bad.covered_through_ms = bad.checkpoint_ms.saturating_add(1);
    assert_eq!(
        bad.validate_shape(&pin),
        Err(ReconciliationError::Malformed("coverage"))
    );

    let mut bad = head(1, 0x40);
    bad.native_root.alg = HashAlg::Sha512;
    assert_eq!(
        bad.validate_shape(&pin),
        Err(ReconciliationError::NativeIdMismatch)
    );
}

#[test]
fn clock_age_classification_uses_whole_uncertainty_interval() {
    assert_eq!(
        classify_point_age(interval(1_010, 1_020), 1_000, 100),
        ReconciliationClockStatus::Affirmative
    );
    assert_eq!(
        classify_point_age(interval(1_050, 1_150), 1_000, 100),
        ReconciliationClockStatus::Unknown
    );
    assert_eq!(
        classify_point_age(interval(1_101, 1_150), 1_000, 100),
        ReconciliationClockStatus::Stale
    );
    assert_eq!(
        classify_point_age(interval(900, 999), 1_000, 100),
        ReconciliationClockStatus::Unknown
    );

    let age =
        checked_age_interval(interval(1_010, 1_020), interval(980, 990)).expect("computable age");
    assert_eq!(age, interval(20, 40));
    assert_eq!(
        classify_age(age, 50),
        ReconciliationClockStatus::Affirmative
    );
    assert_eq!(classify_age(age, 30), ReconciliationClockStatus::Unknown);
    assert_eq!(classify_age(age, 10), ReconciliationClockStatus::Stale);
}

#[test]
fn historical_verification_ignores_live_check_absence() {
    let head = head(1, 0x61);
    let client = WitnessIntakeReconciliation {
        storage: NoStorage,
        paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path")).expect("paths"),
        pin: test_pin(),
        state_head: None,
        pending_state: None,
        heads: vec![evidence(&head)],
        pair_clock: None,
        obligations: BTreeMap::new(),
        obligation_clock: None,
        check_clock: None,
    };
    let verification = client.verify_historical(&head.head);
    assert!(verification.verified);
    assert_eq!(verification.operator_count, 3);
    assert_eq!(verification.chain_intersection_size, None);

    let write = client.evaluate_protected_write(interval(1_010, 1_020));
    assert!(!write.write_allowed());
    assert!(write
        .refusals
        .contains(&ProtectedWriteRefusal::PairClockUnknown));
    assert!(write
        .refusals
        .contains(&ProtectedWriteRefusal::CheckClockUnknown));
}

#[test]
fn write_evaluation_requires_exact_witness_pair_and_check_reconciliation() {
    let head = head(1, 0x62);
    let mut check = check_for(&head);
    check.note_digest32 = [0xee; 32];
    let client = WitnessIntakeReconciliation {
        storage: NoStorage,
        paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path")).expect("paths"),
        pin: test_pin(),
        state_head: None,
        pending_state: None,
        heads: vec![evidence(&head)],
        pair_clock: Some(pair_clock(&head)),
        obligations: BTreeMap::new(),
        obligation_clock: None,
        check_clock: Some(CheckClock { quorum: check }),
    };
    let evaluation = client.evaluate_protected_write(interval(1_010, 1_020));
    assert!(!evaluation.write_allowed());
    assert_eq!(
        evaluation.witness_check_intersection_size,
        Some(3),
        "operators still intersect even when exact evidence does not reconcile"
    );
    assert!(evaluation
        .refusals
        .contains(&ProtectedWriteRefusal::WitnessCheckMismatch));
}
