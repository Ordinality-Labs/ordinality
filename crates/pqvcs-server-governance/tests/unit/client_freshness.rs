use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::verify::FreshnessStatus;

use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageObjectMetadata};
use pqvcs_server_governance::client_freshness::{
    validate_head_shape, ClientFreshnessClock, ClientFreshnessError, ClientFreshnessPaths,
    ClientFreshnessPin, ClockContinuity, ContinuityAttestation, DurableState,
    FreshnessUnknownReason, HeadPin, NowPin, ObservedPublicationHead, PersistedFreshnessEvaluation,
    SHA256_ROOT_BYTES,
};

struct NoopStorage;

impl StorageFs for NoopStorage {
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

fn pin() -> ClientFreshnessPin {
    ClientFreshnessPin {
        domain: [1; 16],
        origin: b"test-origin".to_vec(),
        roster_hash: [2; 48],
        source_operator: [3; 16],
        source_key: [4; 48],
        native_hash: HashAlg::Sha384,
        delta_ms: 100,
        max_now_width_ms: 10,
        max_observation_width_ms: 10,
    }
}

fn head(serial: u64, fill: u8) -> ObservedPublicationHead {
    let anchor_position = serial.saturating_mul(2);
    let dependent_position = anchor_position.saturating_add(1);
    ObservedPublicationHead {
        head: id(fill),
        serial,
        publication_size: dependent_position.saturating_add(1),
        publication_root: [fill; SHA256_ROOT_BYTES],
        native_size: serial,
        native_root: id(fill.wrapping_add(1)),
        anchor_position,
        anchor_payload: id(fill.wrapping_add(2)),
        dependent_position,
        dependent_payload: id(fill.wrapping_add(3)),
    }
}

fn continuity_from(head: &ObservedPublicationHead) -> ContinuityAttestation {
    ContinuityAttestation::VerifiedSuffix {
        prior_serial: head.serial,
        prior_head: head.head.clone(),
    }
}

#[test]
fn durable_state_round_trips_complete_empty_and_populated_forms() {
    let pin = pin();
    let empty = DurableState {
        pin: pin.clone(),
        now: None,
        head: None,
        evaluation: None,
    };
    let encoded = empty.encode().expect("encode empty");
    assert_eq!(DurableState::decode(&encoded).expect("decode empty"), empty);

    let first = head(1, 7);
    let without_observation = DurableState {
        pin: pin.clone(),
        now: None,
        head: Some(HeadPin {
            head: head(2, 8),
            earliest_observation: None,
        }),
        evaluation: None,
    };
    let encoded = without_observation
        .encode()
        .expect("encode head without observation");
    assert_eq!(
        DurableState::decode(&encoded).expect("decode head without observation"),
        without_observation
    );

    let populated = DurableState {
        pin,
        now: Some(NowPin {
            interval: interval(100, 105),
            monotonic_ms: 50,
            timebase: [9; 16],
        }),
        head: Some(HeadPin {
            head: first,
            earliest_observation: Some(interval(90, 95)),
        }),
        evaluation: Some(PersistedFreshnessEvaluation {
            freshness: FreshnessStatus::Fresh,
            age_interval_ms: Some(interval(5, 15)),
            continuity: ClockContinuity::Continuous,
        }),
    };
    let encoded = populated.encode().expect("encode populated");
    assert_eq!(
        DurableState::decode(&encoded).expect("decode populated"),
        populated
    );
}

#[test]
fn decode_rejects_a_persisted_age_that_does_not_match_now_and_observation() {
    let populated = DurableState {
        pin: pin(),
        now: Some(NowPin {
            interval: interval(100, 105),
            monotonic_ms: 50,
            timebase: [9; 16],
        }),
        head: Some(HeadPin {
            head: head(1, 7),
            earliest_observation: Some(interval(90, 95)),
        }),
        evaluation: Some(PersistedFreshnessEvaluation {
            freshness: FreshnessStatus::Fresh,
            age_interval_ms: Some(interval(5, 15)),
            continuity: ClockContinuity::Continuous,
        }),
    };
    let mut bytes = populated.encode().expect("encode populated");
    let mut needle = 5u64.to_be_bytes().to_vec();
    needle.extend_from_slice(&15u64.to_be_bytes());
    let at = bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("encoded age interval");
    let last = at.saturating_add(needle.len().saturating_sub(1));
    if let Some(byte) = bytes.get_mut(last) {
        *byte = 16;
    }
    let error = DurableState::decode(&bytes).expect_err("inconsistent persisted age");
    assert_eq!(
        error,
        ClientFreshnessError::Codec(RecordError::new(RecordErrorKind::InvalidValue, 0))
    );
}

#[test]
fn decode_rejects_inverted_interval_and_same_position_pair() {
    let pin = pin();
    let state = DurableState {
        pin: pin.clone(),
        now: None,
        head: None,
        evaluation: None,
    };
    let mut bytes = state.encode().expect("encode");
    let has_now_at = bytes
        .windows(8)
        .position(|window| window == 0u64.to_be_bytes())
        .expect("presence field");
    if let Some(byte) = bytes.get_mut(has_now_at.saturating_add(7)) {
        *byte = 1;
    }
    assert!(matches!(
        DurableState::decode(&bytes),
        Err(ClientFreshnessError::Codec(_))
    ));

    let mut bad = head(1, 8);
    bad.dependent_position = bad.anchor_position;
    assert!(matches!(
        validate_head_shape(&pin, &bad),
        Err(ClientFreshnessError::Malformed("pairPositions"))
    ));
}

#[test]
fn age_classification_is_exact_and_checked() {
    let pin = pin();
    let state = DurableState {
        pin: pin.clone(),
        now: None,
        head: Some(HeadPin {
            head: head(1, 1),
            earliest_observation: Some(interval(100, 110)),
        }),
        evaluation: None,
    };
    let mut clock = ClientFreshnessClock {
        storage: NoopStorage,
        paths: ClientFreshnessPaths::new(StoragePath::parse(b"x").expect("path")).expect("paths"),
        pin,
        state_head: None,
        pending_state: None,
        now: state.now,
        head: state.head,
        evaluation: state.evaluation,
    };

    let fresh = clock.evaluate(interval(150, 160), ClockContinuity::Continuous);
    assert_eq!(fresh.freshness, FreshnessStatus::Fresh);
    assert_eq!(fresh.age_interval_ms, Some(interval(40, 60)));
    assert!(fresh.write_decision.write_allowed());

    let equality = clock.evaluate(interval(150, 200), ClockContinuity::Continuous);
    assert_eq!(equality.age_interval_ms, Some(interval(40, 100)));
    assert_eq!(equality.freshness, FreshnessStatus::Fresh);

    let borderline = clock.evaluate(interval(200, 220), ClockContinuity::Continuous);
    assert_eq!(borderline.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        borderline.unknown_reason,
        Some(FreshnessUnknownReason::IndeterminateAge)
    );
    assert!(!borderline.write_decision.write_allowed());
    assert!(borderline.write_decision.read_warning());
    assert!(!borderline.write_decision.local_save_blocked());

    clock.head.as_mut().expect("head").earliest_observation = Some(interval(100, 110));
    let stale = clock.evaluate(interval(250, 260), ClockContinuity::Continuous);
    assert_eq!(stale.freshness, FreshnessStatus::Stale);
    assert_eq!(stale.age_interval_ms, Some(interval(140, 160)));
}

#[test]
fn future_observation_is_unknown_not_stale_or_fresh() {
    let pin = pin();
    let clock = ClientFreshnessClock {
        storage: NoopStorage,
        paths: ClientFreshnessPaths::new(StoragePath::parse(b"x").expect("path")).expect("paths"),
        pin,
        state_head: None,
        pending_state: None,
        now: None,
        head: Some(HeadPin {
            head: head(1, 1),
            earliest_observation: Some(interval(100, 110)),
        }),
        evaluation: None,
    };
    let evaluation = clock.evaluate(interval(90, 99), ClockContinuity::Continuous);
    assert_eq!(evaluation.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        evaluation.unknown_reason,
        Some(FreshnessUnknownReason::FutureObservation)
    );
    assert_eq!(evaluation.age_interval_ms, None);
}

#[test]
fn continuity_attestation_constructor_binds_exact_prior_pin() {
    let first = head(1, 1);
    let continuity = continuity_from(&first);
    assert!(matches!(
        continuity,
        ContinuityAttestation::VerifiedSuffix {
            prior_serial: 1,
            ..
        }
    ));
}
