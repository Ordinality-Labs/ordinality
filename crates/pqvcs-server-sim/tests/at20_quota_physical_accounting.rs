use pqvcs_server_core::rec_codec::{HashAlg, TypedId};
use pqvcs_server_core::{
    derive_closure_accounting, BackendError, BackendErrorKind, BudgetDimension, ByteLimits,
    CasLimits, CasNonce, CasObjectMeasurement, CasStore, Digest48, GroupCharge, ObjectHasher,
    ProofIoCharge, QuotaDenial, QuotaError, QuotaLedger, QuotaLimits, QuotaResource, QuotaScope,
    ReservationId, ReservationStatus, RetainedBytes, RetentionVerification, StorageFailure,
    StorageFs, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn ledger_event_path(sequence: u64) -> StoragePath {
    path(&format!("quota/ledger/{sequence:016x}"))
}

fn ledger_head_path() -> StoragePath {
    path("quota/ledger-head")
}

#[derive(Debug, Clone, Copy)]
struct TestHasher;

impl ObjectHasher for TestHasher {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let mut digest = [0u8; 48];
        for (index, byte) in bytes.iter().enumerate() {
            digest[index % digest.len()] = digest[index % digest.len()].wrapping_add(*byte);
        }
        Digest48::from_array(digest)
    }
}

fn scope() -> QuotaScope {
    QuotaScope::new([1u8; 16], [2u8; 16], [3u8; 16], b"eu-1".to_vec()).expect("valid test scope")
}

fn byte_limits(cap: u64) -> ByteLimits {
    ByteLimits {
        max_encoded_work_bytes: cap,
        max_operations: cap,
        max_proof_decoded_bytes: cap,
        max_proof_expansions: cap,
        max_proof_expanded_bytes: cap,
        max_proof_signature_checks: cap,
        max_proof_path_checks: cap,
        max_proof_outbound_bytes: cap,
        max_active_reservations: cap,
        max_staged_bytes: cap,
        max_retained_bytes: cap,
        max_backup_bytes: cap,
        max_physical_bytes: cap,
    }
}

fn limits(cap: u64) -> QuotaLimits {
    let bytes = byte_limits(cap);
    QuotaLimits {
        per_request: bytes,
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    }
}

fn typed_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn retained_components() -> RetainedBytes {
    RetainedBytes {
        journal_frame_bytes: 10,
        sidecar_bytes: 30,
        closure_preimage_bytes: 20,
        copy_bytes: 40,
        backup_bytes: 50,
        allocator_block_bytes: 7,
        metadata_wal_slack_bytes: 3,
        recovery_working_bytes: 5,
        ..RetainedBytes::default()
    }
}

fn proof_io() -> ProofIoCharge {
    ProofIoCharge {
        decoded_bytes: 11,
        expansion_count: 2,
        expanded_bytes: 13,
        signature_checks: 3,
        path_checks: 5,
        outbound_bytes: 7,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetentionMode {
    Omitted,
    Authorized,
    Unauthorized,
}

fn two_object_charge(shared_len: u64, new_len: u64, mode: RetentionMode) -> GroupCharge {
    let shared = typed_id(1);
    let new = typed_id(2);
    let verified_retained = match mode {
        RetentionMode::Omitted => Vec::new(),
        RetentionMode::Authorized => vec![RetentionVerification {
            object: shared.clone(),
            verified_same_region: true,
            authorized_same_scope: true,
        }],
        RetentionMode::Unauthorized => vec![RetentionVerification {
            object: shared.clone(),
            verified_same_region: true,
            authorized_same_scope: false,
        }],
    };
    GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 2,
        proof_io: proof_io(),
        staged_peak_bytes: 300,
        closure_objects: vec![shared.clone(), new.clone()],
        object_measurements: vec![
            CasObjectMeasurement {
                object: shared,
                encoded_len: shared_len,
            },
            CasObjectMeasurement {
                object: new,
                encoded_len: new_len,
            },
        ],
        verified_retained,
        retained: retained_components(),
    }
}

fn open_ledger(cap: u64) -> QuotaLedger<SimFs> {
    QuotaLedger::recover(SimFs::new(), limits(cap))
        .expect("empty ledger opens")
        .0
}

#[test]
fn at20_positive_reservation_derives_authorized_new_reuse_and_persists_before_staging() {
    let mut ledger = open_ledger(10_000_000);
    let operations_before = ledger.storage().operation_count();
    let reservation = ledger
        .reserve(
            ReservationId::from_u64(1),
            scope(),
            7,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");

    assert_eq!(reservation.closure().new_objects, vec![typed_id(2)]);
    assert_eq!(reservation.closure().reused_objects, vec![typed_id(1)]);
    assert_eq!(reservation.totals().new_cas_bytes, 200);
    assert_eq!(reservation.totals().reused_cas_bytes, 100);
    assert_eq!(reservation.totals().encoded_work_bytes, 100);
    assert_eq!(reservation.totals().operation_count, 2);
    assert_eq!(reservation.totals().proof_io, proof_io());
    assert_eq!(reservation.totals().staged_peak_bytes, 300);
    assert_eq!(reservation.totals().retained_bytes, 365);
    assert_eq!(reservation.totals().backup_bytes, 50);
    assert!(reservation.totals().ledger_metadata_bytes > 0);
    assert_eq!(
        reservation.totals().physical_bytes,
        reservation.totals().staged_peak_bytes
            + reservation.totals().retained_bytes
            + reservation.totals().ledger_metadata_bytes
    );

    let event0 = ledger_event_path(0);
    let event0_len = ledger
        .storage()
        .volatile_bytes(&event0)
        .expect("reserve event exists before staging")
        .len() as u64;
    assert!(event0_len < reservation.totals().ledger_metadata_bytes);
    assert!(ledger.storage().dir_was_synced(&path("quota/ledger")));
    assert!(
        ledger
            .storage()
            .volatile_snapshot()
            .keys()
            .all(|path| path.as_bytes().starts_with(b"quota/")),
        "quota reservation must not itself perform CAS staging"
    );
    let counts = ledger.storage().counts();
    assert_eq!(counts.create_exclusive, 2);
    assert_eq!(counts.publish, 0);
    assert_eq!(counts.sync_dir, 4);
    assert!(ledger.storage().operation_count() > operations_before);
}

#[test]
fn at20_positive_commit_retains_unverified_staging_and_restart_recovers_without_double_charge() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(11);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    ledger
        .reserve(id, scope(), 8, charge.clone())
        .expect("reservation admitted");
    let active_usage = ledger
        .scoped_usage(&scope())
        .expect("active usage reconstructs");

    let commit = ledger.commit(id, 9).expect("commit transition");
    assert!(!commit.already_committed);
    assert_eq!(ledger.status(id), Some(ReservationStatus::Committed));
    let committed_usage = ledger
        .scoped_usage(&scope())
        .expect("committed usage reconstructs");
    assert_eq!(committed_usage.account.active_reservations, 0);
    assert_eq!(committed_usage.account.staged_bytes, 0);
    assert_eq!(
        committed_usage.account.retained_bytes,
        active_usage.account.retained_bytes + active_usage.account.staged_bytes
    );
    assert_eq!(
        committed_usage.account.backup_bytes,
        active_usage.account.backup_bytes
    );
    assert_eq!(
        committed_usage.account.physical_bytes,
        active_usage.account.physical_bytes
    );
    assert_eq!(
        commit.committed_physical_bytes,
        committed_usage.account.physical_bytes
    );

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("committed ledger recovers");
    assert_eq!(report.events_replayed, 2);
    assert_eq!(report.committed_reservations, vec![id]);
    assert!(report.active_reservations.is_empty());
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered usage reconstructs"),
        committed_usage
    );
    assert!(committed_usage.account.terminal_metadata_bytes > 0);

    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered.commit(id, 9).expect("exact commit retry");
    assert!(retry.already_committed);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
    assert!(!recovered
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(2)));
    assert_eq!(
        recovered.reserve(id, scope(), 8, charge),
        Err(QuotaError::TerminalReservation(id))
    );
}

#[test]
fn at20_positive_abort_releases_space_but_not_work_and_restart_recovers() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(21);
    let reservation = ledger
        .reserve(
            id,
            scope(),
            10,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");

    let abort = ledger.abort(id, 11).expect("abort transition");
    assert!(!abort.already_aborted);
    assert_eq!(abort.released_physical_bytes, 0);
    let usage = ledger
        .scoped_usage(&scope())
        .expect("post-abort usage reconstructs");
    assert_eq!(usage.account.encoded_work_bytes, 100);
    assert_eq!(usage.account.operation_count, 2);
    assert_eq!(usage.account.proof_decoded_bytes, 11);
    assert_eq!(usage.account.proof_expansion_count, 2);
    assert_eq!(usage.account.proof_expanded_bytes, 13);
    assert_eq!(usage.account.proof_signature_checks, 3);
    assert_eq!(usage.account.proof_path_checks, 5);
    assert_eq!(usage.account.proof_outbound_bytes, 7);
    assert_eq!(usage.account.staged_bytes, 0);
    assert_eq!(
        usage.account.retained_bytes,
        reservation.totals().staged_peak_bytes + reservation.totals().retained_bytes
    );
    assert_eq!(
        usage.account.backup_bytes,
        reservation.totals().backup_bytes
    );
    assert_eq!(
        usage.account.physical_bytes,
        reservation.totals().staged_peak_bytes
            + reservation.totals().retained_bytes
            + reservation.totals().ledger_metadata_bytes,
        "unverified staging and retained bytes remain physically charged after abort"
    );

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("aborted ledger recovers");
    assert_eq!(report.events_replayed, 2);
    assert_eq!(report.aborted_reservations, vec![id]);
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered abort usage reconstructs"),
        usage
    );
    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered.abort(id, 11).expect("exact abort retry");
    assert!(retry.already_aborted);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
}

#[test]
fn at20_positive_restart_active_reservation_exact_retry_does_not_double_charge() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(31);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    let original = ledger
        .reserve(id, scope(), 12, charge.clone())
        .expect("reservation admitted");
    let usage = ledger
        .scoped_usage(&scope())
        .expect("active usage reconstructs");
    let mut fs = ledger.into_storage();
    fs.crash();

    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("active ledger recovers");
    assert_eq!(report.events_replayed, 1);
    assert_eq!(report.active_reservations, vec![id]);
    assert_eq!(
        recovered
            .scoped_usage(&scope())
            .expect("recovered active usage reconstructs"),
        usage
    );
    let operations_before_retry = recovered.storage().operation_count();
    let retry = recovered
        .reserve(id, scope(), 12, charge.clone())
        .expect("exact active retry converges");
    assert_eq!(retry, original);
    assert_eq!(
        recovered.storage().operation_count(),
        operations_before_retry
    );
    assert!(!recovered
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(1)));

    let mut conflicting = charge;
    conflicting.encoded_work_bytes = 101;
    assert_eq!(
        recovered.reserve(id, scope(), 12, conflicting),
        Err(QuotaError::ReservationConflict(id))
    );
}

#[test]
fn at20_negative_budget_exceeded_refuses_before_storage_mutation() {
    let mut byte = byte_limits(10_000_000);
    byte.max_encoded_work_bytes = 99;
    let tight = QuotaLimits {
        per_request: byte,
        domain: byte,
        org: byte,
        account: byte,
        region: byte,
    };
    let (mut ledger, _) = QuotaLedger::recover(SimFs::new(), tight).expect("empty ledger opens");
    let operations_before = ledger.storage().operation_count();

    let error = ledger
        .reserve(
            ReservationId::from_u64(41),
            scope(),
            13,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("work byte budget refuses admission");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected budget exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Request);
    assert_eq!(exceeded.resource, QuotaResource::EncodedWorkBytes);
    assert_eq!(exceeded.limit, 99);
    assert_eq!(exceeded.current, 0);
    assert_eq!(exceeded.additional, 100);
    assert_eq!(exceeded.projected, 100);
    assert_eq!(exceeded.denial, QuotaDenial::HardRequestLimit);
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_object_over_256_mib_ceiling_refuses_before_storage_mutation() {
    let mut ledger = open_ledger(u64::MAX);
    let operations_before = ledger.storage().operation_count();
    let object = typed_id(8);
    let limit = pqvcs_server_core::MAX_ENCODED_OBJECT_BYTES;
    let charge = GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: proof_io(),
        staged_peak_bytes: 10,
        closure_objects: vec![object.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object: object.clone(),
            encoded_len: limit + 1,
        }],
        verified_retained: Vec::new(),
        retained: retained_components(),
    };

    assert_eq!(
        ledger.reserve(ReservationId::from_u64(50), scope(), 14, charge),
        Err(QuotaError::ObjectBytesExceeded {
            object,
            actual: limit + 1,
            limit,
        })
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_incomplete_closure_measurement_refuses_before_storage_mutation() {
    let mut ledger = open_ledger(10_000_000);
    let operations_before = ledger.storage().operation_count();
    let object = typed_id(9);
    let charge = GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: proof_io(),
        staged_peak_bytes: 10,
        closure_objects: vec![object.clone()],
        object_measurements: Vec::new(),
        verified_retained: Vec::new(),
        retained: retained_components(),
    };

    assert_eq!(
        ledger.reserve(ReservationId::from_u64(51), scope(), 14, charge),
        Err(QuotaError::IncompleteClosure { object })
    );
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_omitted_closure_retention_is_charged_new_and_exceeds_budget() {
    let shared_len = 1000u64;
    let new_len = 200u64;
    let mut verified_ledger = open_ledger(10_000_000);
    let verified = verified_ledger
        .reserve(
            ReservationId::from_u64(61),
            scope(),
            15,
            two_object_charge(shared_len, new_len, RetentionMode::Authorized),
        )
        .expect("authorized same-scope reuse is cheaper");

    let derived_unverified = derive_closure_accounting(&two_object_charge(
        shared_len,
        new_len,
        RetentionMode::Omitted,
    ))
    .expect("unverified closure derivation");
    assert_eq!(
        derived_unverified.new_objects,
        vec![typed_id(1), typed_id(2)]
    );
    assert!(derived_unverified.reused_objects.is_empty());
    let derived_unauthorized = derive_closure_accounting(&two_object_charge(
        shared_len,
        new_len,
        RetentionMode::Unauthorized,
    ))
    .expect("unauthorized closure derivation");
    assert_eq!(
        derived_unauthorized.new_objects,
        vec![typed_id(1), typed_id(2)]
    );
    assert!(derived_unauthorized.reused_objects.is_empty());

    // A sha384 retention entry is B(alg)||B(digest)||U(flags) = 62+8 bytes.
    // Omitting it makes the reserve event 70 bytes shorter but adds 1000 bytes
    // of newly retained CAS, so the conservative physical projection increases
    // by exactly 930 bytes.
    let retention_entry_len = 70u64;
    let unverified_projection = verified.totals().physical_bytes + shared_len - retention_entry_len;
    let cap = unverified_projection - 1;
    assert!(verified.totals().physical_bytes <= cap);
    let mut tight_bytes = byte_limits(10_000_000);
    tight_bytes.max_physical_bytes = cap;
    let tight = QuotaLimits {
        per_request: tight_bytes,
        domain: tight_bytes,
        org: tight_bytes,
        account: tight_bytes,
        region: tight_bytes,
    };
    let (mut tight_ledger, _) =
        QuotaLedger::recover(SimFs::new(), tight).expect("empty ledger opens");
    let operations_before = tight_ledger.storage().operation_count();

    let error = tight_ledger
        .reserve(
            ReservationId::from_u64(62),
            scope(),
            15,
            two_object_charge(shared_len, new_len, RetentionMode::Omitted),
        )
        .expect_err("omitted same-scope closure proof must be charged as new");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected physical budget exhaustion");
    };
    assert_eq!(exceeded.resource, QuotaResource::PhysicalBytes);
    assert_eq!(exceeded.limit, cap);
    assert_eq!(exceeded.projected, unverified_projection);
    assert_eq!(tight_ledger.storage().operation_count(), operations_before);
    assert!(tight_ledger.storage().volatile_snapshot().is_empty());
}

#[test]
fn at20_negative_proof_io_and_active_concurrency_limits_refuse_before_mutation() {
    let mut proof_byte = byte_limits(10_000_000);
    proof_byte.max_proof_decoded_bytes = 10;
    let proof_limits = QuotaLimits {
        per_request: proof_byte,
        domain: proof_byte,
        org: proof_byte,
        account: proof_byte,
        region: proof_byte,
    };
    let (mut proof_ledger, _) =
        QuotaLedger::recover(SimFs::new(), proof_limits).expect("empty ledger opens");
    let proof_operations_before = proof_ledger.storage().operation_count();
    let error = proof_ledger
        .reserve(
            ReservationId::from_u64(71),
            scope(),
            16,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("proof decode cap refuses admission");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected proof budget exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Request);
    assert_eq!(exceeded.resource, QuotaResource::ProofDecodedBytes);
    assert_eq!(exceeded.denial, QuotaDenial::HardRequestLimit);
    assert_eq!(
        proof_ledger.storage().operation_count(),
        proof_operations_before
    );
    assert!(proof_ledger.storage().volatile_snapshot().is_empty());

    let mut concurrency_byte = byte_limits(10_000_000);
    concurrency_byte.max_active_reservations = 1;
    let concurrency_limits = QuotaLimits {
        per_request: concurrency_byte,
        domain: concurrency_byte,
        org: concurrency_byte,
        account: concurrency_byte,
        region: concurrency_byte,
    };
    let (mut ledger, _) =
        QuotaLedger::recover(SimFs::new(), concurrency_limits).expect("empty ledger opens");
    ledger
        .reserve(
            ReservationId::from_u64(72),
            scope(),
            17,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("first active reservation fits concurrency one");
    let operations_before = ledger.storage().operation_count();
    let error = ledger
        .reserve(
            ReservationId::from_u64(73),
            scope(),
            17,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect_err("second concurrent reservation exhausts aggregate concurrency");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected concurrency exhaustion");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Domain);
    assert_eq!(exceeded.resource, QuotaResource::ActiveReservations);
    assert_eq!(exceeded.current, 1);
    assert_eq!(exceeded.additional, 1);
    assert_eq!(exceeded.projected, 2);
    assert_eq!(exceeded.denial, QuotaDenial::RetryableQuota);
    assert_eq!(ledger.storage().operation_count(), operations_before);
    assert!(!ledger
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(1)));
}

#[test]
fn at20_negative_unknown_or_corrupt_accounting_state_refuses_recovery() {
    let failure = StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::Unavailable,
        "at20 deterministic unknown storage state",
    ));
    let mut unavailable = SimFs::new();
    unavailable.inject_failure(SimStorageOperation::ReadAt, failure);
    assert!(matches!(
        QuotaLedger::recover(unavailable, limits(10_000_000)),
        Err(QuotaError::Storage(_))
    ));

    let mut corrupt = SimFs::new();
    corrupt
        .create_exclusive(&ledger_event_path(0), b"not a quota event")
        .expect("seed corrupt event");
    corrupt
        .sync_dir(&path("quota/ledger"))
        .expect("sync corrupt event");
    assert!(matches!(
        QuotaLedger::recover(corrupt, limits(10_000_000)),
        Err(QuotaError::LedgerCorrupted(_))
    ));
}

#[test]
fn at20_recovery_syncs_visible_event_before_retry_and_crash() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(801);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    ledger.storage_mut().inject_failure(
        SimStorageOperation::SyncDir,
        StorageFailure::Backend(BackendError::with_detail(
            BackendErrorKind::Unavailable,
            "at20 sync failure after visible event create",
        )),
    );
    assert!(matches!(
        ledger.reserve(id, scope(), 30, charge.clone()),
        Err(QuotaError::Storage(_))
    ));
    let mut fs = ledger.into_storage();
    fs.clear_failure(SimStorageOperation::SyncDir);

    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("recovery syncs visible event");
    assert_eq!(report.active_reservations, vec![id]);
    recovered
        .reserve(id, scope(), 30, charge)
        .expect("retry converges after recovery made the event durable");
    assert!(recovered
        .storage()
        .volatile_bytes(&ledger_head_path())
        .is_some());
    let mut fs = recovered.into_storage();
    fs.crash();
    let (reopened, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("acknowledged state survives crash");
    assert_eq!(report.active_reservations, vec![id]);
    assert_eq!(reopened.status(id), Some(ReservationStatus::Active));
}

#[test]
fn at20_recovery_fails_closed_when_durability_sync_fails() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(805);
    ledger
        .reserve(
            id,
            scope(),
            30,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");
    let mut fs = ledger.into_storage();
    fs.inject_failure(
        SimStorageOperation::SyncDir,
        StorageFailure::Backend(BackendError::with_detail(
            BackendErrorKind::Unavailable,
            "at20 recovery directory sync failure",
        )),
    );
    assert!(matches!(
        QuotaLedger::recover(fs, limits(10_000_000)),
        Err(QuotaError::Storage(_))
    ));
}

#[test]
fn at20_recovery_rejects_missing_acknowledged_events_even_after_later_events() {
    let mut ledger = open_ledger(10_000_000);
    for number in 0..4 {
        ledger
            .reserve(
                ReservationId::from_u64(810 + number),
                scope(),
                31,
                two_object_charge(100, 200, RetentionMode::Authorized),
            )
            .expect("reservation admitted");
    }
    let mut fs = ledger.into_storage();
    assert!(fs.alter_file_for_test(&ledger_event_path(1), None, 0));
    assert!(fs.alter_file_for_test(&ledger_event_path(2), None, 0));
    fs.crash();
    assert!(matches!(
        QuotaLedger::recover(fs, limits(10_000_000)),
        Err(QuotaError::LedgerCorrupted("missing acknowledged event"))
    ));
}

#[test]
fn at20_recovery_rejects_loss_of_the_last_acknowledged_event() {
    let mut ledger = open_ledger(10_000_000);
    ledger
        .reserve(
            ReservationId::from_u64(820),
            scope(),
            32,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");
    let mut fs = ledger.into_storage();
    assert!(fs.alter_file_for_test(&ledger_event_path(0), None, 0));
    fs.crash();
    assert!(matches!(
        QuotaLedger::recover(fs, limits(10_000_000)),
        Err(QuotaError::LedgerCorrupted("missing acknowledged event"))
    ));
}

#[test]
fn at20_recovery_detects_valid_tag_flip_with_event_checksum() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(830);
    ledger
        .reserve(
            id,
            scope(),
            33,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("reservation admitted");
    ledger.commit(id, 34).expect("commit recorded");
    let mut fs = ledger.into_storage();
    assert!(fs.alter_file_for_test(&ledger_event_path(1), Some(23), 1));
    fs.crash();
    assert!(matches!(
        QuotaLedger::recover(fs, limits(10_000_000)),
        Err(QuotaError::LedgerCorrupted("event checksum"))
    ));
}

#[test]
fn at20_exact_retry_survives_lowered_request_limit_after_recovery() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(840);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    let original = ledger
        .reserve(id, scope(), 35, charge.clone())
        .expect("reservation admitted");
    let mut fs = ledger.into_storage();
    fs.crash();
    let mut lowered = byte_limits(10_000_000);
    lowered.max_encoded_work_bytes = 50;
    let lowered_limits = QuotaLimits {
        per_request: lowered,
        ..limits(10_000_000)
    };
    let (mut recovered, _) =
        QuotaLedger::recover(fs, lowered_limits).expect("recovery tolerates old limit");
    assert_eq!(recovered.reserve(id, scope(), 35, charge), Ok(original));
}

#[test]
fn at20_terminal_history_compacts_charge_and_reloads_it_for_reconciliation() {
    let mut ledger = open_ledger(10_000_000);
    let id = ReservationId::from_u64(845);
    let charge = two_object_charge(100, 200, RetentionMode::Authorized);
    ledger
        .reserve(id, scope(), 35, charge.clone())
        .expect("reservation admitted");
    ledger.commit(id, 36).expect("reservation committed");

    assert!(
        ledger.charge(id).is_none(),
        "terminal closure is not held in memory"
    );
    assert_eq!(
        ledger.load_charge(id).expect("load persisted charge"),
        Some(charge)
    );
}

#[test]
fn at20_oversized_scoped_request_is_hard_even_with_existing_usage() {
    let mut bytes = byte_limits(10_000_000);
    bytes.max_encoded_work_bytes = 150;
    let quota_limits = QuotaLimits {
        per_request: byte_limits(10_000_000),
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    };
    let (mut ledger, _) = QuotaLedger::recover(SimFs::new(), quota_limits).expect("empty ledger");
    ledger
        .reserve(
            ReservationId::from_u64(850),
            scope(),
            36,
            two_object_charge(100, 200, RetentionMode::Authorized),
        )
        .expect("first request fits");
    let error = ledger
        .reserve(ReservationId::from_u64(851), scope(), 36, {
            let mut charge = two_object_charge(100, 200, RetentionMode::Authorized);
            charge.encoded_work_bytes = 200;
            charge
        })
        .expect_err("second request is individually above the scope limit");
    let QuotaError::BudgetExceeded(exceeded) = error else {
        panic!("expected budget refusal");
    };
    assert_eq!(exceeded.dimension, BudgetDimension::Domain);
    assert_eq!(exceeded.denial, QuotaDenial::HardRequestLimit);
    assert_eq!(exceeded.current, 100);
    assert_eq!(exceeded.additional, 200);
}

#[test]
fn at20_successful_cas_put_keeps_staging_bytes_charged_after_commit() {
    let bytes = b"cas-data";
    let nonce = CasNonce::from_u64(900);
    let mut cas = CasStore::with_limits(
        SimFs::new(),
        TestHasher,
        CasLimits::new(1024, 3).expect("valid CAS limits"),
    );
    let reference = cas.put(bytes, nonce).expect("CAS put succeeds");
    let staging = path(&format!("cas/tmp-{}", nonce.hex()));
    assert_eq!(
        cas.storage().volatile_bytes(&staging),
        Some(bytes.as_slice())
    );

    let object = typed_id(90);
    let charge = GroupCharge {
        encoded_work_bytes: 1,
        operation_count: 1,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: bytes.len() as u64,
        closure_objects: vec![object.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object,
            encoded_len: reference.len(),
        }],
        verified_retained: Vec::new(),
        retained: RetainedBytes::default(),
    };
    let storage = std::mem::take(cas.storage_mut());
    let (mut ledger, _) =
        QuotaLedger::recover(storage, limits(1_000_000)).expect("quota ledger opens alongside CAS");
    let id = ReservationId::from_u64(901);
    ledger
        .reserve(id, scope(), 40, charge)
        .expect("quota admission");
    ledger.commit(id, 41).expect("quota commit");
    let usage = ledger.scoped_usage(&scope()).expect("usage indexed");
    assert_eq!(usage.account.staged_bytes, 0);
    assert_eq!(usage.account.retained_bytes, bytes.len() as u64 * 2);
    assert_eq!(
        ledger.storage().volatile_bytes(&staging),
        Some(bytes.as_slice())
    );
}
