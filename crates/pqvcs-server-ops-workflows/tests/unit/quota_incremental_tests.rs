use std::collections::BTreeMap;
use std::time::Instant;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};

use pqvcs_server_ops_workflows::quota::{
    BudgetDimension, BudgetExceeded, ByteLimits, CasObjectMeasurement, GroupCharge, ProofIoCharge,
    QuotaError, QuotaLedger, QuotaLimits, QuotaResource, QuotaScope, QuotaUsage, ReservationId,
    ReservationStatus, ReservationTotals, RetainedBytes, ScopedUsage,
};

#[derive(Debug, Default, Clone)]
struct MemStorage {
    objects: BTreeMap<StoragePath, Vec<u8>>,
    fail_create: Option<StorageFailure>,
    fail_sync: Option<StorageFailure>,
}

impl MemStorage {
    fn new() -> Self {
        Self::default()
    }
}

impl StorageFs for MemStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let bytes = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return Ok(0);
        }
        let end = start.saturating_add(buf.len()).min(bytes.len());
        let len = end.saturating_sub(start);
        buf[..len].copy_from_slice(&bytes[start..end]);
        Ok(len)
    }

    fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::Backend(BackendError::new(
            BackendErrorKind::ProtocolViolation,
        )))
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if let Some(failure) = self.fail_create.take() {
            return Err(failure);
        }
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::Backend(BackendError::new(
            BackendErrorKind::ProtocolViolation,
        )))
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        if let Some(failure) = self.fail_sync.take() {
            return Err(failure);
        }
        Ok(())
    }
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

fn high_limits() -> QuotaLimits {
    let bl = byte_limits(u64::MAX / 4);
    QuotaLimits {
        per_request: bl,
        domain: bl,
        org: bl,
        account: bl,
        region: bl,
    }
}

fn make_scope(domain: u8, org: u8, account: u8, region: &[u8]) -> QuotaScope {
    QuotaScope::new([domain; 16], [org; 16], [account; 16], region.to_vec()).expect("valid scope")
}

fn make_charge(seed: u64) -> GroupCharge {
    let mut digest = vec![0u8; 48];
    digest[..8].copy_from_slice(&seed.to_be_bytes());
    let obj = TypedId {
        alg: HashAlg::Sha384,
        digest,
    };
    GroupCharge {
        encoded_work_bytes: 128 + (seed % 64),
        operation_count: 1 + (seed % 5),
        proof_io: ProofIoCharge {
            decoded_bytes: 32 + (seed % 16),
            expansion_count: 1 + (seed % 3),
            expanded_bytes: 64 + (seed % 32),
            signature_checks: 2 + (seed % 4),
            path_checks: 3 + (seed % 5),
            outbound_bytes: 48 + (seed % 24),
        },
        staged_peak_bytes: 512 + (seed % 256),
        closure_objects: vec![obj.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object: obj,
            encoded_len: 1024 + (seed % 512),
        }],
        verified_retained: Vec::new(),
        retained: RetainedBytes {
            journal_frame_bytes: 16,
            sidecar_bytes: 24,
            closure_preimage_bytes: 32,
            copy_bytes: 40,
            backup_bytes: 64 + (seed % 32),
            allocator_block_bytes: 8,
            metadata_wal_slack_bytes: 4,
            recovery_working_bytes: 12,
            ..RetainedBytes::default()
        },
    }
}

fn reference_scoped_usage<S: StorageFs>(
    ledger: &QuotaLedger<S>,
    scope: &QuotaScope,
) -> ScopedUsage {
    ScopedUsage {
        domain: ledger
            .usage_matching(|candidate| candidate.domain() == scope.domain())
            .expect("oracle domain"),
        org: ledger
            .usage_matching(|candidate| candidate.org() == scope.org())
            .expect("oracle org"),
        account: ledger
            .usage_matching(|candidate| candidate.account() == scope.account())
            .expect("oracle account"),
        region: ledger
            .usage_matching(|candidate| candidate.region() == scope.region())
            .expect("oracle region"),
    }
}

fn assert_matches_oracle<S: StorageFs>(ledger: &QuotaLedger<S>, scopes: &[QuotaScope]) {
    let expected_active = u64::try_from(
        ledger
            .records
            .values()
            .filter(|record| matches!(record.status, ReservationStatus::Active))
            .count(),
    )
    .expect("active count fits u64");
    assert_eq!(ledger.active_reservations, expected_active);
    for scope in scopes {
        let incremental = ledger.scoped_usage(scope).expect("incremental usage");
        let reference = reference_scoped_usage(ledger, scope);
        assert_eq!(
            incremental, reference,
            "incremental scoped_usage diverged from full-scan oracle for scope {scope:?}"
        );
    }
}

#[test]
fn incremental_totals_match_full_scan_across_lifecycle_and_recovery() {
    let scopes = vec![
        make_scope(1, 10, 100, b"us-east-1"),
        make_scope(1, 10, 101, b"us-east-1"),
        make_scope(1, 11, 102, b"eu-west-1"),
        make_scope(2, 12, 103, b"eu-west-1"),
        make_scope(2, 12, 100, b"ap-south-1"),
        make_scope(9, 99, 199, b"unseen-1"),
    ];

    let mut ledger = QuotaLedger::recover(MemStorage::new(), high_limits())
        .expect("recover empty")
        .0;
    assert_matches_oracle(&ledger, &scopes);

    // Interleaved reserves across overlapping domains, orgs, accounts, regions.
    let mut charges = BTreeMap::new();
    for idx in 1..=15u64 {
        let id = ReservationId::from_u64(idx);
        let scope = scopes[(idx as usize) % (scopes.len() - 1)].clone();
        let charge = make_charge(idx);
        let first = ledger
            .reserve(id, scope.clone(), idx, charge.clone())
            .expect("reserve");
        assert_matches_oracle(&ledger, &scopes);

        // Idempotent reserve retry must not double-count.
        let retry = ledger
            .reserve(id, scope.clone(), idx, charge.clone())
            .expect("idempotent reserve retry");
        assert_eq!(first, retry);
        assert_matches_oracle(&ledger, &scopes);

        // Conflicting reserve on active ID must not mutate totals.
        let conflict = ledger.reserve(id, scope.clone(), idx + 1, charge.clone());
        assert_eq!(conflict, Err(QuotaError::ReservationConflict(id)));
        assert_matches_oracle(&ledger, &scopes);

        charges.insert(id, (scope, idx, charge));
    }

    // Commit every 3rd reservation, abort every 3rd + 1, leave every 3rd + 2 active.
    for idx in 1..=15u64 {
        let id = ReservationId::from_u64(idx);
        let (scope, generation, charge) = charges.get(&id).expect("stored charge").clone();
        match idx % 3 {
            0 => {
                let committed = ledger.commit(id, 500 + idx).expect("commit");
                assert!(!committed.already_committed);
                assert_matches_oracle(&ledger, &scopes);

                // Idempotent commit retry.
                let retry = ledger.commit(id, 500 + idx).expect("commit retry");
                assert!(retry.already_committed);
                assert_matches_oracle(&ledger, &scopes);

                // Conflicting commit generation, abort after commit, and reserve retry after commit.
                assert_eq!(
                    ledger.commit(id, 999 + idx),
                    Err(QuotaError::ReservationConflict(id))
                );
                assert_eq!(
                    ledger.abort(id, 500 + idx),
                    Err(QuotaError::ReservationConflict(id))
                );
                assert_eq!(
                    ledger.reserve(id, scope, generation, charge),
                    Err(QuotaError::TerminalReservation(id))
                );
                assert_matches_oracle(&ledger, &scopes);
            }
            1 => {
                let aborted = ledger.abort(id, 600 + idx).expect("abort");
                assert!(!aborted.already_aborted);
                assert_matches_oracle(&ledger, &scopes);

                // Idempotent abort retry.
                let retry = ledger.abort(id, 600 + idx).expect("abort retry");
                assert!(retry.already_aborted);
                assert_matches_oracle(&ledger, &scopes);

                // Conflicting abort generation, commit after abort, and reserve retry after abort.
                assert_eq!(
                    ledger.abort(id, 999 + idx),
                    Err(QuotaError::ReservationConflict(id))
                );
                assert_eq!(
                    ledger.commit(id, 600 + idx),
                    Err(QuotaError::ReservationConflict(id))
                );
                assert_eq!(
                    ledger.reserve(id, scope, generation, charge),
                    Err(QuotaError::TerminalReservation(id))
                );
                assert_matches_oracle(&ledger, &scopes);
            }
            _ => {}
        }
    }

    // Unknown reservation errors leave totals intact.
    let unknown = ReservationId::from_u64(99_999);
    assert_eq!(
        ledger.commit(unknown, 1),
        Err(QuotaError::UnknownReservation(unknown))
    );
    assert_eq!(
        ledger.abort(unknown, 1),
        Err(QuotaError::UnknownReservation(unknown))
    );
    assert_matches_oracle(&ledger, &scopes);

    // Recover from durable storage and verify exact parity with live ledger and oracle.
    let durable_snapshot = ledger.storage().clone();
    let (mut recovered, report) =
        QuotaLedger::recover(durable_snapshot, high_limits()).expect("recover ledger");
    assert_eq!(report.active_reservations.len(), 5);
    assert_eq!(report.committed_reservations.len(), 5);
    assert_eq!(report.aborted_reservations.len(), 5);
    assert_matches_oracle(&recovered, &scopes);
    for scope in &scopes {
        assert_eq!(
            recovered.scoped_usage(scope).expect("recovered usage"),
            ledger.scoped_usage(scope).expect("live usage")
        );
    }

    // Continue mutating recovered ledger to confirm transitions work post-recovery.
    let extra_id = ReservationId::from_u64(200);
    recovered
        .reserve(extra_id, scopes[0].clone(), 1, make_charge(200))
        .expect("post-recovery reserve");
    assert_matches_oracle(&recovered, &scopes);
    recovered.commit(extra_id, 2).expect("post-recovery commit");
    assert_matches_oracle(&recovered, &scopes);
}

#[test]
fn failed_append_and_rejected_budget_leave_incremental_totals_unchanged() {
    let scope = make_scope(3, 30, 130, b"us-west-2");
    let other_scope = make_scope(4, 40, 140, b"eu-central-1");
    let scopes = vec![scope.clone(), other_scope.clone()];

    // Configure tight domain limit that allows 1 active reservation but rejects a 2nd.
    let mut limits = high_limits();
    limits.domain.max_active_reservations = 1;

    let mut ledger = QuotaLedger::recover(MemStorage::new(), limits)
        .expect("recover empty")
        .0;

    let id1 = ReservationId::from_u64(1);
    ledger
        .reserve(id1, scope.clone(), 1, make_charge(1))
        .expect("first reserve succeeds");
    let usage_after_first = ledger.scoped_usage(&scope).expect("usage");
    assert_eq!(ledger.active_reservations, 1);
    assert_matches_oracle(&ledger, &scopes);

    // 1. Rejected check_budget leaves incremental totals unchanged.
    let id2 = ReservationId::from_u64(2);
    let err = ledger
        .reserve(id2, scope.clone(), 2, make_charge(2))
        .expect_err("second reserve should exceed domain active limit");
    assert!(matches!(
        err,
        QuotaError::BudgetExceeded(BudgetExceeded {
            dimension: BudgetDimension::Domain,
            resource: QuotaResource::ActiveReservations,
            ..
        })
    ));
    assert_eq!(ledger.active_reservations, 1);
    assert_eq!(
        ledger.scoped_usage(&scope).expect("usage"),
        usage_after_first
    );
    assert_matches_oracle(&ledger, &scopes);

    // 2. Failed append_encoded_event on create_exclusive during reserve leaves totals unchanged.
    let id3 = ReservationId::from_u64(3);
    ledger.storage.fail_create = Some(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::Unavailable,
    )));
    let err = ledger
        .reserve(id3, other_scope.clone(), 3, make_charge(3))
        .expect_err("storage failure during reserve");
    assert!(matches!(err, QuotaError::Storage(_)));
    assert_eq!(ledger.active_reservations, 1);
    assert_eq!(
        ledger.scoped_usage(&other_scope).expect("other usage"),
        ScopedUsage::default()
    );
    assert_matches_oracle(&ledger, &scopes);

    // 3. Failed append_encoded_event on sync_dir during reserve leaves in-memory totals unchanged.
    let id4 = ReservationId::from_u64(4);
    ledger.storage.fail_sync = Some(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::Unavailable,
    )));
    let err = ledger
        .reserve(id4, other_scope.clone(), 4, make_charge(4))
        .expect_err("sync failure during reserve");
    assert!(matches!(err, QuotaError::Storage(_)));
    assert_eq!(ledger.active_reservations, 1);
    assert_eq!(
        ledger.scoped_usage(&other_scope).expect("other usage"),
        ScopedUsage::default()
    );
    assert_matches_oracle(&ledger, &scopes);

    // 4. Failed append_encoded_event during commit leaves totals unchanged.
    ledger.storage.fail_create = Some(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::Unavailable,
    )));
    let err = ledger
        .commit(id1, 10)
        .expect_err("storage failure during commit");
    assert!(matches!(err, QuotaError::Storage(_)));
    assert_eq!(ledger.active_reservations, 1);
    assert_eq!(
        ledger.scoped_usage(&scope).expect("usage"),
        usage_after_first
    );
    assert_matches_oracle(&ledger, &scopes);

    // 5. Failed append_encoded_event during abort leaves totals unchanged.
    ledger.storage.fail_create = Some(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::Unavailable,
    )));
    let err = ledger
        .abort(id1, 10)
        .expect_err("storage failure during abort");
    assert!(matches!(err, QuotaError::Storage(_)));
    assert_eq!(ledger.active_reservations, 1);
    assert_eq!(
        ledger.scoped_usage(&scope).expect("usage"),
        usage_after_first
    );
    assert_matches_oracle(&ledger, &scopes);
}

#[test]
fn overflow_and_underflow_fail_closed_without_partial_mutation() {
    let scope = make_scope(7, 70, 170, b"us-east-2");
    let mut ledger = QuotaLedger::recover(MemStorage::new(), high_limits())
        .expect("recover empty")
        .0;

    // Seed org_usage near u64::MAX so reserve overflows on the 2nd dimension (org) after 1st (domain) succeeds.
    let near_max = QuotaUsage {
        encoded_work_bytes: u64::MAX,
        ..QuotaUsage::default()
    };
    ledger.org_usage.insert(scope.org(), near_max);

    let totals = ReservationTotals {
        encoded_work_bytes: 1,
        operation_count: 1,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: 10,
        retained_bytes: 20,
        backup_bytes: 5,
        ledger_metadata_bytes: 30,
        physical_bytes: 60,
        new_cas_bytes: 20,
        reused_cas_bytes: 0,
    };

    assert_eq!(
        ledger.record_reserve_usage(&scope, &totals),
        Err(QuotaError::AccountingOverflow)
    );
    // Domain usage must NOT have been mutated when org overflowed.
    assert_eq!(ledger.active_reservations, 0);
    assert!(!ledger.domain_usage.contains_key(&scope.domain()));
    assert!(!ledger.account_usage.contains_key(&scope.account()));
    assert!(!ledger.region_usage.contains_key(scope.region()));

    // Impossible subtraction underflow fails closed with QuotaError::Internal.
    assert_eq!(
        ledger.record_commit_usage(&scope, &totals),
        Err(QuotaError::Internal)
    );
    assert_eq!(
        ledger.record_abort_usage(&scope, &totals),
        Err(QuotaError::Internal)
    );
}

#[test]
fn reserve_and_scoped_usage_scale_independently_of_retained_history() {
    let mut ledger = QuotaLedger::recover(MemStorage::new(), high_limits())
        .expect("recover empty")
        .0;
    let scope = make_scope(5, 50, 150, b"us-east-1");

    // Measure the minimum per-call latency across multiple warmed-up rounds so
    // transient OS scheduler preemptions under concurrent nextest load do not
    // cause false failures, while any true O(N) regression slows every round.
    let measure_scoped_ns = |ledger: &QuotaLedger<MemStorage>| -> u128 {
        const WARMUP: u32 = 32;
        const ROUNDS: usize = 15;
        const ITERS: u128 = 200;
        for _ in 0..WARMUP {
            std::hint::black_box(ledger.scoped_usage(&scope).expect("warmup scoped_usage"));
        }
        (0..ROUNDS)
            .map(|_| {
                let start = Instant::now();
                for _ in 0..ITERS {
                    std::hint::black_box(ledger.scoped_usage(&scope).expect("scoped_usage"));
                }
                start.elapsed().as_nanos().max(1) / ITERS
            })
            .min()
            .unwrap_or(1)
    };

    let measure_reserve_cycle_ns = |ledger: &mut QuotaLedger<MemStorage>, base_id: u64| -> u128 {
        const WARMUP: u64 = 2;
        const ROUNDS: u64 = 9;
        const ITERS: u64 = 10;
        for j in 0..WARMUP {
            let id = ReservationId::from_u64(base_id + j);
            ledger
                .reserve(id, scope.clone(), j, make_charge(j))
                .expect("warmup reserve");
            ledger.abort(id, j).expect("warmup abort");
        }
        (0..ROUNDS)
            .map(|round| {
                let round_base = base_id + WARMUP + round * ITERS;
                let start = Instant::now();
                for j in 0..ITERS {
                    let id = ReservationId::from_u64(round_base + j);
                    ledger
                        .reserve(id, scope.clone(), j, make_charge(j))
                        .expect("probe reserve");
                    ledger.abort(id, j).expect("probe abort");
                }
                start.elapsed().as_nanos().max(1) / u128::from(ITERS)
            })
            .min()
            .unwrap_or(1)
    };

    for i in 1..=100u64 {
        let id = ReservationId::from_u64(i);
        ledger
            .reserve(id, scope.clone(), i, make_charge(i))
            .expect("reserve 100");
        ledger.commit(id, i).expect("commit 100");
    }
    let scoped_100 = measure_scoped_ns(&ledger);
    let reserve_100 = measure_reserve_cycle_ns(&mut ledger, 100_000);

    for i in 101..=4_000u64 {
        let id = ReservationId::from_u64(i);
        ledger
            .reserve(id, scope.clone(), i, make_charge(i))
            .expect("reserve 4000");
        if i % 2 == 0 {
            ledger.commit(id, i).expect("commit 4000");
        } else {
            ledger.abort(id, i).expect("abort 4000");
        }
    }
    let scoped_4000 = measure_scoped_ns(&ledger);
    let reserve_4000 = measure_reserve_cycle_ns(&mut ledger, 200_000);

    // An O(N) scan degrades by ~40x-88x between 100 and 4,000 retained records;
    // O(log D) stays flat. Use a floor on the denominator to avoid timer-granularity noise.
    let scoped_baseline = scoped_100.max(500);
    assert!(
        scoped_4000 <= scoped_baseline * 10,
        "scoped_usage degraded with retained history: 100-record={scoped_100}ns, 4000-record={scoped_4000}ns"
    );
    let reserve_baseline = reserve_100.max(5_000);
    assert!(
        reserve_4000 <= reserve_baseline * 8,
        "reserve degraded with retained history: 100-record={reserve_100}ns, 4000-record={reserve_4000}ns"
    );
}

#[test]
#[ignore]
fn bench_quota_ledger_scaling() {
    let mut ledger = QuotaLedger::recover(MemStorage::new(), high_limits())
        .expect("recover empty")
        .0;
    let scope = make_scope(1, 2, 3, b"us-east-1");
    let total_cycles: u64 = 4_000;
    let checkpoints = [100u64, 1_000, 4_000];
    let scoped_samples: u32 = 200;

    let bench_start = Instant::now();
    for i in 1..=total_cycles {
        let id = ReservationId::from_u64(i);
        let charge = make_charge(i);
        ledger
            .reserve(id, scope.clone(), i, charge)
            .expect("reserve");
        if i % 2 == 0 {
            ledger.commit(id, i).expect("commit");
        } else {
            ledger.abort(id, i).expect("abort");
        }
        if checkpoints.contains(&i) {
            let scoped_start = Instant::now();
            for _ in 0..scoped_samples {
                let usage = ledger.scoped_usage(&scope).expect("scoped_usage");
                std::hint::black_box(usage);
            }
            let scoped_elapsed = scoped_start.elapsed();
            let per_scoped_ns = scoped_elapsed.as_nanos() / u128::from(scoped_samples);

            let reserve_samples: u64 = 50;
            let reserve_start = Instant::now();
            for j in 0..reserve_samples {
                let probe_id = ReservationId::from_u64(100_000 + i * 100 + j);
                let _ = ledger
                    .reserve(probe_id, scope.clone(), j, make_charge(j))
                    .expect("probe reserve");
                ledger.abort(probe_id, j).expect("probe abort");
            }
            let reserve_elapsed = reserve_start.elapsed();
            let per_cycle_ns = reserve_elapsed.as_nanos() / u128::from(reserve_samples);

            println!(
                "CHECKPOINT records={i}: scoped_usage={per_scoped_ns}ns/call, reserve+abort={per_cycle_ns}ns/cycle"
            );
        }
    }
    let total_elapsed = bench_start.elapsed();
    let per_cycle_us = total_elapsed.as_micros() as f64 / total_cycles as f64;
    println!(
        "TOTAL {total_cycles} cycles: {:?} ({per_cycle_us:.2}us/cycle)",
        total_elapsed
    );

    // Also measure at 10,000 retained records
    for i in (total_cycles + 1)..=10_000 {
        let id = ReservationId::from_u64(i);
        ledger
            .reserve(id, scope.clone(), i, make_charge(i))
            .expect("reserve 10k");
        ledger.commit(id, i).expect("commit 10k");
    }
    let scoped_start = Instant::now();
    for _ in 0..scoped_samples {
        let usage = ledger.scoped_usage(&scope).expect("scoped_usage 10k");
        std::hint::black_box(usage);
    }
    let per_scoped_10k_ns = scoped_start.elapsed().as_nanos() / u128::from(scoped_samples);
    let reserve_samples: u64 = 50;
    let reserve_start = Instant::now();
    for j in 0..reserve_samples {
        let probe_id = ReservationId::from_u64(2_000_000 + j);
        let _ = ledger
            .reserve(probe_id, scope.clone(), j, make_charge(j))
            .expect("probe reserve 10k");
        ledger.abort(probe_id, j).expect("probe abort 10k");
    }
    let per_cycle_10k_ns = reserve_start.elapsed().as_nanos() / u128::from(reserve_samples);
    println!(
        "CHECKPOINT records=10000: scoped_usage={per_scoped_10k_ns}ns/call, reserve+abort={per_cycle_10k_ns}ns/cycle"
    );
}
