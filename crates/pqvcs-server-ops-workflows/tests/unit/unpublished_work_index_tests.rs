use std::collections::BTreeMap;
use std::time::Instant;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_ops_workflows::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, UnpublishedWorkError,
    UnpublishedWorkIndex, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge,
};

use super::unpublished_work::ListedMemoryStorage;

#[test]
fn sequential_lifecycles_scale_subquadratically() {
    let domain = [0xAA; 16];
    let account = [0xBB; 16];
    let (mut ledger, _) = UnpublishedWorkLedger::recover(
        ListedMemoryStorage::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("open empty ledger");

    let charge = WorkCharge {
        journal_frames: 1,
        event_bytes: 16,
        referenced_bytes: 0,
        proof_replay_bytes: 0,
        history_bytes: 16,
    };

    // Reserve and commit the domain's closed latch first.
    let latch = ledger
        .reserve(ObligationInput {
            id: ObligationId::from_u64(1),
            domain,
            account,
            generation: 1,
            kind: ObligationKind::ClosedLatch,
            direct: charge,
            headroom: HeadroomCharge::ZERO,
        })
        .expect("reserve latch");
    ledger
        .commit(latch.id, 1, HeadroomCharge::ZERO)
        .expect("commit latch");

    let total_lifecycles: u64 = 4_000;
    let batch_size: u64 = 500;
    let mut first_batch_ns = 0u128;
    let mut last_batch_ns = 0u128;

    let overall_start = Instant::now();
    for batch in 0..(total_lifecycles / batch_size) {
        let batch_start = Instant::now();
        for offset in 0..batch_size {
            let idx = batch * batch_size + offset;
            let id = ObligationId::from_u64(10 + idx);
            let kind = match idx % 3 {
                0 => ObligationKind::OrdinaryGroup,
                1 => ObligationKind::MonitorTicket,
                _ => ObligationKind::IdlePublicationPair,
            };
            ledger
                .reserve(ObligationInput {
                    id,
                    domain,
                    account,
                    generation: idx + 2,
                    kind,
                    direct: charge,
                    headroom: HeadroomCharge::ZERO,
                })
                .expect("reserve obligation");
            ledger.check_signing_gate(id).expect("signing gate");
            assert_eq!(ledger.earliest_unpaid(), Some(id));
            assert!(ledger.latch_present());
            assert!(ledger.domain_latch_present(domain));
            ledger
                .commit(id, idx + 2, HeadroomCharge::ZERO)
                .expect("commit obligation");
        }
        let elapsed_ns = batch_start.elapsed().as_nanos();
        if batch == 0 {
            first_batch_ns = elapsed_ns;
        }
        if batch == (total_lifecycles / batch_size) - 1 {
            last_batch_ns = elapsed_ns;
        }
    }
    let live_ms = overall_start.elapsed().as_secs_f64() * 1000.0;

    let storage = ledger.into_storage();
    let replay_start = Instant::now();
    let (recovered, report) = UnpublishedWorkLedger::recover(
        storage,
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("recover ledger after 4000 lifecycles");
    let replay_ms = replay_start.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(report.events_replayed, 2 + total_lifecycles * 2);
    assert!(report.active_obligations.is_empty());
    assert!(recovered.latch_present());
    assert!(recovered.domain_latch_present(domain));
    assert_eq!(recovered.earliest_unpaid(), None);

    let ratio = (last_batch_ns as f64) / (first_batch_ns.max(1) as f64);
    eprintln!(
        "lifecycles={total_lifecycles} live={live_ms:.2}ms replay={replay_ms:.2}ms \
         first_batch={:.2}ms last_batch={:.2}ms ratio={ratio:.2}x",
        first_batch_ns as f64 / 1e6,
        last_batch_ns as f64 / 1e6,
    );
    assert!(
        ratio < 4.0,
        "expected near-constant per-batch latency (ratio < 4.0x), got {ratio:.2}x \
         (first={:.2}ms, last={:.2}ms)",
        first_batch_ns as f64 / 1e6,
        last_batch_ns as f64 / 1e6,
    );
}

struct FaultableMemoryStorage {
    inner: ListedMemoryStorage,
    fail_next_create: bool,
}

impl FaultableMemoryStorage {
    fn new() -> Self {
        Self {
            inner: ListedMemoryStorage::new(),
            fail_next_create: false,
        }
    }
}

impl StorageFs for FaultableMemoryStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.fail_next_create {
            self.fail_next_create = false;
            return Err(StorageFailure::BoundsExceeded);
        }
        self.inner.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.inner.list_prefix(prefix, max_entries)
    }
}

fn assert_index_matches_reference_scan<S: StorageFs>(ledger: &UnpublishedWorkLedger<S>) {
    let expected =
        UnpublishedWorkIndex::from_records(&ledger.records).expect("reference index builds");
    assert_eq!(
        ledger.index, expected,
        "incremental index diverged from reference scan of records"
    );
}

#[test]
fn incremental_index_matches_reference_scan_across_mixed_transitions() {
    let domain_a = [0x11; 16];
    let domain_b = [0x22; 16];
    let account_1 = [0xA1; 16];
    let account_2 = [0xA2; 16];

    let mut limits = UnpublishedWorkLimits::finite_domain();
    limits.max_monitor_tickets_per_account = 2;
    limits.max_monitor_tickets_per_domain = 3;
    limits.max_publication_slots = 2;

    let (mut ledger, _) =
        UnpublishedWorkLedger::recover(FaultableMemoryStorage::new(), limits, BTreeMap::new())
            .expect("open empty ledger");
    assert_index_matches_reference_scan(&ledger);

    let charge = WorkCharge {
        journal_frames: 1,
        event_bytes: 32,
        referenced_bytes: 0,
        proof_replay_bytes: 0,
        history_bytes: 32,
    };
    let make_input =
        |id: u64, domain: [u8; 16], account: [u8; 16], kind: ObligationKind| ObligationInput {
            id: ObligationId::from_u64(id),
            domain,
            account,
            generation: id,
            kind,
            direct: charge,
            headroom: HeadroomCharge::ZERO,
        };

    // 1. Reserve before latch fails without mutating index.
    assert_eq!(
        ledger.reserve(make_input(
            1,
            domain_a,
            account_1,
            ObligationKind::OrdinaryGroup
        )),
        Err(UnpublishedWorkError::ClosedLatchMissing)
    );
    assert_index_matches_reference_scan(&ledger);

    // 2. Storage write failure on reserve leaves index unchanged.
    ledger.storage.fail_next_create = true;
    assert_eq!(
        ledger.reserve(make_input(
            10,
            domain_a,
            account_1,
            ObligationKind::ClosedLatch
        )),
        Err(UnpublishedWorkError::Storage(
            StorageFailure::BoundsExceeded
        ))
    );
    assert_index_matches_reference_scan(&ledger);

    // 3. Reserve latches for domain_a and domain_b.
    let latch_a = ledger
        .reserve(make_input(
            10,
            domain_a,
            account_1,
            ObligationKind::ClosedLatch,
        ))
        .expect("reserve latch_a");
    assert_index_matches_reference_scan(&ledger);
    // Exact active retry converges without mutating index.
    assert_eq!(
        ledger
            .reserve(make_input(
                10,
                domain_a,
                account_1,
                ObligationKind::ClosedLatch
            ))
            .expect("idempotent latch_a retry"),
        latch_a
    );
    assert_index_matches_reference_scan(&ledger);
    // Duplicate latch for same domain is rejected.
    assert_eq!(
        ledger.reserve(make_input(
            11,
            domain_a,
            account_1,
            ObligationKind::ClosedLatch
        )),
        Err(UnpublishedWorkError::MalformedInput(
            "duplicate domain latch"
        ))
    );
    assert_index_matches_reference_scan(&ledger);

    let latch_b = ledger
        .reserve(make_input(
            12,
            domain_b,
            account_1,
            ObligationKind::ClosedLatch,
        ))
        .expect("reserve latch_b");
    assert_index_matches_reference_scan(&ledger);

    // 4. Reserve mixed kinds across domains and accounts.
    let ord_a = ledger
        .reserve(make_input(
            20,
            domain_a,
            account_1,
            ObligationKind::OrdinaryGroup,
        ))
        .expect("reserve ord_a");
    let safety_a = ledger
        .reserve(make_input(
            21,
            domain_a,
            account_1,
            ObligationKind::SafetyPowerReduction,
        ))
        .expect("reserve safety_a");
    let mon_a1_1 = ledger
        .reserve(make_input(
            22,
            domain_a,
            account_1,
            ObligationKind::MonitorTicket,
        ))
        .expect("reserve mon_a1_1");
    let mon_a1_2 = ledger
        .reserve(make_input(
            23,
            domain_a,
            account_1,
            ObligationKind::MonitorTicket,
        ))
        .expect("reserve mon_a1_2");
    assert_index_matches_reference_scan(&ledger);

    // Account monitor limit reached (2).
    assert!(matches!(
        ledger.reserve(make_input(
            24,
            domain_a,
            account_1,
            ObligationKind::MonitorTicket
        )),
        Err(UnpublishedWorkError::MonitorLimitExceeded {
            resource: "ticketsPerAccount",
            ..
        })
    ));
    // Different account in same domain succeeds up to domain limit (3).
    let mon_a2_1 = ledger
        .reserve(make_input(
            25,
            domain_a,
            account_2,
            ObligationKind::MonitorTicket,
        ))
        .expect("reserve mon_a2_1");
    assert!(matches!(
        ledger.reserve(make_input(
            26,
            domain_a,
            account_2,
            ObligationKind::MonitorTicket
        )),
        Err(UnpublishedWorkError::MonitorLimitExceeded {
            resource: "ticketsPerDomain",
            ..
        })
    ));
    assert_index_matches_reference_scan(&ledger);

    // Idle publication slots: one per domain, up to max_publication_slots (2).
    let idle_a = ledger
        .reserve(make_input(
            27,
            domain_a,
            account_1,
            ObligationKind::IdlePublicationPair,
        ))
        .expect("reserve idle_a");
    assert_eq!(
        ledger.reserve(make_input(
            28,
            domain_a,
            account_2,
            ObligationKind::IdlePublicationPair,
        )),
        Err(UnpublishedWorkError::PublicationSlotsExhausted { limit: 2 })
    );
    let idle_b = ledger
        .reserve(make_input(
            29,
            domain_b,
            account_1,
            ObligationKind::IdlePublicationPair,
        ))
        .expect("reserve idle_b");
    assert_index_matches_reference_scan(&ledger);

    // 5. Aborting latch_a while non-latch work is active on domain_a must fail.
    assert_eq!(
        ledger.abort(latch_a.id, 10, HeadroomCharge::ZERO),
        Err(UnpublishedWorkError::MalformedInput(
            "active work depends on the closed latch"
        ))
    );
    assert_index_matches_reference_scan(&ledger);

    // 6. Storage failure on resolve leaves index unchanged.
    ledger.storage.fail_next_create = true;
    assert_eq!(
        ledger.commit(ord_a.id, 20, HeadroomCharge::ZERO),
        Err(UnpublishedWorkError::Storage(
            StorageFailure::BoundsExceeded
        ))
    );
    assert_index_matches_reference_scan(&ledger);

    // 7. Commit and abort mixed obligations, checking index after every transition.
    ledger
        .commit(ord_a.id, 20, HeadroomCharge::ZERO)
        .expect("commit ord_a");
    assert_index_matches_reference_scan(&ledger);
    // Exact terminal retry is idempotent.
    let retry = ledger
        .commit(ord_a.id, 20, HeadroomCharge::ZERO)
        .expect("idempotent commit retry");
    assert!(retry.already_resolved);
    assert_index_matches_reference_scan(&ledger);

    ledger
        .abort(safety_a.id, 21, HeadroomCharge::ZERO)
        .expect("abort safety_a");
    ledger
        .commit(mon_a1_1.id, 22, HeadroomCharge::ZERO)
        .expect("commit mon_a1_1");
    ledger
        .abort(mon_a1_2.id, 23, HeadroomCharge::ZERO)
        .expect("abort mon_a1_2");
    ledger
        .commit(mon_a2_1.id, 25, HeadroomCharge::ZERO)
        .expect("commit mon_a2_1");
    ledger
        .abort(idle_a.id, 27, HeadroomCharge::ZERO)
        .expect("abort idle_a");
    assert_index_matches_reference_scan(&ledger);

    // Now domain_a has no active non-latch work: aborting latch_a succeeds and clears domain latch!
    ledger
        .abort(latch_a.id, 10, HeadroomCharge::ZERO)
        .expect("abort latch_a");
    assert!(!ledger.domain_latch_present(domain_a));
    assert!(ledger.domain_latch_present(domain_b));
    assert!(ledger.latch_present());
    assert_index_matches_reference_scan(&ledger);

    // Re-latching domain_a after abort succeeds, and committing it keeps latch_present true.
    let latch_a2 = ledger
        .reserve(make_input(
            30,
            domain_a,
            account_1,
            ObligationKind::ClosedLatch,
        ))
        .expect("re-reserve latch_a2");
    ledger
        .commit(latch_a2.id, 30, HeadroomCharge::ZERO)
        .expect("commit latch_a2");
    assert!(ledger.domain_latch_present(domain_a));
    assert_index_matches_reference_scan(&ledger);

    // Commit remaining domain_b work (leaving latch_b active to test active recovery).
    ledger
        .commit(idle_b.id, 29, HeadroomCharge::ZERO)
        .expect("commit idle_b");
    let settle_b = ledger
        .reserve(make_input(
            31,
            domain_b,
            account_2,
            ObligationKind::Settlement,
        ))
        .expect("reserve settle_b");
    assert_eq!(ledger.earliest_unpaid(), Some(latch_b.id));
    assert_eq!(ledger.active_by_sequence(), vec![latch_b.id, settle_b.id]);
    assert_index_matches_reference_scan(&ledger);

    // 8. Full recovery replay produces identical index state.
    let expected_index = ledger.index.clone();
    let storage = ledger.into_storage();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(storage, limits, BTreeMap::new()).expect("recover ledger");
    assert_eq!(recovered.index, expected_index);
    assert_eq!(report.active_obligations, vec![latch_b.id, settle_b.id]);
    assert_eq!(report.earliest_unpaid, Some(latch_b.id));
    assert!(report.latch_present);
    assert_index_matches_reference_scan(&recovered);
}
