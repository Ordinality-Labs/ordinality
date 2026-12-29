use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_ops_workflows::unpublished_work::{
    decode_event, encode_event, has_terminal_event_capacity, AccountingState, HeadroomCharge,
    LedgerEvent, ObligationId, ObligationInput, ObligationKind, ResolutionOutcome,
    StoredObligation, UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits,
    WorkCharge, MAX_LEDGER_EVENTS,
};
use std::collections::BTreeMap;

struct NoopStorage;

impl StorageFs for NoopStorage {
    fn read_at(&mut self, _: &StoragePath, _: u64, _: &mut [u8]) -> Result<usize, StorageFailure> {
        Err(StorageFailure::NotFound)
    }
    fn stat(
        &mut self,
        _: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        Err(StorageFailure::NotFound)
    }
    fn create_exclusive(&mut self, _: &StoragePath, _: &[u8]) -> Result<(), StorageFailure> {
        Err(StorageFailure::NotFound)
    }
    fn publish(
        &mut self,
        _: &StoragePath,
        _: &[u8],
        _: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::NotFound)
    }
    fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

#[test]
fn reserve_capacity_includes_terminal_events_for_all_active_work() {
    assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 0));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 1, 0));
    assert!(has_terminal_event_capacity(MAX_LEDGER_EVENTS - 3, 1));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS - 2, 1));
    assert!(!has_terminal_event_capacity(MAX_LEDGER_EVENTS, u64::MAX));
}

#[test]
fn replay_rejects_canonical_reserves_without_latch_and_over_hard_ceiling() {
    let mut ledger = UnpublishedWorkLedger {
        storage: NoopStorage,
        limits: UnpublishedWorkLimits::finite_domain(),
        records: BTreeMap::new(),
        accounting: BTreeMap::<[u8; 16], AccountingState>::new(),
        next_sequence: 0,
    };
    let input = |id, kind, frames| ObligationInput {
        id: ObligationId::from_u64(id),
        domain: [1; 16],
        account: [2; 16],
        generation: id,
        kind,
        direct: WorkCharge {
            journal_frames: frames,
            event_bytes: 1,
            referenced_bytes: 0,
            proof_replay_bytes: 0,
            history_bytes: 1,
        },
        headroom: HeadroomCharge::ZERO,
    };
    let no_latch = StoredObligation::from_input(&input(2, ObligationKind::OrdinaryGroup, 1));
    let no_latch = decode_event(
        &encode_event(&LedgerEvent::Reserve {
            sequence: 0,
            stored: Box::new(no_latch),
        })
        .expect("canonical event encodes"),
    )
    .expect("canonical event decodes");
    assert!(matches!(
        ledger.apply_event(no_latch),
        Err(UnpublishedWorkError::LedgerCorrupted(
            "reserve prerequisites"
        )),
    ));

    let latch = StoredObligation::from_input(&input(1, ObligationKind::ClosedLatch, 1));
    ledger
        .apply_event(LedgerEvent::Reserve {
            sequence: 0,
            stored: Box::new(latch),
        })
        .expect("valid latch reserve");
    ledger
        .apply_event(LedgerEvent::Resolve {
            sequence: 1,
            id: ObligationId::from_u64(1),
            generation: 1,
            outcome: ResolutionOutcome::Committed,
            consumed: HeadroomCharge::ZERO,
        })
        .expect("valid latch commit");
    let oversized = StoredObligation::from_input(&input(
        2,
        ObligationKind::OrdinaryGroup,
        pqvcs_server_ops_workflows::unpublished_work::HARD_MAX_ORDINARY_GROUP_FRAMES + 1,
    ));
    let oversized = decode_event(
        &encode_event(&LedgerEvent::Reserve {
            sequence: 2,
            stored: Box::new(oversized),
        })
        .expect("canonical event encodes"),
    )
    .expect("canonical event decodes");
    assert!(matches!(
        ledger.apply_event(oversized),
        Err(UnpublishedWorkError::LedgerCorrupted("reserve accounting")),
    ));
}

struct FallbackMemoryStorage {
    files: BTreeMap<StoragePath, Vec<u8>>,
    stat_calls: u64,
    read_calls: u64,
}

impl FallbackMemoryStorage {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            stat_calls: 0,
            read_calls: 0,
        }
    }
}

impl StorageFs for FallbackMemoryStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.read_calls += 1;
        let Some(bytes) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = (bytes.len() - start).min(buf.len());
        buf[..count].copy_from_slice(&bytes[start..start + count]);
        Ok(count)
    }

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        self.stat_calls += 1;
        if self.files.contains_key(path) {
            Ok(pqvcs_server_foundation::storage::StorageObjectMetadata {
                generation: 0,
                fence: pqvcs_server_foundation::storage::FenceToken::new(0),
            })
        } else {
            Err(StorageFailure::NotFound)
        }
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.files.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.files.insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
    // Intentionally uses default StorageFs::list_prefix -> Ok(None).
}

fn encoded_latch_reserve(sequence: u64) -> Vec<u8> {
    let stored = StoredObligation::from_input(&ObligationInput {
        id: ObligationId::from_u64(1),
        domain: [1; 16],
        account: [2; 16],
        generation: 1,
        kind: ObligationKind::ClosedLatch,
        direct: WorkCharge {
            journal_frames: 1,
            event_bytes: 1,
            referenced_bytes: 0,
            proof_replay_bytes: 0,
            history_bytes: 1,
        },
        headroom: HeadroomCharge::ZERO,
    });
    encode_event(&LedgerEvent::Reserve {
        sequence,
        stored: Box::new(stored),
    })
    .expect("encode latch reserve")
}

#[test]
fn recover_fallback_uses_stat_precheck_without_reading_missing_paths() {
    let storage = FallbackMemoryStorage::new();
    let (ledger, report) = UnpublishedWorkLedger::recover(
        storage,
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty fallback ledger recovers");
    assert_eq!(report.events_replayed, 0);
    assert_eq!(ledger.storage().stat_calls, MAX_LEDGER_EVENTS + 1);
    assert_eq!(ledger.storage().read_calls, 0);

    // Single valid event at sequence 0: only 1 read_at across entire scan.
    let mut storage = FallbackMemoryStorage::new();
    storage
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(0),
        )
        .unwrap();
    let (ledger, report) = UnpublishedWorkLedger::recover(
        storage,
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("single-event fallback ledger recovers");
    assert_eq!(report.events_replayed, 1);
    assert_eq!(ledger.storage().stat_calls, MAX_LEDGER_EVENTS + 1);
    assert_eq!(ledger.storage().read_calls, 1);

    // Missing sequence 0 with sequence 1 present still fails closed.
    let mut storage = FallbackMemoryStorage::new();
    storage
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(1).unwrap(),
            &encoded_latch_reserve(1),
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover(
            storage,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "non-prefix event sequence"
        ))
    );
}

struct ListedMemoryStorage {
    files: BTreeMap<StoragePath, Vec<u8>>,
    list_calls: u64,
    read_calls: u64,
}

impl ListedMemoryStorage {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            list_calls: 0,
            read_calls: 0,
        }
    }
}

impl StorageFs for ListedMemoryStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.read_calls += 1;
        let Some(bytes) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = (bytes.len() - start).min(buf.len());
        buf[..count].copy_from_slice(&bytes[start..start + count]);
        Ok(count)
    }

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        if self.files.contains_key(path) {
            Ok(pqvcs_server_foundation::storage::StorageObjectMetadata {
                generation: 0,
                fence: pqvcs_server_foundation::storage::FenceToken::new(0),
            })
        } else {
            Err(StorageFailure::NotFound)
        }
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.files.insert(path.clone(), bytes.to_vec());
        Ok(())
    }

    fn publish(
        &mut self,
        _path: &StoragePath,
        _bytes: &[u8],
        _mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        Err(StorageFailure::NotFound)
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.list_calls += 1;
        let mut out = Vec::new();
        for path in self.files.range(prefix..).map(|(p, _)| p) {
            if !path.starts_with(prefix) {
                break;
            }
            if out.len() >= max_entries {
                return Err(StorageFailure::BoundsExceeded);
            }
            out.push(path.clone());
        }
        Ok(Some(out))
    }
}

#[test]
fn recover_with_list_prefix_rejects_unexpected_paths_and_sequence_mismatch() {
    for bad_path in [
        "unpublished/ledger/junk",
        "unpublished/ledger/000000000000000A",
        "unpublished/ledger/sub/0000000000000000",
        "unpublished/ledger",
    ] {
        let mut storage = ListedMemoryStorage::new();
        storage
            .create_exclusive(&StoragePath::parse(bad_path.as_bytes()).unwrap(), b"x")
            .unwrap();
        assert_eq!(
            UnpublishedWorkLedger::recover(
                storage,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .err(),
            Some(UnpublishedWorkError::LedgerCorrupted(
                "unexpected ledger path"
            )),
            "path {bad_path} must be rejected"
        );
    }

    // Sequence above MAX_LEDGER_EVENTS.
    let mut storage = ListedMemoryStorage::new();
    storage
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(MAX_LEDGER_EVENTS + 1)
                .unwrap(),
            b"overflow",
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover(
            storage,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "sequence out of bounds"
        ))
    );

    // Payload sequence mismatch at path 0.
    let mut storage = ListedMemoryStorage::new();
    storage
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(1),
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover(
            storage,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
        )
        .err(),
        Some(UnpublishedWorkError::LedgerCorrupted("sequence mismatch"))
    );
}

#[test]
fn recover_rejects_contiguous_max_ledger_events_sentinel_as_ledger_full() {
    let latch_commit = encode_event(&LedgerEvent::Resolve {
        sequence: 1,
        id: ObligationId::from_u64(1),
        generation: 1,
        outcome: ResolutionOutcome::Committed,
        consumed: HeadroomCharge::ZERO,
    })
    .expect("encode latch commit");

    // Listed path: contiguous 0, 1 plus sentinel at max_events=2 -> LedgerFull.
    let mut listed = ListedMemoryStorage::new();
    listed
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(0),
        )
        .unwrap();
    listed
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(1).unwrap(),
            &latch_commit,
        )
        .unwrap();
    listed
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(2).unwrap(),
            b"sentinel",
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover_with_max_events(
            listed,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
            2,
        )
        .err(),
        Some(UnpublishedWorkError::LedgerFull)
    );

    // Listed path with gap before sentinel -> LedgerCorrupted("non-prefix event sequence").
    let mut gapped = ListedMemoryStorage::new();
    gapped
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(0),
        )
        .unwrap();
    gapped
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(2).unwrap(),
            b"sentinel",
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover_with_max_events(
            gapped,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
            2,
        )
        .err(),
        Some(UnpublishedWorkError::LedgerCorrupted(
            "non-prefix event sequence"
        ))
    );

    // Fallback (stat-precheck) path: contiguous 0, 1 plus sentinel at max_events=2 -> LedgerFull.
    let mut fallback = FallbackMemoryStorage::new();
    fallback
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(0),
        )
        .unwrap();
    fallback
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(1).unwrap(),
            &latch_commit,
        )
        .unwrap();
    fallback
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(2).unwrap(),
            b"sentinel",
        )
        .unwrap();
    assert_eq!(
        UnpublishedWorkLedger::recover_with_max_events(
            fallback,
            UnpublishedWorkLimits::finite_domain(),
            BTreeMap::new(),
            2,
        )
        .err(),
        Some(UnpublishedWorkError::LedgerFull)
    );
}

#[test]
fn recover_reads_events_via_single_query_read_object_bounded_without_read_at() {
    use pqvcs_server_foundation::storage::BoundedReadError;

    struct SingleQueryLedgerStorage {
        files: BTreeMap<StoragePath, Vec<u8>>,
        read_at_calls: usize,
        read_object_bounded_calls: usize,
    }

    impl StorageFs for SingleQueryLedgerStorage {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            self.read_at_calls += 1;
            Err(StorageFailure::NotFound)
        }

        fn read_object_bounded(
            &mut self,
            path: &StoragePath,
            start_offset: u64,
            max_bytes: usize,
            stop_at_limit: bool,
        ) -> Result<Vec<u8>, BoundedReadError> {
            self.read_object_bounded_calls += 1;
            let Some(bytes) = self.files.get(path) else {
                return Err(BoundedReadError::NotFoundAtStart);
            };
            let start =
                usize::try_from(start_offset).map_err(|_| BoundedReadError::OffsetOverflow {
                    offset: start_offset,
                })?;
            if start > bytes.len() {
                return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
            }
            let tail = &bytes[start..];
            if !stop_at_limit && tail.len() > max_bytes {
                return Err(BoundedReadError::SizeLimitExceeded { bytes_read: 0 });
            }
            Ok(tail[..tail.len().min(max_bytes)].to_vec())
        }

        fn stat(
            &mut self,
            path: &StoragePath,
        ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure>
        {
            if self.files.contains_key(path) {
                Ok(pqvcs_server_foundation::storage::StorageObjectMetadata {
                    generation: 0,
                    fence: pqvcs_server_foundation::storage::FenceToken::new(0),
                })
            } else {
                Err(StorageFailure::NotFound)
            }
        }

        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.files.insert(path.clone(), bytes.to_vec());
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    let mut storage = SingleQueryLedgerStorage {
        files: BTreeMap::new(),
        read_at_calls: 0,
        read_object_bounded_calls: 0,
    };
    storage
        .create_exclusive(
            &pqvcs_server_ops_workflows::unpublished_work::event_path(0).unwrap(),
            &encoded_latch_reserve(0),
        )
        .unwrap();

    let (ledger, report) = UnpublishedWorkLedger::recover_with_max_events(
        storage,
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
        2,
    )
    .expect("recover must succeed via read_object_bounded");
    assert_eq!(report.events_replayed, 1);
    assert_eq!(ledger.storage.read_object_bounded_calls, 1);
    assert_eq!(
        ledger.storage.read_at_calls, 0,
        "unpublished_work ledger recovery must use read_object_bounded without read_at fallback"
    );
}
