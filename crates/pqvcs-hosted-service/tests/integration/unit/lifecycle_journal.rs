use pqvcs_hosted_service::lifecycle_journal::{
    encode_lifecycle_journal_head, next_lifecycle_journal_chain_hash,
};
use pqvcs_hosted_service::{LifecycleError, LifecycleWorker};
use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_runtime::hosted_archive::{HostedArchiveService, HostedArchiveStore};
use pqvcs_wire::hosted_enrollment::HostedScope;

#[derive(Debug)]
struct HydrationStubStore {
    load_head: Option<StateSnapshot>,
    journal_result: Result<Option<JournalSnapshot>, StorageFailure>,
    requested_min_seqs: Vec<u64>,
}

impl HostedStateStore for HydrationStubStore {
    fn load(&mut self, _: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.load_head.clone())
    }
    fn commit(
        &mut self,
        _: &[u8],
        _: u64,
        _: FenceToken,
        _: FenceToken,
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        unimplemented!()
    }
    fn load_journal(&mut self, _: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.journal_result.clone()
    }
    fn load_journal_from(
        &mut self,
        _: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.requested_min_seqs.push(min_sequence);
        match &self.journal_result {
            Ok(Some(snap)) => Ok(Some(JournalSnapshot {
                head: snap.head.clone(),
                entries: snap
                    .entries
                    .iter()
                    .filter(|e| e.sequence >= min_sequence)
                    .cloned()
                    .collect(),
            })),
            other => other.clone(),
        }
    }
    fn append_journal(
        &mut self,
        _: &[u8],
        _: u64,
        _: FenceToken,
        _: FenceToken,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        unimplemented!()
    }
    fn reserve_pending(
        &mut self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: [u8; 48],
    ) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn complete_pending(
        &mut self,
        _: &[u8],
        _: &[u8],
        _: [u8; 48],
        _: &[u8],
        _: &[u8],
        _: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn resolve(&mut self, _: &[u8], _: &[u8]) -> Result<PendingResolution, StorageFailure> {
        unimplemented!()
    }
}

impl HostedArchiveStore for HydrationStubStore {
    fn stage_package(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
        _: &[u8],
    ) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn sync_staged_package(&mut self, _: &HostedScope, _: &[u8; 48]) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn read_staged_package(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        unimplemented!()
    }
    fn publish_package_no_replace(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
        _: &[u8],
    ) -> Result<bool, StorageFailure> {
        unimplemented!()
    }
    fn sync_package_parent(&mut self, _: &HostedScope, _: &[u8; 48]) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn read_published_package(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        unimplemented!()
    }
    fn delete_package(&mut self, _: &HostedScope, _: &[u8; 48]) -> Result<(), StorageFailure> {
        unimplemented!()
    }
    fn publish_export_no_replace(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
        _: &[u8],
    ) -> Result<bool, StorageFailure> {
        unimplemented!()
    }
    fn read_export_package(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        unimplemented!()
    }
    fn delete_export_package(
        &mut self,
        _: &HostedScope,
        _: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        unimplemented!()
    }
}

#[test]
fn hydrate_service_handles_concurrent_checkpoint_advancement() {
    let cp4 = HostedArchiveService::new().encode_checkpoint().unwrap();
    let delta5 = HostedArchiveService::encode_deltas(&[]).unwrap();
    let chain4 = next_lifecycle_journal_chain_hash(&[0u8; 48], &cp4);
    let chain5 = next_lifecycle_journal_chain_hash(&chain4, &delta5);

    let stale_head = StateSnapshot {
        revision: 3,
        fence: FenceToken::new(1),
        bytes: encode_lifecycle_journal_head(2, 3, [0xaa; 48]),
    };
    let newer_head = StateSnapshot {
        revision: 5,
        fence: FenceToken::new(2),
        bytes: encode_lifecycle_journal_head(4, 5, chain5),
    };
    let store = HydrationStubStore {
        load_head: Some(stale_head),
        journal_result: Ok(Some(JournalSnapshot {
            head: newer_head,
            entries: vec![
                JournalEntry {
                    sequence: 1,
                    payload: b"old-1".to_vec(),
                },
                JournalEntry {
                    sequence: 2,
                    payload: b"old-cp-2".to_vec(),
                },
                JournalEntry {
                    sequence: 3,
                    payload: b"old-delta-3".to_vec(),
                },
                JournalEntry {
                    sequence: 4,
                    payload: cp4,
                },
                JournalEntry {
                    sequence: 5,
                    payload: delta5,
                },
            ],
        })),
        requested_min_seqs: Vec::new(),
    };
    let mut worker = LifecycleWorker::new(store);
    let hydrated = worker
        .hydrate_service()
        .expect("concurrent checkpoint advance hydrates");
    assert_eq!(worker.store_ref().requested_min_seqs, vec![2]);
    assert_eq!(hydrated.revision, 5);
    assert_eq!(hydrated.checkpoint_seq, 4);
    assert_eq!(hydrated.entry_count, 5);
    assert_eq!(hydrated.chain_hash, chain5);
}

#[test]
fn hydrate_service_fails_closed_on_unexpected_journal_rows_for_absent_empty_and_legacy_heads() {
    let unexpected = vec![JournalEntry {
        sequence: 1,
        payload: b"orphan".to_vec(),
    }];

    // 1. Absent head with orphaned journal rows fails closed and queries min_sequence = 0.
    let mut w_absent = LifecycleWorker::new(HydrationStubStore {
        load_head: None,
        journal_result: Err(StorageFailure::Corrupted),
        requested_min_seqs: Vec::new(),
    });
    assert!(matches!(
        w_absent.hydrate_service(),
        Err(LifecycleError::Store(StorageFailure::Corrupted))
    ));
    assert_eq!(w_absent.store_ref().requested_min_seqs, vec![0]);

    // 2. Empty journal head (entry_count = 0) with unexpected journal rows fails closed.
    let empty_head = StateSnapshot {
        revision: 0,
        fence: FenceToken::new(1),
        bytes: encode_lifecycle_journal_head(0, 0, [0u8; 48]),
    };
    let mut w_empty = LifecycleWorker::new(HydrationStubStore {
        load_head: Some(empty_head.clone()),
        journal_result: Ok(Some(JournalSnapshot {
            head: empty_head,
            entries: unexpected.clone(),
        })),
        requested_min_seqs: Vec::new(),
    });
    assert!(matches!(
        w_empty.hydrate_service(),
        Err(LifecycleError::Store(StorageFailure::Corrupted))
    ));
    assert_eq!(w_empty.store_ref().requested_min_seqs, vec![0]);

    // 3. Legacy snapshot head with unexpected journal rows fails closed.
    let legacy_head = StateSnapshot {
        revision: 1,
        fence: FenceToken::new(1),
        bytes: HostedArchiveService::new().encode_state_snapshot().unwrap(),
    };
    let mut w_legacy = LifecycleWorker::new(HydrationStubStore {
        load_head: Some(legacy_head.clone()),
        journal_result: Ok(Some(JournalSnapshot {
            head: legacy_head,
            entries: unexpected,
        })),
        requested_min_seqs: Vec::new(),
    });
    assert!(matches!(
        w_legacy.hydrate_service(),
        Err(LifecycleError::Store(StorageFailure::Corrupted))
    ));
    assert_eq!(w_legacy.store_ref().requested_min_seqs, vec![0]);
}
