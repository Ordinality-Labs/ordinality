#![cfg(test)]

#[cfg(feature = "postgres")]
use super::journal::LOAD_JOURNAL_FROM_SQL;
use super::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;

struct StubStore(Option<JournalSnapshot>);

impl HostedStateStore for StubStore {
    fn load(&mut self, _: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        unimplemented!()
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
        Ok(self.0.clone())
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

#[test]
fn hosted_state_store_default_load_journal_from_filters_min_sequence() {
    assert!(StubStore(None)
        .load_journal_from(b"s", 10)
        .unwrap()
        .is_none());

    let mut store = StubStore(Some(JournalSnapshot {
        head: StateSnapshot {
            revision: 4,
            fence: FenceToken::new(1),
            bytes: vec![1, 2, 3],
        },
        entries: (1..=4)
            .map(|sequence| JournalEntry {
                sequence,
                payload: vec![sequence as u8],
            })
            .collect(),
    }));
    let filtered = store.load_journal_from(b"s", 3).unwrap().unwrap();
    let seqs: Vec<u64> = filtered.entries.iter().map(|e| e.sequence).collect();
    assert_eq!(seqs, vec![3, 4]);
}

#[cfg(feature = "postgres")]
#[test]
fn load_journal_from_sql_uses_primary_key_range_predicate() {
    assert_eq!(
        LOAD_JOURNAL_FROM_SQL,
        "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 AND sequence >= $3 ORDER BY sequence ASC"
    );
}
