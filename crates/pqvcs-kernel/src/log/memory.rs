//! In-memory log storage.
use super::{index_out_of_range, LogStorage, StoredEntry};
use crate::error::KernelError;

/// A log held in memory. Nothing survives the process.
#[derive(Debug, Clone, Default)]
pub struct MemoryLogStorage {
    entries: Vec<StoredEntry>,
}

impl MemoryLogStorage {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }
}

impl LogStorage for MemoryLogStorage {
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        self.entries.push(stored.clone());
        Ok(())
    }

    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        self.entries.reserve(entries.len());
        self.entries.extend(entries.iter().cloned());
        Ok(())
    }

    fn len(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.entries.get(i))
            .cloned()
            .ok_or_else(index_out_of_range)
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        Box::new(self.entries.iter().cloned().map(Ok))
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::log::backend_tests::entry;

    #[test]
    fn append_get_iter_and_len() {
        let mut log = MemoryLogStorage::new();
        assert!(log.is_empty());
        assert_eq!(log.iter().count(), 0);
        let entries: Vec<_> = (0..5).map(entry).collect();
        for (i, e) in entries.iter().enumerate() {
            log.append(e).unwrap();
            assert_eq!(log.len(), i as u64 + 1);
        }
        assert!(!log.is_empty());
        for (i, e) in entries.iter().enumerate() {
            assert_eq!(&log.get(i as u64).unwrap(), e);
        }
        let all: Vec<_> = log.iter().map(Result::unwrap).collect();
        assert_eq!(all, entries);
    }

    #[test]
    fn get_outside_the_log_is_an_error() {
        let mut log = MemoryLogStorage::new();
        assert!(matches!(log.get(0), Err(KernelError::InvalidParams(_))));
        log.append(&entry(1)).unwrap();
        assert!(log.get(0).is_ok());
        for index in [1, 2, u64::MAX] {
            assert!(matches!(log.get(index), Err(KernelError::InvalidParams(_))));
        }
    }

    #[test]
    fn appending_leaves_earlier_entries_unchanged() {
        let mut log = MemoryLogStorage::new();
        log.append(&entry(0)).unwrap();
        let first = log.get(0).unwrap();
        log.append(&entry(0)).unwrap();
        log.append(&entry(1)).unwrap();
        assert_eq!(log.get(0).unwrap(), first);
        assert_eq!(log.len(), 3);
    }
}
