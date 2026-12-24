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
