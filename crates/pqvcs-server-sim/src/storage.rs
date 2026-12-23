//! Deterministic in-memory [`StorageFs`] implementation.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;
use pqvcs_server_proofs::floor_custody::FloorStorageFs;

/// Storage operation selector used for deterministic fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SimStorageOperation {
    /// Random-access read.
    ReadAt,
    /// Compare-and-publish metadata read.
    Stat,
    /// Exclusive create.
    CreateExclusive,
    /// Atomic publish.
    Publish,
    /// Directory synchronization.
    SyncDir,
    /// Bounded prefix listing.
    ListPrefix,
    /// Atomic compare-and-unlink used only by the physical-disposal owner.
    Unlink,
}

/// Operation counters exposed for negative tests that must prove no dispatch happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SimStorageCounts {
    /// `read_at` calls that reached the simulator.
    pub read_at: u64,
    /// `stat` calls that reached the simulator.
    pub stat: u64,
    /// `create_exclusive` calls that reached the simulator.
    pub create_exclusive: u64,
    /// `publish` calls that reached the simulator.
    pub publish: u64,
    /// `sync_dir` calls that reached the simulator.
    pub sync_dir: u64,
    /// `list_prefix` calls that reached the simulator.
    pub list_prefix: u64,
    /// `unlink_expected` calls that reached the simulator.
    pub unlink: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SimFile {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

/// A deterministic in-memory filesystem with atomic compare-and-publish
/// semantics. It uses only `BTreeMap` and `BTreeSet`.
#[derive(Debug, Clone, Default)]
pub struct SimStorageFs {
    files: BTreeMap<StoragePath, SimFile>,
    synced_dirs: BTreeSet<StoragePath>,
    faults: BTreeMap<SimStorageOperation, StorageFailure>,
    counts: SimStorageCounts,
    next_create_fences: BTreeMap<StoragePath, u64>,
}

impl SimStorageFs {
    /// Creates an empty simulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a deterministic failure returned before one operation type is performed.
    /// Reinstalling the same operation replaces the previous failure.
    pub fn inject_failure(&mut self, operation: SimStorageOperation, failure: StorageFailure) {
        self.faults.insert(operation, failure);
    }

    /// Clears one injected failure.
    pub fn clear_failure(&mut self, operation: SimStorageOperation) {
        self.faults.remove(&operation);
    }

    /// Counts calls that crossed the simulator boundary after injected pre-faults.
    pub fn counts(&self) -> SimStorageCounts {
        self.counts
    }

    /// Reads a whole object for assertions. This is test observation, not part
    /// of the production storage contract.
    pub fn file_bytes(&self, path: &StoragePath) -> Option<&[u8]> {
        self.files.get(path).map(|file| file.bytes.as_slice())
    }

    /// Generation and fence metadata for assertions.
    pub fn metadata(&self, path: &StoragePath) -> Option<(u64, FenceToken)> {
        self.files
            .get(path)
            .map(|file| (file.generation, file.fence))
    }

    /// Whether a directory has been synchronized.
    pub fn dir_was_synced(&self, path: &StoragePath) -> bool {
        self.synced_dirs.contains(path)
    }

    fn fresh_create_fence(&mut self, path: &StoragePath) -> Result<FenceToken, StorageFailure> {
        let next = self.next_create_fences.get(path).copied().unwrap_or(0);
        let fence = FenceToken::new(next);
        let incremented = next
            .checked_add(1)
            .ok_or(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::CapacityExceeded,
            )))?;
        self.next_create_fences.insert(path.clone(), incremented);
        Ok(fence)
    }

    fn fault(&self, operation: SimStorageOperation) -> Result<(), StorageFailure> {
        if let Some(failure) = self.faults.get(&operation) {
            Err(*failure)
        } else {
            Ok(())
        }
    }

    fn check_file_path(path: &StoragePath) -> Result<(), StorageFailure> {
        if path.is_root() {
            Err(StorageFailure::InvalidPath)
        } else {
            Ok(())
        }
    }

    fn increment(count: &mut u64) {
        *count = count.saturating_add(1);
    }
}

impl SeamAdapter for SimStorageFs {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl StorageFs for SimStorageFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.fault(SimStorageOperation::ReadAt)?;
        Self::increment(&mut self.counts.read_at);
        Self::check_file_path(path)?;
        let Some(file) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > file.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let available = file.bytes.len().saturating_sub(start);
        let count = available.min(buf.len());
        let end = start.checked_add(count).ok_or(StorageFailure::OutOfRange)?;
        let Some(source) = file.bytes.get(start..end) else {
            return Err(StorageFailure::OutOfRange);
        };
        let Some(destination) = buf.get_mut(..count) else {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        };
        destination.copy_from_slice(source);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.fault(SimStorageOperation::Stat)?;
        Self::increment(&mut self.counts.stat);
        Self::check_file_path(path)?;
        let Some(file) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: file.generation,
            fence: file.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::CreateExclusive)?;
        Self::increment(&mut self.counts.create_exclusive);
        Self::check_file_path(path)?;
        if self.files.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        let fence = self.fresh_create_fence(path)?;
        self.files.insert(
            path.clone(),
            SimFile {
                bytes: bytes.to_vec(),
                generation: 0,
                fence,
            },
        );
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.fault(SimStorageOperation::Publish)?;
        Self::increment(&mut self.counts.publish);
        Self::check_file_path(path)?;
        match mode {
            PublishMode::NoReplace => {
                if self.files.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                let receipt = PublishReceipt {
                    generation: 0,
                    fence: self.fresh_create_fence(path)?,
                };
                self.files.insert(
                    path.clone(),
                    SimFile {
                        bytes: bytes.to_vec(),
                        generation: receipt.generation,
                        fence: receipt.fence,
                    },
                );
                Ok(receipt)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some(current) = self.files.get(path) else {
                    return Err(StorageFailure::NotFound);
                };
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence.get(),
                    });
                }
                let next_generation =
                    current
                        .generation
                        .checked_add(1)
                        .ok_or(StorageFailure::Backend(BackendError::new(
                            BackendErrorKind::CapacityExceeded,
                        )))?;
                // The successful compare-and-publish rotates the fence. An old
                // holder therefore cannot replay the same generation/fence pair
                // after losing the object, even if it retries the exact request.
                let receipt = PublishReceipt {
                    generation: next_generation,
                    fence: self.fresh_create_fence(path)?,
                };
                self.files.insert(
                    path.clone(),
                    SimFile {
                        bytes: bytes.to_vec(),
                        generation: receipt.generation,
                        fence: receipt.fence,
                    },
                );
                Ok(receipt)
            }
        }
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::SyncDir)?;
        Self::increment(&mut self.counts.sync_dir);
        self.synced_dirs.insert(path.clone());
        Ok(())
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.fault(SimStorageOperation::ListPrefix)?;
        Self::increment(&mut self.counts.list_prefix);
        let mut out = Vec::new();
        for path in self.files.range(prefix..).map(|(path, _)| path) {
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

impl PhysicalDisposalFs for SimStorageFs {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::Unlink)?;
        Self::increment(&mut self.counts.unlink);
        Self::check_file_path(path)?;
        let Some(current) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        if current.generation != generation {
            return Err(StorageFailure::GenerationMismatch {
                expected: generation,
                actual: current.generation,
            });
        }
        if current.fence != fence {
            return Err(StorageFailure::FenceMismatch {
                expected: fence.get(),
                actual: current.fence.get(),
            });
        }
        self.files.remove(path);
        Ok(())
    }
}

impl FloorStorageFs for SimStorageFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.metadata(path).ok_or(StorageFailure::NotFound)
    }
}
