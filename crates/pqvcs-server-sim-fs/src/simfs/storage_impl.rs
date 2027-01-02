//! Trait implementations and test-inspection helpers for [`super::SimFs`].

use std::sync::Arc;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_hosted::physical_disposal::PhysicalDisposalFs;
use pqvcs_server_proofs::floor_custody::FloorStorageFs;

use super::SimFs;
use crate::storage::SimStorageOperation;

impl SimFs {
    /// Total payload bytes returned by `read_at`.
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Total payload bytes written by `create_exclusive` and `publish`.
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn list_prefix_impl(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.fault(SimStorageOperation::ListPrefix)?;
        Self::increment(&mut self.counts.list_prefix);
        let mut out = Vec::new();
        for path in self.volatile.range(prefix..).map(|(path, _)| path) {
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

    fn unlink_expected_impl(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.fault(SimStorageOperation::Unlink)?;
        Self::increment(&mut self.counts.unlink);
        Self::check_file_path(path)?;
        let Some(current) = self.volatile.get(path) else {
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
        self.volatile.remove(path);
        self.mark_dirty(path);
        Ok(())
    }
}

impl SeamAdapter for SimFs {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl StorageFs for SimFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.begin_operation();
        let result = self.read_at_impl(path, offset, buf);
        self.end_operation();
        result
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.begin_operation();
        let result = self.stat_impl(path);
        self.end_operation();
        result
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.create_exclusive_impl(path, bytes);
        self.end_operation();
        result
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.begin_operation();
        let result = self.publish_impl(path, bytes, mode);
        self.end_operation();
        result
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.sync_dir_impl(path);
        self.end_operation();
        result
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.begin_operation();
        let result = self.list_prefix_impl(prefix, max_entries);
        self.end_operation();
        result
    }
}

impl PhysicalDisposalFs for SimFs {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.begin_operation();
        let result = self.unlink_expected_impl(path, generation, fence);
        self.end_operation();
        result
    }
}

impl FloorStorageFs for SimFs {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.metadata_reads
            .set(self.metadata_reads.get().saturating_add(1));
        self.volatile_metadata(path).ok_or(StorageFailure::NotFound)
    }
}

impl SimFs {
    /// Test-only helper: returns `true` when all crash-recording buffers are cleared.
    #[doc(hidden)]
    pub const fn test_recording_buffers_cleared(&self) -> bool {
        self.crash_enumeration.is_none()
            && self.crash_plan.is_none()
            && self.crash_capture.is_none()
    }

    /// Test-only helper: clones the shared `Arc<[u8]>` handle for a durable entry.
    #[doc(hidden)]
    pub fn test_durable_bytes_arc(&self, path: &StoragePath) -> Option<Arc<[u8]>> {
        self.durable.get(path).map(|entry| Arc::clone(&entry.bytes))
    }

    /// Test-only helper: clones the shared `Arc<[u8]>` handle for a volatile entry.
    #[doc(hidden)]
    pub fn test_volatile_bytes_arc(&self, path: &StoragePath) -> Option<Arc<[u8]>> {
        self.volatile
            .get(path)
            .map(|entry| Arc::clone(&entry.bytes))
    }

    /// Test-only helper: returns `true` when `file` is tracked as dirty under `dir`.
    #[doc(hidden)]
    pub fn test_is_dirty(&self, dir: &StoragePath, file: &StoragePath) -> bool {
        self.dirty_by_dir
            .get(dir)
            .is_some_and(|set| set.contains(file))
    }

    /// Test-only helper: returns `true` when `dir` has any tracked dirty entries.
    #[doc(hidden)]
    pub fn test_has_dirty_dir(&self, dir: &StoragePath) -> bool {
        self.dirty_by_dir.contains_key(dir)
    }

    /// Test-only helper: returns `true` when no dirty directory entries are tracked.
    #[doc(hidden)]
    pub fn test_dirty_is_empty(&self) -> bool {
        self.dirty_by_dir.is_empty()
    }

    /// Test-only helper: returns the current post-crash state epoch counter.
    #[doc(hidden)]
    pub const fn test_post_crash_state_epoch(&self) -> u64 {
        self.post_crash_state_epoch
    }

    /// Test-only helper: clones this simulator without active crash-recording state.
    #[doc(hidden)]
    pub fn test_clone_without_crash_recording(&self) -> Self {
        self.clone_without_crash_recording()
    }
}
