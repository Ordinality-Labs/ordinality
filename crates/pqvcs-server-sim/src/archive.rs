//! Deterministic in-memory hosted archive store with fault injection.
//!
//! The simulator implements the exact staged-publication trait boundary used
//! by `pqvcs-server-core::hosted_archive`. It performs no network, filesystem,
//! clock or process-global access. Tests clone it for backup/restore and inject
//! one controlled failure at a time to distinguish pre-publication
//! unavailability from post-publication indeterminacy.

use std::collections::BTreeMap;

use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::HostedArchiveStore;
use pqvcs_server_core::hosted_enrollment::HostedScope;

/// Archive storage operation selected for deterministic fault injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SimArchiveOperation {
    /// Stage complete package bytes.
    Stage,
    /// Flush staged package bytes.
    SyncStaged,
    /// Independently reread staged package bytes.
    ReadStaged,
    /// Atomic no-replace publication.
    Publish,
    /// Flush the parent namespace entry.
    SyncParent,
    /// Independently reread the published package.
    ReadPublished,
    /// Expiry deletion.
    Delete,
    /// Atomic no-replace export publication.
    PublishExport,
    /// Independent read of a published export package.
    ReadExport,
    /// Expiry deletion of an export package.
    DeleteExport,
}

/// Operation counts observed at the archive-store boundary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimArchiveCounts {
    /// Stage calls.
    pub stage: u64,
    /// Staged-data synchronization calls.
    pub sync_staged: u64,
    /// Staged reread calls.
    pub read_staged: u64,
    /// No-replace publication calls.
    pub publish: u64,
    /// Parent synchronization calls.
    pub sync_parent: u64,
    /// Published reread calls.
    pub read_published: u64,
    /// Expiry deletion calls.
    pub delete: u64,
    /// Export publication calls.
    pub publish_export: u64,
    /// Export read calls.
    pub read_export: u64,
    /// Export deletion calls.
    pub delete_export: u64,
}

impl SimArchiveCounts {
    fn increment(&mut self, operation: SimArchiveOperation) {
        match operation {
            SimArchiveOperation::Stage => self.stage = self.stage.saturating_add(1),
            SimArchiveOperation::SyncStaged => {
                self.sync_staged = self.sync_staged.saturating_add(1);
            }
            SimArchiveOperation::ReadStaged => {
                self.read_staged = self.read_staged.saturating_add(1);
            }
            SimArchiveOperation::Publish => self.publish = self.publish.saturating_add(1),
            SimArchiveOperation::SyncParent => {
                self.sync_parent = self.sync_parent.saturating_add(1);
            }
            SimArchiveOperation::ReadPublished => {
                self.read_published = self.read_published.saturating_add(1);
            }
            SimArchiveOperation::Delete => self.delete = self.delete.saturating_add(1),
            SimArchiveOperation::PublishExport => {
                self.publish_export = self.publish_export.saturating_add(1);
            }
            SimArchiveOperation::ReadExport => {
                self.read_export = self.read_export.saturating_add(1);
            }
            SimArchiveOperation::DeleteExport => {
                self.delete_export = self.delete_export.saturating_add(1);
            }
        }
    }
}

/// Deterministic staged/published package store. Cloning a value is the
/// complete test backup used by restore scenarios.
#[derive(Debug, Clone, Default)]
pub struct SimArchiveStore {
    staged: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    published: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    exports: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    faults: BTreeMap<SimArchiveOperation, StorageFailure>,
    counts: SimArchiveCounts,
}

impl SimArchiveStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs or replaces one deterministic fault.
    pub fn inject_failure(&mut self, operation: SimArchiveOperation, failure: StorageFailure) {
        self.faults.insert(operation, failure);
    }

    /// Clears one deterministic fault.
    pub fn clear_failure(&mut self, operation: SimArchiveOperation) {
        self.faults.remove(&operation);
    }

    /// Counts operations after fault pre-dispatch checks.
    pub fn counts(&self) -> SimArchiveCounts {
        self.counts
    }

    /// Whether a published package exists. Test observation only.
    pub fn is_published(&self, scope: &HostedScope, proof_id: [u8; 48]) -> bool {
        self.published.contains_key(&(scope.clone(), proof_id))
    }

    /// Exact published package bytes. Test observation only.
    pub fn published_bytes(&self, scope: &HostedScope, proof_id: [u8; 48]) -> Option<&[u8]> {
        self.published
            .get(&(scope.clone(), proof_id))
            .map(Vec::as_slice)
    }

    /// Mutable access to published package bytes for tamper-detection tests.
    pub fn published_bytes_mut(
        &mut self,
        scope: &HostedScope,
        proof_id: [u8; 48],
    ) -> Option<&mut Vec<u8>> {
        self.published.get_mut(&(scope.clone(), proof_id))
    }

    /// Whether a published export package exists. Test observation only.
    pub fn is_export_published(&self, scope: &HostedScope, export_digest: [u8; 48]) -> bool {
        self.exports.contains_key(&(scope.clone(), export_digest))
    }

    /// Exact published export package bytes. Test observation only.
    pub fn export_bytes(&self, scope: &HostedScope, export_digest: [u8; 48]) -> Option<&[u8]> {
        self.exports
            .get(&(scope.clone(), export_digest))
            .map(Vec::as_slice)
    }

    /// Mutable access to published export bytes for tamper-detection tests.
    pub fn export_bytes_mut(
        &mut self,
        scope: &HostedScope,
        export_digest: [u8; 48],
    ) -> Option<&mut Vec<u8>> {
        self.exports.get_mut(&(scope.clone(), export_digest))
    }

    /// Restores this store from a cloned snapshot.
    pub fn restore_snapshot(&mut self, snapshot: Self) {
        *self = snapshot;
    }

    fn fault(&mut self, operation: SimArchiveOperation) -> Result<(), StorageFailure> {
        if let Some(failure) = self.faults.get(&operation) {
            return Err(*failure);
        }
        self.counts.increment(operation);
        Ok(())
    }
}

impl HostedArchiveStore for SimArchiveStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.fault(SimArchiveOperation::Stage)?;
        self.staged
            .insert((scope.clone(), *proof_id), bytes.to_vec());
        Ok(())
    }

    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.fault(SimArchiveOperation::SyncStaged)?;
        if self.staged.contains_key(&(scope.clone(), *proof_id)) {
            Ok(())
        } else {
            Err(StorageFailure::NotFound)
        }
    }

    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.fault(SimArchiveOperation::ReadStaged)?;
        self.staged
            .get(&(scope.clone(), *proof_id))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }

    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.fault(SimArchiveOperation::Publish)?;
        let key = (scope.clone(), *proof_id);
        if let Some(existing) = self.published.get(&key) {
            return Ok(existing == bytes);
        }
        self.published.insert(key, bytes.to_vec());
        Ok(true)
    }

    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.fault(SimArchiveOperation::SyncParent)?;
        if self.published.contains_key(&(scope.clone(), *proof_id)) {
            Ok(())
        } else {
            Err(StorageFailure::NotFound)
        }
    }

    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.fault(SimArchiveOperation::ReadPublished)?;
        self.published
            .get(&(scope.clone(), *proof_id))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }

    fn delete_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.fault(SimArchiveOperation::Delete)?;
        let key = (scope.clone(), *proof_id);
        self.staged.remove(&key);
        self.published.remove(&key);
        Ok(())
    }

    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.fault(SimArchiveOperation::PublishExport)?;
        let key = (scope.clone(), *export_digest);
        if let Some(existing) = self.exports.get(&key) {
            return Ok(existing == bytes);
        }
        self.exports.insert(key, bytes.to_vec());
        Ok(true)
    }

    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.fault(SimArchiveOperation::ReadExport)?;
        self.exports
            .get(&(scope.clone(), *export_digest))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }

    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.fault(SimArchiveOperation::DeleteExport)?;
        self.exports.remove(&(scope.clone(), *export_digest));
        Ok(())
    }
}
