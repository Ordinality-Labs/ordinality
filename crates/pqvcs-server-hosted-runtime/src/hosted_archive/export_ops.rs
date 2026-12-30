use std::collections::{BTreeMap, BTreeSet};

use crate::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::HostedArchiveStore;
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use super::delta::HostedArchiveDelta;
use super::package_codec::{decode_archive_package, encode_export_package, export_input_digest};
use super::snapshot_codec::{decode_state_snapshot, encode_state_snapshot};
use super::types::{
    checked_u64_add, u64_len, ArchiveRestoreReport, CancellationReceipt, CancellationState,
    DeletionMarker, DeletionReport, EntryState, ExportArtifact, ExportReceipt, ExportRecord,
    HostedArchiveError, HostedArchiveService,
};
use super::{MAX_EXPORT_AGGREGATE_BYTES, MAX_EXPORT_OBJECTS, MAX_SELECTED_PROOFS_PER_EXPORT};

impl HostedArchiveService {
    /// Creates a frozen immutable export inventory for selected proof IDs.
    /// Reads only the selected proof packages from `store`, verifies each
    /// package against its committed SHA-384 digest, assembles the export
    /// package, and publishes the export blob to `store` before updating
    /// metadata.
    #[allow(clippy::too_many_arguments)]
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &BTreeSet<[u8; 48]>,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ExportArtifact>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::ExportEvidence)
            || self.cancelled(scope, now_ms)
        {
            return Ok(HostOutcome::DenyScope);
        }
        if proof_ids.is_empty() || proof_ids.len() > MAX_SELECTED_PROOFS_PER_EXPORT {
            return Err(HostedArchiveError::ResourceLimit(
                "selected proofs per export",
            ));
        }
        let input_digest = export_input_digest(scope, proof_ids)?;
        let scope_entries = self.entries.get(scope);
        if let Some(record) = self
            .exports
            .get(scope)
            .and_then(|exports| exports.get(request_id.as_bytes()))
        {
            if record.input_digest != input_digest {
                return Ok(HostOutcome::Conflict);
            }
            for proof_id in proof_ids {
                if self.marker_expired(scope, proof_id) {
                    return Ok(HostOutcome::RetentionExpired);
                }
                let Some(entry) = scope_entries.and_then(|entries| entries.get(proof_id)) else {
                    return Ok(HostOutcome::Incomplete);
                };
                if Self::entry_expired(entry, now_ms) {
                    return Ok(HostOutcome::RetentionExpired);
                }
                if entry.state == EntryState::Pending {
                    return Ok(HostOutcome::Indeterminate);
                }
            }
            let Ok(bytes) = store.read_export_package(scope, &record.receipt.export_digest) else {
                return Ok(HostOutcome::Incomplete);
            };
            if sha384(&bytes) != record.receipt.export_digest {
                return Ok(HostOutcome::Incomplete);
            }
            return Ok(HostOutcome::InertRetry(ExportArtifact {
                receipt: record.receipt.clone(),
                bytes,
            }));
        }
        let mut sets = Vec::new();
        let mut aggregate_bytes = 0_u64;
        let mut object_count = 0_usize;
        let mut portable_names = BTreeSet::new();
        for proof_id in proof_ids {
            if self.marker_expired(scope, proof_id) {
                return Ok(HostOutcome::RetentionExpired);
            }
            let Some(entry) = scope_entries.and_then(|entries| entries.get(proof_id)) else {
                return Ok(HostOutcome::Incomplete);
            };
            if Self::entry_expired(entry, now_ms) {
                return Ok(HostOutcome::RetentionExpired);
            }
            if entry.state == EntryState::Pending {
                return Ok(HostOutcome::Indeterminate);
            }
            let Ok(package) = store.read_published_package(scope, proof_id) else {
                return Ok(HostOutcome::Incomplete);
            };
            if sha384(&package) != entry.package_digest {
                return Ok(HostOutcome::Incomplete);
            }
            let Ok(proof) = decode_archive_package(&package) else {
                return Ok(HostOutcome::Incomplete);
            };
            if proof.scope != *scope
                || proof.proof_id != *proof_id
                || proof.inventory_revision != entry.receipt.inventory_revision
                || proof.expires_at_ms != entry.expires_at_ms
            {
                return Ok(HostOutcome::Incomplete);
            }
            object_count = object_count
                .checked_add(proof.objects.len())
                .ok_or(HostedArchiveError::ResourceLimit("export object count"))?;
            for object in &proof.objects {
                if !portable_names.insert(object.name.to_ascii_lowercase()) {
                    return Err(HostedArchiveError::MalformedInput("duplicate object name"));
                }
                aggregate_bytes = checked_u64_add(
                    aggregate_bytes,
                    u64_len(object.bytes.len())?,
                    "export aggregate bytes",
                )?;
            }
            sets.push(proof);
        }
        if object_count > MAX_EXPORT_OBJECTS {
            return Err(HostedArchiveError::ResourceLimit("export object count"));
        }
        if aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
            return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
        }
        let revision = self
            .inventory_revisions
            .get(scope)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        let bytes = encode_export_package(revision, &sets)?;
        let export_digest = sha384(&bytes);
        match store.publish_export_no_replace(scope, &export_digest, &bytes) {
            Ok(true) => {}
            Ok(false) | Err(StorageFailure::AlreadyExists) => return Ok(HostOutcome::Conflict),
            Err(StorageFailure::BoundsExceeded) => {
                return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
            }
            Err(_) => return Ok(HostOutcome::Unavailable),
        }
        self.inventory_revisions.insert(scope.clone(), revision);
        let receipt = ExportReceipt {
            export_revision: revision,
            proof_ids: proof_ids.iter().copied().collect(),
            aggregate_bytes,
            object_count,
            export_digest,
        };
        let artifact = ExportArtifact {
            receipt: receipt.clone(),
            bytes,
        };
        self.exports.entry(scope.clone()).or_default().insert(
            request_id.as_bytes().to_vec(),
            ExportRecord {
                input_digest,
                receipt: receipt.clone(),
            },
        );
        self.index_export(scope, request_id.as_bytes(), &receipt.proof_ids);
        self.record_mutation(scope, "archive-export");
        self.record_delta(HostedArchiveDelta::CreateExport {
            scope: scope.clone(),
            request_id: request_id.as_bytes().to_vec(),
            input_digest,
            receipt,
        });
        Ok(HostOutcome::Accepted(artifact))
    }

    /// Downloads a frozen export. Grants, cancellation cutoff and expiry are
    /// rechecked from metadata on every download before reading and
    /// SHA-384-verifying only the requested export blob from `store`.
    pub fn download_export(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> HostOutcome<ExportArtifact> {
        if !scope_service.authorized(caller, scope, HostedOperation::ExportEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return HostOutcome::DenyScope;
        }
        let Some(record) = self
            .exports
            .get(scope)
            .and_then(|exports| exports.get(request_id.as_bytes()))
        else {
            return HostOutcome::Incomplete;
        };
        let scope_entries = self.entries.get(scope);
        for proof_id in &record.receipt.proof_ids {
            if self.marker_expired(scope, proof_id) {
                return HostOutcome::RetentionExpired;
            }
            if let Some(entry) = scope_entries.and_then(|entries| entries.get(proof_id))
                && Self::entry_expired(entry, now_ms)
            {
                return HostOutcome::RetentionExpired;
            }
        }
        let Ok(bytes) = store.read_export_package(scope, &record.receipt.export_digest) else {
            return HostOutcome::Incomplete;
        };
        if sha384(&bytes) != record.receipt.export_digest {
            return HostOutcome::Incomplete;
        }
        HostOutcome::InertRetry(ExportArtifact {
            receipt: record.receipt.clone(),
            bytes,
        })
    }

    /// Cancels paid hosted evidence work while preserving only the disclosed
    /// post-cancellation export/read window.
    pub fn cancel_service(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::ChangeRetention) {
            return Ok(HostOutcome::DenyScope);
        }
        if let Some(existing) = self.cancellations.get(scope) {
            let receipt = CancellationReceipt {
                cancelled_at_ms: existing.cancelled_at_ms,
                export_cutoff_ms: existing.export_cutoff_ms,
            };
            return Ok(HostOutcome::InertRetry(receipt));
        }
        let terms = scope_service
            .retention_terms(scope)
            .ok_or(HostedArchiveError::MalformedInput("retention terms"))?;
        let cutoff = now_ms.checked_add(terms.cancellation_export_ms).ok_or(
            HostedArchiveError::ResourceLimit("cancellation export cutoff"),
        )?;
        let state = CancellationState {
            cancelled_at_ms: now_ms,
            export_cutoff_ms: cutoff,
        };
        self.cancellations.insert(scope.clone(), state);
        self.record_mutation(scope, "archive-cancel");
        self.record_delta(HostedArchiveDelta::CancelService {
            scope: scope.clone(),
            cancelled_at_ms: now_ms,
            export_cutoff_ms: cutoff,
        });
        Ok(HostOutcome::Accepted(CancellationReceipt {
            cancelled_at_ms: now_ms,
            export_cutoff_ms: cutoff,
        }))
    }

    /// Runs the service-owner expiry deletion job at explicit logical time.
    /// Expiry is inclusive: exactly `expires_at_ms` is still readable, while
    /// one millisecond later is expired.
    pub fn run_deletion_job(
        &mut self,
        scope: &HostedScope,
        now_ms: u64,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<DeletionReport, HostedArchiveError> {
        let expired = self.expired_entries_for_scope(scope, now_ms);
        let mut purged = Vec::with_capacity(expired.len());
        let mut purged_proofs_meta = Vec::with_capacity(expired.len());
        for (proof_id, expires_at_ms) in expired {
            store.delete_package(scope, &proof_id)?;
            let remove_entry_scope = if let Some(scope_entries) = self.entries.get_mut(scope) {
                scope_entries.remove(&proof_id);
                scope_entries.is_empty()
            } else {
                false
            };
            if remove_entry_scope {
                self.entries.remove(scope);
            }
            self.unindex_entry(scope, proof_id, expires_at_ms);
            self.remove_pending_entry(scope, proof_id);
            self.pending_intakes.remove(&(scope.clone(), proof_id));
            self.deletion_markers.insert(
                (scope.clone(), proof_id),
                DeletionMarker {
                    expires_at_ms,
                    deleted_at_ms: now_ms,
                },
            );
            purged.push(proof_id);
            purged_proofs_meta.push((proof_id, expires_at_ms));
        }
        let mut purged_exports = 0_usize;
        if !purged.is_empty() {
            let invalidated_exports = self.invalidated_exports_for_proofs(scope, &purged);
            for (_, export_digest) in &invalidated_exports {
                store.delete_export_package(scope, export_digest)?;
                self.legacy_v1_exports
                    .remove(&(scope.clone(), *export_digest));
            }
            let mut purged_export_requests = Vec::with_capacity(invalidated_exports.len());
            let mut removed_exports = Vec::with_capacity(invalidated_exports.len());
            let remove_export_scope = if let Some(scope_exports) = self.exports.get_mut(scope) {
                for (req_id, _) in &invalidated_exports {
                    if let Some(removed) = scope_exports.remove(req_id) {
                        purged_exports = purged_exports.saturating_add(1);
                        purged_export_requests.push(req_id.clone());
                        removed_exports.push((req_id.clone(), removed.receipt.proof_ids));
                    }
                }
                scope_exports.is_empty()
            } else {
                false
            };
            if remove_export_scope {
                self.exports.remove(scope);
            }
            for (req_id, proof_ids) in &removed_exports {
                self.unindex_export(scope, req_id, proof_ids);
            }
            self.record_mutation(scope, "archive-expiry-delete");
            self.record_delta(HostedArchiveDelta::DeletionJob {
                scope: scope.clone(),
                deleted_at_ms: now_ms,
                purged_proofs: purged_proofs_meta,
                purged_export_requests,
            });
        }
        Ok(DeletionReport {
            purged_proof_ids: purged,
            purged_exports,
        })
    }

    /// Restores a cloned backup while preserving every current deletion
    /// tombstone and cancellation fact. Expiry is evaluated before the restored
    /// service can serve data; inconsistent retention pins fail closed.
    pub fn restore_from_snapshot(
        &mut self,
        mut backup: Self,
        now_ms: u64,
    ) -> Result<ArchiveRestoreReport, HostedArchiveError> {
        for entry in backup.entries.values().flat_map(BTreeMap::values) {
            let retention_ms = entry.expires_at_ms.saturating_sub(entry.intake_time_ms);
            let expected = entry
                .intake_time_ms
                .checked_add(retention_ms)
                .ok_or(HostedArchiveError::Restore("retention overflow"))?;
            if expected != entry.expires_at_ms {
                return Err(HostedArchiveError::Restore("expiry pin mismatch"));
            }
        }
        let current_markers = self.deletion_markers.clone();
        let current_cancellations = self.cancellations.clone();
        for (key, marker) in current_markers {
            backup.deletion_markers.entry(key).or_insert(marker);
        }
        for (scope, cancellation) in current_cancellations {
            backup.cancellations.entry(scope).or_insert(cancellation);
        }
        let restored_entries = backup.entries.values().map(BTreeMap::len).sum();
        let expired_entries = backup
            .entries
            .values()
            .flat_map(BTreeMap::values)
            .filter(|entry| Self::entry_expired(entry, now_ms))
            .count();
        let deletion_markers_preserved = backup.deletion_markers.len();
        backup.rebuild_secondary_indexes();
        *self = backup;
        Ok(ArchiveRestoreReport {
            restored_entries,
            expired_entries,
            deletion_markers_preserved,
        })
    }

    /// Encodes the complete reducer state in a deterministic bounded record.
    /// The byte format is authoritative adapter state; it is not proof evidence
    /// and is never accepted as a substitute for verification of archived PCCs.
    pub fn encode_state_snapshot(&self) -> Result<Vec<u8>, HostedArchiveError> {
        encode_state_snapshot(self)
    }

    /// Decodes a complete reducer snapshot. Every map key is unique, package
    /// digests and inventory facts are recomputed, and export inventory is
    /// strictly decoded before the state can be used.
    pub fn decode_state_snapshot(bytes: &[u8]) -> Result<Self, HostedArchiveError> {
        decode_state_snapshot(bytes)
    }
}
