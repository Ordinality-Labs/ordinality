//! Batched expiry deletion execution for [`HostedArchiveService`].

use std::collections::BTreeSet;

use pqvcs_wire::hosted_enrollment::HostedScope;

use super::{
    DeletionMarker, DeletionReport, HostedArchiveDelta, HostedArchiveError, HostedArchiveService,
    HostedArchiveStore,
};

impl HostedArchiveService {
    pub(super) fn run_deletion_job_impl(
        &mut self,
        scope: &HostedScope,
        now_ms: u64,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<DeletionReport, HostedArchiveError> {
        let expired = self.expired_entries_for_scope(scope, now_ms);
        if expired.is_empty() {
            return Ok(DeletionReport {
                purged_proof_ids: Vec::new(),
                purged_exports: 0,
            });
        }
        let proof_ids: Vec<[u8; 48]> = expired.iter().map(|(proof_id, _)| *proof_id).collect();
        let invalidated_exports = self.invalidated_exports_for_proofs(scope, &proof_ids);
        let mut unique_export_digests = Vec::with_capacity(invalidated_exports.len());
        let mut seen_export_digests = BTreeSet::new();
        for (_, export_digest) in &invalidated_exports {
            if seen_export_digests.insert(*export_digest) {
                unique_export_digests.push(*export_digest);
            }
        }

        store.purge_archive_batch(scope, &proof_ids, &unique_export_digests)?;

        let mut purged = Vec::with_capacity(expired.len());
        let mut purged_proofs_meta = Vec::with_capacity(expired.len());
        for (proof_id, expires_at_ms) in expired {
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
        for export_digest in &unique_export_digests {
            self.legacy_v1_exports
                .remove(&(scope.clone(), *export_digest));
        }
        let mut purged_exports = 0_usize;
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
        Ok(DeletionReport {
            purged_proof_ids: purged,
            purged_exports,
        })
    }
}
