//! Slim read-only archive projection for concurrent export downloads.
//!
//! [`HostedArchiveReadState`] stores only the metadata consulted by
//! [`HostedArchiveService::download_export`]: per-scope proof expiry
//! timestamps, frozen export receipts, scope cancellation cutoffs, and
//! deletion tombstones. After a durable lifecycle commit succeeds, steady-state
//! mutations update the projection in $O(1)$ per [`HostedArchiveDelta`]
//! instead of cloning the full [`HostedArchiveService`].

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use crate::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};

use super::{
    ExportArtifact, ExportReceipt, HostedArchiveDelta, HostedArchiveError, HostedArchiveService,
    HostedArchiveStore, MAX_EXPORT_AGGREGATE_BYTES, MAX_EXPORT_OBJECTS,
    MAX_SELECTED_PROOFS_PER_EXPORT,
};

/// Slim read-only projection of [`HostedArchiveService`] containing only the
/// metadata required to authorize and validate export downloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostedArchiveReadState {
    entry_expiries: BTreeMap<HostedScope, BTreeMap<[u8; 48], u64>>,
    exports: BTreeMap<HostedScope, BTreeMap<Vec<u8>, ExportReceipt>>,
    cancellations: BTreeMap<HostedScope, u64>,
    deletion_markers: BTreeSet<(HostedScope, [u8; 48])>,
}

impl HostedArchiveReadState {
    /// Constructs an empty read-state projection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a slim read-state projection from a hydrated
    /// [`HostedArchiveService`].
    pub fn from_service(service: &HostedArchiveService) -> Self {
        let mut entry_expiries = BTreeMap::new();
        for (scope, scope_entries) in &service.entries {
            if scope_entries.is_empty() {
                continue;
            }
            let mut expiries = BTreeMap::new();
            for (&proof_id, entry) in scope_entries {
                expiries.insert(proof_id, entry.expires_at_ms);
            }
            entry_expiries.insert(scope.clone(), expiries);
        }

        let mut exports = BTreeMap::new();
        for (scope, scope_exports) in &service.exports {
            if scope_exports.is_empty() {
                continue;
            }
            let mut receipts = BTreeMap::new();
            for (request_id, record) in scope_exports {
                receipts.insert(request_id.clone(), record.receipt.clone());
            }
            exports.insert(scope.clone(), receipts);
        }

        let mut cancellations = BTreeMap::new();
        for (scope, state) in &service.cancellations {
            cancellations.insert(scope.clone(), state.export_cutoff_ms);
        }

        let deletion_markers = service.deletion_markers.keys().cloned().collect();

        Self {
            entry_expiries,
            exports,
            cancellations,
            deletion_markers,
        }
    }

    /// Applies one deterministic [`HostedArchiveDelta`] incrementally to keep
    /// the projection synchronized with committed [`HostedArchiveService`]
    /// state without full-service cloning.
    pub fn apply_delta(&mut self, delta: &HostedArchiveDelta) -> Result<(), HostedArchiveError> {
        match delta {
            HostedArchiveDelta::RetainStored {
                scope,
                package_digest,
                intake_time_ms,
                expires_at_ms,
                receipt,
                ..
            }
            | HostedArchiveDelta::RetainPending {
                scope,
                package_digest,
                intake_time_ms,
                expires_at_ms,
                receipt,
                ..
            } => {
                if *expires_at_ms < *intake_time_ms {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive retention ordering",
                    ));
                }
                if receipt.inventory_revision == 0
                    || receipt.package_digest != *package_digest
                    || receipt.expires_at_ms != *expires_at_ms
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "archive receipt binding",
                    ));
                }
                if self
                    .deletion_markers
                    .contains(&(scope.clone(), receipt.proof_id))
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "deletion marker resurrection",
                    ));
                }
                self.entry_expiries
                    .entry(scope.clone())
                    .or_default()
                    .insert(receipt.proof_id, *expires_at_ms);
            }
            HostedArchiveDelta::ReconcileArchive { scope, proof_id } => {
                if !self
                    .entry_expiries
                    .get(scope)
                    .is_some_and(|entries| entries.contains_key(proof_id))
                {
                    return Err(HostedArchiveError::MalformedInput(
                        "reconcile missing entry",
                    ));
                }
            }
            HostedArchiveDelta::CreateExport {
                scope,
                request_id,
                receipt,
                ..
            } => {
                if receipt.proof_ids.is_empty()
                    || receipt.proof_ids.len() > MAX_SELECTED_PROOFS_PER_EXPORT
                {
                    return Err(HostedArchiveError::ResourceLimit(
                        "selected proofs per export",
                    ));
                }
                if receipt.aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
                    return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
                }
                if receipt.object_count > MAX_EXPORT_OBJECTS {
                    return Err(HostedArchiveError::ResourceLimit("export object count"));
                }
                if receipt.export_revision == 0 {
                    return Err(HostedArchiveError::MalformedInput(
                        "export inventory revision",
                    ));
                }
                self.exports
                    .entry(scope.clone())
                    .or_default()
                    .insert(request_id.clone(), receipt.clone());
            }
            HostedArchiveDelta::CancelService {
                scope,
                cancelled_at_ms,
                export_cutoff_ms,
            } => {
                if *export_cutoff_ms < *cancelled_at_ms {
                    return Err(HostedArchiveError::MalformedInput("cancellation ordering"));
                }
                self.cancellations.insert(scope.clone(), *export_cutoff_ms);
            }
            HostedArchiveDelta::DeletionJob {
                scope,
                deleted_at_ms,
                purged_proofs,
                purged_export_requests,
            } => {
                for (proof_id, expires_at_ms) in purged_proofs {
                    if *deleted_at_ms <= *expires_at_ms {
                        return Err(HostedArchiveError::MalformedInput(
                            "deletion marker ordering",
                        ));
                    }
                    let remove_entry_scope =
                        if let Some(scope_entries) = self.entry_expiries.get_mut(scope) {
                            scope_entries.remove(proof_id);
                            scope_entries.is_empty()
                        } else {
                            false
                        };
                    if remove_entry_scope {
                        self.entry_expiries.remove(scope);
                    }
                    self.deletion_markers.insert((scope.clone(), *proof_id));
                }
                if !purged_proofs.is_empty() {
                    let remove_export_scope =
                        if let Some(scope_exports) = self.exports.get_mut(scope) {
                            for req_id in purged_export_requests {
                                scope_exports.remove(req_id);
                            }
                            scope_exports.is_empty()
                        } else {
                            false
                        };
                    if remove_export_scope {
                        self.exports.remove(scope);
                    }
                }
            }
        }
        Ok(())
    }

    /// Performs pure in-memory authorization, cancellation cutoff, export
    /// lookup, and proof retention/deletion validation without storage I/O.
    ///
    /// On success, returns `HostOutcome::Accepted(receipt)` cloning only the
    /// single matched [`ExportReceipt`] so callers can release any read lock
    /// before calling [`Self::load_verified_export_artifact`].
    pub fn authorize_export_download(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> HostOutcome<ExportReceipt> {
        if !scope_service.authorized(caller, scope, HostedOperation::ExportEvidence)
            || self
                .cancellations
                .get(scope)
                .is_some_and(|&export_cutoff_ms| now_ms > export_cutoff_ms)
        {
            return HostOutcome::DenyScope;
        }
        let Some(receipt) = self
            .exports
            .get(scope)
            .and_then(|exports| exports.get(request_id.as_bytes()))
        else {
            return HostOutcome::Incomplete;
        };
        let scope_entries = self.entry_expiries.get(scope);
        for proof_id in &receipt.proof_ids {
            if self.deletion_markers.contains(&(scope.clone(), *proof_id)) {
                return HostOutcome::RetentionExpired;
            }
            if let Some(&expires_at_ms) = scope_entries.and_then(|entries| entries.get(proof_id))
                && now_ms > expires_at_ms
            {
                return HostOutcome::RetentionExpired;
            }
        }
        HostOutcome::Accepted(receipt.clone())
    }

    /// Reads and SHA-384-verifies an authorized export blob from `store`,
    /// preserving the exact [`HostedArchiveService::download_export`] tamper
    /// rejection and `HostOutcome::InertRetry` semantics.
    pub fn load_verified_export_artifact(
        scope: &HostedScope,
        receipt: ExportReceipt,
        store: &mut dyn HostedArchiveStore,
    ) -> HostOutcome<ExportArtifact> {
        let Ok(bytes) = store.read_export_package(scope, &receipt.export_digest) else {
            return HostOutcome::Incomplete;
        };
        if sha384(&bytes) != receipt.export_digest {
            return HostOutcome::Incomplete;
        }
        HostOutcome::InertRetry(ExportArtifact { receipt, bytes })
    }

    /// Convenience wrapper that authorizes a download against this projection
    /// and then reads and SHA-384-verifies the export blob from `store`.
    pub fn download_export(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> HostOutcome<ExportArtifact> {
        match self.authorize_export_download(caller, scope, request_id, now_ms, scope_service) {
            HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt) => {
                Self::load_verified_export_artifact(scope, receipt, store)
            }
            HostOutcome::DenyScope => HostOutcome::DenyScope,
            HostOutcome::Incomplete => HostOutcome::Incomplete,
            HostOutcome::RetentionExpired => HostOutcome::RetentionExpired,
            HostOutcome::Conflict => HostOutcome::Conflict,
            HostOutcome::Indeterminate => HostOutcome::Indeterminate,
            HostOutcome::Unavailable => HostOutcome::Unavailable,
        }
    }
}
