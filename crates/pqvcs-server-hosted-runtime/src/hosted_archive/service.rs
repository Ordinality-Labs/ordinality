use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::HostedArchiveStore;
use pqvcs_server_proofs_change::offline_bundle::ChangeProofBundleIndex;
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use super::delta::HostedArchiveDelta;
use super::direct_encode::encode_archive_package_direct;
use super::input_digest::intake_input_digest;
use super::package_codec::{
    decode_archive_package_with_cached_closure, prepare_proof_set_metadata,
    prevalidate_proof_set_intake, validate_archive_request_budgets, validate_target,
};
use super::types::{
    archive_proof_scope_matches, decode_archive_proof_bundle, u64_len, ArchiveEntry,
    ArchiveReceipt, ArchivedProofSet, EntryState, HostedArchiveError, HostedArchiveService,
    IntakeRecord, ProofSetInput,
};
use super::MAX_OUTSTANDING_ARCHIVE_JOBS;

impl HostedArchiveService {
    /// Constructs an empty reducer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes any export blobs decoded from a legacy v1 snapshot into
    /// `store` so that subsequent v2 commits and downloads do not lose
    /// pre-upgrade exports. No-op for v2 snapshots.
    pub fn migrate_legacy_exports(
        &mut self,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<(), HostedArchiveError> {
        if self.legacy_v1_exports.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.legacy_v1_exports);
        for ((scope, export_digest), bytes) in pending {
            let published = store.publish_export_no_replace(&scope, &export_digest, &bytes)?;
            if !published {
                return Err(HostedArchiveError::Store(StorageFailure::AlreadyExists));
            }
        }
        Ok(())
    }

    /// Scoped mutation count exposed for fixture audit comparison.
    pub fn mutation_count(&self, scope: &HostedScope) -> u64 {
        self.mutation_counts.get(scope).copied().unwrap_or(0)
    }

    /// Metadata-only audit operation names in deterministic order.
    pub fn audit_operations(&self) -> &[String] {
        &self.audit
    }

    #[doc(hidden)]
    pub fn next_revision(&mut self, scope: &HostedScope) -> u64 {
        let next = self
            .inventory_revisions
            .get(scope)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.inventory_revisions.insert(scope.clone(), next);
        next
    }

    pub(super) fn cancellation_cutoff(&self, scope: &HostedScope, now_ms: u64) -> Option<u64> {
        self.cancellations.get(scope).and_then(|state| {
            if now_ms > state.export_cutoff_ms {
                Some(state.export_cutoff_ms)
            } else {
                None
            }
        })
    }

    pub(super) fn cancelled(&self, scope: &HostedScope, now_ms: u64) -> bool {
        self.cancellations
            .get(scope)
            .is_some_and(|state| now_ms >= state.cancelled_at_ms)
    }

    pub(super) fn marker_expired(&self, scope: &HostedScope, proof_id: &[u8; 48]) -> bool {
        self.deletion_markers
            .contains_key(&(scope.clone(), *proof_id))
    }

    pub(super) fn entry_expired(entry: &ArchiveEntry, now_ms: u64) -> bool {
        now_ms > entry.expires_at_ms
    }

    pub(super) fn remove_pending_entry(&mut self, scope: &HostedScope, proof_id: [u8; 48]) {
        let remove_scope = if let Some(pending) = self.pending_entries.get_mut(scope) {
            pending.remove(&proof_id);
            pending.is_empty()
        } else {
            false
        };
        if remove_scope {
            self.pending_entries.remove(scope);
        }
    }

    /// Length of the immutable staged archive package for a stored proof, when
    /// present. This is metadata-only audit state, not proof evidence.
    pub fn archived_package_len(&self, scope: &HostedScope, proof_id: [u8; 48]) -> Option<u64> {
        self.entries
            .get(scope)
            .and_then(|entries| entries.get(&proof_id))
            .map(|entry| entry.package_len)
    }

    /// Expiry and deletion times preserved in a deletion tombstone.
    pub fn deletion_marker_times(
        &self,
        scope: &HostedScope,
        proof_id: [u8; 48],
    ) -> Option<(u64, u64)> {
        self.deletion_markers
            .get(&(scope.clone(), proof_id))
            .map(|marker| (marker.expires_at_ms, marker.deleted_at_ms))
    }

    /// Retains a verified proof set through the complete staged publication
    /// lifecycle. `now_ms` is the logical service clock and is never read here.
    pub fn retain_proof_set(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        let scope = &input.scope;
        if !scope_service.authorized(caller, scope, HostedOperation::WriteEvidence)
            || self.cancelled(scope, now_ms)
        {
            return Ok(HostOutcome::DenyScope);
        }
        validate_target(&input.target)?;
        let bundle = decode_archive_proof_bundle(&input.proof_bytes)?;
        self.retain_proof_set_decoded(
            caller,
            request_id,
            input,
            &bundle,
            now_ms,
            scope_service,
            store,
        )
    }

    /// Retains a verified proof set using an already-decoded proof bundle
    /// index, avoiding duplicate bundle decoding when the caller has already
    /// decoded `input.proof_bytes`.
    #[allow(clippy::too_many_arguments)]
    pub fn retain_proof_set_with_bundle(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        bundle: &ChangeProofBundleIndex,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        let scope = &input.scope;
        if !scope_service.authorized(caller, scope, HostedOperation::WriteEvidence)
            || self.cancelled(scope, now_ms)
        {
            return Ok(HostOutcome::DenyScope);
        }
        validate_target(&input.target)?;
        self.retain_proof_set_decoded(
            caller,
            request_id,
            input,
            bundle,
            now_ms,
            scope_service,
            store,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_proof_set_decoded(
        &mut self,
        _caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        bundle: &ChangeProofBundleIndex,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        let scope = &input.scope;
        if !archive_proof_scope_matches(&bundle.envelope, input)? {
            return Ok(HostOutcome::DenyScope);
        }
        validate_archive_request_budgets(input)?;
        let supplied_closure = prevalidate_proof_set_intake(input, now_ms, scope_service, bundle)?;
        let input_digest = intake_input_digest(input)?;
        let proof_id = bundle.envelope_digest;
        if self.marker_expired(scope, &proof_id) {
            return Ok(HostOutcome::RetentionExpired);
        }
        match self
            .intakes
            .get(scope)
            .and_then(|intakes| intakes.get(request_id.as_bytes()))
        {
            Some(IntakeRecord::Completed {
                input_digest: existing,
                receipt,
            }) if *existing == input_digest => {
                return if now_ms > receipt.expires_at_ms {
                    Ok(HostOutcome::RetentionExpired)
                } else {
                    Ok(HostOutcome::InertRetry(receipt.clone()))
                };
            }
            Some(IntakeRecord::Pending {
                input_digest: existing,
                ..
            }) if *existing == input_digest => return Ok(HostOutcome::Indeterminate),
            Some(_) => return Ok(HostOutcome::Conflict),
            None => {}
        }
        if let Some(existing) = self
            .entries
            .get(scope)
            .and_then(|entries| entries.get(&proof_id))
        {
            return if existing.input_digest == input_digest {
                if Self::entry_expired(existing, now_ms) {
                    Ok(HostOutcome::RetentionExpired)
                } else if existing.state == EntryState::Pending {
                    Ok(HostOutcome::Indeterminate)
                } else {
                    Ok(HostOutcome::InertRetry(existing.receipt.clone()))
                }
            } else {
                Ok(HostOutcome::Conflict)
            };
        }
        let pending_count = self.pending_entries.get(scope).map_or(0, BTreeSet::len);
        if pending_count >= MAX_OUTSTANDING_ARCHIVE_JOBS {
            return Err(HostedArchiveError::ResourceLimit(
                "outstanding archive jobs",
            ));
        }

        let prepared =
            prepare_proof_set_metadata(input, now_ms, scope_service, bundle, supplied_closure)?;
        let previous_revision = self.inventory_revisions.get(scope).copied();
        let revision = self.next_revision(scope);
        let package = encode_archive_package_direct(input, &prepared, revision)?;
        let package_digest = sha384(&package);
        let package_len = u64_len(package.len())?;
        let mut post_publish = false;
        let outcome = (|| {
            store.stage_package(scope, &proof_id, &package)?;
            store.sync_staged_package(scope, &proof_id)?;
            let staged = store.read_staged_package(scope, &proof_id)?;
            if staged != package {
                return Err(StorageFailure::Corrupted);
            }
            post_publish = true;
            let published = store.publish_package_no_replace(scope, &proof_id, &package)?;
            post_publish = published;
            if !published {
                return Err(StorageFailure::AlreadyExists);
            }
            store.sync_package_parent(scope, &proof_id)?;
            let published_bytes = store.read_published_package(scope, &proof_id)?;
            if published_bytes != package {
                return Err(StorageFailure::Corrupted);
            }
            Ok(())
        })();

        let receipt = ArchiveReceipt {
            proof_id,
            proof_digest: prepared.proof_digest,
            inventory_revision: revision,
            package_digest,
            expires_at_ms: prepared.expires_at_ms,
        };
        match outcome {
            Ok(()) => {
                let entry = ArchiveEntry {
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms: prepared.intake_time_ms,
                    expires_at_ms: prepared.expires_at_ms,
                    receipt: receipt.clone(),
                    state: EntryState::Stored,
                    closure_roots: OnceLock::from(prepared.closure_roots),
                };
                self.entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(proof_id, entry);
                self.index_entry(scope, proof_id, prepared.expires_at_ms);
                self.intakes.entry(scope.clone()).or_default().insert(
                    request_id.as_bytes().to_vec(),
                    IntakeRecord::Completed {
                        input_digest,
                        receipt: receipt.clone(),
                    },
                );
                self.record_mutation(scope, "archive-retain");
                self.record_delta(HostedArchiveDelta::RetainStored {
                    scope: scope.clone(),
                    request_id: request_id.as_bytes().to_vec(),
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms: prepared.intake_time_ms,
                    expires_at_ms: prepared.expires_at_ms,
                    receipt: receipt.clone(),
                });
                Ok(HostOutcome::Accepted(receipt))
            }
            Err(StorageFailure::AlreadyExists) => {
                match previous_revision {
                    Some(prev) => {
                        self.inventory_revisions.insert(scope.clone(), prev);
                    }
                    None => {
                        self.inventory_revisions.remove(scope);
                    }
                }
                Ok(HostOutcome::Conflict)
            }
            Err(_failure) if post_publish => {
                let entry = ArchiveEntry {
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms: prepared.intake_time_ms,
                    expires_at_ms: prepared.expires_at_ms,
                    receipt: receipt.clone(),
                    state: EntryState::Pending,
                    closure_roots: OnceLock::from(prepared.closure_roots),
                };
                let intake_key = request_id.as_bytes().to_vec();
                self.entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(proof_id, entry);
                self.index_entry(scope, proof_id, prepared.expires_at_ms);
                self.intakes.entry(scope.clone()).or_default().insert(
                    intake_key.clone(),
                    IntakeRecord::Pending {
                        input_digest,
                        proof_id,
                    },
                );
                self.pending_entries
                    .entry(scope.clone())
                    .or_default()
                    .insert(proof_id);
                self.pending_intakes
                    .entry((scope.clone(), proof_id))
                    .or_default()
                    .insert(intake_key.clone());
                self.record_delta(HostedArchiveDelta::RetainPending {
                    scope: scope.clone(),
                    request_id: intake_key,
                    input_digest,
                    package_digest,
                    package_len,
                    intake_time_ms: prepared.intake_time_ms,
                    expires_at_ms: prepared.expires_at_ms,
                    receipt,
                });
                Ok(HostOutcome::Indeterminate)
            }
            Err(_) => {
                match previous_revision {
                    Some(prev) => {
                        self.inventory_revisions.insert(scope.clone(), prev);
                    }
                    None => {
                        self.inventory_revisions.remove(scope);
                    }
                }
                Ok(HostOutcome::Unavailable)
            }
        }
    }

    /// Reconciles a post-publication indeterminate archive. The parent entry
    /// must synchronize, then the package must be reread and match its pinned
    /// digest before the entry becomes readable.
    pub fn reconcile_archive(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        proof_id: [u8; 48],
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::WriteEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return Ok(HostOutcome::DenyScope);
        }
        if self.marker_expired(scope, &proof_id) {
            return Ok(HostOutcome::RetentionExpired);
        }
        let Some(entry) = self
            .entries
            .get(scope)
            .and_then(|entries| entries.get(&proof_id))
        else {
            return Ok(HostOutcome::Incomplete);
        };
        if Self::entry_expired(entry, now_ms) {
            return Ok(HostOutcome::RetentionExpired);
        }
        if entry.state == EntryState::Stored {
            return Ok(HostOutcome::InertRetry(entry.receipt.clone()));
        }
        if store.sync_package_parent(scope, &proof_id).is_err() {
            return Ok(HostOutcome::Indeterminate);
        }
        let bytes = match store.read_published_package(scope, &proof_id) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(HostOutcome::Indeterminate),
        };
        if sha384(&bytes) != entry.package_digest {
            return Ok(HostOutcome::Indeterminate);
        }
        let receipt = entry.receipt.clone();
        if let Some(entry) = self
            .entries
            .get_mut(scope)
            .and_then(|entries| entries.get_mut(&proof_id))
        {
            entry.state = EntryState::Stored;
        }
        self.remove_pending_entry(scope, proof_id);
        if let Some(intake_keys) = self.pending_intakes.remove(&(scope.clone(), proof_id))
            && let Some(scope_intakes) = self.intakes.get_mut(scope)
        {
            for intake_key in intake_keys {
                if let Some(record) = scope_intakes.get_mut(&intake_key)
                    && let IntakeRecord::Pending {
                        input_digest,
                        proof_id: pending_proof,
                    } = record
                    && *pending_proof == proof_id
                {
                    *record = IntakeRecord::Completed {
                        input_digest: *input_digest,
                        receipt: receipt.clone(),
                    };
                }
            }
        }
        self.record_mutation(scope, "archive-reconcile");
        self.record_delta(HostedArchiveDelta::ReconcileArchive {
            scope: scope.clone(),
            proof_id,
        });
        Ok(HostOutcome::Accepted(receipt))
    }

    /// Reads a stored proof set only after scoped authorization, cancellation
    /// cutoff and expiry checks, then fetches and SHA-384-verifies the single
    /// published proof package from `store`.
    pub fn read_proof_set(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        proof_id: [u8; 48],
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> HostOutcome<ArchivedProofSet> {
        if !scope_service.authorized(caller, scope, HostedOperation::ReadEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return HostOutcome::DenyScope;
        }
        if self.marker_expired(scope, &proof_id) {
            return HostOutcome::RetentionExpired;
        }
        let Some(entry) = self
            .entries
            .get(scope)
            .and_then(|entries| entries.get(&proof_id))
        else {
            return HostOutcome::Incomplete;
        };
        if Self::entry_expired(entry, now_ms) {
            return HostOutcome::RetentionExpired;
        }
        if entry.state == EntryState::Pending {
            return HostOutcome::Indeterminate;
        }
        let Ok(package) = store.read_published_package(scope, &proof_id) else {
            return HostOutcome::Incomplete;
        };
        if sha384(&package) != entry.package_digest {
            return HostOutcome::Incomplete;
        }
        let Ok(proof) = decode_archive_package_with_cached_closure(&package, &entry.closure_roots)
        else {
            return HostOutcome::Incomplete;
        };
        if proof.scope != *scope
            || proof.proof_id != proof_id
            || proof.inventory_revision != entry.receipt.inventory_revision
            || proof.expires_at_ms != entry.expires_at_ms
        {
            return HostOutcome::Incomplete;
        }
        HostOutcome::Accepted(proof)
    }
}
