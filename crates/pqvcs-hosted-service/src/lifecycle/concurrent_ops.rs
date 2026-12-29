//! Checked concurrent lifecycle mutation entrypoints (`*_checked_with_context`)
//! that operate on `&LifecycleWorker<S>` without holding a worker mutex across
//! durable I/O.

use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_error::StorageFailure;
use pqvcs_server_hosted_runtime::hosted_archive::{
    ArchiveReceipt, CancellationReceipt, DeletionReport, ExportArtifact, ProofSetInput,
};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{self, sha384};
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::lifecycle::transport::{canonical_export_input, canonical_scope_input};
use crate::lifecycle::{
    canonical_input_bytes, decode_archive_receipt, decode_cancel_receipt, decode_deletion_report,
    decode_export_receipt, encode_archive_receipt, encode_cancel_receipt, encode_deletion_report,
    encode_export_receipt, inventory_matches, malformed, proof_matches_scope, trusted_interval,
    ExpectedArchiveInventory, LifecycleError, LifecycleTransactionContext, LifecycleWorker,
};

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore
        + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
        + Clone
        + Send
        + 'static,
{
    /// Concurrent checked proof-set retention using an explicit transaction
    /// context and a cloned store handle without holding a worker mutex across
    /// durable I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn retain_proof_set_checked_with_context(
        &self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
        context: LifecycleTransactionContext,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        self.advance_trusted_time_with_store(&mut store, interval)?;
        let now_ms = interval.start_ms();
        if !scope_service.authorized(
            caller,
            &input.scope,
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::WriteEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        if !inventory_matches(input, expected)? {
            return Err(malformed("archive inventory mismatch"));
        }
        let mut source =
            pqvcs_server_proofs_change::offline_bundle::SliceBundleBytes::new(&input.proof_bytes);
        let bundle = pqvcs_server_proofs_change::offline_bundle::read_change_proof_bundle(
            &mut source,
            &pqvcs_server_proofs_change::offline_bundle::OfflineBundleBudget::default(),
        )
        .map_err(|_| malformed("canonical change proof"))?;
        if !proof_matches_scope(&bundle.envelope, &input.scope)? {
            let logical = canonical_input_bytes(input)?;
            return self.mutation_shared(
                &mut store,
                context,
                b"archive",
                request_id,
                &logical,
                &|_, _| Ok(HostOutcome::DenyScope),
                &encode_archive_receipt,
                &decode_archive_receipt,
            );
        }
        let logical = canonical_input_bytes(input)?;
        let outcome = self.mutation_shared(
            &mut store,
            context,
            b"archive",
            request_id,
            &logical,
            &|service, store| {
                let first = service.retain_proof_set(
                    caller,
                    request_id,
                    input,
                    now_ms,
                    scope_service,
                    store,
                )?;
                let final_outcome = if matches!(first, HostOutcome::Indeterminate) {
                    let recovered = service.reconcile_archive(
                        caller,
                        &input.scope,
                        change_proof::sha384(&input.proof_bytes),
                        now_ms,
                        scope_service,
                        store,
                    )?;
                    if !matches!(recovered, HostOutcome::Incomplete) {
                        recovered
                    } else {
                        first
                    }
                } else {
                    first
                };
                Ok(match final_outcome {
                    HostOutcome::Accepted(receipt) if now_ms > receipt.expires_at_ms => {
                        HostOutcome::RetentionExpired
                    }
                    other => other,
                })
            },
            &encode_archive_receipt,
            &decode_archive_receipt,
        )?;
        Ok(match outcome {
            HostOutcome::Accepted(receipt) | HostOutcome::InertRetry(receipt)
                if now_ms > receipt.expires_at_ms =>
            {
                HostOutcome::RetentionExpired
            }
            other => other,
        })
    }

    /// Concurrent checked export creation using an explicit transaction context
    /// and a cloned store handle without holding a worker mutex across durable
    /// I/O.
    #[allow(clippy::too_many_arguments)]
    pub fn create_export_checked_with_context(
        &self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
        context: LifecycleTransactionContext,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        self.advance_trusted_time_with_store(&mut store, interval)?;
        let now_ms = interval.end_ms();
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::ExportEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_export_input(scope, proof_ids)?;
        let created_bytes: std::cell::RefCell<Option<([u8; 48], Vec<u8>)>> =
            std::cell::RefCell::new(None);
        let outcome = self.mutation_shared(
            &mut store,
            context,
            b"export",
            request_id,
            &logical,
            &|service, store| {
                let selected = proof_ids
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                let result = service
                    .create_export(
                        caller,
                        request_id,
                        scope,
                        &selected,
                        now_ms,
                        scope_service,
                        store,
                    )
                    .map_err(LifecycleError::from)?;
                Ok(match result {
                    HostOutcome::Accepted(artifact) => {
                        *created_bytes.borrow_mut() =
                            Some((artifact.receipt.export_digest, artifact.bytes));
                        HostOutcome::Accepted(artifact.receipt)
                    }
                    HostOutcome::InertRetry(artifact) => {
                        *created_bytes.borrow_mut() =
                            Some((artifact.receipt.export_digest, artifact.bytes));
                        HostOutcome::InertRetry(artifact.receipt)
                    }
                    HostOutcome::Conflict => HostOutcome::Conflict,
                    HostOutcome::DenyScope => HostOutcome::DenyScope,
                    HostOutcome::Incomplete => HostOutcome::Incomplete,
                    HostOutcome::Indeterminate => HostOutcome::Indeterminate,
                    HostOutcome::Unavailable => HostOutcome::Unavailable,
                    HostOutcome::RetentionExpired => HostOutcome::RetentionExpired,
                })
            },
            &encode_export_receipt,
            &decode_export_receipt,
        )?;
        let mut stashed = created_bytes.into_inner();
        match outcome {
            HostOutcome::Accepted(receipt) => {
                let bytes = match stashed.take() {
                    Some((digest, bytes)) if digest == receipt.export_digest => bytes,
                    _ => match store.read_export_package(scope, &receipt.export_digest) {
                        Ok(bytes) if sha384(&bytes) == receipt.export_digest => bytes,
                        Ok(_) | Err(StorageFailure::NotFound) | Err(StorageFailure::Corrupted) => {
                            return Ok(HostOutcome::Incomplete)
                        }
                        Err(err) => return Err(LifecycleError::Store(err)),
                    },
                };
                Ok(HostOutcome::Accepted(ExportArtifact { receipt, bytes }))
            }
            HostOutcome::InertRetry(receipt) => {
                let bytes = match stashed.take() {
                    Some((digest, bytes)) if digest == receipt.export_digest => bytes,
                    _ => match store.read_export_package(scope, &receipt.export_digest) {
                        Ok(bytes) if sha384(&bytes) == receipt.export_digest => bytes,
                        Ok(_) | Err(StorageFailure::NotFound) | Err(StorageFailure::Corrupted) => {
                            return Ok(HostOutcome::Incomplete)
                        }
                        Err(err) => return Err(LifecycleError::Store(err)),
                    },
                };
                Ok(HostOutcome::InertRetry(ExportArtifact { receipt, bytes }))
            }
            HostOutcome::Conflict => Ok(HostOutcome::Conflict),
            HostOutcome::DenyScope => Ok(HostOutcome::DenyScope),
            HostOutcome::Incomplete => Ok(HostOutcome::Incomplete),
            HostOutcome::Indeterminate => Ok(HostOutcome::Indeterminate),
            HostOutcome::Unavailable => Ok(HostOutcome::Unavailable),
            HostOutcome::RetentionExpired => Ok(HostOutcome::RetentionExpired),
        }
    }

    /// Concurrent checked export cancellation using an explicit transaction
    /// context and a cloned store handle without holding a worker mutex across
    /// durable I/O.
    pub fn cancel_exports_checked_with_context(
        &self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
        context: LifecycleTransactionContext,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        self.advance_trusted_time_with_store(&mut store, interval)?;
        let now_ms = interval.start_ms();
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_hosted_runtime::hosted_scope::HostedOperation::ChangeRetention,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_scope_input(scope)?;
        self.mutation_shared(
            &mut store,
            context,
            b"cancel",
            request_id,
            &logical,
            &|service, _store| {
                service
                    .cancel_service(caller, scope, now_ms, scope_service)
                    .map_err(LifecycleError::from)
            },
            &encode_cancel_receipt,
            &decode_cancel_receipt,
        )
    }

    /// Concurrent checked purge execution using an explicit transaction context
    /// and a cloned store handle without holding a worker mutex across durable
    /// I/O.
    pub fn run_purge_checked_with_context(
        &self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
        context: LifecycleTransactionContext,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let interval = trusted_interval(time)?;
        let mut store = self.store.clone();
        self.advance_trusted_time_with_store(&mut store, interval)?;
        let now_ms = interval.start_ms();
        let logical = canonical_scope_input(scope)?;
        self.mutation_shared(
            &mut store,
            context,
            b"purge",
            request_id,
            &logical,
            &|service, store| {
                service
                    .run_deletion_job(scope, now_ms, store)
                    .map(HostOutcome::Accepted)
                    .map_err(LifecycleError::from)
            },
            &encode_deletion_report,
            &decode_deletion_report,
        )
    }
}
