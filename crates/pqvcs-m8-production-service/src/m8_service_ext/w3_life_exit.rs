//! Service-side lifecycle and portable-exit handler extension for M8-3.4.
//!
//! This module provides a clean public handler that `pqvcs_m8_production_service.rs`
//! can wire into `SharedControlPlane` without altering transport framing or
//! admission boundaries. All TTL, cutoff, `+1 ms`, and 1-hour purge checks
//! operate on logical `TrustedServiceTime` intervals rather than wall-clock time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, TransportError,
};
use pqvcs_hosted_service::{
    decode_archive_payload, decode_export_payload, encode_archive_receipt, encode_cancel_receipt,
    encode_deletion_report, encode_export_artifact, ControlPlaneOperationsAudit,
    ControlPlaneService, LifecycleReadHandle, LifecycleTransactionContext, LifecycleWorker,
};
use pqvcs_hosted_store::transaction::{FencedTransactionStore, TransactionCoverage};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_archive::HostedArchiveStore;
use pqvcs_server_hosted::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted::hosted_scope::{HostOutcome, HostedCaller, HostedRequestId};
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;

fn principal_id(identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-principal/v1\0".to_vec();
    preimage.extend_from_slice(identity.as_bytes());
    let d = sha384(&preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn outcome_label<T>(value: &HostOutcome<T>) -> &'static str {
    match value {
        HostOutcome::Accepted(_) => "host-accepted",
        HostOutcome::InertRetry(_) => "host-inert-retry",
        HostOutcome::Conflict => "host-conflict",
        HostOutcome::DenyScope => "host-deny-scope",
        HostOutcome::Incomplete => "host-incomplete",
        HostOutcome::Indeterminate => "host-indeterminate",
        HostOutcome::Unavailable => "host-unavailable",
        HostOutcome::RetentionExpired => "host-retention-expired",
    }
}

fn encode_outcome<T>(
    request_id: Vec<u8>,
    outcome: HostOutcome<T>,
    encode: impl FnOnce(&T) -> Result<Vec<u8>, pqvcs_hosted_service::LifecycleError>,
) -> Result<HostedResponse, TransportError> {
    let label = outcome_label(&outcome);
    let payload = match outcome {
        HostOutcome::Accepted(value) | HostOutcome::InertRetry(value) => {
            encode(&value).map_err(|error| TransportError::Rejected(error.to_string()))?
        }
        _ => Vec::new(),
    };
    HostedResponse::new(request_id, label, payload)
}

/// Returns `true` for lifecycle/exit operations handled by [`LifecycleExitHandler`].
pub fn handles_operation(operation: &str) -> bool {
    matches!(
        operation,
        "archive" | "export" | "download" | "cancel" | "purge"
    )
}

/// Returns `true` when a lifecycle/exit operation mutates durable hosted state.
pub fn is_mutating_operation(operation: &str) -> bool {
    matches!(operation, "archive" | "export" | "cancel" | "purge")
}

use crate::hot_reload::SharedConfiguredScopes;

/// Logical-clock lifecycle and portable-exit handler backed by a durable store
/// (defaulting to `PgHostedStore`) and [`LifecycleWorker`].
pub struct LifecycleExitHandler<S = PgHostedStore, C = S> {
    control_plane: Arc<ControlPlaneService<C>>,
    worker: Mutex<LifecycleWorker<S>>,
    read_handle: LifecycleReadHandle<S>,
    configured_scopes: SharedConfiguredScopes,
    trusted_time: TrustedServiceTime,
}

impl LifecycleExitHandler<PgHostedStore, PgHostedStore> {
    /// Opens a durable lifecycle worker on `PgHostedStore` for `primary_scope`,
    /// pinned to the service's logical `trusted_time` interval.
    pub fn new(
        control_plane: Arc<ControlPlaneService<PgHostedStore>>,
        store_config: StoreConfig,
        configured_scopes: BTreeMap<WireScope, CoreScope>,
        trusted_time: TimeIntervalMs,
    ) -> Result<Self, String> {
        let primary_scope = configured_scopes
            .values()
            .next()
            .cloned()
            .ok_or_else(|| "ERR_M8_SERVICE_CONFIG: missing primary scope".to_owned())?;
        let store = PgHostedStore::new(store_config, primary_scope)
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid lifecycle store scope".to_owned())?;
        Ok(Self::with_store(
            control_plane,
            store,
            configured_scopes,
            trusted_time,
        ))
    }
}

impl<S, C> LifecycleExitHandler<S, C>
where
    S: HostedStateStore + HostedArchiveStore + Clone + Send + 'static,
    C: HostedStateStore + Send + 'static,
{
    /// Opens a durable lifecycle worker backed by an explicit store handle,
    /// pinned to the service's logical `trusted_time` interval.
    pub fn with_store(
        control_plane: Arc<ControlPlaneService<C>>,
        store: S,
        configured_scopes: BTreeMap<WireScope, CoreScope>,
        trusted_time: TimeIntervalMs,
    ) -> Self {
        let worker = LifecycleWorker::new(store);
        let read_handle = worker.read_handle();
        Self {
            control_plane,
            worker: Mutex::new(worker),
            read_handle,
            configured_scopes: SharedConfiguredScopes::new(configured_scopes),
            trusted_time: TrustedServiceTime::Known(trusted_time),
        }
    }

    /// Replaces the internal configured-scopes handle with a shared hot-reloadable snapshot.
    pub(crate) fn with_shared_configured_scopes(
        mut self,
        configured_scopes: SharedConfiguredScopes,
    ) -> Self {
        self.configured_scopes = configured_scopes;
        self
    }

    /// Installs the M8 fenced transaction coordinator, mandatory custody
    /// coverage, and canonical operations-audit chain onto the underlying
    /// [`LifecycleWorker`] so accepted lifecycle effects, canonical audit
    /// events, and custody coverage commit atomically.
    pub fn install_transaction_coordinator<T, Cv>(
        &self,
        store: T,
        coverage: Cv,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), String>
    where
        T: FencedTransactionStore + HostedAuditReplay + Send + 'static,
        Cv: TransactionCoverage + Send + 'static,
    {
        let mut worker = self.worker.lock().map_err(|_| {
            "ERR_M8_SERVICE_PREREQUISITE: lifecycle worker lock poisoned".to_owned()
        })?;
        worker
            .install_transaction_coordinator(store, coverage, operations_audit)
            .map_err(|_| {
                "ERR_M8_SERVICE_PREREQUISITE: lifecycle transaction coordinator".to_owned()
            })
    }

    /// Returns a snapshot of the durably replayed/committed inline lifecycle
    /// audit chains keyed by scope digest.
    pub fn audit_chains(
        &self,
    ) -> Result<BTreeMap<[u8; 48], pqvcs_server_ops::hosted_operations::AuditChain>, TransportError>
    {
        Ok(self.read_handle.audit_chains())
    }

    /// Dispatches one authenticated lifecycle/exit request using the configured
    /// logical `TrustedServiceTime`.
    pub fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated_at(role, identity, request, self.trusted_time)
    }

    /// Dispatches one authenticated lifecycle/exit request at an explicit
    /// logical `TrustedServiceTime` interval.
    pub fn handle_authenticated_at(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
        logical_time: TrustedServiceTime,
    ) -> Result<HostedResponse, TransportError> {
        if identity.is_empty() {
            return Err(TransportError::Rejected(
                "authenticated identity required".into(),
            ));
        }
        if request.operation == "download" {
            let export_id = HostedRequestId::new(request.payload.clone())
                .map_err(|_| TransportError::MalformedFrame("export requestID"))?;
            let outcome = self
                .control_plane
                .with_admission_scope(&request.scope, |scope_service, replayed_core| {
                    let configured = self.configured_scopes.snapshot();
                    let core_scope = configured
                        .get(&request.scope)
                        .or(replayed_core)
                        .cloned()
                        .ok_or(TransportError::ScopeDenied)?;
                    let caller = HostedCaller {
                        team_id: Some(core_scope.team_id),
                        principal_id: principal_id(identity),
                    };
                    self.read_handle
                        .download_export_checked(
                            caller,
                            &core_scope,
                            &export_id,
                            logical_time,
                            scope_service,
                        )
                        .map_err(|error| TransportError::Rejected(error.to_string()))
                })
                .map_err(|error| TransportError::Rejected(error.to_string()))??;
            return encode_outcome(request.request_id, outcome, encode_export_artifact);
        }
        if !matches!(
            request.operation.as_str(),
            "archive" | "export" | "cancel" | "purge"
        ) {
            return Err(TransportError::UnknownFrame);
        }
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| TransportError::MalformedFrame("requestID"))?;

        if request.operation == "purge" {
            if role != PeerRole::Operator {
                return Err(TransportError::ScopeDenied);
            }
            let core_scope = match self
                .configured_scopes
                .snapshot()
                .get(&request.scope)
                .cloned()
            {
                Some(scope) => scope,
                None => self
                    .control_plane
                    .with_admission_scope(&request.scope, |_scope_service, replayed_core| {
                        replayed_core.cloned()
                    })
                    .map_err(|error| TransportError::Rejected(error.to_string()))?
                    .ok_or(TransportError::ScopeDenied)?,
            };
            let request_digest = sha384(&request.payload);
            let tx_context = LifecycleTransactionContext {
                actor: identity.to_owned(),
                scope: core_scope.clone(),
                request_digest,
            };
            let mut worker = self
                .worker
                .lock()
                .map_err(|_| TransportError::Rejected("lifecycle worker lock poisoned".into()))?;
            worker.set_transaction_context(tx_context);
            let result = worker.run_purge_checked(&request_id, &core_scope, logical_time);
            worker.clear_transaction_context();
            let outcome = result.map_err(|error| TransportError::Rejected(error.to_string()))?;
            return encode_outcome(request.request_id, outcome, encode_deletion_report);
        }

        self.control_plane
            .with_admission_scope(&request.scope, |scope_service, replayed_core| {
                let configured = self.configured_scopes.snapshot();
                let core_scope = configured
                    .get(&request.scope)
                    .or(replayed_core)
                    .cloned()
                    .ok_or(TransportError::ScopeDenied)?;
                let caller = HostedCaller {
                    team_id: Some(core_scope.team_id),
                    principal_id: principal_id(identity),
                };
                let request_digest = sha384(&request.payload);
                let tx_context = LifecycleTransactionContext {
                    actor: identity.to_owned(),
                    scope: core_scope.clone(),
                    request_digest,
                };

                match request.operation.as_str() {
                    "archive" => {
                        let (input, expected) = decode_archive_payload(&request.payload)
                            .map_err(|error| TransportError::Rejected(error.to_string()))?;
                        if input.scope != core_scope {
                            return HostedResponse::new(
                                request.request_id,
                                "host-deny-scope",
                                Vec::new(),
                            );
                        }
                        let mut worker = self.worker.lock().map_err(|_| {
                            TransportError::Rejected("lifecycle worker lock poisoned".into())
                        })?;
                        worker.set_transaction_context(tx_context);
                        let result = worker.retain_proof_set_checked(
                            caller,
                            &request_id,
                            &input,
                            logical_time,
                            scope_service,
                            &expected,
                        );
                        worker.clear_transaction_context();
                        let outcome =
                            result.map_err(|error| TransportError::Rejected(error.to_string()))?;
                        encode_outcome(request.request_id, outcome, encode_archive_receipt)
                    }
                    "export" => {
                        let ids = decode_export_payload(&request.payload)
                            .map_err(|error| TransportError::Rejected(error.to_string()))?;
                        let mut worker = self.worker.lock().map_err(|_| {
                            TransportError::Rejected("lifecycle worker lock poisoned".into())
                        })?;
                        worker.set_transaction_context(tx_context);
                        let result = worker.create_export_checked(
                            caller,
                            &request_id,
                            &core_scope,
                            &ids,
                            logical_time,
                            scope_service,
                        );
                        worker.clear_transaction_context();
                        let outcome =
                            result.map_err(|error| TransportError::Rejected(error.to_string()))?;
                        encode_outcome(request.request_id, outcome, encode_export_artifact)
                    }
                    "cancel" => {
                        let mut worker = self.worker.lock().map_err(|_| {
                            TransportError::Rejected("lifecycle worker lock poisoned".into())
                        })?;
                        worker.set_transaction_context(tx_context);
                        let result = worker.cancel_exports_checked(
                            caller,
                            &request_id,
                            &core_scope,
                            logical_time,
                            scope_service,
                        );
                        worker.clear_transaction_context();
                        let outcome =
                            result.map_err(|error| TransportError::Rejected(error.to_string()))?;
                        encode_outcome(request.request_id, outcome, encode_cancel_receipt)
                    }
                    _ => Err(TransportError::UnknownFrame),
                }
            })
            .map_err(|error| TransportError::Rejected(error.to_string()))?
    }
}
