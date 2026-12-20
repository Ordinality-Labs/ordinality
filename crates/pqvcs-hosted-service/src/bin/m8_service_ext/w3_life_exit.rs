//! Service-side lifecycle and portable-exit handler extension for M8-3.4.
//!
//! This module provides a clean public handler that `pqvcs_m8_production_service.rs`
//! can wire into `SharedControlPlane` without altering transport framing or
//! admission boundaries. All TTL, cutoff, `+1 ms`, and 1-hour purge checks
//! operate on logical `TrustedServiceTime` intervals rather than wall-clock time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{
    HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole, TransportError,
};
use pqvcs_hosted_service::{
    decode_archive_payload, decode_export_payload, encode_archive_receipt, encode_cancel_receipt,
    encode_deletion_report, encode_export_artifact, ControlPlaneService, LifecycleWorker,
};
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_core::hosted_enrollment::HostedScope as CoreScope;
use pqvcs_server_core::hosted_exit::TrustedServiceTime;
use pqvcs_server_core::hosted_scope::{HostOutcome, HostedCaller, HostedRequestId};
use pqvcs_server_core::time::TimeIntervalMs;

fn principal_id(identity: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-principal/v1\0".to_vec();
    preimage.extend_from_slice(identity.as_bytes());
    let d = digest(&SHA384, &preimage);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_ref()[..16]);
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

/// Logical-clock lifecycle and portable-exit handler backed by `PgHostedStore`
/// and [`LifecycleWorker`].
pub struct LifecycleExitHandler {
    control_plane: Arc<ControlPlaneService<PgHostedStore>>,
    worker: Mutex<LifecycleWorker<PgHostedStore>>,
    configured_scopes: BTreeMap<WireScope, CoreScope>,
    trusted_time: TrustedServiceTime,
}

impl LifecycleExitHandler {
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
        let store = PgHostedStore::new(store_config, primary_scope.clone())
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid lifecycle store scope".to_owned())?;
        let _ = primary_scope;
        let worker = LifecycleWorker::new(store);
        Ok(Self {
            control_plane,
            worker: Mutex::new(worker),
            configured_scopes,
            trusted_time: TrustedServiceTime::Known(trusted_time),
        })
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
        let (scope_service, replayed_scopes) = self
            .control_plane
            .admission_state()
            .map_err(|error| TransportError::Rejected(error.to_string()))?;
        let mut scopes = self.configured_scopes.clone();
        for (wire, core) in replayed_scopes {
            scopes.entry(wire).or_insert(core);
        }
        let core_scope = scopes
            .get(&request.scope)
            .cloned()
            .ok_or(TransportError::ScopeDenied)?;
        let caller = HostedCaller {
            team_id: Some(core_scope.team_id),
            principal_id: principal_id(identity),
        };
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| TransportError::MalformedFrame("requestID"))?;
        let mut worker = self
            .worker
            .lock()
            .map_err(|_| TransportError::Rejected("lifecycle worker lock poisoned".into()))?;

        match request.operation.as_str() {
            "archive" => {
                let (input, expected) = decode_archive_payload(&request.payload)
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                if input.scope != core_scope {
                    return HostedResponse::new(request.request_id, "host-deny-scope", Vec::new());
                }
                let outcome = worker
                    .retain_proof_set_checked(
                        caller,
                        &request_id,
                        &input,
                        logical_time,
                        &scope_service,
                        &expected,
                    )
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                encode_outcome(request.request_id, outcome, encode_archive_receipt)
            }
            "export" => {
                let ids = decode_export_payload(&request.payload)
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                let outcome = worker
                    .create_export_checked(
                        caller,
                        &request_id,
                        &core_scope,
                        &ids,
                        logical_time,
                        &scope_service,
                    )
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                encode_outcome(request.request_id, outcome, encode_export_artifact)
            }
            "download" => {
                let export_id = HostedRequestId::new(request.payload.clone())
                    .map_err(|_| TransportError::MalformedFrame("export requestID"))?;
                let outcome = worker
                    .download_export_checked(
                        caller,
                        &core_scope,
                        &export_id,
                        logical_time,
                        &scope_service,
                    )
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                encode_outcome(request.request_id, outcome, encode_export_artifact)
            }
            "cancel" => {
                let outcome = worker
                    .cancel_exports_checked(
                        caller,
                        &request_id,
                        &core_scope,
                        logical_time,
                        &scope_service,
                    )
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                encode_outcome(request.request_id, outcome, encode_cancel_receipt)
            }
            "purge" => {
                if role != PeerRole::Operator {
                    return Err(TransportError::ScopeDenied);
                }
                let outcome = worker
                    .run_purge_checked(&request_id, &core_scope, logical_time)
                    .map_err(|error| TransportError::Rejected(error.to_string()))?;
                encode_outcome(request.request_id, outcome, encode_deletion_report)
            }
            _ => Err(TransportError::UnknownFrame),
        }
    }
}
