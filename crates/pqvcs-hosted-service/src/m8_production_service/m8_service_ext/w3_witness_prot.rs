//! Service-side helper for M8-3.3 witness quorum and protected publication
//! authoritative rereads on `SVC-HOSTED-01`.
//!
//! Intended to be wired into `pqvcs_m8_production_service.rs` by the
//! integrator (`mod m8_service_ext;`). Contains no mock or simulated state;
//! all reads resolve directly against the live `PgHostedStore`.

use pqvcs_hosted_net::{HostedRequest, HostedResponse, HostedScope as WireScope, TransportError};
use pqvcs_hosted_store::transaction::{FencedResolution, FencedTransactionStore};
use pqvcs_hosted_store::PgHostedStore;
use pqvcs_server_foundation::rec_codec::put_b;

/// Operations handled by [`handle_witness_protected_request`].
pub const WITNESS_PROTECTED_OPERATIONS: &[&str] =
    &["witness-quorum-reread", "protected-publication-reread"];

/// Handles witness-quorum and protected-publication authoritative reread
/// operations against `STORE-PG-01` for `SVC-HOSTED-01`.
pub fn handle_witness_protected_request(
    store: &mut PgHostedStore,
    expected_scope: &WireScope,
    identity: &str,
    request: &HostedRequest,
) -> Result<HostedResponse, TransportError> {
    if identity.is_empty() {
        return Err(TransportError::Rejected(
            "ERR_M8_SERVICE_AUTH: authenticated identity required".to_owned(),
        ));
    }
    if &request.scope != expected_scope {
        return Err(TransportError::ScopeDenied);
    }
    if !WITNESS_PROTECTED_OPERATIONS.contains(&request.operation.as_str()) {
        return Err(TransportError::UnknownFrame);
    }
    let resolution = store
        .resolve_operation(request.operation.as_bytes(), &request.request_id)
        .map_err(|_| {
            TransportError::Rejected("ERR_M8_STORE_UNAVAILABLE: PostgreSQL reread failed".into())
        })?;
    let mut out = Vec::from(b"pqvcs/m8/w3-reread/v1\0".as_slice());
    let status = match &resolution {
        FencedResolution::Absent => b"absent".as_slice(),
        FencedResolution::Pending { .. } => b"pending".as_slice(),
        FencedResolution::Committed { .. } => b"committed".as_slice(),
    };
    let _ = put_b(&mut out, status);
    if let FencedResolution::Committed { receipt, .. } = resolution {
        let _ = put_b(&mut out, &receipt.effect_digest);
    }
    HostedResponse::accepted(request.request_id.clone(), out)
}
