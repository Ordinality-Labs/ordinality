//! W3 operations, disaster recovery, and rollout service-side handler.
//!
//! Designed to be wired into `pqvcs_m8_production_service.rs` for
//! `w3-restore`, `w3-incident`, and `w3-rollout` operations without
//! modifying the core service entrypoint directly.

use std::sync::Mutex;

use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, TransportError};
use pqvcs_hosted_service::recovery::{CanaryRolloutController, RecoveryCoordinator, RoutingPin};
use pqvcs_server_core::hosted_incident::DeploymentCutoverState;
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};

/// Canonical request/response tag for W3 ops/DR service probes.
pub const W3_OPS_DR_TAG: &[u8] = b"pqvcs/m8/w3-ops-dr/v1\0";

pub const W3_ACTION_RECOVERY_STATUS: u64 = 1;
pub const W3_ACTION_ROLLOUT_STATUS: u64 = 2;
pub const W3_ACTION_ADMIT_WRITE_CHECK: u64 = 3;

/// Returns true when `operation` is handled by [`handle_w3_ops_dr_request`].
pub fn is_w3_ops_dr_operation(operation: &str) -> bool {
    matches!(operation, "w3-restore" | "w3-incident" | "w3-rollout")
}

/// Encodes a W3 ops/DR request payload.
#[allow(dead_code)]
pub fn encode_w3_request(action: u64, encode_fields: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::from(W3_OPS_DR_TAG);
    put_u64(&mut out, action);
    encode_fields(&mut out);
    out
}

/// Handles `w3-restore`, `w3-incident`, and `w3-rollout` requests against the
/// service's live [`RecoveryCoordinator`] and [`CanaryRolloutController`].
pub fn handle_w3_ops_dr_request(
    role: PeerRole,
    request: &HostedRequest,
    recovery: &Mutex<RecoveryCoordinator>,
    rollout: &Mutex<CanaryRolloutController>,
) -> Result<HostedResponse, TransportError> {
    if role != PeerRole::Client {
        return Err(TransportError::ScopeDenied);
    }
    if !is_w3_ops_dr_operation(&request.operation) {
        return Err(TransportError::UnknownFrame);
    }
    let mut reader = Reader::new(&request.payload);
    reader
        .tag(W3_OPS_DR_TAG)
        .map_err(|_| TransportError::MalformedFrame("w3-ops-dr tag"))?;
    let action = reader
        .u64()
        .map_err(|_| TransportError::MalformedFrame("w3-ops-dr action"))?;

    let mut out = Vec::from(W3_OPS_DR_TAG);
    put_u64(&mut out, action);

    match action {
        W3_ACTION_RECOVERY_STATUS => {
            if reader.pos() != request.payload.len() {
                return Err(TransportError::MalformedFrame("w3-ops-dr trailing"));
            }
            let guard = recovery
                .lock()
                .map_err(|_| TransportError::Rejected("ERR_M8_RECOVERY_LOCK".to_owned()))?;
            put_u64(&mut out, u64::from(guard.traffic_quarantined()));
            put_u64(&mut out, u64::from(guard.restore().is_some()));
            if let Some(pin) = guard.routing() {
                put_u64(&mut out, pin.generation);
                put_u64(&mut out, pin.writer_floor);
            } else {
                put_u64(&mut out, 0);
                put_u64(&mut out, 0);
            }
            HostedResponse::accepted(request.request_id.clone(), out)
        }
        W3_ACTION_ROLLOUT_STATUS => {
            if reader.pos() != request.payload.len() {
                return Err(TransportError::MalformedFrame("w3-ops-dr trailing"));
            }
            let guard = rollout
                .lock()
                .map_err(|_| TransportError::Rejected("ERR_M8_ROLLOUT_LOCK".to_owned()))?;
            let cutover_code = match guard.cutover_state() {
                DeploymentCutoverState::BeforeSuccessorCommit => 0,
                DeploymentCutoverState::AfterSuccessorCommit => 1,
            };
            put_u64(&mut out, cutover_code);
            if let Some(pin) = guard.routing() {
                put_u64(&mut out, pin.generation);
                put_u64(&mut out, pin.writer_floor);
            } else {
                put_u64(&mut out, 0);
                put_u64(&mut out, 0);
            }
            HostedResponse::accepted(request.request_id.clone(), out)
        }
        W3_ACTION_ADMIT_WRITE_CHECK => {
            let generation = reader
                .u64()
                .map_err(|_| TransportError::MalformedFrame("generation"))?;
            let writer_floor = reader
                .u64()
                .map_err(|_| TransportError::MalformedFrame("writerFloor"))?;
            let pin_digest = reader
                .k()
                .map_err(|_| TransportError::MalformedFrame("authorizedPinDigest"))?;
            let time_ms = reader
                .u64()
                .map_err(|_| TransportError::MalformedFrame("timeMs"))?;
            if reader.pos() != request.payload.len() {
                return Err(TransportError::MalformedFrame("w3-ops-dr trailing"));
            }
            let offered = RoutingPin {
                generation,
                writer_floor,
                authorized_pin_digest: pin_digest,
            };
            let guard = recovery
                .lock()
                .map_err(|_| TransportError::Rejected("ERR_M8_RECOVERY_LOCK".to_owned()))?;
            match guard.admit_write(offered, time_ms) {
                Ok(()) => {
                    put_u64(&mut out, 1);
                    let _ = put_b(&mut out, b"admitted");
                    HostedResponse::accepted(request.request_id.clone(), out)
                }
                Err(err) => Err(TransportError::Rejected(err.code().to_owned())),
            }
        }
        _ => Err(TransportError::MalformedFrame("w3-ops-dr action")),
    }
}
