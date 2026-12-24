mod plane;
mod plane_ops;
mod service;
mod snapshot;

#[cfg(test)]
pub(crate) use plane::Plane;
pub use service::ControlPlaneService;
pub(crate) use service::{
    decode_wire_key, encode_ingest, encode_item, proof_matches_active_release, read_opt,
    read_u64_opt, report_input, service_projection, verify_release,
};
use snapshot::{review_delta_for, ControlPlaneReadState, ReadStateDelta};

use std::sync::Arc;

use pqvcs_hosted_net::{HostedResponse, HostedScope as WireScope, TransportError};
use pqvcs_hosted_store::transaction::{
    FencedResolution, FencedTransactionStore, OperationRequest, TransactionCoordinator,
    TransactionCoverage, TransactionFailure, TransactionSuccess,
};
use pqvcs_hosted_store::HostedAuditReplay;
use pqvcs_kernel::crypto::keys::{PublicKey, SigAlgorithm};
use pqvcs_kernel::crypto::{verify_signature, Signature};
use pqvcs_server_error::StorageFailure;
#[cfg(test)]
use pqvcs_server_foundation::rec_codec::put_n;
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_hosted::hosted_scope::HostOutcome;
use pqvcs_server_proofs::change_proof::{
    sha384, ProofSignatureVerifier, SignatureVerificationRefusal,
};
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;

pub(crate) const SUBJECT: &[u8] = b"hosted-control-plane";
pub(crate) const TAG: &[u8] = b"pqvcs/hosted-control-plane/v1\0";
pub(crate) const JOURNAL_HEAD_TAG: &[u8] = b"pqvcs/hosted-control-plane/v2\0";
pub(crate) const JOURNAL_CHAIN_TAG: &[u8] = b"pqvcs/hosted-control-plane-journal-chain/v1\0";
pub(crate) const JOURNAL_HEAD_BYTES: usize = JOURNAL_HEAD_TAG.len() + 8 + 48;
pub(crate) const MAX_EVENTS: usize = 65_536;
pub(crate) const EV_ENROLL: u64 = 1;
pub(crate) const EV_POLICY: u64 = 2;
pub(crate) const EV_REVIEW: u64 = 3;

#[derive(Debug)]
struct KernelProofSignatureVerifier;

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let sig = Signature::new(alg, signature.to_vec());
        verify_signature(&pk, payload, &sig).map_err(|_| SignatureVerificationRefusal::Invalid)
    }
}

/// Returns a kernel-backed proof signature verifier supporting strict, interim,
/// and RFC composite algorithms.
pub fn kernel_proof_verifier() -> Arc<dyn ProofSignatureVerifier> {
    Arc::new(KernelProofSignatureVerifier)
}
pub(crate) const R_PROOF: u64 = 1;
pub(crate) const R_REPORT: u64 = 2;
pub(crate) const R_CLAIM: u64 = 3;
pub(crate) const R_HANDOFF: u64 = 4;
pub(crate) const R_REVIEWED: u64 = 5;
pub(crate) const R_TRUST_ANCHORS: u64 = 6;
pub(crate) const R_GET: u64 = 20;
pub(crate) const R_LIST: u64 = 21;

pub(crate) fn principal(identity: &str) -> [u8; 16] {
    let mut x = b"pqvcs/hosted-principal/v1\0".to_vec();
    x.extend_from_slice(identity.as_bytes());
    let d = sha384(&x);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}
pub(crate) fn bad() -> TransportError {
    TransportError::MalformedFrame("control-plane payload")
}
pub(crate) fn rej(text: impl Into<String>) -> TransportError {
    TransportError::Rejected(text.into())
}
pub(crate) fn store_err(error: impl std::fmt::Display) -> TransportError {
    rej(format!("hosted state store: {error}"))
}
pub(crate) fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], TransportError> {
    bytes.try_into().map_err(|_| bad())
}
pub(crate) fn rb<'a>(r: &mut Reader<'a>) -> Result<Vec<u8>, TransportError> {
    Ok(r.b().map_err(|_| bad())?.bytes.to_vec())
}
pub(crate) fn ru(r: &mut Reader<'_>) -> Result<u64, TransportError> {
    r.u64().map_err(|_| bad())
}
pub(crate) fn done(r: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if r.pos() == len {
        Ok(())
    } else {
        Err(bad())
    }
}
pub(crate) fn outcome<T>(value: &HostOutcome<T>) -> &'static str {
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
pub(crate) fn key(scope: &WireScope) -> Vec<u8> {
    let mut out = Vec::new();
    for x in [
        &scope.team[..],
        &scope.repository[..],
        &scope.authority_journal[..],
        &scope.target_log[..],
        scope.target.as_bytes(),
    ] {
        let _ = put_b(&mut out, x);
    }
    out
}
pub(crate) fn matches_wire(wire: &WireScope, core: &CoreScope) -> bool {
    wire.team == core.team_id
        && wire.repository == core.repository.repository_id
        && wire.authority_journal == core.authority_journal_id
        && wire.target_log == core.target_log_id
        && wire.target.as_bytes() == core.target.as_slice()
}
pub(crate) fn wire_scope(scope: &CoreScope) -> Result<WireScope, TransportError> {
    WireScope::new(
        scope.team_id,
        scope.repository.repository_id,
        scope.authority_journal_id,
        scope.target_log_id,
        String::from_utf8(scope.target.clone()).map_err(|_| bad())?,
    )
}
/// Server wall-clock source returning milliseconds since `UNIX_EPOCH`, or an
/// error when the system clock is unavailable or before `UNIX_EPOCH`.
pub type ServerClock = Arc<dyn Fn() -> Result<u64, TransportError> + Send + Sync>;

pub(crate) fn system_now_ms() -> Result<u64, TransportError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| TransportError::Rejected("system clock before epoch".into()))?;
    u64::try_from(duration.as_millis())
        .map_err(|_| TransportError::Rejected("system clock overflow".into()))
}

pub(crate) fn event(
    kind: u64,
    actor: &str,
    request_id: &[u8],
    payload: &[u8],
    outcome: &str,
    result: &[u8],
    evaluation_time_ms: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, kind);
    let _ = put_b(&mut out, actor.as_bytes());
    let _ = put_b(&mut out, request_id);
    let _ = put_b(&mut out, payload);
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    if let Some(time_ms) = evaluation_time_ms {
        put_u64(&mut out, time_ms);
    }
    out
}
type EventFields = (u64, String, Vec<u8>, Vec<u8>, String, Vec<u8>, Option<u64>);

pub(crate) fn parse_event(bytes: &[u8]) -> Result<EventFields, TransportError> {
    let mut r = Reader::new(bytes);
    let kind = ru(&mut r)?;
    let actor = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let request = rb(&mut r)?;
    let payload = rb(&mut r)?;
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    let evaluation_time_ms = if r.pos() < bytes.len() {
        Some(ru(&mut r)?)
    } else {
        None
    };
    done(&r, bytes.len())?;
    Ok((
        kind,
        actor,
        request,
        payload,
        outcome,
        result,
        evaluation_time_ms,
    ))
}
#[cfg(test)]
pub(crate) fn snap(events: &[Vec<u8>]) -> Vec<u8> {
    let mut out = TAG.to_vec();
    let _ = put_n(&mut out, events.len());
    for event in events {
        let _ = put_b(&mut out, event);
    }
    out
}
pub(crate) fn next_journal_chain_hash(prev: &[u8; 48], event_bytes: &[u8]) -> [u8; 48] {
    let mut preimage = Vec::with_capacity(JOURNAL_CHAIN_TAG.len() + 48 + 8 + event_bytes.len());
    preimage.extend_from_slice(JOURNAL_CHAIN_TAG);
    preimage.extend_from_slice(prev);
    put_u64(&mut preimage, event_bytes.len() as u64);
    preimage.extend_from_slice(event_bytes);
    sha384(&preimage)
}
pub(crate) fn journal_head(event_count: u64, chain_hash: [u8; 48]) -> Vec<u8> {
    let mut out = Vec::with_capacity(JOURNAL_HEAD_BYTES);
    out.extend_from_slice(JOURNAL_HEAD_TAG);
    put_u64(&mut out, event_count);
    out.extend_from_slice(&chain_hash);
    out
}
pub(crate) fn parse_journal_head(bytes: &[u8]) -> Result<(u64, Option<[u8; 48]>), TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(JOURNAL_HEAD_TAG).map_err(|_| bad())?;
    let count = ru(&mut r)?;
    if r.pos() == bytes.len() {
        done(&r, bytes.len())?;
        return Ok((count, None));
    }
    let remaining = bytes.get(r.pos()..).ok_or_else(bad)?;
    let chain_hash: [u8; 48] = remaining.try_into().map_err(|_| bad())?;
    Ok((count, Some(chain_hash)))
}
pub(crate) fn parse_snap(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(TAG).map_err(|_| bad())?;
    let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
    if count > MAX_EVENTS {
        return Err(TransportError::FrameTooLarge);
    }
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(rb(&mut r)?);
    }
    done(&r, bytes.len())?;
    Ok(events)
}
pub(crate) fn encode_stored_result(outcome: &str, result: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}

pub(crate) fn decode_stored_result(bytes: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
    let mut r = Reader::new(bytes);
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((outcome, result))
}

pub(crate) fn retry_outcome(outcome: String) -> String {
    if outcome == "host-accepted" {
        "host-inert-retry".to_owned()
    } else {
        outcome
    }
}

pub(crate) struct Applied {
    outcome: &'static str,
    result: Vec<u8>,
    journal: bool,
}
impl Applied {
    fn new(outcome: &'static str, result: Vec<u8>, journal: bool) -> Self {
        Self {
            outcome,
            result,
            journal,
        }
    }
}
pub(crate) struct IndexedEvent {
    pub(crate) payload: Vec<u8>,
    pub(crate) outcome: String,
    pub(crate) result: Vec<u8>,
}

pub(crate) trait FencedOperationExecutor {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, TransactionFailure>;
    fn execute(
        &mut self,
        request: OperationRequest,
    ) -> Result<TransactionSuccess, TransactionFailure>;
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure>;
    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), TransactionFailure>;
}

impl<S, C> FencedOperationExecutor for TransactionCoordinator<S, C>
where
    S: FencedTransactionStore + HostedAuditReplay,
    C: TransactionCoverage,
{
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, TransactionFailure> {
        TransactionCoordinator::resolve_operation(self, operation, request_id)
    }

    fn execute(
        &mut self,
        request: OperationRequest,
    ) -> Result<TransactionSuccess, TransactionFailure> {
        TransactionCoordinator::execute(self, request)
    }
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        TransactionCoordinator::read_audit_payloads(self, subject)
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), TransactionFailure> {
        TransactionCoordinator::abort_pending_operation(
            self,
            operation,
            request_id,
            reservation_fence,
        )
    }
}

pub(crate) enum Evaluation {
    Direct(HostedResponse),
    Mutation {
        kind: u64,
        applied: Applied,
        evaluation_time_ms: Option<u64>,
    },
}

pub(crate) struct LoadedJournal {
    revision: u64,
    fence: u64,
    events: Vec<Vec<u8>>,
    chain_hash: [u8; 48],
    legacy_snapshot: bool,
}
