//! M7 scoped control-plane dispatch, archive/export lifecycle workers, and
//! canonical transport payload helpers.
//!
//! The control-plane adapter binds `HostedScopeService` and `SharedExceptionQueue`
//! to the real M7 transport and the `HostedStateStore` port. Admitted reducer
//! inputs are canonically journaled in the state object and replayed in order
//! after restart.
//!
//! The lifecycle worker is deliberately small and deterministic: authoritative
//! reducer state is loaded by scoped revision, mutated in memory, encoded as a
//! complete canonical snapshot, and committed with compare-and-swap plus a
//! writer fence. Request reservations are scoped and store the exact
//! logical-input digest, so a lost acknowledgement resolves without repeating
//! effects while a rebound request remains a conflict.

#![forbid(unsafe_code)]

/// M8 scoped external-admission binding for hosted service operations.
pub mod admission;
/// M8-2.3 encrypted intake and fail-closed production dispatch.
pub mod ingress;

pub mod operations;
/// M8 independently operated witness rotation exchange and integration.
pub mod operators;

/// Durable backup-custody daemon.
pub mod daemon_backup;

/// Local redacted telemetry and checkpointed audit daemon.
pub mod daemon_telemetry;

/// Shared local-production daemon configuration and mTLS wiring.
pub mod daemon_config;

/// Independently configured witness-operator daemon.
pub mod daemon_witness;

/// M8 quarantined recovery coordination and canary rollout controls.
pub mod recovery;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;

use pqvcs_hosted_net::{
    current_peer_identity, HostedRequest, HostedResponse, HostedScope as WireScope, PeerRole,
    ServiceHandler, TransportError,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedResolution, FencedTransactionStore, OperationIntent, OperationRequest,
    TransactionCoordinator, TransactionCoverage, TransactionDisposition, TransactionFailure,
    TransactionSuccess,
};
use pqvcs_hosted_store::{HostedAuditReplay, HostedStateStore, PendingResolution};
use pqvcs_kernel::crypto::keys::{Profile, PublicKey, SigAlgorithm};
use pqvcs_kernel::crypto::{verify_signature, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{HostedPolicyRelease, PublicKeyFile, StoredRecord};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted::hosted_archive::{
    preview_proof_set, ArchivePreviewItem, ArchiveReceipt, CancellationReceipt, DeletionReport,
    ExportArtifact, HostedArchiveService, ProofSetInput,
};
use pqvcs_server_hosted::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted::hosted_review::{
    FailureProjection, IngestOutcome, ProofIngest, QueueFilter, QueueItem, QueueItemKind,
    QueueOutcome, RefusalReportSubmission, ReviewPolicyPin, ServiceProjection,
    SharedExceptionQueue,
};
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, ScopedPolicyRelease,
};
use pqvcs_server_ops::hosted_operations::{
    commit_scoped_mutation, verify_audit_checkpoint, AuditAction, AuditAtomicCommitter, AuditChain,
    AuditCheckpoint, AuditEvent, AuditEventFact, AuditOutcome, HostedOperationsError,
    ScopedMutationFact,
};
use pqvcs_server_proofs::change_proof::{
    self, sha384, ProofRecord, ProofSignatureVerifier, ProofTrustAnchors, RecordKind,
    SignatureVerificationRefusal, TrustedProofKey,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, HostedGrant, HostedScope, HostedScope as CoreScope,
};

const SUBJECT: &[u8] = b"hosted-control-plane";
const TAG: &[u8] = b"pqvcs/hosted-control-plane/v1\0";
const JOURNAL_HEAD_TAG: &[u8] = b"pqvcs/hosted-control-plane/v2\0";
const JOURNAL_CHAIN_TAG: &[u8] = b"pqvcs/hosted-control-plane-journal-chain/v1\0";
const JOURNAL_HEAD_BYTES: usize = JOURNAL_HEAD_TAG.len() + 8 + 48;
const MAX_EVENTS: usize = 65_536;
const EV_ENROLL: u64 = 1;
const EV_POLICY: u64 = 2;
const EV_REVIEW: u64 = 3;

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
const R_PROOF: u64 = 1;
const R_REPORT: u64 = 2;
const R_CLAIM: u64 = 3;
const R_HANDOFF: u64 = 4;
const R_REVIEWED: u64 = 5;
const R_TRUST_ANCHORS: u64 = 6;
const R_GET: u64 = 20;
const R_LIST: u64 = 21;

fn principal(identity: &str) -> [u8; 16] {
    let mut x = b"pqvcs/hosted-principal/v1\0".to_vec();
    x.extend_from_slice(identity.as_bytes());
    let d = sha384(&x);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}
fn bad() -> TransportError {
    TransportError::MalformedFrame("control-plane payload")
}
fn rej(text: impl Into<String>) -> TransportError {
    TransportError::Rejected(text.into())
}
fn store_err(error: impl std::fmt::Display) -> TransportError {
    rej(format!("hosted state store: {error}"))
}
fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], TransportError> {
    bytes.try_into().map_err(|_| bad())
}
fn rb<'a>(r: &mut Reader<'a>) -> Result<Vec<u8>, TransportError> {
    Ok(r.b().map_err(|_| bad())?.bytes.to_vec())
}
fn ru(r: &mut Reader<'_>) -> Result<u64, TransportError> {
    r.u64().map_err(|_| bad())
}
fn done(r: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if r.pos() == len {
        Ok(())
    } else {
        Err(bad())
    }
}
fn outcome<T>(value: &HostOutcome<T>) -> &'static str {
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
fn key(scope: &WireScope) -> Vec<u8> {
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
fn matches_wire(wire: &WireScope, core: &CoreScope) -> bool {
    wire.team == core.team_id
        && wire.repository == core.repository.repository_id
        && wire.authority_journal == core.authority_journal_id
        && wire.target_log == core.target_log_id
        && wire.target.as_bytes() == core.target.as_slice()
}
fn wire_scope(scope: &CoreScope) -> Result<WireScope, TransportError> {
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

fn system_now_ms() -> Result<u64, TransportError> {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| TransportError::Rejected("system clock before epoch".into()))?;
    u64::try_from(duration.as_millis())
        .map_err(|_| TransportError::Rejected("system clock overflow".into()))
}

fn event(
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

fn parse_event(bytes: &[u8]) -> Result<EventFields, TransportError> {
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
fn snap(events: &[Vec<u8>]) -> Vec<u8> {
    let mut out = TAG.to_vec();
    let _ = put_n(&mut out, events.len());
    for event in events {
        let _ = put_b(&mut out, event);
    }
    out
}
fn next_journal_chain_hash(prev: &[u8; 48], event_bytes: &[u8]) -> [u8; 48] {
    let mut preimage = Vec::with_capacity(JOURNAL_CHAIN_TAG.len() + 48 + 8 + event_bytes.len());
    preimage.extend_from_slice(JOURNAL_CHAIN_TAG);
    preimage.extend_from_slice(prev);
    put_u64(&mut preimage, event_bytes.len() as u64);
    preimage.extend_from_slice(event_bytes);
    sha384(&preimage)
}
fn journal_head(event_count: u64, chain_hash: [u8; 48]) -> Vec<u8> {
    let mut out = Vec::with_capacity(JOURNAL_HEAD_BYTES);
    out.extend_from_slice(JOURNAL_HEAD_TAG);
    put_u64(&mut out, event_count);
    out.extend_from_slice(&chain_hash);
    out
}
fn parse_journal_head(bytes: &[u8]) -> Result<(u64, Option<[u8; 48]>), TransportError> {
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
fn parse_snap(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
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
fn encode_stored_result(outcome: &str, result: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, outcome.as_bytes());
    let _ = put_b(&mut out, result);
    out
}

fn decode_stored_result(bytes: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
    let mut r = Reader::new(bytes);
    let outcome = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    let result = rb(&mut r)?;
    done(&r, bytes.len())?;
    Ok((outcome, result))
}

fn retry_outcome(outcome: String) -> String {
    if outcome == "host-accepted" {
        "host-inert-retry".to_owned()
    } else {
        outcome
    }
}

struct Applied {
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
struct IndexedEvent {
    payload: Vec<u8>,
    outcome: String,
    result: Vec<u8>,
}

/// Operations-audit binding for the transactional control plane.
///
/// `scope_digest` must be the same scoped storage boundary that owns the
/// transaction rows. `commit_time_ms` is the service's checked nonzero upper
/// time bound; zero timestamps are rejected fail-closed rather than fabricated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlPlaneOperationsAudit {
    scope_digest: [u8; 48],
    commit_time_ms: u64,
}

impl ControlPlaneOperationsAudit {
    /// Creates a binding after validating both the scoped store digest and a
    /// nonzero trusted-time upper bound.
    pub fn new(scope_digest: [u8; 48], commit_time_ms: u64) -> Result<Self, TransportError> {
        if scope_digest == [0u8; 48] {
            return Err(rej("control-plane operations audit scope invalid"));
        }
        if commit_time_ms == 0 {
            return Err(rej(
                "control-plane operations audit commit_time_ms must be nonzero",
            ));
        }
        Ok(Self {
            scope_digest,
            commit_time_ms,
        })
    }

    const fn event_time_ms(&self) -> u64 {
        self.commit_time_ms
    }
}

/// Returns the domain-separated digest for one canonical hosted scope.
///
/// Matches `PgHostedStore::scope_key()` byte-for-byte so per-scope operations
/// audit chains and incident controls share the exact same tenancy boundary.
pub fn hosted_scope_digest(scope: &CoreScope) -> Result<[u8; 48], TransportError> {
    let encoded = scope
        .encode_vec()
        .map_err(|_| rej("hosted scope encoding"))?;
    if encoded.is_empty() {
        return Err(rej("hosted scope empty"));
    }
    let mut preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    preimage.extend_from_slice(&encoded);
    Ok(sha384(&preimage))
}

struct ControlPlaneAuditState {
    binding: ControlPlaneOperationsAudit,
    chains: BTreeMap<[u8; 48], AuditChain>,
}

struct ControlPlaneAtomicCommitter<'a> {
    executor: &'a mut dyn FencedOperationExecutor,
    intent: OperationIntent,
    expected_revision: u64,
    expected_fence: FenceToken,
    state: Vec<u8>,
    journal_entry: Option<Vec<u8>>,
    journal_backfill: Vec<Vec<u8>>,
    result: Vec<u8>,
    effect_digest: [u8; 48],
    success: Option<TransactionSuccess>,
    inert_retry_success: Option<TransactionSuccess>,
}

impl AuditAtomicCommitter for ControlPlaneAtomicCommitter<'_> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<pqvcs_server_ops::hosted_operations::AuditCommitReceipt, HostedOperationsError>
    {
        if self.success.is_some() || self.inert_retry_success.is_some() {
            return Err(HostedOperationsError::InvalidInput(
                "duplicate atomic commit",
            ));
        }
        if mutation.subject_digest != sha384(SUBJECT)
            || mutation.effect_digest != self.effect_digest
        {
            return Err(HostedOperationsError::InvalidInput(
                "mutation effect binding",
            ));
        }
        let audit = audit_event.payload().to_vec();
        let expected_audit_digest = sha384(&audit);
        let tx_request = OperationRequest {
            intent: self.intent.clone(),
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: self.expected_revision,
                expected_fence: self.expected_fence,
                state: self.state.clone(),
                result: self.result.clone(),
                audit,
                outbox: Vec::new(),
                quota: Vec::new(),
                journal_entry: self.journal_entry.take(),
                journal_backfill: std::mem::take(&mut self.journal_backfill),
            },
        };
        let success = self
            .executor
            .execute(tx_request)
            .map_err(control_plane_operations_failure)?;
        if success.disposition == TransactionDisposition::InertRetry {
            // Another commit already finalized this exact intent (possibly at a
            // different revision or timestamp). Return early so
            // `commit_scoped_mutation` does not advance the in-memory chain
            // with our speculative event; the caller reloads durable state and
            // replays the authoritative audit chain before replying.
            self.inert_retry_success = Some(success);
            return Err(HostedOperationsError::AuditIndeterminate);
        }
        if success.receipt.revision != mutation.revision
            || success.receipt.audit_digest != expected_audit_digest
            || success.receipt.state_digest != sha384(&self.state)
            || success.receipt.result != self.result
        {
            return Err(HostedOperationsError::AuditChainMismatchAfterCommit);
        }
        let receipt = pqvcs_server_ops::hosted_operations::AuditCommitReceipt {
            commit_sequence: success.receipt.revision,
        };
        self.success = Some(success);
        Ok(receipt)
    }
}

fn control_plane_operations_failure(error: TransactionFailure) -> HostedOperationsError {
    match error {
        TransactionFailure::Conflict(_) => HostedOperationsError::AuditConflict,
        TransactionFailure::Indeterminate => HostedOperationsError::AuditIndeterminate,
        TransactionFailure::QuotaExceeded | TransactionFailure::Unavailable => {
            HostedOperationsError::AuditUnavailable
        }
        TransactionFailure::InvalidInput(_) => {
            HostedOperationsError::InvalidInput("control-plane transaction input")
        }
        TransactionFailure::Corrupted => HostedOperationsError::AuditChainMismatchAfterCommit,
    }
}

fn operations_audit_response(
    request_id: Vec<u8>,
    error: HostedOperationsError,
) -> Result<HostedResponse, TransportError> {
    match error {
        HostedOperationsError::AuditConflict => {
            HostedResponse::new(request_id, "host-conflict", Vec::new())
        }
        HostedOperationsError::AuditIndeterminate => {
            HostedResponse::new(request_id, "host-indeterminate", Vec::new())
        }
        HostedOperationsError::AuditUnavailable | HostedOperationsError::CapacityExceeded(_) => {
            HostedResponse::new(request_id, "host-unavailable", Vec::new())
        }
        HostedOperationsError::AuditChainMismatchAfterCommit => Err(rej(
            "control-plane atomic transaction/audit reread mismatch",
        )),
        HostedOperationsError::InvalidInput(detail) => Err(rej(format!(
            "control-plane operations audit input: {detail}"
        ))),
        HostedOperationsError::Record(_) => Err(rej("control-plane audit encoding failure")),
    }
}

fn operations_audit_action(kind: u64) -> Result<AuditAction, TransportError> {
    match kind {
        EV_ENROLL => Ok(AuditAction::Enroll),
        EV_POLICY => Ok(AuditAction::PolicyPublish),
        EV_REVIEW => Ok(AuditAction::EvidenceWrite),
        _ => Err(rej("unknown control-plane audit action")),
    }
}

fn operations_audit_outcome(outcome: &str) -> Result<AuditOutcome, TransportError> {
    Ok(match outcome {
        "host-accepted" => AuditOutcome::Accepted,
        "host-inert-retry" => AuditOutcome::InertRetry,
        "host-conflict" => AuditOutcome::Conflict,
        "host-deny-scope" => AuditOutcome::DenyScope,
        "host-incomplete" => AuditOutcome::Incomplete,
        "host-indeterminate" => AuditOutcome::Indeterminate,
        "host-unavailable" => AuditOutcome::Unavailable,
        "host-retention-expired" => AuditOutcome::RetentionExpired,
        _ => return Err(rej("unknown control-plane audit outcome")),
    })
}

fn operations_actor_alias(scope_digest: &[u8; 48], actor: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-control-plane-operations-actor/v1 ".to_vec();
    preimage.extend_from_slice(scope_digest);
    put_u64(&mut preimage, actor.len() as u64);
    preimage.extend_from_slice(actor.as_bytes());
    let digest = sha384(&preimage);
    let mut alias = [0u8; 16];
    alias.copy_from_slice(&digest[..16]);
    alias
}

fn control_plane_effect_digest(state: &[u8], result: &[u8]) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-control-plane-effect/v1 ".to_vec();
    for bytes in [state, result] {
        put_u64(&mut preimage, bytes.len() as u64);
        preimage.extend_from_slice(bytes);
    }
    sha384(&preimage)
}

fn replay_control_plane_audit_chains(
    binding: ControlPlaneOperationsAudit,
    payloads: &[Vec<u8>],
    expected_revision: u64,
) -> Result<BTreeMap<[u8; 48], AuditChain>, TransportError> {
    let _ = AuditChain::new(binding.scope_digest)
        .map_err(|_| rej("control-plane audit scope invalid"))?;
    let expected_subject = sha384(SUBJECT);
    let mut grouped: BTreeMap<[u8; 48], Vec<AuditEvent>> = BTreeMap::new();
    for (index, payload) in payloads.iter().enumerate() {
        let event = AuditEvent::decode(payload)
            .map_err(|_| rej("control-plane audit replay decode failure"))?;
        let expected_event_revision = (index as u64) + 1;
        if event.fact().subject_digest != expected_subject {
            return Err(rej("control-plane audit replay subject mismatch"));
        }
        if event.fact().revision != expected_event_revision {
            return Err(rej("control-plane audit replay revision mismatch"));
        }
        grouped
            .entry(event.fact().scope_digest)
            .or_default()
            .push(event);
    }
    if payloads.is_empty() {
        if expected_revision != 0 {
            return Err(rej(
                "control-plane audit replay missing events for committed revision",
            ));
        }
        return Ok(BTreeMap::new());
    }
    if (payloads.len() as u64) != expected_revision {
        return Err(rej(
            "control-plane audit replay event count does not match state revision",
        ));
    }
    let mut chains = BTreeMap::new();
    for (scope_digest, events) in grouped {
        let chain = AuditChain::replay(&events)
            .map_err(|_| rej("control-plane audit replay linkage failure"))?;
        if chain.scope_digest() != &scope_digest {
            return Err(rej("control-plane audit scope mismatch"));
        }
        chains.insert(scope_digest, chain);
    }
    Ok(chains)
}

trait FencedOperationExecutor {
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

enum Evaluation {
    Direct(HostedResponse),
    Mutation {
        kind: u64,
        applied: Applied,
        evaluation_time_ms: Option<u64>,
    },
}

struct LoadedJournal {
    revision: u64,
    fence: u64,
    events: Vec<Vec<u8>>,
    chain_hash: [u8; 48],
    legacy_snapshot: bool,
}

struct Plane<S> {
    store: S,
    clock: ServerClock,
    scopes: HostedScopeService,
    queue: SharedExceptionQueue,
    core_scopes: BTreeMap<Vec<u8>, CoreScope>,
    request_index: HashMap<(u64, Vec<u8>), IndexedEvent>,
    event_count: usize,
    journal_chain_hash: [u8; 48],
    legacy_snapshot: bool,
    state_dirty: bool,
    revision: u64,
    fence: u64,
    durable_failure: bool,
    transaction_executor: Option<Box<dyn FencedOperationExecutor + Send>>,
    operations_audit: Option<ControlPlaneAuditState>,
}
impl<S: HostedStateStore> Plane<S> {
    fn load_journal_events(store: &mut S) -> Result<LoadedJournal, TransportError> {
        let loaded = store.load_journal(SUBJECT).map_err(store_err)?;
        match loaded {
            None => Ok(LoadedJournal {
                revision: 0,
                fence: 0,
                events: Vec::new(),
                chain_hash: [0u8; 48],
                legacy_snapshot: false,
            }),
            Some(snapshot) => {
                let revision = snapshot.head.revision;
                let fence = snapshot.head.fence.get();
                if snapshot.entries.is_empty() {
                    if snapshot.head.bytes.starts_with(TAG) {
                        let events = parse_snap(&snapshot.head.bytes)?;
                        let mut chain_hash = [0u8; 48];
                        for raw_event in &events {
                            chain_hash = next_journal_chain_hash(&chain_hash, raw_event);
                        }
                        Ok(LoadedJournal {
                            revision,
                            fence,
                            events,
                            chain_hash,
                            legacy_snapshot: true,
                        })
                    } else {
                        let (count, head_hash) = parse_journal_head(&snapshot.head.bytes)?;
                        if count == 0 && head_hash.is_none_or(|hash| hash == [0u8; 48]) {
                            Ok(LoadedJournal {
                                revision,
                                fence,
                                events: Vec::new(),
                                chain_hash: [0u8; 48],
                                legacy_snapshot: false,
                            })
                        } else {
                            Err(bad())
                        }
                    }
                } else {
                    let (expected_count, head_hash) = parse_journal_head(&snapshot.head.bytes)?;
                    if expected_count != snapshot.entries.len() as u64 {
                        return Err(bad());
                    }
                    if snapshot.entries.len() > MAX_EVENTS {
                        return Err(TransportError::FrameTooLarge);
                    }
                    let mut last_seq = 0u64;
                    let mut chain_hash = [0u8; 48];
                    let mut events = Vec::with_capacity(snapshot.entries.len());
                    for entry in snapshot.entries {
                        if entry.sequence <= last_seq {
                            return Err(bad());
                        }
                        last_seq = entry.sequence;
                        chain_hash = next_journal_chain_hash(&chain_hash, &entry.payload);
                        events.push(entry.payload);
                    }
                    if let Some(expected_hash) = head_hash {
                        if chain_hash != expected_hash {
                            return Err(bad());
                        }
                    }
                    Ok(LoadedJournal {
                        revision,
                        fence,
                        events,
                        chain_hash,
                        legacy_snapshot: false,
                    })
                }
            }
        }
    }

    fn open(store: S) -> Result<Self, TransportError> {
        Self::open_with_clock(store, Arc::new(system_now_ms))
    }

    fn open_with_clock(mut store: S, clock: ServerClock) -> Result<Self, TransportError> {
        let loaded = Self::load_journal_events(&mut store)?;
        let mut plane = Self {
            store,
            clock,
            scopes: HostedScopeService::new(),
            queue: SharedExceptionQueue::new(),
            core_scopes: BTreeMap::new(),
            request_index: HashMap::with_capacity(loaded.events.len()),
            event_count: 0,
            journal_chain_hash: loaded.chain_hash,
            legacy_snapshot: loaded.legacy_snapshot,
            state_dirty: false,
            revision: loaded.revision,
            fence: loaded.fence,
            durable_failure: false,
            transaction_executor: None,
            operations_audit: None,
        };
        for raw_event in loaded.events {
            let (kind, actor, request_id, payload, outcome, result, evaluation_time_ms) =
                parse_event(&raw_event)?;
            plane.apply(kind, &actor, &request_id, &payload, evaluation_time_ms)?;
            plane
                .request_index
                .entry((kind, request_id))
                .or_insert(IndexedEvent {
                    payload,
                    outcome,
                    result,
                });
            plane.event_count += 1;
        }
        Ok(plane)
    }
    fn now_ms(&self) -> Result<u64, TransportError> {
        (self.clock)()
    }
    fn scope(&self, wire: &WireScope) -> Option<CoreScope> {
        self.core_scopes.get(&key(wire)).cloned()
    }
    fn caller(identity: &str, scope: &CoreScope) -> HostedCaller {
        HostedCaller::enrolled(scope.team_id, principal(identity))
    }
    fn apply(
        &mut self,
        kind: u64,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
        evaluation_time_ms: Option<u64>,
    ) -> Result<Applied, TransportError> {
        match kind {
            EV_ENROLL => self.apply_enroll(actor, request_id, payload),
            EV_POLICY => self.apply_policy(actor, request_id, payload),
            EV_REVIEW => self.apply_review(actor, payload, evaluation_time_ms),
            _ => Err(bad()),
        }
    }
    fn apply_enroll(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let preview_bytes = rb(&mut r)?;
        let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
        if count > 32 {
            return Err(bad());
        }
        let mut identities = BTreeSet::from([actor.to_owned()]);
        for _ in 0..count {
            let identity = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
            if identity.is_empty() || identity.len() > 128 {
                return Err(bad());
            }
            identities.insert(identity);
        }
        done(&r, payload.len())?;
        let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
        let grants = preview.requested_grants.clone();
        let initial = identities
            .iter()
            .map(|x| (principal(x), grants.clone()))
            .collect();
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .enroll(&rid, preview.clone(), initial)
            .map_err(|e| rej(e.to_string()))?;
        if matches!(
            result,
            HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
        ) {
            let wire = wire_scope(&preview.scope)?;
            self.core_scopes.insert(key(&wire), preview.scope.clone());
        }
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    fn apply_policy(
        &mut self,
        actor: &str,
        request_id: &[u8],
        payload: &[u8],
    ) -> Result<Applied, TransportError> {
        let mut r = Reader::new(payload);
        let scope_key = rb(&mut r)?;
        let key_bytes = rb(&mut r)?;
        let release_bytes = rb(&mut r)?;
        done(&r, payload.len())?;
        let wire = decode_wire_key(&scope_key)?;
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        let release = match verify_release(&scope, &key_bytes, &release_bytes) {
            Ok(x) => x,
            Err(code) => return Ok(Applied::new(code, Vec::new(), false)),
        };
        let rid = HostedRequestId::new(request_id.to_vec()).map_err(|_| bad())?;
        let result = self
            .scopes
            .publish_policy(Self::caller(actor, &scope), &scope, &rid, release)
            .map_err(|e| rej(e.to_string()))?;
        Ok(Applied::new(
            outcome(&result),
            Vec::new(),
            matches!(result, HostOutcome::Accepted(_)),
        ))
    }

    fn apply_review(
        &mut self,
        actor: &str,
        payload: &[u8],
        evaluation_time_ms: Option<u64>,
    ) -> Result<Applied, TransportError> {
        let mut head = Reader::new(payload);
        let op = ru(&mut head)?;
        let wire = decode_wire_key(&rb(&mut head)?)?;
        let body = &payload[head.pos()..];
        let Some(scope) = self.scope(&wire) else {
            return Ok(Applied::new("host-incomplete", Vec::new(), false));
        };
        if !self
            .scopes
            .has_grant(&scope, principal(actor), HostedGrant::Reviewer)
        {
            return Ok(Applied::new("host-deny-scope", Vec::new(), false));
        }
        let mut r = Reader::new(body);
        match op {
            R_TRUST_ANCHORS => {
                let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
                if count == 0 || count > 32 {
                    return Err(bad());
                }
                let mut keys = Vec::with_capacity(count);
                for _ in 0..count {
                    let alg = rb(&mut r)?;
                    let pk = rb(&mut r)?;
                    let key = TrustedProofKey::new(alg, pk).map_err(|_| bad())?;
                    keys.push(key);
                }
                done(&r, body.len())?;
                let caller = principal(actor);
                if !self
                    .scopes
                    .has_grant(&scope, caller, HostedGrant::PolicyPublisher)
                    && !self
                        .scopes
                        .has_grant(&scope, caller, HostedGrant::RetentionAdministrator)
                {
                    return Ok(Applied::new("host-deny-scope", Vec::new(), false));
                }
                let anchors = ProofTrustAnchors::new(keys)
                    .map_err(|_| bad())?
                    .with_verifier(kernel_proof_verifier());
                self.scopes
                    .set_proof_trust_anchors(&scope, anchors.clone())
                    .map_err(|e| rej(e.to_string()))?;
                self.queue
                    .set_trust_anchors(scope, anchors)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new("host-accepted", Vec::new(), true))
            }
            R_PROOF => {
                let attempt_id = rb(&mut r)?;
                let proof_bytes = rb(&mut r)?;
                let service = service_projection(&mut r)?;
                let _client_time = ru(&mut r)?;
                done(&r, body.len())?;
                let eval_time = evaluation_time_ms.ok_or_else(bad)?;
                let input = ProofIngest::new(attempt_id, proof_bytes, service, eval_time)
                    .map_err(|_| bad())?;
                if let Some(active) = self.scopes.active_policy_release(&scope) {
                    if !proof_matches_active_release(&input.proof_bytes, active) {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                }
                let ingested = match self.queue.ingest_proof(&scope, &input) {
                    Ok(x) => x,
                    Err(pqvcs_server_hosted::hosted_review::HostedReviewError::ProofRefused(_)) => {
                        return Ok(Applied::new("host-conflict", Vec::new(), false));
                    }
                    Err(e) => return Err(rej(e.to_string())),
                };
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_REPORT => {
                let eval_time = evaluation_time_ms.ok_or_else(bad)?;
                let input = report_input(&mut r, eval_time)?;
                done(&r, body.len())?;
                let ingested = self
                    .queue
                    .ingest_refusal_report(&scope, &input)
                    .map_err(|e| rej(e.to_string()))?;
                Ok(Applied::new(
                    "host-accepted",
                    encode_ingest(&ingested),
                    true,
                ))
            }
            R_CLAIM | R_HANDOFF | R_REVIEWED => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                let expected = ru(&mut r)?;
                let _client_time = ru(&mut r)?;
                let time = evaluation_time_ms.ok_or_else(bad)?;
                let result = match op {
                    R_CLAIM => {
                        done(&r, body.len())?;
                        self.queue
                            .claim(&scope, subject, actor.as_bytes(), expected, time)
                    }
                    R_HANDOFF => {
                        let next = rb(&mut r)?;
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.hand_off(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &next,
                            &note,
                        )
                    }
                    _ => {
                        let note = rb(&mut r)?;
                        done(&r, body.len())?;
                        self.queue.mark_reviewed(
                            &scope,
                            subject,
                            actor.as_bytes(),
                            expected,
                            time,
                            &note,
                        )
                    }
                };
                match result {
                    Ok(revision) => {
                        let mut out = Vec::new();
                        put_u64(&mut out, revision);
                        Ok(Applied::new("host-accepted", out, true))
                    }
                    Err(
                        pqvcs_server_hosted::hosted_review::HostedReviewError::RevisionConflict {
                            ..
                        },
                    ) => Ok(Applied::new("host-conflict", Vec::new(), true)),
                    Err(_) => Ok(Applied::new("host-conflict", Vec::new(), false)),
                }
            }
            R_GET => {
                let subject = fixed::<16>(&rb(&mut r)?)?;
                done(&r, body.len())?;
                match self.queue.get(&scope, subject) {
                    Ok(item) => Ok(Applied::new("host-accepted", encode_item(&item), false)),
                    Err(_) => Ok(Applied::new("host-incomplete", Vec::new(), false)),
                }
            }
            R_LIST => {
                let run_id = read_opt(&mut r)?;
                let target_ref = read_opt(&mut r)?;
                let policy_digest = read_opt(&mut r)?.map(|x| fixed::<48>(&x)).transpose()?;
                let policy_epoch = read_u64_opt(&mut r)?;
                let policy_version = read_u64_opt(&mut r)?;
                let outcome = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueOutcome::Accepted),
                    2 => Some(QueueOutcome::Refused),
                    3 => Some(QueueOutcome::Incomplete),
                    _ => return Err(bad()),
                };
                let kind = match ru(&mut r)? {
                    0 => None,
                    1 => Some(QueueItemKind::AcceptedProof),
                    2 => Some(QueueItemKind::RefusalReport),
                    3 => Some(QueueItemKind::IncompleteEvidence),
                    _ => return Err(bad()),
                };
                let include_superseded = match ru(&mut r)? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                let offset = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                let limit = usize::try_from(ru(&mut r)?).map_err(|_| bad())?;
                done(&r, body.len())?;
                let filter = QueueFilter {
                    run_id,
                    target_ref,
                    policy_digest,
                    policy_epoch,
                    policy_version,
                    outcome,
                    kind,
                    include_superseded,
                    offset,
                    limit,
                };
                let summaries = self.queue.list(&scope, &filter);
                let mut items = Vec::new();
                for summary in summaries {
                    if let Ok(item) = self.queue.get(&scope, summary.subject_id) {
                        items.push(item);
                    }
                }
                let mut out = Vec::new();
                let _ = put_n(&mut out, items.len());
                for item in items {
                    let _ = put_b(&mut out, &encode_item(&item));
                }
                Ok(Applied::new("host-accepted", out, false))
            }
            _ => Err(bad()),
        }
    }

    fn cached(&self, kind: u64, request: &HostedRequest) -> Option<(String, Vec<u8>)> {
        let entry = self
            .request_index
            .get(&(kind, request.request_id.clone()))?;
        if entry.payload == request.payload {
            Some((retry_outcome(entry.outcome.clone()), entry.result.clone()))
        } else {
            Some(("host-conflict".to_owned(), Vec::new()))
        }
    }

    fn persist(
        &mut self,
        kind: u64,
        actor: &str,
        request: &HostedRequest,
        applied: Applied,
        evaluation_time_ms: Option<u64>,
    ) -> Result<(String, Vec<u8>), TransportError> {
        if applied.journal {
            if self.event_count >= MAX_EVENTS {
                return Ok(("host-unavailable".to_owned(), Vec::new()));
            }
            let next_count = self
                .event_count
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let raw_event = event(
                kind,
                actor,
                &request.request_id,
                &request.payload,
                applied.outcome,
                &applied.result,
                evaluation_time_ms,
            );
            let next_chain_hash = next_journal_chain_hash(&self.journal_chain_hash, &raw_event);
            let head = journal_head(next_count as u64, next_chain_hash);
            let next_fence = self
                .fence
                .checked_add(1)
                .ok_or(TransportError::FrameTooLarge)?;
            let mut audit = Vec::new();
            let _ = put_b(&mut audit, request.operation.as_bytes());
            let _ = put_b(&mut audit, &request.request_id);
            let committed = self.store.append_journal(
                SUBJECT,
                self.revision,
                FenceToken::new(self.fence),
                FenceToken::new(next_fence),
                &head,
                &raw_event,
                &audit,
                &[],
            );
            match committed {
                Ok(commit) => {
                    self.revision = commit.revision;
                    self.fence = commit.fence.get();
                    self.event_count = next_count;
                    self.journal_chain_hash = next_chain_hash;
                    self.legacy_snapshot = false;
                    self.request_index
                        .entry((kind, request.request_id.clone()))
                        .or_insert(IndexedEvent {
                            payload: request.payload.clone(),
                            outcome: applied.outcome.to_owned(),
                            result: applied.result.clone(),
                        });
                }
                Err(error) => {
                    self.durable_failure = true;
                    return Err(store_err(error));
                }
            }
        }
        Ok((applied.outcome.to_owned(), applied.result))
    }

    fn restore_authoritative_state(&mut self) {
        if self.reload_durable_state_and_audit().is_err() {
            self.state_dirty = true;
        }
    }

    fn transaction_actor(actor: &str) -> Vec<u8> {
        let mut preimage = b"pqvcs/hosted-control-plane-actor/v1\0".to_vec();
        preimage.extend_from_slice(actor.as_bytes());
        sha384(&preimage).to_vec()
    }

    fn transaction_audit(
        actor: &str,
        request: &HostedRequest,
        outcome: &str,
        state: &[u8],
    ) -> Vec<u8> {
        let mut out = b"pqvcs/hosted-control-plane-transaction-audit/v1\0".to_vec();
        let _ = put_b(&mut out, Self::transaction_actor(actor).as_slice());
        let _ = put_b(&mut out, request.operation.as_bytes());
        let _ = put_b(&mut out, &request.request_id);
        let _ = put_b(&mut out, outcome.as_bytes());
        let _ = put_b(&mut out, &sha384(state));
        out
    }

    fn transaction_failure_response(
        request_id: Vec<u8>,
        failure: TransactionFailure,
    ) -> Result<HostedResponse, TransportError> {
        match failure {
            TransactionFailure::Conflict(_) => {
                HostedResponse::new(request_id, "host-conflict", Vec::new())
            }
            TransactionFailure::Indeterminate => {
                HostedResponse::new(request_id, "host-indeterminate", Vec::new())
            }
            TransactionFailure::QuotaExceeded | TransactionFailure::Unavailable => {
                HostedResponse::new(request_id, "host-unavailable", Vec::new())
            }
            TransactionFailure::InvalidInput(detail) => Err(rej(format!(
                "fenced control-plane transaction input: {detail}"
            ))),
            TransactionFailure::Corrupted => Err(rej("fenced control-plane transaction corrupt")),
        }
    }

    fn reload_durable_state_and_audit(&mut self) -> Result<(), TransportError> {
        let loaded = Self::load_journal_events(&mut self.store)?;
        let replayed_chains = if let Some(audit_state) = self.operations_audit.as_ref() {
            let audit_payloads = self
                .transaction_executor
                .as_mut()
                .ok_or_else(|| rej("transactional control-plane executor absent"))?
                .read_audit_payloads(SUBJECT)
                .map_err(store_err)?;
            Some(replay_control_plane_audit_chains(
                audit_state.binding,
                &audit_payloads,
                loaded.revision,
            )?)
        } else {
            None
        };
        let original_scopes = std::mem::replace(&mut self.scopes, HostedScopeService::new());
        let original_queue = std::mem::replace(&mut self.queue, SharedExceptionQueue::new());
        let original_core_scopes = std::mem::take(&mut self.core_scopes);
        let mut new_index = HashMap::with_capacity(loaded.events.len());
        let mut replay_result = Ok(());
        for event in &loaded.events {
            match parse_event(event).and_then(
                |(kind, actor, request_id, payload, outcome, result, evaluation_time_ms)| {
                    self.apply(kind, &actor, &request_id, &payload, evaluation_time_ms)?;
                    new_index.entry((kind, request_id)).or_insert(IndexedEvent {
                        payload,
                        outcome,
                        result,
                    });
                    Ok(())
                },
            ) {
                Ok(()) => {}
                Err(error) => {
                    replay_result = Err(error);
                    break;
                }
            }
        }
        if let Err(error) = replay_result {
            self.scopes = original_scopes;
            self.queue = original_queue;
            self.core_scopes = original_core_scopes;
            return Err(error);
        }
        self.event_count = loaded.events.len();
        self.journal_chain_hash = loaded.chain_hash;
        self.legacy_snapshot = loaded.legacy_snapshot;
        self.state_dirty = false;
        self.request_index = new_index;
        self.revision = loaded.revision;
        self.fence = loaded.fence;
        if let (Some(audit_state), Some(chains)) = (self.operations_audit.as_mut(), replayed_chains)
        {
            audit_state.chains = chains;
        }
        Ok(())
    }

    fn resolve_audit_scope(&self, request: &HostedRequest) -> Result<CoreScope, TransportError> {
        let scope_key = key(&request.scope);
        if let Some(scope) = self.core_scopes.get(&scope_key) {
            return Ok(scope.clone());
        }
        if request.operation == "enroll" {
            let mut r = Reader::new(&request.payload);
            let preview_bytes = rb(&mut r)?;
            let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
            if matches_wire(&request.scope, &preview.scope) {
                return Ok(preview.scope);
            }
        }
        Err(rej("control-plane audit scope unknown"))
    }
    #[allow(clippy::too_many_lines)]
    fn handle_transactional(
        &mut self,
        actor: &str,
        request: HostedRequest,
        _kind: u64,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        if self.transaction_executor.is_none() {
            return Err(rej("transactional control-plane executor absent"));
        }
        let intent = OperationIntent {
            operation: request.operation.clone().into_bytes(),
            request_id: request.request_id.clone(),
            subject: SUBJECT.to_vec(),
            actor: Self::transaction_actor(actor),
            request_digest: Self::request_digest(&request),
        };
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();
        let resolution = self
            .transaction_executor
            .as_mut()
            .expect("executor presence checked")
            .resolve_operation(&operation, &request_id);
        let mut pending_fence = None;
        match resolution {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                // The committed resolution is final. Supply a valid deterministic
                // acknowledgement request; execute resolves the committed receipt
                // before using this input and still requires fresh custody coverage.
                let state = journal_head(self.event_count as u64, self.journal_chain_hash);
                let audit = Self::transaction_audit(actor, &request, "host-acknowledged", &state);
                let tx_request = OperationRequest {
                    intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision: self.revision,
                        expected_fence: FenceToken::new(self.fence),
                        state,
                        result: receipt.result.clone(),
                        audit,
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let success = match self
                    .transaction_executor
                    .as_mut()
                    .expect("executor presence checked")
                    .execute(tx_request)
                {
                    Ok(success) => success,
                    Err(failure) => {
                        return Self::transaction_failure_response(request.request_id, failure)
                    }
                };
                if self.revision < success.receipt.revision
                    || self.fence < success.receipt.fence.get()
                    || self.operations_audit.as_ref().is_some_and(|audit| {
                        audit
                            .chains
                            .values()
                            .map(AuditChain::event_count)
                            .sum::<u64>()
                            < success.receipt.revision
                    })
                {
                    self.reload_durable_state_and_audit()?;
                }
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                return HostedResponse::new(
                    request.request_id,
                    retry_outcome(stored_outcome),
                    stored_result,
                );
            }
            Ok(FencedResolution::Pending {
                intent: stored,
                reservation_fence,
            }) => {
                if stored != intent {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                pending_fence = Some(reservation_fence);
            }
            Ok(FencedResolution::Absent) => {}
            Err(failure) => {
                return Self::transaction_failure_response(request.request_id, failure);
            }
        }

        let evaluation = self.evaluate_inner(actor, &request, allow_bootstrap_enroll)?;
        let (kind, outcome, result, evaluation_time_ms) = match evaluation {
            Evaluation::Direct(response) => {
                if let Some(reservation_fence) = pending_fence {
                    if let Err(failure) = self
                        .transaction_executor
                        .as_mut()
                        .expect("executor presence checked")
                        .abort_pending_operation(&operation, &request_id, reservation_fence)
                    {
                        return Self::transaction_failure_response(request.request_id, failure);
                    }
                }
                return Ok(response);
            }
            Evaluation::Mutation {
                kind: evaluated_kind,
                applied,
                evaluation_time_ms,
            } => {
                if !applied.journal {
                    if let Some(reservation_fence) = pending_fence {
                        if let Err(failure) = self
                            .transaction_executor
                            .as_mut()
                            .expect("executor presence checked")
                            .abort_pending_operation(&operation, &request_id, reservation_fence)
                        {
                            return Self::transaction_failure_response(request.request_id, failure);
                        }
                    }
                    return HostedResponse::new(
                        request.request_id,
                        applied.outcome,
                        applied.result,
                    );
                }
                (
                    evaluated_kind,
                    applied.outcome.to_owned(),
                    applied.result.clone(),
                    evaluation_time_ms,
                )
            }
        };

        if self.event_count >= MAX_EVENTS {
            self.restore_authoritative_state();
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        let next_count = match self.event_count.checked_add(1) {
            Some(count) => count,
            None => {
                self.restore_authoritative_state();
                return Err(TransportError::FrameTooLarge);
            }
        };
        let raw_event = event(
            kind,
            actor,
            &request.request_id,
            &request.payload,
            &outcome,
            &result,
            evaluation_time_ms,
        );
        let next_chain_hash = next_journal_chain_hash(&self.journal_chain_hash, &raw_event);
        let state = journal_head(next_count as u64, next_chain_hash);
        let journal_backfill = if self.legacy_snapshot {
            match Self::load_journal_events(&mut self.store) {
                Ok(loaded) if loaded.legacy_snapshot => loaded.events,
                Ok(_) => Vec::new(),
                Err(error) => {
                    self.restore_authoritative_state();
                    return Err(error);
                }
            }
        } else {
            Vec::new()
        };
        let stored_result = encode_stored_result(&outcome, &result);
        let next_revision = match self.revision.checked_add(1) {
            Some(revision) => revision,
            None => {
                self.restore_authoritative_state();
                return Err(TransportError::FrameTooLarge);
            }
        };
        let effect_digest = control_plane_effect_digest(&state, &stored_result);
        let audit_scope = match self.resolve_audit_scope(&request) {
            Ok(scope) => scope,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let scope_digest = match hosted_scope_digest(&audit_scope) {
            Ok(digest) => digest,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let action = match operations_audit_action(kind) {
            Ok(action) => action,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let audit_outcome = match operations_audit_outcome(&outcome) {
            Ok(audit_outcome) => audit_outcome,
            Err(error) => {
                self.restore_authoritative_state();
                return Err(error);
            }
        };
        let (mut scope_chain, event_time_ms) = {
            let Some(audit_state) = self.operations_audit.as_ref() else {
                self.restore_authoritative_state();
                return Err(rej("control-plane operations audit chain absent"));
            };
            let chain = match audit_state.chains.get(&scope_digest) {
                Some(chain) => chain.clone(),
                None => match AuditChain::new(scope_digest) {
                    Ok(chain) => chain,
                    Err(_) => {
                        self.restore_authoritative_state();
                        return Err(rej("control-plane audit scope invalid"));
                    }
                },
            };
            (chain, audit_state.binding.event_time_ms())
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, actor),
            request_digest: Self::request_digest(&request),
            action,
            subject_digest: sha384(SUBJECT),
            revision: next_revision,
            outcome: audit_outcome,
            time_ms: event_time_ms,
        };
        let mutation = ScopedMutationFact {
            subject_digest: fact.subject_digest,
            revision: next_revision,
            effect_digest,
        };
        enum CommitOutcome {
            Accepted(TransactionSuccess),
            InertRetry(TransactionSuccess),
            Failed(HostedOperationsError),
        }
        let commit_outcome = {
            let executor = self
                .transaction_executor
                .as_mut()
                .expect("executor presence checked");
            let mut committer = ControlPlaneAtomicCommitter {
                executor: &mut **executor,
                intent,
                expected_revision: self.revision,
                expected_fence: FenceToken::new(self.fence),
                state,
                journal_entry: Some(raw_event),
                journal_backfill,
                result: stored_result,
                effect_digest,
                success: None,
                inert_retry_success: None,
            };
            let commit_result =
                commit_scoped_mutation(&mut scope_chain, &mut committer, fact, mutation);
            if let Some(inert_success) = committer.inert_retry_success.take() {
                CommitOutcome::InertRetry(inert_success)
            } else if let Err(error) = commit_result {
                CommitOutcome::Failed(error)
            } else {
                if let Some(audit_state) = self.operations_audit.as_mut() {
                    audit_state.chains.insert(scope_digest, scope_chain);
                }
                CommitOutcome::Accepted(
                    committer
                        .success
                        .take()
                        .expect("successful atomic commit returns success"),
                )
            }
        };
        match commit_outcome {
            CommitOutcome::Failed(error) => {
                self.restore_authoritative_state();
                operations_audit_response(request.request_id, error)
            }
            CommitOutcome::InertRetry(success) => {
                self.reload_durable_state_and_audit()?;
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                HostedResponse::new(
                    request.request_id,
                    retry_outcome(stored_outcome),
                    stored_result,
                )
            }
            CommitOutcome::Accepted(success) => {
                let (stored_outcome, stored_result) =
                    decode_stored_result(&success.receipt.result)?;
                self.event_count = next_count;
                self.journal_chain_hash = next_chain_hash;
                self.legacy_snapshot = false;
                self.request_index
                    .entry((kind, request.request_id.clone()))
                    .or_insert(IndexedEvent {
                        payload: request.payload,
                        outcome,
                        result,
                    });
                self.revision = success.receipt.revision;
                self.fence = success.receipt.fence.get();
                HostedResponse::new(request.request_id, stored_outcome, stored_result)
            }
        }
    }

    fn evaluate_inner(
        &mut self,
        actor: &str,
        request: &HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<Evaluation, TransportError> {
        let (kind, applied, evaluation_time_ms) = match request.operation.as_str() {
            "enroll" if !allow_bootstrap_enroll => {
                return Ok(Evaluation::Direct(HostedResponse::new(
                    request.request_id.clone(),
                    "host-deny-scope",
                    Vec::new(),
                )?));
            }
            "enroll" => {
                let mut r = Reader::new(&request.payload);
                let preview_bytes = rb(&mut r)?;
                let preview = EnrollmentPreview::decode(&preview_bytes).map_err(|_| bad())?;
                if !matches_wire(&request.scope, &preview.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if let Some((outcome, result)) = self.cached(EV_ENROLL, request) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        outcome,
                        result,
                    )?));
                }
                let applied = self.apply_enroll(actor, &request.request_id, &request.payload)?;
                (EV_ENROLL, applied, None)
            }
            "policy-publish" => {
                let mut r = Reader::new(&request.payload);
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if let Some((outcome, result)) = self.cached(EV_POLICY, request) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        outcome,
                        result,
                    )?));
                }
                let applied = self.apply_policy(actor, &request.request_id, &request.payload)?;
                (EV_POLICY, applied, None)
            }
            "policy-fetch" | "policy-sync" => {
                let Some(scope) = self.scope(&request.scope) else {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-incomplete",
                        Vec::new(),
                    )?));
                };
                let result = self.scopes.read_policy(Self::caller(actor, &scope), &scope);
                let bytes = match &result {
                    HostOutcome::Accepted(release) | HostOutcome::InertRetry(release) => {
                        release.bytes.clone()
                    }
                    _ => Vec::new(),
                };
                return Ok(Evaluation::Direct(HostedResponse::new(
                    request.request_id.clone(),
                    outcome(&result),
                    bytes,
                )?));
            }
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                let payload_key = rb(&mut r)?;
                if payload_key != key(&request.scope) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        "host-deny-scope",
                        Vec::new(),
                    )?));
                }
                if !matches!(op, R_GET | R_LIST) {
                    if let Some((outcome, result)) = self.cached(EV_REVIEW, request) {
                        return Ok(Evaluation::Direct(HostedResponse::new(
                            request.request_id.clone(),
                            outcome,
                            result,
                        )?));
                    }
                }
                let evaluation_time_ms =
                    if matches!(op, R_PROOF | R_REPORT | R_CLAIM | R_HANDOFF | R_REVIEWED) {
                        Some(self.now_ms()?)
                    } else {
                        None
                    };
                let applied = self.apply_review(actor, &request.payload, evaluation_time_ms)?;
                if matches!(op, R_GET | R_LIST) {
                    return Ok(Evaluation::Direct(HostedResponse::new(
                        request.request_id.clone(),
                        applied.outcome,
                        applied.result,
                    )?));
                }
                (EV_REVIEW, applied, evaluation_time_ms)
            }
            _ => return Err(TransportError::UnknownFrame),
        };
        Ok(Evaluation::Mutation {
            kind,
            applied,
            evaluation_time_ms,
        })
    }

    fn handle_inner(
        &mut self,
        actor: &str,
        request: HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        match self.evaluate_inner(actor, &request, allow_bootstrap_enroll)? {
            Evaluation::Direct(response) => Ok(response),
            Evaluation::Mutation {
                kind,
                applied,
                evaluation_time_ms,
            } => {
                let (outcome, result) =
                    self.persist(kind, actor, &request, applied, evaluation_time_ms)?;
                HostedResponse::new(request.request_id, outcome, result)
            }
        }
    }

    fn durable_kind(
        &self,
        request: &HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<Option<u64>, TransportError> {
        match request.operation.as_str() {
            "enroll" if allow_bootstrap_enroll => Ok(Some(EV_ENROLL)),
            "enroll" => Ok(None),
            "policy-publish" => Ok(Some(EV_POLICY)),
            "review" => {
                let mut r = Reader::new(&request.payload);
                let op = ru(&mut r)?;
                Ok((!matches!(op, R_GET | R_LIST)).then_some(EV_REVIEW))
            }
            _ => Ok(None),
        }
    }

    fn journal_entry(&self, kind: u64, request: &HostedRequest) -> Option<(String, Vec<u8>)> {
        let entry = self
            .request_index
            .get(&(kind, request.request_id.clone()))?;
        if entry.payload == request.payload {
            Some((entry.outcome.clone(), entry.result.clone()))
        } else {
            Some(("host-conflict".to_owned(), Vec::new()))
        }
    }

    fn request_digest(request: &HostedRequest) -> [u8; 48] {
        let mut preimage = b"pqvcs/hosted-control-plane-request/v1 ".to_vec();
        for bytes in [
            request.operation.as_bytes(),
            request.request_id.as_slice(),
            request.payload.as_slice(),
        ] {
            put_u64(&mut preimage, bytes.len() as u64);
            preimage.extend_from_slice(bytes);
        }
        sha384(&preimage)
    }

    fn handle(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_with_mode(actor, request, false)
    }

    fn enroll_bootstrap(
        &mut self,
        actor: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_with_mode(actor, request, true)
    }

    fn handle_with_mode(
        &mut self,
        actor: &str,
        request: HostedRequest,
        allow_bootstrap_enroll: bool,
    ) -> Result<HostedResponse, TransportError> {
        if self.durable_failure {
            return HostedResponse::new(request.request_id, "host-unavailable", Vec::new());
        }
        if self.state_dirty {
            self.reload_durable_state_and_audit()?;
        }
        let Some(kind) = self.durable_kind(&request, allow_bootstrap_enroll)? else {
            return self.handle_inner(actor, request, allow_bootstrap_enroll);
        };
        if self.transaction_executor.is_some() {
            return self.handle_transactional(actor, request, kind, allow_bootstrap_enroll);
        }
        let digest = Self::request_digest(&request);
        match self
            .store
            .resolve(request.operation.as_bytes(), &request.request_id)
            .map_err(store_err)?
        {
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let (outcome, result) = decode_stored_result(&result)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Pending { request_digest } => {
                if request_digest != digest {
                    return HostedResponse::new(request.request_id, "host-conflict", Vec::new());
                }
                let Some((outcome, result)) = self.journal_entry(kind, &request) else {
                    return HostedResponse::new(
                        request.request_id,
                        "host-indeterminate",
                        Vec::new(),
                    );
                };
                let stored = encode_stored_result(&outcome, &result);
                let mut audit = Vec::new();
                let _ = put_b(&mut audit, b"recover-pending");
                self.store
                    .complete_pending(
                        request.operation.as_bytes(),
                        &request.request_id,
                        digest,
                        &stored,
                        &audit,
                        &[],
                    )
                    .map_err(store_err)?;
                return HostedResponse::new(request.request_id, retry_outcome(outcome), result);
            }
            PendingResolution::Absent => {}
        }
        self.store
            .reserve_pending(
                request.operation.as_bytes(),
                &request.request_id,
                SUBJECT,
                digest,
            )
            .map_err(store_err)?;
        let operation = request.operation.clone().into_bytes();
        let request_id = request.request_id.clone();
        let response = self.handle_inner(actor, request, allow_bootstrap_enroll)?;
        let stored = encode_stored_result(&response.outcome, &response.result);
        let mut audit = Vec::new();
        let _ = put_b(&mut audit, &operation);
        let _ = put_b(&mut audit, &request_id);
        self.store
            .complete_pending(&operation, &request_id, digest, &stored, &audit, &[])
            .map_err(store_err)?;
        Ok(response)
    }
}

/// Durable hosted control-plane service handler.
pub struct ControlPlaneService<S> {
    inner: Mutex<Plane<S>>,
}

impl<S: HostedStateStore + Send + 'static> ControlPlaneService<S> {
    /// Opens and replays the durable control-plane journal.
    pub fn open(store: S) -> Result<Self, TransportError> {
        Ok(Self {
            inner: Mutex::new(Plane::open(store)?),
        })
    }

    /// Opens and replays the durable control-plane journal with an explicit
    /// server clock source for deterministic testing.
    pub fn open_with_clock(
        store: S,
        clock: impl Fn() -> Result<u64, TransportError> + Send + Sync + 'static,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            inner: Mutex::new(Plane::open_with_clock(store, Arc::new(clock))?),
        })
    }

    /// Installs the fenced transaction executor before the service starts
    /// handling requests. The transaction store must be another handle to the
    /// same authoritative scoped store; the executor owns reservation, atomic
    /// state/result/audit commit, authoritative reread and custody coverage.
    /// Installing a second executor fails closed rather than replacing a live
    /// durability boundary.
    pub fn install_transaction_coordinator<St, C>(
        &self,
        mut transaction_store: St,
        coverage: C,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), TransportError>
    where
        St: FencedTransactionStore + HostedAuditReplay + Send + 'static,
        C: TransactionCoverage + Send + 'static,
    {
        let mut plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        if plane.transaction_executor.is_some() {
            return Err(rej("control-plane transaction executor already installed"));
        }
        let audit_payloads = transaction_store
            .read_audit_payloads(SUBJECT)
            .map_err(store_err)?;
        let chains =
            replay_control_plane_audit_chains(operations_audit, &audit_payloads, plane.revision)?;
        plane.transaction_executor = Some(Box::new(TransactionCoordinator::new(
            transaction_store,
            coverage,
        )));
        plane.operations_audit = Some(ControlPlaneAuditState {
            binding: operations_audit,
            chains,
        });
        Ok(())
    }

    /// Returns a snapshot of all replayed and live scoped operations-audit chains.
    pub fn audit_chains(&self) -> Result<BTreeMap<[u8; 48], AuditChain>, TransportError> {
        let plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let Some(audit_state) = plane.operations_audit.as_ref() else {
            return Ok(BTreeMap::new());
        };
        Ok(audit_state.chains.clone())
    }

    /// Returns an independently transportable audit checkpoint for one scope.
    pub fn audit_checkpoint(
        &self,
        scope_digest: [u8; 48],
        checkpoint_time_ms: u64,
    ) -> Result<AuditCheckpoint, TransportError> {
        let plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let Some(audit_state) = plane.operations_audit.as_ref() else {
            return Err(rej("control-plane operations audit chain absent"));
        };
        let chain = audit_state
            .chains
            .get(&scope_digest)
            .ok_or_else(|| rej("control-plane audit scope absent"))?;
        chain
            .checkpoint(checkpoint_time_ms)
            .map_err(|error| rej(format!("control-plane audit checkpoint: {error}")))
    }

    /// Verifies an independently transported checkpoint against the replayed
    /// control-plane chain for that scope.
    pub fn verify_audit_checkpoint(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> Result<(), TransportError> {
        let plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let Some(audit_state) = plane.operations_audit.as_ref() else {
            return Err(rej("control-plane operations audit chain absent"));
        };
        let chain = audit_state
            .chains
            .get(checkpoint.scope_digest())
            .ok_or_else(|| rej("control-plane audit scope absent"))?;
        verify_audit_checkpoint(chain, checkpoint).map_err(|error| {
            rej(format!(
                "control-plane audit checkpoint verification: {error}"
            ))
        })
    }

    /// Returns a consistency snapshot of the replayed hosted-scope state for
    /// admission evaluation. The clone is immutable input to one immediate
    /// admission boundary; it is never used as an unauthenticated response.
    pub fn admission_state(
        &self,
    ) -> Result<(HostedScopeService, BTreeMap<WireScope, CoreScope>), TransportError> {
        let plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let mut enrolled = BTreeMap::new();
        for scope in plane.core_scopes.values() {
            enrolled.insert(wire_scope(scope)?, scope.clone());
        }
        Ok((plane.scopes.clone(), enrolled))
    }

    /// Borrows the replayed hosted-scope service and the single requested core
    /// scope (if replayed) while holding the control-plane lock, without
    /// cloning `HostedScopeService` or the full scope map.
    pub fn with_admission_scope<R>(
        &self,
        wire_scope: &WireScope,
        f: impl FnOnce(&HostedScopeService, Option<&CoreScope>) -> R,
    ) -> Result<R, TransportError> {
        let plane = self
            .inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?;
        let core_scope = plane.core_scopes.get(&key(wire_scope));
        Ok(f(&plane.scopes, core_scope))
    }

    /// Applies one explicitly configured local bootstrap enrollment through
    /// the normal durable control-plane journal and pending-intent pipeline.
    ///
    /// This is not a network operation and does not admit external tenant
    /// data. Production service startup may use it only for operator-pinned
    /// initial enrollment material; exact retries remain inert and conflicting
    /// bytes remain conflicts.
    pub fn enroll_bootstrap(
        &self,
        actor: &str,
        request_id: Vec<u8>,
        preview_bytes: &[u8],
        identities: &[&str],
    ) -> Result<HostedResponse, TransportError> {
        let preview = EnrollmentPreview::decode(preview_bytes).map_err(|_| bad())?;
        let scope = wire_scope(&preview.scope)?;
        let request = HostedRequest {
            scope,
            operation: "enroll".to_owned(),
            request_id,
            expected_revision: 0,
            payload: payload::enroll(preview_bytes, identities),
        };
        self.inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?
            .enroll_bootstrap(actor, request)
    }
}

impl<S: HostedStateStore + Send + 'static> ServiceHandler for ControlPlaneService<S> {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        let identity =
            current_peer_identity().ok_or_else(|| rej("missing authenticated peer identity"))?;
        self.inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?
            .handle(&identity, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        self.inner
            .lock()
            .map_err(|_| rej("control-plane lock poisoned"))?
            .handle(identity, request)
    }
}

fn decode_wire_key(bytes: &[u8]) -> Result<WireScope, TransportError> {
    let mut r = Reader::new(bytes);
    let team = fixed::<16>(&rb(&mut r)?)?;
    let repository = fixed::<16>(&rb(&mut r)?)?;
    let authority_journal = fixed::<16>(&rb(&mut r)?)?;
    let target_log = fixed::<16>(&rb(&mut r)?)?;
    let target = String::from_utf8(rb(&mut r)?).map_err(|_| bad())?;
    done(&r, bytes.len())?;
    WireScope::new(team, repository, authority_journal, target_log, target)
}

fn proof_matches_active_release(proof_bytes: &[u8], release: &ScopedPolicyRelease) -> bool {
    let Ok(envelope) = change_proof::decode(proof_bytes) else {
        return false;
    };
    let Some(policy) = envelope.record(RecordKind::Policy) else {
        return false;
    };
    policy.bytes(1) == Some(&release.policy_id[..])
        && policy.uint(2) == Some(release.epoch)
        && policy.uint(3) == Some(release.version)
        && policy.bytes(7) == Some(&release.digest[..])
}

fn verify_release(
    scope: &CoreScope,
    key_bytes: &[u8],
    release_bytes: &[u8],
) -> Result<ScopedPolicyRelease, &'static str> {
    let deny = "host-deny-scope";
    let key_file = PublicKeyFile::decode(key_bytes).map_err(|_| deny)?;
    let profile = Profile::from_id(&scope.repository.signature_profile).ok_or(deny)?;
    let stored = StoredRecord::decode(release_bytes).map_err(|_| deny)?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|_| deny)?;
    let payload = signed.decode_payload().map_err(|_| deny)?;
    let expected = key_file
        .key
        .component_key_ids()
        .into_iter()
        .map(|(_, id)| id)
        .collect::<Vec<_>>();
    if payload.header.component_key_ids != expected {
        return Err(deny);
    }
    signed.verify(profile, &key_file.key).map_err(|_| deny)?;
    let record = payload.record;
    let team_id: [u8; 16] = record.team_id.try_into().map_err(|_| deny)?;
    let repository: [u8; 16] = record.repository.try_into().map_err(|_| deny)?;
    let policy_id: [u8; 48] = record.policy_id.try_into().map_err(|_| deny)?;
    let digest: [u8; 48] = record.policy_digest.try_into().map_err(|_| deny)?;
    let predecessor = if record.predecessor_policy_digest.is_empty() {
        None
    } else {
        Some(
            record
                .predecessor_policy_digest
                .try_into()
                .map_err(|_| deny)?,
        )
    };
    let mut signer = [0u8; 48];
    signer.copy_from_slice(key_file.key.key_id().as_bytes());
    Ok(ScopedPolicyRelease {
        scope: scope.clone(),
        team_id,
        repository,
        branch_or_target: record.branch_or_target,
        policy_id,
        epoch: record.epoch,
        version: record.version,
        digest,
        predecessor_policy_digest: predecessor,
        policy_bytes: record.policy_bytes,
        signer_key_id: signer,
        bytes: release_bytes.to_vec(),
    })
}

fn read_opt(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(rb(r)?)),
        _ => Err(bad()),
    }
}

fn read_u64_opt(r: &mut Reader<'_>) -> Result<Option<u64>, TransportError> {
    match ru(r)? {
        0 => Ok(None),
        1 => Ok(Some(ru(r)?)),
        _ => Err(bad()),
    }
}

fn service_projection(r: &mut Reader<'_>) -> Result<ServiceProjection, TransportError> {
    ServiceProjection::new(rb(r)?, rb(r)?, rb(r)?).map_err(|_| bad())
}

fn report_input(
    r: &mut Reader<'_>,
    evaluation_time_ms: u64,
) -> Result<RefusalReportSubmission, TransportError> {
    let attempt = rb(r)?;
    let report = rb(r)?;
    let run = rb(r)?;
    let delegation = rb(r)?;
    let target = rb(r)?;
    let policy = ReviewPolicyPin::new(fixed::<48>(&rb(r)?)?, ru(r)?, ru(r)?, fixed::<48>(&rb(r)?)?)
        .map_err(|_| bad())?;
    let code = rb(r)?;
    let field = rb(r)?;
    let next_action = rb(r)?;
    let failure = FailureProjection::new(
        code,
        field.clone(),
        Vec::new(),
        Vec::new(),
        next_action,
        b"shared refusal report".to_vec(),
    )
    .map_err(|_| bad())?;
    let service = service_projection(r)?;
    let _client_time = ru(r)?;
    let paths = if field.is_empty() {
        Vec::new()
    } else {
        vec![field]
    };
    RefusalReportSubmission::new(
        attempt,
        report,
        run,
        delegation,
        target,
        policy,
        failure,
        paths,
        service,
        evaluation_time_ms,
    )
    .map_err(|_| bad())
}

fn encode_ingest(value: &IngestOutcome) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        IngestOutcome::NewSubject {
            subject_id,
            superseded,
        } => {
            put_u64(&mut out, 1);
            let _ = put_b(&mut out, subject_id);
            let _ = put_n(&mut out, superseded.len());
            for old in superseded {
                let _ = put_b(&mut out, old);
            }
        }
        IngestOutcome::Duplicate {
            subject_id,
            duplicate_count,
        } => {
            put_u64(&mut out, 2);
            let _ = put_b(&mut out, subject_id);
            put_u64(&mut out, *duplicate_count);
        }
    }
    out
}

fn opt(out: &mut Vec<u8>, value: Option<&[u8]>) {
    if let Some(value) = value {
        put_u64(out, 1);
        let _ = put_b(out, value);
    } else {
        put_u64(out, 0);
    }
}

fn encode_item(item: &QueueItem) -> Vec<u8> {
    let s = &item.summary;
    let mut out = Vec::new();
    let _ = put_b(&mut out, &s.subject_id);
    let _ = put_b(&mut out, s.kind.token().as_bytes());
    let _ = put_b(&mut out, s.outcome.token().as_bytes());
    let _ = put_b(&mut out, s.verification_basis.token().as_bytes());
    let _ = put_b(&mut out, s.review_state.token().as_bytes());
    let _ = put_b(&mut out, &s.run_id);
    let _ = put_b(&mut out, &s.target_ref);
    let _ = put_b(&mut out, &s.policy.digest);
    opt(&mut out, s.assignee.as_deref());
    put_u64(&mut out, s.revision);
    put_u64(&mut out, s.duplicate_count);
    put_u64(&mut out, s.first_received_ms);
    opt(&mut out, s.superseded_by.as_ref().map(|x| &x[..]));
    let _ = put_n(&mut out, item.audit.len());
    for event in &item.audit {
        put_u64(&mut out, event.revision);
        let _ = put_b(&mut out, &event.actor);
        opt(&mut out, event.assignee.as_deref());
        let _ = put_b(&mut out, event.operation.token().as_bytes());
        let _ = put_b(&mut out, event.result.token().as_bytes());
        put_u64(&mut out, event.logical_time_ms);
    }
    let _ = put_b(&mut out, &s.policy.policy_id);
    put_u64(&mut out, s.policy.epoch);
    put_u64(&mut out, s.policy.version);
    opt(&mut out, s.proof_digest.as_ref().map(|x| &x[..]));
    opt(&mut out, s.report_digest.as_ref().map(|x| &x[..]));
    let _ = put_b(&mut out, &s.next_action);
    if let Some(exception) = &s.first_exception {
        put_u64(&mut out, 1);
        let _ = put_b(&mut out, &exception.code);
        let _ = put_b(&mut out, &exception.field);
        let _ = put_b(&mut out, &exception.next_action);
    } else {
        put_u64(&mut out, 0);
    }
    let _ = put_b(&mut out, &item.intake_attempt_id);
    let _ = put_b(&mut out, &item.delegation_id);
    let _ = put_n(&mut out, item.supersedes.len());
    for old in &item.supersedes {
        let _ = put_b(&mut out, old);
    }
    out
}

/// Canonical client payload builders for the hosted control-plane operations.
pub mod payload {
    use super::*;

    /// Encodes enrollment input from the canonical local preview and bootstrap identities.
    pub fn enroll(preview: &[u8], identities: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, preview);
        let _ = put_n(&mut out, identities.len());
        for identity in identities {
            let _ = put_b(&mut out, identity.as_bytes());
        }
        out
    }

    /// Encodes scope proof trust anchors as `(algorithm, public_key)` pairs.
    pub fn trust_anchors(scope: &WireScope, keys: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_n(&mut body, keys.len());
        for (alg, pk) in keys {
            let _ = put_b(&mut body, alg);
            let _ = put_b(&mut body, pk);
        }
        scoped(scope, R_TRUST_ANCHORS, body)
    }

    /// Encodes a signed policy release and its publisher public-key file.
    pub fn policy(scope: &WireScope, key_file: &[u8], release: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = put_b(&mut out, &key(scope));
        let _ = put_b(&mut out, key_file);
        let _ = put_b(&mut out, release);
        out
    }

    fn scoped(scope: &WireScope, op: u64, body: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        put_u64(&mut out, op);
        let _ = put_b(&mut out, &key(scope));
        out.extend_from_slice(&body);
        out
    }

    /// Encodes proof ingestion.
    pub fn proof(scope: &WireScope, attempt: &[u8], proof: &[u8], time: u64) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, attempt);
        let _ = put_b(&mut body, proof);
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_PROOF, body)
    }

    /// Encodes a bounded refusal report.
    #[allow(clippy::too_many_arguments)]
    pub fn report(
        scope: &WireScope,
        attempt: &[u8],
        report: &[u8],
        run: &[u8],
        target: &[u8],
        policy: ([u8; 48], u64, u64, [u8; 48]),
        code: &[u8],
        field: &[u8],
        next_action: &[u8],
        time: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for x in [attempt, report, run, b"".as_slice(), target] {
            let _ = put_b(&mut body, x);
        }
        let _ = put_b(&mut body, &policy.0);
        put_u64(&mut body, policy.1);
        put_u64(&mut body, policy.2);
        let _ = put_b(&mut body, &policy.3);
        for x in [code, field, next_action] {
            let _ = put_b(&mut body, x);
        }
        for x in [
            b"archived".as_slice(),
            b"witness-input-retained".as_slice(),
            b"policy-current".as_slice(),
        ] {
            let _ = put_b(&mut body, x);
        }
        put_u64(&mut body, time);
        scoped(scope, R_REPORT, body)
    }

    /// Encodes claim.
    pub fn claim(scope: &WireScope, subject: [u8; 16], expected: u64, time: u64) -> Vec<u8> {
        review_mutation(scope, R_CLAIM, subject, expected, time, &[], &[])
    }

    /// Encodes handoff.
    pub fn handoff(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_HANDOFF, subject, expected, time, next, note)
    }

    /// Encodes mark-reviewed.
    pub fn reviewed(
        scope: &WireScope,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        note: &[u8],
    ) -> Vec<u8> {
        review_mutation(scope, R_REVIEWED, subject, expected, time, &[], note)
    }

    fn review_mutation(
        scope: &WireScope,
        op: u64,
        subject: [u8; 16],
        expected: u64,
        time: u64,
        next: &[u8],
        note: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        put_u64(&mut body, expected);
        put_u64(&mut body, time);
        if op == R_HANDOFF {
            let _ = put_b(&mut body, next);
        }
        if op != R_CLAIM {
            let _ = put_b(&mut body, note);
        }
        scoped(scope, op, body)
    }

    /// Encodes a subject detail read.
    pub fn get(scope: &WireScope, subject: [u8; 16]) -> Vec<u8> {
        let mut body = Vec::new();
        let _ = put_b(&mut body, &subject);
        scoped(scope, R_GET, body)
    }

    /// Encodes a kind-filtered inventory read.
    pub fn list(
        scope: &WireScope,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        list_filtered(
            scope,
            None,
            None,
            None,
            None,
            None,
            0,
            kind,
            include_superseded,
            offset,
            limit,
        )
    }

    /// Encodes an inventory read with exact run, target, policy, outcome and kind filters.
    #[allow(clippy::too_many_arguments)]
    pub fn list_filtered(
        scope: &WireScope,
        run_id: Option<&[u8]>,
        target_ref: Option<&[u8]>,
        policy_digest: Option<&[u8; 48]>,
        policy_epoch: Option<u64>,
        policy_version: Option<u64>,
        outcome: u64,
        kind: u64,
        include_superseded: bool,
        offset: u64,
        limit: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [run_id, target_ref, policy_digest.map(|x| &x[..])] {
            match value {
                Some(bytes) => {
                    put_u64(&mut body, 1);
                    let _ = put_b(&mut body, bytes);
                }
                None => put_u64(&mut body, 0),
            }
        }
        for value in [policy_epoch, policy_version] {
            match value {
                Some(number) => {
                    put_u64(&mut body, 1);
                    put_u64(&mut body, number);
                }
                None => put_u64(&mut body, 0),
            }
        }
        put_u64(&mut body, outcome);
        put_u64(&mut body, kind);
        put_u64(&mut body, u64::from(include_superseded));
        put_u64(&mut body, offset);
        put_u64(&mut body, limit);
        scoped(scope, R_LIST, body)
    }

    /// Decoded ingestion response fields.
    pub type IngestResult = (bool, [u8; 16], u64, Vec<[u8; 16]>);

    /// Decodes an ingestion response.
    pub fn ingest_result(bytes: &[u8]) -> Result<IngestResult, TransportError> {
        let mut r = Reader::new(bytes);
        let new = match ru(&mut r)? {
            1 => true,
            2 => false,
            _ => return Err(bad()),
        };
        let subject = fixed::<16>(&rb(&mut r)?)?;
        if new {
            let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
            let mut superseded = Vec::new();
            for _ in 0..count {
                superseded.push(fixed::<16>(&rb(&mut r)?)?);
            }
            Ok((true, subject, 0, superseded))
        } else {
            Ok((false, subject, ru(&mut r)?, Vec::new()))
        }
    }
}

const MAX_COMMIT_ROUNDS: usize = 8;
/// Canonical stored-result record tag.
const RESULT_TAG: &[u8] = b"pqvcs/hosted-lifecycle-result/v1\0";
/// State subject inside the already tenant/repository-scoped state store.
pub const ARCHIVE_STATE_SUBJECT: &[u8] = b"archive-service";

/// Durable subject storing the highest trusted service-time interval end.
pub const ARCHIVE_TIME_SUBJECT: &[u8] = b"archive-service-time";

/// Exact archive inventory supplied by the caller before acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedArchiveInventory {
    /// Sorted unique object inventory rows.
    pub objects: Vec<ArchivePreviewItem>,
    /// Exact aggregate object-byte total.
    pub aggregate_bytes: u64,
}

/// Lifecycle worker error. Reducer authorization and lifecycle facts are
/// represented as [`HostOutcome`] values rather than errors.
#[derive(Debug)]
pub enum LifecycleError {
    /// Scoped state or archive-object storage failed.
    Store(StorageFailure),
    /// Canonical input, state or result bytes were malformed.
    MalformedInput(&'static str),
    /// Reducer input or persisted state was malformed.
    Archive(pqvcs_server_hosted::hosted_archive::HostedArchiveError),
    /// The adapter could not supply a finite trusted service-time interval.
    TimeUnavailable,
    /// The supplied trusted interval ends before a previously observed interval.
    TimeRegressed,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "object storage failed: {error:?}"),
            Self::MalformedInput(what) => write!(f, "malformed input: {what}"),
            Self::Archive(error) => write!(f, "archive reducer failed: {error}"),
            Self::TimeUnavailable => write!(f, "trusted service time unavailable"),
            Self::TimeRegressed => write!(f, "trusted service time regressed"),
        }
    }
}

impl std::error::Error for LifecycleError {}

impl From<StorageFailure> for LifecycleError {
    fn from(error: StorageFailure) -> Self {
        Self::Store(error)
    }
}

impl From<pqvcs_server_hosted::hosted_archive::HostedArchiveError> for LifecycleError {
    fn from(error: pqvcs_server_hosted::hosted_archive::HostedArchiveError) -> Self {
        Self::Archive(error)
    }
}

fn malformed(what: &'static str) -> LifecycleError {
    LifecycleError::MalformedInput(what)
}

fn trusted_interval(
    time: TrustedServiceTime,
) -> Result<pqvcs_server_foundation::time::TimeIntervalMs, LifecycleError> {
    match time {
        TrustedServiceTime::Known(interval) => Ok(interval),
        TrustedServiceTime::Unknown => Err(LifecycleError::TimeUnavailable),
    }
}

fn logical_digest(operation: &[u8], input: &[u8]) -> [u8; 48] {
    let mut bytes = Vec::with_capacity(operation.len().saturating_add(input.len()));
    bytes.extend_from_slice(operation);
    bytes.push(0);
    bytes.extend_from_slice(input);
    change_proof::sha384(&bytes)
}

pub fn encode_archive_receipt(receipt: &ArchiveReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/archive-receipt/v1\0");
    put_b(&mut out, &receipt.proof_id).map_err(|_| malformed("archive receipt"))?;
    put_b(&mut out, &receipt.proof_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.inventory_revision);
    put_b(&mut out, &receipt.package_digest).map_err(|_| malformed("archive receipt"))?;
    put_u64(&mut out, receipt.expires_at_ms);
    Ok(out)
}

fn decode_archive_receipt(bytes: &[u8]) -> Result<ArchiveReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/archive-receipt/v1\0")
        .map_err(|_| malformed("archive receipt tag"))?;
    let receipt = ArchiveReceipt {
        proof_id: reader.k().map_err(|_| malformed("archive receipt proof"))?,
        proof_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt proof digest"))?,
        inventory_revision: reader
            .u64()
            .map_err(|_| malformed("archive receipt revision"))?,
        package_digest: reader
            .k()
            .map_err(|_| malformed("archive receipt package"))?,
        expires_at_ms: reader
            .u64()
            .map_err(|_| malformed("archive receipt expiry"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("archive receipt trailing bytes"))?;
    Ok(receipt)
}

pub fn encode_export_artifact(artifact: &ExportArtifact) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/export-artifact-result/v1\0");
    let receipt = &artifact.receipt;
    put_u64(&mut out, receipt.export_revision);
    put_n(&mut out, receipt.proof_ids.len()).map_err(|_| malformed("export receipt"))?;
    for proof_id in &receipt.proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("export receipt"))?;
    }
    put_u64(&mut out, receipt.aggregate_bytes);
    put_u64(
        &mut out,
        u64::try_from(receipt.object_count).map_err(|_| malformed("export receipt"))?,
    );
    put_b(&mut out, &receipt.export_digest).map_err(|_| malformed("export receipt"))?;
    put_b(&mut out, &artifact.bytes).map_err(|_| malformed("export artifact"))?;
    Ok(out)
}

fn decode_export_artifact(bytes: &[u8]) -> Result<ExportArtifact, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/export-artifact-result/v1\0")
        .map_err(|_| malformed("export result tag"))?;
    let export_revision = reader.u64().map_err(|_| malformed("export revision"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("export proof count"))?)
        .map_err(|_| malformed("export proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("export proof id"))?);
    }
    let aggregate_bytes = reader
        .u64()
        .map_err(|_| malformed("export aggregate bytes"))?;
    let object_count = usize::try_from(reader.u64().map_err(|_| malformed("export object count"))?)
        .map_err(|_| malformed("export object count"))?;
    let export_digest = reader.k().map_err(|_| malformed("export digest"))?;
    let package = reader
        .b()
        .map_err(|_| malformed("export package"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("export trailing bytes"))?;
    Ok(ExportArtifact {
        receipt: pqvcs_server_hosted::hosted_archive::ExportReceipt {
            export_revision,
            proof_ids,
            aggregate_bytes,
            object_count,
            export_digest,
        },
        bytes: package,
    })
}

fn encode_export_receipt(
    receipt: &pqvcs_server_hosted::hosted_archive::ExportReceipt,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/export-receipt-result/v1\0");
    put_u64(&mut out, receipt.export_revision);
    put_n(&mut out, receipt.proof_ids.len()).map_err(|_| malformed("export receipt"))?;
    for proof_id in &receipt.proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("export receipt"))?;
    }
    put_u64(&mut out, receipt.aggregate_bytes);
    put_u64(
        &mut out,
        u64::try_from(receipt.object_count).map_err(|_| malformed("export receipt"))?,
    );
    put_b(&mut out, &receipt.export_digest).map_err(|_| malformed("export receipt"))?;
    Ok(out)
}

fn decode_export_receipt(
    bytes: &[u8],
) -> Result<pqvcs_server_hosted::hosted_archive::ExportReceipt, LifecycleError> {
    if bytes.starts_with(b"pqvcs/export-artifact-result/v1\0") {
        return Ok(decode_export_artifact(bytes)?.receipt);
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/export-receipt-result/v1\0")
        .map_err(|_| malformed("export receipt tag"))?;
    let export_revision = reader.u64().map_err(|_| malformed("export revision"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("export proof count"))?)
        .map_err(|_| malformed("export proof count"))?;
    let mut proof_ids = Vec::with_capacity(proof_count);
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("export proof id"))?);
    }
    let aggregate_bytes = reader
        .u64()
        .map_err(|_| malformed("export aggregate bytes"))?;
    let object_count = usize::try_from(reader.u64().map_err(|_| malformed("export object count"))?)
        .map_err(|_| malformed("export object count"))?;
    let export_digest = reader.k().map_err(|_| malformed("export digest"))?;
    reader
        .finish()
        .map_err(|_| malformed("export receipt trailing bytes"))?;
    Ok(pqvcs_server_hosted::hosted_archive::ExportReceipt {
        export_revision,
        proof_ids,
        aggregate_bytes,
        object_count,
        export_digest,
    })
}

pub fn encode_cancel_receipt(receipt: &CancellationReceipt) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/cancel-receipt/v1\0");
    put_u64(&mut out, receipt.cancelled_at_ms);
    put_u64(&mut out, receipt.export_cutoff_ms);
    Ok(out)
}

fn decode_cancel_receipt(bytes: &[u8]) -> Result<CancellationReceipt, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/cancel-receipt/v1\0")
        .map_err(|_| malformed("cancellation tag"))?;
    let receipt = CancellationReceipt {
        cancelled_at_ms: reader.u64().map_err(|_| malformed("cancellation time"))?,
        export_cutoff_ms: reader.u64().map_err(|_| malformed("cancellation cutoff"))?,
    };
    reader
        .finish()
        .map_err(|_| malformed("cancellation trailing bytes"))?;
    Ok(receipt)
}

pub fn encode_deletion_report(report: &DeletionReport) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/deletion-report/v1\0");
    put_u64(
        &mut out,
        u64::try_from(report.purged_exports).map_err(|_| malformed("deletion export count"))?,
    );
    put_n(&mut out, report.purged_proof_ids.len())
        .map_err(|_| malformed("deletion proof count"))?;
    for proof_id in &report.purged_proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("deletion proof id"))?;
    }
    Ok(out)
}

fn decode_deletion_report(bytes: &[u8]) -> Result<DeletionReport, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/deletion-report/v1\0")
        .map_err(|_| malformed("deletion tag"))?;
    let purged_exports = usize::try_from(
        reader
            .u64()
            .map_err(|_| malformed("deletion export count"))?,
    )
    .map_err(|_| malformed("deletion export count"))?;
    let proof_count = usize::try_from(reader.n().map_err(|_| malformed("deletion proof count"))?)
        .map_err(|_| malformed("deletion proof count"))?;
    let mut proof_ids = Vec::new();
    for _ in 0..proof_count {
        proof_ids.push(reader.k().map_err(|_| malformed("deletion proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("deletion trailing bytes"))?;
    Ok(DeletionReport {
        purged_proof_ids: proof_ids,
        purged_exports,
    })
}

fn encode_stored_outcome<T>(
    outcome: &HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<Vec<u8>, LifecycleError> {
    let (code, payload) = match outcome {
        HostOutcome::Accepted(value) | HostOutcome::InertRetry(value) => (
            if matches!(outcome, HostOutcome::Accepted(_)) {
                1
            } else {
                2
            },
            encode(value)?,
        ),
        HostOutcome::Conflict => (3, Vec::new()),
        HostOutcome::DenyScope => (4, Vec::new()),
        HostOutcome::Incomplete => (5, Vec::new()),
        HostOutcome::Indeterminate => (6, Vec::new()),
        HostOutcome::Unavailable => (7, Vec::new()),
        HostOutcome::RetentionExpired => (8, Vec::new()),
    };
    let mut out = Vec::new();
    out.extend_from_slice(RESULT_TAG);
    put_u64(&mut out, code);
    put_b(&mut out, &payload).map_err(|_| malformed("stored outcome"))?;
    Ok(out)
}

fn decode_stored_outcome<T>(
    bytes: &[u8],
    decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
) -> Result<HostOutcome<T>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(RESULT_TAG)
        .map_err(|_| malformed("stored outcome tag"))?;
    let code = reader.u64().map_err(|_| malformed("stored outcome code"))?;
    let payload = reader
        .b()
        .map_err(|_| malformed("stored outcome payload"))?
        .bytes
        .to_vec();
    reader
        .finish()
        .map_err(|_| malformed("stored outcome trailing bytes"))?;
    Ok(match code {
        // A completed first effect is resolved as an inert retry on redelivery.
        1 | 2 => HostOutcome::InertRetry(decode(&payload)?),
        3 => HostOutcome::Conflict,
        4 => HostOutcome::DenyScope,
        5 => HostOutcome::Incomplete,
        6 => HostOutcome::Indeterminate,
        7 => HostOutcome::Unavailable,
        8 => HostOutcome::RetentionExpired,
        _ => return Err(malformed("stored outcome code")),
    })
}

fn outcome_is_definitive<T>(outcome: &HostOutcome<T>) -> bool {
    !matches!(
        outcome,
        HostOutcome::Indeterminate | HostOutcome::Unavailable
    )
}

fn proof_field(
    envelope: &change_proof::ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, LifecycleError> {
    envelope
        .record(kind)
        .ok_or(malformed("canonical proof record"))
}

fn proof_bytes(record: &ProofRecord, field: u64) -> Result<&[u8], LifecycleError> {
    record
        .bytes(field)
        .ok_or(malformed("canonical proof byte field"))
}

fn proof_id16(record: &ProofRecord, field: u64) -> Result<[u8; 16], LifecycleError> {
    let bytes = proof_bytes(record, field)?;
    bytes
        .try_into()
        .map_err(|_| malformed("canonical proof repository id"))
}

/// Validates every repository pin binding a decoded proof to the selected
/// hosted scope. This runs before staging, reservation or any other effect.
pub fn proof_matches_scope(
    envelope: &change_proof::ProofEnvelope,
    scope: &HostedScope,
) -> Result<bool, LifecycleError> {
    let header = proof_field(envelope, RecordKind::Header)?;
    let repository = proof_field(envelope, RecordKind::Repository)?;
    let publication = proof_field(envelope, RecordKind::Publication)?;
    let format = header
        .uint(4)
        .ok_or(malformed("canonical proof header format"))?;
    Ok(proof_id16(repository, 2)? == scope.repository.repository_id
        && format == scope.repository.format
        && proof_bytes(header, 5)? == scope.repository.hash_algorithm
        && proof_bytes(header, 6)? == scope.repository.signature_profile
        && proof_id16(repository, 3)? == scope.authority_journal_id
        && proof_id16(repository, 4)? == scope.target_log_id
        && proof_bytes(publication, 2)? == scope.target)
}

/// Compares the exact customer-requested inventory with the independently
/// decoded closure preview. Ordering and aggregate bytes are significant.
pub fn inventory_matches(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<bool, LifecycleError> {
    let preview = preview_proof_set(input)?;
    Ok(preview.items == expected.objects && preview.aggregate_bytes == expected.aggregate_bytes)
}

type LifecycleWork<'a, S, T> =
    dyn Fn(&mut HostedArchiveService, &mut S) -> Result<HostOutcome<T>, LifecycleError> + 'a;

/// Request-scoped audit and transaction context for [`LifecycleWorker`] when
/// backed by an inline M8 [`TransactionCoordinator`].
#[derive(Debug, Clone)]
pub struct LifecycleTransactionContext {
    /// Authenticated caller identity bound into the transaction intent and
    /// scoped audit actor alias.
    pub actor: String,
    /// Exact hosted scope for the lifecycle mutation.
    pub scope: HostedScope,
    /// SHA-384 digest of the authenticated request payload.
    pub request_digest: [u8; 48],
}

fn lifecycle_audit_action(operation: &[u8]) -> Result<AuditAction, LifecycleError> {
    match operation {
        b"archive" => Ok(AuditAction::Archive),
        b"export" => Ok(AuditAction::Export),
        b"download" => Ok(AuditAction::Download),
        b"cancel" => Ok(AuditAction::Lifecycle),
        b"purge" => Ok(AuditAction::Purge),
        _ => Err(malformed("lifecycle audit action")),
    }
}

fn lifecycle_effect_digest(state: &[u8], result: &[u8]) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-lifecycle-effect/v1\0".to_vec();
    put_u64(&mut preimage, state.len() as u64);
    preimage.extend_from_slice(state);
    put_u64(&mut preimage, result.len() as u64);
    preimage.extend_from_slice(result);
    sha384(&preimage)
}

fn replay_lifecycle_audit_chains(
    subject: &[u8],
    binding: ControlPlaneOperationsAudit,
    payloads: &[Vec<u8>],
    expected_revision: u64,
) -> Result<BTreeMap<[u8; 48], AuditChain>, LifecycleError> {
    let _ =
        AuditChain::new(binding.scope_digest).map_err(|_| malformed("lifecycle audit scope"))?;
    let expected_subject = sha384(subject);
    let mut grouped: BTreeMap<[u8; 48], Vec<AuditEvent>> = BTreeMap::new();
    for (index, payload) in payloads.iter().enumerate() {
        let event =
            AuditEvent::decode(payload).map_err(|_| malformed("lifecycle audit replay decode"))?;
        let expected_event_revision = (index as u64) + 1;
        if event.fact().subject_digest != expected_subject {
            return Err(malformed("lifecycle audit replay subject mismatch"));
        }
        if event.fact().revision != expected_event_revision {
            return Err(malformed("lifecycle audit replay revision mismatch"));
        }
        grouped
            .entry(event.fact().scope_digest)
            .or_default()
            .push(event);
    }
    if payloads.is_empty() {
        if expected_revision != 0 {
            return Err(malformed(
                "lifecycle audit replay missing events for committed revision",
            ));
        }
        return Ok(BTreeMap::new());
    }
    if (payloads.len() as u64) != expected_revision {
        return Err(malformed(
            "lifecycle audit replay event count does not match state revision",
        ));
    }
    let mut chains = BTreeMap::new();
    for (scope_digest, events) in grouped {
        let chain =
            AuditChain::replay(&events).map_err(|_| malformed("lifecycle audit replay linkage"))?;
        if chain.scope_digest() != &scope_digest {
            return Err(malformed("lifecycle audit replay scope mismatch"));
        }
        chains.insert(scope_digest, chain);
    }
    Ok(chains)
}

/// Canonical fixed-size lifecycle journal head tag stored in `pqvcs_hosted_store.state`.
pub const LIFECYCLE_JOURNAL_HEAD_TAG: &[u8] = b"pqvcs/hosted-archive-journal-head/v1\0";
const LIFECYCLE_JOURNAL_CHAIN_TAG: &[u8] = b"pqvcs/hosted-archive-journal-chain/v1\0";
/// Fixed byte length of an encoded lifecycle journal head record.
pub const LIFECYCLE_JOURNAL_HEAD_BYTES: usize = LIFECYCLE_JOURNAL_HEAD_TAG.len() + 8 + 8 + 48;
/// Default number of lifecycle mutations between compacted journal checkpoints.
pub const DEFAULT_LIFECYCLE_COMPACTION_INTERVAL: u64 = 256;

fn next_lifecycle_journal_chain_hash(prev: &[u8; 48], entry_bytes: &[u8]) -> [u8; 48] {
    let mut preimage =
        Vec::with_capacity(LIFECYCLE_JOURNAL_CHAIN_TAG.len() + 48 + 8 + entry_bytes.len());
    preimage.extend_from_slice(LIFECYCLE_JOURNAL_CHAIN_TAG);
    preimage.extend_from_slice(prev);
    put_u64(&mut preimage, entry_bytes.len() as u64);
    preimage.extend_from_slice(entry_bytes);
    sha384(&preimage)
}

fn encode_lifecycle_journal_head(
    checkpoint_seq: u64,
    entry_count: u64,
    chain_hash: [u8; 48],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LIFECYCLE_JOURNAL_HEAD_BYTES);
    out.extend_from_slice(LIFECYCLE_JOURNAL_HEAD_TAG);
    put_u64(&mut out, checkpoint_seq);
    put_u64(&mut out, entry_count);
    out.extend_from_slice(&chain_hash);
    out
}

fn parse_lifecycle_journal_head(bytes: &[u8]) -> Result<(u64, u64, [u8; 48]), LifecycleError> {
    if bytes.len() != LIFECYCLE_JOURNAL_HEAD_BYTES {
        return Err(LifecycleError::Store(StorageFailure::Corrupted));
    }
    let mut r = Reader::new(bytes);
    r.tag(LIFECYCLE_JOURNAL_HEAD_TAG)
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let checkpoint_seq = r
        .u64()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let entry_count = r
        .u64()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    let remaining = bytes
        .get(r.pos()..)
        .ok_or(LifecycleError::Store(StorageFailure::Corrupted))?;
    let chain_hash: [u8; 48] = remaining
        .try_into()
        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
    Ok((checkpoint_seq, entry_count, chain_hash))
}

struct CachedArchiveState {
    service: HostedArchiveService,
    revision: u64,
    fence: FenceToken,
    checkpoint_seq: u64,
    entry_count: u64,
    chain_hash: [u8; 48],
    legacy_snapshot: bool,
}

#[derive(Debug, Clone, Copy)]
struct CachedTimeHighWater {
    high_water_ms: u64,
    revision: u64,
    fence: FenceToken,
}

struct LifecycleAtomicCommitter<'a> {
    executor: &'a mut dyn FencedOperationExecutor,
    subject_digest: [u8; 48],
    intent: OperationIntent,
    expected_revision: u64,
    expected_fence: FenceToken,
    state: Vec<u8>,
    state_digest: [u8; 48],
    journal_entry: Option<Vec<u8>>,
    result: Vec<u8>,
    effect_digest: [u8; 48],
    success: Option<TransactionSuccess>,
    inert_retry_success: Option<TransactionSuccess>,
}

impl AuditAtomicCommitter for LifecycleAtomicCommitter<'_> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<pqvcs_server_ops::hosted_operations::AuditCommitReceipt, HostedOperationsError>
    {
        if self.success.is_some() || self.inert_retry_success.is_some() {
            return Err(HostedOperationsError::InvalidInput(
                "duplicate atomic lifecycle commit",
            ));
        }
        if mutation.subject_digest != self.subject_digest
            || mutation.effect_digest != self.effect_digest
        {
            return Err(HostedOperationsError::InvalidInput(
                "lifecycle mutation effect binding",
            ));
        }
        let audit = audit_event.payload().to_vec();
        let expected_audit_digest = sha384(&audit);
        let tx_request = OperationRequest {
            intent: self.intent.clone(),
            objects: Vec::new(),
            commit: CommitInput {
                expected_revision: self.expected_revision,
                expected_fence: self.expected_fence,
                state: self.state.clone(),
                result: self.result.clone(),
                audit,
                outbox: Vec::new(),
                quota: Vec::new(),
                journal_entry: self.journal_entry.clone(),
                journal_backfill: Vec::new(),
            },
        };
        let success = self
            .executor
            .execute(tx_request)
            .map_err(control_plane_operations_failure)?;
        if success.disposition == TransactionDisposition::InertRetry {
            self.inert_retry_success = Some(success);
            return Err(HostedOperationsError::AuditIndeterminate);
        }
        if success.receipt.revision != mutation.revision
            || success.receipt.audit_digest != expected_audit_digest
            || success.receipt.state_digest != self.state_digest
            || success.receipt.result != self.result
        {
            return Err(HostedOperationsError::AuditChainMismatchAfterCommit);
        }
        let receipt = pqvcs_server_ops::hosted_operations::AuditCommitReceipt {
            commit_sequence: success.receipt.revision,
        };
        self.success = Some(success);
        Ok(receipt)
    }
}

/// Durable archive/export lifecycle worker over a scoped state and object store.
pub struct LifecycleWorker<S> {
    store: S,
    subject: Vec<u8>,
    transaction_executor: Option<Box<dyn FencedOperationExecutor + Send>>,
    operations_audit: Option<ControlPlaneAuditState>,
    pending_context: Option<LifecycleTransactionContext>,
    cached_service: Option<CachedArchiveState>,
    cached_time: Option<CachedTimeHighWater>,
    compaction_interval: u64,
}

impl<S> LifecycleWorker<S>
where
    S: HostedStateStore + pqvcs_server_hosted::hosted_archive::HostedArchiveStore + Send + 'static,
{
    /// Creates a worker using the scoped archive reducer state subject.
    pub fn new(store: S) -> Self {
        Self {
            store,
            subject: ARCHIVE_STATE_SUBJECT.to_vec(),
            transaction_executor: None,
            operations_audit: None,
            pending_context: None,
            cached_service: None,
            cached_time: None,
            compaction_interval: DEFAULT_LIFECYCLE_COMPACTION_INTERVAL,
        }
    }

    /// Overrides the periodic checkpoint compaction interval (number of journal
    /// mutations between compacted checkpoint entries). Zero disables automatic
    /// periodic compaction.
    pub fn with_compaction_interval(mut self, interval: u64) -> Self {
        self.compaction_interval = interval;
        self
    }

    /// Installs the M8 fenced transaction coordinator, mandatory custody
    /// coverage, and canonical operations-audit chain onto this lifecycle
    /// worker. Every accepted lifecycle mutation then commits its reducer
    /// state, encoded outcome, and canonical `AuditEvent` in one atomic
    /// `commit_operation` transaction gated by custody coverage.
    pub fn install_transaction_coordinator<T, C>(
        &mut self,
        store: T,
        coverage: C,
        operations_audit: ControlPlaneOperationsAudit,
    ) -> Result<(), LifecycleError>
    where
        T: FencedTransactionStore + HostedAuditReplay + Send + 'static,
        C: TransactionCoverage + Send + 'static,
    {
        let mut coordinator = TransactionCoordinator::new(store, coverage);
        let expected_revision = self
            .store
            .load(&self.subject)?
            .map_or(0, |snapshot| snapshot.revision);
        let payloads = coordinator.read_audit_payloads(&self.subject)?;
        let chains = replay_lifecycle_audit_chains(
            &self.subject,
            operations_audit,
            &payloads,
            expected_revision,
        )?;
        self.transaction_executor = Some(Box::new(coordinator));
        self.operations_audit = Some(ControlPlaneAuditState {
            binding: operations_audit,
            chains,
        });
        Ok(())
    }

    /// Sets request-scoped actor, scope, and payload digest metadata for the
    /// next transactional lifecycle mutation.
    pub fn set_transaction_context(&mut self, context: LifecycleTransactionContext) {
        self.pending_context = Some(context);
    }

    /// Clears any unconsumed transaction context after a dispatched request.
    pub fn clear_transaction_context(&mut self) {
        self.pending_context = None;
    }

    /// Returns a snapshot of the replayed/committed canonical lifecycle audit
    /// chains keyed by scope digest.
    pub fn audit_chains(&self) -> BTreeMap<[u8; 48], AuditChain> {
        self.operations_audit
            .as_ref()
            .map(|state| state.chains.clone())
            .unwrap_or_default()
    }

    /// Borrows the backing store for test fault injection and inspection.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    fn hydrate_service(&mut self) -> Result<CachedArchiveState, LifecycleError> {
        match self.store.load_journal(&self.subject)? {
            None => {
                let mut service = HostedArchiveService::new();
                service.enable_delta_capture();
                Ok(CachedArchiveState {
                    service,
                    revision: 0,
                    fence: FenceToken::new(0),
                    checkpoint_seq: 0,
                    entry_count: 0,
                    chain_hash: [0u8; 48],
                    legacy_snapshot: false,
                })
            }
            Some(snapshot) if snapshot.head.bytes.starts_with(LIFECYCLE_JOURNAL_HEAD_TAG) => {
                let (checkpoint_seq, entry_count, expected_chain_hash) =
                    parse_lifecycle_journal_head(&snapshot.head.bytes)?;
                if entry_count != snapshot.head.revision {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                if entry_count == 0 {
                    if checkpoint_seq != 0
                        || expected_chain_hash != [0u8; 48]
                        || !snapshot.entries.is_empty()
                    {
                        return Err(LifecycleError::Store(StorageFailure::Corrupted));
                    }
                    let mut service = HostedArchiveService::new();
                    service.enable_delta_capture();
                    return Ok(CachedArchiveState {
                        service,
                        revision: snapshot.head.revision,
                        fence: snapshot.head.fence,
                        checkpoint_seq: 0,
                        entry_count: 0,
                        chain_hash: [0u8; 48],
                        legacy_snapshot: false,
                    });
                }

                let mut service;
                let mut chain_hash = [0u8; 48];
                let mut last_seq;
                let mut iter = snapshot.entries.into_iter().peekable();

                if checkpoint_seq > 0 {
                    while iter.peek().is_some_and(|e| e.sequence < checkpoint_seq) {
                        iter.next();
                    }
                    let Some(cp_entry) = iter.next() else {
                        return Err(LifecycleError::Store(StorageFailure::Corrupted));
                    };
                    if cp_entry.sequence != checkpoint_seq {
                        return Err(LifecycleError::Store(StorageFailure::Corrupted));
                    }
                    service = HostedArchiveService::decode_checkpoint(&cp_entry.payload)
                        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                    chain_hash = next_lifecycle_journal_chain_hash(&chain_hash, &cp_entry.payload);
                    last_seq = checkpoint_seq;
                } else {
                    if iter.peek().is_none() {
                        return Err(LifecycleError::Store(StorageFailure::Corrupted));
                    }
                    service = HostedArchiveService::new();
                    last_seq = 0;
                }

                for entry in iter {
                    if entry.sequence <= last_seq {
                        return Err(LifecycleError::Store(StorageFailure::Corrupted));
                    }
                    last_seq = entry.sequence;
                    chain_hash = next_lifecycle_journal_chain_hash(&chain_hash, &entry.payload);
                    let deltas = HostedArchiveService::decode_deltas(&entry.payload)
                        .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                    for delta in &deltas {
                        service
                            .apply_delta(delta)
                            .map_err(|_| LifecycleError::Store(StorageFailure::Corrupted))?;
                    }
                }

                if last_seq != entry_count || chain_hash != expected_chain_hash {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                service.enable_delta_capture();
                Ok(CachedArchiveState {
                    service,
                    revision: snapshot.head.revision,
                    fence: snapshot.head.fence,
                    checkpoint_seq,
                    entry_count,
                    chain_hash,
                    legacy_snapshot: false,
                })
            }
            Some(snapshot) => {
                if !snapshot.entries.is_empty() {
                    return Err(LifecycleError::Store(StorageFailure::Corrupted));
                }
                let mut service =
                    HostedArchiveService::decode_state_snapshot(&snapshot.head.bytes)?;
                service.migrate_legacy_exports(&mut self.store)?;
                service.enable_delta_capture();
                Ok(CachedArchiveState {
                    service,
                    revision: snapshot.head.revision,
                    fence: snapshot.head.fence,
                    checkpoint_seq: 0,
                    entry_count: snapshot.head.revision,
                    chain_hash: [0u8; 48],
                    legacy_snapshot: true,
                })
            }
        }
    }

    fn ensure_cached_service(&mut self) -> Result<(), LifecycleError> {
        if self.cached_service.is_none() {
            self.cached_service = Some(self.hydrate_service()?);
        }
        Ok(())
    }

    fn load_time_high_water(
        &mut self,
    ) -> Result<(u64, Option<pqvcs_hosted_store::StateSnapshot>), LifecycleError> {
        match self.store.load(ARCHIVE_TIME_SUBJECT)? {
            Some(snapshot) => {
                let bytes: [u8; 8] = snapshot
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| malformed("service time high-water"))?;
                Ok((u64::from_be_bytes(bytes), Some(snapshot)))
            }
            None => Ok((0, None)),
        }
    }

    /// Persistently advances the trusted-time high-water mark before a checked
    /// lifecycle operation. An interval ending before the durable high-water
    /// mark is a regression and fails closed before any byte is released or
    /// any purge reservation is created. Overlapping intervals are permitted;
    /// only their maximum end advances the mark.
    fn advance_trusted_time(
        &mut self,
        interval: pqvcs_server_foundation::time::TimeIntervalMs,
    ) -> Result<(), LifecycleError> {
        for _ in 0..MAX_COMMIT_ROUNDS {
            let (high_water, revision, fence, has_snapshot) = match self.cached_time {
                Some(cached) => (cached.high_water_ms, cached.revision, cached.fence, true),
                None => {
                    let (high_water, snapshot) = self.load_time_high_water()?;
                    match snapshot {
                        Some(state) => {
                            self.cached_time = Some(CachedTimeHighWater {
                                high_water_ms: high_water,
                                revision: state.revision,
                                fence: state.fence,
                            });
                            (high_water, state.revision, state.fence, true)
                        }
                        None => (0, 0, FenceToken::new(0), false),
                    }
                }
            };
            if interval.end_ms() < high_water {
                return Err(LifecycleError::TimeRegressed);
            }
            let next_high_water = high_water.max(interval.end_ms());
            if next_high_water == high_water && has_snapshot {
                return Ok(());
            }
            let next_fence = FenceToken::new(fence.get().saturating_add(1));
            let bytes = next_high_water.to_be_bytes();
            let audit = logical_digest(b"lifecycle-time-audit", &bytes);
            match self.store.commit(
                ARCHIVE_TIME_SUBJECT,
                revision,
                fence,
                next_fence,
                &bytes,
                &audit,
                &[],
            ) {
                Ok(committed) => {
                    self.cached_time = Some(CachedTimeHighWater {
                        high_water_ms: next_high_water,
                        revision: committed.revision,
                        fence: committed.fence,
                    });
                    return Ok(());
                }
                Err(
                    StorageFailure::GenerationMismatch { .. }
                    | StorageFailure::FenceMismatch { .. },
                ) => {
                    self.cached_time = None;
                    continue;
                }
                Err(error) => {
                    self.cached_time = None;
                    return Err(LifecycleError::Store(error));
                }
            }
        }
        Err(LifecycleError::Store(StorageFailure::Busy))
    }

    fn reload_durable_audit_chains(&mut self) -> Result<(), LifecycleError> {
        let Some(audit_state) = self.operations_audit.as_mut() else {
            return Ok(());
        };
        let binding = audit_state.binding;
        let expected_revision = self
            .store
            .load(&self.subject)?
            .map_or(0, |snapshot| snapshot.revision);
        let payloads = self
            .transaction_executor
            .as_mut()
            .ok_or_else(|| malformed("lifecycle transaction executor absent"))?
            .read_audit_payloads(&self.subject)?;
        let chains =
            replay_lifecycle_audit_chains(&self.subject, binding, &payloads, expected_revision)?;
        if let Some(audit_state) = self.operations_audit.as_mut() {
            audit_state.chains = chains;
        }
        Ok(())
    }

    fn map_tx_outcome<T>(error: TransactionFailure) -> Result<HostOutcome<T>, LifecycleError> {
        match error {
            TransactionFailure::Conflict(_) => Ok(HostOutcome::Conflict),
            TransactionFailure::Indeterminate => Ok(HostOutcome::Indeterminate),
            TransactionFailure::QuotaExceeded | TransactionFailure::Unavailable => {
                Ok(HostOutcome::Unavailable)
            }
            TransactionFailure::InvalidInput(message) => Err(malformed(message)),
            TransactionFailure::Corrupted => Err(LifecycleError::Store(StorageFailure::Corrupted)),
        }
    }

    fn mutation_transactional<T>(
        &mut self,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError> {
        let context = self.pending_context.take();
        let default_scope_digest = self
            .operations_audit
            .as_ref()
            .ok_or_else(|| malformed("lifecycle operations audit absent"))?
            .binding
            .scope_digest;
        let (actor, scope_digest, request_digest) = match context {
            Some(ctx) => {
                let scope_digest = hosted_scope_digest(&ctx.scope)
                    .map_err(|_| malformed("lifecycle scope digest"))?;
                (ctx.actor, scope_digest, ctx.request_digest)
            }
            None => (
                "lifecycle-worker".to_owned(),
                default_scope_digest,
                logical_digest(operation, logical_input),
            ),
        };
        let intent = OperationIntent {
            operation: operation.to_vec(),
            request_id: request_id.as_bytes().to_vec(),
            subject: self.subject.clone(),
            actor: actor.as_bytes().to_vec(),
            request_digest,
        };

        let resolution = self
            .transaction_executor
            .as_mut()
            .expect("transactional executor checked")
            .resolve_operation(operation, request_id.as_bytes());
        let mut pending_fence = None;
        match resolution {
            Ok(FencedResolution::Committed {
                intent: stored,
                receipt,
            }) => {
                if stored != intent {
                    return Ok(HostOutcome::Conflict);
                }
                let (expected_revision, expected_fence) =
                    if let Some(cached) = self.cached_service.as_ref() {
                        (cached.revision, cached.fence)
                    } else {
                        let snapshot = self.store.load(&self.subject)?;
                        snapshot
                            .as_ref()
                            .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence))
                    };
                let retry_request = OperationRequest {
                    intent,
                    objects: Vec::new(),
                    commit: CommitInput {
                        expected_revision,
                        expected_fence,
                        state: receipt.state_digest.to_vec(),
                        result: receipt.result.clone(),
                        audit: receipt.audit_digest.to_vec(),
                        outbox: Vec::new(),
                        quota: Vec::new(),
                        journal_entry: None,
                        journal_backfill: Vec::new(),
                    },
                };
                let success = match self
                    .transaction_executor
                    .as_mut()
                    .expect("transactional executor checked")
                    .execute(retry_request)
                {
                    Ok(success) => success,
                    Err(failure) => return Self::map_tx_outcome(failure),
                };
                if self.cached_service.as_ref().is_some_and(|cached| {
                    cached.revision < success.receipt.revision
                        || cached.fence != success.receipt.fence
                }) {
                    self.cached_service = None;
                }
                let local_audit_count = self
                    .operations_audit
                    .as_ref()
                    .map(|audit| {
                        audit
                            .chains
                            .values()
                            .map(AuditChain::event_count)
                            .sum::<u64>()
                    })
                    .unwrap_or(0);
                if local_audit_count < success.receipt.revision {
                    self.reload_durable_audit_chains()?;
                }
                return decode_stored_outcome(&success.receipt.result, decode);
            }
            Ok(FencedResolution::Pending {
                intent: stored,
                reservation_fence,
            }) => {
                if stored != intent {
                    return Ok(HostOutcome::Conflict);
                }
                pending_fence = Some(reservation_fence);
            }
            Ok(FencedResolution::Absent) => {}
            Err(failure) => return Self::map_tx_outcome(failure),
        }

        self.ensure_cached_service()?;
        let outcome = {
            let cached = self
                .cached_service
                .as_mut()
                .expect("cached service hydrated");
            cached.service.clear_pending_deltas();
            match work(&mut cached.service, &mut self.store) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.cached_service = None;
                    return Err(err);
                }
            }
        };
        if !matches!(outcome, HostOutcome::Accepted(_)) {
            let mutated = !self
                .cached_service
                .as_mut()
                .expect("cached service hydrated")
                .service
                .take_deltas()
                .is_empty();
            if mutated
                || matches!(
                    outcome,
                    HostOutcome::Indeterminate | HostOutcome::Conflict | HostOutcome::Unavailable
                )
            {
                self.cached_service = None;
            }
            if let Some(reservation_fence) = pending_fence {
                if let Err(failure) = self
                    .transaction_executor
                    .as_mut()
                    .expect("transactional executor checked")
                    .abort_pending_operation(operation, request_id.as_bytes(), reservation_fence)
                {
                    return Self::map_tx_outcome(failure);
                }
            }
            return Ok(outcome);
        }

        let (
            expected_revision,
            expected_fence,
            next_revision,
            next_checkpoint_seq,
            next_chain_hash,
            journal_head,
            raw_entry,
        ) = {
            let cached = self
                .cached_service
                .as_mut()
                .expect("cached service hydrated");
            let expected_revision = cached.revision;
            let expected_fence = cached.fence;
            let next_revision = match expected_revision.checked_add(1) {
                Some(rev) => rev,
                None => {
                    self.cached_service = None;
                    return Err(malformed("lifecycle revision overflow"));
                }
            };
            let deltas = cached.service.take_deltas();
            let should_compact = cached.legacy_snapshot
                || (self.compaction_interval > 0
                    && next_revision.saturating_sub(cached.checkpoint_seq)
                        >= self.compaction_interval);
            let (raw_entry, next_checkpoint_seq, next_chain_hash) = if should_compact {
                let checkpoint = match cached.service.encode_checkpoint() {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.cached_service = None;
                        return Err(LifecycleError::from(err));
                    }
                };
                let chain = next_lifecycle_journal_chain_hash(&[0u8; 48], &checkpoint);
                (checkpoint, next_revision, chain)
            } else {
                let delta_bytes = match HostedArchiveService::encode_deltas(&deltas) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.cached_service = None;
                        return Err(LifecycleError::from(err));
                    }
                };
                let chain = next_lifecycle_journal_chain_hash(&cached.chain_hash, &delta_bytes);
                (delta_bytes, cached.checkpoint_seq, chain)
            };
            let head =
                encode_lifecycle_journal_head(next_checkpoint_seq, next_revision, next_chain_hash);
            (
                expected_revision,
                expected_fence,
                next_revision,
                next_checkpoint_seq,
                next_chain_hash,
                head,
                raw_entry,
            )
        };

        let encoded_result = match encode_stored_outcome(&outcome, encode) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.cached_service = None;
                return Err(err);
            }
        };
        let subject_digest = sha384(&self.subject);
        let state_digest = sha384(&journal_head);
        let effect_digest = lifecycle_effect_digest(&journal_head, &encoded_result);
        let action = match lifecycle_audit_action(operation) {
            Ok(action) => action,
            Err(err) => {
                self.cached_service = None;
                return Err(err);
            }
        };

        let Some(audit_state) = self.operations_audit.as_mut() else {
            self.cached_service = None;
            return Err(malformed("lifecycle operations audit absent"));
        };
        let mut scope_chain = match audit_state.chains.get(&scope_digest) {
            Some(chain) => chain.clone(),
            None => match AuditChain::new(scope_digest) {
                Ok(chain) => chain,
                Err(_) => {
                    self.cached_service = None;
                    return Err(malformed("lifecycle audit scope"));
                }
            },
        };
        let fact = AuditEventFact {
            scope_digest,
            actor_alias: operations_actor_alias(&scope_digest, &actor),
            request_digest,
            action,
            subject_digest,
            revision: next_revision,
            outcome: AuditOutcome::Accepted,
            time_ms: audit_state.binding.event_time_ms(),
        };
        let mutation = ScopedMutationFact {
            subject_digest,
            revision: next_revision,
            effect_digest,
        };

        enum CommitOutcome {
            Accepted(Box<TransactionSuccess>),
            InertRetry(Box<TransactionSuccess>),
            Failed(HostedOperationsError),
        }
        let commit_outcome = {
            let executor = self
                .transaction_executor
                .as_mut()
                .expect("transactional executor checked");
            let mut committer = LifecycleAtomicCommitter {
                executor: &mut **executor,
                subject_digest,
                intent,
                expected_revision,
                expected_fence,
                state: journal_head,
                state_digest,
                journal_entry: Some(raw_entry),
                result: encoded_result,
                effect_digest,
                success: None,
                inert_retry_success: None,
            };
            let commit_result =
                commit_scoped_mutation(&mut scope_chain, &mut committer, fact, mutation);
            if let Some(inert_success) = committer.inert_retry_success.take() {
                CommitOutcome::InertRetry(Box::new(inert_success))
            } else if let Err(error) = commit_result {
                CommitOutcome::Failed(error)
            } else {
                audit_state.chains.insert(scope_digest, scope_chain);
                CommitOutcome::Accepted(Box::new(
                    committer
                        .success
                        .take()
                        .expect("successful atomic lifecycle commit returns success"),
                ))
            }
        };

        match commit_outcome {
            CommitOutcome::Failed(error) => {
                self.cached_service = None;
                match error {
                    HostedOperationsError::AuditConflict => Ok(HostOutcome::Conflict),
                    HostedOperationsError::AuditIndeterminate => Ok(HostOutcome::Indeterminate),
                    HostedOperationsError::AuditUnavailable
                    | HostedOperationsError::CapacityExceeded(_) => Ok(HostOutcome::Unavailable),
                    HostedOperationsError::AuditChainMismatchAfterCommit => {
                        Err(LifecycleError::Store(StorageFailure::Corrupted))
                    }
                    HostedOperationsError::InvalidInput(msg) => Err(malformed(msg)),
                    _ => Err(malformed("lifecycle atomic audit commit failure")),
                }
            }
            CommitOutcome::InertRetry(success) => {
                self.cached_service = None;
                self.reload_durable_audit_chains()?;
                decode_stored_outcome(&success.receipt.result, decode)
            }
            CommitOutcome::Accepted(success) => {
                if let Some(cached) = self.cached_service.as_mut() {
                    cached.revision = success.receipt.revision;
                    cached.fence = success.receipt.fence;
                    cached.checkpoint_seq = next_checkpoint_seq;
                    cached.entry_count = next_revision;
                    cached.chain_hash = next_chain_hash;
                    cached.legacy_snapshot = false;
                }
                Ok(outcome)
            }
        }
    }

    fn mutation<T>(
        &mut self,
        operation: &[u8],
        request_id: &HostedRequestId,
        logical_input: &[u8],
        work: &LifecycleWork<'_, S, T>,
        encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
        decode: &dyn Fn(&[u8]) -> Result<T, LifecycleError>,
    ) -> Result<HostOutcome<T>, LifecycleError> {
        if self.transaction_executor.is_some() {
            return self.mutation_transactional(
                operation,
                request_id,
                logical_input,
                work,
                encode,
                decode,
            );
        }
        let input_digest = logical_digest(operation, logical_input);
        let key_input = logical_input.to_vec();
        let mut reserved = false;
        match self.store.resolve(operation, request_id.as_bytes())? {
            PendingResolution::Absent => {
                match self.store.reserve_pending(
                    operation,
                    request_id.as_bytes(),
                    &key_input,
                    input_digest,
                ) {
                    Ok(()) => reserved = true,
                    Err(StorageFailure::AlreadyExists) => return Ok(HostOutcome::Conflict),
                    Err(error) => return Err(LifecycleError::Store(error)),
                }
            }
            PendingResolution::Completed {
                request_digest,
                result,
            } => {
                return if request_digest == input_digest {
                    decode_stored_outcome(&result, decode)
                } else {
                    Ok(HostOutcome::Conflict)
                };
            }
            PendingResolution::Pending {
                request_digest: pending_digest,
            } => {
                if pending_digest != input_digest {
                    return Ok(HostOutcome::Conflict);
                }
                // The service listener is serial. A pending row therefore denotes
                // interrupted work, and the same logical intent is resumed below.
            }
        }

        for _ in 0..MAX_COMMIT_ROUNDS {
            self.ensure_cached_service()?;
            let (outcome, deltas, revision, fence, legacy_snapshot) = {
                let cached = self
                    .cached_service
                    .as_mut()
                    .expect("cached service hydrated");
                cached.service.clear_pending_deltas();
                let outcome = match work(&mut cached.service, &mut self.store) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        self.cached_service = None;
                        return Err(err);
                    }
                };
                let deltas = cached.service.take_deltas();
                (
                    outcome,
                    deltas,
                    cached.revision,
                    cached.fence,
                    cached.legacy_snapshot,
                )
            };
            let changed = !deltas.is_empty()
                || (legacy_snapshot
                    && matches!(
                        outcome,
                        HostOutcome::Accepted(_) | HostOutcome::Indeterminate
                    ));
            if changed {
                let after = {
                    let cached = self
                        .cached_service
                        .as_ref()
                        .expect("cached service hydrated");
                    match cached.service.encode_state_snapshot() {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            self.cached_service = None;
                            return Err(LifecycleError::from(err));
                        }
                    }
                };
                let next_fence = FenceToken::new(fence.get().saturating_add(1));
                let audit = logical_digest(b"lifecycle-audit", &after);
                match self.store.commit(
                    &self.subject,
                    revision,
                    fence,
                    next_fence,
                    &after,
                    &audit,
                    &[],
                ) {
                    Ok(committed) => {
                        if let Some(cached) = self.cached_service.as_mut() {
                            cached.revision = committed.revision;
                            cached.fence = committed.fence;
                            cached.entry_count = committed.revision;
                            cached.legacy_snapshot = true;
                        }
                    }
                    Err(
                        StorageFailure::GenerationMismatch { .. }
                        | StorageFailure::FenceMismatch { .. },
                    ) => {
                        self.cached_service = None;
                        continue;
                    }
                    Err(error) => {
                        self.cached_service = None;
                        return Err(LifecycleError::Store(error));
                    }
                }
            }
            let encoded = encode_stored_outcome(&outcome, encode)?;
            if outcome_is_definitive(&outcome)
                && (reserved
                    || matches!(
                        self.store.resolve(operation, request_id.as_bytes())?,
                        PendingResolution::Pending { .. }
                    ))
            {
                self.store.complete_pending(
                    operation,
                    request_id.as_bytes(),
                    input_digest,
                    &encoded,
                    &input_digest,
                    &[],
                )?;
            }
            return Ok(outcome);
        }
        Ok(HostOutcome::Unavailable)
    }

    /// Retains a verified proof-set closure after exact inventory and scope checks.
    pub fn retain_proof_set(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        now_ms: u64,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            &input.scope,
            pqvcs_server_hosted::hosted_scope::HostedOperation::WriteEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        if !inventory_matches(input, expected)? {
            return Err(malformed("archive inventory mismatch"));
        }
        let mut source =
            pqvcs_server_proofs::offline_bundle::SliceBundleBytes::new(&input.proof_bytes);
        let bundle = pqvcs_server_proofs::offline_bundle::read_change_proof_bundle(
            &mut source,
            &pqvcs_server_proofs::offline_bundle::OfflineBundleBudget::default(),
        )
        .map_err(|_| malformed("canonical change proof"))?;
        if !proof_matches_scope(&bundle.envelope, &input.scope)? {
            // Validate before reservation or staging; encode the input only for
            // comparison with any prior reservation of the same request id.
            let logical = canonical_input_bytes(input)?;
            return self.mutation(
                b"archive",
                request_id,
                &logical,
                &|_, _| Ok(HostOutcome::DenyScope),
                &encode_archive_receipt,
                &decode_archive_receipt,
            );
        }
        let logical = canonical_input_bytes(input)?;
        let outcome = self.mutation(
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

    /// Retains a proof set using the start of a checked trusted service-time
    /// interval as the conservative intake time. The interval end still advances
    /// the durable high-water mark before any reservation or object storage is
    /// touched; unknown or regressing time fails closed.
    pub fn retain_proof_set_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
        expected: &ExpectedArchiveInventory,
    ) -> Result<HostOutcome<ArchiveReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.retain_proof_set(
            caller,
            request_id,
            input,
            interval.start_ms(),
            scope_service,
            expected,
        )
    }

    /// Creates and persists a frozen export artifact.
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_hosted::hosted_scope::HostedOperation::ExportEvidence,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_export_input(scope, proof_ids)?;
        let created_bytes: std::cell::RefCell<Option<([u8; 48], Vec<u8>)>> =
            std::cell::RefCell::new(None);
        let outcome = self.mutation(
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
                    _ => match self
                        .store
                        .read_export_package(scope, &receipt.export_digest)
                    {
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
                    _ => match self
                        .store
                        .read_export_package(scope, &receipt.export_digest)
                    {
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

    /// Creates a frozen export only when the complete trusted service-time
    /// interval remains inside the export window. The reducer checks the
    /// interval end, so every millisecond in the interval is authorized before
    /// the inventory is frozen or bytes are released.
    pub fn create_export_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.create_export(
            caller,
            request_id,
            scope,
            proof_ids,
            interval.end_ms(),
            scope_service,
        )
    }

    /// Downloads a frozen export after re-checking the current exporter grant.
    pub fn download_export(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        self.ensure_cached_service()?;
        let cached = self
            .cached_service
            .as_ref()
            .expect("cached service hydrated");
        Ok(cached.service.download_export(
            caller,
            scope,
            export_request_id,
            now_ms,
            scope_service,
            &mut self.store,
        ))
    }

    /// Downloads a frozen export only when the complete trusted service-time
    /// interval remains inside the cancellation cutoff and retention window.
    /// Unknown time fails closed before any artifact byte is released.
    pub fn download_export_checked(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        export_request_id: &HostedRequestId,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.download_export(
            caller,
            scope,
            export_request_id,
            interval.end_ms(),
            scope_service,
        )
    }

    /// Cancels future archive/export access in the exact scope.
    pub fn cancel_exports(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        if !scope_service.authorized(
            caller,
            scope,
            pqvcs_server_hosted::hosted_scope::HostedOperation::ChangeRetention,
        ) {
            return Ok(HostOutcome::DenyScope);
        }
        let logical = canonical_scope_input(scope)?;
        self.mutation(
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

    /// Cancels using the start of a checked trusted service-time interval as
    /// the conservative cancellation time. The durable interval high-water mark
    /// is advanced before the cancellation mutation is reserved.
    pub fn cancel_exports_checked(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.cancel_exports(
            caller,
            request_id,
            scope,
            interval.start_ms(),
            scope_service,
        )
    }

    /// Runs the scoped deletion job and persists only non-resurrecting markers.
    pub fn run_purge(
        &mut self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        now_ms: u64,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let logical = canonical_scope_input(scope)?;
        self.mutation(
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

    /// Runs expiry deletion with a checked trusted service-time interval.
    ///
    /// The interval start is the earliest time at which the deletion may have
    /// executed. Consequently an item whose inclusive expiry is equal to or
    /// after that start is not deleted; deletion of an item begins only when
    /// the complete interval is after its expiry. Unknown time fails closed
    /// before any copy is touched.
    pub fn run_purge_checked(
        &mut self,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        time: TrustedServiceTime,
    ) -> Result<HostOutcome<DeletionReport>, LifecycleError> {
        let interval = trusted_interval(time)?;
        self.advance_trusted_time(interval)?;
        self.run_purge(request_id, scope, interval.start_ms())
    }
}

/// Canonical bytes of archive intake input used as the scoped logical intent.
pub fn canonical_input_bytes(input: &ProofSetInput) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-archive-input/v1\0");
    input
        .scope
        .encode(&mut out)
        .map_err(|_| malformed("archive scope"))?;
    put_b(&mut out, &input.target).map_err(|_| malformed("archive target"))?;
    put_b(&mut out, input.proof_name.as_bytes()).map_err(|_| malformed("proof name"))?;
    put_b(&mut out, &input.proof_bytes).map_err(|_| malformed("proof bytes"))?;
    put_n(&mut out, input.objects.len()).map_err(|_| malformed("object count"))?;
    for object in &input.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("object name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("object id"))?;
        put_b(&mut out, &object.bytes).map_err(|_| malformed("object bytes"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
    }
    put_u64(&mut out, u64::from(input.evaluation_time_ms.is_some()));
    put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len()).map_err(|_| malformed("object roots"))?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes()).map_err(|_| malformed("object root"))?;
    }
    Ok(out)
}

fn canonical_export_input(
    scope: &HostedScope,
    proof_ids: &[[u8; 48]],
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_scope_input(scope)?;
    put_n(&mut out, proof_ids.len()).map_err(|_| malformed("selected proof count"))?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("selected proof id"))?;
    }
    Ok(out)
}

fn canonical_scope_input(scope: &HostedScope) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-scope-input/v1\0");
    scope.encode(&mut out).map_err(|_| malformed("scope"))?;
    Ok(out)
}

/// Encodes an archive transport payload including the exact expected inventory.
pub fn encode_archive_payload(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_input_bytes(input)?;
    put_n(&mut out, expected.objects.len()).map_err(|_| malformed("inventory object count"))?;
    for object in &expected.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("inventory name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("inventory id"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
        put_u64(&mut out, object.byte_len);
    }
    put_u64(&mut out, expected.aggregate_bytes);
    Ok(out)
}

fn reader_u64(reader: &mut Reader<'_>, what: &'static str) -> Result<u64, LifecycleError> {
    reader.u64().map_err(|_| malformed(what))
}

fn reader_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    what: &'static str,
) -> Result<usize, LifecycleError> {
    let count =
        usize::try_from(reader.n().map_err(|_| malformed(what))?).map_err(|_| malformed(what))?;
    if count > maximum {
        return Err(malformed(what));
    }
    Ok(count)
}

fn reader_bytes<'a>(
    reader: &mut Reader<'a>,
    maximum: usize,
    what: &'static str,
) -> Result<&'a [u8], LifecycleError> {
    reader
        .b_max(maximum)
        .map_err(|_| malformed(what))
        .map(|span| span.bytes)
}

fn utf8(bytes: &[u8], what: &'static str) -> Result<String, LifecycleError> {
    std::str::from_utf8(bytes)
        .map_err(|_| malformed(what))
        .map(str::to_owned)
}

/// Decodes the canonical archive transport payload emitted by [`encode_archive_payload`].
pub fn decode_archive_payload(
    bytes: &[u8],
) -> Result<(ProofSetInput, ExpectedArchiveInventory), LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/lifecycle-archive-input/v1\0")
        .map_err(|_| malformed("archive payload tag"))?;
    let scope = HostedScope::decode(&mut reader).map_err(|_| malformed("archive scope"))?;
    let target = reader_bytes(&mut reader, 4096, "archive target")?.to_vec();
    let proof_name = utf8(reader_bytes(&mut reader, 1024, "proof name")?, "proof name")?;
    let proof_bytes = reader_bytes(&mut reader, 16_777_216, "proof bytes")?.to_vec();
    let object_count = reader_count(&mut reader, 2048, "archive object count")?;
    let mut objects = Vec::new();
    for _ in 0..object_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "object name")?,
            "object name",
        )?;
        let kind_code = reader_u64(&mut reader, "object kind")?;
        let kind = pqvcs_server_hosted::hosted_archive::ArchiveObjectKind::from_code(kind_code)
            .ok_or(malformed("object kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_wire::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "object class")?,
            class_at,
        )
        .map_err(|_| malformed("object class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "object id")?
            .try_into()
            .map_err(|_| malformed("object id"))?;
        let bytes = reader_bytes(&mut reader, 16_777_216, "object bytes")?.to_vec();
        let closure = match reader_u64(&mut reader, "object closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("object closure flag")),
        };
        objects.push(pqvcs_server_hosted::hosted_archive::ArchiveObjectInput {
            name,
            kind,
            class,
            object_id,
            bytes,
            in_declared_closure: closure,
        });
    }
    let evaluation_time_ms = match reader_u64(&mut reader, "evaluation time flag")? {
        0 => None,
        1 => Some(reader_u64(&mut reader, "evaluation time")?),
        _ => return Err(malformed("evaluation time flag")),
    };
    if evaluation_time_ms.is_none() {
        let zero = reader_u64(&mut reader, "evaluation time")?;
        if zero != 0 {
            return Err(malformed("evaluation time"));
        }
    }
    let root_count = reader_count(&mut reader, 512, "object roots")?;
    let mut object_roots = Vec::new();
    for _ in 0..root_count {
        object_roots.push(utf8(
            reader_bytes(&mut reader, 1024, "object root")?,
            "object root",
        )?);
    }
    let inventory_count = reader_count(&mut reader, 2048, "inventory count")?;
    let mut inventory = Vec::new();
    for _ in 0..inventory_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "inventory name")?,
            "inventory name",
        )?;
        let kind = pqvcs_server_hosted::hosted_archive::ArchiveObjectKind::from_code(reader_u64(
            &mut reader,
            "inventory kind",
        )?)
        .ok_or(malformed("inventory kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_wire::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "inventory class")?,
            class_at,
        )
        .map_err(|_| malformed("inventory class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "inventory object id")?
            .try_into()
            .map_err(|_| malformed("inventory object id"))?;
        let closure = match reader_u64(&mut reader, "inventory closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("inventory closure flag")),
        };
        let byte_len = reader_u64(&mut reader, "inventory byte length")?;
        inventory.push(ArchivePreviewItem {
            name,
            kind,
            class,
            object_id,
            byte_len,
            in_declared_closure: closure,
        });
    }
    let aggregate_bytes = reader_u64(&mut reader, "inventory aggregate")?;
    reader
        .finish()
        .map_err(|_| malformed("archive payload trailing bytes"))?;
    Ok((
        ProofSetInput {
            scope,
            target,
            proof_name,
            proof_bytes,
            objects,
            evaluation_time_ms,
            object_roots,
        },
        ExpectedArchiveInventory {
            objects: inventory,
            aggregate_bytes,
        },
    ))
}

/// Decodes an export transport payload.
pub fn decode_export_payload(bytes: &[u8]) -> Result<Vec<[u8; 48]>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    let count = reader_count(&mut reader, 32, "proof id count")?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(reader.k().map_err(|_| malformed("proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("export payload trailing bytes"))?;
    Ok(ids)
}

fn outcome_response<T>(
    request_id: Vec<u8>,
    outcome: HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
    let token = outcome.token().to_owned();
    let result = match outcome {
        HostOutcome::Accepted(ref value) | HostOutcome::InertRetry(ref value) => encode(value)
            .map_err(|error| pqvcs_hosted_net::TransportError::Rejected(error.to_string()))?,
        _ => Vec::new(),
    };
    pqvcs_hosted_net::HostedResponse::new(request_id, token, result)
}

/// Authenticated transport adapter for the durable lifecycle worker.
pub struct LifecycleTransportHandler<S> {
    worker: std::sync::Mutex<LifecycleWorker<S>>,
    scopes: std::sync::Mutex<HostedScopeService>,
    scope_map: std::collections::BTreeMap<pqvcs_hosted_net::HostedScope, HostedScope>,
    callers: std::collections::BTreeMap<String, HostedCaller>,
}

impl<S> LifecycleTransportHandler<S> {
    /// Creates an adapter with authenticated transport-identity to caller bindings.
    pub fn new(
        worker: LifecycleWorker<S>,
        scopes: HostedScopeService,
        callers: std::collections::BTreeMap<String, HostedCaller>,
    ) -> Self {
        Self {
            worker: std::sync::Mutex::new(worker),
            scopes: std::sync::Mutex::new(scopes),
            scope_map: std::collections::BTreeMap::new(),
            callers,
        }
    }

    /// Registers an exact enrolled scope for transport lookup.
    pub fn register_scope(&mut self, scope: HostedScope) -> Result<(), LifecycleError> {
        let target = String::from_utf8(scope.target.clone())
            .map_err(|_| malformed("transport target utf8"))?;
        let net = pqvcs_hosted_net::HostedScope::new(
            scope.team_id,
            scope.repository.repository_id,
            scope.authority_journal_id,
            scope.target_log_id,
            target,
        )
        .map_err(|_| malformed("transport scope"))?;
        self.scope_map.insert(net, scope);
        Ok(())
    }

    fn now_ms() -> Result<u64, pqvcs_hosted_net::TransportError> {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                pqvcs_hosted_net::TransportError::Rejected("system clock before epoch".into())
            })?;
        u64::try_from(duration.as_millis())
            .map_err(|_| pqvcs_hosted_net::TransportError::Rejected("system clock overflow".into()))
    }
}

impl<S> pqvcs_hosted_net::ServiceHandler for LifecycleTransportHandler<S>
where
    S: HostedStateStore + pqvcs_server_hosted::hosted_archive::HostedArchiveStore + Send + 'static,
{
    fn handle(
        &self,
        _role: pqvcs_hosted_net::PeerRole,
        _request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        Err(pqvcs_hosted_net::TransportError::Rejected(
            "authenticated identity required".into(),
        ))
    }

    fn handle_authenticated(
        &self,
        role: pqvcs_hosted_net::PeerRole,
        identity: &str,
        request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        let caller = *self
            .callers
            .get(identity)
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let scope = self
            .scope_map
            .get(&request.scope)
            .cloned()
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| pqvcs_hosted_net::TransportError::MalformedFrame("requestID"))?;
        let now = Self::now_ms()?;
        let mut worker = self.worker.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("worker lock poisoned".into())
        })?;
        let scopes = self.scopes.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("scope lock poisoned".into())
        })?;
        match request.operation.as_str() {
            "archive" => {
                let (input, expected) =
                    decode_archive_payload(&request.payload).map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                if input.scope != scope {
                    return pqvcs_hosted_net::HostedResponse::new(
                        request.request_id,
                        "host-deny-scope",
                        Vec::new(),
                    );
                }
                let outcome = worker
                    .retain_proof_set(caller, &request_id, &input, now, &scopes, &expected)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_archive_receipt)
            }
            "export" => {
                let ids = decode_export_payload(&request.payload).map_err(|error| {
                    pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                })?;
                let outcome = worker
                    .create_export(caller, &request_id, &scope, &ids, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "download" => {
                let export_id = HostedRequestId::new(request.payload.clone()).map_err(|_| {
                    pqvcs_hosted_net::TransportError::MalformedFrame("export requestID")
                })?;
                let outcome = worker
                    .download_export(caller, &scope, &export_id, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "cancel" => {
                let outcome = worker
                    .cancel_exports(caller, &request_id, &scope, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_cancel_receipt)
            }
            "purge" => {
                if role != pqvcs_hosted_net::PeerRole::Operator {
                    return Err(pqvcs_hosted_net::TransportError::ScopeDenied);
                }
                let outcome = worker
                    .run_purge(&request_id, &scope, now)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_deletion_report)
            }
            _ => Err(pqvcs_hosted_net::TransportError::UnknownFrame),
        }
    }
}

#[cfg(test)]
mod journal_regression_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use pqvcs_hosted_store::{
        JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
        MAX_RECORD_BYTES,
    };
    use pqvcs_wire::hosted_enrollment::{
        EvidenceClass, HostedRepositoryIdentity, RetentionTerms, TransferChoices, TransferKind,
    };

    type PendingKey = (Vec<u8>, Vec<u8>);
    type PendingEntry = ([u8; 48], Option<Vec<u8>>);

    #[derive(Default)]
    struct TrackingStoreInner {
        head: Option<StateSnapshot>,
        journal: Vec<JournalEntry>,
        pending: BTreeMap<PendingKey, PendingEntry>,
        commit_calls: usize,
        append_bytes: Vec<(usize, usize)>,
    }

    #[derive(Clone, Default)]
    struct TrackingStore {
        inner: Arc<Mutex<TrackingStoreInner>>,
    }

    impl HostedStateStore for TrackingStore {
        fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
            Ok(self.inner.lock().unwrap().head.clone())
        }

        fn commit(
            &mut self,
            _subject: &[u8],
            expected_revision: u64,
            expected_fence: FenceToken,
            next_fence: FenceToken,
            state: &[u8],
            audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            if state.is_empty()
                || state.len() > MAX_RECORD_BYTES
                || audit.is_empty()
                || audit.len() > MAX_RECORD_BYTES
            {
                return Err(StorageFailure::BoundsExceeded);
            }
            let mut guard = self.inner.lock().unwrap();
            guard.commit_calls += 1;
            let actual_rev = guard.head.as_ref().map_or(0, |s| s.revision);
            let actual_fence = guard.head.as_ref().map_or(0, |s| s.fence.get());
            if actual_rev != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: actual_rev,
                });
            }
            if actual_fence != expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: actual_fence,
                });
            }
            let revision = expected_revision
                .checked_add(1)
                .ok_or(StorageFailure::BoundsExceeded)?;
            guard.head = Some(StateSnapshot {
                bytes: state.to_vec(),
                revision,
                fence: next_fence,
            });
            Ok(StateCommit {
                revision,
                fence: next_fence,
            })
        }

        fn load_journal(
            &mut self,
            _subject: &[u8],
        ) -> Result<Option<JournalSnapshot>, StorageFailure> {
            let guard = self.inner.lock().unwrap();
            let Some(head) = guard.head.clone() else {
                return if guard.journal.is_empty() {
                    Ok(None)
                } else {
                    Err(StorageFailure::Corrupted)
                };
            };
            Ok(Some(JournalSnapshot {
                head,
                entries: guard.journal.clone(),
            }))
        }

        fn append_journal(
            &mut self,
            _subject: &[u8],
            expected_revision: u64,
            expected_fence: FenceToken,
            next_fence: FenceToken,
            head: &[u8],
            event: &[u8],
            audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            if head.is_empty()
                || head.len() > MAX_RECORD_BYTES
                || event.is_empty()
                || event.len() > MAX_RECORD_BYTES
                || audit.is_empty()
                || audit.len() > MAX_RECORD_BYTES
            {
                return Err(StorageFailure::BoundsExceeded);
            }
            let mut guard = self.inner.lock().unwrap();
            let actual_rev = guard.head.as_ref().map_or(0, |s| s.revision);
            let actual_fence = guard.head.as_ref().map_or(0, |s| s.fence.get());
            if actual_rev != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: actual_rev,
                });
            }
            if actual_fence != expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: actual_fence,
                });
            }
            let revision = expected_revision
                .checked_add(1)
                .ok_or(StorageFailure::BoundsExceeded)?;
            guard.head = Some(StateSnapshot {
                bytes: head.to_vec(),
                revision,
                fence: next_fence,
            });
            guard.journal.push(JournalEntry {
                sequence: revision,
                payload: event.to_vec(),
            });
            guard.append_bytes.push((head.len(), event.len()));
            Ok(StateCommit {
                revision,
                fence: next_fence,
            })
        }

        fn reserve_pending(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
            _subject: &[u8],
            request_digest: [u8; 48],
        ) -> Result<(), StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            let key = (operation.to_vec(), request_id.to_vec());
            if let Some((existing, _)) = guard.pending.get(&key) {
                return if *existing == request_digest {
                    Ok(())
                } else {
                    Err(StorageFailure::AlreadyExists)
                };
            }
            guard.pending.insert(key, (request_digest, None));
            Ok(())
        }

        fn complete_pending(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
            request_digest: [u8; 48],
            result: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<(), StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            let key = (operation.to_vec(), request_id.to_vec());
            let Some((existing, stored)) = guard.pending.get_mut(&key) else {
                return Err(StorageFailure::NotFound);
            };
            if *existing != request_digest {
                return Err(StorageFailure::AlreadyExists);
            }
            *stored = Some(result.to_vec());
            Ok(())
        }

        fn resolve(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<PendingResolution, StorageFailure> {
            let guard = self.inner.lock().unwrap();
            Ok(
                match guard
                    .pending
                    .get(&(operation.to_vec(), request_id.to_vec()))
                {
                    None => PendingResolution::Absent,
                    Some((request_digest, None)) => PendingResolution::Pending {
                        request_digest: *request_digest,
                    },
                    Some((request_digest, Some(result))) => PendingResolution::Completed {
                        request_digest: *request_digest,
                        result: result.clone(),
                    },
                },
            )
        }
    }

    fn sample_scope() -> (CoreScope, WireScope, EnrollmentPreview) {
        let scope = CoreScope::new(
            [1; 16],
            HostedRepositoryIdentity::new([2; 16], 1, b"sha-384".to_vec(), b"ed25519".to_vec())
                .unwrap(),
            [3; 16],
            [4; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap();
        let wire = WireScope::new(
            scope.team_id,
            scope.repository.repository_id,
            scope.authority_journal_id,
            scope.target_log_id,
            "refs/heads/main",
        )
        .unwrap();
        let preview = EnrollmentPreview::new(
            scope.clone(),
            [9; 48],
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::PolicyPublisher,
                HostedGrant::Reviewer,
            ]),
            TransferChoices::none()
                .with(TransferKind::PolicyDistribution)
                .with(TransferKind::ReviewSharing),
            BTreeSet::from([
                EvidenceClass::PolicyReleases,
                EvidenceClass::AcceptedProofBytes,
                EvidenceClass::RefusalReports,
                EvidenceClass::ReviewEvents,
            ]),
            RetentionTerms {
                retention_ms: 30_000,
                cancellation_export_ms: 5_000,
            },
            [5; 48],
        )
        .unwrap();
        (scope, wire, preview)
    }

    #[test]
    fn append_only_journal_writes_constant_bytes_per_commit_and_exceeds_16mib_cumulative() {
        let (_, wire, preview) = sample_scope();
        let store = TrackingStore::default();
        let mut plane = Plane::open(store.clone()).unwrap();

        let enroll_resp = plane
            .enroll_bootstrap(
                "alice",
                HostedRequest {
                    scope: wire.clone(),
                    operation: "enroll".to_owned(),
                    request_id: b"enroll-0".to_vec(),
                    expected_revision: 0,
                    payload: payload::enroll(&preview.encode_vec().unwrap(), &["alice"]),
                },
            )
            .unwrap();
        assert_eq!(enroll_resp.outcome, "host-accepted");

        // Use a 16 KiB report payload per refusal report so 1,100 sequential
        // mutations exceed 16 MiB (16_777_216 bytes) of cumulative history.
        let large_detail = vec![b'x'; 16_000];
        let count = 1_100usize;
        for i in 0..count {
            let req = HostedRequest {
                scope: wire.clone(),
                operation: "review".to_owned(),
                request_id: format!("report-{i:05}").into_bytes(),
                expected_revision: 0,
                payload: payload::report(
                    &wire,
                    format!("attempt-{i:05}").as_bytes(),
                    &large_detail,
                    format!("run-{i:05}").as_bytes(),
                    b"refs/heads/review-report",
                    ([0x76; 48], 8, 1, [0x77; 48]),
                    b"ERR_ACW_SCOPE",
                    b"demo/out-of-scope.txt",
                    b"narrow the delegation and rerun",
                    100 + i as u64,
                ),
            };
            let resp = plane.handle("alice", req).unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }

        let guard = store.inner.lock().unwrap();
        assert_eq!(
            guard.commit_calls, 0,
            "control-plane mutations must use append_journal, not full-blob commit"
        );
        assert_eq!(guard.append_bytes.len(), count + 1);
        let first_report = guard.append_bytes[1];
        let last_report = *guard.append_bytes.last().unwrap();
        assert_eq!(
            first_report.0, JOURNAL_HEAD_BYTES,
            "head record must remain fixed-size"
        );
        assert_eq!(
            first_report.0, last_report.0,
            "head record size must not grow with event count"
        );
        assert_eq!(
            first_report.1, last_report.1,
            "event bytes written per commit must stay constant O(B) instead of growing linearly"
        );
        let cumulative_event_bytes: usize = guard.append_bytes.iter().map(|(_, ev)| *ev).sum();
        assert!(
            cumulative_event_bytes > MAX_RECORD_BYTES,
            "cumulative history ({cumulative_event_bytes} bytes) must exceed MAX_RECORD_BYTES ({MAX_RECORD_BYTES})"
        );
    }

    #[test]
    fn restart_from_append_only_journal_and_legacy_v1_snapshot_reproduce_identical_state() {
        let (_, wire, preview) = sample_scope();
        let store = TrackingStore::default();
        let mut plane = Plane::open(store.clone()).unwrap();

        let enroll_req = HostedRequest {
            scope: wire.clone(),
            operation: "enroll".to_owned(),
            request_id: b"enroll-1".to_vec(),
            expected_revision: 0,
            payload: payload::enroll(&preview.encode_vec().unwrap(), &["alice", "bob"]),
        };
        assert_eq!(
            plane
                .enroll_bootstrap("alice", enroll_req.clone())
                .unwrap()
                .outcome,
            "host-accepted"
        );

        let report_req = HostedRequest {
            scope: wire.clone(),
            operation: "review".to_owned(),
            request_id: b"report-1".to_vec(),
            expected_revision: 0,
            payload: payload::report(
                &wire,
                b"attempt-1",
                b"ERR_ACW_SCOPE demo/out-of-scope.txt",
                b"run-1",
                b"refs/heads/review-report",
                ([0x76; 48], 8, 1, [0x77; 48]),
                b"ERR_ACW_SCOPE",
                b"demo/out-of-scope.txt",
                b"narrow the delegation and rerun",
                110,
            ),
        };
        let report_resp = plane.handle("alice", report_req.clone()).unwrap();
        assert_eq!(report_resp.outcome, "host-accepted");
        let (_, subject, _, _) = payload::ingest_result(&report_resp.result).unwrap();

        let claim_req = HostedRequest {
            scope: wire.clone(),
            operation: "review".to_owned(),
            request_id: b"claim-1".to_vec(),
            expected_revision: 0,
            payload: payload::claim(&wire, subject, 0, 120),
        };
        let claim_resp = plane.handle("alice", claim_req.clone()).unwrap();
        assert_eq!(claim_resp.outcome, "host-accepted");

        // Construct an equivalent legacy v1 monolithic snapshot from the exact
        // same journaled events with zero rows in the journal table.
        let v1_store = TrackingStore::default();
        {
            let src = store.inner.lock().unwrap();
            let raw_events: Vec<Vec<u8>> = src.journal.iter().map(|e| e.payload.clone()).collect();
            let v1_blob = snap(&raw_events);
            let mut dst = v1_store.inner.lock().unwrap();
            dst.head = Some(StateSnapshot {
                bytes: v1_blob,
                revision: src.head.as_ref().unwrap().revision,
                fence: src.head.as_ref().unwrap().fence,
            });
        }

        let plane_v2 = Plane::open(store.clone()).unwrap();
        let plane_v1 = Plane::open(v1_store.clone()).unwrap();

        assert_eq!(
            format!("{:?}", plane_v2.scopes),
            format!("{:?}", plane_v1.scopes)
        );
        assert_eq!(
            format!("{:?}", plane_v2.queue),
            format!("{:?}", plane_v1.queue)
        );
        assert_eq!(plane_v2.core_scopes, plane_v1.core_scopes);
        assert_eq!(plane_v2.event_count, plane_v1.event_count);

        // Verify cached() and journal_entry() return identical outcomes for
        // retries, conflicts, and missing entries on both v2 and legacy v1.
        let conflict_req = HostedRequest {
            scope: wire.clone(),
            operation: "review".to_owned(),
            request_id: b"claim-1".to_vec(),
            expected_revision: 0,
            payload: payload::claim(&wire, subject, 0, 999),
        };
        let missing_req = HostedRequest {
            scope: wire.clone(),
            operation: "review".to_owned(),
            request_id: b"missing-1".to_vec(),
            expected_revision: 0,
            payload: payload::claim(&wire, subject, 0, 120),
        };

        assert_eq!(
            plane_v2.cached(EV_REVIEW, &claim_req),
            Some(("host-inert-retry".to_owned(), claim_resp.result.clone()))
        );
        assert_eq!(
            plane_v1.cached(EV_REVIEW, &claim_req),
            plane_v2.cached(EV_REVIEW, &claim_req)
        );
        assert_eq!(
            plane_v2.cached(EV_REVIEW, &conflict_req),
            Some(("host-conflict".to_owned(), Vec::new()))
        );
        assert_eq!(
            plane_v1.cached(EV_REVIEW, &conflict_req),
            plane_v2.cached(EV_REVIEW, &conflict_req)
        );
        assert_eq!(plane_v2.cached(EV_REVIEW, &missing_req), None);
        assert_eq!(plane_v1.cached(EV_REVIEW, &missing_req), None);

        assert_eq!(
            plane_v2.journal_entry(EV_REVIEW, &claim_req),
            Some(("host-accepted".to_owned(), claim_resp.result.clone()))
        );
        assert_eq!(
            plane_v1.journal_entry(EV_REVIEW, &claim_req),
            plane_v2.journal_entry(EV_REVIEW, &claim_req)
        );
        assert_eq!(
            plane_v2.journal_entry(EV_REVIEW, &conflict_req),
            Some(("host-conflict".to_owned(), Vec::new()))
        );
        assert_eq!(
            plane_v1.journal_entry(EV_REVIEW, &conflict_req),
            plane_v2.journal_entry(EV_REVIEW, &conflict_req)
        );
        assert_eq!(plane_v2.journal_entry(EV_REVIEW, &missing_req), None);
        assert_eq!(plane_v1.journal_entry(EV_REVIEW, &missing_req), None);
    }
}
