use std::collections::BTreeMap;

use pqvcs_hosted_net::{HostedResponse, TransportError};
use pqvcs_hosted_store::transaction::{
    CommitInput, OperationIntent, OperationRequest, TransactionDisposition, TransactionFailure,
    TransactionSuccess,
};
use pqvcs_server_foundation::rec_codec::put_u64;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted_ops::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditChain, AuditEvent, AuditOutcome, HostedOperationsError,
    ScopedMutationFact,
};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope as CoreScope;

use crate::control_plane::{
    rej, FencedOperationExecutor, EV_ENROLL, EV_POLICY, EV_REVIEW, SUBJECT,
};

/// Operations-audit binding for the transactional control plane.
///
/// `scope_digest` must be the same scoped storage boundary that owns the
/// transaction rows. `commit_time_ms` is the service's checked nonzero upper
/// time bound; zero timestamps are rejected fail-closed rather than fabricated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlPlaneOperationsAudit {
    pub(crate) scope_digest: [u8; 48],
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

    pub(crate) const fn event_time_ms(&self) -> u64 {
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

pub(crate) struct ControlPlaneAuditState {
    pub(crate) binding: ControlPlaneOperationsAudit,
    pub(crate) chains: BTreeMap<[u8; 48], AuditChain>,
}

pub(crate) struct ControlPlaneAtomicCommitter<'a> {
    pub(crate) executor: &'a mut dyn FencedOperationExecutor,
    pub(crate) intent: OperationIntent,
    pub(crate) expected_revision: u64,
    pub(crate) expected_fence: FenceToken,
    pub(crate) state: Vec<u8>,
    pub(crate) journal_entry: Option<Vec<u8>>,
    pub(crate) journal_backfill: Vec<Vec<u8>>,
    pub(crate) result: Vec<u8>,
    pub(crate) effect_digest: [u8; 48],
    pub(crate) success: Option<TransactionSuccess>,
    pub(crate) inert_retry_success: Option<TransactionSuccess>,
}

impl AuditAtomicCommitter for ControlPlaneAtomicCommitter<'_> {
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<pqvcs_server_hosted_ops::hosted_operations::AuditCommitReceipt, HostedOperationsError>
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
        let receipt = pqvcs_server_hosted_ops::hosted_operations::AuditCommitReceipt {
            commit_sequence: success.receipt.revision,
        };
        self.success = Some(success);
        Ok(receipt)
    }
}

pub(crate) fn control_plane_operations_failure(error: TransactionFailure) -> HostedOperationsError {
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

pub(crate) fn operations_audit_response(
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

pub(crate) fn operations_audit_action(kind: u64) -> Result<AuditAction, TransportError> {
    match kind {
        EV_ENROLL => Ok(AuditAction::Enroll),
        EV_POLICY => Ok(AuditAction::PolicyPublish),
        EV_REVIEW => Ok(AuditAction::EvidenceWrite),
        _ => Err(rej("unknown control-plane audit action")),
    }
}

pub(crate) fn operations_audit_outcome(outcome: &str) -> Result<AuditOutcome, TransportError> {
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

pub(crate) fn operations_actor_alias(scope_digest: &[u8; 48], actor: &str) -> [u8; 16] {
    let mut preimage = b"pqvcs/hosted-control-plane-operations-actor/v1\0".to_vec();
    preimage.extend_from_slice(scope_digest);
    put_u64(&mut preimage, actor.len() as u64);
    preimage.extend_from_slice(actor.as_bytes());
    let digest = sha384(&preimage);
    let mut alias = [0u8; 16];
    alias.copy_from_slice(&digest[..16]);
    alias
}

pub(crate) fn control_plane_effect_digest(state: &[u8], result: &[u8]) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-control-plane-effect/v1\0".to_vec();
    for bytes in [state, result] {
        put_u64(&mut preimage, bytes.len() as u64);
        preimage.extend_from_slice(bytes);
    }
    sha384(&preimage)
}

pub(crate) fn replay_control_plane_audit_chains(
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
