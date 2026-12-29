use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use pqvcs_hosted_net::{HostedResponse, TransportError};
use pqvcs_hosted_store::transaction::{
    CommitInput, OperationIntent, OperationRequest, TransactionDisposition, TransactionFailure,
    TransactionSuccess,
};
use pqvcs_server_error::StorageFailure;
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
use crate::license::DeploymentMode;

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
    pub(crate) last_audit_id: i64,
    pub(crate) applied_revision: u64,
}

pub(crate) struct ReplayedAuditState {
    pub(crate) chains: BTreeMap<[u8; 48], AuditChain>,
    pub(crate) last_audit_id: i64,
    pub(crate) applied_revision: u64,
}

pub(crate) enum AuditReplayError {
    Store(StorageFailure),
    Validation(&'static str),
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

pub(crate) fn replay_subject_audit_chains(
    subject: &[u8],
    binding: ControlPlaneOperationsAudit,
    payloads: &[Vec<u8>],
    expected_revision: u64,
) -> Result<BTreeMap<[u8; 48], AuditChain>, AuditReplayError> {
    let _ = AuditChain::new(binding.scope_digest)
        .map_err(|_| AuditReplayError::Validation("audit scope invalid"))?;
    let expected_subject = sha384(subject);
    let mut grouped: BTreeMap<[u8; 48], Vec<AuditEvent>> = BTreeMap::new();
    for (index, payload) in payloads.iter().enumerate() {
        let event = AuditEvent::decode(payload)
            .map_err(|_| AuditReplayError::Validation("audit replay decode failure"))?;
        let expected_event_revision = (index as u64) + 1;
        if event.fact().subject_digest != expected_subject {
            return Err(AuditReplayError::Validation(
                "audit replay subject mismatch",
            ));
        }
        if event.fact().revision != expected_event_revision {
            return Err(AuditReplayError::Validation(
                "audit replay revision mismatch",
            ));
        }
        grouped
            .entry(event.fact().scope_digest)
            .or_default()
            .push(event);
    }
    if payloads.is_empty() {
        if expected_revision != 0 {
            return Err(AuditReplayError::Validation(
                "audit replay missing events for committed revision",
            ));
        }
        return Ok(BTreeMap::new());
    }
    if (payloads.len() as u64) != expected_revision {
        return Err(AuditReplayError::Validation(
            "audit replay event count does not match state revision",
        ));
    }
    let mut chains = BTreeMap::new();
    for (scope_digest, events) in grouped {
        let chain = AuditChain::replay(&events)
            .map_err(|_| AuditReplayError::Validation("audit replay linkage failure"))?;
        if chain.scope_digest() != &scope_digest {
            return Err(AuditReplayError::Validation("audit scope mismatch"));
        }
        chains.insert(scope_digest, chain);
    }
    Ok(chains)
}

pub(crate) fn replay_subject_audit_rows(
    subject: &[u8],
    binding: ControlPlaneOperationsAudit,
    rows: &[(i64, Vec<u8>)],
    expected_revision: u64,
) -> Result<ReplayedAuditState, AuditReplayError> {
    let mut last_audit_id = 0i64;
    let mut payloads = Vec::with_capacity(rows.len());
    for (audit_id, payload) in rows {
        if *audit_id <= last_audit_id {
            return Err(AuditReplayError::Validation(
                "audit replay cursor not strictly increasing",
            ));
        }
        last_audit_id = *audit_id;
        payloads.push(payload.clone());
    }
    let chains = replay_subject_audit_chains(subject, binding, &payloads, expected_revision)?;
    Ok(ReplayedAuditState {
        chains,
        last_audit_id,
        applied_revision: expected_revision,
    })
}

fn try_incremental_audit_reload(
    subject: &[u8],
    audit_state: &ControlPlaneAuditState,
    rows: &[(i64, Vec<u8>)],
    expected_revision: u64,
) -> Option<ReplayedAuditState> {
    AuditChain::new(audit_state.binding.scope_digest).ok()?;
    if expected_revision < audit_state.applied_revision {
        return None;
    }
    let expected_subject = sha384(subject);
    let mut next_chains = audit_state.chains.clone();
    let mut next_last_audit_id = audit_state.last_audit_id;
    let mut next_applied_revision = audit_state.applied_revision;
    let mut last_seen_revision: Option<u64> = None;

    for (audit_id, payload) in rows {
        if *audit_id <= next_last_audit_id {
            return None;
        }
        let event = AuditEvent::decode(payload).ok()?;
        if event.fact().subject_digest != expected_subject {
            return None;
        }
        let rev = event.fact().revision;
        if rev == 0 || (audit_state.last_audit_id > 0 && rev <= 1) {
            return None;
        }
        if let Some(prev) = last_seen_revision
            && rev != prev.checked_add(1)?
        {
            return None;
        }
        if rev <= next_applied_revision {
            last_seen_revision = Some(rev);
            next_last_audit_id = *audit_id;
            continue;
        }
        if rev != next_applied_revision.checked_add(1)? {
            return None;
        }
        let scope_digest = event.fact().scope_digest;
        let chain = match next_chains.entry(scope_digest) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let fresh = AuditChain::new(scope_digest).ok()?;
                entry.insert(fresh)
            }
        };
        chain.accept_committed(event).ok()?;
        if chain.scope_digest() != &scope_digest {
            return None;
        }
        next_applied_revision = rev;
        last_seen_revision = Some(rev);
        next_last_audit_id = *audit_id;
    }

    if next_applied_revision != expected_revision {
        return None;
    }
    Some(ReplayedAuditState {
        chains: next_chains,
        last_audit_id: next_last_audit_id,
        applied_revision: next_applied_revision,
    })
}

pub(crate) fn reload_subject_audit_chains_incremental(
    subject: &[u8],
    audit_state: &ControlPlaneAuditState,
    executor: &mut dyn FencedOperationExecutor,
    expected_revision: u64,
) -> Result<ReplayedAuditState, AuditReplayError> {
    if expected_revision >= audit_state.applied_revision {
        let rows = executor
            .read_audit_payloads_after(subject, audit_state.last_audit_id)
            .map_err(AuditReplayError::Store)?;
        if let Some(updated) =
            try_incremental_audit_reload(subject, audit_state, &rows, expected_revision)
        {
            return Ok(updated);
        }
    }
    let payloads = executor
        .read_audit_payloads(subject)
        .map_err(AuditReplayError::Store)?;
    let chains =
        replay_subject_audit_chains(subject, audit_state.binding, &payloads, expected_revision)?;
    Ok(ReplayedAuditState {
        chains,
        last_audit_id: 0,
        applied_revision: expected_revision,
    })
}

/// Schema identifier for structured SIEM JSONL governance audit records.
pub const SIEM_AUDIT_SCHEMA: &str = "pqvcs/siem-audit-event/v1";

/// Structured tamper-evident governance audit record suitable for SIEM ingestion
/// (Splunk, Datadog, Elastic, Fluent Bit) as newline-delimited JSON (JSONL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiemAuditRecord {
    /// Logical/UTC event timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Monotonic chain revision/sequence number.
    pub revision: u64,
    /// Authenticated principal identity (e.g. OIDC subject or mTLS peer identity).
    pub principal_identity: String,
    /// 16-byte scoped principal alias (hex-encoded in JSONL).
    pub actor_alias_hex: String,
    /// 48-byte SHA-384 scope digest (hex-encoded in JSONL).
    pub scope_digest_hex: String,
    /// Governance action (e.g. `enroll`, `policy-publish`, `evidence-write`, `proof-push`, `grant-revoke`, `oidc-login`).
    pub action: String,
    /// Outcome token (e.g. `host-accepted`, `host-deny-scope`).
    pub outcome: String,
    /// 48-byte SHA-384 tamper-evident audit event digest.
    pub event_digest_hex: String,
    /// 48-byte SHA-384 previous event digest in the audit chain.
    pub prev_digest_hex: String,
    /// Optional deployment mode tag (`self-hosted-single-tenant`,
    /// `self-hosted-local-evaluation`, or `m8-local`) for SIEM differentiation.
    pub deployment_mode: Option<String>,
}

impl SiemAuditRecord {
    /// Serializes this record as a single compact JSON line (without trailing newline).
    pub fn to_json_line(&self) -> String {
        let mut obj = serde_json::json!({
            "schema": SIEM_AUDIT_SCHEMA,
            "timestamp_ms": self.timestamp_ms,
            "revision": self.revision,
            "principal_identity": self.principal_identity,
            "actor_alias": self.actor_alias_hex,
            "scope_digest": self.scope_digest_hex,
            "action": self.action,
            "outcome": self.outcome,
            "event_digest": self.event_digest_hex,
            "prev_digest": self.prev_digest_hex,
        });
        if let (Some(mode), Some(map)) = (&self.deployment_mode, obj.as_object_mut()) {
            map.insert(
                "deployment_mode".to_owned(),
                serde_json::Value::String(mode.clone()),
            );
            map.insert(
                "non_production_evaluation".to_owned(),
                serde_json::Value::Bool(
                    DeploymentMode::parse(mode).is_some_and(DeploymentMode::is_local_evaluation),
                ),
            );
        }
        obj.to_string()
    }
}

/// Converts a canonical [`AuditEvent`] from the control-plane audit chain into
/// a structured [`SiemAuditRecord`].
pub fn audit_event_to_siem_record(
    event: &AuditEvent,
    principal_identity: Option<&str>,
) -> SiemAuditRecord {
    let fact = event.fact();
    let action = fact.action.as_str();
    let outcome = match fact.outcome {
        AuditOutcome::Accepted => "host-accepted",
        AuditOutcome::InertRetry => "host-inert-retry",
        AuditOutcome::Conflict => "host-conflict",
        AuditOutcome::DenyScope => "host-deny-scope",
        AuditOutcome::Incomplete => "host-incomplete",
        AuditOutcome::Indeterminate => "host-indeterminate",
        AuditOutcome::Unavailable => "host-unavailable",
        AuditOutcome::RetentionExpired => "host-retention-expired",
    };
    let actor_alias_hex = hex::encode(fact.actor_alias);
    let identity = principal_identity
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| actor_alias_hex.clone());
    SiemAuditRecord {
        timestamp_ms: fact.time_ms,
        revision: fact.revision,
        principal_identity: identity,
        actor_alias_hex,
        scope_digest_hex: hex::encode(fact.scope_digest),
        action: action.to_owned(),
        outcome: outcome.to_owned(),
        event_digest_hex: hex::encode(event.digest()),
        prev_digest_hex: hex::encode(event.prior_event_digest()),
        deployment_mode: None,
    }
}

/// Initial reverse-tail read window size (bytes). A typical `SiemAuditRecord`
/// JSONL line is ~500-600 bytes, so 4 KiB captures the final line in one read.
const INITIAL_TAIL_CHUNK_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    modified: Option<std::time::SystemTime>,
}

impl FileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                modified: meta.modified().ok(),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedTailState {
    last_digest: [u8; 48],
    last_revision: u64,
    file_len: u64,
    file_identity: FileIdentity,
}

/// Append-only JSONL SIEM audit exporter backed by the control-plane audit chain.
#[derive(Debug, Clone)]
pub struct JsonlAuditExporter {
    path: std::path::PathBuf,
    deployment_mode: Option<DeploymentMode>,
    tail_cache: std::sync::Arc<std::sync::Mutex<Option<CachedTailState>>>,
}

impl JsonlAuditExporter {
    /// Creates an exporter targeting `path` (creating parent directories as needed).
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            deployment_mode: None,
            tail_cache: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Tags emitted SIEM JSONL audit records with `deployment_mode` (including
    /// `non_production_evaluation: true` for `self-hosted-local-evaluation`).
    pub const fn with_deployment_mode(mut self, mode: DeploymentMode) -> Self {
        self.deployment_mode = Some(mode);
        self
    }

    /// Returns the target JSONL file path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Appends one structured [`SiemAuditRecord`] as a single JSONL line and fsyncs.
    pub fn append_record(&self, record: &SiemAuditRecord) -> Result<(), String> {
        let mut cache_guard = self
            .tail_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut file, _) = self.open_locked_file()?;
        self.write_record_to_file(&mut file, record)?;
        *cache_guard = None;
        Ok(())
    }

    /// Appends a canonical [`AuditEvent`] with an optional resolved principal identity.
    pub fn append_audit_event(
        &self,
        event: &AuditEvent,
        principal_identity: Option<&str>,
    ) -> Result<SiemAuditRecord, String> {
        let mut rec = audit_event_to_siem_record(event, principal_identity);
        rec.deployment_mode = self.deployment_mode.map(|m| m.as_str().to_owned());
        self.append_record(&rec)?;
        Ok(rec)
    }

    /// Appends a tamper-evident chained governance event (e.g. OIDC login,
    /// policy publish, proof push, or user revocation) computing SHA-384 chain
    /// linkage over the previous line's `event_digest`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_governance_event(
        &self,
        timestamp_ms: u64,
        principal_identity: &str,
        scope_digest: &[u8; 48],
        action: &str,
        outcome: &str,
    ) -> Result<SiemAuditRecord, String> {
        let mut cache_guard = self
            .tail_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut file, pre_meta) = self.open_locked_file()?;
        let pre_len = pre_meta.len();
        let pre_identity = FileIdentity::from_metadata(&pre_meta);

        let (prev_digest, next_revision) = match *cache_guard {
            Some(cached) if cached.file_len == pre_len && cached.file_identity == pre_identity => {
                (cached.last_digest, cached.last_revision.saturating_add(1))
            }
            _ => self.tail_chain_state_from_file(&mut file, pre_len)?,
        };

        let actor_alias = operations_actor_alias(scope_digest, principal_identity);
        let mut preimage = b"pqvcs/siem-audit-event/v1\0".to_vec();
        preimage.extend_from_slice(&prev_digest);
        put_u64(&mut preimage, next_revision);
        put_u64(&mut preimage, timestamp_ms);
        preimage.extend_from_slice(scope_digest);
        preimage.extend_from_slice(&actor_alias);
        preimage.extend_from_slice(principal_identity.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(action.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(outcome.as_bytes());
        let event_digest = sha384(&preimage);
        let record = SiemAuditRecord {
            timestamp_ms,
            revision: next_revision,
            principal_identity: principal_identity.to_owned(),
            actor_alias_hex: hex::encode(actor_alias),
            scope_digest_hex: hex::encode(scope_digest),
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            event_digest_hex: hex::encode(event_digest),
            prev_digest_hex: hex::encode(prev_digest),
            deployment_mode: self.deployment_mode.map(|m| m.as_str().to_owned()),
        };
        self.write_record_to_file(&mut file, &record)?;
        let post_meta = file
            .metadata()
            .map_err(|err| format!("stat audit jsonl {}: {err}", self.path.display()))?;
        *cache_guard = Some(CachedTailState {
            last_digest: event_digest,
            last_revision: next_revision,
            file_len: post_meta.len(),
            file_identity: FileIdentity::from_metadata(&post_meta),
        });
        Ok(record)
    }

    fn open_read_append(&self) -> Result<std::fs::File, String> {
        use std::fs::OpenOptions;
        match OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)
        {
            Ok(file) => Ok(file),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = self.path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|mkdir_err| format!("mkdir {}: {mkdir_err}", parent.display()))?;
                }
                OpenOptions::new()
                    .create(true)
                    .read(true)
                    .append(true)
                    .open(&self.path)
                    .map_err(|open_err| {
                        format!("open audit jsonl {}: {open_err}", self.path.display())
                    })
            }
            Err(err) => Err(format!("open audit jsonl {}: {err}", self.path.display())),
        }
    }

    #[cfg(unix)]
    fn open_locked_file(&self) -> Result<(std::fs::File, std::fs::Metadata), String> {
        const MAX_ROTATION_RETRIES: usize = 8;
        for _ in 0..MAX_ROTATION_RETRIES {
            let file = self.open_read_append()?;
            file.lock()
                .map_err(|err| format!("lock audit jsonl {}: {err}", self.path.display()))?;
            let fd_meta = file
                .metadata()
                .map_err(|err| format!("stat audit jsonl {}: {err}", self.path.display()))?;
            if let Ok(path_meta) = std::fs::metadata(&self.path)
                && FileIdentity::from_metadata(&fd_meta) == FileIdentity::from_metadata(&path_meta)
            {
                return Ok((file, fd_meta));
            }
            // Path was unlinked or rotated while waiting for the lock; drop and re-open.
        }
        Err(format!(
            "audit jsonl {} was rotated concurrently too many times",
            self.path.display()
        ))
    }

    #[cfg(not(unix))]
    fn open_locked_file(&self) -> Result<(std::fs::File, std::fs::Metadata), String> {
        let file = self.open_read_append()?;
        file.lock()
            .map_err(|err| format!("lock audit jsonl {}: {err}", self.path.display()))?;
        let fd_meta = file
            .metadata()
            .map_err(|err| format!("stat audit jsonl {}: {err}", self.path.display()))?;
        Ok((file, fd_meta))
    }

    fn write_record_to_file(
        &self,
        file: &mut std::fs::File,
        record: &SiemAuditRecord,
    ) -> Result<(), String> {
        use std::io::Write;
        let line = record.to_json_line();
        file.write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_data())
            .map_err(|err| format!("write audit jsonl {}: {err}", self.path.display()))
    }

    fn tail_chain_state_from_file(
        &self,
        file: &mut std::fs::File,
        file_len: u64,
    ) -> Result<([u8; 48], u64), String> {
        if file_len == 0 {
            return Ok(([0u8; 48], 1));
        }

        let Some(last_line) = self.read_last_non_empty_line(file, file_len)? else {
            return Ok(([0u8; 48], 1));
        };

        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&last_line)
            && let Some(revision) = val.get("revision").and_then(serde_json::Value::as_u64)
            && revision > 0
            && let Some(hex_digest) = val.get("event_digest").and_then(serde_json::Value::as_str)
            && let Ok(bytes) = hex::decode(hex_digest)
            && let Ok(arr) = <[u8; 48]>::try_from(bytes.as_slice())
        {
            return Ok((arr, revision.saturating_add(1)));
        }

        // Fall back to a full scan only if the final non-empty line lacks a valid
        // `revision` or `event_digest` field.
        self.full_scan_tail_chain_state(file)
    }

    fn read_last_non_empty_line(
        &self,
        file: &mut std::fs::File,
        file_len: u64,
    ) -> Result<Option<String>, String> {
        use std::io::{Read, Seek, SeekFrom};

        let mut chunk_size = INITIAL_TAIL_CHUNK_BYTES;
        let mut buf = Vec::new();
        loop {
            let window_size = (chunk_size as u64).min(file_len);
            let offset = file_len - window_size;
            file.seek(SeekFrom::Start(offset))
                .map_err(|err| format!("seek audit jsonl {}: {err}", self.path.display()))?;
            buf.clear();
            buf.resize(window_size as usize, 0);
            file.read_exact(&mut buf)
                .map_err(|err| format!("read audit jsonl {}: {err}", self.path.display()))?;

            let mut end = buf.len();
            while end > 0 && buf[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            if end == 0 {
                if offset == 0 {
                    return Ok(None);
                }
                chunk_size = chunk_size.saturating_mul(2);
                continue;
            }

            if let Some(nl_pos) = buf[..end].iter().rposition(|&b| b == b'\n') {
                let line_str = std::str::from_utf8(&buf[nl_pos + 1..end])
                    .map_err(|err| format!("read audit jsonl {}: {err}", self.path.display()))?;
                let trimmed = line_str.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(trimmed.to_owned()));
                }
                if offset == 0 {
                    return Ok(None);
                }
                chunk_size = chunk_size.saturating_mul(2);
                continue;
            }

            if offset == 0 {
                let line_str = std::str::from_utf8(&buf[..end])
                    .map_err(|err| format!("read audit jsonl {}: {err}", self.path.display()))?;
                let trimmed = line_str.trim();
                return Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()));
            }

            chunk_size = chunk_size.saturating_mul(2);
        }
    }

    fn full_scan_tail_chain_state(
        &self,
        file: &mut std::fs::File,
    ) -> Result<([u8; 48], u64), String> {
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))
            .map_err(|err| format!("seek audit jsonl {}: {err}", self.path.display()))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|err| format!("read audit jsonl {}: {err}", self.path.display()))?;
        let mut count = 0u64;
        let mut last_digest = [0u8; 48];
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            count = count.saturating_add(1);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                && let Some(hex_digest) = val.get("event_digest").and_then(|v| v.as_str())
                && let Ok(bytes) = hex::decode(hex_digest)
                && let Ok(arr) = <[u8; 48]>::try_from(bytes.as_slice())
            {
                last_digest = arr;
            }
        }
        Ok((last_digest, count.saturating_add(1)))
    }
}
