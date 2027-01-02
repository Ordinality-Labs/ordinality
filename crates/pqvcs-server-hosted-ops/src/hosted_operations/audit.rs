use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader, RecordError};
use pqvcs_wire::sha384;

use super::telemetry::{nonzero_digest16, nonzero_digest48, zeroed, HostedOperationsError};
use super::{AUDIT_CHECKPOINT_TAG, AUDIT_EVENT_TAG, MAX_AUDIT_EVENTS_PER_SCOPE};

/// Fixed audit action label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditAction {
    /// Enrollment mutation.
    Enroll,
    /// Enrollment or lifecycle amendment.
    Amend,
    /// Policy publication.
    PolicyPublish,
    /// Witness submission.
    WitnessSubmit,
    /// Witness repair.
    WitnessRepair,
    /// Evidence write.
    EvidenceWrite,
    /// Metadata or evidence read.
    Read,
    /// Archive mutation.
    Archive,
    /// Export creation.
    Export,
    /// Export download.
    Download,
    /// Retire mutation.
    Retire,
    /// Purge mutation.
    Purge,
    /// Restore mutation.
    Restore,
    /// Audit metadata read.
    AuditRead,
    /// Service lifecycle mutation.
    Lifecycle,
}

impl AuditAction {
    /// Numeric canonical action code.
    pub const fn code(self) -> u64 {
        match self {
            Self::Enroll => 1,
            Self::Amend => 2,
            Self::PolicyPublish => 3,
            Self::WitnessSubmit => 4,
            Self::WitnessRepair => 5,
            Self::EvidenceWrite => 6,
            Self::Read => 7,
            Self::Archive => 8,
            Self::Export => 9,
            Self::Download => 10,
            Self::Retire => 11,
            Self::Purge => 12,
            Self::Restore => 13,
            Self::AuditRead => 14,
            Self::Lifecycle => 15,
        }
    }

    /// Fixed lowercase action label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Amend => "amend",
            Self::PolicyPublish => "policy-publish",
            Self::WitnessSubmit => "witness-submit",
            Self::WitnessRepair => "witness-repair",
            Self::EvidenceWrite => "evidence-write",
            Self::Read => "read",
            Self::Archive => "archive",
            Self::Export => "export",
            Self::Download => "download",
            Self::Retire => "retire",
            Self::Purge => "purge",
            Self::Restore => "restore",
            Self::AuditRead => "audit-read",
            Self::Lifecycle => "lifecycle",
        }
    }

    /// Whether the action is a mutation whose durability requires mandatory audit.
    pub const fn is_mutation(self) -> bool {
        !matches!(self, Self::Read | Self::AuditRead)
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Enroll),
            2 => Some(Self::Amend),
            3 => Some(Self::PolicyPublish),
            4 => Some(Self::WitnessSubmit),
            5 => Some(Self::WitnessRepair),
            6 => Some(Self::EvidenceWrite),
            7 => Some(Self::Read),
            8 => Some(Self::Archive),
            9 => Some(Self::Export),
            10 => Some(Self::Download),
            11 => Some(Self::Retire),
            12 => Some(Self::Purge),
            13 => Some(Self::Restore),
            14 => Some(Self::AuditRead),
            15 => Some(Self::Lifecycle),
            _ => None,
        }
    }
}

/// Fixed audit outcome label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditOutcome {
    /// Accepted.
    Accepted,
    /// Exact inert retry.
    InertRetry,
    /// Conflict refusal.
    Conflict,
    /// Scope refusal.
    DenyScope,
    /// Incomplete.
    Incomplete,
    /// Indeterminate.
    Indeterminate,
    /// Unavailable.
    Unavailable,
    /// Retention expired.
    RetentionExpired,
}

impl AuditOutcome {
    /// Numeric canonical outcome code.
    pub const fn code(self) -> u64 {
        match self {
            Self::Accepted => 1,
            Self::InertRetry => 2,
            Self::Conflict => 3,
            Self::DenyScope => 4,
            Self::Incomplete => 5,
            Self::Indeterminate => 6,
            Self::Unavailable => 7,
            Self::RetentionExpired => 8,
        }
    }

    /// Fixed outcome token matching the hosted outcome vocabulary.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "host-accepted",
            Self::InertRetry => "host-inert-retry",
            Self::Conflict => "host-conflict",
            Self::DenyScope => "host-deny-scope",
            Self::Incomplete => "host-incomplete",
            Self::Indeterminate => "host-indeterminate",
            Self::Unavailable => "host-unavailable",
            Self::RetentionExpired => "host-retention-expired",
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Accepted),
            2 => Some(Self::InertRetry),
            3 => Some(Self::Conflict),
            4 => Some(Self::DenyScope),
            5 => Some(Self::Incomplete),
            6 => Some(Self::Indeterminate),
            7 => Some(Self::Unavailable),
            8 => Some(Self::RetentionExpired),
            _ => None,
        }
    }
}

/// Redacted fact recorded by one audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEventFact {
    /// Digest of the service scope or tenancy boundary, never a tenant name.
    pub scope_digest: [u8; 48],
    /// Scoped pseudonymous actor alias identifier, never a raw user or tenant name.
    pub actor_alias: [u8; 16],
    /// Digest of the request envelope and idempotency identity.
    pub request_digest: [u8; 48],
    /// Fixed action.
    pub action: AuditAction,
    /// Digest of the subject metadata identity, never a path or raw object name.
    pub subject_digest: [u8; 48],
    /// Subject revision; zero is permitted only for non-mutating read actions.
    pub revision: u64,
    /// Fixed outcome.
    pub outcome: AuditOutcome,
    /// Event time in milliseconds.
    pub time_ms: u64,
}

impl AuditEventFact {
    /// Validates redaction and temporal constraints.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest48(&self.scope_digest, "audit scope digest")?;
        nonzero_digest16(&self.actor_alias, "audit actor alias")?;
        nonzero_digest48(&self.request_digest, "audit request digest")?;
        nonzero_digest48(&self.subject_digest, "audit subject digest")?;
        if self.time_ms == 0 {
            return Err(HostedOperationsError::InvalidInput("audit event time"));
        }
        if self.revision == 0 && self.action.is_mutation() {
            return Err(HostedOperationsError::InvalidInput("mutation revision"));
        }
        Ok(())
    }
}

fn encode_audit_event_payload(
    fact: &AuditEventFact,
    prior_event_digest: &[u8; 48],
) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::from(AUDIT_EVENT_TAG);
    put_b(&mut out, &fact.scope_digest)?;
    put_b(&mut out, &fact.actor_alias)?;
    put_b(&mut out, &fact.request_digest)?;
    put_u64(&mut out, fact.action.code());
    put_b(&mut out, &fact.subject_digest)?;
    put_u64(&mut out, fact.revision);
    put_u64(&mut out, fact.outcome.code());
    put_u64(&mut out, fact.time_ms);
    put_b(&mut out, prior_event_digest)?;
    Ok(out)
}

/// One immutable hash-chained audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    fact: AuditEventFact,
    prior_event_digest: [u8; 48],
    payload: Vec<u8>,
    digest: [u8; 48],
}

impl AuditEvent {
    #[doc(hidden)]
    pub fn new(
        fact: AuditEventFact,
        prior_event_digest: [u8; 48],
    ) -> Result<Self, HostedOperationsError> {
        fact.validate()?;
        let payload = encode_audit_event_payload(&fact, &prior_event_digest)?;
        let digest = sha384(&payload);
        Ok(Self {
            fact,
            prior_event_digest,
            payload,
            digest,
        })
    }

    /// Decodes a canonical audit event payload and recomputes its digest.
    pub fn decode(input: &[u8]) -> Result<Self, HostedOperationsError> {
        let mut reader = Reader::new(input);
        reader.tag(AUDIT_EVENT_TAG)?;
        let scope_digest = reader.k()?;
        let actor_span = reader.b_exact(16)?;
        let mut actor_alias = [0u8; 16];
        actor_alias.copy_from_slice(actor_span.bytes);
        let request_digest = reader.k()?;
        let action_code = reader.u64()?;
        let action = AuditAction::from_code(action_code)
            .ok_or(HostedOperationsError::InvalidInput("audit action code"))?;
        let subject_digest = reader.k()?;
        let revision = reader.u64()?;
        let outcome_code = reader.u64()?;
        let outcome = AuditOutcome::from_code(outcome_code)
            .ok_or(HostedOperationsError::InvalidInput("audit outcome code"))?;
        let time_ms = reader.u64()?;
        let prior_event_digest = reader.k()?;
        if reader.finish().is_err() {
            return Err(HostedOperationsError::InvalidInput("audit trailing bytes"));
        }
        let fact = AuditEventFact {
            scope_digest,
            actor_alias,
            request_digest,
            action,
            subject_digest,
            revision,
            outcome,
            time_ms,
        };
        fact.validate()?;
        let payload = Vec::from(input);
        let digest = sha384(&payload);
        Ok(Self {
            fact,
            prior_event_digest,
            payload,
            digest,
        })
    }

    /// Redacted event fact.
    pub const fn fact(&self) -> &AuditEventFact {
        &self.fact
    }

    /// Digest of the preceding event. The genesis event uses 48 zero bytes.
    pub const fn prior_event_digest(&self) -> &[u8; 48] {
        &self.prior_event_digest
    }

    /// Canonical event payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// SHA-384 digest over the canonical payload, including the prior digest.
    pub const fn digest(&self) -> &[u8; 48] {
        &self.digest
    }
}

/// A bounded in-memory reducer for one scope's audit hash chain.
///
/// The durable owner is the hosted-service adapter, not this reducer. This type
/// prepares and verifies events; durable mutation must use
/// [`commit_scoped_mutation`] so the mutation and audit event commit atomically.
#[derive(Debug, Clone)]
pub struct AuditChain {
    scope_digest: [u8; 48],
    head_digest: [u8; 48],
    last_time_ms: u64,
    event_count: u64,
}

impl AuditChain {
    /// Creates an empty chain for one scope. The genesis prior digest is zero.
    pub fn new(scope_digest: [u8; 48]) -> Result<Self, HostedOperationsError> {
        nonzero_digest48(&scope_digest, "audit chain scope")?;
        Ok(Self {
            scope_digest,
            head_digest: [0u8; 48],
            last_time_ms: 0,
            event_count: 0,
        })
    }

    /// Reconstructs a chain from a verified persisted head without full replay.
    pub fn from_verified_head(
        scope_digest: [u8; 48],
        head_digest: [u8; 48],
        last_time_ms: u64,
        event_count: u64,
    ) -> Result<Self, HostedOperationsError> {
        nonzero_digest48(&scope_digest, "audit chain scope")?;
        if event_count == 0 {
            if !zeroed(&head_digest) || last_time_ms != 0 {
                return Err(HostedOperationsError::InvalidInput(
                    "audit chain genesis head",
                ));
            }
        } else {
            nonzero_digest48(&head_digest, "audit chain head")?;
            if last_time_ms == 0 {
                return Err(HostedOperationsError::InvalidInput("audit chain last time"));
            }
            if event_count > MAX_AUDIT_EVENTS_PER_SCOPE {
                return Err(HostedOperationsError::CapacityExceeded("audit retention"));
            }
        }
        Ok(Self {
            scope_digest,
            head_digest,
            last_time_ms,
            event_count,
        })
    }

    /// Scope digest for this chain.
    pub const fn scope_digest(&self) -> &[u8; 48] {
        &self.scope_digest
    }

    /// Current head digest; zero denotes genesis.
    pub const fn head_digest(&self) -> &[u8; 48] {
        &self.head_digest
    }

    /// Number of events accepted into the chain.
    pub const fn event_count(&self) -> u64 {
        self.event_count
    }

    /// Time of the newest accepted event, or zero at genesis.
    pub const fn last_time_ms(&self) -> u64 {
        self.last_time_ms
    }

    fn validate_event_continuity(
        &self,
        fact: &AuditEventFact,
    ) -> Result<(), HostedOperationsError> {
        if fact.scope_digest != self.scope_digest {
            return Err(HostedOperationsError::InvalidInput("audit scope mismatch"));
        }
        if self.event_count > 0 && fact.time_ms < self.last_time_ms {
            return Err(HostedOperationsError::InvalidInput("audit time regression"));
        }
        Ok(())
    }

    /// Advances the chain state with an already-prepared and hash-verified event.
    ///
    /// Callers must ensure `event.payload` and `event.digest` were canonically
    /// derived from `event.fact` and `event.prior_event_digest`.
    fn accept_verified(&mut self, event: &AuditEvent) -> Result<(), HostedOperationsError> {
        self.validate_event_continuity(&event.fact)?;
        event.fact.validate()?;
        if event.prior_event_digest != self.head_digest {
            return Err(HostedOperationsError::AuditChainMismatchAfterCommit);
        }
        if self.event_count >= MAX_AUDIT_EVENTS_PER_SCOPE {
            return Err(HostedOperationsError::CapacityExceeded("audit retention"));
        }
        self.head_digest = event.digest;
        self.last_time_ms = event.fact.time_ms;
        self.event_count = self
            .event_count
            .checked_add(1)
            .ok_or(HostedOperationsError::CapacityExceeded("audit event count"))?;
        Ok(())
    }

    /// Prepares the next canonical event without mutating the chain.
    pub fn prepare_event(&self, fact: AuditEventFact) -> Result<AuditEvent, HostedOperationsError> {
        self.validate_event_continuity(&fact)?;
        AuditEvent::new(fact, self.head_digest)
    }

    /// Accepts an event after the atomic durable committer reports success.
    pub fn accept_committed(&mut self, event: AuditEvent) -> Result<(), HostedOperationsError> {
        let expected = self.prepare_event(event.fact)?;
        if expected.digest != event.digest || expected.payload != event.payload {
            return Err(HostedOperationsError::AuditChainMismatchAfterCommit);
        }
        self.accept_verified(&event)
    }

    /// Replays canonical events from genesis and returns the verified chain state.
    pub fn replay(events: &[AuditEvent]) -> Result<Self, HostedOperationsError> {
        let Some(first) = events.first() else {
            return Err(HostedOperationsError::InvalidInput("empty audit replay"));
        };
        let mut chain = Self::new(first.fact.scope_digest)?;
        for event in events {
            let expected_payload =
                encode_audit_event_payload(&event.fact, &event.prior_event_digest)?;
            if expected_payload != event.payload || sha384(&event.payload) != event.digest {
                return Err(HostedOperationsError::InvalidInput(
                    "audit event recomputation",
                ));
            }
            chain.accept_verified(event)?;
        }
        Ok(chain)
    }

    /// Creates an independently transportable checkpoint for the current head.
    pub fn checkpoint(
        &self,
        checkpoint_time_ms: u64,
    ) -> Result<AuditCheckpoint, HostedOperationsError> {
        if self.event_count == 0 {
            return Err(HostedOperationsError::InvalidInput(
                "checkpoint empty chain",
            ));
        }
        if checkpoint_time_ms < self.last_time_ms {
            return Err(HostedOperationsError::InvalidInput(
                "checkpoint time regression",
            ));
        }
        AuditCheckpoint::new(
            self.scope_digest,
            self.head_digest,
            self.event_count,
            checkpoint_time_ms,
        )
    }
}

fn encode_checkpoint_payload(
    scope_digest: &[u8; 48],
    head_digest: &[u8; 48],
    event_count: u64,
    checkpoint_time_ms: u64,
) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::from(AUDIT_CHECKPOINT_TAG);
    put_b(&mut out, scope_digest)?;
    put_b(&mut out, head_digest)?;
    put_u64(&mut out, event_count);
    put_u64(&mut out, checkpoint_time_ms);
    Ok(out)
}

/// Independent audit-chain checkpoint. It contains no event content and can be
/// persisted or transmitted separately from the primary audit store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    scope_digest: [u8; 48],
    head_digest: [u8; 48],
    event_count: u64,
    checkpoint_time_ms: u64,
    payload: Vec<u8>,
    digest: [u8; 48],
}

impl AuditCheckpoint {
    #[doc(hidden)]
    pub fn new(
        scope_digest: [u8; 48],
        head_digest: [u8; 48],
        event_count: u64,
        checkpoint_time_ms: u64,
    ) -> Result<Self, HostedOperationsError> {
        nonzero_digest48(&scope_digest, "checkpoint scope")?;
        nonzero_digest48(&head_digest, "checkpoint head")?;
        if event_count == 0 || checkpoint_time_ms == 0 {
            return Err(HostedOperationsError::InvalidInput(
                "checkpoint counter/time",
            ));
        }
        let payload = encode_checkpoint_payload(
            &scope_digest,
            &head_digest,
            event_count,
            checkpoint_time_ms,
        )?;
        let digest = sha384(&payload);
        Ok(Self {
            scope_digest,
            head_digest,
            event_count,
            checkpoint_time_ms,
            payload,
            digest,
        })
    }

    /// Decodes a canonical checkpoint and recomputes its digest.
    pub fn decode(input: &[u8]) -> Result<Self, HostedOperationsError> {
        let mut reader = Reader::new(input);
        reader.tag(AUDIT_CHECKPOINT_TAG)?;
        let scope_digest = reader.k()?;
        let head_digest = reader.k()?;
        let event_count = reader.u64()?;
        let checkpoint_time_ms = reader.u64()?;
        if reader.finish().is_err() {
            return Err(HostedOperationsError::InvalidInput(
                "checkpoint trailing bytes",
            ));
        }
        nonzero_digest48(&scope_digest, "checkpoint scope")?;
        nonzero_digest48(&head_digest, "checkpoint head")?;
        if event_count == 0 || checkpoint_time_ms == 0 {
            return Err(HostedOperationsError::InvalidInput(
                "checkpoint counter/time",
            ));
        }
        let payload = Vec::from(input);
        let digest = sha384(&payload);
        Ok(Self {
            scope_digest,
            head_digest,
            event_count,
            checkpoint_time_ms,
            payload,
            digest,
        })
    }

    /// Scope digest covered by this checkpoint.
    pub const fn scope_digest(&self) -> &[u8; 48] {
        &self.scope_digest
    }

    /// Head digest covered by this checkpoint.
    pub const fn head_digest(&self) -> &[u8; 48] {
        &self.head_digest
    }

    /// Event count covered by this checkpoint.
    pub const fn event_count(&self) -> u64 {
        self.event_count
    }

    /// Checkpoint time.
    pub const fn checkpoint_time_ms(&self) -> u64 {
        self.checkpoint_time_ms
    }

    /// Canonical checkpoint bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// SHA-384 checkpoint digest.
    pub const fn digest(&self) -> &[u8; 48] {
        &self.digest
    }
}

/// Verifies that an independently transported checkpoint matches a replayed chain.
pub fn verify_audit_checkpoint(
    chain: &AuditChain,
    checkpoint: &AuditCheckpoint,
) -> Result<(), HostedOperationsError> {
    if checkpoint.scope_digest() != chain.scope_digest()
        || checkpoint.head_digest() != chain.head_digest()
        || checkpoint.event_count() != chain.event_count()
    {
        return Err(HostedOperationsError::InvalidInput(
            "audit checkpoint mismatch",
        ));
    }
    if checkpoint.checkpoint_time_ms() < chain.last_time_ms() {
        return Err(HostedOperationsError::InvalidInput("audit checkpoint time"));
    }
    Ok(())
}

/// Redacted mutation fact supplied to an atomic committer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedMutationFact {
    /// Digest of the mutated subject identity.
    pub subject_digest: [u8; 48],
    /// New subject revision.
    pub revision: u64,
    /// Digest of the committed mutation effect or object metadata.
    pub effect_digest: [u8; 48],
}

impl ScopedMutationFact {
    /// Validates digest and revision constraints.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest48(&self.subject_digest, "mutation subject digest")?;
        nonzero_digest48(&self.effect_digest, "mutation effect digest")?;
        if self.revision == 0 {
            Err(HostedOperationsError::InvalidInput("mutation revision"))
        } else {
            Ok(())
        }
    }
}

/// Receipt returned by the atomic durable committer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCommitReceipt {
    /// Durable commit sequence assigned by the backend.
    pub commit_sequence: u64,
}

/// Boundary implemented by the I/O adapter that owns the mutation and audit stores.
///
/// The implementation must commit the scoped mutation and the exact supplied
/// audit event in one atomic durable transaction. If mandatory audit durability
/// is unavailable before commit, it must return
/// [`HostedOperationsError::AuditUnavailable`] and must not commit the mutation.
/// [`HostedOperationsError::AuditIndeterminate`] is reserved for lost responses
/// where the backend cannot prove whether the atomic commit occurred.
pub trait AuditAtomicCommitter {
    /// Atomically commits one mutation and its mandatory audit event.
    fn commit_mutation_with_audit(
        &mut self,
        mutation: &ScopedMutationFact,
        audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError>;
}

/// Successful atomic mutation/audit commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedAuditMutation {
    /// Exact committed audit event.
    pub audit_event: AuditEvent,
    /// Backend commit receipt.
    pub receipt: AuditCommitReceipt,
}

/// Prepares, atomically commits and then links a mandatory mutation audit event.
///
/// No service mutation is performed by this sans-I/O reducer itself. If the
/// committer reports audit unavailability or any other pre-commit error, the
/// error is propagated before the chain is advanced, so the mutation remains
/// blocked by contract.
pub fn commit_scoped_mutation<C: AuditAtomicCommitter + ?Sized>(
    chain: &mut AuditChain,
    committer: &mut C,
    fact: AuditEventFact,
    mutation: ScopedMutationFact,
) -> Result<CommittedAuditMutation, HostedOperationsError> {
    fact.validate()?;
    mutation.validate()?;
    if !fact.action.is_mutation() {
        return Err(HostedOperationsError::InvalidInput("mutation audit action"));
    }
    if fact.subject_digest != mutation.subject_digest || fact.revision != mutation.revision {
        return Err(HostedOperationsError::InvalidInput(
            "mutation audit binding",
        ));
    }
    let event = chain.prepare_event(fact)?;
    let receipt = committer.commit_mutation_with_audit(&mutation, &event)?;
    chain.accept_verified(&event)?;
    Ok(CommittedAuditMutation {
        audit_event: event,
        receipt,
    })
}
