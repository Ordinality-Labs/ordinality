use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use pqvcs_server_foundation::rec_codec::RecordError;

use super::{
    DEPLOYMENT_COUNT, MAX_MILLIPERCENT, METRIC_CARDINALITY_BOUND, METRIC_PHASE_COUNT,
    OPERATION_OUTCOME_COUNT, SERVICE_OPERATION_COUNT, SEVERITY_COUNT,
};

pub(super) fn zeroed<const N: usize>(bytes: &[u8; N]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

pub(super) fn nonzero_digest48(
    bytes: &[u8; 48],
    field: &'static str,
) -> Result<(), HostedOperationsError> {
    if zeroed(bytes) {
        Err(HostedOperationsError::InvalidInput(field))
    } else {
        Ok(())
    }
}

pub(super) fn nonzero_digest16(
    bytes: &[u8; 16],
    field: &'static str,
) -> Result<(), HostedOperationsError> {
    if zeroed(bytes) {
        Err(HostedOperationsError::InvalidInput(field))
    } else {
        Ok(())
    }
}

/// Errors produced by the hosted operations contract reducers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedOperationsError {
    /// A field violates the fixed contract. The string is a static field name,
    /// never user-controlled content.
    InvalidInput(&'static str),
    /// Canonical record encoding or decoding failed.
    Record(RecordError),
    /// Mandatory audit durability was unavailable before atomic commit.
    AuditUnavailable,
    /// The atomic mutation/audit commit conflicted with existing durable state.
    AuditConflict,
    /// The atomic mutation/audit commit outcome is indeterminate.
    AuditIndeterminate,
    /// The committer reported success but returned or implied a different audit event.
    AuditChainMismatchAfterCommit,
    /// A bounded collection exceeded its contract bound.
    CapacityExceeded(&'static str),
}

impl HostedOperationsError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_M7_OPERATIONS_INVALID_INPUT",
            Self::Record(_) => "ERR_M7_OPERATIONS_RECORD",
            Self::AuditUnavailable => "ERR_M7_AUDIT_UNAVAILABLE",
            Self::AuditConflict => "ERR_M7_AUDIT_COMMIT_CONFLICT",
            Self::AuditIndeterminate => "ERR_M7_AUDIT_COMMIT_INDETERMINATE",
            Self::AuditChainMismatchAfterCommit => "ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT",
            Self::CapacityExceeded(_) => "ERR_M7_OPERATIONS_CAPACITY",
        }
    }
}

impl fmt::Display for HostedOperationsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "{}: {}", self.code(), field),
            Self::Record(error) => write!(f, "{}: {}", self.code(), error),
            Self::CapacityExceeded(field) => write!(f, "{}: {}", self.code(), field),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for HostedOperationsError {}

impl From<RecordError> for HostedOperationsError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

/// Fixed operation label for hosted-service telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceOperation {
    /// Enroll a repository or target.
    Enroll,
    /// Amend enrollment or lifecycle metadata.
    Amend,
    /// Publish policy.
    PolicyPublish,
    /// Submit witness evidence.
    WitnessSubmit,
    /// Perform witness repair.
    WitnessRepair,
    /// Write evidence.
    EvidenceWrite,
    /// Read evidence or metadata.
    Read,
    /// Archive a repository or target.
    Archive,
    /// Export evidence.
    Export,
    /// Download export evidence.
    Download,
    /// Retire a repository or target.
    Retire,
    /// Purge retained data.
    Purge,
    /// Restore from backup custody.
    Restore,
    /// Read audit metadata.
    AuditRead,
    /// Run a synthetic canary.
    Canary,
    /// Perform service lifecycle work.
    Lifecycle,
}

impl ServiceOperation {
    /// Fixed lowercase wire/dashboard label.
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
            Self::Canary => "canary",
            Self::Lifecycle => "lifecycle",
        }
    }

    /// All operation labels in deterministic enum order.
    pub const fn all() -> [Self; SERVICE_OPERATION_COUNT] {
        [
            Self::Enroll,
            Self::Amend,
            Self::PolicyPublish,
            Self::WitnessSubmit,
            Self::WitnessRepair,
            Self::EvidenceWrite,
            Self::Read,
            Self::Archive,
            Self::Export,
            Self::Download,
            Self::Retire,
            Self::Purge,
            Self::Restore,
            Self::AuditRead,
            Self::Canary,
            Self::Lifecycle,
        ]
    }

    /// Whether this operation is a mutation requiring mandatory audit durability.
    pub const fn is_mutation(self) -> bool {
        !matches!(self, Self::Read | Self::AuditRead | Self::Canary)
    }
}

/// Fixed hosted outcome label; the tokens intentionally mirror the M6 outcome vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperationOutcome {
    /// Mutation or read was accepted.
    HostAccepted,
    /// Exact retry of an already accepted request.
    HostInertRetry,
    /// Conflicting bytes for the same request or subject.
    HostConflict,
    /// Scope or grant refusal.
    HostDenyScope,
    /// Operation is incomplete.
    HostIncomplete,
    /// Durable outcome is indeterminate.
    HostIndeterminate,
    /// Backend or mandatory dependency unavailable.
    HostUnavailable,
    /// Retention has expired.
    HostRetentionExpired,
}

impl OperationOutcome {
    /// Fixed outcome token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostAccepted => "host-accepted",
            Self::HostInertRetry => "host-inert-retry",
            Self::HostConflict => "host-conflict",
            Self::HostDenyScope => "host-deny-scope",
            Self::HostIncomplete => "host-incomplete",
            Self::HostIndeterminate => "host-indeterminate",
            Self::HostUnavailable => "host-unavailable",
            Self::HostRetentionExpired => "host-retention-expired",
        }
    }

    /// All outcome labels in deterministic enum order.
    pub const fn all() -> [Self; OPERATION_OUTCOME_COUNT] {
        [
            Self::HostAccepted,
            Self::HostInertRetry,
            Self::HostConflict,
            Self::HostDenyScope,
            Self::HostIncomplete,
            Self::HostIndeterminate,
            Self::HostUnavailable,
            Self::HostRetentionExpired,
        ]
    }
}

/// Fixed deployment-lane label. These are lanes, never hostnames or tenant identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Deployment {
    /// Control lane.
    Control,
    /// Reader lane.
    Readers,
    /// Synthetic canary lane.
    Canary,
    /// Ordinary active lane.
    Active,
    /// Restore or recovery lane.
    Recovery,
}

impl Deployment {
    /// Fixed lowercase deployment label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Readers => "readers",
            Self::Canary => "canary",
            Self::Active => "active",
            Self::Recovery => "recovery",
        }
    }

    /// All deployment labels in deterministic enum order.
    pub const fn all() -> [Self; DEPLOYMENT_COUNT] {
        [
            Self::Control,
            Self::Readers,
            Self::Canary,
            Self::Active,
            Self::Recovery,
        ]
    }
}

/// Fixed alert severity label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertSeverity {
    /// No alert is associated with the observation.
    None,
    /// SEV1: integrity or cross-scope containment emergency.
    Sev1,
    /// SEV2: service correctness or availability page.
    Sev2,
    /// SEV3: warning requiring owner attention during business response.
    Sev3,
}

impl AlertSeverity {
    /// Fixed lowercase severity label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sev1 => "sev1",
            Self::Sev2 => "sev2",
            Self::Sev3 => "sev3",
        }
    }

    /// All severity labels in deterministic enum order.
    pub const fn all() -> [Self; SEVERITY_COUNT] {
        [Self::None, Self::Sev1, Self::Sev2, Self::Sev3]
    }
}

/// Fixed metric phase label. End-to-end is deliberately separate from component phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MetricPhase {
    /// Service-local validation, authorization and execution work.
    Local,
    /// Transport ingress, egress and protocol work.
    Transport,
    /// Durable storage work.
    Storage,
    /// Witness interaction or reconciliation.
    Witness,
    /// Whole operation end-to-end measurement.
    EndToEnd,
}

impl MetricPhase {
    /// Fixed lowercase phase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Transport => "transport",
            Self::Storage => "storage",
            Self::Witness => "witness",
            Self::EndToEnd => "end-to-end",
        }
    }

    /// All phase labels in deterministic enum order.
    pub const fn all() -> [Self; METRIC_PHASE_COUNT] {
        [
            Self::Local,
            Self::Transport,
            Self::Storage,
            Self::Witness,
            Self::EndToEnd,
        ]
    }
}

/// Fixed operation phase used for latency decomposition.
pub type OperationPhase = MetricPhase;

/// Fixed-cardinality metric value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricValue {
    /// Duration in milliseconds.
    DurationMs(u64),
    /// Count of operations, samples, jobs or bytes according to the metric family.
    Count(u64),
    /// Ratio in millipercent, where 100_000 is 100%.
    RatioMillipercent(u32),
    /// Age or lag measurement in milliseconds.
    AgeMs(u64),
}

impl MetricValue {
    fn validate(self) -> Result<(), HostedOperationsError> {
        match self {
            Self::DurationMs(value) | Self::AgeMs(value) => {
                if value == 0 {
                    Err(HostedOperationsError::InvalidInput("metric duration/age"))
                } else {
                    Ok(())
                }
            }
            Self::Count(_) => Ok(()),
            Self::RatioMillipercent(value) => {
                if value <= MAX_MILLIPERCENT {
                    Ok(())
                } else {
                    Err(HostedOperationsError::InvalidInput("metric ratio"))
                }
            }
        }
    }
}

/// One redacted metric observation. Every label is a fixed enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricObservation {
    /// Fixed operation label.
    pub operation: ServiceOperation,
    /// Fixed phase label.
    pub phase: MetricPhase,
    /// Fixed result label.
    pub result: OperationOutcome,
    /// Fixed deployment lane.
    pub deployment: Deployment,
    /// Fixed severity label.
    pub severity: AlertSeverity,
    /// Metric value.
    pub value: MetricValue,
    /// Sample time in milliseconds on the service measurement clock.
    pub time_ms: u64,
}

impl MetricObservation {
    /// Validates non-zero time and enum-value range constraints.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        if self.time_ms == 0 {
            return Err(HostedOperationsError::InvalidInput("metric time"));
        }
        self.value.validate()
    }

    fn label_tuple(self) -> MetricLabelTuple {
        (
            self.operation,
            self.phase,
            self.result,
            self.deployment,
            self.severity,
        )
    }
}

type MetricLabelTuple = (
    ServiceOperation,
    MetricPhase,
    OperationOutcome,
    Deployment,
    AlertSeverity,
);

/// Validates that a batch contains no duplicate fixed-label tuple and is within
/// the compile-time cardinality bound.
pub fn validate_metric_batch(
    observations: &[MetricObservation],
) -> Result<(), HostedOperationsError> {
    if observations.len() > METRIC_CARDINALITY_BOUND {
        return Err(HostedOperationsError::CapacityExceeded(
            "metric cardinality",
        ));
    }
    let mut labels = BTreeSet::new();
    for observation in observations {
        observation.validate()?;
        if !labels.insert(observation.clone().label_tuple()) {
            return Err(HostedOperationsError::InvalidInput(
                "duplicate metric label tuple",
            ));
        }
    }
    Ok(())
}

/// Fixed trace event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraceEvent {
    /// Operation or phase started.
    Start,
    /// Operation or phase finished.
    Finish,
    /// An alarm started.
    AlertStart,
    /// An alarm cleared.
    AlertClear,
    /// Owner review became required.
    OwnerReviewRequired,
    /// A scheduled sample was missing.
    SampleMissing,
}

/// Restricted trace observation. The only identifier is an opaque correlation ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedTrace {
    /// Opaque correlation identifier; it is not a tenant, user, path, key or token.
    pub correlation_id: [u8; 16],
    /// Fixed operation label.
    pub operation: ServiceOperation,
    /// Fixed phase label.
    pub phase: MetricPhase,
    /// Fixed trace event.
    pub event: TraceEvent,
    /// Fixed result label.
    pub result: OperationOutcome,
    /// Event time in milliseconds.
    pub time_ms: u64,
}

impl RestrictedTrace {
    /// Validates that the trace carries no zero identifier or zero timestamp.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest16(&self.correlation_id, "trace correlation id")?;
        if self.time_ms == 0 {
            Err(HostedOperationsError::InvalidInput("trace time"))
        } else {
            Ok(())
        }
    }
}

/// Fixed synthetic canary kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanaryKind {
    /// Enrollment canary.
    Enrollment,
    /// Policy publish canary.
    PolicyPublish,
    /// Witness canary.
    Witness,
    /// Archive canary.
    Archive,
    /// Review flow canary.
    Review,
    /// Export canary.
    Export,
    /// Download canary.
    Download,
    /// Lifecycle canary.
    Lifecycle,
}

/// Fixed canary result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanaryResult {
    /// Canary completed with the expected proof and audit evidence.
    Pass,
    /// Canary completed but observed a contract failure.
    Fail,
    /// Canary outcome could not be determined.
    Unknown,
}

/// One synthetic-canary observation. Canaries never use production tenant content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryObservation {
    /// Fixed canary family.
    pub kind: CanaryKind,
    /// Fixed result.
    pub result: CanaryResult,
    /// Opaque synthetic correlation identifier.
    pub correlation_id: [u8; 16],
    /// Digest of the synthetic proof evidence observed by the canary; zero when no proof exists yet.
    pub proof_digest: [u8; 48],
    /// Digest of the synthetic mandatory audit event observed by the canary; zero when no audit event exists yet.
    pub audit_event_digest: [u8; 48],
    /// End-to-end canary latency.
    pub latency_ms: u64,
    /// Configured canary deadline.
    pub deadline_ms: u64,
    /// Observation time in milliseconds.
    pub time_ms: u64,
}

impl CanaryObservation {
    /// Validates timing and opaque identity constraints.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest16(&self.correlation_id, "canary correlation id")?;
        if self.time_ms == 0 || self.latency_ms == 0 || self.deadline_ms == 0 {
            return Err(HostedOperationsError::InvalidInput("canary timing"));
        }
        if self.result == CanaryResult::Pass {
            nonzero_digest48(&self.proof_digest, "passing canary proof digest")?;
            nonzero_digest48(&self.audit_event_digest, "passing canary audit digest")?;
            if self.latency_ms > self.deadline_ms {
                return Err(HostedOperationsError::InvalidInput(
                    "passing canary exceeded deadline",
                ));
            }
        }
        Ok(())
    }
}

/// One redacted operations observation accepted by an operations sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationsObservation {
    /// Fixed-label metric.
    Metric(MetricObservation),
    /// Restricted trace with opaque correlation only.
    Trace(RestrictedTrace),
    /// Synthetic canary result.
    Canary(CanaryObservation),
}

impl OperationsObservation {
    /// Validates the observation according to its variant contract.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        match self {
            Self::Metric(metric) => metric.validate(),
            Self::Trace(trace) => trace.validate(),
            Self::Canary(canary) => canary.validate(),
        }
    }
}

/// Errors returned by an operations sink adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationsSinkError {
    /// The optional telemetry sink is unavailable.
    Unavailable,
    /// The sink rejected the fixed-contract observation; the string is a static reason.
    Rejected(&'static str),
}

impl OperationsSinkError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "ERR_M7_TELEMETRY_UNAVAILABLE",
            Self::Rejected(_) => "ERR_M7_TELEMETRY_REJECTED",
        }
    }
}

impl fmt::Display for OperationsSinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str(self.code()),
            Self::Rejected(reason) => write!(f, "{}: {}", self.code(), reason),
        }
    }
}

impl Error for OperationsSinkError {}

/// Optional observability sink boundary.
///
/// This sink is explicitly **not** the mandatory audit trail. Implementations
/// must not mutate service state, alter authorization or proof verdicts, or
/// synthesize successful samples when the sink is unavailable. The caller is
/// responsible for alarming on sink unavailability while preserving service
/// correctness.
pub trait OperationsSink {
    /// Emits one already-redacted operations observation.
    fn emit(&mut self, observation: &OperationsObservation) -> Result<(), OperationsSinkError>;
}

/// Validates and emits one operations observation to an optional sink.
pub fn emit_operations_observation<S: OperationsSink + ?Sized>(
    sink: &mut S,
    observation: &OperationsObservation,
) -> Result<(), OperationsSinkError> {
    observation
        .validate()
        .map_err(|_| OperationsSinkError::Rejected("invalid fixed observation"))?;
    sink.emit(observation)
}
