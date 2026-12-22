//! M7 hosted-service operations signals, audit chaining, readiness and telemetry contracts.
//!
//! This module is deliberately sans-I/O. It defines the fixed-cardinality data
//! contract and deterministic reducers used by a hosted-service adapter; it
//! does not open sockets, write files, read clocks or mutate service state.
//! All values are metadata, digests, fixed enums or opaque identifiers. There
//! is no representation for tenant names, paths, keys, tokens, payloads or
//! arbitrary exception text.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader, RecordError};

/// Registered canonical record tag for one M7 audit event payload.
pub const AUDIT_EVENT_TAG: &[u8] = b"pqvcs/m7/audit-event/v1\0";
/// Registered canonical record tag for an independently transportable audit checkpoint.
pub const AUDIT_CHECKPOINT_TAG: &[u8] = b"pqvcs/m7/audit-checkpoint/v1\0";
/// Qualification sample interval in milliseconds.
pub const QUALIFICATION_SAMPLE_INTERVAL_MS: u64 = 15_000;
/// Missing samples needed before the missing-sample alarm fires.
pub const MISSING_SAMPLE_ALERT_THRESHOLD: u32 = 2;
/// Failed readiness probes needed before the readiness alarm fires.
pub const READINESS_FAILURE_ALERT_THRESHOLD: u32 = 2;
/// Unexpected-failure ratio threshold, in basis points (1%).
pub const UNEXPECTED_FAILURE_BPS_THRESHOLD: u32 = 100;
/// Duration for which the unexpected-failure threshold must hold, in milliseconds.
pub const UNEXPECTED_FAILURE_WINDOW_MS: u64 = 120_000;
/// Healthy windows needed before an alarm can clear.
pub const HEALTHY_WINDOWS_TO_CLEAR: u32 = 2;
/// Capacity-warning threshold in millipercent (80%).
pub const CAPACITY_WARNING_MILLIPERCENT: u32 = 80_000;
/// Maximum millipercent representable by the fixed saturation label value.
pub const MAX_MILLIPERCENT: u32 = 100_000;
/// Fixed metric-label cardinality bound: 16 operations, 5 phases, 8 outcomes,
/// 5 deployments and 4 severity classes.
pub const METRIC_CARDINALITY_BOUND: usize = 12_800;
/// Maximum number of retained detector windows. Older windows are evicted.
pub const DETECTOR_WINDOW_RETENTION: usize = 32;
/// Qualification bound for audit events retained in one scope chain.
pub const MAX_AUDIT_EVENTS_PER_SCOPE: u64 = 1_048_576;
/// Maximum audit events returned in one bounded read page.
pub const MAX_AUDIT_READ_EVENTS: u32 = 256;
/// Number of fixed operation labels.
pub const SERVICE_OPERATION_COUNT: usize = 16;
/// Number of fixed metric phase labels.
pub const METRIC_PHASE_COUNT: usize = 5;
/// Number of fixed operation outcome labels.
pub const OPERATION_OUTCOME_COUNT: usize = 8;
/// Number of fixed deployment labels.
pub const DEPLOYMENT_COUNT: usize = 5;
/// Number of fixed severity labels.
pub const SEVERITY_COUNT: usize = 4;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn zeroed<const N: usize>(bytes: &[u8; N]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn nonzero_digest48(bytes: &[u8; 48], field: &'static str) -> Result<(), HostedOperationsError> {
    if zeroed(bytes) {
        Err(HostedOperationsError::InvalidInput(field))
    } else {
        Ok(())
    }
}

fn nonzero_digest16(bytes: &[u8; 16], field: &'static str) -> Result<(), HostedOperationsError> {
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
    fn new(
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

    /// Prepares the next canonical event without mutating the chain.
    pub fn prepare_event(&self, fact: AuditEventFact) -> Result<AuditEvent, HostedOperationsError> {
        if fact.scope_digest != self.scope_digest {
            return Err(HostedOperationsError::InvalidInput("audit scope mismatch"));
        }
        if self.event_count > 0 && fact.time_ms < self.last_time_ms {
            return Err(HostedOperationsError::InvalidInput("audit time regression"));
        }
        AuditEvent::new(fact, self.head_digest)
    }

    /// Accepts an event after the atomic durable committer reports success.
    pub fn accept_committed(&mut self, event: AuditEvent) -> Result<(), HostedOperationsError> {
        let expected = self.prepare_event(event.fact)?;
        if expected.digest != event.digest || expected.payload != event.payload {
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
            chain.accept_committed(event.clone())?;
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
    fn new(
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
    chain.accept_committed(event.clone())?;
    Ok(CommittedAuditMutation {
        audit_event: event,
        receipt,
    })
}

/// Fixed saturation dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SaturationDimension {
    /// Oldest in-flight request age.
    RequestAge,
    /// Oldest retry age.
    RetryAge,
    /// Queue depth.
    QueueDepth,
    /// Oldest queued job age.
    OldestJobAge,
    /// Witness lag.
    WitnessLag,
    /// Export time remaining.
    ExportTimeRemaining,
    /// Backup lag.
    BackupLag,
}

/// Finite saturation limits supplied by the approved qualification profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaturationLimits {
    /// Maximum oldest request age in milliseconds.
    pub max_request_age_ms: u64,
    /// Maximum oldest retry age in milliseconds.
    pub max_retry_age_ms: u64,
    /// Maximum queue depth.
    pub max_queue_depth: u32,
    /// Maximum oldest job age in milliseconds.
    pub max_oldest_job_age_ms: u64,
    /// Maximum witness lag in milliseconds.
    pub max_witness_lag_ms: u64,
    /// Maximum representable export time remaining in milliseconds.
    pub max_export_time_remaining_ms: u64,
    /// Maximum backup lag in milliseconds.
    pub max_backup_lag_ms: u64,
}

impl SaturationLimits {
    /// Validates that every dimension has a finite non-zero bound.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        if self.max_request_age_ms == 0
            || self.max_retry_age_ms == 0
            || self.max_queue_depth == 0
            || self.max_oldest_job_age_ms == 0
            || self.max_witness_lag_ms == 0
            || self.max_export_time_remaining_ms == 0
            || self.max_backup_lag_ms == 0
        {
            Err(HostedOperationsError::InvalidInput("saturation limits"))
        } else {
            Ok(())
        }
    }
}

/// One bounded saturation measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaturationMeasurement {
    /// Oldest request age in milliseconds.
    pub request_age_ms: u64,
    /// Oldest retry age in milliseconds.
    pub retry_age_ms: u64,
    /// Queue depth.
    pub queue_depth: u32,
    /// Oldest job age in milliseconds.
    pub oldest_job_age_ms: u64,
    /// Witness lag in milliseconds.
    pub witness_lag_ms: u64,
    /// Export time remaining in milliseconds.
    pub export_time_remaining_ms: u64,
    /// Backup lag in milliseconds.
    pub backup_lag_ms: u64,
}

/// Returns every saturation dimension exceeding its approved finite bound.
pub fn evaluate_saturation(
    measurement: &SaturationMeasurement,
    limits: &SaturationLimits,
) -> Result<Vec<SaturationDimension>, HostedOperationsError> {
    limits.validate()?;
    let mut exceeded = Vec::new();
    if measurement.request_age_ms > limits.max_request_age_ms {
        exceeded.push(SaturationDimension::RequestAge);
    }
    if measurement.retry_age_ms > limits.max_retry_age_ms {
        exceeded.push(SaturationDimension::RetryAge);
    }
    if measurement.queue_depth > limits.max_queue_depth {
        exceeded.push(SaturationDimension::QueueDepth);
    }
    if measurement.oldest_job_age_ms > limits.max_oldest_job_age_ms {
        exceeded.push(SaturationDimension::OldestJobAge);
    }
    if measurement.witness_lag_ms > limits.max_witness_lag_ms {
        exceeded.push(SaturationDimension::WitnessLag);
    }
    if measurement.export_time_remaining_ms > limits.max_export_time_remaining_ms {
        exceeded.push(SaturationDimension::ExportTimeRemaining);
    }
    if measurement.backup_lag_ms > limits.max_backup_lag_ms {
        exceeded.push(SaturationDimension::BackupLag);
    }
    Ok(exceeded)
}

/// Tenant-fairness state while saturated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FairProgress {
    /// The other tenant continues to make fair progress.
    Preserved,
    /// The other tenant is starved.
    Starved,
    /// Fair progress cannot be established; this is not healthy.
    Unknown,
}

/// Bounded audit access capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditAccessCapability {
    /// Read redacted audit events.
    ReadEvents,
    /// Read audit checkpoints.
    ReadCheckpoint,
    /// Export redacted audit metadata inside retention.
    ExportAudit,
}

/// Scoped, bounded audit access permit. It contains aliases and digests only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditAccessPermit {
    /// Scope digest to which the permit is confined.
    pub scope_digest: [u8; 48],
    /// Scoped pseudonymous actor alias holding the permit.
    pub actor_alias: [u8; 16],
    /// Fixed permitted capability.
    pub capability: AuditAccessCapability,
    /// Time at which the permit becomes valid.
    pub not_before_ms: u64,
    /// Time at which the permit expires.
    pub expires_at_ms: u64,
    /// Maximum events readable in one page or export batch.
    pub max_events: u32,
}

impl AuditAccessPermit {
    /// Validates scope, time and page-size bounds.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest48(&self.scope_digest, "audit permit scope")?;
        nonzero_digest16(&self.actor_alias, "audit permit actor")?;
        if self.not_before_ms == 0 || self.expires_at_ms <= self.not_before_ms {
            return Err(HostedOperationsError::InvalidInput("audit permit time"));
        }
        if self.max_events == 0 || self.max_events > MAX_AUDIT_READ_EVENTS {
            return Err(HostedOperationsError::InvalidInput(
                "audit permit page bound",
            ));
        }
        Ok(())
    }

    /// Whether this permit authorizes a bounded access at a time.
    pub fn permits(
        &self,
        scope_digest: &[u8; 48],
        actor_alias: &[u8; 16],
        capability: AuditAccessCapability,
        time_ms: u64,
        requested_events: u32,
    ) -> bool {
        self.validate().is_ok()
            && self.scope_digest == *scope_digest
            && self.actor_alias == *actor_alias
            && self.capability == capability
            && time_ms >= self.not_before_ms
            && time_ms < self.expires_at_ms
            && requested_events > 0
            && requested_events <= self.max_events
    }
}

/// Finite audit retention policy for one scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRetentionPolicy {
    /// Maximum age of retained audit events in milliseconds.
    pub retention_ms: u64,
    /// Maximum events retained per scope.
    pub max_events_per_scope: u64,
}

impl AuditRetentionPolicy {
    /// Creates a finite retention policy within the qualification ceiling.
    pub fn new(
        retention_ms: u64,
        max_events_per_scope: u64,
    ) -> Result<Self, HostedOperationsError> {
        if retention_ms == 0 || max_events_per_scope == 0 {
            return Err(HostedOperationsError::InvalidInput("audit retention zero"));
        }
        if max_events_per_scope > MAX_AUDIT_EVENTS_PER_SCOPE {
            return Err(HostedOperationsError::CapacityExceeded(
                "audit retention policy",
            ));
        }
        Ok(Self {
            retention_ms,
            max_events_per_scope,
        })
    }

    /// Whether an event at `event_time_ms` remains inside retention at `now_ms`.
    pub fn retains(&self, event_time_ms: u64, now_ms: u64) -> Result<bool, HostedOperationsError> {
        if event_time_ms == 0 || now_ms < event_time_ms {
            return Err(HostedOperationsError::InvalidInput("audit retention time"));
        }
        let elapsed =
            now_ms
                .checked_sub(event_time_ms)
                .ok_or(HostedOperationsError::InvalidInput(
                    "audit retention elapsed",
                ))?;
        Ok(elapsed <= self.retention_ms)
    }
}

/// Dependency health input for readiness evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencyHealth {
    /// Dependency is healthy.
    Healthy,
    /// Dependency is unhealthy or failed its check.
    Unavailable,
    /// Dependency state is unknown; this is never treated as healthy.
    Unknown,
}

/// Readiness inputs for one probe. Inputs are dependency states, not payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadinessProbe {
    /// Service configuration integrity and version pin health.
    pub configuration: DependencyHealth,
    /// Service identity and certificate digest pin health.
    pub identity: DependencyHealth,
    /// Service clock/freshness health.
    pub clock: DependencyHealth,
    /// Durable schema compatibility health.
    pub schema: DependencyHealth,
    /// Primary service store health.
    pub core_store: DependencyHealth,
    /// Mandatory audit durability health.
    pub mandatory_audit: DependencyHealth,
    /// Recovery snapshot/journal coverage health.
    pub recovery_coverage: DependencyHealth,
    /// Required witness readiness for the operation being admitted.
    pub required_witnesses: DependencyHealth,
    /// Optional telemetry sink health.
    pub telemetry: DependencyHealth,
    /// Backup custody health.
    pub backup_custody: DependencyHealth,
    /// Whether a bounded capacity dimension is exhausted.
    pub capacity_exhausted: bool,
}

/// Readiness result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceReadiness {
    /// All mandatory prerequisites are healthy and no bounded capacity dimension is exhausted.
    Ready,
    /// Optional telemetry/backup health is degraded or capacity is exhausted.
    Degraded,
    /// A mandatory prerequisite is unavailable or unknown.
    NotReady,
}

/// Evaluates readiness conservatively: unknown mandatory state is never ready.
pub fn evaluate_readiness(probe: ReadinessProbe) -> ServiceReadiness {
    if probe.configuration != DependencyHealth::Healthy
        || probe.identity != DependencyHealth::Healthy
        || probe.clock != DependencyHealth::Healthy
        || probe.schema != DependencyHealth::Healthy
        || probe.core_store != DependencyHealth::Healthy
        || probe.mandatory_audit != DependencyHealth::Healthy
        || probe.recovery_coverage != DependencyHealth::Healthy
        || probe.required_witnesses != DependencyHealth::Healthy
    {
        return ServiceReadiness::NotReady;
    }
    if probe.capacity_exhausted
        || probe.telemetry != DependencyHealth::Healthy
        || probe.backup_custody != DependencyHealth::Healthy
    {
        return ServiceReadiness::Degraded;
    }
    ServiceReadiness::Ready
}

/// Whether a readiness result requires isolating the affected scope from new work.
pub const fn readiness_requires_scope_isolation(readiness: ServiceReadiness) -> bool {
    matches!(readiness, ServiceReadiness::NotReady)
}

/// Liveness result. Liveness reports process progress only and never implies readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceLiveness {
    /// The process is making bounded progress.
    Live,
    /// The process is not making progress.
    NotLive,
    /// Clock or heartbeat state is unknown.
    Unknown,
}

/// Process-progress input for liveness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessProbe {
    /// Whether the process completed bounded work or emitted a fresh heartbeat in its interval.
    pub process_progressing: bool,
    /// Whether the service clock state is known.
    pub clock_known: bool,
}

/// Evaluates process liveness without using it as a readiness or proof signal.
pub const fn evaluate_liveness(probe: LivenessProbe) -> ServiceLiveness {
    if !probe.clock_known {
        ServiceLiveness::Unknown
    } else if probe.process_progressing {
        ServiceLiveness::Live
    } else {
        ServiceLiveness::NotLive
    }
}

/// Fixed alarm kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlarmKind {
    /// Audit or evidence integrity violation.
    IntegrityViolation,
    /// Cross-scope data access or contamination.
    CrossScopeAccess,
    /// Fork or conflicting chain evidence.
    ForkEvidence,
    /// Purge deadline missed.
    PurgeDeadlineMissed,
    /// Purge safety-floor violation.
    PurgeSafetyFloorViolation,
    /// Required samples are missing.
    MissingSamples,
    /// Readiness probes failed.
    ReadinessFailed,
    /// Unexpected failure ratio stayed above threshold.
    UnexpectedFailureRate,
    /// Optional telemetry sink unavailable.
    TelemetryUnavailable,
    /// Capacity reached warning saturation.
    CapacitySaturation,
    /// Fair progress for the other tenant was not preserved.
    FairProgressStarved,
}

impl AlarmKind {
    /// Fixed lowercase alarm label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityViolation => "integrity-violation",
            Self::CrossScopeAccess => "cross-scope-access",
            Self::ForkEvidence => "fork-evidence",
            Self::PurgeDeadlineMissed => "purge-deadline-missed",
            Self::PurgeSafetyFloorViolation => "purge-safety-floor-violation",
            Self::MissingSamples => "missing-samples",
            Self::ReadinessFailed => "readiness-failed",
            Self::UnexpectedFailureRate => "unexpected-failure-rate",
            Self::TelemetryUnavailable => "telemetry-unavailable",
            Self::CapacitySaturation => "capacity-saturation",
            Self::FairProgressStarved => "fair-progress-starved",
        }
    }

    /// Whether clearing requires owner review after healthy windows.
    pub const fn requires_owner_review(self) -> bool {
        matches!(
            self,
            Self::IntegrityViolation
                | Self::CrossScopeAccess
                | Self::ForkEvidence
                | Self::PurgeDeadlineMissed
                | Self::PurgeSafetyFloorViolation
        )
    }
}

/// One immutable detection-window sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleWindow {
    /// Contiguous window sequence, starting at one.
    pub sequence: u64,
    /// Window start time in milliseconds.
    pub start_ms: u64,
    /// Window end time in milliseconds.
    pub end_ms: u64,
    /// Whether the scheduled telemetry sample was received.
    pub sample_received: bool,
    /// Number of eligible operations in the window. Zero means empty/unknown.
    pub samples_in_window: u32,
    /// Readiness outcome observed in this window.
    pub readiness: ServiceReadiness,
    /// Unexpected failure ratio in basis points; meaningful only for non-empty samples.
    pub unexpected_failure_bps: u32,
    /// Saturation ratio in millipercent.
    pub capacity_millipercent: u32,
    /// Oldest request age in milliseconds.
    pub oldest_request_age_ms: u64,
    /// Oldest retry age in milliseconds.
    pub oldest_retry_age_ms: u64,
    /// Queue depth.
    pub queue_depth: u32,
    /// Oldest queued job age in milliseconds.
    pub oldest_job_age_ms: u64,
    /// Witness lag in milliseconds.
    pub witness_lag_ms: u64,
    /// Export time remaining in milliseconds.
    pub export_time_remaining_ms: u64,
    /// Backup lag in milliseconds.
    pub backup_lag_ms: u64,
    /// Tenant-fair-progress state while saturated.
    pub fair_progress: FairProgress,
    /// Whether the optional telemetry sink was available for this sample.
    pub telemetry_sink_available: bool,
    /// Integrity violation evidence was observed.
    pub integrity_violation: bool,
    /// Cross-scope access evidence was observed.
    pub cross_scope_access: bool,
    /// Fork evidence was observed.
    pub fork_evidence: bool,
    /// A purge deadline was missed.
    pub purge_deadline_missed: bool,
    /// A purge safety-floor violation was observed.
    pub purge_safety_floor_violation: bool,
}

impl SampleWindow {
    /// Validates window shape and fixed bounds.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        if self.sequence == 0 || self.start_ms == 0 || self.end_ms <= self.start_ms {
            return Err(HostedOperationsError::InvalidInput("sample window time"));
        }
        if self.unexpected_failure_bps > 10_000 {
            return Err(HostedOperationsError::InvalidInput(
                "unexpected failure bps",
            ));
        }
        if self.capacity_millipercent > MAX_MILLIPERCENT {
            return Err(HostedOperationsError::InvalidInput("capacity millipercent"));
        }
        if !self.sample_received {
            let neutral_shape = self.samples_in_window == 0
                && self.readiness == ServiceReadiness::NotReady
                && self.unexpected_failure_bps == 0
                && self.capacity_millipercent == 0
                && self.oldest_request_age_ms == 0
                && self.oldest_retry_age_ms == 0
                && self.queue_depth == 0
                && self.oldest_job_age_ms == 0
                && self.witness_lag_ms == 0
                && self.export_time_remaining_ms == 0
                && self.backup_lag_ms == 0
                && self.fair_progress == FairProgress::Unknown
                && !self.telemetry_sink_available
                && !self.integrity_violation
                && !self.cross_scope_access
                && !self.fork_evidence
                && !self.purge_deadline_missed
                && !self.purge_safety_floor_violation;
            if !neutral_shape {
                return Err(HostedOperationsError::InvalidInput("missing sample shape"));
            }
        }
        Ok(())
    }

    /// Whether the sample is absent or empty and therefore unknown rather than healthy.
    pub const fn is_unknown_or_empty(&self) -> bool {
        !self.sample_received || self.samples_in_window == 0
    }

    fn immediate_alarms(&self) -> Vec<(AlarmKind, AlertSeverity)> {
        let mut alarms = Vec::new();
        if self.integrity_violation {
            alarms.push((AlarmKind::IntegrityViolation, AlertSeverity::Sev1));
        }
        if self.cross_scope_access {
            alarms.push((AlarmKind::CrossScopeAccess, AlertSeverity::Sev1));
        }
        if self.fork_evidence {
            alarms.push((AlarmKind::ForkEvidence, AlertSeverity::Sev1));
        }
        if self.purge_deadline_missed {
            alarms.push((AlarmKind::PurgeDeadlineMissed, AlertSeverity::Sev1));
        }
        if self.purge_safety_floor_violation {
            alarms.push((AlarmKind::PurgeSafetyFloorViolation, AlertSeverity::Sev1));
        }
        alarms
    }

    fn is_detection_healthy(&self, config: &DetectorConfig) -> bool {
        self.sample_received
            && self.samples_in_window > 0
            && self.readiness == ServiceReadiness::Ready
            && self.unexpected_failure_bps <= config.unexpected_failure_bps_threshold
            && self.capacity_millipercent < config.capacity_warning_millipercent
            && self.telemetry_sink_available
            && self.fair_progress == FairProgress::Preserved
            && !self.integrity_violation
            && !self.cross_scope_access
            && !self.fork_evidence
            && !self.purge_deadline_missed
            && !self.purge_safety_floor_violation
    }
}

/// Detection timing configuration. [`Default`] is the M7 qualification contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorConfig {
    /// Expected sample interval in milliseconds.
    pub sample_interval_ms: u64,
    /// Consecutive missing samples required to alert.
    pub missing_sample_threshold: u32,
    /// Consecutive failed readiness probes required to alert.
    pub readiness_failure_threshold: u32,
    /// Unexpected failure threshold in basis points.
    pub unexpected_failure_bps_threshold: u32,
    /// Consecutive duration above the unexpected failure threshold required to alert.
    pub unexpected_failure_window_ms: u64,
    /// Trailing healthy windows required before clearing.
    pub healthy_windows_required: u32,
    /// Capacity warning threshold in millipercent.
    pub capacity_warning_millipercent: u32,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            sample_interval_ms: QUALIFICATION_SAMPLE_INTERVAL_MS,
            missing_sample_threshold: MISSING_SAMPLE_ALERT_THRESHOLD,
            readiness_failure_threshold: READINESS_FAILURE_ALERT_THRESHOLD,
            unexpected_failure_bps_threshold: UNEXPECTED_FAILURE_BPS_THRESHOLD,
            unexpected_failure_window_ms: UNEXPECTED_FAILURE_WINDOW_MS,
            healthy_windows_required: HEALTHY_WINDOWS_TO_CLEAR,
            capacity_warning_millipercent: CAPACITY_WARNING_MILLIPERCENT,
        }
    }
}

impl DetectorConfig {
    fn validate(self) -> Result<(), HostedOperationsError> {
        if self.sample_interval_ms == 0
            || self.missing_sample_threshold == 0
            || self.readiness_failure_threshold == 0
            || self.unexpected_failure_window_ms == 0
            || self.healthy_windows_required == 0
            || self.unexpected_failure_bps_threshold > 10_000
            || self.capacity_warning_millipercent > MAX_MILLIPERCENT
        {
            Err(HostedOperationsError::InvalidInput("detector config"))
        } else {
            Ok(())
        }
    }
}

/// Alarm lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmLifecycle {
    /// Alarm is actively alerting.
    Alerting,
    /// Healthy windows have elapsed but owner review is still required.
    OwnerReviewRequired,
}

/// Active alarm state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveAlarm {
    /// Fixed alarm kind.
    pub kind: AlarmKind,
    /// Fixed severity.
    pub severity: AlertSeverity,
    /// First detection time.
    pub since_ms: u64,
    /// Alarm lifecycle.
    pub lifecycle: AlarmLifecycle,
}

/// Alarm transition emitted by the detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmTransition {
    /// Alarm started.
    Alerted(ActiveAlarm),
    /// Alarm completed healthy windows but requires owner review.
    OwnerReviewRequired(ActiveAlarm),
    /// Alarm cleared.
    Cleared {
        /// Fixed alarm kind.
        kind: AlarmKind,
        /// Clear time.
        time_ms: u64,
        /// Whether owner review participated in the clear.
        owner_reviewed: bool,
    },
}

/// Result of observing one sample window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorUpdate {
    /// Sequence of the observed window.
    pub window_sequence: u64,
    /// Snapshot of active alarms after reduction.
    pub active_alarms: Vec<ActiveAlarm>,
    /// Alarm transitions caused by this window.
    pub transitions: Vec<AlarmTransition>,
}

/// Deterministic alert/clear reducer for the design-section-6 timing contract.
#[derive(Debug, Clone)]
pub struct AlarmDetector {
    config: DetectorConfig,
    windows: VecDeque<SampleWindow>,
    active: BTreeMap<AlarmKind, ActiveAlarm>,
}

impl AlarmDetector {
    /// Creates an empty detector.
    pub fn new(config: DetectorConfig) -> Result<Self, HostedOperationsError> {
        config.validate()?;
        Ok(Self {
            config,
            windows: VecDeque::new(),
            active: BTreeMap::new(),
        })
    }

    /// Detector configuration.
    pub const fn config(&self) -> &DetectorConfig {
        &self.config
    }

    /// Current active alarms in deterministic kind order.
    pub fn active_alarms(&self) -> Vec<ActiveAlarm> {
        self.active.values().copied().collect()
    }

    fn consecutive_missing_samples(&self) -> u32 {
        let mut count = 0u32;
        for window in self.windows.iter().rev() {
            if window.sample_received {
                break;
            }
            count = count.saturating_add(1);
        }
        count
    }

    fn consecutive_failed_readiness(&self) -> u32 {
        let mut count = 0u32;
        for window in self.windows.iter().rev() {
            if window.sample_received && window.readiness == ServiceReadiness::NotReady {
                count = count.saturating_add(1);
            } else {
                break;
            }
        }
        count
    }

    fn consecutive_unexpected_failure_ms(&self) -> Result<u64, HostedOperationsError> {
        let mut total = 0u64;
        for window in self.windows.iter().rev() {
            let qualifying = window.sample_received
                && window.samples_in_window > 0
                && window.unexpected_failure_bps > self.config.unexpected_failure_bps_threshold;
            if !qualifying {
                break;
            }
            let duration = window.end_ms.checked_sub(window.start_ms).ok_or(
                HostedOperationsError::InvalidInput("sample window duration"),
            )?;
            total = total
                .checked_add(duration)
                .ok_or(HostedOperationsError::CapacityExceeded("failure duration"))?;
        }
        Ok(total)
    }

    fn trailing_healthy_windows(&self) -> u32 {
        let mut count = 0u32;
        for window in self.windows.iter().rev() {
            if window.is_detection_healthy(&self.config) {
                count = count.saturating_add(1);
            } else {
                break;
            }
        }
        count
    }

    /// Observes one contiguous sample window and reduces alarm state.
    pub fn observe(
        &mut self,
        window: SampleWindow,
    ) -> Result<DetectorUpdate, HostedOperationsError> {
        window.validate()?;
        let duration = window.end_ms.checked_sub(window.start_ms).ok_or(
            HostedOperationsError::InvalidInput("sample window duration"),
        )?;
        if duration != self.config.sample_interval_ms {
            return Err(HostedOperationsError::InvalidInput("sample interval"));
        }
        if let Some(back) = self.windows.back() {
            let expected_sequence = back
                .sequence
                .checked_add(1)
                .ok_or(HostedOperationsError::CapacityExceeded("sample sequence"))?;
            if window.sequence != expected_sequence || window.start_ms != back.end_ms {
                return Err(HostedOperationsError::InvalidInput(
                    "non-contiguous sample window",
                ));
            }
        } else if window.sequence != 1 {
            return Err(HostedOperationsError::InvalidInput("first sample sequence"));
        }

        self.windows.push_back(window);
        while self.windows.len() > DETECTOR_WINDOW_RETENTION {
            self.windows.pop_front();
        }

        let mut conditions: BTreeMap<AlarmKind, AlertSeverity> = BTreeMap::new();
        for (kind, severity) in window.immediate_alarms() {
            conditions.insert(kind, severity);
        }
        if self.consecutive_missing_samples() >= self.config.missing_sample_threshold {
            conditions.insert(AlarmKind::MissingSamples, AlertSeverity::Sev2);
        }
        if self.consecutive_failed_readiness() >= self.config.readiness_failure_threshold {
            conditions.insert(AlarmKind::ReadinessFailed, AlertSeverity::Sev2);
        }
        if self.consecutive_unexpected_failure_ms()? >= self.config.unexpected_failure_window_ms
            && window.sample_received
            && window.samples_in_window > 0
            && window.unexpected_failure_bps > self.config.unexpected_failure_bps_threshold
        {
            conditions.insert(AlarmKind::UnexpectedFailureRate, AlertSeverity::Sev2);
        }
        if window.sample_received && !window.telemetry_sink_available {
            conditions.insert(AlarmKind::TelemetryUnavailable, AlertSeverity::Sev3);
        }
        if window.sample_received
            && window.capacity_millipercent >= self.config.capacity_warning_millipercent
        {
            conditions.insert(AlarmKind::CapacitySaturation, AlertSeverity::Sev3);
        }
        if window.sample_received
            && window.samples_in_window > 0
            && window.fair_progress != FairProgress::Preserved
        {
            conditions.insert(AlarmKind::FairProgressStarved, AlertSeverity::Sev2);
        }

        let mut transitions = Vec::new();
        for (kind, severity) in &conditions {
            if !self.active.contains_key(kind) {
                let alarm = ActiveAlarm {
                    kind: *kind,
                    severity: *severity,
                    since_ms: window.end_ms,
                    lifecycle: AlarmLifecycle::Alerting,
                };
                self.active.insert(*kind, alarm);
                transitions.push(AlarmTransition::Alerted(alarm));
            }
        }

        let healthy_count = self.trailing_healthy_windows();
        let active_keys: Vec<AlarmKind> = self.active.keys().copied().collect();
        for kind in active_keys {
            if conditions.contains_key(&kind)
                || healthy_count < self.config.healthy_windows_required
            {
                continue;
            }
            let requires_review = kind.requires_owner_review();
            let lifecycle = self
                .active
                .get(&kind)
                .map(|alarm| alarm.lifecycle)
                .unwrap_or(AlarmLifecycle::Alerting);
            if requires_review && lifecycle == AlarmLifecycle::Alerting {
                if let Some(alarm) = self.active.get_mut(&kind) {
                    alarm.lifecycle = AlarmLifecycle::OwnerReviewRequired;
                    transitions.push(AlarmTransition::OwnerReviewRequired(*alarm));
                }
            } else if !requires_review
                && lifecycle == AlarmLifecycle::Alerting
                && self.active.remove(&kind).is_some()
            {
                transitions.push(AlarmTransition::Cleared {
                    kind,
                    time_ms: window.end_ms,
                    owner_reviewed: false,
                });
            }
        }

        Ok(DetectorUpdate {
            window_sequence: window.sequence,
            active_alarms: self.active_alarms(),
            transitions,
        })
    }

    /// Records owner review for an integrity-class alarm that is ready for review.
    pub fn record_owner_review(
        &mut self,
        kind: AlarmKind,
        review_time_ms: u64,
    ) -> Result<AlarmTransition, HostedOperationsError> {
        if review_time_ms == 0 {
            return Err(HostedOperationsError::InvalidInput("owner review time"));
        }
        let Some(alarm) = self.active.get(&kind).copied() else {
            return Err(HostedOperationsError::InvalidInput(
                "owner review alarm absent",
            ));
        };
        if alarm.lifecycle != AlarmLifecycle::OwnerReviewRequired {
            return Err(HostedOperationsError::InvalidInput(
                "owner review not ready",
            ));
        }
        if review_time_ms < alarm.since_ms {
            return Err(HostedOperationsError::InvalidInput(
                "owner review time regression",
            ));
        }
        self.active.remove(&kind);
        Ok(AlarmTransition::Cleared {
            kind,
            time_ms: review_time_ms,
            owner_reviewed: true,
        })
    }
}

/// Separate phase and end-to-end latency measurement for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationLatencyMeasurement {
    /// Fixed operation label.
    pub operation: ServiceOperation,
    /// Fixed deployment lane.
    pub deployment: Deployment,
    /// Fixed hosted outcome.
    pub result: OperationOutcome,
    /// Whether this measurement is a planned negative/fault-injection case outside
    /// the availability denominator.
    pub expected_negative: bool,
    /// Per-phase durations. Keys are fixed enum labels.
    pub phase_durations_ms: BTreeMap<OperationPhase, u64>,
    /// Independently measured end-to-end duration.
    pub end_to_end_ms: u64,
    /// Operation deadline in milliseconds.
    pub deadline_ms: u64,
    /// Opaque correlation identifier.
    pub correlation_id: [u8; 16],
}

impl OperationLatencyMeasurement {
    /// Validates measurement shape and the end-to-end/phase relationship.
    pub fn validate(&self) -> Result<(), HostedOperationsError> {
        nonzero_digest16(&self.correlation_id, "latency correlation id")?;
        if self.end_to_end_ms == 0 || self.deadline_ms == 0 {
            return Err(HostedOperationsError::InvalidInput("latency timing"));
        }
        if self.phase_durations_ms.is_empty() {
            return Err(HostedOperationsError::InvalidInput("latency phases"));
        }
        let mut phase_sum = 0u64;
        for duration in self.phase_durations_ms.values() {
            if *duration == 0 {
                return Err(HostedOperationsError::InvalidInput("zero phase duration"));
            }
            phase_sum =
                phase_sum
                    .checked_add(*duration)
                    .ok_or(HostedOperationsError::CapacityExceeded(
                        "phase duration sum",
                    ))?;
        }
        if self.end_to_end_ms < phase_sum {
            return Err(HostedOperationsError::InvalidInput(
                "end-to-end shorter than phase sum",
            ));
        }
        Ok(())
    }

    /// Whether the operation completed within its deadline.
    pub const fn within_deadline(&self) -> bool {
        self.end_to_end_ms <= self.deadline_ms
    }

    /// Whether the measurement counts as a successful eligible operation.
    pub const fn is_success(&self) -> bool {
        matches!(
            self.result,
            OperationOutcome::HostAccepted | OperationOutcome::HostInertRetry
        ) && self.within_deadline()
    }

    /// Whether the measurement is an unexpected failure for the availability denominator.
    pub const fn is_unexpected_failure(&self) -> bool {
        !self.expected_negative && !self.is_success()
    }
}

fn percentile_nearest_rank(sorted: &[u64], percentile: u64) -> Option<u64> {
    if sorted.is_empty() || percentile == 0 || percentile > 100 {
        return None;
    }
    let len = u64::try_from(sorted.len()).ok()?;
    let scaled = len.checked_mul(percentile)?;
    let rank = scaled.checked_add(99)?.checked_div(100)?;
    let index = usize::try_from(rank.checked_sub(1)?).ok()?;
    sorted.get(index).copied()
}

/// Availability and latency summary for a measurement window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailabilitySummary {
    /// Total operations eligible for the availability denominator.
    pub eligible_operations: u64,
    /// Operations that completed successfully within deadline.
    pub completed_within_deadline: u64,
    /// Unexpected failures included in the failure-rate calculation.
    pub unexpected_failures: u64,
    /// End-to-end p50 in milliseconds.
    pub end_to_end_p50_ms: u64,
    /// End-to-end p95 in milliseconds.
    pub end_to_end_p95_ms: u64,
    /// End-to-end p99 in milliseconds.
    pub end_to_end_p99_ms: u64,
    /// Per-phase p50/p95/p99 values keyed by fixed phase.
    pub phase_percentiles_ms: BTreeMap<OperationPhase, [u64; 3]>,
}

impl AvailabilitySummary {
    /// Whether at least 99% of eligible operations completed successfully within deadline.
    pub fn meets_99_percent_target(&self) -> bool {
        if self.eligible_operations == 0 {
            return false;
        }
        let Some(completed_scaled) = u128::from(self.completed_within_deadline).checked_mul(100)
        else {
            return false;
        };
        let Some(required_scaled) = u128::from(self.eligible_operations).checked_mul(99) else {
            return false;
        };
        completed_scaled >= required_scaled
    }
}

/// Summarizes latency and availability, preserving separate phase and end-to-end measurements.
pub fn summarize_availability(
    measurements: &[OperationLatencyMeasurement],
) -> Result<AvailabilitySummary, HostedOperationsError> {
    if measurements.is_empty() {
        return Err(HostedOperationsError::InvalidInput(
            "empty availability window",
        ));
    }
    let mut end_to_end = Vec::new();
    let mut phase_samples: BTreeMap<OperationPhase, Vec<u64>> = BTreeMap::new();
    let mut eligible_operations = 0u64;
    let mut completed_within_deadline = 0u64;
    let mut unexpected_failures = 0u64;

    for measurement in measurements {
        measurement.validate()?;
        if measurement.expected_negative {
            continue;
        }
        eligible_operations =
            eligible_operations
                .checked_add(1)
                .ok_or(HostedOperationsError::CapacityExceeded(
                    "eligible operations",
                ))?;
        if measurement.is_success() {
            completed_within_deadline = completed_within_deadline.checked_add(1).ok_or(
                HostedOperationsError::CapacityExceeded("completed operations"),
            )?;
        }
        if measurement.is_unexpected_failure() {
            unexpected_failures = unexpected_failures.checked_add(1).ok_or(
                HostedOperationsError::CapacityExceeded("unexpected failures"),
            )?;
        }
        end_to_end.push(measurement.end_to_end_ms);
        for (phase, duration) in &measurement.phase_durations_ms {
            phase_samples.entry(*phase).or_default().push(*duration);
        }
    }

    if end_to_end.is_empty() {
        return Err(HostedOperationsError::InvalidInput(
            "all measurements excluded",
        ));
    }
    end_to_end.sort_unstable();
    let end_to_end_p50_ms = percentile_nearest_rank(&end_to_end, 50)
        .ok_or(HostedOperationsError::InvalidInput("end-to-end p50"))?;
    let end_to_end_p95_ms = percentile_nearest_rank(&end_to_end, 95)
        .ok_or(HostedOperationsError::InvalidInput("end-to-end p95"))?;
    let end_to_end_p99_ms = percentile_nearest_rank(&end_to_end, 99)
        .ok_or(HostedOperationsError::InvalidInput("end-to-end p99"))?;

    let mut phase_percentiles_ms = BTreeMap::new();
    for (phase, samples) in &mut phase_samples {
        samples.sort_unstable();
        let p50 = percentile_nearest_rank(samples, 50)
            .ok_or(HostedOperationsError::InvalidInput("phase p50"))?;
        let p95 = percentile_nearest_rank(samples, 95)
            .ok_or(HostedOperationsError::InvalidInput("phase p95"))?;
        let p99 = percentile_nearest_rank(samples, 99)
            .ok_or(HostedOperationsError::InvalidInput("phase p99"))?;
        phase_percentiles_ms.insert(*phase, [p50, p95, p99]);
    }

    Ok(AvailabilitySummary {
        eligible_operations,
        completed_within_deadline,
        unexpected_failures,
        end_to_end_p50_ms,
        end_to_end_p95_ms,
        end_to_end_p99_ms,
        phase_percentiles_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d48(seed: u8) -> [u8; 48] {
        [seed; 48]
    }

    fn d16(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn fact(action: AuditAction, revision: u64, time_ms: u64) -> AuditEventFact {
        AuditEventFact {
            scope_digest: d48(1),
            actor_alias: d16(2),
            request_digest: d48(3),
            action,
            subject_digest: d48(4),
            revision,
            outcome: AuditOutcome::Accepted,
            time_ms,
        }
    }

    fn mutation(revision: u64) -> ScopedMutationFact {
        ScopedMutationFact {
            subject_digest: d48(4),
            revision,
            effect_digest: d48(5),
        }
    }

    struct TestCommitter {
        failure: Option<HostedOperationsError>,
        committed: bool,
    }

    impl AuditAtomicCommitter for TestCommitter {
        fn commit_mutation_with_audit(
            &mut self,
            _mutation: &ScopedMutationFact,
            _audit_event: &AuditEvent,
        ) -> Result<AuditCommitReceipt, HostedOperationsError> {
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }
            self.committed = true;
            Ok(AuditCommitReceipt { commit_sequence: 1 })
        }
    }

    fn healthy_window(sequence: u64, start_ms: u64) -> SampleWindow {
        SampleWindow {
            sequence,
            start_ms,
            end_ms: start_ms + QUALIFICATION_SAMPLE_INTERVAL_MS,
            sample_received: true,
            samples_in_window: 10,
            readiness: ServiceReadiness::Ready,
            unexpected_failure_bps: 0,
            capacity_millipercent: 0,
            oldest_request_age_ms: 0,
            oldest_retry_age_ms: 0,
            queue_depth: 0,
            oldest_job_age_ms: 0,
            witness_lag_ms: 0,
            export_time_remaining_ms: 0,
            backup_lag_ms: 0,
            fair_progress: FairProgress::Preserved,
            telemetry_sink_available: true,
            integrity_violation: false,
            cross_scope_access: false,
            fork_evidence: false,
            purge_deadline_missed: false,
            purge_safety_floor_violation: false,
        }
    }

    #[test]
    fn m7sig_audit_chain_hash_links_and_checkpoint_verify() {
        let mut chain = AuditChain::new(d48(1)).unwrap();
        let first = chain
            .prepare_event(fact(AuditAction::Enroll, 1, 1_000))
            .unwrap();
        assert_eq!(first.prior_event_digest(), &[0u8; 48]);
        chain.accept_committed(first.clone()).unwrap();
        let second = chain
            .prepare_event(fact(AuditAction::WitnessRepair, 2, 2_000))
            .unwrap();
        assert_eq!(second.prior_event_digest(), first.digest());
        chain.accept_committed(second.clone()).unwrap();

        let decoded = AuditEvent::decode(second.payload()).unwrap();
        assert_eq!(decoded, second);
        let replayed = AuditChain::replay(&[first, second]).unwrap();
        assert_eq!(replayed.event_count(), 2);
        assert_eq!(replayed.head_digest(), chain.head_digest());

        let checkpoint = chain.checkpoint(3_000).unwrap();
        assert_eq!(checkpoint.event_count(), 2);
        assert_eq!(checkpoint.head_digest(), chain.head_digest());
        let decoded_checkpoint = AuditCheckpoint::decode(checkpoint.payload()).unwrap();
        assert_eq!(decoded_checkpoint, checkpoint);
        verify_audit_checkpoint(&chain, &decoded_checkpoint).unwrap();
    }

    #[test]
    fn m7sig_audit_durability_loss_blocks_mutation() {
        let mut chain = AuditChain::new(d48(1)).unwrap();
        let mut committer = TestCommitter {
            failure: Some(HostedOperationsError::AuditUnavailable),
            committed: false,
        };
        let error = commit_scoped_mutation(
            &mut chain,
            &mut committer,
            fact(AuditAction::Enroll, 1, 1_000),
            mutation(1),
        )
        .unwrap_err();
        assert_eq!(error, HostedOperationsError::AuditUnavailable);
        assert!(!committer.committed);
        assert_eq!(chain.event_count(), 0);
        assert_eq!(chain.head_digest(), &[0u8; 48]);
    }

    #[test]
    fn m7sig_atomic_commit_advances_chain_once() {
        let mut chain = AuditChain::new(d48(1)).unwrap();
        let mut committer = TestCommitter {
            failure: None,
            committed: false,
        };
        let committed = commit_scoped_mutation(
            &mut chain,
            &mut committer,
            fact(AuditAction::EvidenceWrite, 7, 1_000),
            mutation(7),
        )
        .unwrap();
        assert!(committer.committed);
        assert_eq!(committed.receipt.commit_sequence, 1);
        assert_eq!(chain.event_count(), 1);
        assert_eq!(chain.head_digest(), committed.audit_event.digest());
    }

    #[test]
    fn m7sig_metric_cardinality_is_bounded_and_unique() {
        assert_eq!(ServiceOperation::all().len(), SERVICE_OPERATION_COUNT);
        assert_eq!(MetricPhase::all().len(), METRIC_PHASE_COUNT);
        assert_eq!(OperationOutcome::all().len(), OPERATION_OUTCOME_COUNT);
        assert_eq!(Deployment::all().len(), DEPLOYMENT_COUNT);
        assert_eq!(AlertSeverity::all().len(), SEVERITY_COUNT);
        assert_eq!(
            METRIC_CARDINALITY_BOUND,
            SERVICE_OPERATION_COUNT
                * METRIC_PHASE_COUNT
                * OPERATION_OUTCOME_COUNT
                * DEPLOYMENT_COUNT
                * SEVERITY_COUNT
        );

        let observation = MetricObservation {
            operation: ServiceOperation::Archive,
            phase: MetricPhase::Storage,
            result: OperationOutcome::HostAccepted,
            deployment: Deployment::Active,
            severity: AlertSeverity::None,
            value: MetricValue::DurationMs(12),
            time_ms: 1_000,
        };
        validate_metric_batch(std::slice::from_ref(&observation)).unwrap();
        let duplicate = validate_metric_batch(&[observation.clone(), observation]).unwrap_err();
        assert!(matches!(duplicate, HostedOperationsError::InvalidInput(_)));
    }

    #[test]
    fn m7sig_latency_separates_phases_and_end_to_end() {
        let mut phases = BTreeMap::new();
        phases.insert(MetricPhase::Local, 10);
        phases.insert(MetricPhase::Transport, 20);
        phases.insert(MetricPhase::Storage, 70);
        let measurement = OperationLatencyMeasurement {
            operation: ServiceOperation::Export,
            deployment: Deployment::Active,
            result: OperationOutcome::HostAccepted,
            expected_negative: false,
            phase_durations_ms: phases,
            end_to_end_ms: 130,
            deadline_ms: 200,
            correlation_id: d16(9),
        };
        let summary = summarize_availability(&[measurement]).unwrap();
        assert_eq!(summary.end_to_end_p50_ms, 130);
        assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Local][0], 10);
        assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Transport][0], 20);
        assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Storage][0], 70);
        assert!(summary.meets_99_percent_target());
        assert_eq!(summary.unexpected_failures, 0);
    }

    #[test]
    fn m7sig_availability_excludes_expected_negative_faults() {
        let mut phases = BTreeMap::new();
        phases.insert(MetricPhase::Storage, 10);
        let base = OperationLatencyMeasurement {
            operation: ServiceOperation::Read,
            deployment: Deployment::Active,
            result: OperationOutcome::HostAccepted,
            expected_negative: false,
            phase_durations_ms: phases.clone(),
            end_to_end_ms: 20,
            deadline_ms: 100,
            correlation_id: d16(1),
        };
        let mut retry = base.clone();
        retry.result = OperationOutcome::HostInertRetry;
        retry.correlation_id = d16(3);
        let mut fault = base.clone();
        fault.result = OperationOutcome::HostUnavailable;
        fault.expected_negative = true;
        fault.correlation_id = d16(2);
        let summary = summarize_availability(&[base, retry, fault]).unwrap();
        assert_eq!(summary.eligible_operations, 2);
        assert_eq!(summary.completed_within_deadline, 2);
        assert_eq!(summary.unexpected_failures, 0);
    }

    #[test]
    fn m7sig_alert_and_clear_timing_missing_samples() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut missing = healthy_window(1, 1_000);
        missing.sample_received = false;
        missing.samples_in_window = 0;
        missing.readiness = ServiceReadiness::NotReady;
        missing.fair_progress = FairProgress::Unknown;
        missing.telemetry_sink_available = false;
        assert!(detector.observe(missing).unwrap().transitions.is_empty());

        let mut second = missing;
        second.sequence = 2;
        second.start_ms = 16_000;
        second.end_ms = 31_000;
        let update = detector.observe(second).unwrap();
        assert!(update.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::MissingSamples
        )));

        let third = healthy_window(3, 31_000);
        assert!(detector.observe(third).unwrap().transitions.is_empty());
        let fourth = healthy_window(4, 46_000);
        let clear = detector.observe(fourth).unwrap();
        assert!(clear.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::Cleared {
                kind: AlarmKind::MissingSamples,
                owner_reviewed: false,
                ..
            }
        )));
    }

    #[test]
    fn m7sig_missing_sample_shape_cannot_carry_stale_health() {
        let mut missing = healthy_window(1, 1_000);
        missing.sample_received = false;
        missing.samples_in_window = 0;
        missing.readiness = ServiceReadiness::NotReady;
        missing.fair_progress = FairProgress::Unknown;
        missing.telemetry_sink_available = false;
        missing.validate().unwrap();

        missing.integrity_violation = true;
        assert_eq!(
            missing.validate().unwrap_err(),
            HostedOperationsError::InvalidInput("missing sample shape")
        );
    }

    #[test]
    fn m7sig_sample_interval_is_exactly_fifteen_seconds() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut window = healthy_window(1, 1_000);
        window.end_ms = window.start_ms + QUALIFICATION_SAMPLE_INTERVAL_MS - 1;
        assert_eq!(
            detector.observe(window).unwrap_err(),
            HostedOperationsError::InvalidInput("sample interval")
        );
    }

    #[test]
    fn m7sig_empty_windows_are_unknown_not_healthy() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut window = healthy_window(1, 1_000);
        window.samples_in_window = 0;
        assert!(window.is_unknown_or_empty());
        assert!(detector.observe(window).unwrap().transitions.is_empty());
        let mut second = healthy_window(2, 16_000);
        second.samples_in_window = 0;
        detector.observe(second).unwrap();
        assert_eq!(detector.trailing_healthy_windows(), 0);
    }

    #[test]
    fn m7sig_immediate_integrity_requires_owner_review_to_clear() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut violation = healthy_window(1, 1_000);
        violation.integrity_violation = true;
        let update = detector.observe(violation).unwrap();
        assert!(update.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::IntegrityViolation && alarm.severity == AlertSeverity::Sev1
        )));

        detector.observe(healthy_window(2, 16_000)).unwrap();
        let update = detector.observe(healthy_window(3, 31_000)).unwrap();
        assert!(update.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::OwnerReviewRequired(alarm) if alarm.kind == AlarmKind::IntegrityViolation
        )));
        assert!(!detector.active_alarms().is_empty());
        let cleared = detector
            .record_owner_review(AlarmKind::IntegrityViolation, 40_000)
            .unwrap();
        assert!(matches!(
            cleared,
            AlarmTransition::Cleared {
                kind: AlarmKind::IntegrityViolation,
                owner_reviewed: true,
                ..
            }
        ));
        assert!(detector.active_alarms().is_empty());
    }

    #[test]
    fn m7sig_unexpected_failure_rate_uses_two_minute_window() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        for sequence in 1..=8u64 {
            let start = 1_000 + (sequence - 1) * QUALIFICATION_SAMPLE_INTERVAL_MS;
            let mut window = healthy_window(sequence, start);
            window.unexpected_failure_bps = 101;
            let update = detector.observe(window).unwrap();
            if sequence < 8 {
                assert!(update.transitions.is_empty());
            } else {
                assert!(update.transitions.iter().any(|transition| matches!(
                    transition,
                    AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::UnexpectedFailureRate
                )));
            }
        }
    }

    #[test]
    fn m7sig_readiness_probe_conservative_failures() {
        let ready = evaluate_readiness(ReadinessProbe {
            configuration: DependencyHealth::Healthy,
            identity: DependencyHealth::Healthy,
            clock: DependencyHealth::Healthy,
            schema: DependencyHealth::Healthy,
            core_store: DependencyHealth::Healthy,
            mandatory_audit: DependencyHealth::Healthy,
            recovery_coverage: DependencyHealth::Healthy,
            required_witnesses: DependencyHealth::Healthy,
            telemetry: DependencyHealth::Healthy,
            backup_custody: DependencyHealth::Healthy,
            capacity_exhausted: false,
        });
        assert_eq!(ready, ServiceReadiness::Ready);

        let unknown_audit = evaluate_readiness(ReadinessProbe {
            configuration: DependencyHealth::Healthy,
            identity: DependencyHealth::Healthy,
            clock: DependencyHealth::Healthy,
            schema: DependencyHealth::Healthy,
            core_store: DependencyHealth::Healthy,
            mandatory_audit: DependencyHealth::Unknown,
            recovery_coverage: DependencyHealth::Healthy,
            required_witnesses: DependencyHealth::Healthy,
            telemetry: DependencyHealth::Healthy,
            backup_custody: DependencyHealth::Healthy,
            capacity_exhausted: false,
        });
        assert_eq!(unknown_audit, ServiceReadiness::NotReady);

        let telemetry_down = evaluate_readiness(ReadinessProbe {
            configuration: DependencyHealth::Healthy,
            identity: DependencyHealth::Healthy,
            clock: DependencyHealth::Healthy,
            schema: DependencyHealth::Healthy,
            core_store: DependencyHealth::Healthy,
            mandatory_audit: DependencyHealth::Healthy,
            recovery_coverage: DependencyHealth::Healthy,
            required_witnesses: DependencyHealth::Healthy,
            telemetry: DependencyHealth::Unavailable,
            backup_custody: DependencyHealth::Healthy,
            capacity_exhausted: false,
        });
        assert_eq!(telemetry_down, ServiceReadiness::Degraded);
        assert!(readiness_requires_scope_isolation(unknown_audit));
        assert!(!readiness_requires_scope_isolation(telemetry_down));
    }

    #[test]
    fn m7sig_saturation_warns_at_eighty_percent() {
        let limits = SaturationLimits {
            max_request_age_ms: 30_000,
            max_retry_age_ms: 30_000,
            max_queue_depth: 1_024,
            max_oldest_job_age_ms: 900_000,
            max_witness_lag_ms: 300_000,
            max_export_time_remaining_ms: 3_600_000,
            max_backup_lag_ms: 900_000,
        };
        let measurement = SaturationMeasurement {
            request_age_ms: 1_000,
            retry_age_ms: 1_000,
            queue_depth: 10,
            oldest_job_age_ms: 2_000,
            witness_lag_ms: 3_000,
            export_time_remaining_ms: 4_000,
            backup_lag_ms: 5_000,
        };
        assert_eq!(
            evaluate_saturation(&measurement, &limits).unwrap(),
            Vec::new()
        );
        let mut excess = measurement;
        excess.queue_depth = 1_025;
        excess.witness_lag_ms = 300_001;
        assert_eq!(
            evaluate_saturation(&excess, &limits).unwrap(),
            vec![
                SaturationDimension::QueueDepth,
                SaturationDimension::WitnessLag
            ]
        );

        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut window = healthy_window(1, 1_000);
        window.capacity_millipercent = CAPACITY_WARNING_MILLIPERCENT;
        let update = detector.observe(window).unwrap();
        assert!(update.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::CapacitySaturation && alarm.severity == AlertSeverity::Sev3
        )));
    }

    #[test]
    fn m7sig_fair_progress_starvation_pages_sev2() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut window = healthy_window(1, 1_000);
        window.fair_progress = FairProgress::Starved;
        let update = detector.observe(window).unwrap();
        assert!(update.transitions.iter().any(|transition| matches!(
            transition,
            AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::FairProgressStarved && alarm.severity == AlertSeverity::Sev2
        )));
    }

    #[test]
    fn m7sig_audit_chain_replay_detects_tamper() {
        let mut chain = AuditChain::new(d48(1)).unwrap();
        let first = chain
            .prepare_event(fact(AuditAction::Enroll, 1, 1_000))
            .unwrap();
        chain.accept_committed(first.clone()).unwrap();
        let second = chain
            .prepare_event(fact(AuditAction::Purge, 2, 2_000))
            .unwrap();

        let mut tampered_fact = second.fact().to_owned();
        tampered_fact.revision = 3;
        let tampered = AuditEvent::new(tampered_fact, [0u8; 48]).unwrap();
        let error = AuditChain::replay(&[first, tampered]).unwrap_err();
        assert_eq!(error, HostedOperationsError::AuditChainMismatchAfterCommit);
    }

    #[test]
    fn m7sig_audit_chain_from_verified_head_validates_invariants() {
        // Valid genesis head.
        let genesis = AuditChain::from_verified_head(d48(1), [0u8; 48], 0, 0).unwrap();
        assert_eq!(genesis.scope_digest(), &d48(1));
        assert_eq!(genesis.head_digest(), &[0u8; 48]);
        assert_eq!(genesis.last_time_ms(), 0);
        assert_eq!(genesis.event_count(), 0);

        // Valid non-genesis head, including at the retention boundary.
        let non_genesis = AuditChain::from_verified_head(d48(1), d48(9), 2_500, 42).unwrap();
        assert_eq!(non_genesis.scope_digest(), &d48(1));
        assert_eq!(non_genesis.head_digest(), &d48(9));
        assert_eq!(non_genesis.last_time_ms(), 2_500);
        assert_eq!(non_genesis.event_count(), 42);
        let at_limit =
            AuditChain::from_verified_head(d48(1), d48(9), 2_500, MAX_AUDIT_EVENTS_PER_SCOPE)
                .unwrap();
        assert_eq!(at_limit.event_count(), MAX_AUDIT_EVENTS_PER_SCOPE);

        // Zero scope_digest is always rejected.
        assert_eq!(
            AuditChain::from_verified_head([0u8; 48], [0u8; 48], 0, 0).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain scope")
        );
        assert_eq!(
            AuditChain::from_verified_head([0u8; 48], d48(9), 1_000, 1).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain scope")
        );

        // Genesis head with non-zero head_digest or non-zero last_time_ms is rejected.
        assert_eq!(
            AuditChain::from_verified_head(d48(1), d48(9), 0, 0).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain genesis head")
        );
        assert_eq!(
            AuditChain::from_verified_head(d48(1), [0u8; 48], 1_000, 0).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain genesis head")
        );

        // Non-genesis head with zero head_digest or zero last_time_ms is rejected.
        assert_eq!(
            AuditChain::from_verified_head(d48(1), [0u8; 48], 1_000, 1).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain head")
        );
        assert_eq!(
            AuditChain::from_verified_head(d48(1), d48(9), 0, 1).unwrap_err(),
            HostedOperationsError::InvalidInput("audit chain last time")
        );

        // Exceeding MAX_AUDIT_EVENTS_PER_SCOPE is rejected.
        assert_eq!(
            AuditChain::from_verified_head(d48(1), d48(9), 1_000, MAX_AUDIT_EVENTS_PER_SCOPE + 1)
                .unwrap_err(),
            HostedOperationsError::CapacityExceeded("audit retention")
        );
    }

    #[test]
    fn m7sig_audit_access_and_retention_are_bounded() {
        let permit = AuditAccessPermit {
            scope_digest: d48(1),
            actor_alias: d16(2),
            capability: AuditAccessCapability::ReadEvents,
            not_before_ms: 1_000,
            expires_at_ms: 2_000,
            max_events: MAX_AUDIT_READ_EVENTS,
        };
        assert!(permit.permits(
            &d48(1),
            &d16(2),
            AuditAccessCapability::ReadEvents,
            1_500,
            10,
        ));
        assert!(!permit.permits(
            &d48(1),
            &d16(2),
            AuditAccessCapability::ReadEvents,
            2_000,
            10,
        ));
        assert!(!permit.permits(
            &d48(9),
            &d16(2),
            AuditAccessCapability::ReadEvents,
            1_500,
            10,
        ));
        assert!(!permit.permits(
            &d48(1),
            &d16(2),
            AuditAccessCapability::ExportAudit,
            1_500,
            10,
        ));
        assert!(!permit.permits(
            &d48(1),
            &d16(2),
            AuditAccessCapability::ReadEvents,
            1_500,
            MAX_AUDIT_READ_EVENTS + 1,
        ));

        let retention = AuditRetentionPolicy::new(10_000, 100).unwrap();
        assert!(retention.retains(1_000, 11_000).unwrap());
        assert!(!retention.retains(1_000, 11_001).unwrap());
        assert!(AuditRetentionPolicy::new(10_000, MAX_AUDIT_EVENTS_PER_SCOPE + 1).is_err());
    }

    #[test]
    fn m7sig_liveness_is_separate_from_readiness() {
        assert_eq!(
            evaluate_liveness(LivenessProbe {
                process_progressing: true,
                clock_known: true,
            }),
            ServiceLiveness::Live
        );
        assert_eq!(
            evaluate_liveness(LivenessProbe {
                process_progressing: true,
                clock_known: false,
            }),
            ServiceLiveness::Unknown
        );
        assert_eq!(
            evaluate_liveness(LivenessProbe {
                process_progressing: false,
                clock_known: true,
            }),
            ServiceLiveness::NotLive
        );
    }

    #[test]
    fn m7sig_simultaneous_immediate_alarms_all_page() {
        let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
        let mut window = healthy_window(1, 1_000);
        window.integrity_violation = true;
        window.fork_evidence = true;
        let update = detector.observe(window).unwrap();
        assert!(update
            .active_alarms
            .iter()
            .any(|alarm| alarm.kind == AlarmKind::IntegrityViolation));
        assert!(update
            .active_alarms
            .iter()
            .any(|alarm| alarm.kind == AlarmKind::ForkEvidence));
    }

    #[test]
    fn m7sig_redacted_observations_have_no_raw_content_markers() {
        let metric = OperationsObservation::Metric(MetricObservation {
            operation: ServiceOperation::Download,
            phase: MetricPhase::EndToEnd,
            result: OperationOutcome::HostAccepted,
            deployment: Deployment::Active,
            severity: AlertSeverity::None,
            value: MetricValue::DurationMs(10),
            time_ms: 1_000,
        });
        let trace = OperationsObservation::Trace(RestrictedTrace {
            correlation_id: d16(8),
            operation: ServiceOperation::Download,
            phase: MetricPhase::EndToEnd,
            event: TraceEvent::Finish,
            result: OperationOutcome::HostAccepted,
            time_ms: 1_000,
        });
        let mut chain = AuditChain::new(d48(1)).unwrap();
        let event = chain
            .prepare_event(fact(AuditAction::EvidenceWrite, 1, 1_000))
            .unwrap();
        chain.accept_committed(event.clone()).unwrap();
        let checkpoint = chain.checkpoint(2_000).unwrap();
        let audit_rendered = format!(
            "{:?}{}{}",
            event.fact(),
            String::from_utf8_lossy(event.payload()),
            String::from_utf8_lossy(checkpoint.payload())
        )
        .to_lowercase();
        let rendered = format!("{:?}{:?}{}", metric, trace, audit_rendered).to_lowercase();
        for forbidden in [
            "secret-token-value",
            "tenant-alpha",
            "private-key",
            "payload-plaintext",
            "/home/",
            "bearer ",
        ] {
            assert!(!rendered.contains(forbidden));
        }
    }

    struct MemorySink {
        observations: Vec<OperationsObservation>,
    }

    impl OperationsSink for MemorySink {
        fn emit(&mut self, observation: &OperationsObservation) -> Result<(), OperationsSinkError> {
            self.observations.push(observation.clone());
            Ok(())
        }
    }

    #[test]
    fn m7sig_operations_sink_and_canary_contract() {
        let mut sink = MemorySink {
            observations: Vec::new(),
        };
        let canary = OperationsObservation::Canary(CanaryObservation {
            kind: CanaryKind::Export,
            result: CanaryResult::Pass,
            correlation_id: d16(3),
            proof_digest: d48(6),
            audit_event_digest: d48(7),
            latency_ms: 100,
            deadline_ms: 200,
            time_ms: 1_000,
        });
        emit_operations_observation(&mut sink, &canary).unwrap();
        assert_eq!(sink.observations, vec![canary]);

        let invalid = OperationsObservation::Canary(CanaryObservation {
            kind: CanaryKind::Witness,
            result: CanaryResult::Pass,
            correlation_id: d16(4),
            proof_digest: d48(6),
            audit_event_digest: d48(7),
            latency_ms: 300,
            deadline_ms: 200,
            time_ms: 1_000,
        });
        let error = emit_operations_observation(&mut sink, &invalid).unwrap_err();
        assert!(matches!(error, OperationsSinkError::Rejected(_)));

        let missing_evidence = OperationsObservation::Canary(CanaryObservation {
            kind: CanaryKind::Witness,
            result: CanaryResult::Pass,
            correlation_id: d16(4),
            proof_digest: [0u8; 48],
            audit_event_digest: d48(7),
            latency_ms: 100,
            deadline_ms: 200,
            time_ms: 1_000,
        });
        let error = emit_operations_observation(&mut sink, &missing_evidence).unwrap_err();
        assert!(matches!(error, OperationsSinkError::Rejected(_)));
    }
}
