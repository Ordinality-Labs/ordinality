//! M7 hosted-service operations signals, audit chaining, readiness and telemetry contracts.
//!
//! This module is deliberately sans-I/O. It defines the fixed-cardinality data
//! contract and deterministic reducers used by a hosted-service adapter; it
//! does not open sockets, write files, read clocks or mutate service state.
//! All values are metadata, digests, fixed enums or opaque identifiers. There
//! is no representation for tenant names, paths, keys, tokens, payloads or
//! arbitrary exception text.

mod alarms;
mod audit;
mod health;
mod telemetry;

pub use self::alarms::{
    summarize_availability, ActiveAlarm, AlarmDetector, AlarmKind, AlarmLifecycle, AlarmTransition,
    AvailabilitySummary, DetectorConfig, DetectorUpdate, OperationLatencyMeasurement, SampleWindow,
};
pub use self::audit::{
    commit_scoped_mutation, verify_audit_checkpoint, AuditAction, AuditAtomicCommitter, AuditChain,
    AuditCheckpoint, AuditCommitReceipt, AuditEvent, AuditEventFact, AuditOutcome,
    CommittedAuditMutation, ScopedMutationFact,
};
pub use self::health::{
    evaluate_liveness, evaluate_readiness, evaluate_saturation, readiness_requires_scope_isolation,
    AuditAccessCapability, AuditAccessPermit, AuditRetentionPolicy, DependencyHealth, FairProgress,
    LivenessProbe, ReadinessProbe, SaturationDimension, SaturationLimits, SaturationMeasurement,
    ServiceLiveness, ServiceReadiness,
};
pub use self::telemetry::{
    emit_operations_observation, validate_metric_batch, AlertSeverity, CanaryKind,
    CanaryObservation, CanaryResult, Deployment, HostedOperationsError, MetricObservation,
    MetricPhase, MetricValue, OperationOutcome, OperationPhase, OperationsObservation,
    OperationsSink, OperationsSinkError, RestrictedTrace, ServiceOperation, TraceEvent,
};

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
