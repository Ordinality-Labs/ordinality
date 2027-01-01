use super::telemetry::{nonzero_digest16, nonzero_digest48, HostedOperationsError};
use super::{MAX_AUDIT_EVENTS_PER_SCOPE, MAX_AUDIT_READ_EVENTS};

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
