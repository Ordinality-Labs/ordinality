use std::collections::{BTreeMap, VecDeque};

use super::health::{FairProgress, ServiceReadiness};
use super::telemetry::{
    nonzero_digest16, AlertSeverity, Deployment, HostedOperationsError, OperationOutcome,
    OperationPhase, ServiceOperation,
};
use super::{
    CAPACITY_WARNING_MILLIPERCENT, DETECTOR_WINDOW_RETENTION, HEALTHY_WINDOWS_TO_CLEAR,
    MAX_MILLIPERCENT, MISSING_SAMPLE_ALERT_THRESHOLD, QUALIFICATION_SAMPLE_INTERVAL_MS,
    READINESS_FAILURE_ALERT_THRESHOLD, UNEXPECTED_FAILURE_BPS_THRESHOLD,
    UNEXPECTED_FAILURE_WINDOW_MS,
};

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

    #[doc(hidden)]
    pub fn trailing_healthy_windows(&self) -> u32 {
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
