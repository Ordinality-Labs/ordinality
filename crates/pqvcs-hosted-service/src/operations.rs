//! M8 operations-sink and incident-control service adapters.
//!
//! This module is the hosted-service composition point for the sans-I/O
//! operations and incident reducers. It owns no clock, network endpoint or
//! notification channel. Callers supply checked time and typed observations;
//! audit mutations are committed only through the atomic store boundary and
//! notifications remain fixed-shape simulated drafts.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use pqvcs_server_core::hosted_incident::{
    authorize_evidence_access, evaluate_acknowledgement, evaluate_scoped_write,
    evaluate_unsafe_read, lift_write_freeze, prepare_notification, route_incident,
    validate_dual_recovery_approvals, AcknowledgementOutcome, DualRecoveryApproval,
    HostedIncidentError, IncidentEvidenceAccessGrant, IncidentEvidenceCapability,
    IncidentEvidencePermit, IncidentRouting, IncidentTrigger, NotificationDraft,
    NotificationTemplate, OnCallSchedule, RecoveryApproval, ScopedAccessDecision,
    ScopedWriteFreeze, SimulatedRecipient, WriteFreezeReason,
};
use pqvcs_server_core::hosted_operations::{
    commit_scoped_mutation, emit_operations_observation, evaluate_readiness,
    verify_audit_checkpoint, AlarmDetector, AlarmKind, AlarmTransition, AuditAtomicCommitter,
    AuditChain, AuditCheckpoint, AuditEvent, AuditEventFact, CommittedAuditMutation,
    DependencyHealth, DetectorConfig, DetectorUpdate, HostedOperationsError, OperationsObservation,
    OperationsSink, OperationsSinkError, ReadinessProbe, SampleWindow, ScopedMutationFact,
    ServiceReadiness,
};

/// Version identifier for this service-side operations adapter contract.
pub const SERVICE_OPERATIONS_SCHEMA_VERSION: &str = "pqvcs-hosted-service-operations/v1";

/// Errors produced by the hosted-service operations adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOperationsError {
    /// The operations reducer or telemetry sink rejected an input or result.
    Operations(HostedOperationsError),
    /// The telemetry sink rejected a fixed observation or reported unavailability
    /// where the caller required a direct sink result.
    OperationsSink(OperationsSinkError),
    /// The incident reducer rejected routing, containment, evidence or approval.
    Incident(HostedIncidentError),
    /// The adapter input is internally inconsistent. The string is a static field name.
    InvalidInput(&'static str),
}

impl ServiceOperationsError {
    /// Stable machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Operations(error) => error.code(),
            Self::OperationsSink(error) => error.code(),
            Self::Incident(error) => error.code(),
            Self::InvalidInput(_) => "ERR_M8_SERVICE_OPERATIONS_INPUT",
        }
    }
}

impl fmt::Display for ServiceOperationsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operations(error) => write!(f, "{}: {error}", self.code()),
            Self::OperationsSink(error) => write!(f, "{}: {error}", self.code()),
            Self::Incident(error) => write!(f, "{}: {error}", self.code()),
            Self::InvalidInput(field) => write!(f, "{}: {}", self.code(), field),
        }
    }
}
impl Error for ServiceOperationsError {}

impl From<HostedOperationsError> for ServiceOperationsError {
    fn from(error: HostedOperationsError) -> Self {
        Self::Operations(error)
    }
}
impl From<OperationsSinkError> for ServiceOperationsError {
    fn from(error: OperationsSinkError) -> Self {
        Self::OperationsSink(error)
    }
}
impl From<HostedIncidentError> for ServiceOperationsError {
    fn from(error: HostedIncidentError) -> Self {
        Self::Incident(error)
    }
}

/// Result of attempting to emit optional telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryEmission {
    /// The optional sink accepted the exact redacted observation.
    Delivered,
    /// Telemetry is absent or unavailable. This is an explicit unknown, never
    /// a healthy sample and never a proof, authorization or mutation verdict.
    Unknown,
}

const TELEMETRY_RECORD_TAG: &[u8] = b"pqvcs/hosted-service/telemetry-record/v1\0";
const TELEMETRY_FRAME_BYTES: u64 = 8;
const MAX_TELEMETRY_RECORD_BYTES: usize = 768;
const MAX_TELEMETRY_SPOOL_BYTES: u64 = 16 * 1024 * 1024;

fn rejected(field: &'static str) -> OperationsSinkError {
    OperationsSinkError::Rejected(field)
}

fn encode_telemetry_observation(
    observation: &OperationsObservation,
) -> Result<Vec<u8>, OperationsSinkError> {
    observation
        .validate()
        .map_err(|_| rejected("fixed telemetry observation"))?;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(TELEMETRY_RECORD_TAG);
    match observation {
        OperationsObservation::Metric(metric) => {
            out.push(1);
            out.push(metric.operation as u8);
            out.push(metric.phase as u8);
            out.push(metric.result as u8);
            out.push(metric.deployment as u8);
            out.push(metric.severity as u8);
            match metric.value {
                pqvcs_server_core::hosted_operations::MetricValue::DurationMs(value) => {
                    out.push(1);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                pqvcs_server_core::hosted_operations::MetricValue::Count(value) => {
                    out.push(2);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                pqvcs_server_core::hosted_operations::MetricValue::RatioMillipercent(value) => {
                    out.push(3);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                pqvcs_server_core::hosted_operations::MetricValue::AgeMs(value) => {
                    out.push(4);
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            out.extend_from_slice(&metric.time_ms.to_le_bytes());
        }
        OperationsObservation::Trace(trace) => {
            out.push(2);
            out.extend_from_slice(&trace.correlation_id);
            out.push(trace.operation as u8);
            out.push(trace.phase as u8);
            out.push(trace.event as u8);
            out.push(trace.result as u8);
            out.extend_from_slice(&trace.time_ms.to_le_bytes());
        }
        OperationsObservation::Canary(canary) => {
            out.push(3);
            out.push(canary.kind as u8);
            out.push(canary.result as u8);
            out.extend_from_slice(&canary.correlation_id);
            out.extend_from_slice(&canary.proof_digest);
            out.extend_from_slice(&canary.audit_event_digest);
            out.extend_from_slice(&canary.latency_ms.to_le_bytes());
            out.extend_from_slice(&canary.deadline_ms.to_le_bytes());
            out.extend_from_slice(&canary.time_ms.to_le_bytes());
        }
    }
    if out.len() > MAX_TELEMETRY_RECORD_BYTES {
        return Err(rejected("telemetry record bound"));
    }
    Ok(out)
}

/// Bounded append-only local telemetry spool implementing the production
/// `OperationsSink` port. It stores only the fixed redacted observation shape;
/// there is no path, hostname, free-form message, credential or payload field.
///
/// The spool is a local synthetic observability boundary for M8. It performs no
/// network egress and is not an external telemetry service qualification.
#[derive(Debug)]
pub struct FileOperationsSink {
    file: File,
    written_bytes: u64,
    maximum_bytes: u64,
    accepted_count: u64,
}

impl FileOperationsSink {
    /// Opens or creates a bounded append-only spool.
    pub fn open(path: &Path, maximum_bytes: u64) -> Result<Self, OperationsSinkError> {
        if maximum_bytes == 0 || maximum_bytes > MAX_TELEMETRY_SPOOL_BYTES {
            return Err(rejected("telemetry spool capacity"));
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| OperationsSinkError::Unavailable)?;
        let written_bytes = file
            .metadata()
            .map_err(|_| OperationsSinkError::Unavailable)?
            .len();
        if written_bytes > maximum_bytes {
            return Err(rejected("telemetry spool capacity"));
        }
        Ok(Self {
            file,
            written_bytes,
            maximum_bytes,
            accepted_count: 0,
        })
    }

    /// Bytes currently assigned to framed telemetry records.
    pub const fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    /// Records accepted by this open adapter instance.
    pub const fn accepted_count(&self) -> u64 {
        self.accepted_count
    }
}

impl OperationsSink for FileOperationsSink {
    fn emit(&mut self, observation: &OperationsObservation) -> Result<(), OperationsSinkError> {
        let record = encode_telemetry_observation(observation)?;
        let record_len = u64::try_from(record.len()).map_err(|_| rejected("telemetry length"))?;
        let frame_len = TELEMETRY_FRAME_BYTES
            .checked_add(record_len)
            .ok_or(rejected("telemetry length"))?;
        let new_total = self
            .written_bytes
            .checked_add(frame_len)
            .ok_or(rejected("telemetry spool capacity"))?;
        if new_total > self.maximum_bytes {
            return Err(rejected("telemetry spool capacity"));
        }
        self.file
            .write_all(&record_len.to_le_bytes())
            .and_then(|()| self.file.write_all(&record))
            .and_then(|()| self.file.sync_data())
            .map_err(|_| OperationsSinkError::Unavailable)?;
        self.written_bytes = new_total;
        self.accepted_count = self.accepted_count.saturating_add(1);
        Ok(())
    }
}

/// Mandatory readiness dependencies supplied by the service host. Optional
/// telemetry health is inserted by the adapter from actual emission attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsReadinessInput {
    /// Service configuration integrity and version pin health.
    pub configuration: DependencyHealth,
    /// Service identity and certificate digest pin health.
    pub identity: DependencyHealth,
    /// Checked service clock/freshness health.
    pub clock: DependencyHealth,
    /// Durable schema compatibility health.
    pub schema: DependencyHealth,
    /// Primary service store health.
    pub core_store: DependencyHealth,
    /// Mandatory audit durability health.
    pub mandatory_audit: DependencyHealth,
    /// Recovery snapshot/journal coverage health.
    pub recovery_coverage: DependencyHealth,
    /// Required witness readiness for the admitted operation.
    pub required_witnesses: DependencyHealth,
    /// Backup custody health.
    pub backup_custody: DependencyHealth,
    /// Whether bounded capacity is exhausted.
    pub capacity_exhausted: bool,
}

#[derive(Debug)]
struct TelemetryPort<S> {
    sink: Option<S>,
    health: DependencyHealth,
    delivered_count: u64,
    unknown_count: u64,
}

impl<S: OperationsSink> TelemetryPort<S> {
    const fn new(sink: Option<S>) -> Self {
        Self {
            sink,
            health: DependencyHealth::Unknown,
            delivered_count: 0,
            unknown_count: 0,
        }
    }

    fn emit(
        &mut self,
        observation: &OperationsObservation,
    ) -> Result<TelemetryEmission, ServiceOperationsError> {
        observation.validate().map_err(|_| {
            ServiceOperationsError::OperationsSink(OperationsSinkError::Rejected(
                "invalid fixed observation",
            ))
        })?;
        let Some(sink) = self.sink.as_mut() else {
            self.health = DependencyHealth::Unknown;
            self.unknown_count = self.unknown_count.saturating_add(1);
            return Ok(TelemetryEmission::Unknown);
        };
        match emit_operations_observation(sink, observation) {
            Ok(()) => {
                self.health = DependencyHealth::Healthy;
                self.delivered_count = self.delivered_count.saturating_add(1);
                Ok(TelemetryEmission::Delivered)
            }
            Err(OperationsSinkError::Unavailable) => {
                self.health = DependencyHealth::Unknown;
                self.unknown_count = self.unknown_count.saturating_add(1);
                Ok(TelemetryEmission::Unknown)
            }
            Err(error) => Err(ServiceOperationsError::OperationsSink(error)),
        }
    }
}

#[derive(Debug)]
struct IncidentPort {
    schedule: OnCallSchedule,
    routings: BTreeMap<([u8; 48], [u8; 48]), IncidentRouting>,
    freezes: Vec<ScopedWriteFreeze>,
    promotion_halts: BTreeSet<[u8; 48]>,
}

impl IncidentPort {
    fn new(schedule: OnCallSchedule) -> Self {
        Self {
            schedule,
            routings: BTreeMap::new(),
            freezes: Vec::new(),
            promotion_halts: BTreeSet::new(),
        }
    }

    fn routing(
        &self,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
    ) -> Result<&IncidentRouting, ServiceOperationsError> {
        self.routings.get(&(incident_digest, scope_digest)).ok_or(
            ServiceOperationsError::InvalidInput("incident routing absent"),
        )
    }

    fn route(
        &mut self,
        trigger: IncidentTrigger,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        detected_ms: u64,
    ) -> Result<IncidentRouting, ServiceOperationsError> {
        if self.routings.contains_key(&(incident_digest, scope_digest)) {
            return Err(ServiceOperationsError::InvalidInput("duplicate incident"));
        }
        let routing = route_incident(
            trigger,
            incident_digest,
            scope_digest,
            detected_ms,
            &self.schedule,
        )?;
        if routing.write_freeze_required {
            if self.freezes.len() >= 256 {
                return Err(ServiceOperationsError::Incident(
                    HostedIncidentError::CapacityExceeded("write freezes"),
                ));
            }
            self.freezes.push(ScopedWriteFreeze {
                scope_digest,
                incident_digest,
                started_ms: detected_ms,
                lifted_at_ms: None,
                reason: WriteFreezeReason::SeverityIntegrity,
                unsafe_reads_frozen: routing.unsafe_read_freeze_required,
            });
        }
        if routing.promotion_halt_required {
            self.promotion_halts.insert(scope_digest);
        }
        self.routings
            .insert((incident_digest, scope_digest), routing.clone());
        Ok(routing)
    }
}

/// Selects which durable audit chain stream a scoped checkpoint binds to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditChainStream {
    /// Committer-backed operations audit stream (`commit_mutation`).
    Operations,
    /// Inline-committed control-plane audit stream synchronized via `sync_audit_chain`.
    Synced,
    /// Inline-committed lifecycle audit stream synchronized via `sync_lifecycle_audit_chain`.
    Lifecycle,
}

/// Hosted-service adapter connecting mandatory audit, optional telemetry,
/// readiness/alert clocks and incident containment.
///
/// The adapter is production service code but remains local and synthetic in
/// this M8 boundary: it does not open external telemetry or notification
/// channels, does not read wall time and does not admit external tenant data.
#[derive(Debug)]
pub struct ServiceOperationsAdapter<C, S> {
    committer: C,
    audit_chains: BTreeMap<[u8; 48], AuditChain>,
    synced_audit_chains: BTreeMap<[u8; 48], AuditChain>,
    lifecycle_audit_chains: BTreeMap<[u8; 48], AuditChain>,
    telemetry: TelemetryPort<S>,
    detector: AlarmDetector,
    incidents: IncidentPort,
}

impl<C, S> ServiceOperationsAdapter<C, S>
where
    C: AuditAtomicCommitter,
    S: OperationsSink,
{
    /// Constructs the adapter from explicit ports. No ambient clock or I/O is used.
    pub fn new(
        committer: C,
        telemetry_sink: Option<S>,
        detector_config: DetectorConfig,
        schedule: OnCallSchedule,
    ) -> Result<Self, ServiceOperationsError> {
        Ok(Self {
            committer,
            audit_chains: BTreeMap::new(),
            synced_audit_chains: BTreeMap::new(),
            lifecycle_audit_chains: BTreeMap::new(),
            telemetry: TelemetryPort::new(telemetry_sink),
            detector: AlarmDetector::new(detector_config)?,
            incidents: IncidentPort::new(schedule),
        })
    }

    /// Current optional telemetry health. Before a successful delivery it is unknown.
    pub const fn telemetry_health(&self) -> DependencyHealth {
        self.telemetry.health
    }

    /// Number of fixed observations accepted by the optional sink.
    pub const fn telemetry_delivered_count(&self) -> u64 {
        self.telemetry.delivered_count
    }

    /// Number of emission attempts whose outcome is explicitly unknown.
    pub const fn telemetry_unknown_count(&self) -> u64 {
        self.telemetry.unknown_count
    }

    /// Emits one fixed-cardinality redacted telemetry observation.
    ///
    /// An absent or unavailable sink returns [`TelemetryEmission::Unknown`]
    /// without changing audit state, proof validity or an authorization verdict.
    pub fn emit_telemetry(
        &mut self,
        observation: &OperationsObservation,
    ) -> Result<TelemetryEmission, ServiceOperationsError> {
        self.telemetry.emit(observation)
    }

    /// Evaluates whether a scoped write is blocked by an active incident freeze
    /// at the supplied checked commit time.
    pub fn check_scoped_write(
        &self,
        scope_digest: [u8; 48],
        commit_time_ms: u64,
    ) -> Result<(), ServiceOperationsError> {
        if commit_time_ms == 0 {
            return Err(ServiceOperationsError::InvalidInput("commit time"));
        }
        match evaluate_scoped_write(&self.incidents.freezes, &scope_digest, commit_time_ms)? {
            ScopedAccessDecision::NotBlockedByFreeze => Ok(()),
            ScopedAccessDecision::WriteFrozen { .. } => Err(ServiceOperationsError::Incident(
                HostedIncidentError::WriteFrozen,
            )),
            ScopedAccessDecision::UnsafeReadFrozen { .. } => {
                Err(ServiceOperationsError::InvalidInput("read freeze on write"))
            }
        }
    }

    /// Synchronizes an already-committed or durably replayed scoped audit chain
    /// (for example from an inline atomic control-plane commit) into the
    /// synced stream so independent checkpoint generation and verification
    /// observe the exact committed head without colliding with committer-backed
    /// operations or inline lifecycle audit chains.
    pub fn sync_audit_chain(&mut self, chain: AuditChain) -> Result<(), ServiceOperationsError> {
        Self::sync_stream_chain(&mut self.synced_audit_chains, chain)
    }

    /// Synchronizes an already-committed or durably replayed inline lifecycle
    /// audit chain into the lifecycle stream so independent checkpoint
    /// generation and verification observe the exact committed lifecycle head
    /// without colliding with control-plane or committer-backed operations
    /// audit chains.
    pub fn sync_lifecycle_audit_chain(
        &mut self,
        chain: AuditChain,
    ) -> Result<(), ServiceOperationsError> {
        Self::sync_stream_chain(&mut self.lifecycle_audit_chains, chain)
    }

    fn sync_stream_chain(
        target: &mut BTreeMap<[u8; 48], AuditChain>,
        chain: AuditChain,
    ) -> Result<(), ServiceOperationsError> {
        if chain.event_count() == 0 {
            return Err(ServiceOperationsError::InvalidInput(
                "empty audit chain sync",
            ));
        }
        let scope = *chain.scope_digest();
        if let Some(existing) = target.get(&scope) {
            if chain.event_count() < existing.event_count()
                || chain.last_time_ms() < existing.last_time_ms()
                || (chain.event_count() == existing.event_count()
                    && chain.head_digest() != existing.head_digest())
            {
                return Err(ServiceOperationsError::InvalidInput(
                    "audit chain sync regression",
                ));
            }
        }
        target.insert(scope, chain);
        Ok(())
    }

    /// Replays durable canonical audit events for one scope into this adapter
    /// before serving after restart.
    ///
    /// Fails closed if the scope is already initialized, if any event fails
    /// chain linkage, or if the replayed chain's scope does not match
    /// `scope_digest`.
    pub fn replay_audit_events(
        &mut self,
        scope_digest: [u8; 48],
        events: &[AuditEvent],
    ) -> Result<(), ServiceOperationsError> {
        if self.audit_chains.contains_key(&scope_digest) {
            return Err(ServiceOperationsError::InvalidInput(
                "audit scope already initialized",
            ));
        }
        let chain = if events.is_empty() {
            AuditChain::new(scope_digest)?
        } else {
            let replayed = AuditChain::replay(events)?;
            if replayed.scope_digest() != &scope_digest {
                return Err(ServiceOperationsError::InvalidInput("audit scope mismatch"));
            }
            replayed
        };
        self.audit_chains.insert(scope_digest, chain);
        Ok(())
    }

    /// Replays durable canonical operations/lifecycle audit events across all
    /// scopes stored in one durable audit subject before serving after restart.
    ///
    /// Events are grouped by `AuditEventFact::scope_digest` in stored order and
    /// each scope is replayed independently from genesis. Fails closed without
    /// partial state mutation if any scope is already initialized or if any
    /// scope's chain linkage, digest, or timestamp ordering is invalid.
    pub fn replay_scoped_audit_events(
        &mut self,
        events: &[AuditEvent],
    ) -> Result<(), ServiceOperationsError> {
        let mut grouped: BTreeMap<[u8; 48], Vec<AuditEvent>> = BTreeMap::new();
        for event in events {
            grouped
                .entry(event.fact().scope_digest)
                .or_default()
                .push(event.clone());
        }
        let mut replayed_chains = BTreeMap::new();
        for (scope_digest, scope_events) in grouped {
            if self.audit_chains.contains_key(&scope_digest) {
                return Err(ServiceOperationsError::InvalidInput(
                    "audit scope already initialized",
                ));
            }
            let chain = AuditChain::replay(&scope_events)?;
            if chain.scope_digest() != &scope_digest {
                return Err(ServiceOperationsError::InvalidInput("audit scope mismatch"));
            }
            replayed_chains.insert(scope_digest, chain);
        }
        self.audit_chains.extend(replayed_chains);
        Ok(())
    }
    /// Commits one scoped mutation with its mandatory audit event, unless an
    /// active incident freeze blocks the write at the supplied checked commit
    /// time. Audit commit failure propagates before chain advancement, so
    /// mandatory audit loss stops the write.
    pub fn commit_mutation(
        &mut self,
        fact: AuditEventFact,
        mutation: ScopedMutationFact,
        commit_time_ms: u64,
    ) -> Result<CommittedAuditMutation, ServiceOperationsError> {
        if commit_time_ms == 0 || commit_time_ms < fact.time_ms {
            return Err(ServiceOperationsError::InvalidInput("commit time"));
        }
        self.check_scoped_write(fact.scope_digest, commit_time_ms)?;
        let scope = fact.scope_digest;
        let chain =
            match self.audit_chains.get_mut(&scope) {
                Some(chain) => chain,
                None => {
                    self.audit_chains.insert(scope, AuditChain::new(scope)?);
                    self.audit_chains.get_mut(&scope).ok_or(
                        ServiceOperationsError::InvalidInput("audit chain insertion"),
                    )?
                }
            };
        Ok(commit_scoped_mutation(
            chain,
            &mut self.committer,
            fact,
            mutation,
        )?)
    }

    fn resolve_unique_nonempty_chain(
        &self,
        scope_digest: &[u8; 48],
    ) -> Result<&AuditChain, ServiceOperationsError> {
        let ops_chain = self
            .audit_chains
            .get(scope_digest)
            .filter(|chain| chain.event_count() > 0);
        let synced_chain = self
            .synced_audit_chains
            .get(scope_digest)
            .filter(|chain| chain.event_count() > 0);
        let lifecycle_chain = self
            .lifecycle_audit_chains
            .get(scope_digest)
            .filter(|chain| chain.event_count() > 0);
        match (ops_chain, synced_chain, lifecycle_chain) {
            (Some(chain), None, None) | (None, Some(chain), None) | (None, None, Some(chain)) => {
                Ok(chain)
            }
            (None, None, None) => Err(ServiceOperationsError::InvalidInput("audit scope absent")),
            _ => Err(ServiceOperationsError::InvalidInput(
                "ambiguous audit stream for scope",
            )),
        }
    }

    fn resolve_stream_chain(
        &self,
        stream: AuditChainStream,
        scope_digest: &[u8; 48],
    ) -> Result<&AuditChain, ServiceOperationsError> {
        let map = match stream {
            AuditChainStream::Operations => &self.audit_chains,
            AuditChainStream::Synced => &self.synced_audit_chains,
            AuditChainStream::Lifecycle => &self.lifecycle_audit_chains,
        };
        map.get(scope_digest)
            .filter(|chain| chain.event_count() > 0)
            .ok_or(ServiceOperationsError::InvalidInput("audit scope absent"))
    }

    /// Returns the current independently transportable checkpoint for one scope
    /// when exactly one audit stream is populated for that scope.
    ///
    /// Fails closed if both operations and synced streams are populated for the
    /// scope; callers on mixed scopes must use [`Self::audit_checkpoint_for_stream`].
    pub fn audit_checkpoint(
        &self,
        scope_digest: [u8; 48],
        checkpoint_time_ms: u64,
    ) -> Result<AuditCheckpoint, ServiceOperationsError> {
        let chain = self.resolve_unique_nonempty_chain(&scope_digest)?;
        Ok(chain.checkpoint(checkpoint_time_ms)?)
    }

    /// Returns the current independently transportable checkpoint for one scope
    /// on an explicit audit stream (`Operations` or `Synced`).
    pub fn audit_checkpoint_for_stream(
        &self,
        stream: AuditChainStream,
        scope_digest: [u8; 48],
        checkpoint_time_ms: u64,
    ) -> Result<AuditCheckpoint, ServiceOperationsError> {
        let chain = self.resolve_stream_chain(stream, &scope_digest)?;
        Ok(chain.checkpoint(checkpoint_time_ms)?)
    }

    /// Verifies an independently transported checkpoint against the exact local
    /// head when exactly one audit stream is populated for that scope.
    ///
    /// Fails closed if both operations and synced streams are populated for the
    /// scope; callers on mixed scopes must use
    /// [`Self::verify_independent_audit_checkpoint_for_stream`].
    pub fn verify_independent_audit_checkpoint(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> Result<(), ServiceOperationsError> {
        let chain = self.resolve_unique_nonempty_chain(checkpoint.scope_digest())?;
        Ok(verify_audit_checkpoint(chain, checkpoint)?)
    }

    /// Verifies an independently transported checkpoint against the exact local
    /// head of an explicit audit stream (`Operations` or `Synced`).
    pub fn verify_independent_audit_checkpoint_for_stream(
        &self,
        stream: AuditChainStream,
        checkpoint: &AuditCheckpoint,
    ) -> Result<(), ServiceOperationsError> {
        let chain = self.resolve_stream_chain(stream, checkpoint.scope_digest())?;
        Ok(verify_audit_checkpoint(chain, checkpoint)?)
    }

    /// Evaluates readiness with the adapter's actual telemetry health inserted.
    /// Unknown mandatory inputs remain not-ready; optional unknown telemetry is
    /// degraded rather than fabricated healthy.
    pub fn evaluate_readiness(&self, input: OperationsReadinessInput) -> ServiceReadiness {
        evaluate_readiness(ReadinessProbe {
            configuration: input.configuration,
            identity: input.identity,
            clock: input.clock,
            schema: input.schema,
            core_store: input.core_store,
            mandatory_audit: input.mandatory_audit,
            recovery_coverage: input.recovery_coverage,
            required_witnesses: input.required_witnesses,
            telemetry: self.telemetry.health,
            backup_custody: input.backup_custody,
            capacity_exhausted: input.capacity_exhausted,
        })
    }

    /// Observes one contiguous detector window. A window may not claim the
    /// optional telemetry sink was available unless this adapter has a healthy
    /// observed sink state; absent or failed telemetry remains unknown.
    pub fn observe_window(
        &mut self,
        window: SampleWindow,
    ) -> Result<DetectorUpdate, ServiceOperationsError> {
        if window.sample_received
            && window.telemetry_sink_available
            && self.telemetry.health != DependencyHealth::Healthy
        {
            return Err(ServiceOperationsError::InvalidInput(
                "telemetry availability fabrication",
            ));
        }
        Ok(self.detector.observe(window)?)
    }

    /// Records owner review for an integrity-class alarm after healthy windows.
    pub fn record_alarm_owner_review(
        &mut self,
        kind: AlarmKind,
        review_time_ms: u64,
    ) -> Result<AlarmTransition, ServiceOperationsError> {
        Ok(self.detector.record_owner_review(kind, review_time_ms)?)
    }

    /// Routes a detected incident and applies its mandatory containment immediately.
    pub fn route_incident(
        &mut self,
        trigger: IncidentTrigger,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        detected_ms: u64,
    ) -> Result<IncidentRouting, ServiceOperationsError> {
        self.incidents
            .route(trigger, incident_digest, scope_digest, detected_ms)
    }

    /// Routes an operations alarm only when the incident trigger is exact. For
    /// integrity-class alarms this method refuses automatic classification; the
    /// operator must supply the precise trigger through [`Self::route_incident`].
    pub fn route_alarm_incident(
        &mut self,
        kind: AlarmKind,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        detected_ms: u64,
    ) -> Result<IncidentRouting, ServiceOperationsError> {
        let trigger = match kind {
            AlarmKind::MissingSamples | AlarmKind::TelemetryUnavailable => {
                IncidentTrigger::LostTelemetry
            }
            AlarmKind::ReadinessFailed => IncidentTrigger::ServiceOutage,
            AlarmKind::UnexpectedFailureRate => IncidentTrigger::SustainedErrors,
            AlarmKind::CapacitySaturation | AlarmKind::FairProgressStarved => {
                IncidentTrigger::CapacityDegradation
            }
            AlarmKind::IntegrityViolation
            | AlarmKind::CrossScopeAccess
            | AlarmKind::ForkEvidence
            | AlarmKind::PurgeDeadlineMissed
            | AlarmKind::PurgeSafetyFloorViolation => {
                return Err(ServiceOperationsError::InvalidInput(
                    "explicit integrity trigger required",
                ));
            }
        };
        self.route_incident(trigger, incident_digest, scope_digest, detected_ms)
    }

    /// Classifies acknowledgement against the routed severity clock.
    pub fn acknowledge_incident(
        &self,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        acknowledged_ms: u64,
    ) -> Result<AcknowledgementOutcome, ServiceOperationsError> {
        let routing = self.incidents.routing(incident_digest, scope_digest)?;
        Ok(evaluate_acknowledgement(routing, acknowledged_ms)?)
    }

    /// Prepares a fixed-shape notification draft for an already routed incident.
    /// The result is always simulated-only; this adapter has no send operation.
    pub fn prepare_simulated_notification(
        &self,
        template: NotificationTemplate,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        recipient: SimulatedRecipient,
        created_ms: u64,
    ) -> Result<NotificationDraft, ServiceOperationsError> {
        let routing = self.incidents.routing(incident_digest, scope_digest)?;
        Ok(prepare_notification(
            template,
            routing.severity,
            incident_digest,
            scope_digest,
            recipient,
            created_ms,
        )?)
    }

    /// Authorizes bounded redacted incident-evidence access for a routed incident.
    pub fn authorize_incident_evidence(
        &self,
        permit: &IncidentEvidencePermit,
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        capability: IncidentEvidenceCapability,
        access_time_ms: u64,
        item_count: u32,
    ) -> Result<IncidentEvidenceAccessGrant, ServiceOperationsError> {
        self.incidents.routing(incident_digest, scope_digest)?;
        Ok(authorize_evidence_access(
            permit,
            &scope_digest,
            &incident_digest,
            capability,
            access_time_ms,
            item_count,
        )?)
    }

    /// Evaluates whether an unsafe read is frozen for a scope.
    pub fn evaluate_unsafe_read(
        &self,
        scope_digest: [u8; 48],
        time_ms: u64,
    ) -> Result<ScopedAccessDecision, ServiceOperationsError> {
        Ok(evaluate_unsafe_read(
            &self.incidents.freezes,
            &scope_digest,
            time_ms,
        )?)
    }

    /// Whether promotion is currently halted for a scope by a routed incident.
    pub fn promotion_halt_active(&self, scope_digest: [u8; 48]) -> bool {
        self.incidents.promotion_halts.contains(&scope_digest)
    }

    /// Validates dual recovery approval and lifts the matching freeze once.
    pub fn lift_write_freeze_with_dual_approval(
        &mut self,
        approvals: &[RecoveryApproval],
        incident_digest: [u8; 48],
        scope_digest: [u8; 48],
        recovery_plan_digest: [u8; 48],
        lift_time_ms: u64,
    ) -> Result<DualRecoveryApproval, ServiceOperationsError> {
        let dual = validate_dual_recovery_approvals(
            approvals,
            incident_digest,
            scope_digest,
            recovery_plan_digest,
            lift_time_ms,
        )?;
        let index = self
            .incidents
            .freezes
            .iter()
            .position(|freeze| {
                freeze.incident_digest == incident_digest
                    && freeze.scope_digest == scope_digest
                    && freeze.lifted_at_ms.is_none()
            })
            .ok_or(ServiceOperationsError::InvalidInput(
                "active write freeze absent",
            ))?;
        self.incidents.freezes[index] =
            lift_write_freeze(&self.incidents.freezes[index], &dual, lift_time_ms)?;
        Ok(dual)
    }

    /// Active alarms in deterministic kind order.
    pub fn active_alarms(&self) -> Vec<pqvcs_server_core::hosted_operations::ActiveAlarm> {
        self.detector.active_alarms()
    }
}
