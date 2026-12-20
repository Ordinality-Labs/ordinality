//! M8 recovery-coordinator and canary rollout controls.
//!
//! This module is the hosted-service composition point for the M8-2.7 local
//! control plane. Recovery execution itself stays inside the typed custody and
//! store ports supplied by the caller; this coordinator compares the resulting
//! independent evidence, keeps the recovered generation quarantined, requires
//! the ordered checklist plus dual approval before routing, and refuses stale
//! writer routing. The canary controller likewise evaluates evidence and abort
//! position without ever performing automatic promotion.
//!
//! All inputs are synthetic/local control facts. Nothing here opens external
//! admission, contacts a tenant, or claims live W3 qualification.

use std::error::Error;
use std::fmt;

use pqvcs_hosted_store::recovery::{
    quarantine_restore, IndependentRecoveryCustodian, PendingWorkReconciler,
    QuarantineRestoreReceipt, RecoveryError, RecoveryKeyCustody, RecoveryManifestAuthenticator,
    RecoveryStore, RestoreAccessControl, SafetyFloorAuthenticator,
};
use pqvcs_server_core::hosted_incident::{
    evaluate_promotion_control, evaluate_recovery_checklist, select_recovery_strategy,
    DeploymentCutoverState, ForwardRecoveryFacts, HostedIncidentError, PromotionControlDecision,
    PromotionDecision, PromotionStage, RecoveryApproval, RecoveryChecklistInput,
    RecoveryChecklistItem, RecoveryStrategy, RecoveryStrategyDecision, RecoverySwitchPermit,
    RolloutControlFacts,
};

/// Version identifier for the M8 service recovery-coordinator contract.
pub const SERVICE_RECOVERY_SCHEMA_VERSION: &str = "pqvcs-hosted-service-recovery/v1";
/// Maximum permitted interval from declared loss to independently verified readiness.
pub const MAX_RESTORE_RTO_MS: u64 = 3_600_000;

/// Fail-closed errors produced by the service recovery and rollout coordinators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRecoveryError {
    /// The sealed backup, independent custody or store recovery boundary failed.
    Recovery(RecoveryError),
    /// The incident, checklist, approval, promotion or rollback reducer failed.
    Incident(HostedIncidentError),
    /// A local coordinator input is internally inconsistent. The string is a static field name.
    InvalidInput(&'static str),
    /// Traffic is still quarantined or no recovered routing generation is active.
    TrafficQuarantined,
    /// Required independent evidence is absent or does not match the recovered facts.
    MissingEvidence(&'static str),
    /// A writer or worker presented stale routing, generation, pin or floor state.
    StaleRouting(&'static str),
    /// Activation or recovery state was requested twice or in the wrong order.
    ActivationConflict(&'static str),
}

impl ServiceRecoveryError {
    /// Stable machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Recovery(error) => error.code(),
            Self::Incident(error) => error.code(),
            Self::InvalidInput(_) => "ERR_M8_SERVICE_RECOVERY_INPUT",
            Self::TrafficQuarantined => "ERR_M8_RECOVERY_TRAFFIC_QUARANTINED",
            Self::MissingEvidence(_) => "ERR_M8_RECOVERY_MISSING_EVIDENCE",
            Self::StaleRouting(_) => "ERR_M8_RECOVERY_STALE_ROUTING",
            Self::ActivationConflict(_) => "ERR_M8_RECOVERY_ACTIVATION_CONFLICT",
        }
    }
}

impl fmt::Display for ServiceRecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recovery(error) => write!(f, "{}: {error}", self.code()),
            Self::Incident(error) => write!(f, "{}: {error}", self.code()),
            Self::InvalidInput(field) => write!(f, "{}: {}", self.code(), field),
            Self::TrafficQuarantined => f.write_str(self.code()),
            Self::MissingEvidence(field) => write!(f, "{}: {}", self.code(), field),
            Self::StaleRouting(field) => write!(f, "{}: {}", self.code(), field),
            Self::ActivationConflict(field) => write!(f, "{}: {}", self.code(), field),
        }
    }
}
impl Error for ServiceRecoveryError {}

impl From<RecoveryError> for ServiceRecoveryError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}
impl From<HostedIncidentError> for ServiceRecoveryError {
    fn from(error: HostedIncidentError) -> Self {
        Self::Incident(error)
    }
}

/// One typed restore job presented to the recovery coordinator.
#[derive(Debug, Clone, Copy)]
pub struct RestoreJob<'a> {
    /// Exact hosted scope digest recovered by the store/custody ports.
    pub scope: [u8; 48],
    /// Bounded restore operation identifier.
    pub restore_id: &'a [u8],
    /// Exact sealed snapshot manifest identifier.
    pub snapshot_id: [u8; 48],
}

/// Mutable and immutable recovery ports required for one quarantined restore.
pub struct RestorePorts<
    'a,
    S: ?Sized,
    K: ?Sized,
    M: ?Sized,
    C: ?Sized,
    F: ?Sized,
    A: ?Sized,
    R: ?Sized,
> {
    /// Scoped recovery store port.
    pub store: &'a mut S,
    /// Scoped key custody port.
    pub keys: &'a K,
    /// Snapshot manifest authentication port.
    pub manifest_auth: &'a M,
    /// Independent backup custodian port.
    pub custodian: &'a C,
    /// Independent safety-floor authentication port.
    pub floor_auth: &'a F,
    /// Current restore access-control decision port.
    pub access: &'a A,
    /// Service reducer that reconciles committed pending work without reissue.
    pub reconciler: &'a mut R,
}

/// Independent objectives the coordinator must compare after store replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryObjectives {
    /// Number of acknowledged subjects independently expected to be present.
    pub expected_acknowledged_subjects: u64,
    /// Number of pending intents independently expected to be discovered.
    pub expected_pending_intents: u64,
    /// Checked timestamp at which loss was declared.
    pub declared_loss_ms: u64,
    /// Checked timestamp at which independent readiness verification completed.
    pub readiness_verified_ms: u64,
    /// Writer floor before recovery. The recovery generation must move forward.
    pub pre_recovery_writer_fence: u64,
    /// Newest sequence independently acknowledged before the declared loss.
    pub latest_acknowledged_sequence: u64,
    /// Non-zero digest of independent readiness evidence at the pinned synthetic load.
    pub readiness_evidence_digest: [u8; 48],
    /// Whether client traffic was disabled before and during recovery.
    pub client_traffic_disabled: bool,
}

struct ObjectiveReconciler<'a, R: PendingWorkReconciler + ?Sized> {
    inner: &'a mut R,
    expected_acknowledged_subjects: u64,
    expected_pending_intents: u64,
}

impl<R: PendingWorkReconciler + ?Sized> PendingWorkReconciler for ObjectiveReconciler<'_, R> {
    fn reconcile_pending_work(
        &mut self,
        scope: &[u8; 48],
        snapshot_state: &[u8],
        journal_records: &[Vec<u8>],
    ) -> Result<pqvcs_hosted_store::recovery::ReconciliationEvidence, RecoveryError> {
        let evidence = self
            .inner
            .reconcile_pending_work(scope, snapshot_state, journal_records)?;
        if evidence.acknowledged_subjects != self.expected_acknowledged_subjects {
            return Err(RecoveryError::RestoreCheckFailed(
                "acknowledged-subject-comparison",
            ));
        }
        if evidence.pending_intents != self.expected_pending_intents {
            return Err(RecoveryError::RestoreCheckFailed(
                "pending-intent-inventory",
            ));
        }
        if evidence.reconciled_pending != evidence.pending_intents {
            return Err(RecoveryError::RestoreCheckFailed(
                "pending-intent-reconciliation",
            ));
        }
        Ok(evidence)
    }
}

/// A restore that passed custody, floor, reconciliation and timing comparison.
/// It remains quarantined until a separate dual-approved manual routing switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatedRestore {
    /// Store recovery receipt produced only after independent floor comparison.
    pub receipt: QuarantineRestoreReceipt,
    /// Measured interval from declared loss to independently verified readiness.
    pub elapsed_ms: u64,
    /// Recovered sequence minus the newest independently acknowledged sequence.
    pub acknowledged_sequence_gap: u64,
    /// Whether the underlying independent floor comparison completed. Always true.
    pub independent_floors_compared: bool,
    /// Whether the acknowledged-subject comparison had zero misses. Always true.
    pub zero_missing_acknowledged_effects: bool,
    /// Whether traffic remains quarantined after this restore. Always true.
    pub traffic_quarantined: bool,
}

/// Exact routing pin for one recovered or activated writer generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingPin {
    /// Monotonic routing generation.
    pub generation: u64,
    /// Durable writer floor associated with that generation.
    pub writer_floor: u64,
    /// Digest of the authorized reader/writer pin for this generation.
    pub authorized_pin_digest: [u8; 48],
}

fn validate_routing_pin(pin: &RoutingPin) -> Result<(), ServiceRecoveryError> {
    if pin.generation == 0 {
        return Err(ServiceRecoveryError::InvalidInput("routing generation"));
    }
    if pin.writer_floor == 0 {
        return Err(ServiceRecoveryError::InvalidInput("routing writer floor"));
    }
    if pin.authorized_pin_digest.iter().all(|byte| *byte == 0) {
        return Err(ServiceRecoveryError::InvalidInput("routing pin digest"));
    }
    Ok(())
}

fn require_current_routing(
    active: &RoutingPin,
    offered: &RoutingPin,
) -> Result<(), ServiceRecoveryError> {
    if offered.generation != active.generation {
        return Err(ServiceRecoveryError::StaleRouting("generation"));
    }
    if offered.writer_floor != active.writer_floor {
        return Err(ServiceRecoveryError::StaleRouting("writer-floor"));
    }
    if offered.authorized_pin_digest != active.authorized_pin_digest {
        return Err(ServiceRecoveryError::StaleRouting("authorized-pin"));
    }
    Ok(())
}

/// Recovery coordinator owning quarantine, evidence comparison, dual-approved
/// manual routing activation and stale-routing refusal for one scope/incident.
#[derive(Debug, Clone)]
pub struct RecoveryCoordinator {
    scope_digest: [u8; 48],
    incident_digest: [u8; 48],
    recovery_plan_digest: [u8; 48],
    restore: Option<CoordinatedRestore>,
    restore_objectives: Option<RecoveryObjectives>,
    switch_permit: Option<RecoverySwitchPermit>,
    routing: Option<RoutingPin>,
}

impl RecoveryCoordinator {
    /// Starts one scope in recovery quarantine. Client traffic is disabled by construction.
    pub fn new(
        scope_digest: [u8; 48],
        incident_digest: [u8; 48],
        recovery_plan_digest: [u8; 48],
    ) -> Result<Self, ServiceRecoveryError> {
        for (digest, field) in [
            (scope_digest, "scope digest"),
            (incident_digest, "incident digest"),
            (recovery_plan_digest, "recovery plan digest"),
        ] {
            if digest.iter().all(|byte| *byte == 0) {
                return Err(ServiceRecoveryError::InvalidInput(field));
            }
        }
        Ok(Self {
            scope_digest,
            incident_digest,
            recovery_plan_digest,
            restore: None,
            restore_objectives: None,
            switch_permit: None,
            routing: None,
        })
    }

    /// Executes the sealed-store quarantined restore and compares independent objectives.
    ///
    /// The store layer performs the byte-exact snapshot/journal comparison,
    /// authenticated safety-floor comparison and scoped-key checks. This method adds
    /// the service-level zero-RPO, exactly reconciled pending intent, forward writer
    /// floor and sixty-minute objective checks. A failure leaves no coordinator
    /// restore receipt and never enables traffic.
    #[allow(clippy::too_many_lines)]
    pub fn recover_in_quarantine<S, K, M, C, F, A, R>(
        &mut self,
        job: RestoreJob<'_>,
        objectives: RecoveryObjectives,
        ports: RestorePorts<'_, S, K, M, C, F, A, R>,
    ) -> Result<CoordinatedRestore, ServiceRecoveryError>
    where
        S: RecoveryStore + ?Sized,
        K: RecoveryKeyCustody + ?Sized,
        M: RecoveryManifestAuthenticator + ?Sized,
        C: IndependentRecoveryCustodian + ?Sized,
        F: SafetyFloorAuthenticator + ?Sized,
        A: RestoreAccessControl + ?Sized,
        R: PendingWorkReconciler + ?Sized,
    {
        if self.routing.is_some() {
            return Err(ServiceRecoveryError::ActivationConflict(
                "restore after routing activation",
            ));
        }
        if let Some(existing) = &self.restore {
            if job.restore_id == existing.receipt.restore_id
                && job.snapshot_id == existing.receipt.snapshot_id
            {
                if self.restore_objectives != Some(objectives) {
                    return Err(ServiceRecoveryError::ActivationConflict(
                        "restore objectives changed",
                    ));
                }
                return Ok(existing.clone());
            }
            return Err(ServiceRecoveryError::ActivationConflict(
                "concurrent restore generation",
            ));
        }
        if job.scope != self.scope_digest {
            return Err(ServiceRecoveryError::InvalidInput("scope binding"));
        }
        if objectives
            .readiness_evidence_digest
            .iter()
            .all(|byte| *byte == 0)
        {
            return Err(ServiceRecoveryError::MissingEvidence(
                "independent-readiness-evidence",
            ));
        }
        if !objectives.client_traffic_disabled {
            return Err(ServiceRecoveryError::MissingEvidence(
                "quarantine-client-traffic",
            ));
        }
        if objectives.declared_loss_ms == 0
            || objectives.readiness_verified_ms < objectives.declared_loss_ms
        {
            return Err(ServiceRecoveryError::InvalidInput("recovery timing"));
        }
        let elapsed_ms = objectives
            .readiness_verified_ms
            .checked_sub(objectives.declared_loss_ms)
            .ok_or(ServiceRecoveryError::InvalidInput("recovery timing"))?;
        if elapsed_ms > MAX_RESTORE_RTO_MS {
            return Err(ServiceRecoveryError::MissingEvidence("rto-objective"));
        }

        let mut objective_reconciler = ObjectiveReconciler {
            inner: ports.reconciler,
            expected_acknowledged_subjects: objectives.expected_acknowledged_subjects,
            expected_pending_intents: objectives.expected_pending_intents,
        };
        let receipt = quarantine_restore(
            &job.scope,
            job.restore_id,
            &job.snapshot_id,
            ports.store,
            ports.keys,
            ports.manifest_auth,
            ports.custodian,
            ports.floor_auth,
            ports.access,
            &mut objective_reconciler,
        )?;
        if receipt.acknowledged_subjects != objectives.expected_acknowledged_subjects
            || receipt.pending_intents != objectives.expected_pending_intents
            || receipt.reconciled_pending != receipt.pending_intents
        {
            return Err(ServiceRecoveryError::Recovery(
                RecoveryError::RestoreCheckFailed("service-objective-receipt"),
            ));
        }
        if receipt.sequence < objectives.latest_acknowledged_sequence {
            return Err(ServiceRecoveryError::MissingEvidence(
                "acknowledged-sequence-coverage",
            ));
        }
        let acknowledged_sequence_gap = receipt
            .sequence
            .checked_sub(objectives.latest_acknowledged_sequence)
            .ok_or(ServiceRecoveryError::InvalidInput("acknowledged sequence"))?;
        if receipt.fence <= objectives.pre_recovery_writer_fence {
            return Err(ServiceRecoveryError::MissingEvidence(
                "writer-floor-forward",
            ));
        }

        let restore = CoordinatedRestore {
            receipt,
            elapsed_ms,
            acknowledged_sequence_gap,
            independent_floors_compared: true,
            zero_missing_acknowledged_effects: true,
            traffic_quarantined: true,
        };
        self.restore = Some(restore.clone());
        self.restore_objectives = Some(objectives);
        Ok(restore)
    }

    /// Evaluates the ordered recovery checklist and exactly two independent approvals.
    /// The permit is only a manual decision input; it performs no routing switch.
    pub fn evaluate_routing_switch(
        &mut self,
        items: &[RecoveryChecklistItem],
        approvals: &[RecoveryApproval],
        old_writers_fenced: bool,
        client_traffic_disabled: bool,
        evaluation_time_ms: u64,
    ) -> Result<RecoverySwitchPermit, ServiceRecoveryError> {
        if self.restore.is_none() {
            return Err(ServiceRecoveryError::MissingEvidence("quarantined-restore"));
        }
        let permit = evaluate_recovery_checklist(RecoveryChecklistInput {
            items,
            scope_digest: self.scope_digest,
            incident_digest: self.incident_digest,
            recovery_plan_digest: self.recovery_plan_digest,
            dual_approvals: approvals,
            old_writers_fenced,
            client_traffic_disabled,
            evaluation_time_ms,
        })?;
        self.switch_permit = Some(permit);
        Ok(permit)
    }

    /// Activates recovered routing once using a permit previously produced by this coordinator.
    /// Activation is manual, generation-forward and never automatic.
    pub fn activate_recovered_routing(
        &mut self,
        permit: &RecoverySwitchPermit,
        authorized_pin_digest: [u8; 48],
        activation_time_ms: u64,
    ) -> Result<RoutingPin, ServiceRecoveryError> {
        if self.routing.is_some() {
            return Err(ServiceRecoveryError::ActivationConflict(
                "duplicate routing activation",
            ));
        }
        let Some(restore) = &self.restore else {
            return Err(ServiceRecoveryError::MissingEvidence("quarantined-restore"));
        };
        let Some(expected_permit) = self.switch_permit else {
            return Err(ServiceRecoveryError::MissingEvidence(
                "routing-switch-evaluation",
            ));
        };
        if expected_permit != *permit
            || permit.scope_digest != self.scope_digest
            || permit.incident_digest != self.incident_digest
            || permit.recovery_plan_digest != self.recovery_plan_digest
        {
            return Err(ServiceRecoveryError::Incident(
                HostedIncidentError::ApprovalMismatch("routing switch permit"),
            ));
        }
        if activation_time_ms == 0
            || activation_time_ms < permit.dual_approval.approved_at_ms
            || activation_time_ms >= permit.dual_approval.valid_until_ms
        {
            return Err(ServiceRecoveryError::Incident(
                HostedIncidentError::MissingApproval("expired recovery approval"),
            ));
        }
        let routing = RoutingPin {
            generation: restore.receipt.fence,
            writer_floor: restore.receipt.fence,
            authorized_pin_digest,
        };
        validate_routing_pin(&routing)?;
        self.routing = Some(routing);
        Ok(routing)
    }

    /// Admits a write only when worker routing exactly matches the active recovered generation.
    pub fn admit_write(
        &self,
        offered: RoutingPin,
        time_ms: u64,
    ) -> Result<(), ServiceRecoveryError> {
        if time_ms == 0 {
            return Err(ServiceRecoveryError::InvalidInput("routing time"));
        }
        validate_routing_pin(&offered)?;
        let Some(active) = self.routing else {
            return Err(ServiceRecoveryError::TrafficQuarantined);
        };
        require_current_routing(&active, &offered)
    }

    /// Whether traffic is still quarantined because no dual-approved routing is active.
    pub const fn traffic_quarantined(&self) -> bool {
        self.routing.is_none()
    }

    /// Last coordinated quarantined restore, when one passed all checks.
    pub const fn restore(&self) -> Option<&CoordinatedRestore> {
        self.restore.as_ref()
    }

    /// Active recovered routing pin, when manually activated.
    pub const fn routing(&self) -> Option<&RoutingPin> {
        self.routing.as_ref()
    }
}

/// Receipt for one manual canary activation commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanaryActivationReceipt {
    /// New active routing generation.
    pub routing: RoutingPin,
    /// Non-zero digest of the manual activation approval evidence.
    pub manual_activation_digest: [u8; 48],
    /// Checked activation timestamp.
    pub activated_ms: u64,
    /// Whether automatic promotion occurred. Always false.
    pub automatic_promotion: bool,
}

/// Stateful local canary rollout controller. It evaluates readers-first evidence,
/// halts on missing evidence, selects the correct abort side of activation and
/// fences stale writers after the activation commit.
#[derive(Debug, Clone)]
pub struct CanaryRolloutController {
    cutover: DeploymentCutoverState,
    routing: Option<RoutingPin>,
}

impl Default for CanaryRolloutController {
    fn default() -> Self {
        Self::new()
    }
}

impl CanaryRolloutController {
    /// Starts before the successor activation commit.
    pub const fn new() -> Self {
        Self {
            cutover: DeploymentCutoverState::BeforeSuccessorCommit,
            routing: None,
        }
    }

    /// Evaluates one promotion stage through the pinned evidence reducer.
    pub fn evaluate_stage(
        &self,
        stage: PromotionStage,
        facts: &RolloutControlFacts,
    ) -> Result<PromotionControlDecision, ServiceRecoveryError> {
        Ok(evaluate_promotion_control(stage, facts)?)
    }

    /// Commits activation once after freshly re-evaluating the exact current
    /// activation-stage facts and receiving non-zero manual approval evidence.
    pub fn activate(
        &mut self,
        facts: &RolloutControlFacts,
        manual_activation_digest: [u8; 48],
        routing: RoutingPin,
        activation_time_ms: u64,
    ) -> Result<CanaryActivationReceipt, ServiceRecoveryError> {
        if self.cutover == DeploymentCutoverState::AfterSuccessorCommit || self.routing.is_some() {
            return Err(ServiceRecoveryError::ActivationConflict(
                "duplicate canary activation",
            ));
        }
        let decision = evaluate_promotion_control(PromotionStage::Activation, facts)?;
        if decision.decision != PromotionDecision::ManualApprovalRequired
            || decision.automatic_promotion
        {
            return Err(ServiceRecoveryError::Incident(
                HostedIncidentError::MissingApproval("manual activation decision"),
            ));
        }
        if manual_activation_digest.iter().all(|byte| *byte == 0) {
            return Err(ServiceRecoveryError::Incident(
                HostedIncidentError::MissingApproval("manual activation digest"),
            ));
        }
        if activation_time_ms == 0 {
            return Err(ServiceRecoveryError::InvalidInput("activation time"));
        }
        validate_routing_pin(&routing)?;
        self.cutover = DeploymentCutoverState::AfterSuccessorCommit;
        self.routing = Some(routing);
        Ok(CanaryActivationReceipt {
            routing,
            manual_activation_digest,
            activated_ms: activation_time_ms,
            automatic_promotion: false,
        })
    }

    /// Selects the only permissible recovery strategy at the current side of activation.
    pub fn abort(
        &self,
        strategy: RecoveryStrategy,
        facts: &ForwardRecoveryFacts,
    ) -> Result<RecoveryStrategyDecision, ServiceRecoveryError> {
        Ok(select_recovery_strategy(self.cutover, strategy, facts)?)
    }

    /// Admits a writer only when its generation, durable floor and authorized pin
    /// exactly match the post-activation routing state.
    pub fn admit_write(
        &self,
        offered: RoutingPin,
        time_ms: u64,
    ) -> Result<(), ServiceRecoveryError> {
        if time_ms == 0 {
            return Err(ServiceRecoveryError::InvalidInput("routing time"));
        }
        validate_routing_pin(&offered)?;
        let Some(active) = self.routing else {
            return Err(ServiceRecoveryError::TrafficQuarantined);
        };
        require_current_routing(&active, &offered)
    }

    /// Current position relative to the successor commit fence.
    pub const fn cutover_state(&self) -> DeploymentCutoverState {
        self.cutover
    }

    /// Active post-activation routing, when committed.
    pub const fn routing(&self) -> Option<&RoutingPin> {
        self.routing.as_ref()
    }
}
