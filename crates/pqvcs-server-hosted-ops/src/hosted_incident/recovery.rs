use crate::hosted_operations::AlertSeverity;

use super::containment::{
    validate_dual_recovery_approvals, DualRecoveryApproval, RecoveryApproval,
};
use super::routing::{
    evaluate_acknowledgement, require_nonzero16, require_nonzero48, AcknowledgementOutcome,
    HostedIncidentError, IncidentRouting,
};
use super::RECOVERY_CHECKLIST_STEP_COUNT;

/// Fixed promotion halt reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionHaltReason {
    /// Integrity failure or SEV1 evidence is present.
    IntegrityFailure,
    /// An alert is active.
    ActiveAlert,
    /// Required evidence is missing for the evaluated stage.
    MissingEvidence(&'static str),
    /// Required evidence is present but failed.
    FailedEvidence(&'static str),
    /// A declared target was missed.
    MissedTarget,
}

impl PromotionHaltReason {
    /// Stable machine-readable reason identifier.
    pub const fn id(&self) -> &'static str {
        match self {
            Self::IntegrityFailure => "integrity-failure",
            Self::ActiveAlert => "active-alert",
            Self::MissingEvidence(_) => "missing-evidence",
            Self::FailedEvidence(_) => "failed-evidence",
            Self::MissedTarget => "missed-target",
        }
    }
}

/// Tri-state evidence observation. Missing is distinct from failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceState {
    /// Evidence exists and satisfies the control.
    Present,
    /// Evidence is absent or unknown.
    Missing,
    /// Evidence exists and does not satisfy the control.
    Failed,
}

/// Rollout stage being evaluated. Ordering is significant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromotionStage {
    /// Readers are deployed first with no side effects.
    Readers,
    /// Shadow reads execute after reader/capability/schema/backup evidence.
    ShadowReads,
    /// One synthetic canary target executes after shadow reads.
    Canary,
    /// Final manual activation decision after hold, comparison and exit rehearsal.
    Activation,
}

/// Evidence facts for promotion control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RolloutControlFacts {
    /// Readers were deployed before writers.
    pub readers_first: EvidenceState,
    /// Negotiated capabilities match the required floor.
    pub negotiated_capabilities: EvidenceState,
    /// Schema floor matches the release pin.
    pub schema_floor: EvidenceState,
    /// Verified backup evidence exists before mutation-capable rollout.
    pub verified_backup: EvidenceState,
    /// Digest of verified backup evidence.
    pub backup_digest: [u8; 48],
    /// Shadow reads completed without side effects.
    pub shadow_reads: EvidenceState,
    /// Synthetic canary passed within its qualification window.
    pub synthetic_canary: EvidenceState,
    /// Digest of synthetic canary evidence.
    pub canary_evidence_digest: [u8; 48],
    /// Canary/control comparison passed.
    pub control_comparison: EvidenceState,
    /// Exit was rehearsed on the candidate state.
    pub exit_rehearsal: EvidenceState,
    /// Digest of exit rehearsal evidence.
    pub exit_rehearsal_digest: [u8; 48],
    /// Required hold/qualification window elapsed.
    pub qualification_window: EvidenceState,
    /// Declared measurement target was met.
    pub target_met: EvidenceState,
    /// Integrity failure evidence exists.
    pub integrity_failure: bool,
    /// Active alert, when any.
    pub active_alert: Option<AlertSeverity>,
}

/// Decision class returned by promotion control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionDecision {
    /// All evaluated evidence is present, but a human/manual approval is still required.
    ManualApprovalRequired,
    /// Rollout is halted; no automatic or manual promotion may proceed.
    Halt(PromotionHaltReason),
}

/// Promotion-control result. `automatic_promotion` is always false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromotionControlDecision {
    /// Stage evaluated.
    pub stage: PromotionStage,
    /// Control decision.
    pub decision: PromotionDecision,
    /// Whether automatic promotion occurred or is permitted. Always false.
    pub automatic_promotion: bool,
}

fn validate_rollout_digests(facts: &RolloutControlFacts) -> Result<(), HostedIncidentError> {
    if facts.verified_backup == EvidenceState::Present {
        require_nonzero48(&facts.backup_digest, "verified backup digest")?;
    }
    if facts.synthetic_canary == EvidenceState::Present {
        require_nonzero48(&facts.canary_evidence_digest, "canary evidence digest")?;
    }
    if facts.exit_rehearsal == EvidenceState::Present {
        require_nonzero48(&facts.exit_rehearsal_digest, "exit rehearsal digest")?;
    }
    if facts.active_alert == Some(AlertSeverity::None) {
        return Err(HostedIncidentError::InvalidInput("active alert severity"));
    }
    Ok(())
}

/// Evaluates rollout promotion control for one stage without performing promotion.
pub fn evaluate_promotion_control(
    stage: PromotionStage,
    facts: &RolloutControlFacts,
) -> Result<PromotionControlDecision, HostedIncidentError> {
    validate_rollout_digests(facts)?;
    if facts.integrity_failure || facts.active_alert == Some(AlertSeverity::Sev1) {
        return Ok(PromotionControlDecision {
            stage,
            decision: PromotionDecision::Halt(PromotionHaltReason::IntegrityFailure),
            automatic_promotion: false,
        });
    }
    if facts.active_alert.is_some() {
        return Ok(PromotionControlDecision {
            stage,
            decision: PromotionDecision::Halt(PromotionHaltReason::ActiveAlert),
            automatic_promotion: false,
        });
    }

    let mut checks: Vec<(&'static str, EvidenceState, bool)> = vec![
        ("readers-first", facts.readers_first, false),
        (
            "negotiated-capabilities",
            facts.negotiated_capabilities,
            false,
        ),
        ("schema-floor", facts.schema_floor, false),
        ("verified-backup", facts.verified_backup, false),
    ];
    if stage >= PromotionStage::ShadowReads {
        checks.push(("shadow-reads", facts.shadow_reads, false));
    }
    if stage >= PromotionStage::Canary {
        checks.push(("synthetic-canary", facts.synthetic_canary, false));
        checks.push(("target-met", facts.target_met, true));
    }
    if stage == PromotionStage::Activation {
        checks.push(("control-comparison", facts.control_comparison, false));
        checks.push(("exit-rehearsal", facts.exit_rehearsal, false));
        checks.push(("qualification-window", facts.qualification_window, false));
    }

    for (field, state, is_target) in checks {
        match state {
            EvidenceState::Present => {}
            EvidenceState::Missing => {
                return Ok(PromotionControlDecision {
                    stage,
                    decision: PromotionDecision::Halt(PromotionHaltReason::MissingEvidence(field)),
                    automatic_promotion: false,
                });
            }
            EvidenceState::Failed => {
                let reason = if is_target {
                    PromotionHaltReason::MissedTarget
                } else {
                    PromotionHaltReason::FailedEvidence(field)
                };
                return Ok(PromotionControlDecision {
                    stage,
                    decision: PromotionDecision::Halt(reason),
                    automatic_promotion: false,
                });
            }
        }
    }

    Ok(PromotionControlDecision {
        stage,
        decision: PromotionDecision::ManualApprovalRequired,
        automatic_promotion: false,
    })
}

/// Deployment position relative to the successor commit fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentCutoverState {
    /// No successor writer commit has occurred; compatible binary rollback may be safe.
    BeforeSuccessorCommit,
    /// A successor commit has occurred; legacy writers must remain fenced.
    AfterSuccessorCommit,
}

/// Requested recovery strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryStrategy {
    /// Roll back compatible binaries while retaining data and writer fences.
    CompatibleBinaryRollback,
    /// Recover forward with a compatible reader/writer and authorized pins.
    ForwardRecovery,
    /// Roll back or rewrite history. This is always prohibited.
    HistoryRollback,
}

/// Facts required to permit forward recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardRecoveryFacts {
    /// Legacy writers are fenced durably.
    pub legacy_writers_fenced: bool,
    /// Candidate reader/writer is compatible with the successor state.
    pub compatible_reader_writer: bool,
    /// Data and writer fences are retained.
    pub data_and_fences_retained: bool,
    /// New authorized pin digest after rotation or successor commit.
    pub new_authorized_pin_digest: [u8; 48],
    /// Durable writer-fence digest.
    pub writer_fence_digest: [u8; 48],
}

/// Recovery-strategy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStrategyDecision {
    /// Compatible binary rollback is permitted only before successor commit.
    CompatibleRollbackPermitted,
    /// Forward-only recovery is permitted with fences and authorized pins.
    ForwardRecoveryPermitted,
}

/// Selects a rollback or forward-recovery strategy without touching history.
pub fn select_recovery_strategy(
    cutover: DeploymentCutoverState,
    strategy: RecoveryStrategy,
    facts: &ForwardRecoveryFacts,
) -> Result<RecoveryStrategyDecision, HostedIncidentError> {
    if strategy == RecoveryStrategy::HistoryRollback {
        return Err(HostedIncidentError::DestructiveRollback);
    }
    if !facts.data_and_fences_retained {
        return Err(HostedIncidentError::RecoveryIncomplete(
            "data and fence retention",
        ));
    }
    match (cutover, strategy) {
        (
            DeploymentCutoverState::BeforeSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
        ) => Ok(RecoveryStrategyDecision::CompatibleRollbackPermitted),
        (
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
        ) => Err(HostedIncidentError::RollbackAfterSuccessorCommit),
        (_, RecoveryStrategy::ForwardRecovery) => {
            if !facts.legacy_writers_fenced || !facts.compatible_reader_writer {
                return Err(HostedIncidentError::RecoveryIncomplete(
                    "forward recovery fence or compatibility",
                ));
            }
            require_nonzero48(
                &facts.new_authorized_pin_digest,
                "new authorized pin digest",
            )?;
            require_nonzero48(&facts.writer_fence_digest, "writer fence digest")?;
            Ok(RecoveryStrategyDecision::ForwardRecoveryPermitted)
        }
        (_, RecoveryStrategy::HistoryRollback) => Err(HostedIncidentError::DestructiveRollback),
    }
}

/// Ordered recovery-checklist step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryChecklistStep {
    /// Restore is quarantined with client traffic disabled.
    QuarantineNoTraffic,
    /// Snapshot manifest bytes, schema, scope, sequence and digests verify.
    VerifyManifest,
    /// Required scoped keys are available under separate custody.
    VerifyKeys,
    /// Snapshot and journal continuity cover independent safety floors.
    VerifyContinuityCoverage,
    /// Ordered committed journal is replayed exactly once.
    ReplayJournal,
    /// Current terms, grants, expiry, revocation and tombstones are reapplied.
    ReapplyTermsGrantsTombstones,
    /// Derived indexes are rebuilt from committed state.
    RebuildDerivedIndexes,
    /// Pending intents are reconciled to exact outcomes.
    ReconcilePendingIntents,
    /// Acknowledged subjects are compared without silent loss.
    CompareAcknowledgedSubjects,
    /// Sample exports are reverified offline.
    VerifySampleExportsOffline,
    /// A fresh live witness check succeeds before protected writes.
    FreshWitnessCheck,
    /// Independent safety floors and writer fences match or refuse restore.
    IndependentSafetyFloors,
}

impl RecoveryChecklistStep {
    /// Every required pre-switch step in exact order.
    pub const fn all() -> [Self; RECOVERY_CHECKLIST_STEP_COUNT] {
        [
            Self::QuarantineNoTraffic,
            Self::VerifyManifest,
            Self::VerifyKeys,
            Self::VerifyContinuityCoverage,
            Self::ReplayJournal,
            Self::ReapplyTermsGrantsTombstones,
            Self::RebuildDerivedIndexes,
            Self::ReconcilePendingIntents,
            Self::CompareAcknowledgedSubjects,
            Self::VerifySampleExportsOffline,
            Self::FreshWitnessCheck,
            Self::IndependentSafetyFloors,
        ]
    }

    /// Stable machine-readable step identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::QuarantineNoTraffic => "quarantine-no-traffic",
            Self::VerifyManifest => "verify-manifest",
            Self::VerifyKeys => "verify-keys",
            Self::VerifyContinuityCoverage => "verify-continuity-coverage",
            Self::ReplayJournal => "replay-journal",
            Self::ReapplyTermsGrantsTombstones => "reapply-terms-grants-tombstones",
            Self::RebuildDerivedIndexes => "rebuild-derived-indexes",
            Self::ReconcilePendingIntents => "reconcile-pending-intents",
            Self::CompareAcknowledgedSubjects => "compare-acknowledged-subjects",
            Self::VerifySampleExportsOffline => "verify-sample-exports-offline",
            Self::FreshWitnessCheck => "fresh-witness-check",
            Self::IndependentSafetyFloors => "independent-safety-floors",
        }
    }
}

/// State of one recovery-checklist item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChecklistItemStatus {
    /// Item completed with non-zero evidence.
    Complete,
    /// Item evidence is absent or unknown.
    Missing,
    /// Item evidence exists and failed verification.
    Failed,
}

/// One evidenced recovery-checklist item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryChecklistItem {
    /// Fixed step.
    pub step: RecoveryChecklistStep,
    /// Completion status.
    pub status: ChecklistItemStatus,
    /// Completion timestamp.
    pub completed_ms: u64,
    /// Non-zero digest of independently checkable evidence when complete.
    pub evidence_digest: [u8; 48],
}

/// Input for recovery-checklist evaluation.
#[derive(Debug, Clone, Copy)]
pub struct RecoveryChecklistInput<'a> {
    /// Checklist rows in claimed order.
    pub items: &'a [RecoveryChecklistItem],
    /// Scope being restored.
    pub scope_digest: [u8; 48],
    /// Incident being recovered.
    pub incident_digest: [u8; 48],
    /// Exact recovery plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Dual approval facts.
    pub dual_approvals: &'a [RecoveryApproval],
    /// Whether old writers are durably fenced.
    pub old_writers_fenced: bool,
    /// Whether client traffic is disabled in quarantine.
    pub client_traffic_disabled: bool,
    /// Evaluation time.
    pub evaluation_time_ms: u64,
}

/// Permit to perform the final atomic routing switch manually.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoverySwitchPermit {
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Recovery-plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Validated dual approval.
    pub dual_approval: DualRecoveryApproval,
    /// Whether the routing switch is automatic. Always false.
    pub automatic_switch: bool,
}

/// Evaluates the ordered recovery checklist and dual approval before routing.
pub fn evaluate_recovery_checklist(
    input: RecoveryChecklistInput<'_>,
) -> Result<RecoverySwitchPermit, HostedIncidentError> {
    require_nonzero48(&input.scope_digest, "recovery scope digest")?;
    require_nonzero48(&input.incident_digest, "recovery incident digest")?;
    require_nonzero48(&input.recovery_plan_digest, "recovery plan digest")?;
    if input.items.len() != RECOVERY_CHECKLIST_STEP_COUNT {
        return Err(HostedIncidentError::RecoveryIncomplete(
            "checklist item count",
        ));
    }
    if !input.old_writers_fenced {
        return Err(HostedIncidentError::RecoveryIncomplete("old writer fence"));
    }
    if !input.client_traffic_disabled {
        return Err(HostedIncidentError::RecoveryIncomplete(
            "quarantine client traffic",
        ));
    }
    let mut previous_ms = 0u64;
    for (index, item) in input.items.iter().enumerate() {
        let Some(expected) = RecoveryChecklistStep::all().get(index).copied() else {
            return Err(HostedIncidentError::RecoveryIncomplete(
                "checklist step index",
            ));
        };
        if item.step != expected {
            return Err(HostedIncidentError::RecoveryIncomplete(
                "checklist step order",
            ));
        }
        if item.status != ChecklistItemStatus::Complete {
            return Err(HostedIncidentError::RecoveryIncomplete(item.step.id()));
        }
        require_nonzero48(&item.evidence_digest, item.step.id())?;
        if item.completed_ms == 0 || item.completed_ms < previous_ms {
            return Err(HostedIncidentError::TimelineOrder("recovery checklist"));
        }
        previous_ms = item.completed_ms;
    }
    let dual_approval = validate_dual_recovery_approvals(
        input.dual_approvals,
        input.incident_digest,
        input.scope_digest,
        input.recovery_plan_digest,
        input.evaluation_time_ms,
    )?;
    Ok(RecoverySwitchPermit {
        scope_digest: input.scope_digest,
        incident_digest: input.incident_digest,
        recovery_plan_digest: input.recovery_plan_digest,
        dual_approval,
        automatic_switch: false,
    })
}

/// Timestamped incident lifecycle used by the drill record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentTimeline {
    /// Detection timestamp.
    pub detected_ms: u64,
    /// Acknowledgement timestamp.
    pub acknowledged_ms: u64,
    /// Containment completion timestamp.
    pub contained_ms: u64,
    /// First authorized evidence-access timestamp.
    pub evidence_access_ms: u64,
    /// Escalation timestamp, when escalation occurred.
    pub escalated_ms: Option<u64>,
    /// Notification-decision timestamp.
    pub notification_decision_ms: u64,
    /// Recovery or corrective-mitigation start timestamp.
    pub recovery_started_ms: u64,
    /// Recovery or corrective-mitigation completion timestamp.
    pub recovery_completed_ms: u64,
    /// Owner-review timestamp.
    pub owner_review_ms: u64,
    /// Closure timestamp.
    pub closed_ms: u64,
}

/// Post-incident review evidence required before closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostIncidentReview {
    /// Digest of root-cause analysis.
    pub root_cause_digest: [u8; 48],
    /// Pseudonymous corrective-action owner.
    pub corrective_owner_alias: [u8; 16],
    /// Digest of corrective-action record.
    pub corrective_action_digest: [u8; 48],
    /// Digest of retest evidence.
    pub retest_digest: [u8; 48],
    /// Pseudonymous independent owner reviewer.
    pub reviewer_alias: [u8; 16],
}

/// Closed incident record accepted by the reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentClosure {
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Severity.
    pub severity: AlertSeverity,
    /// Closure timestamp.
    pub closed_ms: u64,
    /// Whether owner review participated. Always true for an accepted closure.
    pub owner_reviewed: bool,
}

/// Validates the timestamped drill lifecycle and post-incident review for closure.
pub fn evaluate_incident_closure(
    routing: &IncidentRouting,
    timeline: &IncidentTimeline,
    review: &PostIncidentReview,
) -> Result<IncidentClosure, HostedIncidentError> {
    if timeline.detected_ms != routing.detected_ms {
        return Err(HostedIncidentError::TimelineOrder("detection binding"));
    }
    let required_times = [
        timeline.acknowledged_ms,
        timeline.contained_ms,
        timeline.evidence_access_ms,
        timeline.notification_decision_ms,
        timeline.recovery_started_ms,
        timeline.recovery_completed_ms,
        timeline.owner_review_ms,
        timeline.closed_ms,
    ];
    if required_times.contains(&0) {
        return Err(HostedIncidentError::TimelineOrder(
            "required timestamp missing",
        ));
    }
    if timeline.acknowledged_ms < timeline.detected_ms
        || timeline.contained_ms < timeline.detected_ms
        || timeline.evidence_access_ms < timeline.detected_ms
        || timeline.notification_decision_ms < timeline.detected_ms
        || timeline.recovery_started_ms < timeline.contained_ms
        || timeline.recovery_completed_ms < timeline.recovery_started_ms
        || timeline.owner_review_ms < timeline.recovery_completed_ms
        || timeline.closed_ms < timeline.owner_review_ms
    {
        return Err(HostedIncidentError::TimelineOrder(
            "incident lifecycle regression",
        ));
    }
    match evaluate_acknowledgement(routing, timeline.acknowledged_ms)? {
        AcknowledgementOutcome::Timely => {}
        AcknowledgementOutcome::LateEscalationRequired => {
            let Some(escalated_ms) = timeline.escalated_ms else {
                return Err(HostedIncidentError::TimelineOrder(
                    "late acknowledgement escalation",
                ));
            };
            if escalated_ms < routing.escalation_due_ms {
                return Err(HostedIncidentError::TimelineOrder(
                    "premature escalation evidence",
                ));
            }
        }
    }
    if timeline.notification_decision_ms > routing.notification_decision_due_ms {
        return Err(HostedIncidentError::TimelineOrder(
            "notification decision deadline",
        ));
    }
    require_nonzero48(&review.root_cause_digest, "root cause digest")?;
    require_nonzero48(&review.corrective_action_digest, "corrective action digest")?;
    require_nonzero48(&review.retest_digest, "retest digest")?;
    require_nonzero16(&review.corrective_owner_alias, "corrective owner")?;
    require_nonzero16(&review.reviewer_alias, "post incident reviewer")?;
    if review.corrective_owner_alias == review.reviewer_alias {
        return Err(HostedIncidentError::ClosureIncomplete(
            "independent reviewer",
        ));
    }
    Ok(IncidentClosure {
        incident_digest: routing.incident_digest,
        severity: routing.severity,
        closed_ms: timeline.closed_ms,
        owner_reviewed: true,
    })
}
