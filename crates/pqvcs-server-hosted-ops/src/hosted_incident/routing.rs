use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::hosted_operations::AlertSeverity;

use super::recovery::PromotionHaltReason;

use super::{
    MAX_ON_CALL_SLOTS, MINUTE_MS, SEV1_ACKNOWLEDGEMENT_DRILL_MS,
    SEV1_NOTIFICATION_DECISION_DRILL_MS, SEV2_ACKNOWLEDGEMENT_DRILL_MS,
    SEV2_NOTIFICATION_DECISION_DRILL_MS, SEV3_ACKNOWLEDGEMENT_DRILL_MS,
    SEV3_NOTIFICATION_DECISION_DRILL_MS, WEEK_MINUTES,
};

pub(super) fn zeroed<const N: usize>(bytes: &[u8; N]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

pub(super) fn require_nonzero48(
    bytes: &[u8; 48],
    field: &'static str,
) -> Result<(), HostedIncidentError> {
    if zeroed(bytes) {
        Err(HostedIncidentError::InvalidInput(field))
    } else {
        Ok(())
    }
}

pub(super) fn require_nonzero16(
    bytes: &[u8; 16],
    field: &'static str,
) -> Result<(), HostedIncidentError> {
    if zeroed(bytes) {
        Err(HostedIncidentError::InvalidInput(field))
    } else {
        Ok(())
    }
}

pub(super) fn checked_add_time(
    base_ms: u64,
    delta_ms: u64,
    field: &'static str,
) -> Result<u64, HostedIncidentError> {
    base_ms
        .checked_add(delta_ms)
        .ok_or(HostedIncidentError::CapacityExceeded(field))
}

/// Errors produced by incident-control, rollout, recovery and release reducers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedIncidentError {
    /// A field violates the fixed contract. The string is a static field name,
    /// never user-controlled content.
    InvalidInput(&'static str),
    /// A bounded collection or checked time calculation exceeded its bound.
    CapacityExceeded(&'static str),
    /// A required accountable on-call role or owner is absent.
    MissingOwner(IncidentRole),
    /// A required approval is absent, expired, revoked or not a continue decision.
    MissingApproval(&'static str),
    /// Approval facts do not bind the required incident, scope, subject or roles.
    ApprovalMismatch(&'static str),
    /// Incident evidence access is outside the scoped redacted permit.
    EvidenceAccessDenied(&'static str),
    /// A real notification delivery was requested. Only simulated drafts exist.
    NotificationProhibited,
    /// The requested scoped write is beneath an active write freeze.
    WriteFrozen,
    /// The requested unsafe read is beneath an active freeze.
    UnsafeReadFrozen,
    /// Rollout promotion is halted by the pinned control contract.
    PromotionHalted(PromotionHaltReason),
    /// A destructive history rollback was proposed.
    DestructiveRollback,
    /// A binary rollback was proposed after the successor commit fence.
    RollbackAfterSuccessorCommit,
    /// A required incident timestamp is absent or regresses.
    TimelineOrder(&'static str),
    /// Incident closure lacks owner review, root cause, corrective owner or retest evidence.
    ClosureIncomplete(&'static str),
    /// Recovery evidence is missing, failed, out of order or insufficiently approved.
    RecoveryIncomplete(&'static str),
    /// The release gate is blocked by the pinned fail-closed input contract.
    ReleaseBlocked(&'static str),
}

impl HostedIncidentError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_M7_INCIDENT_INVALID_INPUT",
            Self::CapacityExceeded(_) => "ERR_M7_INCIDENT_CAPACITY",
            Self::MissingOwner(_) => "ERR_M7_INCIDENT_OWNER_MISSING",
            Self::MissingApproval(_) => "ERR_M7_INCIDENT_APPROVAL_MISSING",
            Self::ApprovalMismatch(_) => "ERR_M7_INCIDENT_APPROVAL_MISMATCH",
            Self::EvidenceAccessDenied(_) => "ERR_M7_INCIDENT_EVIDENCE_ACCESS_DENIED",
            Self::NotificationProhibited => "ERR_M7_INCIDENT_NOTIFICATION_PROHIBITED",
            Self::WriteFrozen => "ERR_M7_INCIDENT_WRITE_FROZEN",
            Self::UnsafeReadFrozen => "ERR_M7_INCIDENT_UNSAFE_READ_FROZEN",
            Self::PromotionHalted(_) => "ERR_M7_INCIDENT_PROMOTION_HALTED",
            Self::DestructiveRollback => "ERR_M7_INCIDENT_DESTRUCTIVE_ROLLBACK",
            Self::RollbackAfterSuccessorCommit => "ERR_M7_INCIDENT_ROLLBACK_AFTER_SUCCESSOR",
            Self::TimelineOrder(_) => "ERR_M7_INCIDENT_TIMELINE_ORDER",
            Self::ClosureIncomplete(_) => "ERR_M7_INCIDENT_CLOSURE_INCOMPLETE",
            Self::RecoveryIncomplete(_) => "ERR_M7_INCIDENT_RECOVERY_INCOMPLETE",
            Self::ReleaseBlocked(_) => "ERR_M7_INCIDENT_RELEASE_BLOCKED",
        }
    }
}

impl fmt::Display for HostedIncidentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field)
            | Self::CapacityExceeded(field)
            | Self::MissingApproval(field)
            | Self::ApprovalMismatch(field)
            | Self::EvidenceAccessDenied(field)
            | Self::TimelineOrder(field)
            | Self::ClosureIncomplete(field)
            | Self::RecoveryIncomplete(field)
            | Self::ReleaseBlocked(field) => write!(f, "{}: {}", self.code(), field),
            Self::MissingOwner(role) => write!(f, "{}: {}", self.code(), role.id()),
            Self::PromotionHalted(reason) => write!(f, "{}: {}", self.code(), reason.id()),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for HostedIncidentError {}

/// Accountable synthetic incident role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentRole {
    /// Owns incident coordination, containment ordering and closure review.
    IncidentCommander,
    /// Owns service operations response and workload degradation.
    OperationsResponder,
    /// Owns security, custody, disclosure and preserved-evidence decisions.
    SecurityCustodyOwner,
    /// Owns restore execution and routing-switch recovery authority.
    RecoveryOwner,
    /// Owns the synthetic tenant-contact notification decision record.
    CommunicationsOwner,
    /// Owns independent post-incident review and retest disposition.
    PostIncidentReviewer,
}

impl IncidentRole {
    /// Stable machine-readable role identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::IncidentCommander => "incident-commander",
            Self::OperationsResponder => "operations-responder",
            Self::SecurityCustodyOwner => "security-custody-owner",
            Self::RecoveryOwner => "recovery-owner",
            Self::CommunicationsOwner => "communications-owner",
            Self::PostIncidentReviewer => "post-incident-reviewer",
        }
    }

    /// Every accountable role in deterministic order.
    pub const fn all() -> [Self; 6] {
        [
            Self::IncidentCommander,
            Self::OperationsResponder,
            Self::SecurityCustodyOwner,
            Self::RecoveryOwner,
            Self::CommunicationsOwner,
            Self::PostIncidentReviewer,
        ]
    }
}

/// Incident trigger admitted to the synthetic drill taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentTrigger {
    /// Possible disclosure of scoped data or evidence.
    PossibleDisclosure,
    /// Signing identity or operator key may be compromised.
    CompromisedSigningIdentity,
    /// Witness operators produced conflicting or equivocating evidence.
    ConflictingWitnesses,
    /// Rollback evidence exists in durable service state.
    RollbackEvidence,
    /// Acknowledged service state is missing.
    MissingAcknowledgedState,
    /// A scoped payload or notification may have been misdelivered.
    SuspectedMisdelivery,
    /// Service outage affects admitted work.
    ServiceOutage,
    /// Sustained unexpected errors affect admitted work.
    SustainedErrors,
    /// Witness backlog threatens correctness or recovery objectives.
    WitnessBacklog,
    /// Backup deadline or recovery-point objective is at risk.
    BackupDeadlineRisk,
    /// Export deadline is at risk.
    ExportDeadlineRisk,
    /// A restore drill or recovery attempt failed.
    FailedRestore,
    /// Capacity saturation without integrity impact.
    CapacityDegradation,
    /// Optional telemetry is unavailable or samples are lost.
    LostTelemetry,
    /// Isolated degradation without integrity impact.
    IsolatedDegradation,
}

/// Incident containment required by the severity matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContainmentRequirement {
    /// Stop scoped mutation, freeze unsafe reads and preserve permitted evidence.
    StopScopedMutationAndPreserveEvidence,
    /// Degrade or stop affected workload without changing proof outcomes.
    DegradeOrStopAffectedWorkload,
    /// Shed or queue nonessential work inside approved capacity.
    ShedOrQueueNonessentialWork,
}

/// Fixed severity row used by routing and the operator runbook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeverityMatrixRow {
    /// Severity controlled by this row.
    pub severity: AlertSeverity,
    /// Required containment posture.
    pub containment: ContainmentRequirement,
    /// Roles paged immediately in the drill.
    pub initial_page_roles: &'static [IncidentRole],
    /// Roles escalated to when acknowledgement is missed.
    pub escalation_roles: &'static [IncidentRole],
    /// Maximum acknowledgement delay in the drill.
    pub acknowledgement_deadline_ms: u64,
    /// Maximum notification-decision delay in the drill.
    pub notification_decision_deadline_ms: u64,
    /// Whether scoped writes must be frozen immediately.
    pub write_freeze_required: bool,
    /// Whether unsafe scoped reads must be frozen immediately.
    pub unsafe_read_freeze_required: bool,
    /// Whether rollout promotion must halt immediately.
    pub promotion_halt_required: bool,
}

const SEV1_INITIAL_ROLES: &[IncidentRole] = &[
    IncidentRole::IncidentCommander,
    IncidentRole::SecurityCustodyOwner,
];
const SEV1_ESCALATION_ROLES: &[IncidentRole] = &[
    IncidentRole::OperationsResponder,
    IncidentRole::RecoveryOwner,
];
const SEV2_INITIAL_ROLES: &[IncidentRole] = &[IncidentRole::OperationsResponder];
const SEV2_ESCALATION_ROLES: &[IncidentRole] =
    &[IncidentRole::IncidentCommander, IncidentRole::RecoveryOwner];
const SEV3_INITIAL_ROLES: &[IncidentRole] = &[IncidentRole::OperationsResponder];
const SEV3_ESCALATION_ROLES: &[IncidentRole] = &[IncidentRole::IncidentCommander];

/// Frozen SEV1 severity row.
pub const SEV1_MATRIX_ROW: SeverityMatrixRow = SeverityMatrixRow {
    severity: AlertSeverity::Sev1,
    containment: ContainmentRequirement::StopScopedMutationAndPreserveEvidence,
    initial_page_roles: SEV1_INITIAL_ROLES,
    escalation_roles: SEV1_ESCALATION_ROLES,
    acknowledgement_deadline_ms: SEV1_ACKNOWLEDGEMENT_DRILL_MS,
    notification_decision_deadline_ms: SEV1_NOTIFICATION_DECISION_DRILL_MS,
    write_freeze_required: true,
    unsafe_read_freeze_required: true,
    promotion_halt_required: true,
};

/// Frozen SEV2 severity row.
pub const SEV2_MATRIX_ROW: SeverityMatrixRow = SeverityMatrixRow {
    severity: AlertSeverity::Sev2,
    containment: ContainmentRequirement::DegradeOrStopAffectedWorkload,
    initial_page_roles: SEV2_INITIAL_ROLES,
    escalation_roles: SEV2_ESCALATION_ROLES,
    acknowledgement_deadline_ms: SEV2_ACKNOWLEDGEMENT_DRILL_MS,
    notification_decision_deadline_ms: SEV2_NOTIFICATION_DECISION_DRILL_MS,
    write_freeze_required: false,
    unsafe_read_freeze_required: false,
    promotion_halt_required: true,
};

/// Frozen SEV3 severity row.
pub const SEV3_MATRIX_ROW: SeverityMatrixRow = SeverityMatrixRow {
    severity: AlertSeverity::Sev3,
    containment: ContainmentRequirement::ShedOrQueueNonessentialWork,
    initial_page_roles: SEV3_INITIAL_ROLES,
    escalation_roles: SEV3_ESCALATION_ROLES,
    acknowledgement_deadline_ms: SEV3_ACKNOWLEDGEMENT_DRILL_MS,
    notification_decision_deadline_ms: SEV3_NOTIFICATION_DECISION_DRILL_MS,
    write_freeze_required: false,
    unsafe_read_freeze_required: false,
    promotion_halt_required: false,
};

/// Returns the severity matrix row for a non-`none` severity.
pub fn severity_matrix_row(
    severity: AlertSeverity,
) -> Result<SeverityMatrixRow, HostedIncidentError> {
    match severity {
        AlertSeverity::Sev1 => Ok(SEV1_MATRIX_ROW),
        AlertSeverity::Sev2 => Ok(SEV2_MATRIX_ROW),
        AlertSeverity::Sev3 => Ok(SEV3_MATRIX_ROW),
        AlertSeverity::None => Err(HostedIncidentError::InvalidInput("incident severity")),
    }
}

/// Classifies one fixed incident trigger into the frozen severity matrix.
pub const fn classify_incident_trigger(trigger: IncidentTrigger) -> AlertSeverity {
    match trigger {
        IncidentTrigger::PossibleDisclosure
        | IncidentTrigger::CompromisedSigningIdentity
        | IncidentTrigger::ConflictingWitnesses
        | IncidentTrigger::RollbackEvidence
        | IncidentTrigger::MissingAcknowledgedState
        | IncidentTrigger::SuspectedMisdelivery => AlertSeverity::Sev1,
        IncidentTrigger::ServiceOutage
        | IncidentTrigger::SustainedErrors
        | IncidentTrigger::WitnessBacklog
        | IncidentTrigger::BackupDeadlineRisk
        | IncidentTrigger::ExportDeadlineRisk
        | IncidentTrigger::FailedRestore => AlertSeverity::Sev2,
        IncidentTrigger::CapacityDegradation
        | IncidentTrigger::LostTelemetry
        | IncidentTrigger::IsolatedDegradation => AlertSeverity::Sev3,
    }
}

/// One minute-of-week on-call coverage slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnCallSlot {
    /// Accountable role covered by the slot.
    pub role: IncidentRole,
    /// Pseudonymous primary responder alias.
    pub primary_alias: [u8; 16],
    /// Pseudonymous backup responder alias.
    pub backup_alias: [u8; 16],
    /// Inclusive start minute in the weekly rotation.
    pub start_minute: u32,
    /// Exclusive end minute in the weekly rotation.
    pub end_minute: u32,
}

impl OnCallSlot {
    fn validate(self) -> Result<(), HostedIncidentError> {
        require_nonzero16(&self.primary_alias, "on-call primary alias")?;
        require_nonzero16(&self.backup_alias, "on-call backup alias")?;
        if self.primary_alias == self.backup_alias {
            return Err(HostedIncidentError::InvalidInput("on-call role separation"));
        }
        if self.start_minute >= self.end_minute || self.end_minute > WEEK_MINUTES {
            return Err(HostedIncidentError::InvalidInput("on-call slot interval"));
        }
        Ok(())
    }
}

/// Resolved on-call assignment at one instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnCallAssignment {
    /// Accountable role.
    pub role: IncidentRole,
    /// Pseudonymous primary responder alias.
    pub primary_alias: [u8; 16],
    /// Pseudonymous backup responder alias.
    pub backup_alias: [u8; 16],
}

/// Continuous weekly synthetic on-call schedule for every accountable role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnCallSchedule {
    slots: Vec<OnCallSlot>,
}

impl OnCallSchedule {
    /// Validates and constructs a continuous weekly schedule.
    pub fn new(slots: Vec<OnCallSlot>) -> Result<Self, HostedIncidentError> {
        if slots.is_empty() || slots.len() > MAX_ON_CALL_SLOTS {
            return Err(HostedIncidentError::CapacityExceeded("on-call slots"));
        }
        let mut grouped: BTreeMap<IncidentRole, Vec<OnCallSlot>> = BTreeMap::new();
        for slot in &slots {
            slot.validate()?;
            grouped.entry(slot.role).or_default().push(*slot);
        }
        for role in IncidentRole::all() {
            let Some(role_slots) = grouped.get_mut(&role) else {
                return Err(HostedIncidentError::MissingOwner(role));
            };
            role_slots.sort_by_key(|slot| slot.start_minute);
            let mut expected_start = 0u32;
            for slot in role_slots.iter() {
                if slot.start_minute != expected_start {
                    return Err(HostedIncidentError::InvalidInput(
                        "on-call coverage gap-or-overlap",
                    ));
                }
                expected_start = slot.end_minute;
            }
            if expected_start != WEEK_MINUTES {
                return Err(HostedIncidentError::InvalidInput("on-call weekly coverage"));
            }
        }
        if grouped.len() != IncidentRole::all().len() {
            return Err(HostedIncidentError::InvalidInput("unknown on-call role"));
        }
        Ok(Self { slots })
    }

    /// Immutable slot inventory.
    pub fn slots(&self) -> &[OnCallSlot] {
        &self.slots
    }

    /// Resolves the covering assignment for one role at one time.
    pub fn covering_assignment(
        &self,
        role: IncidentRole,
        time_ms: u64,
    ) -> Result<OnCallAssignment, HostedIncidentError> {
        if time_ms == 0 {
            return Err(HostedIncidentError::InvalidInput("on-call time"));
        }
        let minute64 = time_ms
            .checked_div(MINUTE_MS)
            .and_then(|minutes| minutes.checked_rem(u64::from(WEEK_MINUTES)))
            .ok_or(HostedIncidentError::InvalidInput("on-call minute"))?;
        let minute = u32::try_from(minute64)
            .map_err(|_| HostedIncidentError::InvalidInput("on-call minute"))?;
        for slot in &self.slots {
            if slot.role == role && slot.start_minute <= minute && minute < slot.end_minute {
                return Ok(OnCallAssignment {
                    role,
                    primary_alias: slot.primary_alias,
                    backup_alias: slot.backup_alias,
                });
            }
        }
        Err(HostedIncidentError::MissingOwner(role))
    }
}

/// One routed role and its synthetic responders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutedRole {
    /// Role being routed.
    pub role: IncidentRole,
    /// Primary synthetic responder alias.
    pub primary_alias: [u8; 16],
    /// Backup synthetic responder alias.
    pub backup_alias: [u8; 16],
}

/// Deterministic routing result for one detected incident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRouting {
    /// Fixed trigger.
    pub trigger: IncidentTrigger,
    /// Routed severity.
    pub severity: AlertSeverity,
    /// Required containment.
    pub containment: ContainmentRequirement,
    /// Incident digest supplied by the audit/telemetry adapter.
    pub incident_digest: [u8; 48],
    /// Scope digest controlled by this incident.
    pub scope_digest: [u8; 48],
    /// Detection timestamp.
    pub detected_ms: u64,
    /// Timestamp by which acknowledgement must occur in the drill.
    pub acknowledgement_due_ms: u64,
    /// Timestamp at which missed acknowledgement escalates.
    pub escalation_due_ms: u64,
    /// Timestamp by which the notification decision must be recorded.
    pub notification_decision_due_ms: u64,
    /// Initial page routing.
    pub initial_pages: Vec<RoutedRole>,
    /// Escalation routing after a missed acknowledgement.
    pub escalation_pages: Vec<RoutedRole>,
    /// Whether a scoped write freeze is mandatory.
    pub write_freeze_required: bool,
    /// Whether unsafe scoped reads are frozen.
    pub unsafe_read_freeze_required: bool,
    /// Whether promotion must halt.
    pub promotion_halt_required: bool,
}

fn routed_roles(
    schedule: &OnCallSchedule,
    roles: &[IncidentRole],
    time_ms: u64,
) -> Result<Vec<RoutedRole>, HostedIncidentError> {
    let mut out = Vec::with_capacity(roles.len());
    for role in roles {
        let assignment = schedule.covering_assignment(*role, time_ms)?;
        out.push(RoutedRole {
            role: *role,
            primary_alias: assignment.primary_alias,
            backup_alias: assignment.backup_alias,
        });
    }
    Ok(out)
}

/// Routes one detected incident through the frozen severity and on-call matrix.
pub fn route_incident(
    trigger: IncidentTrigger,
    incident_digest: [u8; 48],
    scope_digest: [u8; 48],
    detected_ms: u64,
    schedule: &OnCallSchedule,
) -> Result<IncidentRouting, HostedIncidentError> {
    require_nonzero48(&incident_digest, "incident digest")?;
    require_nonzero48(&scope_digest, "scope digest")?;
    if detected_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("incident detection time"));
    }
    let severity = classify_incident_trigger(trigger);
    let row = severity_matrix_row(severity)?;
    let acknowledgement_due_ms = checked_add_time(
        detected_ms,
        row.acknowledgement_deadline_ms,
        "acknowledgement deadline",
    )?;
    let notification_decision_due_ms = checked_add_time(
        detected_ms,
        row.notification_decision_deadline_ms,
        "notification decision deadline",
    )?;
    Ok(IncidentRouting {
        trigger,
        severity,
        containment: row.containment,
        incident_digest,
        scope_digest,
        detected_ms,
        acknowledgement_due_ms,
        escalation_due_ms: acknowledgement_due_ms,
        notification_decision_due_ms,
        initial_pages: routed_roles(schedule, row.initial_page_roles, detected_ms)?,
        escalation_pages: routed_roles(schedule, row.escalation_roles, detected_ms)?,
        write_freeze_required: row.write_freeze_required,
        unsafe_read_freeze_required: row.unsafe_read_freeze_required,
        promotion_halt_required: row.promotion_halt_required,
    })
}

/// Acknowledgement classification against the drill clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcknowledgementOutcome {
    /// Acknowledgement occurred by the severity deadline.
    Timely,
    /// Acknowledgement was late, so escalation evidence is mandatory.
    LateEscalationRequired,
}

/// Evaluates one acknowledgement timestamp against routing.
pub fn evaluate_acknowledgement(
    routing: &IncidentRouting,
    acknowledged_ms: u64,
) -> Result<AcknowledgementOutcome, HostedIncidentError> {
    if acknowledged_ms < routing.detected_ms || acknowledged_ms == 0 {
        return Err(HostedIncidentError::TimelineOrder("acknowledgement"));
    }
    if acknowledged_ms <= routing.acknowledgement_due_ms {
        Ok(AcknowledgementOutcome::Timely)
    } else {
        Ok(AcknowledgementOutcome::LateEscalationRequired)
    }
}

/// Fixed incident notification template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotificationTemplate {
    /// Initial severity page.
    InitialPage,
    /// Missed-acknowledgement escalation page.
    EscalationPage,
    /// Containment and write-freeze notice.
    ContainmentNotice,
    /// Record of the tenant-contact decision, not the contact itself.
    NotificationDecision,
    /// Request for dual recovery approval.
    RecoveryApprovalRequest,
    /// Post-incident closure review notice.
    ClosureReview,
}

/// Simulated recipient family. These are never endpoint identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimulatedRecipient {
    /// Synthetic incident-command bridge.
    IncidentCommandBridge,
    /// Synthetic operations bridge.
    OperationsBridge,
    /// Synthetic security and custody bridge.
    SecurityCustodyBridge,
    /// Synthetic recovery-approver bridge.
    RecoveryApprovalBridge,
    /// Synthetic tenant-contact record recipient.
    TenantContactSimulation,
    /// Synthetic post-incident reviewer.
    PostIncidentReviewDesk,
}

/// Delivery class for a notification draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationDelivery {
    /// Draft exists only inside a synthetic drill; no real notification is sent.
    SimulatedOnly,
}

/// Fixed-shape notification draft. There are no free-form message fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationDraft {
    /// Fixed template.
    pub template: NotificationTemplate,
    /// Severity carried by the template.
    pub severity: AlertSeverity,
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Simulated recipient family.
    pub recipient: SimulatedRecipient,
    /// Draft creation timestamp.
    pub created_ms: u64,
    /// Delivery class, always simulated only.
    pub delivery: NotificationDelivery,
}

/// Prepares a fixed-shape simulated notification draft.
pub fn prepare_notification(
    template: NotificationTemplate,
    severity: AlertSeverity,
    incident_digest: [u8; 48],
    scope_digest: [u8; 48],
    recipient: SimulatedRecipient,
    created_ms: u64,
) -> Result<NotificationDraft, HostedIncidentError> {
    severity_matrix_row(severity)?;
    require_nonzero48(&incident_digest, "notification incident digest")?;
    require_nonzero48(&scope_digest, "notification scope digest")?;
    if created_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("notification time"));
    }
    Ok(NotificationDraft {
        template,
        severity,
        incident_digest,
        scope_digest,
        recipient,
        created_ms,
        delivery: NotificationDelivery::SimulatedOnly,
    })
}
