//! M7 hosted-service incident controls, rollout gates and recovery authority.
//!
//! This module is deliberately sans-I/O. It defines the deterministic control
//! plane that a hosted-service adapter must implement for severity routing,
//! containment, scoped write freezes, evidence access, simulated notification
//! drafts, recovery approval and release gating. It does not send notifications,
//! open sockets, read clocks, access files or mutate service state. Every
//! operator identity is a scoped pseudonymous alias or digest supplied by the
//! adapter; there is no representation for personal names, tenant names,
//! endpoints, payload bytes, keys, tokens or free-form message text.
//!
//! The reducers fail closed. Missing owners, expired approvals, missing drill
//! evidence, active freezes, incomplete recovery evidence and external payloads
//! block release or resume. Even a successful synthetic release evaluation is a
//! manual decision input only: it never performs promotion or external
//! enablement by itself.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::hosted_operations::AlertSeverity;

/// Minutes in one weekly synthetic on-call rotation.
pub const WEEK_MINUTES: u32 = 10_080;
/// Milliseconds in one minute.
pub const MINUTE_MS: u64 = 60_000;
/// Maximum on-call slots accepted in one schedule.
pub const MAX_ON_CALL_SLOTS: usize = 256;
/// Maximum write freezes evaluated in one admission decision.
pub const MAX_ACTIVE_WRITE_FREEZES: usize = 256;
/// Maximum items covered by one incident-evidence access grant.
pub const MAX_EVIDENCE_ITEMS_PER_ACCESS: u32 = 64;
/// Maximum capabilities in one incident-evidence permit.
pub const MAX_EVIDENCE_CAPABILITIES: usize = 4;
/// Maximum approval facts evaluated for one approval family.
pub const MAX_APPROVAL_FACTS: usize = 8;
/// Maximum completed drill entries evaluated by the release gate.
pub const MAX_COMPLETED_DRILLS: usize = 32;
/// SEV1 drill acknowledgement deadline: five minutes.
pub const SEV1_ACKNOWLEDGEMENT_DRILL_MS: u64 = 300_000;
/// SEV2 drill acknowledgement deadline: fifteen minutes.
pub const SEV2_ACKNOWLEDGEMENT_DRILL_MS: u64 = 900_000;
/// SEV3 drill acknowledgement deadline: sixty minutes.
pub const SEV3_ACKNOWLEDGEMENT_DRILL_MS: u64 = 3_600_000;
/// SEV1 drill notification-decision deadline: fifteen minutes.
pub const SEV1_NOTIFICATION_DECISION_DRILL_MS: u64 = 900_000;
/// SEV2 drill notification-decision deadline: sixty minutes.
pub const SEV2_NOTIFICATION_DECISION_DRILL_MS: u64 = 3_600_000;
/// SEV3 drill notification-decision deadline: four hours.
pub const SEV3_NOTIFICATION_DECISION_DRILL_MS: u64 = 14_400_000;
/// Number of ordered recovery-checklist steps before a routing switch.
pub const RECOVERY_CHECKLIST_STEP_COUNT: usize = 12;
/// Unique prefix used by Rust tests implementing the incident-control cases.
pub const M7_INCIDENT_TEST_PREFIX: &str = "m7inc";

const RECOVERY_APPROVAL_PAIR_TAG: &[u8] = b"pqvcs/m7/recovery-approval-pair/v1\0";

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn zeroed<const N: usize>(bytes: &[u8; N]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

fn require_nonzero48(bytes: &[u8; 48], field: &'static str) -> Result<(), HostedIncidentError> {
    if zeroed(bytes) {
        Err(HostedIncidentError::InvalidInput(field))
    } else {
        Ok(())
    }
}

fn require_nonzero16(bytes: &[u8; 16], field: &'static str) -> Result<(), HostedIncidentError> {
    if zeroed(bytes) {
        Err(HostedIncidentError::InvalidInput(field))
    } else {
        Ok(())
    }
}

fn checked_add_time(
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

/// Fixed incident-evidence capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentEvidenceCapability {
    /// Read redacted incident metadata and timestamps.
    ReadMetadata,
    /// Read independently checkpointed audit metadata.
    ReadAuditCheckpoint,
    /// Export redacted evidence references and digests.
    ExportRedactedEvidence,
    /// Open sealed preserved evidence under custody controls.
    OpenPreservedEvidence,
}

/// Access class granted for incident evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceAccessClass {
    /// Redacted metadata, digests, timestamps and references only.
    RedactedMetadata,
    /// Sealed preserved evidence; plaintext payload access has no representation.
    SealedPreservedEvidence,
}

/// Role capabilities in the frozen evidence-access matrix.
pub fn evidence_capabilities_for_role(role: IncidentRole) -> &'static [IncidentEvidenceCapability] {
    match role {
        IncidentRole::IncidentCommander => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
            IncidentEvidenceCapability::ExportRedactedEvidence,
        ],
        IncidentRole::OperationsResponder => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
        ],
        IncidentRole::SecurityCustodyOwner => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
            IncidentEvidenceCapability::ExportRedactedEvidence,
            IncidentEvidenceCapability::OpenPreservedEvidence,
        ],
        IncidentRole::RecoveryOwner => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ReadAuditCheckpoint,
        ],
        IncidentRole::CommunicationsOwner => &[IncidentEvidenceCapability::ReadMetadata],
        IncidentRole::PostIncidentReviewer => &[
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::ExportRedactedEvidence,
        ],
    }
}

/// Scoped, pseudonymous, expiring incident-evidence permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentEvidencePermit {
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Pseudonymous actor alias.
    pub actor_alias: [u8; 16],
    /// Fixed role of the actor.
    pub role: IncidentRole,
    /// Capabilities granted by this permit.
    pub capabilities: BTreeSet<IncidentEvidenceCapability>,
    /// Inclusive start of permit validity.
    pub not_before_ms: u64,
    /// Exclusive end of permit validity.
    pub expires_at_ms: u64,
    /// Maximum evidence items in one access.
    pub max_items: u32,
}

impl IncidentEvidencePermit {
    fn validate(&self) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.scope_digest, "evidence permit scope")?;
        require_nonzero48(&self.incident_digest, "evidence permit incident")?;
        require_nonzero16(&self.actor_alias, "evidence permit actor")?;
        if self.capabilities.is_empty() || self.capabilities.len() > MAX_EVIDENCE_CAPABILITIES {
            return Err(HostedIncidentError::CapacityExceeded(
                "evidence capabilities",
            ));
        }
        if self.not_before_ms >= self.expires_at_ms {
            return Err(HostedIncidentError::InvalidInput(
                "evidence permit interval",
            ));
        }
        if self.max_items == 0 || self.max_items > MAX_EVIDENCE_ITEMS_PER_ACCESS {
            return Err(HostedIncidentError::CapacityExceeded(
                "evidence access items",
            ));
        }
        for capability in &self.capabilities {
            if !evidence_capabilities_for_role(self.role).contains(capability) {
                return Err(HostedIncidentError::EvidenceAccessDenied("role capability"));
            }
        }
        Ok(())
    }
}

/// Granted redacted evidence access. The adapter must audit this exact grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentEvidenceAccessGrant {
    /// Capability granted.
    pub capability: IncidentEvidenceCapability,
    /// Access class, never raw payload content.
    pub access_class: EvidenceAccessClass,
    /// Access timestamp.
    pub access_time_ms: u64,
    /// Number of evidence items covered.
    pub item_count: u32,
    /// Whether audit logging is mandatory. This is always true.
    pub audit_required: bool,
}

/// Authorizes one bounded incident-evidence access without exposing raw content.
pub fn authorize_evidence_access(
    permit: &IncidentEvidencePermit,
    scope_digest: &[u8; 48],
    incident_digest: &[u8; 48],
    capability: IncidentEvidenceCapability,
    access_time_ms: u64,
    item_count: u32,
) -> Result<IncidentEvidenceAccessGrant, HostedIncidentError> {
    permit.validate()?;
    if permit.scope_digest != *scope_digest || permit.incident_digest != *incident_digest {
        return Err(HostedIncidentError::EvidenceAccessDenied(
            "scope or incident",
        ));
    }
    if !permit.capabilities.contains(&capability)
        || !evidence_capabilities_for_role(permit.role).contains(&capability)
    {
        return Err(HostedIncidentError::EvidenceAccessDenied("capability"));
    }
    if access_time_ms < permit.not_before_ms || access_time_ms >= permit.expires_at_ms {
        return Err(HostedIncidentError::EvidenceAccessDenied("expired permit"));
    }
    if item_count == 0 || item_count > permit.max_items {
        return Err(HostedIncidentError::EvidenceAccessDenied("item bound"));
    }
    Ok(IncidentEvidenceAccessGrant {
        capability,
        access_class: if capability == IncidentEvidenceCapability::OpenPreservedEvidence {
            EvidenceAccessClass::SealedPreservedEvidence
        } else {
            EvidenceAccessClass::RedactedMetadata
        },
        access_time_ms,
        item_count,
        audit_required: true,
    })
}

/// Fixed reason for a scoped write freeze.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WriteFreezeReason {
    /// SEV1 integrity, disclosure, fork, rollback or missing acknowledged state.
    SeverityIntegrity,
    /// Explicit operator halt control.
    OperatorHalt,
    /// Recovery quarantine before independent reconciliation.
    RecoveryQuarantine,
}

/// Scoped write and unsafe-read freeze state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedWriteFreeze {
    /// Scope digest controlled by the freeze.
    pub scope_digest: [u8; 48],
    /// Incident digest causing the freeze.
    pub incident_digest: [u8; 48],
    /// Freeze start timestamp.
    pub started_ms: u64,
    /// Lift timestamp, when approved.
    pub lifted_at_ms: Option<u64>,
    /// Fixed freeze reason.
    pub reason: WriteFreezeReason,
    /// Whether unsafe reads are frozen as well as writes.
    pub unsafe_reads_frozen: bool,
}

impl ScopedWriteFreeze {
    /// Validates the freeze shape.
    pub fn validate(&self) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.scope_digest, "write freeze scope")?;
        require_nonzero48(&self.incident_digest, "write freeze incident")?;
        if self.started_ms == 0 {
            return Err(HostedIncidentError::InvalidInput("write freeze start"));
        }
        if let Some(lifted) = self.lifted_at_ms {
            if lifted < self.started_ms {
                return Err(HostedIncidentError::TimelineOrder("write freeze lift"));
            }
        }
        Ok(())
    }

    /// Whether the freeze is active at `time_ms`.
    pub fn is_active_at(&self, time_ms: u64) -> bool {
        time_ms >= self.started_ms && self.lifted_at_ms.is_none_or(|lifted| time_ms < lifted)
    }
}

/// Scoped data-plane admission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedAccessDecision {
    /// Access is not blocked by this freeze control. Other authorization layers still apply.
    NotBlockedByFreeze,
    /// Write is blocked by an active scoped freeze.
    WriteFrozen {
        /// Fixed freeze reason.
        reason: WriteFreezeReason,
        /// Freeze start time.
        since_ms: u64,
    },
    /// Unsafe read is blocked by an active scoped freeze.
    UnsafeReadFrozen {
        /// Fixed freeze reason.
        reason: WriteFreezeReason,
        /// Freeze start time.
        since_ms: u64,
    },
}

fn evaluate_freeze_access(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
    read: bool,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    if freezes.len() > MAX_ACTIVE_WRITE_FREEZES {
        return Err(HostedIncidentError::CapacityExceeded("write freezes"));
    }
    if time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("freeze evaluation time"));
    }
    for freeze in freezes {
        freeze.validate()?;
        if freeze.scope_digest != *scope_digest || !freeze.is_active_at(time_ms) {
            continue;
        }
        if read && freeze.unsafe_reads_frozen {
            return Ok(ScopedAccessDecision::UnsafeReadFrozen {
                reason: freeze.reason,
                since_ms: freeze.started_ms,
            });
        }
        if !read {
            return Ok(ScopedAccessDecision::WriteFrozen {
                reason: freeze.reason,
                since_ms: freeze.started_ms,
            });
        }
    }
    Ok(ScopedAccessDecision::NotBlockedByFreeze)
}

/// Evaluates whether a scoped write is blocked by active freezes.
pub fn evaluate_scoped_write(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    evaluate_freeze_access(freezes, scope_digest, time_ms, false)
}

/// Evaluates whether an unsafe scoped read is blocked by active freezes.
pub fn evaluate_unsafe_read(
    freezes: &[ScopedWriteFreeze],
    scope_digest: &[u8; 48],
    time_ms: u64,
) -> Result<ScopedAccessDecision, HostedIncidentError> {
    evaluate_freeze_access(freezes, scope_digest, time_ms, true)
}

/// One independent approval of a recovery plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryApproval {
    /// Incident digest approved for recovery.
    pub incident_digest: [u8; 48],
    /// Scope digest approved for recovery.
    pub scope_digest: [u8; 48],
    /// Exact recovery-plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Pseudonymous approver alias.
    pub actor_alias: [u8; 16],
    /// Approver role. Must be recovery owner or security/custody owner.
    pub role: IncidentRole,
    /// Digest of the signed or otherwise independently authenticated approval fact.
    pub approval_digest: [u8; 48],
    /// Inclusive approval validity start.
    pub not_before_ms: u64,
    /// Time at which approval was given.
    pub approved_at_ms: u64,
    /// Exclusive approval validity end.
    pub expires_at_ms: u64,
    /// Whether the approval has been revoked.
    pub revoked: bool,
}

impl RecoveryApproval {
    fn validate_binding(
        &self,
        incident_digest: &[u8; 48],
        scope_digest: &[u8; 48],
        recovery_plan_digest: &[u8; 48],
        evaluation_time_ms: u64,
    ) -> Result<(), HostedIncidentError> {
        require_nonzero48(&self.approval_digest, "recovery approval digest")?;
        require_nonzero16(&self.actor_alias, "recovery approver alias")?;
        if self.incident_digest != *incident_digest {
            return Err(HostedIncidentError::ApprovalMismatch("incident digest"));
        }
        if self.scope_digest != *scope_digest {
            return Err(HostedIncidentError::ApprovalMismatch("scope digest"));
        }
        if self.recovery_plan_digest != *recovery_plan_digest {
            return Err(HostedIncidentError::ApprovalMismatch(
                "recovery plan digest",
            ));
        }
        if self.revoked {
            return Err(HostedIncidentError::MissingApproval(
                "revoked recovery approval",
            ));
        }
        if self.not_before_ms >= self.expires_at_ms
            || self.approved_at_ms < self.not_before_ms
            || self.approved_at_ms >= self.expires_at_ms
            || evaluation_time_ms < self.not_before_ms
            || evaluation_time_ms >= self.expires_at_ms
        {
            return Err(HostedIncidentError::MissingApproval(
                "expired recovery approval",
            ));
        }
        Ok(())
    }
}

/// Validated dual recovery approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualRecoveryApproval {
    /// Incident digest.
    pub incident_digest: [u8; 48],
    /// Scope digest.
    pub scope_digest: [u8; 48],
    /// Exact recovery-plan digest.
    pub recovery_plan_digest: [u8; 48],
    /// Recovery-owner alias.
    pub recovery_owner_alias: [u8; 16],
    /// Security/custody-owner alias.
    pub security_owner_alias: [u8; 16],
    /// Latest of the two approval timestamps.
    pub approved_at_ms: u64,
    /// Earliest expiry of the two approvals.
    pub valid_until_ms: u64,
    /// Canonical digest over the sorted pair of approval digests.
    pub approval_pair_digest: [u8; 48],
}

/// Validates exactly two distinct independent approvals for one recovery plan.
pub fn validate_dual_recovery_approvals(
    approvals: &[RecoveryApproval],
    incident_digest: [u8; 48],
    scope_digest: [u8; 48],
    recovery_plan_digest: [u8; 48],
    evaluation_time_ms: u64,
) -> Result<DualRecoveryApproval, HostedIncidentError> {
    require_nonzero48(&incident_digest, "incident digest")?;
    require_nonzero48(&scope_digest, "scope digest")?;
    require_nonzero48(&recovery_plan_digest, "recovery plan digest")?;
    if evaluation_time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput(
            "approval evaluation time",
        ));
    }
    if approvals.is_empty() {
        return Err(HostedIncidentError::MissingApproval(
            "dual recovery approval",
        ));
    }
    if approvals.len() != 2 {
        return Err(HostedIncidentError::ApprovalMismatch("dual approval count"));
    }
    let mut recovery_owner: Option<RecoveryApproval> = None;
    let mut security_owner: Option<RecoveryApproval> = None;
    for approval in approvals {
        approval.validate_binding(
            &incident_digest,
            &scope_digest,
            &recovery_plan_digest,
            evaluation_time_ms,
        )?;
        match approval.role {
            IncidentRole::RecoveryOwner => {
                if recovery_owner.replace(*approval).is_some() {
                    return Err(HostedIncidentError::ApprovalMismatch(
                        "duplicate recovery owner",
                    ));
                }
            }
            IncidentRole::SecurityCustodyOwner => {
                if security_owner.replace(*approval).is_some() {
                    return Err(HostedIncidentError::ApprovalMismatch(
                        "duplicate security owner",
                    ));
                }
            }
            _ => {
                return Err(HostedIncidentError::ApprovalMismatch(
                    "recovery approval role",
                ))
            }
        }
    }
    let Some(recovery) = recovery_owner else {
        return Err(HostedIncidentError::MissingApproval(
            "recovery owner approval",
        ));
    };
    let Some(security) = security_owner else {
        return Err(HostedIncidentError::MissingApproval(
            "security custody approval",
        ));
    };
    if recovery.actor_alias == security.actor_alias {
        return Err(HostedIncidentError::ApprovalMismatch(
            "independent approver aliases",
        ));
    }
    let mut digest_input = Vec::from(RECOVERY_APPROVAL_PAIR_TAG);
    if recovery.approval_digest <= security.approval_digest {
        digest_input.extend_from_slice(&recovery.approval_digest);
        digest_input.extend_from_slice(&security.approval_digest);
    } else {
        digest_input.extend_from_slice(&security.approval_digest);
        digest_input.extend_from_slice(&recovery.approval_digest);
    }
    Ok(DualRecoveryApproval {
        incident_digest,
        scope_digest,
        recovery_plan_digest,
        recovery_owner_alias: recovery.actor_alias,
        security_owner_alias: security.actor_alias,
        approved_at_ms: recovery.approved_at_ms.max(security.approved_at_ms),
        valid_until_ms: recovery.expires_at_ms.min(security.expires_at_ms),
        approval_pair_digest: sha384(&digest_input),
    })
}

/// Lifts a scoped freeze after validated dual recovery approval.
pub fn lift_write_freeze(
    freeze: &ScopedWriteFreeze,
    approval: &DualRecoveryApproval,
    lift_time_ms: u64,
) -> Result<ScopedWriteFreeze, HostedIncidentError> {
    freeze.validate()?;
    if freeze.scope_digest != approval.scope_digest
        || freeze.incident_digest != approval.incident_digest
    {
        return Err(HostedIncidentError::ApprovalMismatch(
            "write freeze binding",
        ));
    }
    if freeze.lifted_at_ms.is_some() {
        return Err(HostedIncidentError::InvalidInput(
            "write freeze already lifted",
        ));
    }
    if lift_time_ms < freeze.started_ms || lift_time_ms == 0 {
        return Err(HostedIncidentError::TimelineOrder("write freeze lift"));
    }
    if lift_time_ms >= approval.valid_until_ms {
        return Err(HostedIncidentError::MissingApproval(
            "expired recovery approval",
        ));
    }
    let mut lifted = *freeze;
    lifted.lifted_at_ms = Some(lift_time_ms);
    Ok(lifted)
}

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

/// Drill families required before the synthetic release gate may pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IncidentDrillKind {
    /// Service outage drill.
    ServiceOutage,
    /// Suspected misdelivery drill.
    SuspectedMisdelivery,
    /// Key or operator compromise drill.
    KeyCompromise,
    /// Conflicting witness drill.
    ConflictingWitnesses,
    /// Failed restore drill.
    FailedRestore,
    /// Canary abort drill.
    CanaryAbort,
    /// Compatible rollback before successor commit.
    CompatibleRollback,
    /// Forward-only recovery after rotation or successor commit.
    ForwardRecoveryAfterRotation,
    /// Tenant cancellation, download, shutdown, isolated replay and deletion drill.
    TenantCancellationExit,
    /// Lost telemetry drill preserving proof/authorization verdicts.
    LostTelemetry,
    /// Rollout halt drill.
    HaltControl,
    /// Scoped write-freeze drill.
    ScopedWriteFreeze,
    /// Dual recovery approval drill.
    DualRecoveryApproval,
}

impl IncidentDrillKind {
    /// Required release-gate drill inventory in deterministic order.
    pub const fn required() -> [Self; 13] {
        [
            Self::ServiceOutage,
            Self::SuspectedMisdelivery,
            Self::KeyCompromise,
            Self::ConflictingWitnesses,
            Self::FailedRestore,
            Self::CanaryAbort,
            Self::CompatibleRollback,
            Self::ForwardRecoveryAfterRotation,
            Self::TenantCancellationExit,
            Self::LostTelemetry,
            Self::HaltControl,
            Self::ScopedWriteFreeze,
            Self::DualRecoveryApproval,
        ]
    }

    /// Stable machine-readable drill identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ServiceOutage => "service-outage",
            Self::SuspectedMisdelivery => "suspected-misdelivery",
            Self::KeyCompromise => "key-compromise",
            Self::ConflictingWitnesses => "conflicting-witnesses",
            Self::FailedRestore => "failed-restore",
            Self::CanaryAbort => "canary-abort",
            Self::CompatibleRollback => "compatible-rollback",
            Self::ForwardRecoveryAfterRotation => "forward-recovery-after-rotation",
            Self::TenantCancellationExit => "tenant-cancellation-exit",
            Self::LostTelemetry => "lost-telemetry",
            Self::HaltControl => "halt-control",
            Self::ScopedWriteFreeze => "scoped-write-freeze",
            Self::DualRecoveryApproval => "dual-recovery-approval",
        }
    }
}

/// Approval authority families for external terms and named-rollout controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalAuthority {
    /// Founder approval of external terms.
    FounderTerms,
    /// Operations approval of external terms.
    OperationsTerms,
    /// Legal approval of external terms.
    LegalTerms,
    /// Tenant acknowledgement of the exact terms revision.
    TenantAcknowledgement,
    /// Release-owner approval of the named rollout control.
    ReleaseOwner,
    /// Operations approval of the named rollout control.
    OperationsRollout,
    /// Security approval of the named rollout control.
    SecurityRollout,
}

/// Required external-terms approval roles.
pub const TERMS_APPROVAL_ROLES: [ApprovalAuthority; 4] = [
    ApprovalAuthority::FounderTerms,
    ApprovalAuthority::OperationsTerms,
    ApprovalAuthority::LegalTerms,
    ApprovalAuthority::TenantAcknowledgement,
];

/// Required rollout approval roles.
pub const ROLLOUT_APPROVAL_ROLES: [ApprovalAuthority; 3] = [
    ApprovalAuthority::ReleaseOwner,
    ApprovalAuthority::OperationsRollout,
    ApprovalAuthority::SecurityRollout,
];

/// Decision carried by one signed approval fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalDecision {
    /// Continue is explicitly approved for the exact subject digest.
    Continue,
    /// Approval is still pending.
    Pending,
    /// Revision is required before any approval.
    Revise,
    /// Stop is explicitly decided.
    Stop,
}

/// Signed or independently authenticated approval fact supplied by an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedApprovalFact {
    /// Approval authority role.
    pub authority: ApprovalAuthority,
    /// Exact subject digest approved.
    pub subject_digest: [u8; 48],
    /// Digest of the approval record.
    pub approval_digest: [u8; 48],
    /// Pseudonymous signer alias.
    pub signer_alias: [u8; 16],
    /// Decision carried by the approval.
    pub decision: ApprovalDecision,
    /// Whether the approval is revoked.
    pub revoked: bool,
    /// Inclusive validity start.
    pub not_before_ms: u64,
    /// Time at which the decision was made.
    pub approved_at_ms: u64,
    /// Exclusive validity end.
    pub expires_at_ms: u64,
}

impl SignedApprovalFact {
    fn validate(
        &self,
        authority: ApprovalAuthority,
        subject_digest: &[u8; 48],
        evaluation_time_ms: u64,
    ) -> Result<(), HostedIncidentError> {
        if self.authority != authority {
            return Err(HostedIncidentError::ApprovalMismatch("approval authority"));
        }
        if self.subject_digest != *subject_digest {
            return Err(HostedIncidentError::ApprovalMismatch("approval subject"));
        }
        require_nonzero48(&self.approval_digest, "approval digest")?;
        require_nonzero16(&self.signer_alias, "approval signer")?;
        if self.decision != ApprovalDecision::Continue {
            return Err(HostedIncidentError::MissingApproval(
                "continue approval decision",
            ));
        }
        if self.revoked {
            return Err(HostedIncidentError::MissingApproval("revoked approval"));
        }
        if self.not_before_ms >= self.expires_at_ms
            || self.approved_at_ms < self.not_before_ms
            || self.approved_at_ms >= self.expires_at_ms
            || evaluation_time_ms < self.not_before_ms
            || evaluation_time_ms >= self.expires_at_ms
        {
            return Err(HostedIncidentError::MissingApproval("expired approval"));
        }
        Ok(())
    }
}

fn validate_approval_set(
    facts: &[SignedApprovalFact],
    required_roles: &[ApprovalAuthority],
    subject_digest: &[u8; 48],
    evaluation_time_ms: u64,
    family: &'static str,
) -> Result<u64, HostedIncidentError> {
    require_nonzero48(subject_digest, family)?;
    if facts.len() > MAX_APPROVAL_FACTS || facts.len() != required_roles.len() {
        return Err(HostedIncidentError::MissingApproval(family));
    }
    let mut seen_roles = BTreeSet::new();
    let mut seen_signers = BTreeSet::new();
    let mut valid_until = u64::MAX;
    for (index, role) in required_roles.iter().enumerate() {
        let Some(fact) = facts.get(index) else {
            return Err(HostedIncidentError::MissingApproval(family));
        };
        fact.validate(*role, subject_digest, evaluation_time_ms)?;
        if !seen_roles.insert(*role) || !seen_signers.insert(fact.signer_alias) {
            return Err(HostedIncidentError::ApprovalMismatch(
                "approval independence",
            ));
        }
        valid_until = valid_until.min(fact.expires_at_ms);
    }
    if seen_roles.len() != required_roles.len() {
        return Err(HostedIncidentError::MissingApproval(family));
    }
    Ok(valid_until)
}

/// Disposition of a named decision gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateDisposition {
    /// Decision is absent.
    Missing,
    /// Decision is pending.
    Pending,
    /// Continue is explicitly approved for the exact revision.
    Continue,
    /// Revision is required.
    Revise,
    /// Stop is decided.
    Stop,
}

/// Environment represented by the release evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReleaseEnvironment {
    /// Disposable internal/synthetic control evaluation.
    Synthetic,
    /// External named-cohort admission. This M7 engineering reducer always blocks it.
    ExternalNamedCohort,
}

/// Input for synthetic release-gate evaluation.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseControlInput<'a> {
    /// Environment being evaluated.
    pub environment: ReleaseEnvironment,
    /// External-terms disposition.
    pub terms_disposition: GateDisposition,
    /// Pilot disposition.
    pub pilot_disposition: GateDisposition,
    /// Named-cohort rollout disposition.
    pub cohort_disposition: GateDisposition,
    /// Exact signed terms digest.
    pub terms_digest: [u8; 48],
    /// Exact rollout-control digest binding cohort, build, terms and exit plan.
    pub rollout_digest: [u8; 48],
    /// Named cohort digest.
    pub cohort_digest: [u8; 48],
    /// Candidate build digest.
    pub build_digest: [u8; 48],
    /// Operator independence evidence digest.
    pub operator_evidence_digest: [u8; 48],
    /// Monitoring-window evidence digest.
    pub monitoring_window_digest: [u8; 48],
    /// Exit-plan evidence digest.
    pub exit_plan_digest: [u8; 48],
    /// Pseudonymous abort-owner alias.
    pub abort_owner_alias: [u8; 16],
    /// Digest of the validated on-call roster artifact.
    pub incident_roster_digest: [u8; 48],
    /// Terms approval facts in [`TERMS_APPROVAL_ROLES`] order.
    pub terms_approvals: &'a [SignedApprovalFact],
    /// Rollout approval facts in [`ROLLOUT_APPROVAL_ROLES`] order.
    pub rollout_approvals: &'a [SignedApprovalFact],
    /// Completed drill inventory.
    pub completed_drills: &'a [IncidentDrillKind],
    /// Scope used in the dual recovery approval drill.
    pub scope_digest: [u8; 48],
    /// Incident used in the dual recovery approval drill.
    pub incident_digest: [u8; 48],
    /// Recovery-plan digest used in the dual recovery approval drill.
    pub recovery_plan_digest: [u8; 48],
    /// Dual recovery approval facts.
    pub recovery_approvals: &'a [RecoveryApproval],
    /// Active alert, when any.
    pub active_alert: Option<AlertSeverity>,
    /// Whether a promotion halt is active.
    pub promotion_halt_active: bool,
    /// Whether a scoped write freeze is active.
    pub write_freeze_active: bool,
    /// Whether any external payload bytes were admitted.
    pub external_payload_present: bool,
    /// Evaluation timestamp.
    pub evaluation_time_ms: u64,
}

/// Synthetic release-control permit. This is not external enablement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntheticReleasePermit {
    /// Cohort digest.
    pub cohort_digest: [u8; 48],
    /// Rollout-control digest.
    pub rollout_digest: [u8; 48],
    /// Build digest.
    pub build_digest: [u8; 48],
    /// Earliest approval expiry.
    pub valid_until_ms: u64,
    /// Whether manual activation is required. Always true.
    pub manual_activation_required: bool,
    /// Whether automatic promotion is enabled. Always false.
    pub automatic_promotion: bool,
    /// Whether external payload admission is enabled. Always false.
    external_payload_admission: bool,
}

impl SyntheticReleasePermit {
    /// Whether this decision input enables external payload admission. Always false.
    pub const fn external_payload_admission(&self) -> bool {
        self.external_payload_admission
    }
}

/// Evaluates the fail-closed synthetic release gate.
pub fn evaluate_release_gate(
    input: ReleaseControlInput<'_>,
    schedule: &OnCallSchedule,
) -> Result<SyntheticReleasePermit, HostedIncidentError> {
    if input.environment != ReleaseEnvironment::Synthetic {
        return Err(HostedIncidentError::ReleaseBlocked(
            "external cohort admission closed",
        ));
    }
    if input.terms_disposition != GateDisposition::Continue
        || input.pilot_disposition != GateDisposition::Continue
        || input.cohort_disposition != GateDisposition::Continue
    {
        return Err(HostedIncidentError::ReleaseBlocked(
            "decision gate not continue",
        ));
    }
    for (digest, field) in [
        (&input.terms_digest, "terms digest"),
        (&input.rollout_digest, "rollout digest"),
        (&input.cohort_digest, "cohort digest"),
        (&input.build_digest, "build digest"),
        (&input.operator_evidence_digest, "operator evidence digest"),
        (&input.monitoring_window_digest, "monitoring window digest"),
        (&input.exit_plan_digest, "exit plan digest"),
        (&input.incident_roster_digest, "incident roster digest"),
        (&input.scope_digest, "scope digest"),
        (&input.incident_digest, "incident digest"),
        (&input.recovery_plan_digest, "recovery plan digest"),
    ] {
        require_nonzero48(digest, field)?;
    }
    require_nonzero16(&input.abort_owner_alias, "abort owner")?;
    if input.evaluation_time_ms == 0 {
        return Err(HostedIncidentError::InvalidInput("release evaluation time"));
    }
    for role in IncidentRole::all() {
        schedule.covering_assignment(role, input.evaluation_time_ms)?;
    }
    let terms_valid_until = validate_approval_set(
        input.terms_approvals,
        &TERMS_APPROVAL_ROLES,
        &input.terms_digest,
        input.evaluation_time_ms,
        "external terms approvals",
    )?;
    let rollout_valid_until = validate_approval_set(
        input.rollout_approvals,
        &ROLLOUT_APPROVAL_ROLES,
        &input.rollout_digest,
        input.evaluation_time_ms,
        "rollout approvals",
    )?;
    if input.completed_drills.len() > MAX_COMPLETED_DRILLS {
        return Err(HostedIncidentError::CapacityExceeded("completed drills"));
    }
    let mut drills = BTreeSet::new();
    for drill in input.completed_drills {
        if !drills.insert(*drill) {
            return Err(HostedIncidentError::ReleaseBlocked(
                "duplicate drill evidence",
            ));
        }
    }
    for required in IncidentDrillKind::required() {
        if !drills.contains(&required) {
            return Err(HostedIncidentError::ReleaseBlocked(required.id()));
        }
    }
    let dual = validate_dual_recovery_approvals(
        input.recovery_approvals,
        input.incident_digest,
        input.scope_digest,
        input.recovery_plan_digest,
        input.evaluation_time_ms,
    )?;
    if input.active_alert == Some(AlertSeverity::None) {
        return Err(HostedIncidentError::InvalidInput("active alert severity"));
    }
    if input.active_alert.is_some() {
        return Err(HostedIncidentError::ReleaseBlocked("active alert"));
    }
    if input.promotion_halt_active {
        return Err(HostedIncidentError::ReleaseBlocked("promotion halt"));
    }
    if input.write_freeze_active {
        return Err(HostedIncidentError::ReleaseBlocked("active write freeze"));
    }
    if input.external_payload_present {
        return Err(HostedIncidentError::ReleaseBlocked(
            "external payload admitted",
        ));
    }
    Ok(SyntheticReleasePermit {
        cohort_digest: input.cohort_digest,
        rollout_digest: input.rollout_digest,
        build_digest: input.build_digest,
        valid_until_ms: terms_valid_until
            .min(rollout_valid_until)
            .min(dual.valid_until_ms),
        manual_activation_required: true,
        automatic_promotion: false,
        external_payload_admission: false,
    })
}

#[cfg(test)]
mod tests;
