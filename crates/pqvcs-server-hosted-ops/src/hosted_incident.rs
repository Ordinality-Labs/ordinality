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

mod containment;
mod recovery;
mod release_gate;
mod routing;

pub use self::containment::{
    authorize_evidence_access, evaluate_scoped_write, evaluate_unsafe_read,
    evidence_capabilities_for_role, lift_write_freeze, validate_dual_recovery_approvals,
    DualRecoveryApproval, EvidenceAccessClass, IncidentEvidenceAccessGrant,
    IncidentEvidenceCapability, IncidentEvidencePermit, RecoveryApproval, ScopedAccessDecision,
    ScopedWriteFreeze, WriteFreezeReason,
};
pub use self::recovery::{
    evaluate_incident_closure, evaluate_promotion_control, evaluate_recovery_checklist,
    select_recovery_strategy, ChecklistItemStatus, DeploymentCutoverState, EvidenceState,
    ForwardRecoveryFacts, IncidentClosure, IncidentTimeline, PostIncidentReview,
    PromotionControlDecision, PromotionDecision, PromotionHaltReason, PromotionStage,
    RecoveryChecklistInput, RecoveryChecklistItem, RecoveryChecklistStep, RecoveryStrategy,
    RecoveryStrategyDecision, RecoverySwitchPermit, RolloutControlFacts,
};
pub use self::release_gate::{
    evaluate_release_gate, ApprovalAuthority, ApprovalDecision, GateDisposition, IncidentDrillKind,
    ReleaseControlInput, ReleaseEnvironment, SignedApprovalFact, SyntheticReleasePermit,
    ROLLOUT_APPROVAL_ROLES, TERMS_APPROVAL_ROLES,
};
pub use self::routing::{
    classify_incident_trigger, evaluate_acknowledgement, prepare_notification, route_incident,
    severity_matrix_row, AcknowledgementOutcome, ContainmentRequirement, HostedIncidentError,
    IncidentRole, IncidentRouting, IncidentTrigger, NotificationDelivery, NotificationDraft,
    NotificationTemplate, OnCallAssignment, OnCallSchedule, OnCallSlot, RoutedRole,
    SeverityMatrixRow, SimulatedRecipient, SEV1_MATRIX_ROW, SEV2_MATRIX_ROW, SEV3_MATRIX_ROW,
};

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
