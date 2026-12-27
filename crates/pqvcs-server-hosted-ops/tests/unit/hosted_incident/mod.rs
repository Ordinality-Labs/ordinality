use pqvcs_server_hosted_ops::hosted_operations::AlertSeverity;
use std::collections::BTreeSet;

use pqvcs_server_hosted_ops::hosted_incident::{
    authorize_evidence_access, classify_incident_trigger, evaluate_acknowledgement,
    evaluate_incident_closure, evaluate_promotion_control, evaluate_recovery_checklist,
    evaluate_release_gate, evaluate_scoped_write, evaluate_unsafe_read, lift_write_freeze,
    prepare_notification, route_incident, select_recovery_strategy,
    validate_dual_recovery_approvals, AcknowledgementOutcome, ApprovalAuthority, ApprovalDecision,
    ChecklistItemStatus, ContainmentRequirement, DeploymentCutoverState, EvidenceAccessClass,
    EvidenceState, ForwardRecoveryFacts, GateDisposition, HostedIncidentError, IncidentDrillKind,
    IncidentEvidenceCapability, IncidentEvidencePermit, IncidentRole, IncidentRouting,
    IncidentTimeline, IncidentTrigger, NotificationDelivery, NotificationTemplate, OnCallSchedule,
    OnCallSlot, PostIncidentReview, PromotionDecision, PromotionHaltReason, PromotionStage,
    RecoveryApproval, RecoveryChecklistInput, RecoveryChecklistItem, RecoveryChecklistStep,
    RecoveryStrategy, RecoveryStrategyDecision, ReleaseControlInput, ReleaseEnvironment,
    RolloutControlFacts, ScopedAccessDecision, ScopedWriteFreeze, SignedApprovalFact,
    SimulatedRecipient, WriteFreezeReason, ROLLOUT_APPROVAL_ROLES, TERMS_APPROVAL_ROLES,
    WEEK_MINUTES,
};

fn d48(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn alias(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn schedule() -> OnCallSchedule {
    let slots = IncidentRole::all()
        .iter()
        .enumerate()
        .map(|(index, role)| {
            let seed = u8::try_from(index + 1).unwrap();
            OnCallSlot {
                role: *role,
                primary_alias: alias(seed * 2),
                backup_alias: alias((seed * 2) + 40),
                start_minute: 0,
                end_minute: WEEK_MINUTES,
            }
        })
        .collect();
    OnCallSchedule::new(slots).unwrap()
}

fn route(trigger: IncidentTrigger) -> IncidentRouting {
    route_incident(trigger, d48(11), d48(12), 60_000, &schedule()).unwrap()
}

fn recovery_approval(
    role: IncidentRole,
    seed: u8,
    incident: [u8; 48],
    scope: [u8; 48],
    plan: [u8; 48],
) -> RecoveryApproval {
    RecoveryApproval {
        incident_digest: incident,
        scope_digest: scope,
        recovery_plan_digest: plan,
        actor_alias: alias(seed),
        role,
        approval_digest: d48(seed + 40),
        not_before_ms: 500,
        approved_at_ms: 1_000,
        expires_at_ms: 10_000,
        revoked: false,
    }
}

fn dual_approval_facts(
    incident: [u8; 48],
    scope: [u8; 48],
    plan: [u8; 48],
) -> Vec<RecoveryApproval> {
    vec![
        recovery_approval(IncidentRole::RecoveryOwner, 21, incident, scope, plan),
        recovery_approval(
            IncidentRole::SecurityCustodyOwner,
            22,
            incident,
            scope,
            plan,
        ),
    ]
}

fn freeze(scope: [u8; 48], incident: [u8; 48]) -> ScopedWriteFreeze {
    ScopedWriteFreeze {
        scope_digest: scope,
        incident_digest: incident,
        started_ms: 1_000,
        lifted_at_ms: None,
        reason: WriteFreezeReason::SeverityIntegrity,
        unsafe_reads_frozen: true,
    }
}

fn all_present_rollout() -> RolloutControlFacts {
    RolloutControlFacts {
        readers_first: EvidenceState::Present,
        negotiated_capabilities: EvidenceState::Present,
        schema_floor: EvidenceState::Present,
        verified_backup: EvidenceState::Present,
        backup_digest: d48(31),
        shadow_reads: EvidenceState::Present,
        synthetic_canary: EvidenceState::Present,
        canary_evidence_digest: d48(32),
        control_comparison: EvidenceState::Present,
        exit_rehearsal: EvidenceState::Present,
        exit_rehearsal_digest: d48(33),
        qualification_window: EvidenceState::Present,
        target_met: EvidenceState::Present,
        integrity_failure: false,
        active_alert: None,
    }
}

fn forward_facts() -> ForwardRecoveryFacts {
    ForwardRecoveryFacts {
        legacy_writers_fenced: true,
        compatible_reader_writer: true,
        data_and_fences_retained: true,
        new_authorized_pin_digest: d48(35),
        writer_fence_digest: d48(36),
    }
}

fn checklist_items() -> Vec<RecoveryChecklistItem> {
    RecoveryChecklistStep::all()
        .iter()
        .enumerate()
        .map(|(index, step)| RecoveryChecklistItem {
            step: *step,
            status: ChecklistItemStatus::Complete,
            completed_ms: 1_000 + index as u64,
            evidence_digest: d48(50 + index as u8),
        })
        .collect()
}

fn signed_approval(
    authority: ApprovalAuthority,
    subject: [u8; 48],
    seed: u8,
) -> SignedApprovalFact {
    SignedApprovalFact {
        authority,
        subject_digest: subject,
        approval_digest: d48(seed + 80),
        signer_alias: alias(seed),
        decision: ApprovalDecision::Continue,
        revoked: false,
        not_before_ms: 500,
        approved_at_ms: 1_000,
        expires_at_ms: 10_000,
    }
}

fn release_terms_approvals(terms: [u8; 48]) -> Vec<SignedApprovalFact> {
    TERMS_APPROVAL_ROLES
        .iter()
        .enumerate()
        .map(|(index, role)| signed_approval(*role, terms, 91 + index as u8))
        .collect()
}

fn release_rollout_approvals(rollout: [u8; 48]) -> Vec<SignedApprovalFact> {
    ROLLOUT_APPROVAL_ROLES
        .iter()
        .enumerate()
        .map(|(index, role)| signed_approval(*role, rollout, 101 + index as u8))
        .collect()
}

fn release_input<'a>(
    terms_approvals: &'a [SignedApprovalFact],
    rollout_approvals: &'a [SignedApprovalFact],
    drills: &'a [IncidentDrillKind],
    recovery_approvals: &'a [RecoveryApproval],
) -> ReleaseControlInput<'a> {
    ReleaseControlInput {
        environment: ReleaseEnvironment::Synthetic,
        terms_disposition: GateDisposition::Continue,
        pilot_disposition: GateDisposition::Continue,
        cohort_disposition: GateDisposition::Continue,
        terms_digest: d48(120),
        rollout_digest: d48(121),
        cohort_digest: d48(122),
        build_digest: d48(123),
        operator_evidence_digest: d48(124),
        monitoring_window_digest: d48(125),
        exit_plan_digest: d48(126),
        abort_owner_alias: alias(120),
        incident_roster_digest: d48(127),
        terms_approvals,
        rollout_approvals,
        completed_drills: drills,
        scope_digest: d48(128),
        incident_digest: d48(129),
        recovery_plan_digest: d48(130),
        recovery_approvals,
        active_alert: None,
        promotion_halt_active: false,
        write_freeze_active: false,
        external_payload_present: false,
        evaluation_time_ms: 5_000,
    }
}

fn release_inputs() -> (
    Vec<SignedApprovalFact>,
    Vec<SignedApprovalFact>,
    Vec<IncidentDrillKind>,
    Vec<RecoveryApproval>,
) {
    (
        release_terms_approvals(d48(120)),
        release_rollout_approvals(d48(121)),
        IncidentDrillKind::required().to_vec(),
        dual_approval_facts(d48(129), d48(128), d48(130)),
    )
}

mod part_1;
