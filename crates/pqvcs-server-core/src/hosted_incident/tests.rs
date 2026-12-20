use super::*;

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

#[test]
fn m7inc_sev1_sev2_sev3_routing_and_acknowledgement_clocks() {
    let sev1 = route(IncidentTrigger::CompromisedSigningIdentity);
    assert_eq!(sev1.severity, AlertSeverity::Sev1);
    assert_eq!(
        sev1.containment,
        ContainmentRequirement::StopScopedMutationAndPreserveEvidence
    );
    assert_eq!(sev1.acknowledgement_due_ms, 360_000);
    assert_eq!(sev1.notification_decision_due_ms, 960_000);
    assert!(sev1.write_freeze_required);
    assert!(sev1.unsafe_read_freeze_required);
    assert!(sev1.promotion_halt_required);
    assert_eq!(
        sev1.initial_pages
            .iter()
            .map(|role| role.role)
            .collect::<Vec<_>>(),
        vec![
            IncidentRole::IncidentCommander,
            IncidentRole::SecurityCustodyOwner
        ]
    );

    let sev2 = route(IncidentTrigger::ServiceOutage);
    assert_eq!(sev2.severity, AlertSeverity::Sev2);
    assert_eq!(sev2.acknowledgement_due_ms, 960_000);
    assert!(!sev2.write_freeze_required);
    assert!(sev2.promotion_halt_required);

    let sev3 = route(IncidentTrigger::LostTelemetry);
    assert_eq!(sev3.severity, AlertSeverity::Sev3);
    assert_eq!(sev3.acknowledgement_due_ms, 3_660_000);
    assert!(!sev3.promotion_halt_required);

    assert_eq!(
        evaluate_acknowledgement(&sev1, 360_000).unwrap(),
        AcknowledgementOutcome::Timely
    );
    assert_eq!(
        evaluate_acknowledgement(&sev1, 360_001).unwrap(),
        AcknowledgementOutcome::LateEscalationRequired
    );
}

#[test]
fn m7inc_on_call_schedule_requires_continuous_distinct_coverage() {
    assert_eq!(schedule().slots().len(), 6);

    let missing_role: Vec<OnCallSlot> = schedule()
        .slots()
        .iter()
        .copied()
        .filter(|slot| slot.role != IncidentRole::RecoveryOwner)
        .collect();
    assert!(matches!(
        OnCallSchedule::new(missing_role),
        Err(HostedIncidentError::MissingOwner(
            IncidentRole::RecoveryOwner
        ))
    ));

    let mut gap: Vec<OnCallSlot> = schedule()
        .slots()
        .iter()
        .copied()
        .filter(|slot| slot.role != IncidentRole::IncidentCommander)
        .collect();
    gap.push(OnCallSlot {
        role: IncidentRole::IncidentCommander,
        primary_alias: alias(2),
        backup_alias: alias(42),
        start_minute: 0,
        end_minute: 100,
    });
    gap.push(OnCallSlot {
        role: IncidentRole::IncidentCommander,
        primary_alias: alias(3),
        backup_alias: alias(43),
        start_minute: 101,
        end_minute: WEEK_MINUTES,
    });
    assert!(matches!(
        OnCallSchedule::new(gap),
        Err(HostedIncidentError::InvalidInput(
            "on-call coverage gap-or-overlap"
        ))
    ));
}

#[test]
fn m7inc_lost_telemetry_is_sev3_and_does_not_change_verdict_controls() {
    let routing = route(IncidentTrigger::LostTelemetry);
    assert_eq!(routing.severity, AlertSeverity::Sev3);
    assert_eq!(
        routing.containment,
        ContainmentRequirement::ShedOrQueueNonessentialWork
    );
    assert!(!routing.write_freeze_required);
    assert!(!routing.unsafe_read_freeze_required);
    assert!(!routing.promotion_halt_required);
}

#[test]
fn m7inc_notification_templates_are_fixed_shape_and_simulated_only() {
    let draft = prepare_notification(
        NotificationTemplate::InitialPage,
        AlertSeverity::Sev1,
        d48(1),
        d48(2),
        SimulatedRecipient::IncidentCommandBridge,
        1_000,
    )
    .unwrap();
    assert_eq!(draft.delivery, NotificationDelivery::SimulatedOnly);
    assert_eq!(draft.template, NotificationTemplate::InitialPage);
    assert!(prepare_notification(
        NotificationTemplate::InitialPage,
        AlertSeverity::None,
        d48(1),
        d48(2),
        SimulatedRecipient::IncidentCommandBridge,
        1_000,
    )
    .is_err());
}

#[test]
fn m7inc_evidence_access_rules_are_scoped_expiring_and_redacted() {
    let permit = IncidentEvidencePermit {
        scope_digest: d48(1),
        incident_digest: d48(2),
        actor_alias: alias(3),
        role: IncidentRole::SecurityCustodyOwner,
        capabilities: BTreeSet::from([
            IncidentEvidenceCapability::ReadMetadata,
            IncidentEvidenceCapability::OpenPreservedEvidence,
        ]),
        not_before_ms: 1_000,
        expires_at_ms: 2_000,
        max_items: 8,
    };
    let grant = authorize_evidence_access(
        &permit,
        &d48(1),
        &d48(2),
        IncidentEvidenceCapability::OpenPreservedEvidence,
        1_500,
        4,
    )
    .unwrap();
    assert_eq!(
        grant.access_class,
        EvidenceAccessClass::SealedPreservedEvidence
    );
    assert!(grant.audit_required);
    assert!(authorize_evidence_access(
        &permit,
        &d48(9),
        &d48(2),
        IncidentEvidenceCapability::ReadMetadata,
        1_500,
        1,
    )
    .is_err());
    assert!(authorize_evidence_access(
        &permit,
        &d48(1),
        &d48(2),
        IncidentEvidenceCapability::ExportRedactedEvidence,
        1_500,
        1,
    )
    .is_err());
    assert!(authorize_evidence_access(
        &permit,
        &d48(1),
        &d48(2),
        IncidentEvidenceCapability::ReadMetadata,
        2_000,
        1,
    )
    .is_err());
}

#[test]
fn m7inc_scoped_write_freeze_blocks_only_matching_scope_and_unsafe_reads() {
    let frozen_scope = d48(1);
    let other_scope = d48(2);
    let active = freeze(frozen_scope, d48(3));
    assert_eq!(
        evaluate_scoped_write(&[active], &frozen_scope, 1_500).unwrap(),
        ScopedAccessDecision::WriteFrozen {
            reason: WriteFreezeReason::SeverityIntegrity,
            since_ms: 1_000,
        }
    );
    assert_eq!(
        evaluate_unsafe_read(&[active], &frozen_scope, 1_500).unwrap(),
        ScopedAccessDecision::UnsafeReadFrozen {
            reason: WriteFreezeReason::SeverityIntegrity,
            since_ms: 1_000,
        }
    );
    assert_eq!(
        evaluate_scoped_write(&[active], &other_scope, 1_500).unwrap(),
        ScopedAccessDecision::NotBlockedByFreeze
    );
    assert_eq!(
        evaluate_scoped_write(&[active], &frozen_scope, 999).unwrap(),
        ScopedAccessDecision::NotBlockedByFreeze
    );
}

#[test]
fn m7inc_dual_recovery_approval_requires_two_distinct_roles_and_exact_plan() {
    let incident = d48(1);
    let scope = d48(2);
    let plan = d48(3);
    let approvals = dual_approval_facts(incident, scope, plan);
    let dual = validate_dual_recovery_approvals(&approvals, incident, scope, plan, 5_000).unwrap();
    assert_eq!(dual.recovery_owner_alias, alias(21));
    assert_eq!(dual.security_owner_alias, alias(22));
    assert_ne!(dual.approval_pair_digest, [0u8; 48]);

    assert!(matches!(
        validate_dual_recovery_approvals(&[], incident, scope, plan, 5_000),
        Err(HostedIncidentError::MissingApproval(_))
    ));
    let same_actor = vec![
        recovery_approval(IncidentRole::RecoveryOwner, 21, incident, scope, plan),
        recovery_approval(
            IncidentRole::SecurityCustodyOwner,
            21,
            incident,
            scope,
            plan,
        ),
    ];
    assert!(validate_dual_recovery_approvals(&same_actor, incident, scope, plan, 5_000).is_err());
    let wrong_plan = dual_approval_facts(incident, scope, d48(9));
    assert!(validate_dual_recovery_approvals(&wrong_plan, incident, scope, plan, 5_000).is_err());
}

#[test]
fn m7inc_dual_recovery_approval_lifts_scoped_write_freeze_once() {
    let incident = d48(1);
    let scope = d48(2);
    let plan = d48(3);
    let approvals = dual_approval_facts(incident, scope, plan);
    let dual = validate_dual_recovery_approvals(&approvals, incident, scope, plan, 5_000).unwrap();
    let active = freeze(scope, incident);
    let lifted = lift_write_freeze(&active, &dual, 6_000).unwrap();
    assert_eq!(lifted.lifted_at_ms, Some(6_000));
    assert_eq!(
        evaluate_scoped_write(&[lifted], &scope, 6_000).unwrap(),
        ScopedAccessDecision::NotBlockedByFreeze
    );
    assert!(lift_write_freeze(&lifted, &dual, 7_000).is_err());
}

#[test]
fn m7inc_incident_closure_requires_timestamped_recovery_and_owner_review() {
    let routing = route(IncidentTrigger::ConflictingWitnesses);
    let timeline = IncidentTimeline {
        detected_ms: routing.detected_ms,
        acknowledged_ms: 300_000,
        contained_ms: 400_000,
        evidence_access_ms: 420_000,
        escalated_ms: None,
        notification_decision_ms: 500_000,
        recovery_started_ms: 600_000,
        recovery_completed_ms: 700_000,
        owner_review_ms: 800_000,
        closed_ms: 900_000,
    };
    let review = PostIncidentReview {
        root_cause_digest: d48(1),
        corrective_owner_alias: alias(8),
        corrective_action_digest: d48(2),
        retest_digest: d48(3),
        reviewer_alias: alias(9),
    };
    let closure = evaluate_incident_closure(&routing, &timeline, &review).unwrap();
    assert!(closure.owner_reviewed);

    let mut regressed = timeline;
    regressed.recovery_started_ms = 100_000;
    assert!(matches!(
        evaluate_incident_closure(&routing, &regressed, &review),
        Err(HostedIncidentError::TimelineOrder(_))
    ));
}

#[test]
fn m7inc_incident_closure_blocks_missing_corrective_owner_retest_or_late_escalation() {
    let routing = route(IncidentTrigger::ServiceOutage);
    let timeline = IncidentTimeline {
        detected_ms: routing.detected_ms,
        acknowledged_ms: routing.acknowledgement_due_ms + 1,
        contained_ms: 900_000,
        evidence_access_ms: 910_000,
        escalated_ms: None,
        notification_decision_ms: 920_000,
        recovery_started_ms: 930_000,
        recovery_completed_ms: 940_000,
        owner_review_ms: 950_000,
        closed_ms: 960_000,
    };
    let review = PostIncidentReview {
        root_cause_digest: d48(1),
        corrective_owner_alias: alias(8),
        corrective_action_digest: d48(2),
        retest_digest: d48(3),
        reviewer_alias: alias(9),
    };
    assert!(matches!(
        evaluate_incident_closure(&routing, &timeline, &review),
        Err(HostedIncidentError::TimelineOrder(
            "late acknowledgement escalation"
        ))
    ));

    let mut missing_owner = review;
    missing_owner.corrective_owner_alias = [0u8; 16];
    let timely = IncidentTimeline {
        acknowledged_ms: 300_000,
        ..timeline
    };
    assert!(matches!(
        evaluate_incident_closure(&routing, &timely, &missing_owner),
        Err(HostedIncidentError::InvalidInput("corrective owner"))
    ));
    let mut missing_retest = review;
    missing_retest.retest_digest = [0u8; 48];
    assert!(evaluate_incident_closure(&routing, &timely, &missing_retest).is_err());
}

#[test]
fn m7inc_halt_stops_promotion_and_success_still_requires_manual_approval() {
    let mut facts = all_present_rollout();
    facts.active_alert = Some(AlertSeverity::Sev2);
    let halted = evaluate_promotion_control(PromotionStage::Canary, &facts).unwrap();
    assert_eq!(
        halted.decision,
        PromotionDecision::Halt(PromotionHaltReason::ActiveAlert)
    );
    assert!(!halted.automatic_promotion);

    facts.active_alert = None;
    let ready = evaluate_promotion_control(PromotionStage::Activation, &facts).unwrap();
    assert_eq!(ready.decision, PromotionDecision::ManualApprovalRequired);
    assert!(!ready.automatic_promotion);
}

#[test]
fn m7inc_missing_evidence_integrity_and_missed_target_halt_rollout() {
    let mut facts = all_present_rollout();
    facts.verified_backup = EvidenceState::Missing;
    let missing = evaluate_promotion_control(PromotionStage::Readers, &facts).unwrap();
    assert_eq!(
        missing.decision,
        PromotionDecision::Halt(PromotionHaltReason::MissingEvidence("verified-backup"))
    );

    let mut facts = all_present_rollout();
    facts.integrity_failure = true;
    let integrity = evaluate_promotion_control(PromotionStage::Canary, &facts).unwrap();
    assert_eq!(
        integrity.decision,
        PromotionDecision::Halt(PromotionHaltReason::IntegrityFailure)
    );

    let mut facts = all_present_rollout();
    facts.target_met = EvidenceState::Failed;
    let missed = evaluate_promotion_control(PromotionStage::Canary, &facts).unwrap();
    assert_eq!(
        missed.decision,
        PromotionDecision::Halt(PromotionHaltReason::MissedTarget)
    );
}

#[test]
fn m7inc_compatible_rollback_before_commit_and_forward_only_after_successor() {
    let facts = forward_facts();
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::BeforeSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
            &facts,
        )
        .unwrap(),
        RecoveryStrategyDecision::CompatibleRollbackPermitted
    );
    assert!(matches!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::CompatibleBinaryRollback,
            &facts,
        ),
        Err(HostedIncidentError::RollbackAfterSuccessorCommit)
    ));
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::ForwardRecovery,
            &facts,
        )
        .unwrap(),
        RecoveryStrategyDecision::ForwardRecoveryPermitted
    );
    assert!(matches!(
        select_recovery_strategy(
            DeploymentCutoverState::BeforeSuccessorCommit,
            RecoveryStrategy::HistoryRollback,
            &facts,
        ),
        Err(HostedIncidentError::DestructiveRollback)
    ));
}

#[test]
fn m7inc_recovery_checklist_requires_ordered_evidence_quarantine_and_dual_approval() {
    let incident = d48(1);
    let scope = d48(2);
    let plan = d48(3);
    let approvals = dual_approval_facts(incident, scope, plan);
    let input = RecoveryChecklistInput {
        items: &checklist_items(),
        scope_digest: scope,
        incident_digest: incident,
        recovery_plan_digest: plan,
        dual_approvals: &approvals,
        old_writers_fenced: true,
        client_traffic_disabled: true,
        evaluation_time_ms: 5_000,
    };
    let permit = evaluate_recovery_checklist(input).unwrap();
    assert!(!permit.automatic_switch);

    let mut reordered = checklist_items();
    reordered.swap(1, 2);
    assert!(evaluate_recovery_checklist(RecoveryChecklistInput {
        items: &reordered,
        ..input
    })
    .is_err());

    let mut corrupt_manifest = checklist_items();
    corrupt_manifest[1].status = ChecklistItemStatus::Failed;
    assert!(evaluate_recovery_checklist(RecoveryChecklistInput {
        items: &corrupt_manifest,
        ..input
    })
    .is_err());
    assert!(evaluate_recovery_checklist(RecoveryChecklistInput {
        client_traffic_disabled: false,
        ..input
    })
    .is_err());
    assert!(evaluate_recovery_checklist(RecoveryChecklistInput {
        old_writers_fenced: false,
        ..input
    })
    .is_err());
    assert!(evaluate_recovery_checklist(RecoveryChecklistInput {
        dual_approvals: &[],
        ..input
    })
    .is_err());
}

#[test]
fn m7inc_release_gate_decision_matrix_blocks_missing_or_bad_approval() {
    let (terms, rollout, drills, recovery) = release_inputs();
    let input = release_input(&terms, &rollout, &drills, &recovery);

    let mut external = input;
    external.environment = ReleaseEnvironment::ExternalNamedCohort;
    assert!(evaluate_release_gate(external, &schedule()).is_err());

    for disposition in [
        GateDisposition::Missing,
        GateDisposition::Pending,
        GateDisposition::Revise,
        GateDisposition::Stop,
    ] {
        let mut bad = input;
        bad.pilot_disposition = disposition;
        assert!(evaluate_release_gate(bad, &schedule()).is_err());
    }

    let absent_signer = &terms[..3];
    assert!(matches!(
        evaluate_release_gate(
            release_input(absent_signer, &rollout, &drills, &recovery),
            &schedule()
        ),
        Err(HostedIncidentError::MissingApproval(_))
    ));

    let mut wrong_tenant_terms = terms.clone();
    wrong_tenant_terms[3].subject_digest = d48(200);
    assert!(matches!(
        evaluate_release_gate(
            release_input(&wrong_tenant_terms, &rollout, &drills, &recovery),
            &schedule()
        ),
        Err(HostedIncidentError::ApprovalMismatch(_))
    ));

    let mut expired_terms = terms.clone();
    expired_terms[0].expires_at_ms = 4_000;
    assert!(matches!(
        evaluate_release_gate(
            release_input(&expired_terms, &rollout, &drills, &recovery),
            &schedule()
        ),
        Err(HostedIncidentError::MissingApproval(_))
    ));

    let mut revoked_terms = terms.clone();
    revoked_terms[1].revoked = true;
    assert!(matches!(
        evaluate_release_gate(
            release_input(&revoked_terms, &rollout, &drills, &recovery),
            &schedule()
        ),
        Err(HostedIncidentError::MissingApproval(_))
    ));
}

#[test]
fn m7inc_release_gate_permits_only_fully_authorized_synthetic_control() {
    let (terms, rollout, drills, recovery) = release_inputs();
    let input = release_input(&terms, &rollout, &drills, &recovery);
    let permit = evaluate_release_gate(input, &schedule()).unwrap();
    assert!(permit.manual_activation_required);
    assert!(!permit.automatic_promotion);
    assert!(!permit.external_payload_admission());
    assert_eq!(permit.valid_until_ms, 10_000);

    let mut payload = input;
    payload.external_payload_present = true;
    assert!(evaluate_release_gate(payload, &schedule()).is_err());

    let short_drills = &drills[..drills.len() - 1];
    assert!(matches!(
        evaluate_release_gate(
            release_input(&terms, &rollout, short_drills, &recovery),
            &schedule()
        ),
        Err(HostedIncidentError::ReleaseBlocked(_))
    ));

    let mut frozen = input;
    frozen.write_freeze_active = true;
    assert!(evaluate_release_gate(frozen, &schedule()).is_err());
}

#[test]
fn m7inc_simulated_drill_matrix_covers_required_incidents() {
    assert_eq!(
        classify_incident_trigger(IncidentTrigger::SuspectedMisdelivery),
        AlertSeverity::Sev1
    );
    assert_eq!(
        classify_incident_trigger(IncidentTrigger::ConflictingWitnesses),
        AlertSeverity::Sev1
    );
    assert_eq!(
        classify_incident_trigger(IncidentTrigger::ServiceOutage),
        AlertSeverity::Sev2
    );
    assert_eq!(
        classify_incident_trigger(IncidentTrigger::FailedRestore),
        AlertSeverity::Sev2
    );
    assert_eq!(
        classify_incident_trigger(IncidentTrigger::LostTelemetry),
        AlertSeverity::Sev3
    );
    assert_eq!(IncidentDrillKind::required().len(), 13);
    assert!(IncidentDrillKind::required().contains(&IncidentDrillKind::DualRecoveryApproval));
}

#[test]
fn m7inc_m7_3_3_disclosure_operator_compromise_and_fork_rehearsal() {
    let scope = d48(2);
    let plan = d48(3);

    let disclosure = route(IncidentTrigger::PossibleDisclosure);
    assert_eq!(disclosure.severity, AlertSeverity::Sev1);
    assert_eq!(
        disclosure.containment,
        ContainmentRequirement::StopScopedMutationAndPreserveEvidence
    );
    assert!(disclosure.write_freeze_required);
    assert!(disclosure.unsafe_read_freeze_required);
    assert!(disclosure.promotion_halt_required);
    assert_eq!(
        evaluate_acknowledgement(&disclosure, 360_000).unwrap(),
        AcknowledgementOutcome::Timely
    );
    let decision = prepare_notification(
        NotificationTemplate::NotificationDecision,
        disclosure.severity,
        disclosure.incident_digest,
        scope,
        SimulatedRecipient::TenantContactSimulation,
        900_000,
    )
    .unwrap();
    assert_eq!(decision.delivery, NotificationDelivery::SimulatedOnly);

    let active_freeze = freeze(scope, disclosure.incident_digest);
    assert!(matches!(
        evaluate_scoped_write(&[active_freeze], &scope, 1_500).unwrap(),
        ScopedAccessDecision::WriteFrozen {
            reason: WriteFreezeReason::SeverityIntegrity,
            ..
        }
    ));
    assert!(matches!(
        evaluate_unsafe_read(&[active_freeze], &scope, 1_500).unwrap(),
        ScopedAccessDecision::UnsafeReadFrozen { .. }
    ));
    let permit = IncidentEvidencePermit {
        scope_digest: scope,
        incident_digest: disclosure.incident_digest,
        actor_alias: alias(44),
        role: IncidentRole::SecurityCustodyOwner,
        capabilities: BTreeSet::from([IncidentEvidenceCapability::OpenPreservedEvidence]),
        not_before_ms: 1_000,
        expires_at_ms: 8_000,
        max_items: 2,
    };
    let access = authorize_evidence_access(
        &permit,
        &scope,
        &disclosure.incident_digest,
        IncidentEvidenceCapability::OpenPreservedEvidence,
        1_500,
        1,
    )
    .unwrap();
    assert_eq!(
        access.access_class,
        EvidenceAccessClass::SealedPreservedEvidence
    );
    assert!(access.audit_required);

    let compromise = route(IncidentTrigger::CompromisedSigningIdentity);
    assert_eq!(compromise.severity, AlertSeverity::Sev1);
    assert_eq!(
        evaluate_acknowledgement(&compromise, compromise.acknowledgement_due_ms + 1).unwrap(),
        AcknowledgementOutcome::LateEscalationRequired
    );
    let escalation = prepare_notification(
        NotificationTemplate::EscalationPage,
        compromise.severity,
        compromise.incident_digest,
        scope,
        SimulatedRecipient::OperationsBridge,
        compromise.escalation_due_ms,
    )
    .unwrap();
    assert_eq!(escalation.delivery, NotificationDelivery::SimulatedOnly);
    let mut compromised = recovery_approval(
        IncidentRole::RecoveryOwner,
        21,
        compromise.incident_digest,
        scope,
        plan,
    );
    compromised.revoked = true;
    assert!(matches!(
        validate_dual_recovery_approvals(
            &[
                compromised,
                recovery_approval(
                    IncidentRole::SecurityCustodyOwner,
                    22,
                    compromise.incident_digest,
                    scope,
                    plan,
                ),
            ],
            compromise.incident_digest,
            scope,
            plan,
            5_000,
        ),
        Err(HostedIncidentError::MissingApproval(_))
    ));
    let approvals = dual_approval_facts(compromise.incident_digest, scope, plan);
    let dual = validate_dual_recovery_approvals(
        &approvals,
        compromise.incident_digest,
        scope,
        plan,
        5_000,
    )
    .unwrap();
    let compromise_freeze = freeze(scope, compromise.incident_digest);
    let lifted = lift_write_freeze(&compromise_freeze, &dual, 6_000).unwrap();
    assert_eq!(
        evaluate_scoped_write(&[lifted], &scope, 6_001).unwrap(),
        ScopedAccessDecision::NotBlockedByFreeze
    );

    let fork = route(IncidentTrigger::ConflictingWitnesses);
    assert_eq!(fork.severity, AlertSeverity::Sev1);
    assert!(matches!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::HistoryRollback,
            &forward_facts(),
        ),
        Err(HostedIncidentError::DestructiveRollback)
    ));
    assert_eq!(
        select_recovery_strategy(
            DeploymentCutoverState::AfterSuccessorCommit,
            RecoveryStrategy::ForwardRecovery,
            &forward_facts(),
        )
        .unwrap(),
        RecoveryStrategyDecision::ForwardRecoveryPermitted
    );
    let mut rollout = all_present_rollout();
    rollout.active_alert = Some(AlertSeverity::Sev1);
    let halted = evaluate_promotion_control(PromotionStage::Canary, &rollout).unwrap();
    assert_eq!(
        halted.decision,
        PromotionDecision::Halt(PromotionHaltReason::IntegrityFailure)
    );
    assert!(!halted.automatic_promotion);

    let closure = evaluate_incident_closure(
        &disclosure,
        &IncidentTimeline {
            detected_ms: disclosure.detected_ms,
            acknowledged_ms: 360_000,
            contained_ms: 400_000,
            evidence_access_ms: 420_000,
            escalated_ms: None,
            notification_decision_ms: 900_000,
            recovery_started_ms: 950_000,
            recovery_completed_ms: 1_200_000,
            owner_review_ms: 1_300_000,
            closed_ms: 1_400_000,
        },
        &PostIncidentReview {
            root_cause_digest: d48(1),
            corrective_owner_alias: alias(8),
            corrective_action_digest: d48(2),
            retest_digest: d48(3),
            reviewer_alias: alias(9),
        },
    )
    .unwrap();
    assert!(closure.owner_reviewed);
    assert_eq!(closure.severity, AlertSeverity::Sev1);
}
