use std::collections::BTreeMap;

use pqvcs_server_hosted_ops::hosted_operations::{
    commit_scoped_mutation, emit_operations_observation, evaluate_liveness, evaluate_readiness,
    evaluate_saturation, readiness_requires_scope_isolation, summarize_availability,
    validate_metric_batch, verify_audit_checkpoint, AlarmDetector, AlarmKind, AlarmTransition,
    AlertSeverity, AuditAccessCapability, AuditAccessPermit, AuditAction, AuditAtomicCommitter,
    AuditChain, AuditCheckpoint, AuditCommitReceipt, AuditEvent, AuditEventFact, AuditOutcome,
    AuditRetentionPolicy, CanaryKind, CanaryObservation, CanaryResult, DependencyHealth,
    Deployment, DetectorConfig, FairProgress, HostedOperationsError, LivenessProbe,
    MetricObservation, MetricPhase, MetricValue, OperationLatencyMeasurement, OperationOutcome,
    OperationsObservation, OperationsSink, OperationsSinkError, ReadinessProbe, RestrictedTrace,
    SampleWindow, SaturationDimension, SaturationLimits, SaturationMeasurement, ScopedMutationFact,
    ServiceLiveness, ServiceOperation, ServiceReadiness, TraceEvent, CAPACITY_WARNING_MILLIPERCENT,
    DEPLOYMENT_COUNT, MAX_AUDIT_EVENTS_PER_SCOPE, MAX_AUDIT_READ_EVENTS, METRIC_CARDINALITY_BOUND,
    METRIC_PHASE_COUNT, OPERATION_OUTCOME_COUNT, QUALIFICATION_SAMPLE_INTERVAL_MS,
    SERVICE_OPERATION_COUNT, SEVERITY_COUNT,
};

fn d48(seed: u8) -> [u8; 48] {
    [seed; 48]
}

fn d16(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn fact(action: AuditAction, revision: u64, time_ms: u64) -> AuditEventFact {
    AuditEventFact {
        scope_digest: d48(1),
        actor_alias: d16(2),
        request_digest: d48(3),
        action,
        subject_digest: d48(4),
        revision,
        outcome: AuditOutcome::Accepted,
        time_ms,
    }
}

fn mutation(revision: u64) -> ScopedMutationFact {
    ScopedMutationFact {
        subject_digest: d48(4),
        revision,
        effect_digest: d48(5),
    }
}

struct TestCommitter {
    failure: Option<HostedOperationsError>,
    committed: bool,
}

impl AuditAtomicCommitter for TestCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &ScopedMutationFact,
        _audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.committed = true;
        Ok(AuditCommitReceipt { commit_sequence: 1 })
    }
}

fn healthy_window(sequence: u64, start_ms: u64) -> SampleWindow {
    SampleWindow {
        sequence,
        start_ms,
        end_ms: start_ms + QUALIFICATION_SAMPLE_INTERVAL_MS,
        sample_received: true,
        samples_in_window: 10,
        readiness: ServiceReadiness::Ready,
        unexpected_failure_bps: 0,
        capacity_millipercent: 0,
        oldest_request_age_ms: 0,
        oldest_retry_age_ms: 0,
        queue_depth: 0,
        oldest_job_age_ms: 0,
        witness_lag_ms: 0,
        export_time_remaining_ms: 0,
        backup_lag_ms: 0,
        fair_progress: FairProgress::Preserved,
        telemetry_sink_available: true,
        integrity_violation: false,
        cross_scope_access: false,
        fork_evidence: false,
        purge_deadline_missed: false,
        purge_safety_floor_violation: false,
    }
}

#[test]
fn m7sig_audit_chain_hash_links_and_checkpoint_verify() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let first = chain
        .prepare_event(fact(AuditAction::Enroll, 1, 1_000))
        .unwrap();
    assert_eq!(first.prior_event_digest(), &[0u8; 48]);
    chain.accept_committed(first.clone()).unwrap();
    let second = chain
        .prepare_event(fact(AuditAction::WitnessRepair, 2, 2_000))
        .unwrap();
    assert_eq!(second.prior_event_digest(), first.digest());
    chain.accept_committed(second.clone()).unwrap();

    let decoded = AuditEvent::decode(second.payload()).unwrap();
    assert_eq!(decoded, second);
    let replayed = AuditChain::replay(&[first, second]).unwrap();
    assert_eq!(replayed.event_count(), 2);
    assert_eq!(replayed.head_digest(), chain.head_digest());

    let checkpoint = chain.checkpoint(3_000).unwrap();
    assert_eq!(checkpoint.event_count(), 2);
    assert_eq!(checkpoint.head_digest(), chain.head_digest());
    let decoded_checkpoint = AuditCheckpoint::decode(checkpoint.payload()).unwrap();
    assert_eq!(decoded_checkpoint, checkpoint);
    verify_audit_checkpoint(&chain, &decoded_checkpoint).unwrap();
}

#[test]
fn m7sig_audit_durability_loss_blocks_mutation() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let mut committer = TestCommitter {
        failure: Some(HostedOperationsError::AuditUnavailable),
        committed: false,
    };
    let error = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact(AuditAction::Enroll, 1, 1_000),
        mutation(1),
    )
    .unwrap_err();
    assert_eq!(error, HostedOperationsError::AuditUnavailable);
    assert!(!committer.committed);
    assert_eq!(chain.event_count(), 0);
    assert_eq!(chain.head_digest(), &[0u8; 48]);
}

#[test]
fn m7sig_atomic_commit_advances_chain_once() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let mut committer = TestCommitter {
        failure: None,
        committed: false,
    };
    let committed = commit_scoped_mutation(
        &mut chain,
        &mut committer,
        fact(AuditAction::EvidenceWrite, 7, 1_000),
        mutation(7),
    )
    .unwrap();
    assert!(committer.committed);
    assert_eq!(committed.receipt.commit_sequence, 1);
    assert_eq!(chain.event_count(), 1);
    assert_eq!(chain.head_digest(), committed.audit_event.digest());
}

#[test]
fn m7sig_metric_cardinality_is_bounded_and_unique() {
    assert_eq!(ServiceOperation::all().len(), SERVICE_OPERATION_COUNT);
    assert_eq!(MetricPhase::all().len(), METRIC_PHASE_COUNT);
    assert_eq!(OperationOutcome::all().len(), OPERATION_OUTCOME_COUNT);
    assert_eq!(Deployment::all().len(), DEPLOYMENT_COUNT);
    assert_eq!(AlertSeverity::all().len(), SEVERITY_COUNT);
    assert_eq!(
        METRIC_CARDINALITY_BOUND,
        SERVICE_OPERATION_COUNT
            * METRIC_PHASE_COUNT
            * OPERATION_OUTCOME_COUNT
            * DEPLOYMENT_COUNT
            * SEVERITY_COUNT
    );

    let observation = MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(12),
        time_ms: 1_000,
    };
    validate_metric_batch(std::slice::from_ref(&observation)).unwrap();
    let duplicate = validate_metric_batch(&[observation.clone(), observation]).unwrap_err();
    assert!(matches!(duplicate, HostedOperationsError::InvalidInput(_)));
}

#[test]
fn m7sig_latency_separates_phases_and_end_to_end() {
    let mut phases = BTreeMap::new();
    phases.insert(MetricPhase::Local, 10);
    phases.insert(MetricPhase::Transport, 20);
    phases.insert(MetricPhase::Storage, 70);
    let measurement = OperationLatencyMeasurement {
        operation: ServiceOperation::Export,
        deployment: Deployment::Active,
        result: OperationOutcome::HostAccepted,
        expected_negative: false,
        phase_durations_ms: phases,
        end_to_end_ms: 130,
        deadline_ms: 200,
        correlation_id: d16(9),
    };
    let summary = summarize_availability(&[measurement]).unwrap();
    assert_eq!(summary.end_to_end_p50_ms, 130);
    assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Local][0], 10);
    assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Transport][0], 20);
    assert_eq!(summary.phase_percentiles_ms[&MetricPhase::Storage][0], 70);
    assert!(summary.meets_99_percent_target());
    assert_eq!(summary.unexpected_failures, 0);
}

#[test]
fn m7sig_availability_excludes_expected_negative_faults() {
    let mut phases = BTreeMap::new();
    phases.insert(MetricPhase::Storage, 10);
    let base = OperationLatencyMeasurement {
        operation: ServiceOperation::Read,
        deployment: Deployment::Active,
        result: OperationOutcome::HostAccepted,
        expected_negative: false,
        phase_durations_ms: phases.clone(),
        end_to_end_ms: 20,
        deadline_ms: 100,
        correlation_id: d16(1),
    };
    let mut retry = base.clone();
    retry.result = OperationOutcome::HostInertRetry;
    retry.correlation_id = d16(3);
    let mut fault = base.clone();
    fault.result = OperationOutcome::HostUnavailable;
    fault.expected_negative = true;
    fault.correlation_id = d16(2);
    let summary = summarize_availability(&[base, retry, fault]).unwrap();
    assert_eq!(summary.eligible_operations, 2);
    assert_eq!(summary.completed_within_deadline, 2);
    assert_eq!(summary.unexpected_failures, 0);
}

#[test]
fn m7sig_alert_and_clear_timing_missing_samples() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut missing = healthy_window(1, 1_000);
    missing.sample_received = false;
    missing.samples_in_window = 0;
    missing.readiness = ServiceReadiness::NotReady;
    missing.fair_progress = FairProgress::Unknown;
    missing.telemetry_sink_available = false;
    assert!(detector.observe(missing).unwrap().transitions.is_empty());

    let mut second = missing;
    second.sequence = 2;
    second.start_ms = 16_000;
    second.end_ms = 31_000;
    let update = detector.observe(second).unwrap();
    assert!(update.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::MissingSamples
    )));

    let third = healthy_window(3, 31_000);
    assert!(detector.observe(third).unwrap().transitions.is_empty());
    let fourth = healthy_window(4, 46_000);
    let clear = detector.observe(fourth).unwrap();
    assert!(clear.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::Cleared {
            kind: AlarmKind::MissingSamples,
            owner_reviewed: false,
            ..
        }
    )));
}

#[test]
fn m7sig_missing_sample_shape_cannot_carry_stale_health() {
    let mut missing = healthy_window(1, 1_000);
    missing.sample_received = false;
    missing.samples_in_window = 0;
    missing.readiness = ServiceReadiness::NotReady;
    missing.fair_progress = FairProgress::Unknown;
    missing.telemetry_sink_available = false;
    missing.validate().unwrap();

    missing.integrity_violation = true;
    assert_eq!(
        missing.validate().unwrap_err(),
        HostedOperationsError::InvalidInput("missing sample shape")
    );
}

#[test]
fn m7sig_sample_interval_is_exactly_fifteen_seconds() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut window = healthy_window(1, 1_000);
    window.end_ms = window.start_ms + QUALIFICATION_SAMPLE_INTERVAL_MS - 1;
    assert_eq!(
        detector.observe(window).unwrap_err(),
        HostedOperationsError::InvalidInput("sample interval")
    );
}

#[test]
fn m7sig_empty_windows_are_unknown_not_healthy() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut window = healthy_window(1, 1_000);
    window.samples_in_window = 0;
    assert!(window.is_unknown_or_empty());
    assert!(detector.observe(window).unwrap().transitions.is_empty());
    let mut second = healthy_window(2, 16_000);
    second.samples_in_window = 0;
    detector.observe(second).unwrap();
    assert_eq!(detector.trailing_healthy_windows(), 0);
}

#[test]
fn m7sig_immediate_integrity_requires_owner_review_to_clear() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut violation = healthy_window(1, 1_000);
    violation.integrity_violation = true;
    let update = detector.observe(violation).unwrap();
    assert!(update.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::IntegrityViolation && alarm.severity == AlertSeverity::Sev1
    )));

    detector.observe(healthy_window(2, 16_000)).unwrap();
    let update = detector.observe(healthy_window(3, 31_000)).unwrap();
    assert!(update.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::OwnerReviewRequired(alarm) if alarm.kind == AlarmKind::IntegrityViolation
    )));
    assert!(!detector.active_alarms().is_empty());
    let cleared = detector
        .record_owner_review(AlarmKind::IntegrityViolation, 40_000)
        .unwrap();
    assert!(matches!(
        cleared,
        AlarmTransition::Cleared {
            kind: AlarmKind::IntegrityViolation,
            owner_reviewed: true,
            ..
        }
    ));
    assert!(detector.active_alarms().is_empty());
}

#[test]
fn m7sig_unexpected_failure_rate_uses_two_minute_window() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    for sequence in 1..=8u64 {
        let start = 1_000 + (sequence - 1) * QUALIFICATION_SAMPLE_INTERVAL_MS;
        let mut window = healthy_window(sequence, start);
        window.unexpected_failure_bps = 101;
        let update = detector.observe(window).unwrap();
        if sequence < 8 {
            assert!(update.transitions.is_empty());
        } else {
            assert!(update.transitions.iter().any(|transition| matches!(
                transition,
                AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::UnexpectedFailureRate
            )));
        }
    }
}

#[test]
fn m7sig_readiness_probe_conservative_failures() {
    let ready = evaluate_readiness(ReadinessProbe {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Healthy,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        telemetry: DependencyHealth::Healthy,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    });
    assert_eq!(ready, ServiceReadiness::Ready);

    let unknown_audit = evaluate_readiness(ReadinessProbe {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Unknown,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        telemetry: DependencyHealth::Healthy,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    });
    assert_eq!(unknown_audit, ServiceReadiness::NotReady);

    let telemetry_down = evaluate_readiness(ReadinessProbe {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Healthy,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        telemetry: DependencyHealth::Unavailable,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    });
    assert_eq!(telemetry_down, ServiceReadiness::Degraded);
    assert!(readiness_requires_scope_isolation(unknown_audit));
    assert!(!readiness_requires_scope_isolation(telemetry_down));
}

#[test]
fn m7sig_saturation_warns_at_eighty_percent() {
    let limits = SaturationLimits {
        max_request_age_ms: 30_000,
        max_retry_age_ms: 30_000,
        max_queue_depth: 1_024,
        max_oldest_job_age_ms: 900_000,
        max_witness_lag_ms: 300_000,
        max_export_time_remaining_ms: 3_600_000,
        max_backup_lag_ms: 900_000,
    };
    let measurement = SaturationMeasurement {
        request_age_ms: 1_000,
        retry_age_ms: 1_000,
        queue_depth: 10,
        oldest_job_age_ms: 2_000,
        witness_lag_ms: 3_000,
        export_time_remaining_ms: 4_000,
        backup_lag_ms: 5_000,
    };
    assert_eq!(
        evaluate_saturation(&measurement, &limits).unwrap(),
        Vec::new()
    );
    let mut excess = measurement;
    excess.queue_depth = 1_025;
    excess.witness_lag_ms = 300_001;
    assert_eq!(
        evaluate_saturation(&excess, &limits).unwrap(),
        vec![
            SaturationDimension::QueueDepth,
            SaturationDimension::WitnessLag
        ]
    );

    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut window = healthy_window(1, 1_000);
    window.capacity_millipercent = CAPACITY_WARNING_MILLIPERCENT;
    let update = detector.observe(window).unwrap();
    assert!(update.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::CapacitySaturation && alarm.severity == AlertSeverity::Sev3
    )));
}

#[test]
fn m7sig_fair_progress_starvation_pages_sev2() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut window = healthy_window(1, 1_000);
    window.fair_progress = FairProgress::Starved;
    let update = detector.observe(window).unwrap();
    assert!(update.transitions.iter().any(|transition| matches!(
        transition,
        AlarmTransition::Alerted(alarm) if alarm.kind == AlarmKind::FairProgressStarved && alarm.severity == AlertSeverity::Sev2
    )));
}

#[test]
fn m7sig_audit_chain_replay_detects_tamper() {
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let first = chain
        .prepare_event(fact(AuditAction::Enroll, 1, 1_000))
        .unwrap();
    chain.accept_committed(first.clone()).unwrap();
    let second = chain
        .prepare_event(fact(AuditAction::Purge, 2, 2_000))
        .unwrap();

    let mut tampered_fact = second.fact().to_owned();
    tampered_fact.revision = 3;
    let tampered = AuditEvent::new(tampered_fact, [0u8; 48]).unwrap();
    let error = AuditChain::replay(&[first, tampered]).unwrap_err();
    assert_eq!(error, HostedOperationsError::AuditChainMismatchAfterCommit);
}

#[test]
fn m7sig_audit_chain_from_verified_head_validates_invariants() {
    // Valid genesis head.
    let genesis = AuditChain::from_verified_head(d48(1), [0u8; 48], 0, 0).unwrap();
    assert_eq!(genesis.scope_digest(), &d48(1));
    assert_eq!(genesis.head_digest(), &[0u8; 48]);
    assert_eq!(genesis.last_time_ms(), 0);
    assert_eq!(genesis.event_count(), 0);

    // Valid non-genesis head, including at the retention boundary.
    let non_genesis = AuditChain::from_verified_head(d48(1), d48(9), 2_500, 42).unwrap();
    assert_eq!(non_genesis.scope_digest(), &d48(1));
    assert_eq!(non_genesis.head_digest(), &d48(9));
    assert_eq!(non_genesis.last_time_ms(), 2_500);
    assert_eq!(non_genesis.event_count(), 42);
    let at_limit =
        AuditChain::from_verified_head(d48(1), d48(9), 2_500, MAX_AUDIT_EVENTS_PER_SCOPE).unwrap();
    assert_eq!(at_limit.event_count(), MAX_AUDIT_EVENTS_PER_SCOPE);

    // Zero scope_digest is always rejected.
    assert_eq!(
        AuditChain::from_verified_head([0u8; 48], [0u8; 48], 0, 0).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain scope")
    );
    assert_eq!(
        AuditChain::from_verified_head([0u8; 48], d48(9), 1_000, 1).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain scope")
    );

    // Genesis head with non-zero head_digest or non-zero last_time_ms is rejected.
    assert_eq!(
        AuditChain::from_verified_head(d48(1), d48(9), 0, 0).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain genesis head")
    );
    assert_eq!(
        AuditChain::from_verified_head(d48(1), [0u8; 48], 1_000, 0).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain genesis head")
    );

    // Non-genesis head with zero head_digest or zero last_time_ms is rejected.
    assert_eq!(
        AuditChain::from_verified_head(d48(1), [0u8; 48], 1_000, 1).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain head")
    );
    assert_eq!(
        AuditChain::from_verified_head(d48(1), d48(9), 0, 1).unwrap_err(),
        HostedOperationsError::InvalidInput("audit chain last time")
    );

    // Exceeding MAX_AUDIT_EVENTS_PER_SCOPE is rejected.
    assert_eq!(
        AuditChain::from_verified_head(d48(1), d48(9), 1_000, MAX_AUDIT_EVENTS_PER_SCOPE + 1)
            .unwrap_err(),
        HostedOperationsError::CapacityExceeded("audit retention")
    );
}

#[test]
fn m7sig_audit_access_and_retention_are_bounded() {
    let permit = AuditAccessPermit {
        scope_digest: d48(1),
        actor_alias: d16(2),
        capability: AuditAccessCapability::ReadEvents,
        not_before_ms: 1_000,
        expires_at_ms: 2_000,
        max_events: MAX_AUDIT_READ_EVENTS,
    };
    assert!(permit.permits(
        &d48(1),
        &d16(2),
        AuditAccessCapability::ReadEvents,
        1_500,
        10,
    ));
    assert!(!permit.permits(
        &d48(1),
        &d16(2),
        AuditAccessCapability::ReadEvents,
        2_000,
        10,
    ));
    assert!(!permit.permits(
        &d48(9),
        &d16(2),
        AuditAccessCapability::ReadEvents,
        1_500,
        10,
    ));
    assert!(!permit.permits(
        &d48(1),
        &d16(2),
        AuditAccessCapability::ExportAudit,
        1_500,
        10,
    ));
    assert!(!permit.permits(
        &d48(1),
        &d16(2),
        AuditAccessCapability::ReadEvents,
        1_500,
        MAX_AUDIT_READ_EVENTS + 1,
    ));

    let retention = AuditRetentionPolicy::new(10_000, 100).unwrap();
    assert!(retention.retains(1_000, 11_000).unwrap());
    assert!(!retention.retains(1_000, 11_001).unwrap());
    assert!(AuditRetentionPolicy::new(10_000, MAX_AUDIT_EVENTS_PER_SCOPE + 1).is_err());
}

#[test]
fn m7sig_liveness_is_separate_from_readiness() {
    assert_eq!(
        evaluate_liveness(LivenessProbe {
            process_progressing: true,
            clock_known: true,
        }),
        ServiceLiveness::Live
    );
    assert_eq!(
        evaluate_liveness(LivenessProbe {
            process_progressing: true,
            clock_known: false,
        }),
        ServiceLiveness::Unknown
    );
    assert_eq!(
        evaluate_liveness(LivenessProbe {
            process_progressing: false,
            clock_known: true,
        }),
        ServiceLiveness::NotLive
    );
}

#[test]
fn m7sig_simultaneous_immediate_alarms_all_page() {
    let mut detector = AlarmDetector::new(DetectorConfig::default()).unwrap();
    let mut window = healthy_window(1, 1_000);
    window.integrity_violation = true;
    window.fork_evidence = true;
    let update = detector.observe(window).unwrap();
    assert!(update
        .active_alarms
        .iter()
        .any(|alarm| alarm.kind == AlarmKind::IntegrityViolation));
    assert!(update
        .active_alarms
        .iter()
        .any(|alarm| alarm.kind == AlarmKind::ForkEvidence));
}

#[test]
fn m7sig_redacted_observations_have_no_raw_content_markers() {
    let metric = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Download,
        phase: MetricPhase::EndToEnd,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(10),
        time_ms: 1_000,
    });
    let trace = OperationsObservation::Trace(RestrictedTrace {
        correlation_id: d16(8),
        operation: ServiceOperation::Download,
        phase: MetricPhase::EndToEnd,
        event: TraceEvent::Finish,
        result: OperationOutcome::HostAccepted,
        time_ms: 1_000,
    });
    let mut chain = AuditChain::new(d48(1)).unwrap();
    let event = chain
        .prepare_event(fact(AuditAction::EvidenceWrite, 1, 1_000))
        .unwrap();
    chain.accept_committed(event.clone()).unwrap();
    let checkpoint = chain.checkpoint(2_000).unwrap();
    let audit_rendered = format!(
        "{:?}{}{}",
        event.fact(),
        String::from_utf8_lossy(event.payload()),
        String::from_utf8_lossy(checkpoint.payload())
    )
    .to_lowercase();
    let rendered = format!("{:?}{:?}{}", metric, trace, audit_rendered).to_lowercase();
    for forbidden in [
        "secret-token-value",
        "tenant-alpha",
        "private-key",
        "payload-plaintext",
        "/home/",
        "bearer ",
    ] {
        assert!(!rendered.contains(forbidden));
    }
}

struct MemorySink {
    observations: Vec<OperationsObservation>,
}

impl OperationsSink for MemorySink {
    fn emit(&mut self, observation: &OperationsObservation) -> Result<(), OperationsSinkError> {
        self.observations.push(observation.clone());
        Ok(())
    }
}

#[test]
fn m7sig_operations_sink_and_canary_contract() {
    let mut sink = MemorySink {
        observations: Vec::new(),
    };
    let canary = OperationsObservation::Canary(CanaryObservation {
        kind: CanaryKind::Export,
        result: CanaryResult::Pass,
        correlation_id: d16(3),
        proof_digest: d48(6),
        audit_event_digest: d48(7),
        latency_ms: 100,
        deadline_ms: 200,
        time_ms: 1_000,
    });
    emit_operations_observation(&mut sink, &canary).unwrap();
    assert_eq!(sink.observations, vec![canary]);

    let invalid = OperationsObservation::Canary(CanaryObservation {
        kind: CanaryKind::Witness,
        result: CanaryResult::Pass,
        correlation_id: d16(4),
        proof_digest: d48(6),
        audit_event_digest: d48(7),
        latency_ms: 300,
        deadline_ms: 200,
        time_ms: 1_000,
    });
    let error = emit_operations_observation(&mut sink, &invalid).unwrap_err();
    assert!(matches!(error, OperationsSinkError::Rejected(_)));

    let missing_evidence = OperationsObservation::Canary(CanaryObservation {
        kind: CanaryKind::Witness,
        result: CanaryResult::Pass,
        correlation_id: d16(4),
        proof_digest: [0u8; 48],
        audit_event_digest: d48(7),
        latency_ms: 100,
        deadline_ms: 200,
        time_ms: 1_000,
    });
    let error = emit_operations_observation(&mut sink, &missing_evidence).unwrap_err();
    assert!(matches!(error, OperationsSinkError::Rejected(_)));
}
