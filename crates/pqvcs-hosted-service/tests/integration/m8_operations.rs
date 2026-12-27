use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pqvcs_hosted_service::operations::{
    FileOperationsSink, OperationsReadinessInput, ServiceOperationsAdapter, TelemetryEmission,
};
use pqvcs_server_hosted_ops::hosted_incident::{
    AcknowledgementOutcome, EvidenceAccessClass, IncidentEvidenceCapability,
    IncidentEvidencePermit, IncidentRole, IncidentTrigger, NotificationDelivery,
    NotificationTemplate, OnCallSchedule, OnCallSlot, RecoveryApproval, ScopedAccessDecision,
    SimulatedRecipient,
};
use pqvcs_server_hosted_ops::hosted_operations::Deployment;
use pqvcs_server_hosted_ops::hosted_operations::{
    AlarmKind, AlarmLifecycle, AlarmTransition, AlertSeverity, AuditAction, AuditAtomicCommitter,
    AuditCommitReceipt, AuditEvent, AuditOutcome, CanaryKind, CanaryObservation, CanaryResult,
    DependencyHealth, DetectorConfig, DetectorUpdate, FairProgress, HostedOperationsError,
    MetricObservation, MetricPhase, MetricValue, OperationOutcome, OperationsObservation,
    OperationsSink, OperationsSinkError, SampleWindow, ServiceOperation, ServiceReadiness,
    METRIC_CARDINALITY_BOUND,
};

fn d48(byte: u8) -> [u8; 48] {
    [byte; 48]
}
fn d16(byte: u8) -> [u8; 16] {
    [byte; 16]
}

struct TestCommitter {
    failure: Option<HostedOperationsError>,
    commits: Arc<Mutex<usize>>,
}

impl AuditAtomicCommitter for TestCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &pqvcs_server_hosted_ops::hosted_operations::ScopedMutationFact,
        _audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        *self.commits.lock().expect("commit count") += 1;
        Ok(AuditCommitReceipt {
            commit_sequence: *self.commits.lock().expect("commit count") as u64,
        })
    }
}

struct BrokenSink;
impl OperationsSink for BrokenSink {
    fn emit(&mut self, _observation: &OperationsObservation) -> Result<(), OperationsSinkError> {
        Err(OperationsSinkError::Unavailable)
    }
}

fn schedule() -> OnCallSchedule {
    OnCallSchedule::new(
        IncidentRole::all()
            .into_iter()
            .enumerate()
            .map(|(index, role)| OnCallSlot {
                role,
                primary_alias: d16(0x20 + index as u8),
                backup_alias: d16(0x40 + index as u8),
                start_minute: 0,
                end_minute: 10_080,
            })
            .collect(),
    )
    .expect("on-call schedule")
}

fn adapter<C, S>(committer: C, sink: Option<S>) -> ServiceOperationsAdapter<C, S>
where
    C: AuditAtomicCommitter,
    S: OperationsSink,
{
    ServiceOperationsAdapter::new(committer, sink, DetectorConfig::default(), schedule())
        .expect("operations adapter")
}

fn audit_fact(time_ms: u64) -> pqvcs_server_hosted_ops::hosted_operations::AuditEventFact {
    pqvcs_server_hosted_ops::hosted_operations::AuditEventFact {
        scope_digest: d48(1),
        actor_alias: d16(2),
        request_digest: d48(3),
        action: AuditAction::Enroll,
        subject_digest: d48(4),
        revision: 1,
        outcome: AuditOutcome::Accepted,
        time_ms,
    }
}

fn mutation() -> pqvcs_server_hosted_ops::hosted_operations::ScopedMutationFact {
    pqvcs_server_hosted_ops::hosted_operations::ScopedMutationFact {
        subject_digest: d48(4),
        revision: 1,
        effect_digest: d48(5),
    }
}

fn metric() -> OperationsObservation {
    OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Enroll,
        phase: MetricPhase::EndToEnd,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Canary,
        severity: pqvcs_server_hosted_ops::hosted_operations::AlertSeverity::None,
        value: MetricValue::DurationMs(25),
        time_ms: 1_000,
    })
}

fn readiness_input() -> OperationsReadinessInput {
    OperationsReadinessInput {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Healthy,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    }
}

fn window(sequence: u64, start_ms: u64, readiness: ServiceReadiness) -> SampleWindow {
    SampleWindow {
        sequence,
        start_ms,
        end_ms: start_ms + 15_000,
        sample_received: true,
        samples_in_window: 10,
        readiness,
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

fn missing_window(sequence: u64, start_ms: u64) -> SampleWindow {
    SampleWindow {
        sample_received: false,
        samples_in_window: 0,
        readiness: ServiceReadiness::NotReady,
        unexpected_failure_bps: 0,
        fair_progress: FairProgress::Unknown,
        telemetry_sink_available: false,
        ..window(sequence, start_ms, ServiceReadiness::NotReady)
    }
}

fn started_kinds(update: &DetectorUpdate) -> Vec<AlarmKind> {
    update
        .transitions
        .iter()
        .filter_map(|transition| match transition {
            AlarmTransition::Alerted(alarm) => Some(alarm.kind),
            _ => None,
        })
        .collect()
}

fn cleared_kinds(update: &DetectorUpdate) -> Vec<(AlarmKind, bool)> {
    update
        .transitions
        .iter()
        .filter_map(|transition| match transition {
            AlarmTransition::Cleared {
                kind,
                owner_reviewed,
                ..
            } => Some((*kind, *owner_reviewed)),
            _ => None,
        })
        .collect()
}

static TEMP_ID: AtomicU64 = AtomicU64::new(0);
fn temp_spool_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "pqvcs-m8-operations-{name}-{}-{}.spool",
        std::process::id(),
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

#[test]
fn m8_operations_audit_loss_stops_write_before_mutation() {
    let commits = Arc::new(Mutex::new(0usize));
    let committer = TestCommitter {
        failure: Some(HostedOperationsError::AuditUnavailable),
        commits: commits.clone(),
    };
    let mut service = adapter(committer, None::<BrokenSink>);
    let error = service
        .commit_mutation(audit_fact(1_000), mutation(), 1_000)
        .expect_err("audit loss must block the mutation");
    assert_eq!(error.code(), "ERR_M7_AUDIT_UNAVAILABLE");
    assert_eq!(*commits.lock().expect("commits"), 0);
    assert!(service.audit_checkpoint(d48(1), 2_000).is_err());

    let mut readiness = readiness_input();
    readiness.mandatory_audit = DependencyHealth::Unavailable;
    assert_eq!(
        service.evaluate_readiness(readiness),
        ServiceReadiness::NotReady
    );
}

#[test]
fn m8_operations_atomic_audit_checkpoint_matches_independent_head_and_rejects_stale() {
    let commits = Arc::new(Mutex::new(0usize));
    let committer = TestCommitter {
        failure: None,
        commits: commits.clone(),
    };
    let mut service = adapter(committer, None::<BrokenSink>);
    let first = service
        .commit_mutation(audit_fact(1_000), mutation(), 1_000)
        .expect("first commit");
    assert_eq!(first.receipt.commit_sequence, 1);
    assert_eq!(*commits.lock().expect("commits"), 1);
    let first_checkpoint = service
        .audit_checkpoint(d48(1), 2_000)
        .expect("first checkpoint");
    service
        .verify_independent_audit_checkpoint(&first_checkpoint)
        .expect("current independent checkpoint");

    let mut second_fact = audit_fact(3_000);
    second_fact.request_digest = d48(6);
    second_fact.revision = 2;
    let mut second_mutation = mutation();
    second_mutation.revision = 2;
    second_mutation.effect_digest = d48(7);
    service
        .commit_mutation(second_fact, second_mutation, 3_000)
        .expect("second commit");
    assert_eq!(
        service
            .verify_independent_audit_checkpoint(&first_checkpoint)
            .expect_err("stale independent head")
            .code(),
        "ERR_M7_OPERATIONS_INVALID_INPUT"
    );
    let second_checkpoint = service
        .audit_checkpoint(d48(1), 4_000)
        .expect("second checkpoint");
    service
        .verify_independent_audit_checkpoint(&second_checkpoint)
        .expect("new exact independent checkpoint");
}

#[test]
fn m8_operations_file_sink_bounded_redacted_telemetry_and_unknown_absence() {
    assert_eq!(METRIC_CARDINALITY_BOUND, 12_800);

    let mut absent = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        None::<BrokenSink>,
    );
    assert_eq!(
        absent
            .emit_telemetry(&metric())
            .expect("absent sink is nonfatal"),
        TelemetryEmission::Unknown
    );
    assert_eq!(absent.telemetry_health(), DependencyHealth::Unknown);
    assert_eq!(
        absent.evaluate_readiness(readiness_input()),
        ServiceReadiness::Degraded
    );

    let path = temp_spool_path("file");
    let sink = FileOperationsSink::open(&path, 4_096).expect("open telemetry spool");
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        Some(sink),
    );
    assert_eq!(
        service
            .emit_telemetry(&metric())
            .expect("deliver fixed metric"),
        TelemetryEmission::Delivered
    );
    assert_eq!(service.telemetry_health(), DependencyHealth::Healthy);
    assert_eq!(service.telemetry_delivered_count(), 1);
    assert!(std::fs::metadata(&path).expect("spool metadata").len() > 8);
    let bytes = std::fs::read(&path).expect("spool bytes");
    let plaintext_needles: &[&[u8]] = &[b"tenant", b"user@", b"C:\\", b"secret", b"password"];
    for needle in plaintext_needles {
        assert!(!bytes.windows(needle.len()).any(|part| part == *needle));
    }
    let _ = std::fs::remove_file(path);

    let canary = OperationsObservation::Canary(CanaryObservation {
        kind: CanaryKind::Enrollment,
        result: CanaryResult::Unknown,
        correlation_id: d16(9),
        proof_digest: [0; 48],
        audit_event_digest: [0; 48],
        latency_ms: 100,
        deadline_ms: 1_000,
        time_ms: 1_100,
    });
    canary
        .validate()
        .expect("unknown canary may omit proof digests");
    assert_eq!(
        service.emit_telemetry(&canary).expect("canary"),
        TelemetryEmission::Delivered
    );
}

#[test]
fn m8_operations_telemetry_unavailable_is_unknown_and_invalid_shape_rejected() {
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        Some(BrokenSink),
    );
    assert_eq!(
        service
            .emit_telemetry(&metric())
            .expect("optional telemetry loss"),
        TelemetryEmission::Unknown
    );
    assert_eq!(service.telemetry_health(), DependencyHealth::Unknown);
    assert_eq!(service.telemetry_unknown_count(), 1);

    let mut invalid_metric = match metric() {
        OperationsObservation::Metric(metric) => metric,
        _ => unreachable!(),
    };
    invalid_metric.value = MetricValue::RatioMillipercent(100_001);
    let invalid = OperationsObservation::Metric(invalid_metric);
    let error = service
        .emit_telemetry(&invalid)
        .expect_err("out-of-range fixed value must be rejected");
    assert_eq!(error.code(), "ERR_M7_TELEMETRY_REJECTED");
}

#[test]
fn m8_operations_missing_samples_alert_and_clear_clock() {
    let path = temp_spool_path("clock");
    let sink = FileOperationsSink::open(&path, 4_096).expect("spool");
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        Some(sink),
    );
    service
        .emit_telemetry(&metric())
        .expect("healthy telemetry");
    assert!(service
        .observe_window(missing_window(1, 1_000))
        .expect("first missing")
        .transitions
        .is_empty());
    let second = service
        .observe_window(missing_window(2, 16_000))
        .expect("second missing");
    assert_eq!(started_kinds(&second), vec![AlarmKind::MissingSamples]);
    assert_eq!(service.active_alarms()[0].kind, AlarmKind::MissingSamples);

    service
        .emit_telemetry(&metric())
        .expect("healthy telemetry again");
    assert!(service
        .observe_window(window(3, 31_000, ServiceReadiness::Ready))
        .expect("first healthy")
        .transitions
        .iter()
        .all(|transition| !matches!(transition, AlarmTransition::Cleared { .. })));
    let fourth = service
        .observe_window(window(4, 46_000, ServiceReadiness::Ready))
        .expect("second healthy");
    let cleared = cleared_kinds(&fourth);
    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0].0, AlarmKind::MissingSamples);
    assert!(service.active_alarms().is_empty());
    let _ = std::fs::remove_file(path);
}

#[test]
fn m8_operations_integrity_alarm_requires_owner_review_to_clear() {
    let path = temp_spool_path("integrity");
    let sink = FileOperationsSink::open(&path, 4_096).expect("spool");
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        Some(sink),
    );
    service
        .emit_telemetry(&metric())
        .expect("healthy telemetry");
    let mut integrity = window(1, 1_000, ServiceReadiness::Ready);
    integrity.integrity_violation = true;
    let first = service.observe_window(integrity).expect("integrity window");
    assert_eq!(started_kinds(&first), vec![AlarmKind::IntegrityViolation]);
    service
        .observe_window(window(2, 16_000, ServiceReadiness::Ready))
        .expect("healthy one");
    let third = service
        .observe_window(window(3, 31_000, ServiceReadiness::Ready))
        .expect("healthy two");
    assert!(cleared_kinds(&third).is_empty());
    assert_eq!(
        service.active_alarms()[0].lifecycle,
        AlarmLifecycle::OwnerReviewRequired
    );
    let review = service
        .record_alarm_owner_review(AlarmKind::IntegrityViolation, 46_001)
        .expect("owner review");
    assert!(matches!(
        review,
        AlarmTransition::Cleared {
            kind: AlarmKind::IntegrityViolation,
            owner_reviewed: true,
            ..
        }
    ));
    assert!(service.active_alarms().is_empty());
    let _ = std::fs::remove_file(path);
}

#[test]
fn m8_operations_incident_clocks_simulated_notice_and_evidence_bounds() {
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        None::<BrokenSink>,
    );
    let routing = service
        .route_incident(IncidentTrigger::LostTelemetry, d48(11), d48(1), 60_000)
        .expect("route incident");
    assert_eq!(routing.severity, AlertSeverity::Sev3);
    assert_eq!(
        service
            .acknowledge_incident(d48(11), d48(1), routing.acknowledgement_due_ms)
            .expect("ack"),
        AcknowledgementOutcome::Timely
    );
    let draft = service
        .prepare_simulated_notification(
            NotificationTemplate::InitialPage,
            d48(11),
            d48(1),
            SimulatedRecipient::OperationsBridge,
            61_000,
        )
        .expect("notification draft");
    assert_eq!(draft.delivery, NotificationDelivery::SimulatedOnly);

    let permit = IncidentEvidencePermit {
        scope_digest: d48(1),
        incident_digest: d48(11),
        actor_alias: d16(0x50),
        role: IncidentRole::IncidentCommander,
        capabilities: BTreeSet::from([IncidentEvidenceCapability::ReadMetadata]),
        not_before_ms: 60_000,
        expires_at_ms: 120_000,
        max_items: 2,
    };
    let grant = service
        .authorize_incident_evidence(
            &permit,
            d48(11),
            d48(1),
            IncidentEvidenceCapability::ReadMetadata,
            61_000,
            2,
        )
        .expect("redacted evidence grant");
    assert_eq!(grant.access_class, EvidenceAccessClass::RedactedMetadata);
    assert!(grant.audit_required);
    assert!(service
        .authorize_incident_evidence(
            &permit,
            d48(11),
            d48(1),
            IncidentEvidenceCapability::ReadMetadata,
            61_000,
            3,
        )
        .is_err());
}

#[test]
fn m8_operations_integrity_incident_freezes_writes_until_dual_recovery_approval() {
    let commits = Arc::new(Mutex::new(0usize));
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: commits.clone(),
        },
        None::<BrokenSink>,
    );
    let routing = service
        .route_incident(IncidentTrigger::PossibleDisclosure, d48(12), d48(1), 60_000)
        .expect("sev1 route");
    assert!(routing.write_freeze_required);
    assert!(routing.promotion_halt_required);
    assert!(service.promotion_halt_active(d48(1)));
    assert_eq!(
        service
            .evaluate_unsafe_read(d48(1), 61_000)
            .expect("freeze read evaluation"),
        ScopedAccessDecision::UnsafeReadFrozen {
            reason: pqvcs_server_hosted_ops::hosted_incident::WriteFreezeReason::SeverityIntegrity,
            since_ms: 60_000,
        }
    );
    let error = service
        .commit_mutation(audit_fact(61_000), mutation(), 61_000)
        .expect_err("freeze must precede atomic commit");
    assert_eq!(error.code(), "ERR_M7_INCIDENT_WRITE_FROZEN");
    assert_eq!(*commits.lock().expect("commits"), 0);
    let stale_fact_error = service
        .commit_mutation(audit_fact(1_000), mutation(), 61_000)
        .expect_err("a stale audit fact time must not bypass the live freeze");
    assert_eq!(stale_fact_error.code(), "ERR_M7_INCIDENT_WRITE_FROZEN");
    assert_eq!(*commits.lock().expect("commits"), 0);

    let plan = d48(13);
    let recovery = RecoveryApproval {
        incident_digest: d48(12),
        scope_digest: d48(1),
        recovery_plan_digest: plan,
        actor_alias: d16(0x60),
        role: IncidentRole::RecoveryOwner,
        approval_digest: d48(14),
        not_before_ms: 60_000,
        approved_at_ms: 70_000,
        expires_at_ms: 100_000,
        revoked: false,
    };
    let security = RecoveryApproval {
        actor_alias: d16(0x61),
        role: IncidentRole::SecurityCustodyOwner,
        approval_digest: d48(15),
        ..recovery
    };
    assert!(service
        .lift_write_freeze_with_dual_approval(&[recovery, recovery], d48(12), d48(1), plan, 80_000)
        .is_err());
    service
        .lift_write_freeze_with_dual_approval(&[recovery, security], d48(12), d48(1), plan, 80_000)
        .expect("dual approval lifts freeze");
    assert_eq!(
        service
            .evaluate_unsafe_read(d48(1), 81_000)
            .expect("read after lift"),
        ScopedAccessDecision::NotBlockedByFreeze
    );
    service
        .commit_mutation(audit_fact(81_000), mutation(), 81_000)
        .expect("write resumes after lift");
    assert_eq!(*commits.lock().expect("commits"), 1);
}

#[test]
fn m8_operations_alarm_routing_is_exact_and_integrity_is_not_downgraded() {
    let mut service = adapter(
        TestCommitter {
            failure: None,
            commits: Arc::new(Mutex::new(0)),
        },
        None::<BrokenSink>,
    );
    assert!(service
        .route_alarm_incident(AlarmKind::IntegrityViolation, d48(20), d48(1), 60_000)
        .is_err());
    let routing = service
        .route_alarm_incident(AlarmKind::TelemetryUnavailable, d48(21), d48(1), 60_000)
        .expect("telemetry alarm route");
    assert_eq!(routing.trigger, IncidentTrigger::LostTelemetry);
    assert_eq!(routing.severity, AlertSeverity::Sev3);
}
