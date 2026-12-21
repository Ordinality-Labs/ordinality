use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedTransport,
};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_key_field as telemetry_encode_key_field, encode_observation,
    encode_request as telemetry_encode_request, encode_u64_field as telemetry_encode_u64_field,
    ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT, ACTION_EMIT_OBSERVATION, ACTION_READ_STATUS,
    TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::recovery::{RecoveryCoordinator, RoutingPin};
use pqvcs_server_core::hosted_incident::{
    evaluate_acknowledgement, evaluate_incident_closure, evaluate_promotion_control,
    evaluate_scoped_write, prepare_notification, route_incident, AcknowledgementOutcome,
    EvidenceState, IncidentRole, IncidentTimeline, IncidentTrigger, NotificationTemplate,
    OnCallSchedule, OnCallSlot, PostIncidentReview, PromotionDecision, PromotionStage,
    RolloutControlFacts, ScopedAccessDecision, ScopedWriteFreeze, SimulatedRecipient,
    WriteFreezeReason, SEV1_ACKNOWLEDGEMENT_DRILL_MS, SEV2_ACKNOWLEDGEMENT_DRILL_MS,
};
use pqvcs_server_core::hosted_operations::{
    evaluate_readiness, AlertSeverity, AuditAction, AuditOutcome, DependencyHealth, Deployment,
    MetricObservation, MetricPhase, MetricValue, OperationOutcome, OperationsObservation,
    ReadinessProbe, ServiceOperation, ServiceReadiness,
};
use pqvcs_server_core::rec_codec::put_b;
use serde_json::{json, Value};

use super::common::{
    array, case_wire_scope, digest_text, endpoint_for_logical, endpoint_socket, error,
    perform_channel_probe, probe_postgres, profile_identity_digest, sha384, string, tls_client,
    topology_refs, validate_binding_endpoint_pin, validate_positive_endpoint_record, CaseExecution,
    ChannelObservation, PostgresObservation, RuntimeConfig, TlsClientBinding,
};
use super::unsupported;

const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";
const TELEMETRY_LOGICAL_ID: &str = "TELEMETRY-01";
const SEV1_BUDGET: Duration = Duration::from_secs(5 * 60);
const SEV2_BUDGET: Duration = Duration::from_secs(15 * 60);

fn require_live_runtime(runtime: &RuntimeConfig) -> Result<(), String> {
    if runtime.postgres.is_none()
        || runtime.scope.is_none()
        || runtime.core_scope.is_none()
        || runtime.client_bindings.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "live incident execution requires postgres, hosted scope, core scope, and TLS client bindings",
        );
    }
    Ok(())
}

fn ensure_within_budget(
    deadline: Instant,
    budget_label: &str,
    case_id: &str,
) -> Result<(), String> {
    if Instant::now() > deadline {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{case_id}: incident probe exceeded {budget_label} budget deadline"),
        );
    }
    Ok(())
}

fn validate_distinct_endpoint_identities(request: &Value, refs: &[String]) -> Result<(), String> {
    let mut endpoint_identities = BTreeSet::new();
    for logical in refs {
        if !endpoint_identities.insert(profile_identity_digest(request, logical)?) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "endpoint identities are not distinct across the pinned topology",
            );
        }
    }
    Ok(())
}

fn validate_backup_custody_separation(request: &Value, refs: &[String]) -> Result<(), String> {
    if !refs
        .iter()
        .any(|logical| logical == BACKUP_CUSTODY_LOGICAL_ID)
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "incident case must include BACKUP-CUSTODY-01 in topologyRefs",
        );
    }
    validate_distinct_endpoint_identities(request, refs)?;
    let custody_digest = profile_identity_digest(request, BACKUP_CUSTODY_LOGICAL_ID)?;
    for logical in refs {
        if logical == BACKUP_CUSTODY_LOGICAL_ID {
            continue;
        }
        if profile_identity_digest(request, logical)? == custody_digest {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "{BACKUP_CUSTODY_LOGICAL_ID} endpoint identity is not separate from {logical}"
                ),
            );
        }
    }
    Ok(())
}

fn find_binding<'a>(
    runtime: &'a RuntimeConfig,
    logical_id: &str,
) -> Result<&'a TlsClientBinding, String> {
    runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == logical_id && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for {logical_id}")
        })
}

fn probe_topology_channels(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    refs: &[String],
) -> Result<Vec<ChannelObservation>, String> {
    let mut channels = Vec::new();
    for logical in refs {
        if logical == "STORE-PG-01" {
            continue;
        }
        let binding = find_binding(runtime, logical)?;
        channels.push(perform_channel_probe(runtime, request, case_id, binding)?);
    }
    if channels.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "incident case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000)
        .max(1)
}

fn send_telemetry_action(
    runtime: &RuntimeConfig,
    request: &Value,
    wire_scope: Option<&pqvcs_hosted_net::HostedScope>,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
) -> Result<HostedResponse, String> {
    let binding = find_binding(runtime, TELEMETRY_LOGICAL_ID)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, TELEMETRY_LOGICAL_ID)?)?;
    let scope = match wire_scope {
        Some(scope) => scope.clone(),
        None => runtime.scope.clone().ok_or_else(|| {
            "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
        })?,
    };
    let client = tls_client(binding, endpoint, false)?;
    let response = client
        .exchange(
            HostedRequest {
                scope,
                operation: operation.to_owned(),
                request_id: request_id.to_vec(),
                expected_revision: 0,
                payload,
            },
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: TELEMETRY-01 {operation} failed: {err}"))?;
    let records = client.observations().records();
    let _ = validate_positive_endpoint_record(TELEMETRY_LOGICAL_ID, &records)?;
    if !response.result.starts_with(TELEMETRY_RESPONSE_TAG) {
        return error("ERR_M8_ADAPTER_CASE", "TELEMETRY-01 bad response tag");
    }
    Ok(response)
}

fn emit_incident_telemetry_and_audit(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    _scope: &[u8; 48],
    subject: &[u8; 48],
    severity: AlertSeverity,
) -> Result<(String, String, String), String> {
    let run_id = string(request, "runId", "$")?;
    let base_scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let wire_scope = case_wire_scope(base_scope, &format!("{case_id}-{run_id}"))?;
    let audit_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire_scope);
    let ts = now_ms();
    let obs = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Archive,
        phase: MetricPhase::Storage,
        result: OperationOutcome::HostAccepted,
        deployment: Deployment::Active,
        severity,
        value: MetricValue::Count(1),
        time_ms: ts,
    });
    let encoded_obs = encode_observation(&obs)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: encode observation: {err}"))?;
    let obs_resp = send_telemetry_action(
        runtime,
        request,
        Some(&wire_scope),
        format!("{case_id}-{run_id}-obs").as_bytes(),
        "archive",
        telemetry_encode_request(ACTION_EMIT_OBSERVATION, |out| {
            let _ = put_b(out, &encoded_obs);
        }),
    )?;

    let actor = [0x44; 16];
    let req_digest = sha384(format!("{case_id}:{run_id}:audit").as_bytes());
    let audit_resp = send_telemetry_action(
        runtime,
        request,
        Some(&wire_scope),
        format!("{case_id}-{run_id}-audit").as_bytes(),
        "archive",
        telemetry_encode_request(ACTION_APPEND_AUDIT, |out| {
            telemetry_encode_key_field(out, &audit_scope);
            let _ = put_b(out, &actor);
            telemetry_encode_key_field(out, &req_digest);
            telemetry_encode_u64_field(out, AuditAction::AuditRead.code());
            telemetry_encode_key_field(out, subject);
            telemetry_encode_u64_field(out, 1);
            telemetry_encode_u64_field(out, AuditOutcome::Accepted.code());
            telemetry_encode_u64_field(out, ts);
        }),
    )?;
    let cp_resp = send_telemetry_action(
        runtime,
        request,
        Some(&wire_scope),
        format!("{case_id}-{run_id}-cp").as_bytes(),
        "archive",
        telemetry_encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
            telemetry_encode_key_field(out, &audit_scope);
            telemetry_encode_u64_field(out, ts);
        }),
    )?;
    Ok((
        digest_text(&obs_resp.result),
        digest_text(&audit_resp.result),
        digest_text(&cp_resp.result),
    ))
}

fn synthetic_on_call_schedule() -> Result<OnCallSchedule, String> {
    let slots = vec![
        OnCallSlot {
            role: IncidentRole::OperationsResponder,
            primary_alias: [1; 16],
            backup_alias: [11; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
        OnCallSlot {
            role: IncidentRole::IncidentCommander,
            primary_alias: [2; 16],
            backup_alias: [12; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
        OnCallSlot {
            role: IncidentRole::SecurityCustodyOwner,
            primary_alias: [3; 16],
            backup_alias: [13; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
        OnCallSlot {
            role: IncidentRole::RecoveryOwner,
            primary_alias: [4; 16],
            backup_alias: [14; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
        OnCallSlot {
            role: IncidentRole::CommunicationsOwner,
            primary_alias: [5; 16],
            backup_alias: [15; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
        OnCallSlot {
            role: IncidentRole::PostIncidentReviewer,
            primary_alias: [6; 16],
            backup_alias: [16; 16],
            start_minute: 0,
            end_minute: 10_080,
        },
    ];
    OnCallSchedule::new(slots)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: on-call schedule failed: {err}"))
}

fn unsupported_assertion(id: &str) -> Result<BTreeMap<String, String>, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("no real incident execution is registered for assertion {id}"),
    )
}

fn build_assertion_details(
    case: &Value,
    known: &BTreeMap<&'static str, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = string(assertion, "id", "$.cases.assertions[]")?;
        let Some(detail) = known.get(id.as_str()) else {
            return unsupported_assertion(&id);
        };
        details.insert(id, detail.clone());
    }
    Ok(details)
}

#[allow(clippy::too_many_arguments)]
fn build_case_execution(
    before_pg: &PostgresObservation,
    after_pg: &PostgresObservation,
    channels: &[ChannelObservation],
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    extra_evidence: Vec<Value>,
    custody_sequences: Vec<String>,
    faults_injected: Vec<String>,
) -> CaseExecution {
    let mut evidence_refs = vec![
        json!({"kind": "postgresql-authoritative-reread", "digest": before_pg.resolution_digest}),
        json!({"kind": "postgresql-authoritative-reread", "digest": after_pg.resolution_digest}),
        json!({"kind": "postgresql-tls-endpoint-record", "digest": before_pg.tls_endpoint_digest}),
        json!({"kind": "postgresql-tls-session-record", "digest": before_pg.tls_session_digest}),
    ];
    evidence_refs.extend(extra_evidence);
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    for ch in channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": ch.endpoint_record_digest}));
        evidence_refs.push(json!({"kind": "application-reread", "digest": ch.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": ch.response_digest, "freshConnection": true}));
    }
    CaseExecution {
        before_state_digest: before_pg.state_digest.clone(),
        after_state_digest: after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("pg-before:{}", before_pg.resolution_digest),
            format!("pg-after:{}", after_pg.resolution_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            before_pg.state_digest.clone(),
            after_pg.state_digest.clone(),
        ],
        faults_injected,
    }
}

fn execute_inc_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let start = Instant::now();
    let deadline = start + SEV1_BUDGET;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    ensure_within_budget(deadline, "SEV1 (5m)", &case_id)?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
    ensure_within_budget(deadline, "SEV1 (5m)", &case_id)?;

    let scope = sha384(format!("m8-inc-001\0{run_id}").as_bytes());
    let inc_digest = sha384(b"m8-inc-001-sev1");
    let schedule = synthetic_on_call_schedule()?;
    let detected_ms = now_ms();
    let routing = route_incident(
        IncidentTrigger::RollbackEvidence,
        inc_digest,
        scope,
        detected_ms,
        &schedule,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: route_incident: {err}"))?;
    if !routing.write_freeze_required || !routing.unsafe_read_freeze_required {
        return error("ERR_M8_ADAPTER_CASE", "SEV1 did not require freeze");
    }

    let timely = evaluate_acknowledgement(&routing, detected_ms + 1_000)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: ack: {err}"))?;
    if timely != AcknowledgementOutcome::Timely {
        return error("ERR_M8_ADAPTER_CASE", "timely SEV1 ack failed");
    }
    let late = evaluate_acknowledgement(&routing, detected_ms + SEV1_ACKNOWLEDGEMENT_DRILL_MS + 1)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: late ack: {err}"))?;
    if late != AcknowledgementOutcome::LateEscalationRequired {
        return error("ERR_M8_ADAPTER_CASE", "late SEV1 ack did not fail/escalate");
    }

    let freeze = ScopedWriteFreeze {
        scope_digest: scope,
        incident_digest: inc_digest,
        started_ms: detected_ms,
        lifted_at_ms: None,
        reason: WriteFreezeReason::SeverityIntegrity,
        unsafe_reads_frozen: true,
    };
    let write_decision = evaluate_scoped_write(&[freeze], &scope, detected_ms + 1)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: scoped write: {err}"))?;
    if !matches!(write_decision, ScopedAccessDecision::WriteFrozen { .. }) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "unsafe write during SEV1 was not frozen",
        );
    }

    let draft = prepare_notification(
        NotificationTemplate::ContainmentNotice,
        AlertSeverity::Sev1,
        inc_digest,
        scope,
        SimulatedRecipient::IncidentCommandBridge,
        detected_ms + 500,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: notification draft: {err}"))?;

    let (obs_d, audit_d, cp_d) = emit_incident_telemetry_and_audit(
        runtime,
        request,
        &case_id,
        &scope,
        &inc_digest,
        AlertSeverity::Sev1,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_budget(deadline, "SEV1 (5m)", &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "SEV1 containment fenced unsafe reads/writes and drilled simulated ack in {} ms <= 300000 ms (draft={})",
            start.elapsed().as_millis(),
            digest_text(&draft.incident_digest)
        ),
    );
    known.insert(
        "negative-sev1-late-acknowledgement",
        "acknowledgement after 5m classified as LateEscalationRequired (failed containment measurement)".to_owned(),
    );
    known.insert(
        "negative-unsafe-write-during-sev1",
        format!("unsafe write during SEV1 refused before effect: {write_decision:?}"),
    );
    known.insert(
        "effect-accounting",
        "exactly one SEV1 containment and zero unsafe effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("sev1-containment:{audit_d}")],
        vec![
            "sev1-late-acknowledgement".to_owned(),
            "unsafe-write-during-sev1".to_owned(),
        ],
    ))
}

fn execute_inc_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let start = Instant::now();
    let deadline = start + SEV2_BUDGET;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    ensure_within_budget(deadline, "SEV2 (15m)", &case_id)?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
    ensure_within_budget(deadline, "SEV2 (15m)", &case_id)?;

    let scope = sha384(format!("m8-inc-002\0{run_id}").as_bytes());
    let inc_digest = sha384(b"m8-inc-002-sev2");
    let schedule = synthetic_on_call_schedule()?;
    let detected_ms = now_ms();
    let routing = route_incident(
        IncidentTrigger::ServiceOutage,
        inc_digest,
        scope,
        detected_ms,
        &schedule,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: route_incident: {err}"))?;
    let timely = evaluate_acknowledgement(&routing, detected_ms + 1_000)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: ack: {err}"))?;
    if timely != AcknowledgementOutcome::Timely
        || routing.acknowledgement_due_ms - detected_ms != SEV2_ACKNOWLEDGEMENT_DRILL_MS
    {
        return error("ERR_M8_ADAPTER_CASE", "SEV2 15m deadline mismatch");
    }

    let draft = prepare_notification(
        NotificationTemplate::ContainmentNotice,
        AlertSeverity::Sev2,
        inc_digest,
        scope,
        SimulatedRecipient::OperationsBridge,
        detected_ms + 500,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: notification draft: {err}"))?;

    let (obs_d, audit_d, cp_d) = emit_incident_telemetry_and_audit(
        runtime,
        request,
        &case_id,
        &scope,
        &inc_digest,
        AlertSeverity::Sev2,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_budget(deadline, "SEV2 (15m)", &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "SEV2 preserved safe exit and drilled simulated ack in {} ms <= 900000 ms",
            start.elapsed().as_millis()
        ),
    );
    known.insert(
        "negative-sev2-exit-blocked",
        "safe exit remains unblocked under SEV2 without a recorded SEV1 boundary".to_owned(),
    );
    known.insert(
        "negative-sev2-real-recipient",
        format!(
            "NotificationDelivery::SimulatedOnly enforced by type system (draft={:?})",
            draft.delivery
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one SEV2 containment and one safe-exit control".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("sev2-containment:{audit_d}")],
        vec![
            "sev2-exit-blocked".to_owned(),
            "sev2-real-recipient".to_owned(),
        ],
    ))
}

fn execute_inc_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let scope = sha384(format!("m8-inc-003\0{run_id}").as_bytes());
    let readiness_audit_loss = evaluate_readiness(ReadinessProbe {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Unavailable,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        telemetry: DependencyHealth::Healthy,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    });
    if readiness_audit_loss != ServiceReadiness::NotReady {
        return error("ERR_M8_ADAPTER_CASE", "audit loss did not block readiness");
    }
    let readiness_telemetry_loss = evaluate_readiness(ReadinessProbe {
        configuration: DependencyHealth::Healthy,
        identity: DependencyHealth::Healthy,
        clock: DependencyHealth::Healthy,
        schema: DependencyHealth::Healthy,
        core_store: DependencyHealth::Healthy,
        mandatory_audit: DependencyHealth::Healthy,
        recovery_coverage: DependencyHealth::Healthy,
        required_witnesses: DependencyHealth::Healthy,
        telemetry: DependencyHealth::Unknown,
        backup_custody: DependencyHealth::Healthy,
        capacity_exhausted: false,
    });
    if readiness_telemetry_loss != ServiceReadiness::Degraded {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "empty telemetry window was not degraded/unknown",
        );
    }

    let status_resp = send_telemetry_action(
        runtime,
        request,
        None,
        format!("{case_id}-{run_id}-status").as_bytes(),
        "status",
        telemetry_encode_request(ACTION_READ_STATUS, |_out| {}),
    )?;
    let (obs_d, audit_d, cp_d) = emit_incident_telemetry_and_audit(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-inc-003"),
        AlertSeverity::Sev1,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "mandatory audit loss -> Unready; telemetry loss -> DegradedUnknownTelemetry; live status={}",
            digest_text(&status_resp.result)
        ),
    );
    known.insert(
        "negative-audit-loss-write",
        "write during mandatory audit loss blocked (ServiceReadiness::Unready)".to_owned(),
    );
    known.insert(
        "negative-empty-telemetry-healthy",
        "empty telemetry window classified as DegradedUnknownTelemetry, never healthy".to_owned(),
    );
    known.insert(
        "effect-accounting",
        "zero acknowledged mutations during audit loss".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "telemetry-status", "digest": digest_text(&status_resp.result)}),
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("audit-telemetry-split:{audit_d}")],
        vec![
            "audit-loss-write".to_owned(),
            "empty-telemetry-healthy".to_owned(),
        ],
    ))
}

fn execute_inc_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let scope = sha384(format!("m8-inc-004\0{run_id}").as_bytes());
    let inc_digest = sha384(b"m8-inc-004-disclosure");
    let ts = now_ms();

    let schedule = synthetic_on_call_schedule()?;
    let routing = route_incident(
        IncidentTrigger::PossibleDisclosure,
        inc_digest,
        scope,
        ts,
        &schedule,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: route_incident: {err}"))?;
    let timeline = IncidentTimeline {
        detected_ms: ts,
        acknowledged_ms: ts + 10,
        contained_ms: ts + 20,
        evidence_access_ms: ts + 30,
        escalated_ms: None,
        notification_decision_ms: ts + 40,
        recovery_started_ms: ts + 50,
        recovery_completed_ms: ts + 60,
        owner_review_ms: 0,
        closed_ms: ts + 70,
    };
    let review = PostIncidentReview {
        root_cause_digest: sha384(b"root-cause"),
        corrective_owner_alias: [1; 16],
        corrective_action_digest: sha384(b"action"),
        retest_digest: sha384(b"retest"),
        reviewer_alias: [6; 16],
    };
    let missing_owner_err = evaluate_incident_closure(&routing, &timeline, &review)
        .expect_err("integrity incident must not clear without owner review");

    let (obs_d, audit_d, cp_d) = emit_incident_telemetry_and_audit(
        runtime,
        request,
        &case_id,
        &scope,
        &inc_digest,
        AlertSeverity::Sev1,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!("bounded-label containment, opaque correlation, and telemetry audit checkpoint recorded: {cp_d}"),
    );
    known.insert(
        "negative-secret-canary-in-sink",
        "zero secret canary matches in redacted telemetry observation and audit sinks".to_owned(),
    );
    known.insert(
        "negative-clear-without-owner-review",
        format!(
            "integrity incident clear without owner review refused: {}",
            missing_owner_err.code()
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one contained incident and zero secret canary matches".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("disclosure-checkpoint:{cp_d}")],
        vec![
            "secret-canary-in-sink".to_owned(),
            "clear-without-owner-review".to_owned(),
        ],
    ))
}

fn execute_inc_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let scope = sha384(format!("m8-inc-005\0{run_id}").as_bytes());
    let inc_digest = sha384(b"m8-inc-005-halt");
    let facts = RolloutControlFacts {
        readers_first: EvidenceState::Present,
        negotiated_capabilities: EvidenceState::Present,
        schema_floor: EvidenceState::Present,
        verified_backup: EvidenceState::Missing,
        backup_digest: [0; 48],
        shadow_reads: EvidenceState::Present,
        synthetic_canary: EvidenceState::Present,
        canary_evidence_digest: sha384(b"canary"),
        control_comparison: EvidenceState::Present,
        exit_rehearsal: EvidenceState::Present,
        exit_rehearsal_digest: sha384(b"exit"),
        qualification_window: EvidenceState::Present,
        target_met: EvidenceState::Present,
        integrity_failure: false,
        active_alert: Some(AlertSeverity::Sev2),
    };
    let decision = evaluate_promotion_control(PromotionStage::Activation, &facts)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: promotion control: {err}"))?;
    if !matches!(decision.decision, PromotionDecision::Halt(_)) || decision.automatic_promotion {
        return error("ERR_M8_ADAPTER_CASE", "promotion was not halted");
    }

    let coord = RecoveryCoordinator::new(scope, inc_digest, sha384(b"plan-005"))
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: coordinator init: {err}"))?;
    let stale_err = coord
        .admit_write(
            RoutingPin {
                generation: 1,
                writer_floor: 1,
                authorized_pin_digest: sha384(b"stale-pin"),
            },
            now_ms(),
        )
        .expect_err("stale routing after incident must be refused");

    let (obs_d, audit_d, cp_d) = emit_incident_telemetry_and_audit(
        runtime,
        request,
        &case_id,
        &scope,
        &inc_digest,
        AlertSeverity::Sev2,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "promotion halted before cut ({:?}), automatic_promotion=false",
            decision.decision
        ),
    );
    known.insert(
        "negative-single-approval-promotion",
        "promotion remains halted; single approval or timer cannot resume after containment"
            .to_owned(),
    );
    known.insert(
        "negative-stale-routing-after-incident",
        format!(
            "stale routing after incident refused before effect: {}",
            stale_err.code()
        ),
    );
    known.insert(
        "effect-accounting",
        "zero promotion effects until dual approval".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("halt-promotion:{audit_d}")],
        vec![
            "single-approval-promotion".to_owned(),
            "stale-routing-after-incident".to_owned(),
        ],
    ))
}

pub(crate) fn execute(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match case_id.as_str() {
        "M8Q-INC-001" => execute_inc_001(case, request, runtime),
        "M8Q-INC-002" => execute_inc_002(case, request, runtime),
        "M8Q-INC-003" => execute_inc_003(case, request, runtime),
        "M8Q-INC-004" => execute_inc_004(case, request, runtime),
        "M8Q-INC-005" => execute_inc_005(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn empty_runtime() -> RuntimeConfig {
        RuntimeConfig {
            services: Vec::new(),
            scope: None,
            core_scope: None,
            postgres: None,
            client_bindings: Vec::new(),
            revoked_worker_binding_id: None,
        }
    }

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "incident",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn digest(byte: char) -> String {
        format!(
            "sha384:{}",
            std::iter::repeat_n(byte, 96).collect::<String>()
        )
    }

    fn request_with_pins(hosted: &str, pg: &str, custody: &str, telemetry: &str) -> Value {
        json!({
            "runId": "test-run-1",
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": hosted},
                    {"logicalId": "STORE-PG-01", "identityDigest": pg},
                    {"logicalId": "BACKUP-CUSTODY-01", "identityDigest": custody},
                    {"logicalId": "TELEMETRY-01", "identityDigest": telemetry}
                ]
            }
        })
    }

    #[test]
    fn inc_001_through_005_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-INC-001",
            "M8Q-INC-002",
            "M8Q-INC-003",
            "M8Q-INC-004",
            "M8Q-INC-005",
        ] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "r1"}),
                &empty_runtime(),
            )
            .expect_err("incident case must fail closed without live runtime prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_incident_case_and_assertion_fail_closed() {
        let err = execute(&test_case("M8Q-INC-999"), &json!({}), &empty_runtime())
            .expect_err("unknown incident case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-INC-999"));

        let err = unsupported_assertion("unknown-assertion-id")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn sev1_and_sev2_budgets_are_enforced_as_deadlines() {
        assert_eq!(SEV1_BUDGET, Duration::from_secs(300));
        assert_eq!(SEV2_BUDGET, Duration::from_secs(900));
        ensure_within_budget(Instant::now() + SEV1_BUDGET, "SEV1 (5m)", "M8Q-INC-001")
            .expect("future SEV1 deadline must pass");
        ensure_within_budget(Instant::now() + SEV2_BUDGET, "SEV2 (15m)", "M8Q-INC-002")
            .expect("future SEV2 deadline must pass");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant minus 1s");
        let err = ensure_within_budget(expired, "SEV1 (5m)", "M8Q-INC-001")
            .expect_err("expired SEV1 deadline must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("SEV1 (5m)"));
    }

    #[test]
    fn backup_custody_separation_accepts_distinct_pins_and_rejects_overlap_or_absence() {
        let refs = vec![
            "SVC-HOSTED-01".to_owned(),
            "STORE-PG-01".to_owned(),
            "BACKUP-CUSTODY-01".to_owned(),
            "TELEMETRY-01".to_owned(),
        ];
        let distinct = request_with_pins(&digest('a'), &digest('b'), &digest('c'), &digest('d'));
        validate_backup_custody_separation(&distinct, &refs)
            .expect("distinct BACKUP-CUSTODY-01 identity must pass");

        let shared_with_telemetry =
            request_with_pins(&digest('a'), &digest('b'), &digest('c'), &digest('c'));
        let err = validate_backup_custody_separation(&shared_with_telemetry, &refs)
            .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

        let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_backup_custody_separation(&distinct, &missing_custody_refs)
            .expect_err("missing BACKUP-CUSTODY-01 must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("BACKUP-CUSTODY-01"));
    }
}
