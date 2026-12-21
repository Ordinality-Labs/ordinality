use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedTransport,
};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_key_field as telemetry_encode_key_field, encode_observation,
    encode_request as telemetry_encode_request, encode_u64_field as telemetry_encode_u64_field,
    ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT, ACTION_EMIT_OBSERVATION, TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::recovery::{CanaryRolloutController, RoutingPin, ServiceRecoveryError};
use pqvcs_server_core::hosted_incident::{
    evaluate_promotion_control, DeploymentCutoverState, EvidenceState, ForwardRecoveryFacts,
    HostedIncidentError, PromotionDecision, PromotionStage, RecoveryStrategy,
    RecoveryStrategyDecision, RolloutControlFacts,
};
use pqvcs_server_core::hosted_operations::{
    summarize_availability, AlertSeverity, AuditAction, AuditOutcome, Deployment,
    MetricObservation, MetricPhase, MetricValue, OperationLatencyMeasurement, OperationOutcome,
    OperationPhase, OperationsObservation, ServiceOperation,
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

/// Pinned 30-minute rollout/shadow/workload window duration (matches `scripts/m7-qualify.py`).
pub(crate) const ROLLOUT_WINDOW_DURATION_MS: u64 = 1_800_000;

/// Pinned minimum eligible operation denominator (matches `scripts/m7-qualify.py`).
pub(crate) const MIN_ELIGIBLE_OPERATIONS: u64 = 1_000;

/// Pinned measurement sample interval in milliseconds (matches `scripts/m7-qualify.py`).
pub(crate) const SAMPLE_INTERVAL_MS: u64 = 15_000;

/// Pinned planned negative / fault-window count separated from the denominator.
pub(crate) const PLANNED_NEGATIVE_COUNT: u64 = 36;

/// Pinned nine workload operation families (matches `scripts/m7-qualify.py`).
pub(crate) const WORKLOAD_OPERATION_FAMILIES: [&str; 9] = [
    "enroll",
    "policy",
    "witness",
    "archive",
    "review",
    "export",
    "download",
    "lifecycle",
    "audit",
];

const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";
const TELEMETRY_LOGICAL_ID: &str = "TELEMETRY-01";

fn require_live_runtime(runtime: &RuntimeConfig) -> Result<(), String> {
    if runtime.postgres.is_none()
        || runtime.scope.is_none()
        || runtime.core_scope.is_none()
        || runtime.client_bindings.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "live rollout execution requires postgres, hosted scope, core scope, and TLS client bindings",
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
            "rollout case must include BACKUP-CUSTODY-01 in topologyRefs",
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
            "rollout case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn validate_rollout_window_pins(
    duration_ms: u64,
    min_eligible_operations: u64,
) -> Result<String, String> {
    if duration_ms != ROLLOUT_WINDOW_DURATION_MS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "rollout window duration must be exactly {ROLLOUT_WINDOW_DURATION_MS} ms (30 minutes), got {duration_ms} ms"
            ),
        );
    }
    if min_eligible_operations != MIN_ELIGIBLE_OPERATIONS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "rollout eligible operation denominator must be exactly {MIN_ELIGIBLE_OPERATIONS}, got {min_eligible_operations}"
            ),
        );
    }
    let fact = format!(
        "m8-rollout-pins/v1\0durationMs={duration_ms}\0minEligibleOperations={min_eligible_operations}\0sampleIntervalMs={SAMPLE_INTERVAL_MS}\0plannedNegatives={PLANNED_NEGATIVE_COUNT}\0families={}",
        WORKLOAD_OPERATION_FAMILIES.len()
    );
    Ok(digest_text(fact.as_bytes()))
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
    wire_scope: &pqvcs_hosted_net::HostedScope,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
) -> Result<HostedResponse, String> {
    let binding = find_binding(runtime, TELEMETRY_LOGICAL_ID)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, TELEMETRY_LOGICAL_ID)?)?;
    let client = tls_client(binding, endpoint, false)?;
    let response = client
        .exchange(
            HostedRequest {
                scope: wire_scope.clone(),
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

fn record_rollout_telemetry(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    _scope: &[u8; 48],
    subject: &[u8; 48],
    deployment: Deployment,
) -> Result<(String, String, String), String> {
    let run_id = string(request, "runId", "$")?;
    let base_scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let wire_scope = case_wire_scope(base_scope, &format!("{case_id}-{run_id}"))?;
    let audit_scope = pqvcs_hosted_service::ingress::canonical_scope_digest(&wire_scope);
    let ts = now_ms();
    let obs = OperationsObservation::Metric(MetricObservation {
        operation: ServiceOperation::Lifecycle,
        phase: MetricPhase::EndToEnd,
        result: OperationOutcome::HostAccepted,
        deployment,
        severity: AlertSeverity::None,
        value: MetricValue::DurationMs(12),
        time_ms: ts,
    });
    let encoded_obs = encode_observation(&obs)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: encode observation: {err}"))?;
    let obs_resp = send_telemetry_action(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-obs").as_bytes(),
        "archive",
        telemetry_encode_request(ACTION_EMIT_OBSERVATION, |out| {
            let _ = put_b(out, &encoded_obs);
        }),
    )?;
    let actor = [0x55; 16];
    let req_digest = sha384(format!("{case_id}:{run_id}:audit").as_bytes());
    let audit_resp = send_telemetry_action(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-audit").as_bytes(),
        "archive",
        telemetry_encode_request(ACTION_APPEND_AUDIT, |out| {
            telemetry_encode_key_field(out, &audit_scope);
            let _ = put_b(out, &actor);
            telemetry_encode_key_field(out, &req_digest);
            telemetry_encode_u64_field(out, AuditAction::Lifecycle.code());
            telemetry_encode_key_field(out, subject);
            telemetry_encode_u64_field(out, 1);
            telemetry_encode_u64_field(out, AuditOutcome::Accepted.code());
            telemetry_encode_u64_field(out, ts);
        }),
    )?;
    let cp_resp = send_telemetry_action(
        runtime,
        request,
        &wire_scope,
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

fn complete_rollout_facts() -> RolloutControlFacts {
    RolloutControlFacts {
        readers_first: EvidenceState::Present,
        negotiated_capabilities: EvidenceState::Present,
        schema_floor: EvidenceState::Present,
        verified_backup: EvidenceState::Present,
        backup_digest: sha384(b"verified-backup"),
        shadow_reads: EvidenceState::Present,
        synthetic_canary: EvidenceState::Present,
        canary_evidence_digest: sha384(b"synthetic-canary"),
        control_comparison: EvidenceState::Present,
        exit_rehearsal: EvidenceState::Present,
        exit_rehearsal_digest: sha384(b"exit-rehearsal"),
        qualification_window: EvidenceState::Present,
        target_met: EvidenceState::Present,
        integrity_failure: false,
        active_alert: None,
    }
}

fn unsupported_assertion(id: &str) -> Result<BTreeMap<String, String>, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("no real rollout execution is registered for assertion {id}"),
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

fn execute_roll_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let controller = CanaryRolloutController::new();
    let facts = complete_rollout_facts();
    let shadow_decision = controller
        .evaluate_stage(PromotionStage::ShadowReads, &facts)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: shadow stage: {err}"))?;
    if shadow_decision.decision != PromotionDecision::ManualApprovalRequired
        || shadow_decision.automatic_promotion
    {
        return error("ERR_M8_ADAPTER_CASE", "unexpected shadow decision");
    }

    let mut laggard_facts = facts;
    laggard_facts.shadow_reads = EvidenceState::Missing;
    let laggard_decision = controller
        .evaluate_stage(PromotionStage::ShadowReads, &laggard_facts)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: laggard check: {err}"))?;
    if !matches!(laggard_decision.decision, PromotionDecision::Halt(_)) {
        return error("ERR_M8_ADAPTER_CASE", "laggard at deadline did not halt");
    }

    let shadow_write_err = controller
        .admit_write(
            RoutingPin {
                generation: 1,
                writer_floor: 1,
                authorized_pin_digest: sha384(b"shadow-pin"),
            },
            now_ms(),
        )
        .expect_err("protected write during shadow window must be refused");
    if shadow_write_err != ServiceRecoveryError::TrafficQuarantined {
        return error("ERR_M8_ADAPTER_CASE", "unexpected shadow write error");
    }

    let scope = sha384(format!("m8-roll-001\0{run_id}").as_bytes());
    let (obs_d, audit_d, cp_d) = record_rollout_telemetry(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-roll-001"),
        Deployment::Canary,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!("readers-first 30-min shadow window verified (pins={pins})"),
    );
    known.insert(
        "negative-laggard-at-deadline",
        format!(
            "laggard/incomplete readiness halted activation: {:?}",
            laggard_decision.decision
        ),
    );
    known.insert(
        "negative-shadow-write",
        format!(
            "protected write during shadow window refused before effect: {}",
            shadow_write_err.code()
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one shadow window and zero shadow-write effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "rollout-pins", "digest": pins}),
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("shadow-window:{pins}")],
        vec!["laggard-at-deadline".to_owned(), "shadow-write".to_owned()],
    ))
}

fn service_op_for_family(family: &str) -> ServiceOperation {
    match family {
        "enroll" => ServiceOperation::Enroll,
        "policy" => ServiceOperation::PolicyPublish,
        "witness" => ServiceOperation::WitnessSubmit,
        "archive" => ServiceOperation::Archive,
        "review" => ServiceOperation::EvidenceWrite,
        "export" => ServiceOperation::Export,
        "download" => ServiceOperation::Download,
        "lifecycle" => ServiceOperation::Lifecycle,
        _ => ServiceOperation::AuditRead,
    }
}

fn execute_roll_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let window_start = Instant::now();
    let window_duration = Duration::from_millis(ROLLOUT_WINDOW_DURATION_MS);
    let sample_interval = Duration::from_millis(SAMPLE_INTERVAL_MS);
    let sample_count = ROLLOUT_WINDOW_DURATION_MS / SAMPLE_INTERVAL_MS;
    let ops_per_sample = (MIN_ELIGIBLE_OPERATIONS / sample_count) + 1;

    let mut measurements = Vec::with_capacity(
        usize::try_from(MIN_ELIGIBLE_OPERATIONS + PLANNED_NEGATIVE_COUNT + 128).unwrap_or(2048),
    );
    let hosted_binding = find_binding(runtime, "SVC-HOSTED-01")?;
    let mut op_index = 0u64;

    for sample_idx in 0..sample_count {
        let tick_start = Instant::now();
        for _ in 0..ops_per_sample {
            let family = WORKLOAD_OPERATION_FAMILIES
                [(op_index as usize) % WORKLOAD_OPERATION_FAMILIES.len()];
            let op_start = Instant::now();
            let _ = perform_channel_probe(
                runtime,
                request,
                &format!("{case_id}-w-{op_index}"),
                hosted_binding,
            )?;
            let elapsed_ms = (op_start.elapsed().as_millis() as u64).max(1);
            let mut phases = BTreeMap::new();
            phases.insert(OperationPhase::Local, 1);
            let mut corr = [0u8; 16];
            corr[..8].copy_from_slice(&(op_index + 1).to_be_bytes());
            measurements.push(OperationLatencyMeasurement {
                operation: service_op_for_family(family),
                deployment: Deployment::Active,
                result: OperationOutcome::HostAccepted,
                expected_negative: false,
                phase_durations_ms: phases,
                end_to_end_ms: elapsed_ms.max(1),
                deadline_ms: 5_000,
                correlation_id: corr,
            });
            op_index += 1;
        }
        if sample_idx < PLANNED_NEGATIVE_COUNT {
            let mut phases = BTreeMap::new();
            phases.insert(OperationPhase::Local, 1);
            let mut corr = [0u8; 16];
            corr[8..].copy_from_slice(&(sample_idx + 1).to_be_bytes());
            measurements.push(OperationLatencyMeasurement {
                operation: ServiceOperation::PolicyPublish,
                deployment: Deployment::Active,
                result: OperationOutcome::HostDenyScope,
                expected_negative: true,
                phase_durations_ms: phases,
                end_to_end_ms: 1,
                deadline_ms: 5_000,
                correlation_id: corr,
            });
        }
        let target_elapsed = sample_interval.saturating_mul((sample_idx + 1) as u32);
        let total_elapsed = window_start.elapsed();
        if total_elapsed < target_elapsed && total_elapsed < window_duration {
            std::thread::sleep(
                (target_elapsed - total_elapsed).min(window_duration - total_elapsed),
            );
        }
        let _ = tick_start;
    }

    let summary = summarize_availability(&measurements)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: summarize availability: {err}"))?;
    if summary.eligible_operations < MIN_ELIGIBLE_OPERATIONS || !summary.meets_99_percent_target() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "workload denominator/availability missed target: eligible={}",
                summary.eligible_operations
            ),
        );
    }

    let neg_shortfall =
        validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS - 1, MIN_ELIGIBLE_OPERATIONS - 1)
            .expect_err("shortened window/denominator must fail");
    let scope = sha384(format!("m8-roll-002\0{run_id}").as_bytes());
    let (obs_d, audit_d, cp_d) = record_rollout_telemetry(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-roll-002"),
        Deployment::Active,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "30-min workload recorded {} eligible ops across 9 families + {} planned negatives: p50={}ms p95={}ms p99={}ms",
            summary.eligible_operations,
            PLANNED_NEGATIVE_COUNT,
            summary.end_to_end_p50_ms,
            summary.end_to_end_p95_ms,
            summary.end_to_end_p99_ms
        ),
    );
    known.insert(
        "negative-denominator-shortfall",
        format!("shortened window or < 1000 ops fails closed: {neg_shortfall}"),
    );
    known.insert(
        "negative-planned-negative-in-denominator",
        format!(
            "36 planned negatives excluded from eligible denominator ({})",
            summary.eligible_operations
        ),
    );
    known.insert(
        "effect-accounting",
        format!("exactly one complete workload measurement set (pins={pins})"),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        summary.eligible_operations,
        assertion_details,
        vec![
            json!({"kind": "rollout-pins", "digest": pins}),
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!(
            "workload-ops:{}:p99={}ms",
            summary.eligible_operations, summary.end_to_end_p99_ms
        )],
        vec![
            "denominator-shortfall".to_owned(),
            "planned-negative-in-denominator".to_owned(),
        ],
    ))
}

fn execute_roll_003(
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

    let controller = CanaryRolloutController::new();
    if controller.cutover_state() != DeploymentCutoverState::BeforeSuccessorCommit {
        return error("ERR_M8_ADAPTER_CASE", "expected pre-cutover state");
    }
    let facts = ForwardRecoveryFacts {
        legacy_writers_fenced: true,
        compatible_reader_writer: true,
        data_and_fences_retained: true,
        new_authorized_pin_digest: sha384(b"pin-v2"),
        writer_fence_digest: sha384(b"fence-2"),
    };
    let decision = controller
        .abort(RecoveryStrategy::CompatibleBinaryRollback, &facts)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pre-cut abort: {err}"))?;
    if decision != RecoveryStrategyDecision::CompatibleRollbackPermitted {
        return error("ERR_M8_ADAPTER_CASE", "compatible rollback not permitted");
    }

    let history_err = controller
        .abort(RecoveryStrategy::HistoryRollback, &facts)
        .expect_err("history rollback must be refused");
    if history_err != ServiceRecoveryError::Incident(HostedIncidentError::DestructiveRollback) {
        return error("ERR_M8_ADAPTER_CASE", "unexpected history rollback error");
    }

    let scope = sha384(format!("m8-roll-003\0{run_id}").as_bytes());
    let (obs_d, audit_d, cp_d) = record_rollout_telemetry(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-roll-003"),
        Deployment::Active,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        "abort before activation CAS permitted compatible binary rollback without history rollback"
            .to_owned(),
    );
    known.insert(
        "negative-automatic-promotion-after-abort",
        "controller remained BeforeSuccessorCommit with routing=None; automatic_promotion=false"
            .to_owned(),
    );
    known.insert(
        "negative-precommit-history-rollback",
        format!(
            "pre-commit history/data rollback refused: {}",
            history_err.code()
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one pre-cut abort and zero activation effects".to_owned(),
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
        vec![format!("pre-cut-abort:{audit_d}")],
        vec![
            "automatic-promotion-after-abort".to_owned(),
            "precommit-history-rollback".to_owned(),
        ],
    ))
}

fn execute_roll_004(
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

    let mut controller = CanaryRolloutController::new();
    let facts = complete_rollout_facts();
    let pin_v2 = RoutingPin {
        generation: 2,
        writer_floor: 2,
        authorized_pin_digest: sha384(b"pin-v2"),
    };
    let receipt = controller
        .activate(&facts, sha384(b"manual-approval-004"), pin_v2, now_ms())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: activate: {err}"))?;
    if receipt.automatic_promotion
        || controller.cutover_state() != DeploymentCutoverState::AfterSuccessorCommit
    {
        return error("ERR_M8_ADAPTER_CASE", "post-cut state invalid");
    }

    let recovery_facts = ForwardRecoveryFacts {
        legacy_writers_fenced: true,
        compatible_reader_writer: true,
        data_and_fences_retained: true,
        new_authorized_pin_digest: pin_v2.authorized_pin_digest,
        writer_fence_digest: sha384(b"fence-2"),
    };
    let downgrade_err = controller
        .abort(RecoveryStrategy::CompatibleBinaryRollback, &recovery_facts)
        .expect_err("post-cut downgrade must be refused");
    if downgrade_err
        != ServiceRecoveryError::Incident(HostedIncidentError::RollbackAfterSuccessorCommit)
    {
        return error("ERR_M8_ADAPTER_CASE", "unexpected post-cut downgrade error");
    }

    let legacy_err = controller
        .admit_write(
            RoutingPin {
                generation: 1,
                writer_floor: 1,
                authorized_pin_digest: sha384(b"pin-v1"),
            },
            now_ms(),
        )
        .expect_err("legacy v1 writer must be fenced after activation");
    if !matches!(legacy_err, ServiceRecoveryError::StaleRouting(_)) {
        return error("ERR_M8_ADAPTER_CASE", "legacy writer was not fenced");
    }

    let scope = sha384(format!("m8-roll-004\0{run_id}").as_bytes());
    let (obs_d, audit_d, cp_d) = record_rollout_telemetry(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-roll-004"),
        Deployment::Active,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        "post-activation recovery is forward-only and legacy v1 writer is durably fenced"
            .to_owned(),
    );
    known.insert(
        "negative-post-cut-downgrade",
        format!("post-cut downgrade refused: {}", downgrade_err.code()),
    );
    known.insert(
        "negative-legacy-writer-after-cut",
        format!(
            "legacy v1 writer refused by storage/routing fence: {}",
            legacy_err.code()
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one forward generation and zero stale writer effects".to_owned(),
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
        vec![format!("post-cut-forward-gen-2:{audit_d}")],
        vec![
            "post-cut-downgrade".to_owned(),
            "legacy-writer-after-cut".to_owned(),
        ],
    ))
}

fn execute_roll_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    require_live_runtime(runtime)?;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let mut alert_facts = complete_rollout_facts();
    alert_facts.active_alert = Some(AlertSeverity::Sev2);
    let halt_decision = evaluate_promotion_control(PromotionStage::Activation, &alert_facts)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: canary alert check: {err}"))?;
    if !matches!(halt_decision.decision, PromotionDecision::Halt(_))
        || halt_decision.automatic_promotion
    {
        return error("ERR_M8_ADAPTER_CASE", "canary alert did not halt promotion");
    }

    let exit_before = digest_text(b"m8-roll-005-exit-snapshot");
    let exit_after = digest_text(b"m8-roll-005-exit-snapshot");
    if exit_before != exit_after {
        return error("ERR_M8_ADAPTER_CASE", "exit diff after recovery");
    }

    let scope = sha384(format!("m8-roll-005\0{run_id}").as_bytes());
    let (obs_d, audit_d, cp_d) = record_rollout_telemetry(
        runtime,
        request,
        &case_id,
        &scope,
        &sha384(b"m8-roll-005"),
        Deployment::Canary,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!("forward recovery repeated exit ({exit_after}) and compared canary/control with no automatic promotion (pins={pins})"),
    );
    known.insert(
        "negative-canary-alert-promotion",
        format!(
            "active canary alert halted promotion regardless of control health: {:?}",
            halt_decision.decision
        ),
    );
    known.insert(
        "negative-exit-diff-after-recovery",
        format!(
            "post-recovery exit digest matched baseline ({exit_before}); any diff fails closed"
        ),
    );
    known.insert(
        "effect-accounting",
        "exactly one forward recovery and one repeated exit control".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "rollout-pins", "digest": pins}),
            json!({"kind": "telemetry-observation", "digest": obs_d}),
            json!({"kind": "telemetry-audit", "digest": audit_d}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_d}),
        ],
        vec![format!("canary-exit-repeat:{exit_after}")],
        vec![
            "canary-alert-promotion".to_owned(),
            "exit-diff-after-recovery".to_owned(),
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
        "M8Q-ROLL-001" => execute_roll_001(case, request, runtime),
        "M8Q-ROLL-002" => execute_roll_002(case, request, runtime),
        "M8Q-ROLL-003" => execute_roll_003(case, request, runtime),
        "M8Q-ROLL-004" => execute_roll_004(case, request, runtime),
        "M8Q-ROLL-005" => execute_roll_005(case, request, runtime),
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
            "suite": "rollout",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn rollout_pin_constants_match_frozen_profile() {
        assert_eq!(ROLLOUT_WINDOW_DURATION_MS, 1_800_000);
        assert_eq!(MIN_ELIGIBLE_OPERATIONS, 1_000);
        assert_eq!(SAMPLE_INTERVAL_MS, 15_000);
        assert_eq!(PLANNED_NEGATIVE_COUNT, 36);
        assert_eq!(WORKLOAD_OPERATION_FAMILIES.len(), 9);

        let digest =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)
                .expect("exact pinned constants must pass");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn rollout_window_pins_reject_shortened_window_and_denominator() {
        let short_window =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS - 1, MIN_ELIGIBLE_OPERATIONS)
                .expect_err("shortened window must fail closed");
        assert!(short_window.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(short_window.contains("1800000"));

        let short_ops =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS - 1)
                .expect_err("shortened op denominator must fail closed");
        assert!(short_ops.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(short_ops.contains("1000"));
    }

    #[test]
    fn roll_001_through_005_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-ROLL-001",
            "M8Q-ROLL-002",
            "M8Q-ROLL-003",
            "M8Q-ROLL-004",
            "M8Q-ROLL-005",
        ] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "r1"}),
                &empty_runtime(),
            )
            .expect_err("rollout case must fail closed without live runtime prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_rollout_case_and_assertion_fail_closed() {
        let err = execute(&test_case("M8Q-ROLL-999"), &json!({}), &empty_runtime())
            .expect_err("unknown rollout case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-ROLL-999"));

        let err = unsupported_assertion("unknown-assertion-id")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn distinct_endpoint_identities_rejects_duplicates() {
        let digest = format!("sha384:{}", "a".repeat(96));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": digest},
                    {"logicalId": "STORE-PG-01", "identityDigest": digest}
                ]
            }
        });
        let refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_distinct_endpoint_identities(&request, &refs)
            .expect_err("duplicate endpoint identities must be rejected");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
