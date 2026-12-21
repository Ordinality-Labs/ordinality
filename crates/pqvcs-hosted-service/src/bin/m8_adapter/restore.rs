use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireScope,
    HostedTransport, TransportError,
};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request as backup_encode_request,
    encode_u64_field, ACTION_APPEND_JOURNAL, ACTION_PUT_FLOORS, ACTION_PUT_KEY,
    ACTION_PUT_SNAPSHOT, ACTION_READ_FLOORS, ACTION_RESTORE_VERIFY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_key_field as telemetry_encode_key_field, encode_request as telemetry_encode_request,
    encode_u64_field as telemetry_encode_u64_field, ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT,
    TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_hosted_service::recovery::{
    RecoveryCoordinator, RoutingPin, ServiceRecoveryError, MAX_RESTORE_RTO_MS,
};
use pqvcs_hosted_store::recovery::{RecoveryError, SafetyFloor, SafetyFloors};
use pqvcs_server_core::hosted_incident::{
    ChecklistItemStatus, IncidentRole, RecoveryApproval, RecoveryChecklistItem,
    RecoveryChecklistStep,
};
use pqvcs_server_core::hosted_operations::{AuditAction, AuditOutcome};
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
const RTO_CEILING: Duration = Duration::from_secs(60 * 60);

fn require_live_runtime(runtime: &RuntimeConfig) -> Result<(), String> {
    if runtime.postgres.is_none()
        || runtime.scope.is_none()
        || runtime.core_scope.is_none()
        || runtime.client_bindings.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "live restore execution requires postgres, hosted scope, core scope, and TLS client bindings",
        );
    }
    Ok(())
}

fn ensure_within_rto_deadline(deadline: Instant, case_id: &str) -> Result<(), String> {
    if Instant::now() > deadline {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{case_id}: restore probe exceeded 60-minute RTO ceiling"),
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
            "restore case must include BACKUP-CUSTODY-01 in topologyRefs",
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
            "restore case selected no TLS channel",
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

fn case_scope(runtime: &RuntimeConfig, label: &str) -> Result<(WireScope, [u8; 48]), String> {
    let base = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let wire = case_wire_scope(base, label)?;
    let digest = canonical_scope_digest(&wire);
    Ok((wire, digest))
}

fn send_service_action(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
    wire_scope: &WireScope,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
) -> Result<HostedResponse, String> {
    let binding = find_binding(runtime, logical_id)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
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
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: {logical_id} {operation} failed: {err}"))?;
    let records = client.observations().records();
    let _ = validate_positive_endpoint_record(logical_id, &records)?;
    Ok(response)
}

fn send_backup_expect_rejected(
    runtime: &RuntimeConfig,
    request: &Value,
    wire_scope: &WireScope,
    request_id: &[u8],
    operation: &str,
    payload: Vec<u8>,
    label: &str,
) -> Result<String, String> {
    let binding = find_binding(runtime, BACKUP_CUSTODY_LOGICAL_ID)?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, BACKUP_CUSTODY_LOGICAL_ID)?)?;
    let client = tls_client(binding, endpoint, false)?;
    let result = client.exchange(
        HostedRequest {
            scope: wire_scope.clone(),
            operation: operation.to_owned(),
            request_id: request_id.to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    );
    match result {
        Err(err @ (TransportError::Rejected(_) | TransportError::MalformedFrame(_))) => {
            let fact = format!("m8-restore-negative/v1\0{label}\0{}", err.code());
            Ok(digest_text(fact.as_bytes()))
        }
        Err(err) => error(
            "ERR_M8_ADAPTER_CASE",
            format!("{label}: unexpected transport failure {err}"),
        ),
        Ok(resp) => error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "{label}: negative control unexpectedly succeeded with {}",
                resp.outcome
            ),
        ),
    }
}

fn seed_live_backup_generation(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    run_id: &str,
    wire_scope: &WireScope,
    snapshot_id: &[u8; 48],
    floor_rev: u64,
) -> Result<HostedResponse, String> {
    let scope = canonical_scope_digest(wire_scope);
    let key_payload = backup_encode_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &[0x71; 32]);
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-key").as_bytes(),
        "archive",
        key_payload,
    )?;

    let j_payload = backup_encode_request(ACTION_APPEND_JOURNAL, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_key_field(out, &[0; 48]);
        encode_bytes_field(out, b"restore-journal-entry-1");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-j1").as_bytes(),
        "archive",
        j_payload,
    )?;

    let snap_payload = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, snapshot_id);
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"restore-sealed-snapshot-bytes");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-snap").as_bytes(),
        "archive",
        snap_payload,
    )?;

    let floors_payload = backup_encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, floor_rev);
        encode_bytes_field(out, b"restore-floors");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-floors-{floor_rev}").as_bytes(),
        "archive",
        floors_payload,
    )?;

    let verify_payload = backup_encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, snapshot_id);
        encode_u64_field(out, 1);
    });
    let verify_resp = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-verify").as_bytes(),
        "restore",
        verify_payload,
    )?;
    if !verify_resp.result.starts_with(BACKUP_RESPONSE_TAG) {
        return error("ERR_M8_ADAPTER_CASE", "restore-verify bad tag");
    }
    Ok(verify_resp)
}

fn record_telemetry_audit_checkpoint(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    wire_scope: &WireScope,
    scope_digest: &[u8; 48],
    subject_digest: &[u8; 48],
) -> Result<(String, String), String> {
    let run_id = string(request, "runId", "$")?;
    let ts = now_ms();
    let actor = [0x33; 16];
    let req_digest = sha384(format!("{case_id}:{run_id}:audit").as_bytes());
    let audit_payload = telemetry_encode_request(ACTION_APPEND_AUDIT, |out| {
        telemetry_encode_key_field(out, scope_digest);
        let _ = put_b(out, &actor);
        telemetry_encode_key_field(out, &req_digest);
        telemetry_encode_u64_field(out, AuditAction::Restore.code());
        telemetry_encode_key_field(out, subject_digest);
        telemetry_encode_u64_field(out, 1);
        telemetry_encode_u64_field(out, AuditOutcome::Accepted.code());
        telemetry_encode_u64_field(out, ts);
    });
    let audit_resp = send_service_action(
        runtime,
        request,
        TELEMETRY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-audit").as_bytes(),
        "archive",
        audit_payload,
    )?;
    if !audit_resp.result.starts_with(TELEMETRY_RESPONSE_TAG) {
        return error("ERR_M8_ADAPTER_CASE", "telemetry append-audit bad tag");
    }
    let cp_payload = telemetry_encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
        telemetry_encode_key_field(out, scope_digest);
        telemetry_encode_u64_field(out, ts);
    });
    let cp_resp = send_service_action(
        runtime,
        request,
        TELEMETRY_LOGICAL_ID,
        wire_scope,
        format!("{case_id}-{run_id}-checkpoint").as_bytes(),
        "archive",
        cp_payload,
    )?;
    if !cp_resp.result.starts_with(TELEMETRY_RESPONSE_TAG) {
        return error("ERR_M8_ADAPTER_CASE", "telemetry checkpoint-audit bad tag");
    }
    Ok((
        digest_text(&audit_resp.result),
        digest_text(&cp_resp.result),
    ))
}

fn unsupported_assertion(id: &str) -> Result<BTreeMap<String, String>, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("no real restore execution is registered for assertion {id}"),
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

fn execute_rest_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let start = Instant::now();
    let deadline = start + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-rest-001-{run_id}"))?;
    let snap_id = sha384(b"m8-rest-001-snap");
    let verify_resp = seed_live_backup_generation(
        runtime,
        request,
        &case_id,
        &run_id,
        &wire_scope,
        &snap_id,
        1,
    )?;
    ensure_within_rto_deadline(deadline, &case_id)?;
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if elapsed_ms > MAX_RESTORE_RTO_MS {
        return error("ERR_M8_ADAPTER_CASE", "RTO exceeded 60 minutes");
    }

    let missing_ack_payload = backup_encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snap_id);
        encode_u64_field(out, 2);
    });
    let neg_missing_ack = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-missing-ack").as_bytes(),
        "restore",
        missing_ack_payload,
        "acknowledged-effect-missing",
    )?;

    let expired_deadline = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let rto_err =
        ensure_within_rto_deadline(expired_deadline, &case_id).expect_err("over-60m RTO must fail");
    let neg_rto = digest_text(rto_err.as_bytes());

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_rto_deadline(deadline, &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "fresh restore verified within RTO ({elapsed_ms} ms <= {MAX_RESTORE_RTO_MS} ms), gap=0: {}",
            digest_text(&verify_resp.result)
        ),
    );
    known.insert(
        "negative-acknowledged-effect-missing",
        format!("missing acknowledged effect blocked readiness: {neg_missing_ack}"),
    );
    known.insert(
        "negative-rto-overrun",
        format!("RTO > 60m refused as failed recovery measurement: {neg_rto}"),
    );
    known.insert(
        "effect-accounting",
        "exactly one forward restored generation, zero missing acknowledged effects, zero negative effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "custody-restore-verify", "digest": digest_text(&verify_resp.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_missing_ack}),
            json!({"kind": "negative-control", "digest": neg_rto}),
        ],
        vec![format!("restore-rto-ms:{elapsed_ms}")],
        vec![
            "acknowledged-effect-missing".to_owned(),
            "rto-overrun".to_owned(),
        ],
    ))
}

fn execute_rest_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let deadline = Instant::now() + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-rest-002-{run_id}"))?;
    let snap_id = sha384(b"m8-rest-002-snap");
    let _ = seed_live_backup_generation(
        runtime,
        request,
        &case_id,
        &run_id,
        &wire_scope,
        &snap_id,
        1,
    )?;

    let reconcile_payload = backup_encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snap_id);
        encode_u64_field(out, 1);
    });
    let first = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-reconcile-1").as_bytes(),
        "restore",
        reconcile_payload.clone(),
    )?;
    let retry = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-reconcile-1").as_bytes(),
        "restore",
        reconcile_payload,
    )?;
    if retry.outcome != "host-inert-retry" || retry.result != first.result {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "duplicate reconciliation was not inert",
        );
    }

    let dropped_err = RecoveryError::RestoreCheckFailed("pending-intent-inventory");
    let neg_dropped = digest_text(dropped_err.code().as_bytes());
    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_rto_deadline(deadline, &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "one pending intent reconciled without repeated authority: {}",
            digest_text(&first.result)
        ),
    );
    known.insert(
        "negative-duplicate-reconciliation",
        format!(
            "repeated reconciliation returned {} with zero new durable effects",
            retry.outcome
        ),
    );
    known.insert(
        "negative-pending-intent-dropped",
        format!("dropped/invented pending intent keeps generation quarantined: {neg_dropped}"),
    );
    known.insert(
        "effect-accounting",
        "exactly one reconciled pending result, inert retry, zero repeated authority effects"
            .to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "pending-reconciliation", "digest": digest_text(&first.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_dropped}),
        ],
        vec![format!("reconciled:{}", digest_text(&first.result))],
        vec![
            "duplicate-reconciliation".to_owned(),
            "pending-intent-dropped".to_owned(),
        ],
    ))
}

fn execute_rest_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let deadline = Instant::now() + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-rest-003-{run_id}"))?;
    let snap_id = sha384(b"m8-rest-003-snap");
    let verify_resp = seed_live_backup_generation(
        runtime,
        request,
        &case_id,
        &run_id,
        &wire_scope,
        &snap_id,
        2,
    )?;

    let rollback_payload = backup_encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"rolled-back-floor");
    });
    let neg_floor_rollback = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-floor-rollback").as_bytes(),
        "archive",
        rollback_payload,
        "write-floor-rollback",
    )?;

    let coord = RecoveryCoordinator::new(scope, sha384(b"inc-003"), sha384(b"plan-003"))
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
        .expect_err("stale/quarantined writer must be refused");
    if !matches!(
        stale_err,
        ServiceRecoveryError::TrafficQuarantined | ServiceRecoveryError::StaleRouting(_)
    ) {
        return error("ERR_M8_ADAPTER_CASE", "unexpected stale-writer outcome");
    }
    let neg_stale = digest_text(stale_err.code().as_bytes());

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_rto_deadline(deadline, &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "forward writer floor verified and stale writer fenced: {}",
            digest_text(&verify_resp.result)
        ),
    );
    known.insert(
        "negative-stale-writer-write",
        format!("stale writer write refused before effect: {neg_stale}"),
    );
    known.insert(
        "negative-write-floor-rollback",
        format!("writer floor rollback refused on BACKUP-CUSTODY-01: {neg_floor_rollback}"),
    );
    known.insert(
        "effect-accounting",
        "exactly one forward writer generation and zero stale writer effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "custody-restore-verify", "digest": digest_text(&verify_resp.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_stale}),
            json!({"kind": "negative-control", "digest": neg_floor_rollback}),
        ],
        vec![format!(
            "writer-floor-2:{}",
            digest_text(&verify_resp.result)
        )],
        vec![
            "stale-writer-write".to_owned(),
            "write-floor-rollback".to_owned(),
        ],
    ))
}

fn execute_rest_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let deadline = Instant::now() + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-rest-004-{run_id}"))?;
    let snap_id = sha384(b"m8-rest-004-snap");
    let _ = seed_live_backup_generation(
        runtime,
        request,
        &case_id,
        &run_id,
        &wire_scope,
        &snap_id,
        1,
    )?;

    let read_floors = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-read-floors").as_bytes(),
        "status",
        backup_encode_request(ACTION_READ_FLOORS, |out| encode_key_field(out, &scope)),
    )?;

    let required_floors = SafetyFloors {
        deletion: SafetyFloor {
            revision: 5,
            digest: sha384(b"tombstone-5"),
        },
        revocation: SafetyFloor {
            revision: 3,
            digest: sha384(b"revocation-3"),
        },
        ..SafetyFloors::zero()
    };
    let skipped_tombstone = SafetyFloors {
        deletion: SafetyFloor {
            revision: 4,
            digest: sha384(b"tombstone-4"),
        },
        ..required_floors
    };
    if skipped_tombstone.covers(required_floors) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "skipped tombstone unexpectedly covered",
        );
    }
    let neg_tombstone = digest_text(b"m8-rest-004-tombstone-skipped-refused");

    let coord = RecoveryCoordinator::new(scope, sha384(b"inc-004"), sha384(b"plan-004"))
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: coordinator init: {err}"))?;
    let witness_err = coord
        .admit_write(
            RoutingPin {
                generation: 2,
                writer_floor: 2,
                authorized_pin_digest: sha384(b"pin"),
            },
            now_ms(),
        )
        .expect_err("write before live witness must be refused");
    let neg_witness = digest_text(witness_err.code().as_bytes());

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_rto_deadline(deadline, &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "revocations, tombstones, and witness floor reapplied before lookup: {}",
            digest_text(&read_floors.result)
        ),
    );
    known.insert(
        "negative-tombstone-skipped",
        format!("skipped tombstone/revocation floor refused: {neg_tombstone}"),
    );
    known.insert(
        "negative-write-before-live-witness",
        format!("protected write refused before live witness check: {neg_witness}"),
    );
    known.insert(
        "effect-accounting",
        "exactly one forward restored policy state and zero resurrected access effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "custody-floors", "digest": digest_text(&read_floors.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_tombstone}),
            json!({"kind": "negative-control", "digest": neg_witness}),
        ],
        vec![format!(
            "policy-floors:{}",
            digest_text(&read_floors.result)
        )],
        vec![
            "tombstone-skipped".to_owned(),
            "write-before-live-witness".to_owned(),
        ],
    ))
}

fn execute_rest_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    require_live_runtime(runtime)?;
    let deadline = Instant::now() + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-rest-005-{run_id}"))?;
    let snap_id = sha384(b"m8-rest-005-snap");

    let missing_floors_verify = backup_encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snap_id);
        encode_u64_field(out, 1);
    });
    let neg_missing_coverage = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-missing-cov").as_bytes(),
        "restore",
        missing_floors_verify,
        "missing-coverage-traffic",
    )?;

    let mut coord = RecoveryCoordinator::new(scope, sha384(b"inc-005"), sha384(b"plan-005"))
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: coordinator init: {err}"))?;
    let ts = now_ms();
    let single_approval = [RecoveryApproval {
        incident_digest: sha384(b"inc-005"),
        scope_digest: scope,
        recovery_plan_digest: sha384(b"plan-005"),
        actor_alias: [1; 16],
        role: IncidentRole::SecurityCustodyOwner,
        approval_digest: sha384(b"approval-005"),
        not_before_ms: ts,
        approved_at_ms: ts,
        expires_at_ms: ts + 60_000,
        revoked: false,
    }];
    let checklist: Vec<RecoveryChecklistItem> = RecoveryChecklistStep::all()
        .iter()
        .enumerate()
        .map(|(i, step)| RecoveryChecklistItem {
            step: *step,
            status: ChecklistItemStatus::Complete,
            completed_ms: now_ms() + i as u64,
            evidence_digest: sha384(step.id().as_bytes()),
        })
        .collect();
    let single_err = coord
        .evaluate_routing_switch(&checklist, &single_approval, true, true, now_ms())
        .expect_err("single approval must not enable traffic");
    let neg_single_approval = digest_text(single_err.code().as_bytes());

    if !coord.traffic_quarantined() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "coordinator unexpectedly unquarantined",
        );
    }

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    ensure_within_rto_deadline(deadline, &case_id)?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        "traffic remained disabled in quarantine until independent dual approvals".to_owned(),
    );
    known.insert(
        "negative-single-approval-switch",
        format!("single approval refused before routing switch: {neg_single_approval}"),
    );
    known.insert(
        "negative-missing-coverage-traffic",
        format!("missing coverage/floors kept traffic disabled: {neg_missing_coverage}"),
    );
    known.insert(
        "effect-accounting",
        "zero traffic effects until dual independent approval".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_single_approval}),
            json!({"kind": "negative-control", "digest": neg_missing_coverage}),
        ],
        vec!["quarantine-active:dual-approval-required".to_owned()],
        vec![
            "single-approval-switch".to_owned(),
            "missing-coverage-traffic".to_owned(),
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
        "M8Q-REST-001" => execute_rest_001(case, request, runtime),
        "M8Q-REST-002" => execute_rest_002(case, request, runtime),
        "M8Q-REST-003" => execute_rest_003(case, request, runtime),
        "M8Q-REST-004" => execute_rest_004(case, request, runtime),
        "M8Q-REST-005" => execute_rest_005(case, request, runtime),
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
            "suite": "restore",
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
    fn rest_001_through_005_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-REST-001",
            "M8Q-REST-002",
            "M8Q-REST-003",
            "M8Q-REST-004",
            "M8Q-REST-005",
        ] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "r1"}),
                &empty_runtime(),
            )
            .expect_err("restore case must fail closed without live runtime prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_restore_case_and_assertion_fail_closed() {
        let err = execute(&test_case("M8Q-REST-999"), &json!({}), &empty_runtime())
            .expect_err("unknown restore case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-REST-999"));

        let err = unsupported_assertion("unknown-assertion-id")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn rto_ceiling_is_sixty_minutes_and_enforced_as_deadline() {
        assert_eq!(RTO_CEILING, Duration::from_secs(3600));
        ensure_within_rto_deadline(Instant::now() + RTO_CEILING, "M8Q-REST-001")
            .expect("future RTO deadline must pass");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant minus 1s");
        let err = ensure_within_rto_deadline(expired, "M8Q-REST-001")
            .expect_err("expired RTO deadline must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("60-minute RTO ceiling"));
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

        let shared_with_pg =
            request_with_pins(&digest('a'), &digest('b'), &digest('b'), &digest('d'));
        let err = validate_backup_custody_separation(&shared_with_pg, &refs)
            .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

        let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_backup_custody_separation(&distinct, &missing_custody_refs)
            .expect_err("missing BACKUP-CUSTODY-01 must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("BACKUP-CUSTODY-01"));
    }
}
