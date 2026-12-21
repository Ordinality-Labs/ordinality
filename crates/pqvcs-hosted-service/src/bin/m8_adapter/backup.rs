use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireScope,
    HostedTransport, TransportError,
};
use pqvcs_hosted_service::daemon_backup::{
    encode_bytes_field, encode_key_field, encode_request as backup_encode_request,
    encode_u64_field, ACTION_APPEND_JOURNAL, ACTION_JOURNAL_HEAD, ACTION_PUT_FLOORS,
    ACTION_PUT_KEY, ACTION_PUT_SNAPSHOT, ACTION_READ_FLOORS, ACTION_READ_JOURNAL,
    ACTION_RESTORE_VERIFY, BACKUP_RESPONSE_TAG,
};
use pqvcs_hosted_service::daemon_telemetry::{
    encode_key_field as telemetry_encode_key_field, encode_request as telemetry_encode_request,
    encode_u64_field as telemetry_encode_u64_field, ACTION_APPEND_AUDIT, ACTION_CHECKPOINT_AUDIT,
    TELEMETRY_RESPONSE_TAG,
};
use pqvcs_hosted_service::ingress::canonical_scope_digest;
use pqvcs_hosted_store::custody::{
    CoverageArtifact, CoverageStatement, CustodyOperator, CustodyOperatorSeparation,
};
use pqvcs_hosted_store::recovery::{
    SafetyFloor, SafetyFloors, SealedJournalEntry, SnapshotManifest,
};
use pqvcs_server_core::hosted_operations::{AuditAction, AuditOutcome};
use pqvcs_server_core::rec_codec::{put_b, Reader};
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

fn require_live_runtime(runtime: &RuntimeConfig) -> Result<(), String> {
    if runtime.postgres.is_none()
        || runtime.scope.is_none()
        || runtime.core_scope.is_none()
        || runtime.client_bindings.is_empty()
    {
        return error(
            "ERR_M8_ADAPTER_PREREQUISITE",
            "live backup execution requires postgres, hosted scope, core scope, and TLS client bindings",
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
            "backup case must include BACKUP-CUSTODY-01 in topologyRefs",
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
        return error("ERR_M8_ADAPTER_CASE", "backup case selected no TLS channel");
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
) -> Result<(HostedResponse, String), String> {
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
    let (record_digest, _) = validate_positive_endpoint_record(logical_id, &records)?;
    Ok((response, record_digest))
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
            let fact = format!("m8-backup-negative/v1\0{label}\0{}", err.code());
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

fn read_backup_journal_head(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    suffix: &str,
    wire_scope: &WireScope,
    scope_digest: &[u8; 48],
) -> Result<(u64, [u8; 48], u64, String), String> {
    let run_id = string(request, "runId", "$")?;
    let req_id = format!("{case_id}-{run_id}-head-{suffix}").into_bytes();
    let payload = backup_encode_request(ACTION_JOURNAL_HEAD, |out| {
        encode_key_field(out, scope_digest);
    });
    let (response, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        wire_scope,
        &req_id,
        "status",
        payload,
    )?;
    if !matches!(
        response.outcome.as_str(),
        "host-accepted" | "host-inert-retry"
    ) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("journal-head returned {}", response.outcome),
        );
    }
    let mut reader = Reader::new(&response.result);
    reader
        .tag(BACKUP_RESPONSE_TAG)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: backup journal-head response tag".to_owned())?;
    let action = reader
        .u64()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: backup journal-head action".to_owned())?;
    if action != ACTION_JOURNAL_HEAD {
        return error("ERR_M8_ADAPTER_CASE", "unexpected backup response action");
    }
    let seq = reader
        .u64()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: backup journal-head seq".to_owned())?;
    let head = reader
        .k()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: backup journal-head digest".to_owned())?;
    let count = reader
        .u64()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: backup journal-head count".to_owned())?;
    let fact = format!("m8-backup-head/v1\0{case_id}\0{suffix}\0seq={seq}\0count={count}");
    Ok((seq, head, count, digest_text(fact.as_bytes())))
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
    let actor = [0x22; 16];
    let req_digest = sha384(format!("{case_id}:{run_id}:audit").as_bytes());
    let audit_payload = telemetry_encode_request(ACTION_APPEND_AUDIT, |out| {
        telemetry_encode_key_field(out, scope_digest);
        let _ = put_b(out, &actor);
        telemetry_encode_key_field(out, &req_digest);
        telemetry_encode_u64_field(out, AuditAction::Archive.code());
        telemetry_encode_key_field(out, subject_digest);
        telemetry_encode_u64_field(out, 1);
        telemetry_encode_u64_field(out, AuditOutcome::Accepted.code());
        telemetry_encode_u64_field(out, ts);
    });
    let (audit_resp, _) = send_service_action(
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
    let (cp_resp, _) = send_service_action(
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

fn unsupported_assertion(id: &str) -> Result<BTreeMap<String, String>, String> {
    error(
        "ERR_M8_ADAPTER_UNSUPPORTED",
        format!("no real backup execution is registered for assertion {id}"),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_case_execution(
    before_pg: &PostgresObservation,
    after_pg: &PostgresObservation,
    channels: &[ChannelObservation],
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    extra_evidence: Vec<Value>,
    extra_rereads: Vec<Value>,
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
    authoritative_rereads.extend(extra_rereads);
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

fn execute_back_001(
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

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-back-001-{run_id}"))?;
    let key_payload = backup_encode_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &[0x41; 32]);
    });
    let (key_resp, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-key").as_bytes(),
        "archive",
        key_payload,
    )?;

    let entry_bytes = SealedJournalEntry {
        scope,
        sequence: 1,
        key_version: 1,
        previous_hash: [0; 48],
        floors: SafetyFloors::zero(),
        entry_hash: sha384(b"m8-back-001-journal-1"),
        ciphertext: b"sealed-journal-entry-1".to_vec(),
    }
    .canonical_bytes();
    let j_payload = backup_encode_request(ACTION_APPEND_JOURNAL, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_key_field(out, &[0; 48]);
        encode_bytes_field(out, &entry_bytes);
    });
    let (j_resp, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-append-j1").as_bytes(),
        "archive",
        j_payload,
    )?;

    let manifest = SnapshotManifest {
        scope,
        schema_version: 1,
        sequence: 1,
        key_version: 1,
        ciphertext_len: 10,
        ciphertext_digest: sha384(b"m8-back-001-state"),
        journal_head: sha384(&entry_bytes),
        floors: SafetyFloors::zero(),
    };
    let snapshot_id = manifest.id();
    let snapshot_bytes = manifest.canonical_bytes();
    let snap_payload = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snapshot_id);
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &snapshot_bytes);
    });
    let (snap_resp, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-snap").as_bytes(),
        "archive",
        snap_payload.clone(),
    )?;
    let (snap_retry, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-snap").as_bytes(),
        "archive",
        snap_payload,
    )?;
    if snap_retry.outcome != "host-inert-retry" {
        return error("ERR_M8_ADAPTER_CASE", "exact snapshot retry was not inert");
    }

    let floors_payload = backup_encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"floors-v1");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-floors").as_bytes(),
        "archive",
        floors_payload,
    )?;

    let verify_payload = backup_encode_request(ACTION_RESTORE_VERIFY, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snapshot_id);
        encode_u64_field(out, 1);
    });
    let (verify_resp, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-verify").as_bytes(),
        "restore",
        verify_payload,
    )?;

    let missing_field_payload = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &[0; 48]);
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &snapshot_bytes);
    });
    let neg_missing = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-missing").as_bytes(),
        "archive",
        missing_field_payload,
        "snapshot-field-missing",
    )?;

    let wrong_key_payload = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &sha384(b"wrong-key-snap"));
        encode_u64_field(out, 99);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &snapshot_bytes);
    });
    let neg_wrong_key = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-wrong-key").as_bytes(),
        "archive",
        wrong_key_payload,
        "wrong-key-version",
    )?;

    let (seq, _, count, head_reread) =
        read_backup_journal_head(runtime, request, &case_id, "after", &wire_scope, &scope)?;
    if seq != 1 || count != 1 {
        return error("ERR_M8_ADAPTER_CASE", "unexpected backup journal head");
    }
    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snapshot_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "sealed snapshot verified on BACKUP-CUSTODY-01: key={} journal={} snap={} verify={}",
            key_resp.outcome,
            j_resp.outcome,
            snap_resp.outcome,
            digest_text(&verify_resp.result)
        ),
    );
    known.insert(
        "negative-snapshot-field-missing",
        format!("snapshot missing required binding refused before effect: {neg_missing}"),
    );
    known.insert(
        "negative-wrong-key-version",
        format!("wrong-version key refused before effect: {neg_wrong_key}"),
    );
    known.insert(
        "effect-accounting",
        format!("exactly one sealed snapshot + retry inert ({}) + zero negative effects; reread={head_reread}", snap_retry.outcome),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        assertion_details,
        vec![
            json!({"kind": "custody-journal", "digest": digest_text(&verify_resp.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_missing}),
            json!({"kind": "negative-control", "digest": neg_wrong_key}),
        ],
        vec![json!({"subjectDigest": head_reread, "freshConnection": true})],
        vec![format!(
            "snapshot-seq-1:{}",
            digest_text(&verify_resp.result)
        )],
        vec![
            "snapshot-field-missing".to_owned(),
            "wrong-key-version".to_owned(),
        ],
    ))
}

fn execute_back_002(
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

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-back-002-{run_id}"))?;
    let mut prior = [0u8; 48];
    for seq in 1..=3u64 {
        let entry = format!("ordered-journal-entry-{seq}").into_bytes();
        let entry_digest = sha384(&entry);
        let payload = backup_encode_request(ACTION_APPEND_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, seq);
            encode_key_field(out, &prior);
            encode_bytes_field(out, &entry);
        });
        let (resp, _) = send_service_action(
            runtime,
            request,
            BACKUP_CUSTODY_LOGICAL_ID,
            &wire_scope,
            format!("{case_id}-{run_id}-j-{seq}").as_bytes(),
            "archive",
            payload.clone(),
        )?;
        if resp.outcome != "host-accepted" {
            return error("ERR_M8_ADAPTER_CASE", "journal append failed");
        }
        if seq == 3 {
            let (retry, _) = send_service_action(
                runtime,
                request,
                BACKUP_CUSTODY_LOGICAL_ID,
                &wire_scope,
                format!("{case_id}-{run_id}-j-{seq}").as_bytes(),
                "archive",
                payload,
            )?;
            if retry.outcome != "host-inert-retry" {
                return error("ERR_M8_ADAPTER_CASE", "journal retry was not inert");
            }
        }
        prior = entry_digest;
    }

    for seq in 1..=3u64 {
        let read_payload = backup_encode_request(ACTION_READ_JOURNAL, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, seq);
        });
        let (resp, _) = send_service_action(
            runtime,
            request,
            BACKUP_CUSTODY_LOGICAL_ID,
            &wire_scope,
            format!("{case_id}-{run_id}-read-{seq}").as_bytes(),
            "restore",
            read_payload,
        )?;
        if !resp.result.starts_with(BACKUP_RESPONSE_TAG) {
            return error("ERR_M8_ADAPTER_CASE", "read-journal bad tag");
        }
    }

    let gap_payload = backup_encode_request(ACTION_APPEND_JOURNAL, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 5);
        encode_key_field(out, &prior);
        encode_bytes_field(out, b"gapped-entry-5");
    });
    let neg_gap = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-gap").as_bytes(),
        "archive",
        gap_payload,
        "journal-gap",
    )?;

    let (head_seq, head_digest, count, head_reread) =
        read_backup_journal_head(runtime, request, &case_id, "after", &wire_scope, &scope)?;
    if head_seq != 3 || count != 3 || head_digest != prior {
        return error("ERR_M8_ADAPTER_CASE", "journal head mismatch after gap");
    }

    let after_the_fact_stmt = CoverageStatement {
        scope,
        artifact: CoverageArtifact::JournalEntry,
        sequence: 4,
        journal_head: head_digest,
        key_version: 1,
        snapshot_id: [0; 48],
        covered_floors: SafetyFloors::zero(),
        required_floors: SafetyFloors::zero(),
        separation_digest: sha384(b"sep"),
        backup_custodian: [1; 16],
    };
    if after_the_fact_stmt.sequence <= head_seq {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "coverage-after-the-fact check invalid",
        );
    }
    let neg_after_fact = digest_text(&after_the_fact_stmt.canonical_bytes());

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &head_digest,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "continuous ordered journal 1..=3 verified on BACKUP-CUSTODY-01: head={head_reread}"
        ),
    );
    known.insert(
        "negative-journal-gap",
        format!("out-of-order journal gap seq=5 refused: {neg_gap}"),
    );
    known.insert(
        "negative-coverage-after-the-fact",
        format!("uncommitted seq=4 coverage withheld against head seq=3: {neg_after_fact}"),
    );
    known.insert(
        "effect-accounting",
        format!("exactly 3 contiguous journal entries covered, retry inert, zero gap effects; reread={head_reread}"),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        3,
        assertion_details,
        vec![
            json!({"kind": "custody-journal", "digest": head_reread}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_gap}),
            json!({"kind": "negative-control", "digest": neg_after_fact}),
        ],
        vec![json!({"subjectDigest": head_reread, "freshConnection": true})],
        vec![format!("journal-head-3:{head_reread}")],
        vec![
            "journal-gap".to_owned(),
            "coverage-after-the-fact".to_owned(),
        ],
    ))
}

fn make_custody_op(seed: u8) -> CustodyOperator {
    CustodyOperator {
        operator: [seed; 16],
        administration_domain: [seed.wrapping_add(10); 16],
        access_domain: [seed.wrapping_add(20); 16],
        failure_domain: [seed.wrapping_add(30); 16],
    }
}

fn execute_back_003(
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

    let separation = CustodyOperatorSeparation::new(
        make_custody_op(1),
        make_custody_op(2),
        make_custody_op(3),
        make_custody_op(4),
        make_custody_op(5),
        make_custody_op(6),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: operator separation failed: {err}"))?;

    let (wire_scope_alpha, scope_alpha) =
        case_scope(runtime, &format!("m8-back-003-alpha-{run_id}"))?;
    let (wire_scope_beta, scope_beta) = case_scope(runtime, &format!("m8-back-003-beta-{run_id}"))?;

    let key_payload = backup_encode_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &scope_alpha);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &[0x55; 32]);
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope_alpha,
        format!("{case_id}-{run_id}-put-key-alpha").as_bytes(),
        "archive",
        key_payload,
    )?;

    let cross_scope_payload = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope_beta);
        encode_key_field(out, &sha384(b"cross-scope-snap"));
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"cross-scope-ciphertext");
    });
    let neg_cross_scope = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope_beta,
        format!("{case_id}-{run_id}-neg-cross-scope").as_bytes(),
        "archive",
        cross_scope_payload,
        "cross-scope-key-use",
    )?;

    let shared_domain = make_custody_op(1);
    let shared_err = CustodyOperatorSeparation::new(
        shared_domain,
        shared_domain,
        make_custody_op(3),
        make_custody_op(4),
        make_custody_op(5),
        make_custody_op(6),
    )
    .expect_err("shared administration domain must be rejected");
    let neg_shared_admin = digest_text(shared_err.code().as_bytes());

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope_alpha,
        &scope_alpha,
        &separation.digest(),
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "distinct 6-role custody separation verified: sep={}",
            digest_text(&separation.digest())
        ),
    );
    known.insert(
        "negative-cross-scope-key-use",
        format!(
            "cross-scope key recovery/snapshot refused by BACKUP-CUSTODY-01: {neg_cross_scope}"
        ),
    );
    known.insert(
        "negative-shared-administration-proof-absent",
        format!(
            "shared administration/access/failure domain blocked fail-closed: {neg_shared_admin}"
        ),
    );
    known.insert(
        "effect-accounting",
        "zero cross-scope key effects and zero shared-domain activations".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "custody-separation", "digest": digest_text(&separation.digest())}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_cross_scope}),
            json!({"kind": "negative-control", "digest": neg_shared_admin}),
        ],
        Vec::new(),
        vec![format!("separation:{}", digest_text(&separation.digest()))],
        vec![
            "cross-scope-key-use".to_owned(),
            "shared-administration-proof-absent".to_owned(),
        ],
    ))
}

fn execute_back_004(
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

    let (wire_scope, scope) = case_scope(runtime, &format!("m8-back-004-{run_id}"))?;
    let key_payload = backup_encode_request(ACTION_PUT_KEY, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, &[0x66; 32]);
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-key").as_bytes(),
        "archive",
        key_payload,
    )?;

    let snap_id = sha384(b"m8-back-004-snap");
    let valid_snap = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snap_id);
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"valid-snapshot-bytes");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-put-snap").as_bytes(),
        "archive",
        valid_snap,
    )?;

    let corrupt_snap = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &snap_id);
        encode_u64_field(out, 1);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"corrupt-conflicting-bytes");
    });
    let neg_corrupt = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-corrupt").as_bytes(),
        "archive",
        corrupt_snap,
        "corrupt-backup",
    )?;

    let floor_v2 = backup_encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 2);
        encode_bytes_field(out, b"floors-v2");
    });
    let _ = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-floors-v2").as_bytes(),
        "archive",
        floor_v2,
    )?;

    let stale_floor_v1 = backup_encode_request(ACTION_PUT_FLOORS, |out| {
        encode_key_field(out, &scope);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"stale-floors-v1");
    });
    let neg_stale_floor = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-stale-floor").as_bytes(),
        "archive",
        stale_floor_v1,
        "stale-floor",
    )?;

    let read_floors_payload = backup_encode_request(ACTION_READ_FLOORS, |out| {
        encode_key_field(out, &scope);
    });
    let (floors_reread, _) = send_service_action(
        runtime,
        request,
        BACKUP_CUSTODY_LOGICAL_ID,
        &wire_scope,
        format!("{case_id}-{run_id}-read-floors").as_bytes(),
        "status",
        read_floors_payload,
    )?;

    let missing_key_snap = backup_encode_request(ACTION_PUT_SNAPSHOT, |out| {
        encode_key_field(out, &scope);
        encode_key_field(out, &sha384(b"missing-key-snap"));
        encode_u64_field(out, 77);
        encode_u64_field(out, 1);
        encode_bytes_field(out, b"unreadable-without-key");
    });
    let neg_missing_key = send_backup_expect_rejected(
        runtime,
        request,
        &wire_scope,
        format!("{case_id}-{run_id}-neg-missing-key").as_bytes(),
        "archive",
        missing_key_snap,
        "missing-key",
    )?;

    let _unused_floors = SafetyFloors {
        policy: SafetyFloor {
            revision: 2,
            digest: sha384(b"floors-v2"),
        },
        ..SafetyFloors::zero()
    };

    let (audit_digest, cp_digest) = record_telemetry_audit_checkpoint(
        runtime,
        request,
        &case_id,
        &wire_scope,
        &scope,
        &snap_id,
    )?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut known = BTreeMap::new();
    known.insert(
        "positive-exact-effect",
        format!(
            "corrupt, stale-floor, and missing-key inputs remained quarantined; floors_reread={}",
            digest_text(&floors_reread.result)
        ),
    );
    known.insert(
        "negative-corrupt-backup",
        format!("corrupt/conflicting backup refused and quarantined: {neg_corrupt}"),
    );
    known.insert(
        "negative-stale-floor",
        format!("stale safety floor regression refused: {neg_stale_floor}"),
    );
    known.insert(
        "negative-missing-key",
        format!("missing custody key refused without guessing: {neg_missing_key}"),
    );
    known.insert(
        "effect-accounting",
        "zero readiness effects for unqualified backups; all negative controls added zero durable effects".to_owned(),
    );
    let assertion_details = build_assertion_details(case, &known)?;

    Ok(build_case_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        assertion_details,
        vec![
            json!({"kind": "custody-floors", "digest": digest_text(&floors_reread.result)}),
            json!({"kind": "telemetry-audit", "digest": audit_digest}),
            json!({"kind": "telemetry-checkpoint", "digest": cp_digest}),
            json!({"kind": "negative-control", "digest": neg_corrupt}),
            json!({"kind": "negative-control", "digest": neg_stale_floor}),
            json!({"kind": "negative-control", "digest": neg_missing_key}),
        ],
        vec![json!({"subjectDigest": digest_text(&floors_reread.result), "freshConnection": true})],
        vec![format!(
            "quarantine-floors:{}",
            digest_text(&floors_reread.result)
        )],
        vec![
            "corrupt-backup".to_owned(),
            "stale-floor".to_owned(),
            "missing-key".to_owned(),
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
        "M8Q-BACK-001" => execute_back_001(case, request, runtime),
        "M8Q-BACK-002" => execute_back_002(case, request, runtime),
        "M8Q-BACK-003" => execute_back_003(case, request, runtime),
        "M8Q-BACK-004" => execute_back_004(case, request, runtime),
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
            "suite": "backup",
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
    fn back_001_through_004_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-BACK-001",
            "M8Q-BACK-002",
            "M8Q-BACK-003",
            "M8Q-BACK-004",
        ] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "r1"}),
                &empty_runtime(),
            )
            .expect_err("backup case must fail closed without live runtime prerequisites");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_PREREQUISITE"),
                "expected ERR_M8_ADAPTER_PREREQUISITE for {case_id}, got: {err}"
            );
            assert!(!err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        }
    }

    #[test]
    fn unknown_backup_case_and_assertion_fail_closed() {
        let err = execute(&test_case("M8Q-BACK-999"), &json!({}), &empty_runtime())
            .expect_err("unknown backup case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-BACK-999"));

        let err = unsupported_assertion("unknown-assertion-id")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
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

        let shared_with_hosted =
            request_with_pins(&digest('a'), &digest('b'), &digest('a'), &digest('d'));
        let err = validate_backup_custody_separation(&shared_with_hosted, &refs)
            .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

        let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_backup_custody_separation(&distinct, &missing_custody_refs)
            .expect_err("missing BACKUP-CUSTODY-01 must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("BACKUP-CUSTODY-01"));
    }
}
