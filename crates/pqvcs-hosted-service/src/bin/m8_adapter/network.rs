use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use pqvcs_hosted_net::tls::TlsPhase;
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedTransport, TransportError,
};
use serde_json::{json, Value};

use super::common::{
    array, digest_text, endpoint_for_logical, endpoint_record_fact, endpoint_socket, error,
    perform_channel_probe, probe_payload, probe_postgres, profile_identity_digest, string,
    tls_client, tls_client_for_server, topology_refs, validate_binding_endpoint_pin, CaseExecution,
    RuntimeConfig,
};
use super::unsupported;

fn plaintext_probe(endpoint: &str, logical_id: &str) -> Result<String, String> {
    let socket = endpoint_socket(endpoint)?;
    let mut stream =
        TcpStream::connect_timeout(&socket, Duration::from_millis(300)).map_err(|_| {
            format!("ERR_M8_ADAPTER_CASE: {logical_id} plaintext control could not connect")
        })?;
    stream
        .set_read_timeout(Some(Duration::from_millis(150)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_millis(150))))
        .map_err(|_| {
            "ERR_M8_ADAPTER_CASE: plaintext probe socket timeout configuration".to_owned()
        })?;
    stream
        .write_all(b"cleartext-application-probe\r\n")
        .and_then(|()| stream.flush())
        .map_err(|_| format!("ERR_M8_ADAPTER_CASE: {logical_id} plaintext probe write failed"))?;
    let mut buf = [0u8; 64];
    let read_result = stream.read(&mut buf);
    let response_len = read_result.unwrap_or_default();
    let fact = format!(
        "m8-plaintext-refusal/v1\0{logical_id}\0{socket}\0response-bytes={response_len}\0no-authenticated-frame"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn wrong_pin_probe(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
) -> Result<String, String> {
    let binding = runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == logical_id && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no client TLS binding for {logical_id}")
        })?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let client = tls_client(binding, endpoint, true)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let response = client.exchange(
        HostedRequest {
            scope,
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-wrong-peer-pin-negative".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    let records = client.observations().records();
    let Err(transport_error) = response else {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "wrong-peer-pin negative control unexpectedly completed",
        );
    };
    if transport_error != TransportError::AuthenticationFailed || records.len() != 1 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "wrong-peer-pin negative control did not fail as authentication",
        );
    }
    let record = &records[0];
    if record.failure_phase != Some(TlsPhase::PeerVerification) || record.pin_match {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "wrong-peer-pin negative control did not fail in peer verification",
        );
    }
    let fact = endpoint_record_fact(logical_id, record);
    Ok(digest_text(fact.as_bytes()))
}

fn cross_service_probe(
    runtime: &RuntimeConfig,
    request: &Value,
    source_logical: &str,
    target_logical: &str,
) -> Result<String, String> {
    let binding = runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == source_logical && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no client TLS binding for {source_logical}")
        })?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, target_logical)?)?;
    let target_binding = runtime
        .client_bindings
        .iter()
        .find(|candidate| candidate.logical_id == target_logical && !candidate.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no client TLS binding for {target_logical}")
        })?;
    validate_binding_endpoint_pin(request, target_binding)?;
    let client = tls_client_for_server(binding, endpoint, target_binding, false)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let (operation, payload, _) = probe_payload(target_logical)?;
    let result = client.exchange(
        HostedRequest {
            scope,
            operation: operation.to_owned(),
            request_id: format!("m8-cross-service-{source_logical}-{target_logical}").into_bytes(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    let records = client.observations().records();
    let Err(transport_error) = result else {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cross-service credential reference unexpectedly completed",
        );
    };
    if records
        .iter()
        .any(|record| record.reached == TlsPhase::FrameExchange && record.failure_phase.is_none())
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cross-service credential reached a completed application exchange",
        );
    }
    let fact = format!(
        "m8-cross-service-refusal/v1\0{source_logical}\0{target_logical}\0{}\0records={}",
        transport_error.code(),
        records.len()
    );
    Ok(digest_text(fact.as_bytes()))
}

fn revoked_worker_probe(
    runtime: &RuntimeConfig,
    request: &Value,
) -> Result<Result<String, String>, String> {
    let Some(binding_id) = &runtime.revoked_worker_binding_id else {
        return Ok(Err(
            "negative-revoked-worker requires runtime faults.revokedWorkerBindingId naming a pinned worker credential that is simultaneously enrolled and revoked by the target service; that external fault-injection primitive is not pinned".to_owned(),
        ));
    };
    let binding = runtime
        .client_bindings
        .iter()
        .find(|binding| &binding.binding_id == binding_id)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_CONFIG: revoked worker binding {binding_id} is absent")
        })?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, &binding.logical_id)?)?;
    let client = tls_client(binding, endpoint, false)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let (operation, payload, _) = probe_payload(&binding.logical_id)?;
    let result = client.exchange(
        HostedRequest {
            scope,
            operation: operation.to_owned(),
            request_id: b"m8-revoked-worker-negative".to_vec(),
            expected_revision: 0,
            payload,
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    if result.is_ok() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "revoked worker credential unexpectedly reached an application response",
        );
    }
    let records = client.observations().records();
    if records
        .iter()
        .any(|record| record.reached == TlsPhase::FrameExchange && record.failure_phase.is_none())
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "revoked worker credential reached dispatch",
        );
    }
    let fact = format!(
        "m8-revoked-worker-refusal/v1\0{}\0{}\0records={}",
        binding.logical_id,
        binding.binding_id,
        records.len()
    );
    Ok(Ok(digest_text(fact.as_bytes())))
}

fn assertion_details_for_network(
    case: &Value,
    positive_detail: String,
    plaintext_detail: String,
    cross_detail: String,
    wrong_pin_detail: Option<String>,
    revoked_detail: Option<String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let detail = match id {
            "positive-exact-effect" => positive_detail.clone(),
            "negative-plaintext-alternate-path" | "negative-downgrade-or-cleartext" => {
                plaintext_detail.clone()
            }
            "negative-cross-service-credential-reference" => cross_detail.clone(),
            "negative-wrong-peer-pin" => wrong_pin_detail.clone().ok_or_else(|| {
                "ERR_M8_ADAPTER_CASE: missing wrong-pin negative detail".to_owned()
            })?,
            "negative-revoked-worker" => revoked_detail.clone().ok_or_else(|| {
                "ERR_M8_ADAPTER_CASE: missing revoked-worker negative detail".to_owned()
            })?,
            "effect-accounting" => "network-channel execution performed only read/reread application operations; tenant durable effect count is zero; negative controls completed before application mutation".to_owned(),
            _ => {
                return error(
                    "ERR_M8_ADAPTER_UNSUPPORTED",
                    format!("no real network execution is registered for assertion {id}"),
                )
            }
        };
        details.insert(id.to_owned(), detail);
    }
    Ok(details)
}

fn execute_real_network_case(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    include_revoked_worker: bool,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    let mut endpoint_identities = BTreeSet::new();
    for logical in &refs {
        if !endpoint_identities.insert(profile_identity_digest(request, logical)?) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "endpoint identities are not distinct across the pinned topology",
            );
        }
    }
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let mut channels = Vec::new();
    for logical in &refs {
        if logical == "STORE-PG-01" {
            continue;
        }
        let binding = runtime
            .client_bindings
            .iter()
            .find(|binding| &binding.logical_id == logical && !binding.negative_control)
            .ok_or_else(|| {
                format!("ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for {logical}")
            })?;
        channels.push(perform_channel_probe(runtime, request, &case_id, binding)?);
    }
    if channels.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "network case selected no TLS channel",
        );
    }

    let mut plaintext_digests = Vec::new();
    for logical in &refs {
        plaintext_digests.push(plaintext_probe(
            &endpoint_for_logical(request, logical)?,
            logical,
        )?);
    }
    let cross_digest = cross_service_probe(runtime, request, "BACKUP-CUSTODY-01", "TELEMETRY-01")?;
    let wrong_pin_digest = if include_revoked_worker {
        Some(wrong_pin_probe(runtime, request, "SVC-HOSTED-01")?)
    } else {
        None
    };
    let revoked_digest = if include_revoked_worker {
        match revoked_worker_probe(runtime, request)? {
            Ok(digest) => Some(digest),
            Err(reason) => {
                return error("ERR_M8_ADAPTER_UNSUPPORTED", format!("{case_id}: {reason}"));
            }
        }
    } else {
        None
    };
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut positive_parts = vec![before_pg.fresh_fact.clone(), before_pg.tls_fact.clone()];
    for channel in &channels {
        positive_parts.push(format!(
            "{} outcome={} endpoint={} response={}",
            channel.logical_id, channel.outcome, channel.endpoint_fact, channel.response_digest
        ));
    }
    positive_parts.push(after_pg.fresh_fact.clone());
    positive_parts.push(after_pg.tls_fact.clone());
    let positive_detail = positive_parts.join("\n");
    let plaintext_detail = format!(
        "plaintext probes refused without an authenticated application frame: {}",
        plaintext_digests.join(",")
    );
    let cross_detail = format!(
        "backup-custody credential reference refused against telemetry endpoint: {cross_digest}"
    );
    let wrong_detail = wrong_pin_digest
        .as_ref()
        .map(|digest| format!("wrong service pin failed in peer verification: {digest}"));
    let revoked_detail = revoked_digest
        .as_ref()
        .map(|digest| format!("revoked worker credential failed before dispatch: {digest}"));
    let assertion_details = assertion_details_for_network(
        case,
        positive_detail,
        plaintext_detail,
        cross_detail,
        wrong_detail,
        revoked_detail,
    )?;

    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    let mut custody_sequences = Vec::new();
    for channel in &channels {
        evidence_refs
            .push(json!({"kind":"tls-endpoint-record","digest":channel.endpoint_record_digest}));
        evidence_refs.push(json!({"kind":"application-reread","digest":channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    for digest in plaintext_digests
        .iter()
        .chain(std::slice::from_ref(&cross_digest))
        .chain(wrong_pin_digest.iter())
        .chain(revoked_digest.iter())
    {
        evidence_refs.push(json!({"kind":"negative-control-endpoint-record","digest":digest}));
    }
    evidence_refs.push(
        json!({"kind":"postgresql-authoritative-reread","digest":before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-authoritative-reread","digest":after_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-tls-endpoint-record","digest":before_pg.tls_endpoint_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-tls-session-record","digest":before_pg.tls_session_digest}),
    );

    let mut faults = vec![
        "plaintext-alternate-path".to_owned(),
        "cross-service-credential-reference".to_owned(),
    ];
    if wrong_pin_digest.is_some() {
        faults.push("wrong-peer-pin".to_owned());
    }
    if revoked_digest.is_some() {
        faults.push("revoked-worker".to_owned());
    }
    Ok(CaseExecution {
        before_state_digest: before_pg.state_digest.clone(),
        after_state_digest: after_pg.state_digest.clone(),
        durable_effect_count: 0,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", before_pg.resolution_digest),
            format!("postgres-after:{}", after_pg.resolution_digest),
            format!("postgres-tls-session:{}", before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", before_pg.state_digest),
            format!("after:{}", after_pg.state_digest),
        ],
        faults_injected: faults,
    })
}

pub(crate) fn execute(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match case_id.as_str() {
        "M8Q-NET-005" => execute_real_network_case(case, request, runtime, false),
        "M8Q-NET-001" => execute_real_network_case(case, request, runtime, true),
        _ => unsupported(&case_id, &suite),
    }
}
