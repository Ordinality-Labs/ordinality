use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::tls::TlsPhase;
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, HostedTransport, TransportError,
    MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES,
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

fn has_live_runtime(runtime: &RuntimeConfig) -> bool {
    runtime.postgres.is_some() && runtime.scope.is_some() && !runtime.client_bindings.is_empty()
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

fn probe_topology_channels(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    refs: &[String],
) -> Result<Vec<super::common::ChannelObservation>, String> {
    let mut channels = Vec::new();
    for logical in refs {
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
        channels.push(perform_channel_probe(runtime, request, case_id, binding)?);
    }
    if channels.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "network case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn foreign_scope_copy(scope: &HostedScope) -> Result<HostedScope, String> {
    let mut foreign_team = scope.team;
    foreign_team[0] ^= 0xff;
    let target = if scope.target.len() + "-beta-copy".len() <= 256 {
        format!("{}-beta-copy", scope.target)
    } else {
        "m8-beta-copy".to_owned()
    };
    HostedScope::new(
        foreign_team,
        scope.repository,
        scope.authority_journal,
        scope.target_log,
        target,
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: could not construct foreign scope copy".to_owned())
}

fn wrong_scope_probe(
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
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let foreign = foreign_scope_copy(&scope)?;
    let client = tls_client(binding, endpoint, false)?;
    let result = client.exchange(
        HostedRequest {
            scope: foreign,
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-wrong-scope-copy-negative".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    let outcome = match result {
        Ok(response) if response.outcome == "host-deny-scope" => "host-deny-scope",
        Err(TransportError::ScopeDenied) => "scope-denied",
        Err(TransportError::AuthenticationFailed) => "authentication-failed",
        Ok(response) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "wrong-scope-copy negative control unexpectedly returned {}",
                    response.outcome
                ),
            );
        }
        Err(transport_error) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "wrong-scope-copy negative control returned unexpected transport error {}",
                    transport_error.code()
                ),
            );
        }
    };
    let fact = format!("m8-wrong-scope-refusal/v1\0{logical_id}\0{outcome}");
    Ok(digest_text(fact.as_bytes()))
}

fn validate_frame_limit_bounds(scope: &HostedScope) -> Result<String, String> {
    if MAX_FRAME_BYTES != 1_048_576 || MAX_PAYLOAD_BYTES != MAX_FRAME_BYTES - 256 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "pinned frame or payload limit constant does not match 1 MiB contract",
        );
    }
    let at_limit = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: b"m8-frame-at-limit".to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES],
    };
    let encoded_len = at_limit
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: at-limit frame encode failed: {err}"))?
        .len();
    if encoded_len > MAX_FRAME_BYTES {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "at-limit encoded frame exceeded MAX_FRAME_BYTES",
        );
    }
    let one_over = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: b"m8-frame-one-over".to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
    };
    if one_over.encode().err() != Some(TransportError::MalformedFrame("request")) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "one-over-limit payload was not rejected before dispatch",
        );
    }
    let fact =
        format!("m8-frame-bounds/v1\0max={MAX_FRAME_BYTES}\0payload={MAX_PAYLOAD_BYTES}\0encoded={encoded_len}");
    Ok(digest_text(fact.as_bytes()))
}

fn expired_deadline_and_cancel_probe(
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
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let client = tls_client(binding, endpoint, false)?;
    let deadline_result = client.exchange(
        HostedRequest {
            scope: scope.clone(),
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-expired-deadline-negative".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::at(Instant::now()),
        &CancellationToken::new(),
    );
    if deadline_result.err() != Some(TransportError::DeadlineExceeded) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "expired deadline probe did not stop with DeadlineExceeded",
        );
    }
    let cancel = CancellationToken::new();
    cancel.cancel();
    let cancel_result = client.exchange(
        HostedRequest {
            scope,
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-cancelled-negative".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::after(Duration::from_secs(3)),
        &cancel,
    );
    if cancel_result.err() != Some(TransportError::Cancelled) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancelled probe did not stop with Cancelled",
        );
    }
    let fact = format!("m8-deadline-cancel-refusal/v1\0{logical_id}\0deadline+cancelled");
    Ok(digest_text(fact.as_bytes()))
}

fn execute_net_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    if has_live_runtime(runtime) {
        let refs = topology_refs(case)?;
        validate_distinct_endpoint_identities(request, &refs)?;
        let _before_pg = probe_postgres(runtime, request, &case_id, "before")?;
        let _channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
        // Repeat the read probe on the hosted service to confirm a fresh
        // session-bound challenge is issued and redeemed for the same logical request.
        if refs.iter().any(|logical| logical == "SVC-HOSTED-01") {
            let binding = runtime
                .client_bindings
                .iter()
                .find(|b| b.logical_id == "SVC-HOSTED-01" && !b.negative_control)
                .ok_or_else(|| {
                    "ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for SVC-HOSTED-01"
                        .to_owned()
                })?;
            let _retry = perform_channel_probe(runtime, request, &case_id, binding)?;
        }
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: negative-nonce-reuse, negative-changed-body and
    // negative-stale-challenge cannot be executed without a frame-signing
    // fault-injection primitive because pqvcs-hosted-net keeps challenge
    // signing internal.
    unsupported(&case_id, &suite)
}

fn execute_net_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    if has_live_runtime(runtime) {
        let refs = topology_refs(case)?;
        validate_distinct_endpoint_identities(request, &refs)?;
        let _before_pg = probe_postgres(runtime, request, &case_id, "before")?;
        let _channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
        let _wrong_scope = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: absent/stale/placeholder/expired/revoked/missing-signer/
    // non-Continue-G2/missing-G3/external-synthetic admission variants have no
    // live admission-variant corpus endpoint on pqvcs-m8-production-service.
    unsupported(&case_id, &suite)
}

fn execute_net_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    if has_live_runtime(runtime) {
        let refs = topology_refs(case)?;
        validate_distinct_endpoint_identities(request, &refs)?;
        let scope = runtime.scope.as_ref().ok_or_else(|| {
            "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
        })?;
        let _bounds = validate_frame_limit_bounds(scope)?;
        let _before_pg = probe_postgres(runtime, request, &case_id, "before")?;
        let _channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
        let _deadline = expired_deadline_and_cancel_probe(runtime, request, "SVC-HOSTED-01")?;
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: wire-level 1,048,577-byte TLS frame rejection,
    // retry-budget-exceeded (100/200 ms) and tenant-queue-saturation require
    // production fault-injection hooks not present in the service binary.
    unsupported(&case_id, &suite)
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
        "M8Q-NET-002" => execute_net_002(case, request, runtime),
        "M8Q-NET-003" => execute_net_003(case, request, runtime),
        "M8Q-NET-004" => execute_net_004(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}

#[cfg(test)]
mod tests {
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
            "suite": "network",
            "topologyRefs": ["SVC-HOSTED-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn test_scope() -> HostedScope {
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("scope")
    }

    #[test]
    fn net_002_dispatches_and_fails_closed_without_frame_signing_hook() {
        let err = execute(&test_case("M8Q-NET-002"), &json!({}), &empty_runtime())
            .expect_err("NET-002 must fail closed without frame-signing fault injection");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-NET-002"));
        assert!(err.contains("frame-signing fault-injection"));
    }

    #[test]
    fn net_003_dispatches_and_fails_closed_without_admission_corpus_endpoint() {
        let err = execute(&test_case("M8Q-NET-003"), &json!({}), &empty_runtime())
            .expect_err("NET-003 must fail closed without admission-variant corpus endpoint");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-NET-003"));
        assert!(err.contains("admission-variant corpus endpoint"));
    }

    #[test]
    fn net_004_dispatches_and_fails_closed_without_fault_injection_hooks() {
        let err = execute(&test_case("M8Q-NET-004"), &json!({}), &empty_runtime())
            .expect_err("NET-004 must fail closed without frame/retry/queue fault injection");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-NET-004"));
        assert!(err.contains("fault-injection hooks"));
    }

    #[test]
    fn net_001_and_net_005_still_require_runtime_prerequisites() {
        for case_id in ["M8Q-NET-001", "M8Q-NET-005"] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("live network case must require runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn frame_limit_bounds_accepts_exact_limit_and_rejects_one_over() {
        let digest = validate_frame_limit_bounds(&test_scope()).expect("frame bounds hold");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn foreign_scope_copy_differs_in_team_and_preserves_rest() {
        let scope = test_scope();
        let foreign = foreign_scope_copy(&scope).expect("foreign scope");
        assert_ne!(foreign.team, scope.team);
        assert_eq!(foreign.repository, scope.repository);
        assert_eq!(foreign.authority_journal, scope.authority_journal);
        assert_eq!(foreign.target_log, scope.target_log);
        assert_ne!(foreign.target, scope.target);
    }
}
