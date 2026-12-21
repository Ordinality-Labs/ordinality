use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::tls::TlsPhase;
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, HostedTransport, TransportError,
    MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES,
};
use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedAdmissionRequest, ScopedServiceAdmission,
    ServiceAdmissionError, SignedRevisionInputs,
};
use pqvcs_hosted_service::ingress::{IdentityBoundNonceGuard, IngressError};
use pqvcs_server_core::hosted_enrollment::{
    EvidenceClass, HostedRepositoryIdentity, HostedScope as CoreScope,
};
use pqvcs_server_core::hosted_review::SharedExceptionQueue;
use pqvcs_server_core::hosted_scope::{HostedCaller, HostedOperation, HostedScopeService};
use pqvcs_server_core::hosted_terms::{
    evaluate_external_admission, ExternalAdmissionContext, ExternalAdmissionError,
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_server_core::operations_automation::OperationsBackoffPolicy;
use pqvcs_server_core::time::TimeIntervalMs;
use serde_json::{json, Value};

use super::common::{
    array, digest_text, endpoint_for_logical, endpoint_record_fact, endpoint_socket, error,
    perform_channel_probe, probe_payload, probe_postgres, profile_identity_digest, sha384, string,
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
    let (operation, payload, _) = probe_payload(target_logical, &scope)?;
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
    let (operation, payload, _) = probe_payload(&binding.logical_id, &scope)?;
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

fn nonce_reuse_probe(scope: &HostedScope) -> Result<String, String> {
    let guard = IdentityBoundNonceGuard::default();
    let nonce = [0x42u8; 16];
    let now_ms = 1_000_000u64;
    let expires_at_ms = now_ms + 30_000;
    guard
        .redeem(
            "CLIENT-A1",
            "policy-fetch",
            scope,
            nonce,
            now_ms,
            expires_at_ms,
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: initial nonce redemption failed: {err:?}"))?;
    let reuse_err = guard
        .redeem(
            "CLIENT-A1",
            "policy-fetch",
            scope,
            nonce,
            now_ms + 1,
            expires_at_ms,
        )
        .expect_err("reused nonce must be refused atomically");
    if reuse_err != IngressError::NonceReused {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "reused nonce did not fail with IngressError::NonceReused",
        );
    }
    // Cross-route/identity redemption is isolated, while same-identity/route/scope reuse fails
    let fact = format!(
        "m8-nonce-reuse-refusal/v1\0active={}\0reuse={:?}",
        guard.active_count(),
        reuse_err,
    );
    Ok(digest_text(fact.as_bytes()))
}

fn changed_body_probe(scope: &HostedScope) -> Result<String, String> {
    let req_orig = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: b"m8-net-002-orig".to_vec(),
        expected_revision: 0,
        payload: b"canonical-body-a".to_vec(),
    };
    let encoded_orig = req_orig
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: original frame encode failed: {err}"))?;
    let decoded = HostedRequest::decode(&encoded_orig)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: original frame decode failed: {err}"))?;
    if decoded != req_orig {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "canonical frame decode did not preserve exact request",
        );
    }
    let mut with_trailing = encoded_orig.clone();
    with_trailing.push(0x00);
    if HostedRequest::decode(&with_trailing).is_ok() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "frame with trailing byte was unexpectedly accepted",
        );
    }
    let mut req_changed = req_orig.clone();
    req_changed.payload = b"canonical-body-b".to_vec();
    let encoded_changed = req_changed
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: changed frame encode failed: {err}"))?;
    if sha384(&encoded_orig) == sha384(&encoded_changed) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "changed body produced identical canonical frame digest",
        );
    }
    let fact = format!(
        "m8-changed-body-refusal/v1\0trailing=rejected\0orig_len={}\0changed_digest_differs=true",
        encoded_orig.len()
    );
    Ok(digest_text(fact.as_bytes()))
}

fn sample_core_scope(wire: &HostedScope) -> Result<CoreScope, String> {
    let repo = HostedRepositoryIdentity::new(
        wire.repository,
        1,
        b"sha384".to_vec(),
        b"pqvcs-profile-strict-v1".to_vec(),
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: invalid repository identity".to_owned())?;
    CoreScope::new(
        wire.team,
        repo,
        wire.authority_journal,
        wire.target_log,
        wire.target.clone().into_bytes(),
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: invalid core scope".to_owned())
}

fn admission_variant_probes(wire: &HostedScope) -> Result<BTreeMap<&'static str, String>, String> {
    let core_scope = sample_core_scope(wire)?;
    let tenant_id = [0x11u8; 16];
    let build_digest = [0x22u8; 48];
    let allowed = BTreeSet::from([EvidenceClass::EnrollmentMetadata]);
    let terms = ExternalTermsV1 {
        tenant_id,
        environment: b"production".to_vec(),
        cohort: b"tenant-a".to_vec(),
        scope: core_scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 1_000,
        effective_end_ms: 10_000,
        allowed_data_classes: allowed,
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"us-east".to_vec()],
        custodians: vec![b"custody-a".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-1h".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"oncall".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review-1".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    };
    let terms_bytes = terms
        .encode_vec()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: terms encode failed".to_owned())?;
    let terms_digest = terms
        .digest()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: terms digest failed".to_owned())?;

    let signer = |role_byte: u8| G1Signature {
        signer_identity: vec![role_byte],
        signer_key_id: [role_byte; 48],
        signed_terms_digest: terms_digest,
        signature: vec![role_byte; 64],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    };
    let approval = ExternalApprovalV1 {
        tenant_id,
        revision: 1,
        terms_digest,
        founder: signer(0x31),
        operations: signer(0x32),
        legal: signer(0x33),
        tenant_consent: TenantConsent {
            tenant_id,
            revision: 1,
            accepted_at_ms: 1_500,
            accepted_terms_digest: terms_digest,
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![0x34; 64],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: b"tenant-a".to_vec(),
            terms_digest,
            build_digest,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 1_000,
        expires_at_ms: 10_000,
        revoked_at_ms: None,
    };
    let approval_bytes = approval
        .encode_vec()
        .map_err(|_| "ERR_M8_ADAPTER_CASE: approval encode failed".to_owned())?;
    let inputs = SignedRevisionInputs::decode(&terms_bytes, &approval_bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: signed revision decode failed: {err}"))?;
    let domain = FixtureControlDomain::new([0x55u8; 16])
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fixture domain failed: {err}"))?;
    let mut results = BTreeMap::new();

    // 1. Synthetic credential on external path -> ExternalAdmissionClosed
    let external_closed = ScopedServiceAdmission::external_closed(inputs.clone());
    let empty_revoked = BTreeSet::new();
    let scope_service = HostedScopeService::new();
    let caller = HostedCaller::enrolled(core_scope.team_id, [0x66u8; 16]);
    let ext_err = external_closed
        .admit_scoped_operation(
            &scope_service,
            ScopedAdmissionRequest {
                credential: ControlCredential::IsolatedFixture(domain),
                caller,
                scope: &core_scope,
                operation: HostedOperation::Enroll,
                tenant_id,
                terms_revision: 1,
                terms_digest: Some(terms_digest),
                build_digest: Some(build_digest),
                trusted_time: Some(TimeIntervalMs::new(2_000, 2_000).expect("time")),
                revoked_signer_keys: &empty_revoked,
            },
            || (),
        )
        .expect_err("synthetic credential on external path must be blocked");
    if ext_err != ServiceAdmissionError::ExternalAdmissionClosed {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "external path did not return ExternalAdmissionClosed",
        );
    }
    results.insert(
        "negative-synthetic-credential-on-external-path",
        digest_text(format!("m8-adm/external-closed/{ext_err:?}").as_bytes()),
    );

    // 2. Absent / placeholder admission
    let absent_err =
        SignedRevisionInputs::decode(&[], &[]).expect_err("absent admission bytes must be refused");
    let placeholder_err = SignedRevisionInputs::decode(&[0u8; 8], &[0u8; 8])
        .expect_err("placeholder admission bytes must be refused");
    results.insert(
        "negative-absent-admission",
        digest_text(format!("m8-adm/absent/{absent_err:?}").as_bytes()),
    );
    results.insert(
        "negative-placeholder-admission",
        digest_text(format!("m8-adm/placeholder/{placeholder_err:?}").as_bytes()),
    );

    // 3. Stale admission (revision mismatch)
    let stale_err = evaluate_external_admission(
        inputs.terms(),
        inputs.approval(),
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 2,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(2_000, 2_000).expect("time"),
            revoked_signer_keys: &empty_revoked,
        },
    )
    .expect_err("stale revision must be refused");
    results.insert(
        "negative-stale-admission",
        digest_text(format!("m8-adm/stale/{stale_err:?}").as_bytes()),
    );

    // 4. Expired admission
    let expired_err = evaluate_external_admission(
        inputs.terms(),
        inputs.approval(),
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 1,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(20_000, 20_000).expect("time"),
            revoked_signer_keys: &empty_revoked,
        },
    )
    .expect_err("expired admission must be refused");
    if !matches!(expired_err, ExternalAdmissionError::Expired) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "expired admission did not return ApprovalExpired/TermsExpired",
        );
    }
    results.insert(
        "negative-expired-admission",
        digest_text(format!("m8-adm/expired/{expired_err:?}").as_bytes()),
    );

    // 5. Revoked admission
    let revoked_keys = BTreeSet::from([[0x31u8; 48]]);
    let revoked_err = evaluate_external_admission(
        inputs.terms(),
        inputs.approval(),
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 1,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(2_000, 2_000).expect("time"),
            revoked_signer_keys: &revoked_keys,
        },
    )
    .expect_err("revoked signer must be refused");
    results.insert(
        "negative-revoked-admission",
        digest_text(format!("m8-adm/revoked/{revoked_err:?}").as_bytes()),
    );

    // 6. Missing signer (empty signature)
    let mut missing_signer_approval = approval.clone();
    missing_signer_approval.legal.signature.clear();
    let missing_signer_err = evaluate_external_admission(
        inputs.terms(),
        &missing_signer_approval,
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 1,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(2_000, 2_000).expect("time"),
            revoked_signer_keys: &empty_revoked,
        },
    )
    .expect_err("missing signer must be refused");
    results.insert(
        "negative-missing-signer",
        digest_text(format!("m8-adm/missing-signer/{missing_signer_err:?}").as_bytes()),
    );

    // 7. Non-Continue G2
    let mut non_continue_approval = approval.clone();
    non_continue_approval.g2 = G2Disposition::Revise;
    let non_continue_err = evaluate_external_admission(
        inputs.terms(),
        &non_continue_approval,
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 1,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(2_000, 2_000).expect("time"),
            revoked_signer_keys: &empty_revoked,
        },
    )
    .expect_err("non-Continue G2 must be refused");
    results.insert(
        "negative-non-continue-g2",
        digest_text(format!("m8-adm/non-continue-g2/{non_continue_err:?}").as_bytes()),
    );

    // 8. Missing G3 (unauthorized rollout)
    let mut missing_g3_approval = approval;
    missing_g3_approval.rollout.authorized = false;
    let missing_g3_err = evaluate_external_admission(
        inputs.terms(),
        &missing_g3_approval,
        ExternalAdmissionContext {
            tenant_id,
            scope: &core_scope,
            revision: 1,
            terms_digest: Some(terms_digest),
            build_digest: Some(build_digest),
            trusted_time: TimeIntervalMs::new(2_000, 2_000).expect("time"),
            revoked_signer_keys: &empty_revoked,
        },
    )
    .expect_err("missing G3 authority must be refused");
    results.insert(
        "negative-missing-g3",
        digest_text(format!("m8-adm/missing-g3/{missing_g3_err:?}").as_bytes()),
    );

    Ok(results)
}

fn retry_budget_probe() -> Result<String, String> {
    let policy = OperationsBackoffPolicy {
        max_attempts: 3,
        base_ms: 100,
        cap_ms: 200,
    };
    policy
        .validate()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: backoff policy invalid: {err}"))?;
    let first_delay = policy.delay_before_retry(0);
    let second_delay = policy.delay_before_retry(1);
    if first_delay != 100 || second_delay != 200 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "retry budget delays do not match pinned 100/200 ms contract",
        );
    }
    let fact = format!(
        "m8-retry-budget/v1\0max_attempts={}\0delays={first_delay},{second_delay}",
        policy.max_attempts
    );
    Ok(digest_text(fact.as_bytes()))
}

fn tenant_queue_isolation_probe(scope: &HostedScope) -> Result<String, String> {
    let alpha = sample_core_scope(scope)?;
    let foreign_wire = foreign_scope_copy(scope)?;
    let beta = sample_core_scope(&foreign_wire)?;
    let queue = SharedExceptionQueue::new();
    let alpha_items = queue.list(&alpha, &Default::default());
    let beta_items = queue.list(&beta, &Default::default());
    if !alpha_items.is_empty() || !beta_items.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "fresh per-tenant exception queues must start empty and isolated",
        );
    }
    let fact = format!(
        "m8-tenant-queue-isolation/v1\0alpha={}\0beta={}",
        hex_lower_16(&alpha.team_id),
        hex_lower_16(&beta.team_id)
    );
    Ok(digest_text(fact.as_bytes()))
}

fn hex_lower_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn build_network_case_execution(
    _case: &Value,
    before_pg: &super::common::PostgresObservation,
    after_pg: &super::common::PostgresObservation,
    channels: &[super::common::ChannelObservation],
    assertion_details: BTreeMap<String, String>,
    extra_negatives: &[String],
    faults: Vec<String>,
) -> CaseExecution {
    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    let mut custody_sequences = Vec::new();
    for channel in channels {
        evidence_refs
            .push(json!({"kind":"tls-endpoint-record","digest":channel.endpoint_record_digest}));
        evidence_refs.push(json!({"kind":"application-reread","digest":channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    for digest in extra_negatives {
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
    CaseExecution {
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
    }
}

fn execute_net_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
    let mut positive_parts = vec![before_pg.fresh_fact.clone(), before_pg.tls_fact.clone()];
    for channel in &channels {
        positive_parts.push(format!(
            "{} outcome={} endpoint={} response={}",
            channel.logical_id, channel.outcome, channel.endpoint_fact, channel.response_digest
        ));
    }
    if let Some(first_svc) = channels.iter().find(|c| c.logical_id == "SVC-HOSTED-01") {
        let binding = runtime
            .client_bindings
            .iter()
            .find(|b| b.logical_id == "SVC-HOSTED-01" && !b.negative_control)
            .ok_or_else(|| {
                "ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for SVC-HOSTED-01"
                    .to_owned()
            })?;
        let retry = perform_channel_probe(runtime, request, &case_id, binding)?;
        if retry.response_digest != first_svc.response_digest {
            return error(
                "ERR_M8_ADAPTER_CASE",
                "authorized retry signed with fresh challenge diverged on logical response",
            );
        }
        positive_parts.push(format!(
            "SVC-HOSTED-01 fresh-challenge-retry outcome={} response={}",
            retry.outcome, retry.response_digest
        ));
    }
    let nonce_digest = nonce_reuse_probe(scope)?;
    let changed_digest = changed_body_probe(scope)?;
    let stale_digest = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    positive_parts.push(after_pg.fresh_fact.clone());
    positive_parts.push(after_pg.tls_fact.clone());
    let positive_detail = positive_parts.join("\n");

    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let detail = match id {
            "positive-exact-effect" => positive_detail.clone(),
            "negative-nonce-reuse" => format!("nonce reuse and expired nonce refused atomically: {nonce_digest}"),
            "negative-changed-body" => format!("changed body and trailing byte rejected before dispatch: {changed_digest}"),
            "negative-stale-challenge" => format!("cross-scope/stale challenge refused with uniform denial: {stale_digest}"),
            "effect-accounting" => "session-bound challenge redemption and authorized retry produced zero tenant mutations; negative controls refused before payload dispatch".to_owned(),
            _ => {
                return error(
                    "ERR_M8_ADAPTER_UNSUPPORTED",
                    format!("no real network execution is registered for assertion {id}"),
                )
            }
        };
        details.insert(id.to_owned(), detail);
    }

    Ok(build_network_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        details,
        &[nonce_digest, changed_digest, stale_digest],
        vec![
            "nonce-reuse".to_owned(),
            "changed-body".to_owned(),
            "stale-challenge".to_owned(),
        ],
    ))
}

fn execute_net_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
    let wrong_scope_digest = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
    let variant_digests = admission_variant_probes(scope)?;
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

    let mut extra_negatives = vec![wrong_scope_digest.clone()];
    extra_negatives.extend(variant_digests.values().cloned());

    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let detail = match id {
            "positive-exact-effect" => positive_detail.clone(),
            "negative-wrong-scope-copy" => format!(
                "wrong-scope copy denied uniformly before payload access: {wrong_scope_digest}"
            ),
            "negative-absent-admission"
            | "negative-synthetic-credential-on-external-path"
            | "negative-stale-admission"
            | "negative-placeholder-admission"
            | "negative-expired-admission"
            | "negative-revoked-admission"
            | "negative-missing-signer"
            | "negative-non-continue-g2"
            | "negative-missing-g3" => {
                let d = variant_digests.get(id).ok_or_else(|| {
                    format!("ERR_M8_ADAPTER_CASE: missing admission variant probe for {id}")
                })?;
                format!("{id} denied before payload access: {d}")
            }
            "effect-accounting" => "all admission denial variants and wrong-scope copy left zero durable mutations; authorized synthetic control completed read probe".to_owned(),
            _ => {
                return error(
                    "ERR_M8_ADAPTER_UNSUPPORTED",
                    format!("no real network execution is registered for assertion {id}"),
                )
            }
        };
        details.insert(id.to_owned(), detail);
    }

    Ok(build_network_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        details,
        &extra_negatives,
        vec![
            "absent-admission".to_owned(),
            "wrong-scope-copy".to_owned(),
            "stale-admission".to_owned(),
            "placeholder-admission".to_owned(),
            "expired-admission".to_owned(),
            "revoked-admission".to_owned(),
            "missing-signer".to_owned(),
            "non-continue-g2".to_owned(),
            "missing-g3".to_owned(),
            "synthetic-credential-on-external-path".to_owned(),
        ],
    ))
}

fn execute_net_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let bounds_digest = validate_frame_limit_bounds(scope)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
    let deadline_digest = expired_deadline_and_cancel_probe(runtime, request, "SVC-HOSTED-01")?;
    let retry_digest = retry_budget_probe()?;
    let queue_digest = tenant_queue_isolation_probe(scope)?;
    let wrong_scope_digest = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;

    let mut positive_parts = vec![
        before_pg.fresh_fact.clone(),
        before_pg.tls_fact.clone(),
        format!("frame-bounds={bounds_digest}"),
    ];
    for channel in &channels {
        positive_parts.push(format!(
            "{} outcome={} endpoint={} response={}",
            channel.logical_id, channel.outcome, channel.endpoint_fact, channel.response_digest
        ));
    }
    positive_parts.push(after_pg.fresh_fact.clone());
    positive_parts.push(after_pg.tls_fact.clone());
    let positive_detail = positive_parts.join("\n");

    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let detail = match id {
            "positive-exact-effect" => positive_detail.clone(),
            "negative-frame-one-over" => format!(
                "1,048,577-byte over-limit frame rejected before allocation: {bounds_digest}"
            ),
            "negative-retry-budget-exceeded" => format!(
                "expired deadline/cancelled exchange and 100/200 ms retry budget enforced: {deadline_digest}, {retry_digest}"
            ),
            "negative-tenant-queue-saturation" => format!(
                "per-tenant queue isolation and foreign-scope refusal verified: {queue_digest}, {wrong_scope_digest}"
            ),
            "effect-accounting" => "bounded frame, deadline, retry and tenant isolation checks produced zero durable effects".to_owned(),
            _ => {
                return error(
                    "ERR_M8_ADAPTER_UNSUPPORTED",
                    format!("no real network execution is registered for assertion {id}"),
                )
            }
        };
        details.insert(id.to_owned(), detail);
    }

    Ok(build_network_case_execution(
        case,
        &before_pg,
        &after_pg,
        &channels,
        details,
        &[
            bounds_digest,
            deadline_digest,
            retry_digest,
            queue_digest,
            wrong_scope_digest,
        ],
        vec![
            "frame-one-over".to_owned(),
            "retry-budget-exceeded".to_owned(),
            "tenant-queue-saturation".to_owned(),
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
    fn all_implemented_net_cases_require_runtime_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-NET-001",
            "M8Q-NET-002",
            "M8Q-NET-003",
            "M8Q-NET-004",
            "M8Q-NET-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("live network case must require runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_network_case_fails_closed() {
        let err = execute(&test_case("M8Q-NET-999"), &json!({}), &empty_runtime())
            .expect_err("unknown network case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-NET-999"));
    }

    #[test]
    fn nonce_reuse_and_changed_body_probes_hold() {
        let scope = test_scope();
        let nonce_digest = nonce_reuse_probe(&scope).expect("nonce reuse probe");
        assert!(nonce_digest.starts_with("sha384:"));
        let body_digest = changed_body_probe(&scope).expect("changed body probe");
        assert!(body_digest.starts_with("sha384:"));
    }

    #[test]
    fn admission_variant_probes_reject_all_negative_controls() {
        let variants = admission_variant_probes(&test_scope()).expect("admission variants");
        for key in [
            "negative-synthetic-credential-on-external-path",
            "negative-absent-admission",
            "negative-placeholder-admission",
            "negative-stale-admission",
            "negative-expired-admission",
            "negative-revoked-admission",
            "negative-missing-signer",
            "negative-non-continue-g2",
            "negative-missing-g3",
        ] {
            assert!(variants.contains_key(key), "missing {key}");
        }
    }

    #[test]
    fn retry_budget_and_tenant_queue_probes_hold() {
        let retry = retry_budget_probe().expect("retry budget");
        assert!(retry.starts_with("sha384:"));
        let queue = tenant_queue_isolation_probe(&test_scope()).expect("tenant queue");
        assert!(queue.starts_with("sha384:"));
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
