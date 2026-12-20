use std::collections::BTreeSet;
use std::time::Duration;

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, HostedTransport, TransportError,
    MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES,
};
use serde_json::Value;

use super::common::{
    digest_text, endpoint_for_logical, endpoint_socket, error, perform_channel_probe,
    probe_postgres, profile_identity_digest, string, tls_client, topology_refs,
    validate_binding_endpoint_pin, CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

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
) -> Result<Vec<ChannelObservation>, String> {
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
        return error("ERR_M8_ADAPTER_CASE", "store case selected no TLS channel");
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
            request_id: b"m8-store-cross-team-quota-negative".to_vec(),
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
                    "cross-team quota isolation control unexpectedly returned {}",
                    response.outcome
                ),
            );
        }
        Err(transport_error) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "cross-team quota isolation control returned unexpected transport error {}",
                    transport_error.code()
                ),
            );
        }
    };
    let fact = format!("m8-store-wrong-scope-refusal/v1\0{logical_id}\0{outcome}");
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
        request_id: b"m8-store-frame-at-limit".to_vec(),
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
        request_id: b"m8-store-frame-one-over".to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
    };
    if one_over.encode().err() != Some(TransportError::MalformedFrame("request")) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "one-over-limit payload was not rejected before dispatch",
        );
    }
    let fact = format!(
        "m8-store-frame-bounds/v1\0max={MAX_FRAME_BYTES}\0payload={MAX_PAYLOAD_BYTES}\0encoded={encoded_len}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn repeat_hosted_reread(
    runtime: &RuntimeConfig,
    request: &Value,
    case_id: &str,
    refs: &[String],
) -> Result<(), String> {
    if refs.iter().any(|logical| logical == "SVC-HOSTED-01") {
        let binding = runtime
            .client_bindings
            .iter()
            .find(|b| b.logical_id == "SVC-HOSTED-01" && !b.negative_control)
            .ok_or_else(|| {
                "ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for SVC-HOSTED-01"
                    .to_owned()
            })?;
        let _reread = perform_channel_probe(runtime, request, case_id, binding)?;
    }
    Ok(())
}

fn execute_store_001(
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
        repeat_hosted_reread(runtime, request, &case_id, &refs)?;
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: concurrent two-writer CAS orchestration, cas-loser-retry and
    // duplicate-subject-new-request-id negative controls require write primitives
    // not exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_store_002(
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
        repeat_hosted_reread(runtime, request, &case_id, &refs)?;
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: after-commit lost-response fault window, indeterminate response
    // observation, inert exact retry receipt comparison and conflicting-intent
    // controls require fault-injection hooks not present in the service binary.
    unsupported(&case_id, &suite)
}

fn execute_store_003(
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
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: controlled before-commit worker kill, orphaned-staging-download
    // refusal and partial-commit-retry indeterminate controls require process-loss
    // fault-injection hooks not present in the service binary.
    unsupported(&case_id, &suite)
}

fn execute_store_004(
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
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: service restart/crash/restore orchestration, stale-writer
    // generation fencing, stale-delete and rollback-write-floor controls are not
    // exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_store_005(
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
        if refs.iter().any(|logical| logical == "SVC-HOSTED-01") {
            let _wrong_scope = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
        }
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: storage, archive, export, inventory, page, request-ID and proof
    // exact/one-over boundary matrices plus per-team quota counter rereads are not
    // exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_store_006(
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
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: mandatory audit durability loss, missing custody coverage fault
    // injection and withheld-acknowledgement (host-indeterminate) assertions are
    // not exposed on the live service binary.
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
        "M8Q-STORE-001" => execute_store_001(case, request, runtime),
        "M8Q-STORE-002" => execute_store_002(case, request, runtime),
        "M8Q-STORE-003" => execute_store_003(case, request, runtime),
        "M8Q-STORE-004" => execute_store_004(case, request, runtime),
        "M8Q-STORE-005" => execute_store_005(case, request, runtime),
        "M8Q-STORE-006" => execute_store_006(case, request, runtime),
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
            "suite": "store",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn test_scope() -> HostedScope {
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("scope")
    }

    #[test]
    fn all_store_cases_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-STORE-001",
            "M8Q-STORE-002",
            "M8Q-STORE-003",
            "M8Q-STORE-004",
            "M8Q-STORE-005",
            "M8Q-STORE-006",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("store case must fail closed without live mutation/fault hooks");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected error code for {case_id}: {err}"
            );
            assert!(
                err.contains(case_id),
                "error must reference {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_store_case_fails_closed() {
        let err = execute(&test_case("M8Q-STORE-999"), &json!({}), &empty_runtime())
            .expect_err("unknown store case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-STORE-999"));
    }

    #[test]
    fn frame_limit_bounds_accepts_exact_limit_and_rejects_one_over() {
        let digest = validate_frame_limit_bounds(&test_scope()).expect("frame bounds hold");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn foreign_scope_copy_differs_in_team_and_target() {
        let scope = test_scope();
        let foreign = foreign_scope_copy(&scope).expect("foreign scope");
        assert_ne!(foreign.team, scope.team);
        assert_eq!(foreign.repository, scope.repository);
        assert_eq!(foreign.authority_journal, scope.authority_journal);
        assert_eq!(foreign.target_log, scope.target_log);
        assert_ne!(foreign.target, scope.target);
    }

    #[test]
    fn duplicate_endpoint_identities_are_rejected() {
        let dup = format!("sha384:{}", "aa".repeat(48));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                    {"logicalId": "STORE-PG-01", "identityDigest": dup}
                ]
            }
        });
        let err = validate_distinct_endpoint_identities(
            &request,
            &["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()],
        )
        .expect_err("duplicate endpoint identities must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    }
}
