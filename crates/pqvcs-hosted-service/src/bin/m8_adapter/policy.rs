use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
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
        return error("ERR_M8_ADAPTER_CASE", "policy case selected no TLS channel");
    }
    Ok(channels)
}

fn execute_pol_001(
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
        let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;
        if let Some(first_hosted) = channels.iter().find(|c| c.logical_id == "SVC-HOSTED-01") {
            let binding = runtime
                .client_bindings
                .iter()
                .find(|b| b.logical_id == "SVC-HOSTED-01" && !b.negative_control)
                .ok_or_else(|| {
                    "ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for SVC-HOSTED-01"
                        .to_owned()
                })?;
            let second_hosted = perform_channel_probe(runtime, request, &case_id, binding)?;
            if second_hosted.response_digest != first_hosted.response_digest {
                return error(
                    "ERR_M8_ADAPTER_CASE",
                    "repeated policy-fetch reread diverged across identical scope probes",
                );
            }
        }
        let _after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    }
    // Fail closed: two independent enrolled clients verifying a signed policy chain,
    // delta preview, activation, post-restart reread pin comparison, restart-pin-drift
    // and unverified-distribution negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_pol_002(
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
    // Fail closed: signed policy-chain construction, forked-lineage, wrong-signer,
    // stale-previous and stale-warrant negative mutation inputs are not exposed on
    // the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_pol_003(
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
    // Fail closed: concurrent policy CAS writer orchestration, stale-previous-cas
    // and inherited-approval negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_pol_004(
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
    // Fail closed: changed-pin fresh evaluation and matching warrant binding,
    // warrant-pin-mismatch and distribution-moves-git negative controls are not
    // exposed on the live service binary.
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
        "M8Q-POL-001" => execute_pol_001(case, request, runtime),
        "M8Q-POL-002" => execute_pol_002(case, request, runtime),
        "M8Q-POL-003" => execute_pol_003(case, request, runtime),
        "M8Q-POL-004" => execute_pol_004(case, request, runtime),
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
            "suite": "policy",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn all_policy_cases_dispatch_and_fail_closed() {
        for case_id in ["M8Q-POL-001", "M8Q-POL-002", "M8Q-POL-003", "M8Q-POL-004"] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("policy case must fail closed without policy-chain primitives");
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
    fn unknown_policy_case_fails_closed() {
        let err = execute(&test_case("M8Q-POL-999"), &json!({}), &empty_runtime())
            .expect_err("unknown policy case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-POL-999"));
    }

    #[test]
    fn duplicate_endpoint_identities_are_rejected() {
        let dup = format!("sha384:{}", "bb".repeat(48));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                    {"logicalId": "BACKUP-CUSTODY-01", "identityDigest": dup}
                ]
            }
        });
        let err = validate_distinct_endpoint_identities(
            &request,
            &["SVC-HOSTED-01".to_owned(), "BACKUP-CUSTODY-01".to_owned()],
        )
        .expect_err("duplicate endpoint identities must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    }
}
