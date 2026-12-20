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
        return error("ERR_M8_ADAPTER_CASE", "review case selected no TLS channel");
    }
    Ok(channels)
}

fn execute_rev_001(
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
    // Fail closed: real review claim (0->1), handoff (1->2), review (2->3) fixtures,
    // restart-survival reread, revision-skip and restart-loss negative controls are
    // not exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_rev_002(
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
    // Fail closed: report-only refusal persistence fixture, accepted-artifact
    // inventory reread, refusal-becomes-acceptance and review-git-mutation negative
    // controls are not exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_rev_003(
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
    // Fail closed: stale revision-1 claim conflict orchestration, fresh replacement
    // lineage fixture and replacement-inherits-approval negative controls are not
    // exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_rev_004(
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
    // Fail closed: grouped-refusal first-failure ordering fixture, grouped-reorder
    // and losing-revision-erased negative controls are not exposed on the live binary.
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
        "M8Q-REV-001" => execute_rev_001(case, request, runtime),
        "M8Q-REV-002" => execute_rev_002(case, request, runtime),
        "M8Q-REV-003" => execute_rev_003(case, request, runtime),
        "M8Q-REV-004" => execute_rev_004(case, request, runtime),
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
            "suite": "review",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn all_review_cases_dispatch_and_fail_closed() {
        for case_id in ["M8Q-REV-001", "M8Q-REV-002", "M8Q-REV-003", "M8Q-REV-004"] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("review case must fail closed without review fixture primitives");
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
    fn unknown_review_case_fails_closed() {
        let err = execute(&test_case("M8Q-REV-999"), &json!({}), &empty_runtime())
            .expect_err("unknown review case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-REV-999"));
    }

    #[test]
    fn duplicate_endpoint_identities_are_rejected() {
        let dup = format!("sha384:{}", "cc".repeat(48));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                    {"logicalId": "TELEMETRY-01", "identityDigest": dup}
                ]
            }
        });
        let err = validate_distinct_endpoint_identities(
            &request,
            &["SVC-HOSTED-01".to_owned(), "TELEMETRY-01".to_owned()],
        )
        .expect_err("duplicate endpoint identities must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    }
}
