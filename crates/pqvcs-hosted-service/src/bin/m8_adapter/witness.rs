use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const REQUIRED_TOPOLOGY_REFS: &[&str] = &[
    "SVC-HOSTED-01",
    "STORE-PG-01",
    "WITNESS-OP-01",
    "WITNESS-OP-02",
    "WITNESS-OP-03",
    "WITNESS-OP-04",
];

fn has_live_runtime(runtime: &RuntimeConfig) -> bool {
    runtime.postgres.is_some() && runtime.scope.is_some() && !runtime.client_bindings.is_empty()
}

fn validate_required_topology_refs(refs: &[String]) -> Result<(), String> {
    for required in REQUIRED_TOPOLOGY_REFS {
        if !refs.iter().any(|logical| logical == required) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("witness case is missing required topology ref {required}"),
            );
        }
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
        return error(
            "ERR_M8_ADAPTER_CASE",
            "witness case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn run_live_witness_probes(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    case_id: &str,
    repeat_hosted_read: bool,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    if repeat_hosted_read && refs.iter().any(|logical| logical == "SVC-HOSTED-01") {
        let binding = runtime
            .client_bindings
            .iter()
            .find(|b| b.logical_id == "SVC-HOSTED-01" && !b.negative_control)
            .ok_or_else(|| {
                "ERR_M8_ADAPTER_PREREQUISITE: no pinned client TLS binding for SVC-HOSTED-01"
                    .to_owned()
            })?;
        let _retry = perform_channel_probe(runtime, request, case_id, binding)?;
    }
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(())
}

fn execute_wit_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_witness_probes(case, request, runtime, &case_id, false)?;
    // Fail closed: epoch-zero strict quorum assembly across all four operators,
    // per-head component verification, replica-counted-as-operator and
    // missing-native-head negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_wit_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_witness_probes(case, request, runtime, &case_id, false)?;
    // Fail closed: HF-WIT-07 epoch-one note-key rotation (POL-A-002 /
    // ROSTER-A-001), retired-key-reuse and naked-successor negative controls
    // are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_wit_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_witness_probes(case, request, runtime, &case_id, false)?;
    // Fail closed: epoch-two replacement (POL-A-003), strict successive and
    // newest-versus-live operator intersection checks, mixed-epoch-pooling and
    // rollback-to-epoch-zero negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_wit_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_witness_probes(case, request, runtime, &case_id, true)?;
    // Fail closed: lost-response and restart fault injection at epoch cuts,
    // exact old receipt reread verification, duplicate-cut-after-restart and
    // untrusted-suffix negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_wit_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_witness_probes(case, request, runtime, &case_id, false)?;
    // Fail closed: forked/skipped/wrapped epoch injection, stale/unknown/
    // regressing service clock faults, divergent root and ambiguous cut
    // controls are not exposed on the live binary.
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
        "M8Q-WIT-001" => execute_wit_001(case, request, runtime),
        "M8Q-WIT-002" => execute_wit_002(case, request, runtime),
        "M8Q-WIT-003" => execute_wit_003(case, request, runtime),
        "M8Q-WIT-004" => execute_wit_004(case, request, runtime),
        "M8Q-WIT-005" => execute_wit_005(case, request, runtime),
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

    fn full_refs() -> Vec<String> {
        REQUIRED_TOPOLOGY_REFS
            .iter()
            .map(|id| (*id).to_owned())
            .collect()
    }

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "witness",
            "topologyRefs": REQUIRED_TOPOLOGY_REFS,
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn digest_with_byte(hex_pair: &str) -> String {
        format!("sha384:{}", hex_pair.repeat(48))
    }

    fn request_with_pins(pins: Vec<Value>) -> Value {
        json!({
            "profile": {
                "endpointPins": pins
            }
        })
    }

    #[test]
    fn wit_001_through_005_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-WIT-001",
            "M8Q-WIT-002",
            "M8Q-WIT-003",
            "M8Q-WIT-004",
            "M8Q-WIT-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("witness case must fail closed without quorum/fault primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected error code for {case_id}: {err}"
            );
            assert!(err.contains(case_id), "missing case id in {err}");
            assert!(
                err.contains("strict quorum"),
                "missing witness unsupported reason in {err}"
            );
        }
    }

    #[test]
    fn unknown_witness_case_fails_closed() {
        let err = execute(&test_case("M8Q-WIT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown witness case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-WIT-999"));
    }

    #[test]
    fn required_topology_refs_accepts_full_and_rejects_missing() {
        let refs = full_refs();
        validate_required_topology_refs(&refs).expect("full topology should pass");

        let mut missing_witness = refs.clone();
        missing_witness.retain(|id| id != "WITNESS-OP-04");
        let err = validate_required_topology_refs(&missing_witness)
            .expect_err("missing witness operator must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("WITNESS-OP-04"));

        let mut missing_pg = refs;
        missing_pg.retain(|id| id != "STORE-PG-01");
        let err =
            validate_required_topology_refs(&missing_pg).expect_err("missing postgres must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("STORE-PG-01"));
    }

    #[test]
    fn distinct_endpoint_identities_accepts_unique_and_rejects_duplicates() {
        let refs = full_refs();
        let unique_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("14")}),
        ];
        validate_distinct_endpoint_identities(&request_with_pins(unique_pins), &refs)
            .expect("distinct endpoint identities should pass");

        let dup_pins = vec![
            json!({"logicalId": "SVC-HOSTED-01", "identityDigest": digest_with_byte("01")}),
            json!({"logicalId": "STORE-PG-01", "identityDigest": digest_with_byte("02")}),
            json!({"logicalId": "WITNESS-OP-01", "identityDigest": digest_with_byte("11")}),
            json!({"logicalId": "WITNESS-OP-02", "identityDigest": digest_with_byte("12")}),
            json!({"logicalId": "WITNESS-OP-03", "identityDigest": digest_with_byte("13")}),
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("11")}),
        ];
        let err = validate_distinct_endpoint_identities(&request_with_pins(dup_pins), &refs)
            .expect_err("duplicate endpoint identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
