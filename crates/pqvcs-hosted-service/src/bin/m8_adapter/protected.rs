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
                format!("protected case is missing required topology ref {required}"),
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
            "protected case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn run_live_protected_probes(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    case_id: &str,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let refs = topology_refs(case)?;
    validate_required_topology_refs(&refs)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(())
}

fn execute_prot_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_protected_probes(case, request, runtime, &case_id)?;
    // Fail closed: first protected v2 publication, live Git ref/tree/mapping/
    // ordinal-head reread, PCC composition, adjacent-receipt and
    // race-before-reread negative controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_prot_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_protected_probes(case, request, runtime, &case_id)?;
    // Fail closed: subsequent protected publication through historical cut,
    // mixed and self-contained closure encoding replay, conflicting-closure-copy
    // and cross-encoding-digest-swap negative controls are not exposed on the
    // live binary.
    unsupported(&case_id, &suite)
}

fn execute_prot_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_protected_probes(case, request, runtime, &case_id)?;
    // Fail closed: substituted-witness (ERR_PCC_WITNESS_MISMATCH / exit 1),
    // missing-dependency (exit 2) and malformed-first-order (exit 1) verifier
    // matrix controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_prot_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_protected_probes(case, request, runtime, &case_id)?;
    // Fail closed: stale-previous Git state refusal and live same-run
    // out-of-scope ACW (ERR_ACW_SCOPE) mutation-free refusal controls are not
    // exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_prot_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_protected_probes(case, request, runtime, &case_id)?;
    // Fail closed: live signed Git publication / portable verifier verdict
    // agreement, missing-evidence (exit 2) and contradictory-evidence (exit 1)
    // negative controls are not exposed on the live binary.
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
        "M8Q-PROT-001" => execute_prot_001(case, request, runtime),
        "M8Q-PROT-002" => execute_prot_002(case, request, runtime),
        "M8Q-PROT-003" => execute_prot_003(case, request, runtime),
        "M8Q-PROT-004" => execute_prot_004(case, request, runtime),
        "M8Q-PROT-005" => execute_prot_005(case, request, runtime),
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
            "suite": "protected",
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
    fn prot_001_through_005_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-PROT-001",
            "M8Q-PROT-002",
            "M8Q-PROT-003",
            "M8Q-PROT-004",
            "M8Q-PROT-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("protected case must fail closed without compose/fault primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected error code for {case_id}: {err}"
            );
            assert!(err.contains(case_id), "missing case id in {err}");
            assert!(
                err.contains("protected publication"),
                "missing protected unsupported reason in {err}"
            );
        }
    }

    #[test]
    fn unknown_protected_case_fails_closed() {
        let err = execute(&test_case("M8Q-PROT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown protected case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-PROT-999"));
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

        let mut missing_hosted = refs;
        missing_hosted.retain(|id| id != "SVC-HOSTED-01");
        let err = validate_required_topology_refs(&missing_hosted)
            .expect_err("missing hosted service must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("SVC-HOSTED-01"));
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
            json!({"logicalId": "WITNESS-OP-04", "identityDigest": digest_with_byte("01")}),
        ];
        let err = validate_distinct_endpoint_identities(&request_with_pins(dup_pins), &refs)
            .expect_err("duplicate endpoint identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
