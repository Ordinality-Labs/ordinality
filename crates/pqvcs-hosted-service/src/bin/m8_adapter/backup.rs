use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";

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
        return error("ERR_M8_ADAPTER_CASE", "backup case selected no TLS channel");
    }
    Ok(channels)
}

fn probe_live_backup_topology(
    runtime: &RuntimeConfig,
    request: &Value,
    case: &Value,
    case_id: &str,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(())
}

fn execute_back_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_backup_topology(runtime, request, case, &case_id)?;
    // Fail closed: sealed end-to-end daily snapshot manifests binding schema,
    // scope, key versions, counts, digests, journal head and sequence—plus
    // snapshot-field-missing and wrong-key-version negative controls—are not
    // exposed as live service/custody primitives.
    unsupported(&case_id, &suite)
}

fn execute_back_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_backup_topology(runtime, request, case, &case_id)?;
    // Fail closed: continuous ordered journal coverage proof before
    // acknowledgement and journal-gap / coverage-after-the-fact fault controls
    // are not exposed on the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_back_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_backup_topology(runtime, request, case, &case_id)?;
    // Fail closed: distinct role-key separation matrix, cross-scope key recovery
    // denial and independent administration/failure-domain proofs cannot be
    // asserted from process IDs alone without live custody-domain primitives.
    unsupported(&case_id, &suite)
}

fn execute_back_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_backup_topology(runtime, request, case, &case_id)?;
    // Fail closed: corrupt-backup, stale-floor and missing-key quarantine
    // fault-injection primitives are not exposed on the live service binary.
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
    fn back_001_through_004_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-BACK-001",
            "M8Q-BACK-002",
            "M8Q-BACK-003",
            "M8Q-BACK-004",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime()).expect_err(
                "backup case must fail closed without live custody-snapshot primitives",
            );
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "expected ERR_M8_ADAPTER_UNSUPPORTED for {case_id}, got: {err}"
            );
            assert!(err.contains(case_id));
        }
    }

    #[test]
    fn unknown_backup_case_fails_closed() {
        let err = execute(&test_case("M8Q-BACK-999"), &json!({}), &empty_runtime())
            .expect_err("unknown backup case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-BACK-999"));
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
