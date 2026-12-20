use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";
const RTO_CEILING: Duration = Duration::from_secs(60 * 60);

fn has_live_runtime(runtime: &RuntimeConfig) -> bool {
    runtime.postgres.is_some() && runtime.scope.is_some() && !runtime.client_bindings.is_empty()
}

fn ensure_within_rto_deadline(deadline: Instant, case_id: &str) -> Result<(), String> {
    if Instant::now() > deadline {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{case_id}: restore probe exceeded 60-minute RTO ceiling"),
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
            "restore case must include BACKUP-CUSTODY-01 in topologyRefs",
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
        return error(
            "ERR_M8_ADAPTER_CASE",
            "restore case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn probe_live_restore_topology(
    runtime: &RuntimeConfig,
    request: &Value,
    case: &Value,
    case_id: &str,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let deadline = Instant::now() + RTO_CEILING;
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    ensure_within_rto_deadline(deadline, case_id)?;
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    ensure_within_rto_deadline(deadline, case_id)?;
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    ensure_within_rto_deadline(deadline, case_id)?;
    Ok(())
}

fn execute_rest_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_restore_topology(runtime, request, case, &case_id)?;
    // Fail closed: timed fresh isolated-generation restore, zero-RPO sequence
    // gap check and 60-minute RTO overrun negative control are not exposed as
    // live production service primitives.
    unsupported(&case_id, &suite)
}

fn execute_rest_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_restore_topology(runtime, request, case, &case_id)?;
    // Fail closed: pending-intent reconciliation ledger and duplicate-reconcile
    // / dropped-intent fault controls are not exposed as live primitives.
    unsupported(&case_id, &suite)
}

fn execute_rest_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_restore_topology(runtime, request, case, &case_id)?;
    // Fail closed: stale-writer fencing across crash/restore and write-floor
    // rollback refusal primitives are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_rest_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_restore_topology(runtime, request, case, &case_id)?;
    // Fail closed: pre-lookup revocation/term/tombstone replay, offline export
    // reverification and fresh live witness-check gating before writes resume
    // are not exposed as live production primitives.
    unsupported(&case_id, &suite)
}

fn execute_rest_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_restore_topology(runtime, request, case, &case_id)?;
    // Fail closed: quarantine traffic-disable state and dual independent
    // security+recovery approval switch controls are not exposed on the live
    // service binary.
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
        "M8Q-REST-001" => execute_rest_001(case, request, runtime),
        "M8Q-REST-002" => execute_rest_002(case, request, runtime),
        "M8Q-REST-003" => execute_rest_003(case, request, runtime),
        "M8Q-REST-004" => execute_rest_004(case, request, runtime),
        "M8Q-REST-005" => execute_rest_005(case, request, runtime),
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
            "suite": "restore",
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
    fn rest_001_through_005_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-REST-001",
            "M8Q-REST-002",
            "M8Q-REST-003",
            "M8Q-REST-004",
            "M8Q-REST-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("restore case must fail closed without live restore primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "expected ERR_M8_ADAPTER_UNSUPPORTED for {case_id}, got: {err}"
            );
            assert!(err.contains(case_id));
        }
    }

    #[test]
    fn unknown_restore_case_fails_closed() {
        let err = execute(&test_case("M8Q-REST-999"), &json!({}), &empty_runtime())
            .expect_err("unknown restore case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-REST-999"));
    }

    #[test]
    fn rto_ceiling_is_sixty_minutes_and_enforced_as_deadline() {
        assert_eq!(RTO_CEILING, Duration::from_secs(3600));
        ensure_within_rto_deadline(Instant::now() + RTO_CEILING, "M8Q-REST-001")
            .expect("future RTO deadline must pass");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant minus 1s");
        let err = ensure_within_rto_deadline(expired, "M8Q-REST-001")
            .expect_err("expired RTO deadline must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("60-minute RTO ceiling"));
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

        let shared_with_pg =
            request_with_pins(&digest('a'), &digest('b'), &digest('b'), &digest('d'));
        let err = validate_backup_custody_separation(&shared_with_pg, &refs)
            .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

        let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_backup_custody_separation(&distinct, &missing_custody_refs)
            .expect_err("missing BACKUP-CUSTODY-01 must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("BACKUP-CUSTODY-01"));
    }
}
