use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

/// Pinned 30-minute rollout/shadow/workload window duration (matches `scripts/m7-qualify.py`).
pub(crate) const ROLLOUT_WINDOW_DURATION_MS: u64 = 1_800_000;

/// Pinned minimum eligible operation denominator (matches `scripts/m7-qualify.py`).
pub(crate) const MIN_ELIGIBLE_OPERATIONS: u64 = 1_000;

/// Pinned measurement sample interval in milliseconds (matches `scripts/m7-qualify.py`).
pub(crate) const SAMPLE_INTERVAL_MS: u64 = 15_000;

/// Pinned planned negative / fault-window count separated from the denominator.
pub(crate) const PLANNED_NEGATIVE_COUNT: u64 = 36;

/// Pinned nine workload operation families (matches `scripts/m7-qualify.py`).
pub(crate) const WORKLOAD_OPERATION_FAMILIES: [&str; 9] = [
    "enroll",
    "policy",
    "witness",
    "archive",
    "review",
    "export",
    "download",
    "lifecycle",
    "audit",
];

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
        return error(
            "ERR_M8_ADAPTER_CASE",
            "rollout case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn validate_rollout_window_pins(
    duration_ms: u64,
    min_eligible_operations: u64,
) -> Result<String, String> {
    if duration_ms != ROLLOUT_WINDOW_DURATION_MS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "rollout window duration must be exactly {ROLLOUT_WINDOW_DURATION_MS} ms (30 minutes), got {duration_ms} ms"
            ),
        );
    }
    if min_eligible_operations != MIN_ELIGIBLE_OPERATIONS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!(
                "rollout eligible operation denominator must be exactly {MIN_ELIGIBLE_OPERATIONS}, got {min_eligible_operations}"
            ),
        );
    }
    let fact = format!(
        "m8-rollout-pins/v1\0durationMs={duration_ms}\0minEligibleOperations={min_eligible_operations}\0sampleIntervalMs={SAMPLE_INTERVAL_MS}\0plannedNegatives={PLANNED_NEGATIVE_COUNT}\0families={}",
        WORKLOAD_OPERATION_FAMILIES.len()
    );
    Ok(super::common::digest_text(fact.as_bytes()))
}

fn run_live_rollout_baseline(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
    case_id: &str,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(())
}

fn execute_roll_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    run_live_rollout_baseline(case, request, runtime, &case_id)?;
    // Fail closed: active reader/writer/worker/recovery/operator inventory,
    // readers-first upgrade ordering, bounded 30-minute shadow window,
    // laggard-at-deadline halt, and shadow-write refusal are not exposed on
    // the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_roll_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    run_live_rollout_baseline(case, request, runtime, &case_id)?;
    // Fail closed: real 30-minute workload orchestration (>= 1,000 eligible
    // operations across all 9 families), 36 planned-negative exclusions
    // ledger, and p50/p95/p99 phase+total timing collection are not exposed on
    // the live service binary.
    unsupported(&case_id, &suite)
}

fn execute_roll_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_rollout_baseline(case, request, runtime, &case_id)?;
    // Fail closed: pre-activation CAS abort trigger, compatible binary
    // rollback without history/data rollback, automatic-promotion refusal, and
    // manual recovery evidence controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_roll_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    run_live_rollout_baseline(case, request, runtime, &case_id)?;
    // Fail closed: post-activation commit CAS, lost-reply reconciliation,
    // durable legacy v1 writer fencing across crash/retry/restore, and
    // post-cut downgrade refusal are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_roll_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _pins = validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)?;
    run_live_rollout_baseline(case, request, runtime, &case_id)?;
    // Fail closed: forward-recovery orchestration, disconnected exit replay
    // diff detection on recovered state, and full-window canary vs control
    // alert comparison with no automatic promotion are not exposed on the live
    // binary.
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
        "M8Q-ROLL-001" => execute_roll_001(case, request, runtime),
        "M8Q-ROLL-002" => execute_roll_002(case, request, runtime),
        "M8Q-ROLL-003" => execute_roll_003(case, request, runtime),
        "M8Q-ROLL-004" => execute_roll_004(case, request, runtime),
        "M8Q-ROLL-005" => execute_roll_005(case, request, runtime),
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
            "suite": "rollout",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn rollout_pin_constants_match_frozen_profile() {
        assert_eq!(ROLLOUT_WINDOW_DURATION_MS, 1_800_000);
        assert_eq!(MIN_ELIGIBLE_OPERATIONS, 1_000);
        assert_eq!(SAMPLE_INTERVAL_MS, 15_000);
        assert_eq!(PLANNED_NEGATIVE_COUNT, 36);
        assert_eq!(WORKLOAD_OPERATION_FAMILIES.len(), 9);

        let digest =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS)
                .expect("exact pinned constants must pass");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn rollout_window_pins_reject_shortened_window_and_denominator() {
        let short_window =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS - 1, MIN_ELIGIBLE_OPERATIONS)
                .expect_err("shortened window must fail closed");
        assert!(short_window.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(short_window.contains("1800000"));

        let short_ops =
            validate_rollout_window_pins(ROLLOUT_WINDOW_DURATION_MS, MIN_ELIGIBLE_OPERATIONS - 1)
                .expect_err("shortened op denominator must fail closed");
        assert!(short_ops.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(short_ops.contains("1000"));
    }

    #[test]
    fn roll_001_through_005_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-ROLL-001",
            "M8Q-ROLL-002",
            "M8Q-ROLL-003",
            "M8Q-ROLL-004",
            "M8Q-ROLL-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("rollout case must fail closed without orchestration primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected error prefix for {case_id}: {err}"
            );
            assert!(err.contains(case_id), "error must name {case_id}: {err}");
            assert!(
                err.contains("rollout")
                    || err.contains("shadow")
                    || err.contains("workload")
                    || err.contains("cutover"),
                "error must explain missing rollout primitive for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_rollout_case_fails_closed() {
        let err = execute(&test_case("M8Q-ROLL-999"), &json!({}), &empty_runtime())
            .expect_err("unknown rollout case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-ROLL-999"));
    }

    #[test]
    fn distinct_endpoint_identities_rejects_duplicates() {
        let digest = format!("sha384:{}", "a".repeat(96));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": digest},
                    {"logicalId": "STORE-PG-01", "identityDigest": digest}
                ]
            }
        });
        let refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_distinct_endpoint_identities(&request, &refs)
            .expect_err("duplicate endpoint identities must be rejected");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("not distinct"));
    }
}
