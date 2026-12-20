use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    digest_text, error, perform_channel_probe, probe_postgres, profile_identity_digest, string,
    topology_refs, CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const SVC_T0_MS: u64 = 1_800_000_000_000;
const SVC_T5_MS: u64 = 1_800_000_030_000;
const SVC_T6_MS: u64 = 1_800_000_035_000;
const SVC_CANCEL_MS: u64 = 1_800_086_400_000;
const EXPORT_AVAILABILITY_MS: u64 = 604_800_000;
const RETENTION_DAYS_MS: u64 = 1_209_600_000;
const DELETION_LAG_MS: u64 = 3_600_000;
const EXPORT_CUTOFF_MS: u64 = 1_800_691_200_000;
const RETENTION_EXPIRY_MS: u64 = 1_801_209_630_000;
const DELETE_JOB_MS: u64 = 1_801_213_230_000;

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
            "lifecycle case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn run_live_probes(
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

fn evaluate_cutoff_outcome(
    now_ms: Option<u64>,
    previous_ms: u64,
    retention_expiry_ms: u64,
    cancel_cutoff_ms: u64,
) -> &'static str {
    let Some(now) = now_ms else {
        return "host-indeterminate";
    };
    if now < previous_ms {
        return "host-indeterminate";
    }
    let effective = retention_expiry_ms.min(cancel_cutoff_ms);
    if now <= effective {
        "host-accepted"
    } else if retention_expiry_ms <= cancel_cutoff_ms {
        "host-retention-expired"
    } else {
        "host-deny-scope"
    }
}

fn validate_logical_cutoff_matrix() -> Result<String, String> {
    if SVC_T5_MS != SVC_T0_MS + 30_000
        || SVC_CANCEL_MS != SVC_T0_MS + 86_400_000
        || EXPORT_CUTOFF_MS != SVC_CANCEL_MS + EXPORT_AVAILABILITY_MS
        || RETENTION_EXPIRY_MS != SVC_T5_MS + RETENTION_DAYS_MS
        || DELETE_JOB_MS != RETENTION_EXPIRY_MS + DELETION_LAG_MS
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "pinned M7 logical clock table does not match contract offsets",
        );
    }

    let cancel_eq = evaluate_cutoff_outcome(
        Some(EXPORT_CUTOFF_MS),
        SVC_CANCEL_MS,
        RETENTION_EXPIRY_MS,
        EXPORT_CUTOFF_MS,
    );
    let cancel_plus_one = evaluate_cutoff_outcome(
        EXPORT_CUTOFF_MS.checked_add(1),
        EXPORT_CUTOFF_MS,
        RETENTION_EXPIRY_MS,
        EXPORT_CUTOFF_MS,
    );
    if cancel_eq != "host-accepted" || cancel_plus_one != "host-deny-scope" {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancellation-before-retention cutoff ordering violated equality/+1ms contract",
        );
    }

    let swapped_cancel = RETENTION_EXPIRY_MS
        .checked_add(1_000)
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: synthetic swapped cutoff overflow".to_owned())?;
    let retention_eq = evaluate_cutoff_outcome(
        Some(RETENTION_EXPIRY_MS),
        SVC_T5_MS,
        RETENTION_EXPIRY_MS,
        swapped_cancel,
    );
    let retention_plus_one = evaluate_cutoff_outcome(
        RETENTION_EXPIRY_MS.checked_add(1),
        RETENTION_EXPIRY_MS,
        RETENTION_EXPIRY_MS,
        swapped_cancel,
    );
    if retention_eq != "host-accepted" || retention_plus_one != "host-retention-expired" {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "retention-before-cancellation cutoff ordering violated equality/+1ms contract",
        );
    }

    let missing_time =
        evaluate_cutoff_outcome(None, SVC_T5_MS, RETENTION_EXPIRY_MS, EXPORT_CUTOFF_MS);
    let regressing_time = evaluate_cutoff_outcome(
        Some(SVC_T5_MS.saturating_sub(1)),
        SVC_T5_MS,
        RETENTION_EXPIRY_MS,
        EXPORT_CUTOFF_MS,
    );
    let overflowing_time = evaluate_cutoff_outcome(
        u64::MAX.checked_add(1),
        SVC_T5_MS,
        RETENTION_EXPIRY_MS,
        EXPORT_CUTOFF_MS,
    );
    if missing_time != "host-indeterminate"
        || regressing_time != "host-indeterminate"
        || overflowing_time != "host-indeterminate"
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "missing, regressing or overflowing time did not fail indeterminate",
        );
    }

    let fact = format!(
        "m8-lifecycle-cutoff-matrix/v1\0cancel={EXPORT_CUTOFF_MS}\0retention={RETENTION_EXPIRY_MS}\0delete={DELETE_JOB_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn validate_revocation_clock_order() -> Result<String, String> {
    if SVC_T6_MS != SVC_T0_MS + 35_000
        || SVC_T6_MS >= SVC_CANCEL_MS
        || SVC_T6_MS >= EXPORT_CUTOFF_MS
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "revocation boundary SVC-T6 does not precede cancellation and export cutoff",
        );
    }
    let fact = format!("m8-lifecycle-revocation-clock/v1\0t6={SVC_T6_MS}\0cancel={SVC_CANCEL_MS}");
    Ok(digest_text(fact.as_bytes()))
}

fn is_purge_eligible(now_ms: u64, retention_expiry_ms: u64, deletion_lag_ms: u64) -> bool {
    retention_expiry_ms
        .checked_add(deletion_lag_ms)
        .is_some_and(|eligible| now_ms >= eligible)
}

fn validate_suppression_horizon(suppression_ms: u64, min_horizon_ms: u64) -> Result<(), String> {
    if suppression_ms < min_horizon_ms {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "suppression evidence horizon is shorter than replayable request/copy lifetime",
        );
    }
    Ok(())
}

fn validate_purge_lag_clock() -> Result<String, String> {
    if DELETE_JOB_MS != RETENTION_EXPIRY_MS + DELETION_LAG_MS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "pinned deletion job does not equal retention expiry plus 1-hour deletion lag",
        );
    }
    if is_purge_eligible(DELETE_JOB_MS - 1, RETENTION_EXPIRY_MS, DELETION_LAG_MS)
        || !is_purge_eligible(DELETE_JOB_MS, RETENTION_EXPIRY_MS, DELETION_LAG_MS)
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "purge eligibility violated exact 1-hour deletion lag boundary",
        );
    }
    if validate_suppression_horizon(DELETION_LAG_MS - 1, DELETION_LAG_MS).is_ok() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "short suppression horizon was unexpectedly accepted",
        );
    }
    let fact = format!(
        "m8-lifecycle-purge-lag/v1\0expiry={RETENTION_EXPIRY_MS}\0lag={DELETION_LAG_MS}\0delete={DELETE_JOB_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn validate_cancellation_exit_window() -> Result<String, String> {
    if SVC_CANCEL_MS >= EXPORT_CUTOFF_MS
        || EXPORT_CUTOFF_MS - SVC_CANCEL_MS != EXPORT_AVAILABILITY_MS
        || EXPORT_CUTOFF_MS >= RETENTION_EXPIRY_MS
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancellation exit window does not match independent CXL-A / RET-A clock lanes",
        );
    }
    let fact = format!(
        "m8-lifecycle-cancel-window/v1\0cancel={SVC_CANCEL_MS}\0cutoff={EXPORT_CUTOFF_MS}\0retention={RETENTION_EXPIRY_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn execute_life_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _matrix = validate_logical_cutoff_matrix()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: the live hosted service does not expose retention/cancellation
    // export cutoff handlers or missing/regressing/overflowing clock fault controls.
    unsupported(&case_id, &suite)
}

fn execute_life_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _revocation = validate_revocation_clock_order()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: resumed download chunks, queued export job rechecks and
    // late-worker revocation fault controls are not exposed on the live binary.
    unsupported(&case_id, &suite)
}

fn execute_life_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _purge = validate_purge_lag_clock()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: interrupted purge orchestration, per-copy inventory,
    // backup retirement receipts and short-suppression rejection are absent.
    unsupported(&case_id, &suite)
}

fn execute_life_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _window = validate_cancellation_exit_window()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: idempotent cancellation ledger, post-cancel work denial and
    // independent exit-grant scoping handlers are absent on the live binary.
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
        "M8Q-LIFE-001" => execute_life_001(case, request, runtime),
        "M8Q-LIFE-002" => execute_life_002(case, request, runtime),
        "M8Q-LIFE-003" => execute_life_003(case, request, runtime),
        "M8Q-LIFE-004" => execute_life_004(case, request, runtime),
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
            "suite": "lifecycle",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn all_lifecycle_cases_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-LIFE-001",
            "M8Q-LIFE-002",
            "M8Q-LIFE-003",
            "M8Q-LIFE-004",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("lifecycle case must fail closed without live lifecycle primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "expected unsupported error for {case_id}, got: {err}"
            );
            assert!(err.contains(case_id));
        }
    }

    #[test]
    fn unknown_lifecycle_case_fails_closed() {
        let err = execute(&test_case("M8Q-LIFE-999"), &json!({}), &empty_runtime())
            .expect_err("unknown lifecycle case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-LIFE-999"));
    }

    #[test]
    fn cutoff_matrix_enforces_equality_and_plus_one_ms_for_both_orderings() {
        let digest = validate_logical_cutoff_matrix().expect("cutoff matrix holds");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn revocation_purge_and_cancel_clock_checks_hold() {
        assert!(validate_revocation_clock_order().is_ok());
        assert!(validate_purge_lag_clock().is_ok());
        assert!(validate_cancellation_exit_window().is_ok());
        assert!(!is_purge_eligible(
            DELETE_JOB_MS - 1,
            RETENTION_EXPIRY_MS,
            DELETION_LAG_MS
        ));
        assert!(is_purge_eligible(
            DELETE_JOB_MS,
            RETENTION_EXPIRY_MS,
            DELETION_LAG_MS
        ));
        assert!(validate_suppression_horizon(DELETION_LAG_MS, DELETION_LAG_MS).is_ok());
        assert!(validate_suppression_horizon(DELETION_LAG_MS - 1, DELETION_LAG_MS).is_err());
    }
}
