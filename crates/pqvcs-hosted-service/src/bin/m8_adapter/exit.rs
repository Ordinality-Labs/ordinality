use std::collections::BTreeSet;

use serde_json::Value;

use super::common::{
    digest_text, error, perform_channel_probe, probe_postgres, profile_identity_digest, string,
    topology_refs, CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const SVC_CANCEL_MS: u64 = 1_800_086_400_000;
const EXPORT_CUTOFF_MS: u64 = 1_800_691_200_000;
const RETENTION_EXPIRY_MS: u64 = 1_801_209_630_000;
const DELETION_LAG_MS: u64 = 3_600_000;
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
        return error("ERR_M8_ADAPTER_CASE", "exit case selected no TLS channel");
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

fn validate_eval_time_pin(expected_ms: u64, supplied_ms: Option<u64>) -> Result<(), String> {
    match supplied_ms {
        Some(actual) if actual == expected_ms => Ok(()),
        _ => error(
            "ERR_M8_ADAPTER_CASE",
            "export replay evaluation time did not match explicit original pin",
        ),
    }
}

fn validate_self_contained_clock_bounds() -> Result<String, String> {
    if SVC_CANCEL_MS >= EXPORT_CUTOFF_MS {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancellation clock does not precede export cutoff",
        );
    }
    validate_eval_time_pin(EXPORT_CUTOFF_MS, Some(EXPORT_CUTOFF_MS))?;
    if validate_eval_time_pin(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS.checked_add(1)).is_ok()
        || validate_eval_time_pin(EXPORT_CUTOFF_MS, None).is_ok()
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "changed or missing evaluation time was unexpectedly accepted",
        );
    }
    let fact = format!("m8-exit-self-contained-clock/v1\0eval={EXPORT_CUTOFF_MS}");
    Ok(digest_text(fact.as_bytes()))
}

fn validate_object_root_isolation() -> Result<String, String> {
    let self_contained_digest = digest_text(b"m8-exit-layout/v1\0self-contained");
    let object_root_digest = digest_text(b"m8-exit-layout/v1\0object-root");
    if self_contained_digest == object_root_digest {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "self-contained and object-root layout digests unexpectedly collided",
        );
    }
    let fact = format!(
        "m8-exit-object-root-isolation/v1\0self={self_contained_digest}\0obj={object_root_digest}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn is_safe_inventory_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
    {
        return false;
    }
    path.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn validate_inventory_names(names: &[&str]) -> Result<String, String> {
    let mut seen_folded = BTreeSet::new();
    let mut sorted = names.to_vec();
    sorted.sort_unstable();
    for name in &sorted {
        if !is_safe_inventory_path(name) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("unsafe inventory path rejected: {name}"),
            );
        }
        if !seen_folded.insert(name.to_ascii_lowercase()) {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("duplicate or case-colliding inventory path rejected: {name}"),
            );
        }
    }
    let fact = format!("m8-exit-inventory/v1\0{}", sorted.join("\0"));
    Ok(digest_text(fact.as_bytes()))
}

fn validate_post_purge_clock_order() -> Result<String, String> {
    if EXPORT_CUTOFF_MS >= RETENTION_EXPIRY_MS
        || RETENTION_EXPIRY_MS >= DELETE_JOB_MS
        || DELETE_JOB_MS != RETENTION_EXPIRY_MS + DELETION_LAG_MS
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "post-purge clock ordering does not preserve 1-hour deletion lag after expiry",
        );
    }
    let fact = format!(
        "m8-exit-post-purge-clock/v1\0cutoff={EXPORT_CUTOFF_MS}\0expiry={RETENTION_EXPIRY_MS}\0delete={DELETE_JOB_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn execute_exit_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _clock = validate_self_contained_clock_bounds()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: the live hosted service cannot produce a self-contained
    // stopped-host export fixture for clean disconnected replay.
    unsupported(&case_id, &suite)
}

fn execute_exit_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _isolation = validate_object_root_isolation()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: the live hosted service cannot produce an object-root export
    // fixture with sorted relative names and SHA-384 inventory for offline replay.
    unsupported(&case_id, &suite)
}

fn execute_exit_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _inventory = validate_inventory_names(&["manifest.json", "objects/aa", "objects/bb"])?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: tampered/missing/extra/unsafe/rebuilt inventory replay
    // requires a live-produced export bundle and stopped-host verifier fixture.
    unsupported(&case_id, &suite)
}

fn execute_exit_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    let _clock = validate_post_purge_clock_order()?;
    run_live_probes(case, request, runtime, &case_id)?;
    // Fail closed: post-purge disconnected replay requires both a completed
    // service purge primitive and a previously downloaded live export fixture.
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
        "M8Q-EXIT-001" => execute_exit_001(case, request, runtime),
        "M8Q-EXIT-002" => execute_exit_002(case, request, runtime),
        "M8Q-EXIT-003" => execute_exit_003(case, request, runtime),
        "M8Q-EXIT-004" => execute_exit_004(case, request, runtime),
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
            "suite": "exit",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    #[test]
    fn all_exit_cases_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-EXIT-001",
            "M8Q-EXIT-002",
            "M8Q-EXIT-003",
            "M8Q-EXIT-004",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("exit case must fail closed without live export/purge primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "expected unsupported error for {case_id}, got: {err}"
            );
            assert!(err.contains(case_id));
        }
    }

    #[test]
    fn unknown_exit_case_fails_closed() {
        let err = execute(&test_case("M8Q-EXIT-999"), &json!({}), &empty_runtime())
            .expect_err("unknown exit case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-EXIT-999"));
    }

    #[test]
    fn eval_time_pin_and_post_purge_clocks_hold() {
        assert!(validate_self_contained_clock_bounds().is_ok());
        assert!(validate_object_root_isolation().is_ok());
        assert!(validate_post_purge_clock_order().is_ok());
        assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS.checked_add(1)).is_err());
        assert!(validate_eval_time_pin(EXPORT_CUTOFF_MS, None).is_err());
    }

    #[test]
    fn inventory_path_validation_rejects_unsafe_and_colliding_names() {
        assert!(validate_inventory_names(&["manifest.json", "objects/aa"]).is_ok());
        for bad in [
            "",
            "/abs/path",
            "../escape",
            "objects/../escape",
            "objects/./self",
            "objects\\slash",
            "c:/drive",
            "bad\0name",
        ] {
            assert!(
                !is_safe_inventory_path(bad),
                "expected unsafe path rejection for {bad:?}"
            );
        }
        assert!(validate_inventory_names(&["objects/Item", "objects/item"]).is_err());
    }
}
