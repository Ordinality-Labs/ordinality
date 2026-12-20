use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::common::{
    error, perform_channel_probe, probe_postgres, profile_identity_digest, string, topology_refs,
    CaseExecution, ChannelObservation, RuntimeConfig,
};
use super::unsupported;

const BACKUP_CUSTODY_LOGICAL_ID: &str = "BACKUP-CUSTODY-01";
const SEV1_BUDGET: Duration = Duration::from_secs(5 * 60);
const SEV2_BUDGET: Duration = Duration::from_secs(15 * 60);

fn has_live_runtime(runtime: &RuntimeConfig) -> bool {
    runtime.postgres.is_some() && runtime.scope.is_some() && !runtime.client_bindings.is_empty()
}

fn ensure_within_budget(
    deadline: Instant,
    budget_label: &str,
    case_id: &str,
) -> Result<(), String> {
    if Instant::now() > deadline {
        return error(
            "ERR_M8_ADAPTER_CASE",
            format!("{case_id}: incident probe exceeded {budget_label} budget deadline"),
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
            "incident case must include BACKUP-CUSTODY-01 in topologyRefs",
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
            "incident case selected no TLS channel",
        );
    }
    Ok(channels)
}

fn probe_live_incident_topology(
    runtime: &RuntimeConfig,
    request: &Value,
    case: &Value,
    case_id: &str,
    budget: Option<(Duration, &str)>,
) -> Result<(), String> {
    if !has_live_runtime(runtime) {
        return Ok(());
    }
    let deadline = budget.map(|(duration, label)| (Instant::now() + duration, label));
    let refs = topology_refs(case)?;
    validate_backup_custody_separation(request, &refs)?;
    let _before_pg = probe_postgres(runtime, request, case_id, "before")?;
    if let Some((limit, label)) = deadline {
        ensure_within_budget(limit, label, case_id)?;
    }
    let _channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    if let Some((limit, label)) = deadline {
        ensure_within_budget(limit, label, case_id)?;
    }
    let _after_pg = probe_postgres(runtime, request, case_id, "after")?;
    if let Some((limit, label)) = deadline {
        ensure_within_budget(limit, label, case_id)?;
    }
    Ok(())
}

fn execute_inc_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_incident_topology(
        runtime,
        request,
        case,
        &case_id,
        Some((SEV1_BUDGET, "SEV1 (5m)")),
    )?;
    // Fail closed: SEV1 containment freeze, simulated-recipient acknowledgement
    // within 5 minutes and unsafe-write refusal during SEV1 are not exposed as
    // live production primitives.
    unsupported(&case_id, &suite)
}

fn execute_inc_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_incident_topology(
        runtime,
        request,
        case,
        &case_id,
        Some((SEV2_BUDGET, "SEV2 (15m)")),
    )?;
    // Fail closed: SEV2 containment preserving safe exit within 15 minutes and
    // simulated-recipient-only enforcement are not exposed as live primitives.
    unsupported(&case_id, &suite)
}

fn execute_inc_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_incident_topology(runtime, request, case, &case_id, None)?;
    // Fail closed: mandatory audit durability loss fault injection and optional
    // telemetry loss / empty-window unknown-health controls are not exposed as
    // live production primitives.
    unsupported(&case_id, &suite)
}

fn execute_inc_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_incident_topology(runtime, request, case, &case_id, None)?;
    // Fail closed: disclosure/fork containment bounded-label checks, synthetic
    // secret-canary sink scanning and two-healthy-windows + owner-review clear
    // gating are not exposed as live production primitives.
    unsupported(&case_id, &suite)
}

fn execute_inc_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    probe_live_incident_topology(runtime, request, case, &case_id, None)?;
    // Fail closed: promotion halt on missing evidence/alert/missed target,
    // dual-approval resume gate and stale-routing refusal controls are not
    // exposed as live production primitives.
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
        "M8Q-INC-001" => execute_inc_001(case, request, runtime),
        "M8Q-INC-002" => execute_inc_002(case, request, runtime),
        "M8Q-INC-003" => execute_inc_003(case, request, runtime),
        "M8Q-INC-004" => execute_inc_004(case, request, runtime),
        "M8Q-INC-005" => execute_inc_005(case, request, runtime),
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
            "suite": "incident",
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
    fn inc_001_through_005_dispatch_and_fail_closed() {
        for case_id in [
            "M8Q-INC-001",
            "M8Q-INC-002",
            "M8Q-INC-003",
            "M8Q-INC-004",
            "M8Q-INC-005",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("incident case must fail closed without live containment primitives");
            assert!(
                err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "expected ERR_M8_ADAPTER_UNSUPPORTED for {case_id}, got: {err}"
            );
            assert!(err.contains(case_id));
        }
    }

    #[test]
    fn unknown_incident_case_fails_closed() {
        let err = execute(&test_case("M8Q-INC-999"), &json!({}), &empty_runtime())
            .expect_err("unknown incident case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-INC-999"));
    }

    #[test]
    fn sev1_and_sev2_budgets_are_enforced_as_deadlines() {
        assert_eq!(SEV1_BUDGET, Duration::from_secs(300));
        assert_eq!(SEV2_BUDGET, Duration::from_secs(900));
        ensure_within_budget(Instant::now() + SEV1_BUDGET, "SEV1 (5m)", "M8Q-INC-001")
            .expect("future SEV1 deadline must pass");
        ensure_within_budget(Instant::now() + SEV2_BUDGET, "SEV2 (15m)", "M8Q-INC-002")
            .expect("future SEV2 deadline must pass");
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant minus 1s");
        let err = ensure_within_budget(expired, "SEV1 (5m)", "M8Q-INC-001")
            .expect_err("expired SEV1 deadline must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("SEV1 (5m)"));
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

        let shared_with_telemetry =
            request_with_pins(&digest('a'), &digest('b'), &digest('c'), &digest('c'));
        let err = validate_backup_custody_separation(&shared_with_telemetry, &refs)
            .expect_err("shared BACKUP-CUSTODY-01 identity must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));

        let missing_custody_refs = vec!["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()];
        let err = validate_backup_custody_separation(&distinct, &missing_custody_refs)
            .expect_err("missing BACKUP-CUSTODY-01 must fail");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
        assert!(err.contains("BACKUP-CUSTODY-01"));
    }
}
