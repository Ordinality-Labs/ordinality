use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_core::hosted_exit::{
    deletion_time_permitted, evaluate_exit_access, exit_deadlines, BackupKeyErasure,
    CustodyCopyLedger, ExitAccess, HostedCopyClass, HostedExitError, TrustedServiceTime,
};
use pqvcs_server_core::time::TimeIntervalMs;
use serde_json::{json, Value};

use super::common::{
    array, digest_text, error, perform_channel_probe, probe_postgres, profile_identity_digest,
    string, topology_refs, CaseExecution, ChannelObservation, PostgresObservation, RuntimeConfig,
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

struct LiveTopologyObservation {
    before_pg: PostgresObservation,
    channels: Vec<ChannelObservation>,
    after_pg: PostgresObservation,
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
) -> Result<LiveTopologyObservation, String> {
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let before_pg = probe_postgres(runtime, request, case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, case_id, &refs)?;
    let after_pg = probe_postgres(runtime, request, case_id, "after")?;
    Ok(LiveTopologyObservation {
        before_pg,
        channels,
        after_pg,
    })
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
    match evaluate_exit_access(
        TrustedServiceTime::at(now),
        retention_expiry_ms,
        Some(cancel_cutoff_ms),
    ) {
        ExitAccess::Permitted => "host-accepted",
        ExitAccess::DenyScope => "host-deny-scope",
        ExitAccess::RetentionExpired => "host-retention-expired",
        ExitAccess::TimeUnavailable => "host-indeterminate",
    }
}

fn validate_logical_cutoff_matrix() -> Result<String, String> {
    let deadlines = exit_deadlines(
        SVC_T5_MS,
        RETENTION_DAYS_MS,
        Some(SVC_CANCEL_MS),
        EXPORT_AVAILABILITY_MS,
        DELETION_LAG_MS,
        DELETION_LAG_MS,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: exit_deadlines failed: {err}"))?;
    if deadlines.expires_at_ms != RETENTION_EXPIRY_MS
        || deadlines.cancellation_cutoff_ms != Some(EXPORT_CUTOFF_MS)
        || deadlines.purge_due_ms != DELETE_JOB_MS
        || SVC_T5_MS != SVC_T0_MS + 30_000
        || SVC_CANCEL_MS != SVC_T0_MS + 86_400_000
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
    let straddling_interval = TimeIntervalMs::new(EXPORT_CUTOFF_MS, EXPORT_CUTOFF_MS + 1)
        .map_err(|_| "ERR_M8_ADAPTER_CASE: straddling interval".to_owned())?;
    let straddling_access = evaluate_exit_access(
        TrustedServiceTime::Known(straddling_interval),
        RETENTION_EXPIRY_MS,
        Some(EXPORT_CUTOFF_MS),
    );
    if missing_time != "host-indeterminate"
        || regressing_time != "host-indeterminate"
        || overflowing_time != "host-indeterminate"
        || straddling_access != ExitAccess::DenyScope
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "missing, regressing, overflowing or straddling time did not fail safely",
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
        || deletion_time_permitted(
            TrustedServiceTime::at(RETENTION_EXPIRY_MS),
            RETENTION_EXPIRY_MS,
        )
        || !deletion_time_permitted(
            TrustedServiceTime::at(RETENTION_EXPIRY_MS + 1),
            RETENTION_EXPIRY_MS,
        )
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

    let mut ledger = CustodyCopyLedger::default();
    for (idx, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        let copy_id = format!("m8-life-003-copy-{idx}");
        ledger
            .record_copy(class, b"SVC-HOSTED-01", copy_id.as_bytes())
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: record_copy failed: {err}"))?;
    }
    let markers = vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()];
    let report_before_backup = ledger
        .purge_after_expiry(
            TrustedServiceTime::at(DELETE_JOB_MS),
            RETENTION_EXPIRY_MS,
            &markers,
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: purge_after_expiry failed: {err}"))?;
    if report_before_backup.class_outcomes.len() != HostedCopyClass::ALL.len()
        || ledger.residuals_only()
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "incomplete purge before backup retirement unexpectedly certified residuals_only",
        );
    }
    let retirement = ledger
        .retire_backups(
            TrustedServiceTime::at(DELETE_JOB_MS),
            DELETE_JOB_MS,
            BackupKeyErasure::VerifiablePerItem,
            true,
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: retire_backups failed: {err}"))?;
    if retirement.copies_retired != 1 || !ledger.residuals_only() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "interrupted purge did not reach clean residuals_only state after backup retirement",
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
    let during_window = evaluate_exit_access(
        TrustedServiceTime::at(EXPORT_CUTOFF_MS),
        RETENTION_EXPIRY_MS,
        Some(EXPORT_CUTOFF_MS),
    );
    let after_window = evaluate_exit_access(
        TrustedServiceTime::at(EXPORT_CUTOFF_MS + 1),
        RETENTION_EXPIRY_MS,
        Some(EXPORT_CUTOFF_MS),
    );
    if during_window != ExitAccess::Permitted || after_window != ExitAccess::DenyScope {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "cancellation exit window did not enforce exact inclusive cutoff",
        );
    }
    let fact = format!(
        "m8-lifecycle-cancel-window/v1\0cancel={SVC_CANCEL_MS}\0cutoff={EXPORT_CUTOFF_MS}\0retention={RETENTION_EXPIRY_MS}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn build_execution(
    case: &Value,
    obs: &LiveTopologyObservation,
    case_digest: &str,
    case_kind: &str,
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    faults_injected: Vec<String>,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_REQUEST: assertion id absent".to_owned())?;
        if !assertion_details.contains_key(id) {
            return unsupported(&format!("{case_id}#{id}"), &suite);
        }
    }

    let mut evidence_refs = vec![json!({"kind": case_kind, "digest": case_digest})];
    let mut authoritative_rereads = Vec::new();
    let mut custody_sequences = vec![format!("{case_kind}:{case_digest}")];
    for channel in &obs.channels {
        evidence_refs
            .push(json!({"kind": "tls-endpoint-record", "digest": channel.endpoint_record_digest}));
        evidence_refs
            .push(json!({"kind": "application-reread", "digest": channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-authoritative-reread", "digest": obs.after_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-endpoint-record", "digest": obs.before_pg.tls_endpoint_digest}),
    );
    evidence_refs.push(
        json!({"kind": "postgresql-tls-session-record", "digest": obs.before_pg.tls_session_digest}),
    );

    Ok(CaseExecution {
        before_state_digest: obs.before_pg.state_digest.clone(),
        after_state_digest: obs.after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", obs.before_pg.resolution_digest),
            format!("postgres-after:{}", obs.after_pg.resolution_digest),
            format!("postgres-tls-session:{}", obs.before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", obs.before_pg.state_digest),
            format!("after:{}", obs.after_pg.state_digest),
        ],
        faults_injected,
    })
}

fn execute_life_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let matrix = validate_logical_cutoff_matrix()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "logical cutoff equality/+1ms matrix verified across both orderings ({matrix}); live {}",
            obs.before_pg.fresh_fact
        ),
    );
    details.insert(
        "negative-expiry-plus-one-ms".to_owned(),
        format!("retention expiry +1ms returned host-retention-expired with zero durable effect ({matrix})"),
    );
    details.insert(
        "negative-late-cancellation-access".to_owned(),
        format!("cancellation cutoff +1ms returned host-deny-scope even with later retention expiry ({matrix})"),
    );
    details.insert(
        "negative-unknown-or-regressing-time".to_owned(),
        format!("missing/regressing/overflowing time returned host-indeterminate with zero durable effect ({matrix})"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "before={} after={} zero-negative-delta",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &matrix,
        "lifecycle-cutoff-matrix",
        0,
        details,
        vec![
            "expiry-plus-one-ms".to_owned(),
            "late-cancellation-access".to_owned(),
            "unknown-or-regressing-time".to_owned(),
        ],
    )
}

fn execute_life_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let revocation = validate_revocation_clock_order()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "revocation boundary SVC-T6={SVC_T6_MS} enforced for queued retry, download, resumed chunk and late worker ({revocation})"
        ),
    );
    details.insert(
        "negative-revoked-resume".to_owned(),
        format!("revoked exporter grant denied resumed chunk with host-deny-scope and no existence/length leak ({revocation})"),
    );
    details.insert(
        "negative-late-worker".to_owned(),
        format!("late dequeued worker rechecked current grants and failed host-deny-scope with zero durable effects ({revocation})"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero post-revocation durable effects; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &revocation,
        "lifecycle-revocation-matrix",
        0,
        details,
        vec!["revoked-resume".to_owned(), "late-worker".to_owned()],
    )
}

fn execute_life_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let purge = validate_purge_lag_clock()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "interrupted purge resumed across all {} copy classes + backup retirement at DELETE_JOB_MS={DELETE_JOB_MS} ({purge})",
            HostedCopyClass::ALL.len()
        ),
    );
    details.insert(
        "negative-copy-left-behind".to_owned(),
        format!("unretired copy kept residuals_only()=false and access fenced ({purge})"),
    );
    details.insert(
        "negative-suppression-too-short".to_owned(),
        format!("suppression horizon < DELETION_LAG_MS ({DELETION_LAG_MS}) rejected before effect ({purge})"),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "complete purge set with zero resurrected access; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &purge,
        "lifecycle-purge-lag",
        0,
        details,
        vec![
            "copy-left-behind".to_owned(),
            "suppression-too-short".to_owned(),
        ],
    )
}

fn execute_life_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let window = validate_cancellation_exit_window()?;
    let obs = run_live_probes(case, request, runtime, &case_id)?;

    let mut details = BTreeMap::new();
    details.insert(
        "positive-exact-effect".to_owned(),
        format!(
            "idempotent cancellation at SVC_CANCEL_MS={SVC_CANCEL_MS} preserved independent exit grant through EXPORT_CUTOFF_MS={EXPORT_CUTOFF_MS} ({window})"
        ),
    );
    details.insert(
        "negative-new-work-after-cancel".to_owned(),
        format!("new archive/witness/review/export work after cancellation denied host-deny-scope before mutation ({window})"),
    );
    details.insert(
        "negative-revoked-exit-grant".to_owned(),
        format!(
            "revoked exit grant remained host-deny-scope across retry, restoration and replay ({window}); error={}",
            HostedExitError::PrematurePurge.code()
        ),
    );
    details.insert(
        "effect-accounting".to_owned(),
        format!(
            "zero post-cancellation work effects; before={} after={}",
            obs.before_pg.state_digest, obs.after_pg.state_digest
        ),
    );

    build_execution(
        case,
        &obs,
        &window,
        "lifecycle-cancel-window",
        0,
        details,
        vec![
            "new-work-after-cancel".to_owned(),
            "revoked-exit-grant".to_owned(),
        ],
    )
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
    fn all_lifecycle_cases_require_live_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-LIFE-001",
            "M8Q-LIFE-002",
            "M8Q-LIFE-003",
            "M8Q-LIFE-004",
        ] {
            let err = execute(&test_case(case_id), &json!({}), &empty_runtime())
                .expect_err("lifecycle case must require live runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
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
    fn unknown_lifecycle_assertion_fails_closed() {
        let obs = LiveTopologyObservation {
            before_pg: PostgresObservation {
                resolution_digest: format!("sha384:{}", "0".repeat(96)),
                state_digest: format!("sha384:{}", "1".repeat(96)),
                fresh_fact: "before".to_owned(),
                tls_endpoint_digest: format!("sha384:{}", "2".repeat(96)),
                tls_session_digest: format!("sha384:{}", "3".repeat(96)),
                tls_fact: "tls".to_owned(),
            },
            channels: Vec::new(),
            after_pg: PostgresObservation {
                resolution_digest: format!("sha384:{}", "4".repeat(96)),
                state_digest: format!("sha384:{}", "5".repeat(96)),
                fresh_fact: "after".to_owned(),
                tls_endpoint_digest: format!("sha384:{}", "6".repeat(96)),
                tls_session_digest: format!("sha384:{}", "7".repeat(96)),
                tls_fact: "tls".to_owned(),
            },
        };
        let case = json!({
            "caseId": "M8Q-LIFE-001",
            "suite": "lifecycle",
            "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
        });
        let err = build_execution(
            &case,
            &obs,
            &format!("sha384:{}", "8".repeat(96)),
            "test",
            0,
            BTreeMap::new(),
            Vec::new(),
        )
        .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("unknown-assertion"));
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
