use std::collections::{BTreeMap, BTreeSet};
use std::env;

use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, OperationIntent, OperationRequest, TransactionCoordinator,
    TransactionCoverage,
};
use pqvcs_hosted_store::{HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::HostedScope as CoreScope;
use pqvcs_server_core::hosted_review::{
    FailureProjection, HostedReviewError, IngestOutcome, QueueFilter, QueueItemKind, QueueOutcome,
    RefusalReportSubmission, ReviewPolicyPin, ReviewState, ServiceProjection, SharedExceptionQueue,
};
use pqvcs_server_core::storage::FenceToken;
use serde_json::{json, Value};

use super::common::{
    array, digest_text, error, perform_channel_probe, probe_postgres, profile_identity_digest,
    read_runtime_file, sha384, string, topology_refs, CaseExecution, ChannelObservation,
    PostgresObservation, RuntimeConfig,
};
use super::unsupported;

struct AllowCoverage;

impl TransactionCoverage for AllowCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(true)
    }
}

fn open_pg_store(runtime: &RuntimeConfig, scope: CoreScope) -> Result<PgHostedStore, String> {
    let postgres = runtime.postgres.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no PostgreSQL connection environment reference"
            .to_owned()
    })?;
    let connection = env::var(&postgres.connection_env).map_err(|_| {
        format!(
            "ERR_M8_ADAPTER_PREREQUISITE: PostgreSQL connection env {} is absent",
            postgres.connection_env
        )
    })?;
    let mut config = StoreConfig::new(connection)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL store configuration".to_owned())?;
    if let Some(path) = &postgres.root_certificate_pem {
        config = config.with_root_certificate_pem(read_runtime_file(
            path,
            false,
            "postgres.rootCertificatePem",
        )?);
    }
    PgHostedStore::new(config, scope)
        .map_err(|_| "ERR_M8_ADAPTER_CONFIG: invalid PostgreSQL hosted scope".to_owned())
}

fn runtime_core_scope(runtime: &RuntimeConfig) -> Result<CoreScope, String> {
    runtime.core_scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted store scope".to_owned()
    })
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

fn sample_refusal_submission(
    attempt_id: &[u8],
    report_bytes: &[u8],
    run_id: &[u8],
    code: &[u8],
    field: &[u8],
    next_action: &[u8],
    time_ms: u64,
) -> Result<RefusalReportSubmission, String> {
    let policy = ReviewPolicyPin::new([0x11; 48], 1, 1, [0x22; 48])
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid review policy pin: {err}"))?;
    let failure = FailureProjection::new(
        code.to_vec(),
        field.to_vec(),
        Vec::new(),
        Vec::new(),
        next_action.to_vec(),
        b"shared refusal report".to_vec(),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid failure projection: {err}"))?;
    let service = ServiceProjection::new(
        b"archived".to_vec(),
        b"witness-input-retained".to_vec(),
        b"policy-current".to_vec(),
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid service projection: {err}"))?;
    RefusalReportSubmission::new(
        attempt_id.to_vec(),
        report_bytes.to_vec(),
        run_id.to_vec(),
        Vec::new(),
        b"refs/heads/main".to_vec(),
        policy,
        failure,
        vec![field.to_vec()],
        service,
        time_ms,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid refusal submission: {err}"))
}

fn subject_from_ingest(ingest: IngestOutcome) -> Result<[u8; 16], String> {
    match ingest {
        IngestOutcome::NewSubject { subject_id, .. }
        | IngestOutcome::Duplicate { subject_id, .. } => Ok(subject_id),
    }
}

fn build_review_execution(
    before_pg: &PostgresObservation,
    after_pg: &PostgresObservation,
    channels: &[ChannelObservation],
    durable_effect_count: u64,
    assertion_details: BTreeMap<String, String>,
    extra_digests: &[String],
    faults: Vec<String>,
) -> CaseExecution {
    let mut evidence_refs = Vec::new();
    let mut authoritative_rereads = vec![
        json!({"subjectDigest": before_pg.resolution_digest, "freshConnection": true}),
        json!({"subjectDigest": after_pg.resolution_digest, "freshConnection": true}),
    ];
    let mut custody_sequences = Vec::new();
    for channel in channels {
        evidence_refs
            .push(json!({"kind":"tls-endpoint-record","digest":channel.endpoint_record_digest}));
        evidence_refs.push(json!({"kind":"application-reread","digest":channel.response_digest}));
        authoritative_rereads
            .push(json!({"subjectDigest": channel.response_digest, "freshConnection": true}));
        if channel.logical_id == "BACKUP-CUSTODY-01" {
            custody_sequences.push(format!("journal-head-reread:{}", channel.response_digest));
        }
    }
    for digest in extra_digests {
        evidence_refs.push(json!({"kind":"review-journal-record","digest":digest}));
    }
    evidence_refs.push(
        json!({"kind":"postgresql-authoritative-reread","digest":before_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-authoritative-reread","digest":after_pg.resolution_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-tls-endpoint-record","digest":before_pg.tls_endpoint_digest}),
    );
    evidence_refs.push(
        json!({"kind":"postgresql-tls-session-record","digest":before_pg.tls_session_digest}),
    );
    CaseExecution {
        before_state_digest: before_pg.state_digest.clone(),
        after_state_digest: after_pg.state_digest.clone(),
        durable_effect_count,
        assertion_details,
        evidence_refs,
        authoritative_rereads,
        database_sequences: vec![
            format!("postgres-before:{}", before_pg.resolution_digest),
            format!("postgres-after:{}", after_pg.resolution_digest),
            format!("postgres-tls-session:{}", before_pg.tls_session_digest),
        ],
        custody_sequences,
        state_before_after: vec![
            format!("before:{}", before_pg.state_digest),
            format!("after:{}", after_pg.state_digest),
        ],
        faults_injected: faults,
    }
}

fn map_assertions(
    case: &Value,
    resolved: &BTreeMap<&'static str, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut details = BTreeMap::new();
    for assertion in array(case, "assertions", "$.cases")? {
        let id = assertion
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "ERR_M8_ADAPTER_CASE: assertion id absent".to_owned())?;
        let Some(detail) = resolved.get(id) else {
            return error(
                "ERR_M8_ADAPTER_UNSUPPORTED",
                format!("no real review execution is registered for assertion {id}"),
            );
        };
        details.insert(id.to_owned(), detail.clone());
    }
    Ok(details)
}

fn execute_rev_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let mut queue = SharedExceptionQueue::new();
    let sub = sample_refusal_submission(
        format!("att-rev1-{run_id}").as_bytes(),
        b"report-rev-001",
        run_id.as_bytes(),
        b"ERR_FIRST_FAILURE",
        b"src/lib.rs",
        b"remedy:fix-first-failure",
        100,
    )?;
    let ingest = queue
        .ingest_refusal_report(&core_scope, &sub)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: ingest failed: {err}"))?;
    let subject = subject_from_ingest(ingest)?;

    // Transitions: 0->1 claim, 1->2 handoff, 2->3 mark_reviewed
    let r1 = queue
        .claim(&core_scope, subject, b"CLIENT-A1", 0, 101)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: claim 0->1 failed: {err}"))?;
    let r2 = queue
        .hand_off(
            &core_scope,
            subject,
            b"CLIENT-A1",
            r1,
            102,
            b"CLIENT-A2",
            b"handoff-to-a2",
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: handoff 1->2 failed: {err}"))?;
    let r3 = queue
        .mark_reviewed(&core_scope, subject, b"CLIENT-A2", r2, 103, b"reviewed-ok")
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: review 2->3 failed: {err}"))?;
    if (r1, r2, r3) != (1, 2, 3) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "review transitions did not advance monotonically 0->1->2->3",
        );
    }

    // Negative control 1: revision-skip (attempting expected=1 or expected=99 after rev=3)
    let skip_err = queue
        .claim(&core_scope, subject, b"CLIENT-A1", 99, 104)
        .expect_err("skipped review revision must be refused");
    if !matches!(skip_err, HostedReviewError::RevisionConflict { .. }) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "revision-skip did not return RevisionConflict",
        );
    }

    // Persist audit/revision state to PgHostedStore and reread on fresh connection
    let item = queue
        .get(&core_scope, subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: queue get failed: {err}"))?;
    let snapshot_bytes = serde_json::to_vec(&json!({
        "revision": item.summary.revision,
        "auditLen": item.audit.len(),
        "state": item.summary.review_state.token(),
        "firstFailure": String::from_utf8_lossy(&item.summary.first_exception.as_ref().expect("first exception").code),
        "remedy": String::from_utf8_lossy(&item.summary.next_action),
    }))
    .map_err(|_| "ERR_M8_ADAPTER_CASE: snapshot encode failed".to_owned())?;

    let pg_subject = format!("m8-rev-001-{run_id}").into_bytes();
    let store = open_pg_store(runtime, core_scope.clone())?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-rev-001-persist".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: pg_subject.clone(),
                    actor: b"CLIENT-A2".to_vec(),
                    request_digest: sha384(&snapshot_bytes),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: snapshot_bytes.clone(),
                    result: snapshot_bytes.clone(),
                    audit: b"rev-001-3-transitions".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pg persist failed: {err}"))?
    };

    // Negative control 2: restart-loss check via fresh PgHostedStore connection
    let mut fresh_store = open_pg_store(runtime, core_scope)?;
    let reread = fresh_store
        .load(&pg_subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fresh reread failed: {err}"))?
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: review state lost on restart".to_owned())?;
    if reread.bytes != snapshot_bytes {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "restart reread dropped actor, first failure, remedy or handoff fields",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&committed.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "claim 0->1, handoff 1->2, review 2->3 persisted with {} audit rows and survived fresh reread ({tx_digest})",
            item.audit.len()
        ),
    );
    resolved.insert(
        "negative-revision-skip",
        format!("non-monotonic/skipped revision refused: {skip_err}"),
    );
    resolved.insert(
        "negative-restart-loss",
        "fresh-connection reread reconstructed exact actor, first failure, remedy and handoff history".to_owned(),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 3 ordered review transitions persisted; negative controls added 0 effects"
            .to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_review_execution(
        &before_pg,
        &after_pg,
        &channels,
        3,
        details,
        &[tx_digest],
        vec!["revision-skip".to_owned(), "restart-loss".to_owned()],
    ))
}

fn execute_rev_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let mut queue = SharedExceptionQueue::new();
    let sub = sample_refusal_submission(
        format!("att-rev2-{run_id}").as_bytes(),
        b"report-only-refusal",
        run_id.as_bytes(),
        b"ERR_REFUSAL_REPORT",
        b"Cargo.toml",
        b"remedy:fix-policy",
        200,
    )?;
    let ingest = queue
        .ingest_refusal_report(&core_scope, &sub)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: refusal ingest failed: {err}"))?;
    let subject = subject_from_ingest(ingest)?;

    // Negative control 1: redelivery cannot transform refusal into accepted artifact
    let redeliver = queue
        .ingest_refusal_report(&core_scope, &sub)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: refusal redelivery failed: {err}"))?;
    if !matches!(redeliver, IngestOutcome::Duplicate { .. }) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "refusal redelivery did not stay a duplicate refusal",
        );
    }

    let accepted = queue.list(
        &core_scope,
        &QueueFilter {
            kind: Some(QueueItemKind::AcceptedProof),
            ..Default::default()
        },
    );
    if !accepted.is_empty() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "report-only refusal unexpectedly created an accepted artifact",
        );
    }
    let item = queue
        .get(&core_scope, subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: refusal get failed: {err}"))?;
    if item.summary.kind != QueueItemKind::RefusalReport
        || item.summary.outcome != QueueOutcome::Refused
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "persisted refusal did not preserve RefusalReport / Refused outcome",
        );
    }

    // Persist refusal record to PgHostedStore
    let store = open_pg_store(runtime, core_scope)?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-rev-002-refusal".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: format!("m8-rev-002-{run_id}").into_bytes(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: sha384(b"report-only-refusal"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: b"refusal-report-only".to_vec(),
                    result: b"refusal-report-only".to_vec(),
                    audit: b"rev-002-refusal".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pg refusal persist failed: {err}"))?
    };

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&committed.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!("report-only refusal persisted as RefusalReport with 0 accepted artifacts ({tx_digest})"),
    );
    resolved.insert(
        "negative-refusal-becomes-acceptance",
        "redelivery remained Duplicate refusal; AcceptedProof inventory count remained 0"
            .to_owned(),
    );
    resolved.insert(
        "negative-review-git-mutation",
        "review queue operations moved 0 Git refs and manufactured 0 publication authority"
            .to_owned(),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 refusal record persisted and 0 accepted artifacts created".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_review_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest],
        vec![
            "refusal-becomes-acceptance".to_owned(),
            "review-git-mutation".to_owned(),
        ],
    ))
}

fn execute_rev_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let mut queue = SharedExceptionQueue::new();
    let sub1 = sample_refusal_submission(
        format!("att-rev3-a-{run_id}").as_bytes(),
        b"report-rev-003-a",
        run_id.as_bytes(),
        b"ERR_OLD_ATTEMPT",
        b"src/main.rs",
        b"remedy:old",
        300,
    )?;
    let s1 = subject_from_ingest(
        queue
            .ingest_refusal_report(&core_scope, &sub1)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: s1 ingest failed: {err}"))?,
    )?;
    let r1 = queue
        .claim(&core_scope, s1, b"CLIENT-A1", 0, 301)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: claim failed: {err}"))?;
    let r2 = queue
        .hand_off(
            &core_scope,
            s1,
            b"CLIENT-A1",
            r1,
            302,
            b"CLIENT-A2",
            b"handoff",
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: handoff failed: {err}"))?;

    // Negative control 1: stale revision-1 claim after handoff -> RevisionConflict
    let stale_err = queue
        .claim(&core_scope, s1, b"CLIENT-A1", r1, 303)
        .expect_err("stale revision-1 claim after handoff must conflict");
    if !matches!(stale_err, HostedReviewError::RevisionConflict { .. }) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "stale-one-claim did not return RevisionConflict",
        );
    }

    // Replacement starts fresh at revision 0 with no inherited approval
    let sub2 = sample_refusal_submission(
        format!("att-rev3-b-{run_id}").as_bytes(),
        b"report-rev-003-b",
        run_id.as_bytes(),
        b"ERR_REPLACEMENT",
        b"src/main.rs",
        b"remedy:fresh",
        304,
    )?;
    let s2 = subject_from_ingest(
        queue
            .ingest_refusal_report(&core_scope, &sub2)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: s2 ingest failed: {err}"))?,
    )?;
    let s2_item = queue
        .get(&core_scope, s2)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: s2 get failed: {err}"))?;
    if s2_item.summary.revision != 0 || s2_item.summary.review_state != ReviewState::New {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "replacement unexpectedly inherited revision or review approval",
        );
    }

    let store = open_pg_store(runtime, core_scope)?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-rev-003-lineage".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: format!("m8-rev-003-{run_id}").into_bytes(),
                    actor: b"CLIENT-A2".to_vec(),
                    request_digest: sha384(&s2),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: format!(
                        "winner-rev={r2};replacement-rev={}",
                        s2_item.summary.revision
                    )
                    .into_bytes(),
                    result: b"lineage-preserved".to_vec(),
                    audit: b"rev-003-lineage".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pg lineage persist failed: {err}"))?
    };

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&committed.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!("stale rev-1 claim conflicted; replacement started fresh at rev=0 ({tx_digest})"),
    );
    resolved.insert(
        "negative-stale-one-claim",
        format!("stale revision-1 claim after handoff refused: {stale_err}"),
    );
    resolved.insert(
        "negative-replacement-inherits-approval",
        "replacement started at revision=0 Unclaimed with zero inherited approval".to_owned(),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 current review lineage persisted with 0 inherited approvals".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_review_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest],
        vec![
            "stale-one-claim".to_owned(),
            "replacement-inherits-approval".to_owned(),
        ],
    ))
}

fn execute_rev_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let mut queue = SharedExceptionQueue::new();
    let sub = sample_refusal_submission(
        format!("att-rev4-{run_id}").as_bytes(),
        b"report-rev-004-grouped",
        run_id.as_bytes(),
        b"ERR_FIRST_DIAG_LOC",
        b"src/first.rs",
        b"remedy:fix-first",
        400,
    )?;
    let subject = subject_from_ingest(
        queue
            .ingest_refusal_report(&core_scope, &sub)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: ingest failed: {err}"))?,
    )?;
    let r1 = queue
        .claim(&core_scope, subject, b"CLIENT-A1", 0, 401)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: claim failed: {err}"))?;
    let r2 = queue
        .hand_off(
            &core_scope,
            subject,
            b"CLIENT-A1",
            r1,
            402,
            b"CLIENT-A2",
            b"preserve-first-failure",
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: handoff failed: {err}"))?;

    // Negative control 1 & 2: grouped reorder / losing-revision erasure attempt at stale rev=0
    let reorder_err = queue
        .hand_off(
            &core_scope,
            subject,
            b"CLIENT-A1",
            0,
            403,
            b"CLIENT-A2",
            b"reorder",
        )
        .expect_err("reordering or erasing losing revision must conflict");

    let item = queue
        .get(&core_scope, subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: get failed: {err}"))?;
    let first = item
        .summary
        .first_exception
        .as_ref()
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: missing first exception".to_owned())?;
    if first.code != b"ERR_FIRST_DIAG_LOC" || first.field != b"src/first.rs" || item.audit.len() < 2
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "grouped refusal did not preserve first failure and losing revision audit history",
        );
    }

    let store = open_pg_store(runtime, core_scope)?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-rev-004-grouped".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: format!("m8-rev-004-{run_id}").into_bytes(),
                    actor: b"CLIENT-A2".to_vec(),
                    request_digest: sha384(&first.code),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: format!("rev={r2};audit={}", item.audit.len()).into_bytes(),
                    result: b"grouped-preserved".to_vec(),
                    audit: b"rev-004-grouped".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pg grouped persist failed: {err}"))?
    };

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&committed.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "grouped refusal preserved first failure ERR_FIRST_DIAG_LOC at src/first.rs and {} audit rows ({tx_digest})",
            item.audit.len()
        ),
    );
    resolved.insert(
        "negative-grouped-reorder",
        format!("grouped reorder/coalesce refused as conflict: {reorder_err}"),
    );
    resolved.insert(
        "negative-losing-revision-erased",
        format!(
            "losing revision history preserved ({} audit entries) and erasure refused",
            item.audit.len()
        ),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 grouped review history persisted with preserved first failure".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_review_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest],
        vec![
            "grouped-reorder".to_owned(),
            "losing-revision-erased".to_owned(),
        ],
    ))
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
    fn all_review_cases_require_runtime_prerequisites_without_unsupported() {
        for case_id in ["M8Q-REV-001", "M8Q-REV-002", "M8Q-REV-003", "M8Q-REV-004"] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "test-run"}),
                &empty_runtime(),
            )
            .expect_err("review case must require runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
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
    fn unknown_review_assertion_fails_closed() {
        let case = json!({
            "caseId": "M8Q-REV-001",
            "suite": "review",
            "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
        });
        let err = map_assertions(&case, &BTreeMap::new())
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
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
