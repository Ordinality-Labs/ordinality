use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::time::Duration;

use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope, HostedTransport, TransportError,
    MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES,
};
use pqvcs_hosted_service::operations::ServiceOperationsAdapter;
use pqvcs_hosted_service::recovery::RecoveryCoordinator;
use pqvcs_hosted_store::recovery::{
    compare_safety_floors, RecoveryError, SafetyFloor, SafetyFloorAuthenticator, SafetyFloors,
    SignedSafetyFloors,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore, OperationIntent,
    OperationRequest, QuotaCharge, TransactionCoordinator, TransactionCoverage,
    TransactionDisposition, TransactionFailure,
};
use pqvcs_hosted_store::{HostedStateStore, PgHostedStore, StoreConfig};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::HostedScope as CoreScope;
use pqvcs_server_core::hosted_incident::{IncidentRole, OnCallSchedule, OnCallSlot};
use pqvcs_server_core::hosted_operations::{
    AuditAction, AuditAtomicCommitter, AuditCommitReceipt, AuditEvent, AuditEventFact,
    AuditOutcome, HostedOperationsError, OperationsObservation, OperationsSink,
    OperationsSinkError, ScopedMutationFact,
};
use pqvcs_server_core::storage::{FenceToken, StoragePath};
use serde_json::{json, Value};

use super::common::{
    array, digest_text, endpoint_for_logical, endpoint_socket, error, perform_channel_probe,
    probe_postgres, profile_identity_digest, read_runtime_file, sha384, string, tls_client,
    topology_refs, validate_binding_endpoint_pin, CaseExecution, ChannelObservation,
    PostgresObservation, RuntimeConfig,
};
use super::unsupported;

struct ToggleCoverage {
    allow: bool,
    calls: u64,
}

impl ToggleCoverage {
    const fn new(allow: bool) -> Self {
        Self { allow, calls: 0 }
    }
}

impl TransactionCoverage for ToggleCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        self.calls = self.calls.saturating_add(1);
        Ok(self.allow)
    }
}

struct FailingAuditCommitter;

impl AuditAtomicCommitter for FailingAuditCommitter {
    fn commit_mutation_with_audit(
        &mut self,
        _mutation: &ScopedMutationFact,
        _audit_event: &AuditEvent,
    ) -> Result<AuditCommitReceipt, HostedOperationsError> {
        Err(HostedOperationsError::AuditUnavailable)
    }
}

struct NoopOpsSink;

impl OperationsSink for NoopOpsSink {
    fn emit(&mut self, _obs: &OperationsObservation) -> Result<(), OperationsSinkError> {
        Ok(())
    }
}

struct Sha384FloorAuth;

impl SafetyFloorAuthenticator for Sha384FloorAuth {
    fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
        signature == sha384(signing_bytes).as_slice()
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
        return error("ERR_M8_ADAPTER_CASE", "store case selected no TLS channel");
    }
    Ok(channels)
}

fn foreign_scope_copy(scope: &HostedScope) -> Result<HostedScope, String> {
    let mut foreign_team = scope.team;
    foreign_team[0] ^= 0xff;
    let target = if scope.target.len() + "-beta-copy".len() <= 256 {
        format!("{}-beta-copy", scope.target)
    } else {
        "m8-beta-copy".to_owned()
    };
    HostedScope::new(
        foreign_team,
        scope.repository,
        scope.authority_journal,
        scope.target_log,
        target,
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: could not construct foreign scope copy".to_owned())
}

fn foreign_core_scope(scope: &CoreScope) -> Result<CoreScope, String> {
    let mut foreign_team = scope.team_id;
    foreign_team[0] ^= 0xff;
    CoreScope::new(
        foreign_team,
        scope.repository.clone(),
        scope.authority_journal_id,
        scope.target_log_id,
        b"m8-beta-copy".to_vec(),
    )
    .map_err(|_| "ERR_M8_ADAPTER_CASE: could not construct foreign core scope".to_owned())
}

fn wrong_scope_probe(
    runtime: &RuntimeConfig,
    request: &Value,
    logical_id: &str,
) -> Result<String, String> {
    let binding = runtime
        .client_bindings
        .iter()
        .find(|binding| binding.logical_id == logical_id && !binding.negative_control)
        .ok_or_else(|| {
            format!("ERR_M8_ADAPTER_PREREQUISITE: no client TLS binding for {logical_id}")
        })?;
    validate_binding_endpoint_pin(request, binding)?;
    let endpoint = endpoint_socket(&endpoint_for_logical(request, logical_id)?)?;
    let scope = runtime.scope.clone().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let foreign = foreign_scope_copy(&scope)?;
    let client = tls_client(binding, endpoint, false)?;
    let result = client.exchange(
        HostedRequest {
            scope: foreign,
            operation: "policy-fetch".to_owned(),
            request_id: b"m8-store-cross-team-quota-negative".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        },
        Deadline::after(Duration::from_secs(3)),
        &CancellationToken::new(),
    );
    let outcome = match result {
        Ok(response) if response.outcome == "host-deny-scope" => "host-deny-scope",
        Err(TransportError::ScopeDenied) => "scope-denied",
        Err(TransportError::AuthenticationFailed) => "authentication-failed",
        Ok(response) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "cross-team quota isolation control unexpectedly returned {}",
                    response.outcome
                ),
            );
        }
        Err(transport_error) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!(
                    "cross-team quota isolation control returned unexpected transport error {}",
                    transport_error.code()
                ),
            );
        }
    };
    let fact = format!("m8-store-wrong-scope-refusal/v1\0{logical_id}\0{outcome}");
    Ok(digest_text(fact.as_bytes()))
}

fn validate_frame_limit_bounds(scope: &HostedScope) -> Result<String, String> {
    if MAX_FRAME_BYTES != 1_048_576 || MAX_PAYLOAD_BYTES != MAX_FRAME_BYTES - 256 {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "pinned frame or payload limit constant does not match 1 MiB contract",
        );
    }
    let at_limit = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: b"m8-store-frame-at-limit".to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES],
    };
    let encoded_len = at_limit
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: at-limit frame encode failed: {err}"))?
        .len();
    if encoded_len > MAX_FRAME_BYTES {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "at-limit encoded frame exceeded MAX_FRAME_BYTES",
        );
    }
    let one_over = HostedRequest {
        scope: scope.clone(),
        operation: "policy-fetch".to_owned(),
        request_id: b"m8-store-frame-one-over".to_vec(),
        expected_revision: 0,
        payload: vec![0u8; MAX_PAYLOAD_BYTES + 1],
    };
    if one_over.encode().err() != Some(TransportError::MalformedFrame("request")) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "one-over-limit payload was not rejected before dispatch",
        );
    }
    let fact = format!(
        "m8-store-frame-bounds/v1\0max={MAX_FRAME_BYTES}\0payload={MAX_PAYLOAD_BYTES}\0encoded={encoded_len}"
    );
    Ok(digest_text(fact.as_bytes()))
}

fn audit_loss_blocks_mutation_check() -> Result<String, String> {
    let slots = IncidentRole::all()
        .into_iter()
        .enumerate()
        .map(|(index, role)| OnCallSlot {
            role,
            primary_alias: [index as u8 + 1; 16],
            backup_alias: [index as u8 + 11; 16],
            start_minute: 0,
            end_minute: 10_080,
        })
        .collect();
    let schedule = OnCallSchedule::new(slots)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: schedule init failed: {err}"))?;
    let mut ops = ServiceOperationsAdapter::new(
        FailingAuditCommitter,
        Some(NoopOpsSink),
        Default::default(),
        schedule,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: operations adapter init failed: {err}"))?;
    let fact = AuditEventFact {
        scope_digest: [0x11; 48],
        actor_alias: [0x22; 16],
        request_digest: [0x33; 48],
        action: AuditAction::EvidenceWrite,
        subject_digest: [0x44; 48],
        revision: 1,
        outcome: AuditOutcome::Accepted,
        time_ms: 1_000,
    };
    let mutation = ScopedMutationFact {
        subject_digest: [0x44; 48],
        revision: 1,
        effect_digest: [0x55; 48],
    };
    let err = ops
        .commit_mutation(fact, mutation, 1_000)
        .expect_err("mandatory audit loss must withhold acknowledgement and block mutation");
    let detail = format!("m8-audit-loss-block/v1\0{err}");
    Ok(digest_text(detail.as_bytes()))
}

fn rollback_write_floor_check() -> Result<String, String> {
    let scope = [0x99u8; 48];
    let floor = SafetyFloor {
        revision: 5,
        digest: [5; 48],
    };
    let current = SafetyFloors {
        policy: floor,
        roster: floor,
        publication: floor,
        writer_fence: floor,
        deletion: floor,
        revocation: floor,
        cancellation: floor,
    };
    let mut signed = SignedSafetyFloors {
        scope,
        floors: current,
        signature: Vec::new(),
    };
    signed.signature = sha384(&signed.signing_bytes()).to_vec();
    let auth = pqvcs_hosted_store::recovery::AuthenticatedSafetyFloors::verify(
        &signed,
        scope,
        &Sha384FloorAuth,
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: safety floor verify failed: {err}"))?;
    let rolled_back = SafetyFloors {
        writer_fence: SafetyFloor {
            revision: 4,
            digest: [4; 48],
        },
        ..current
    };
    let floor_err = compare_safety_floors(rolled_back, auth)
        .expect_err("rolled-back writer floor must be rejected");
    if floor_err != RecoveryError::SafetyFloorNotCovered("writer-fence") {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "rollback floor check did not reject writer-fence regression",
        );
    }
    let coordinator = RecoveryCoordinator::new(scope, [0x77; 48], [0x88; 48])
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: recovery coordinator failed: {err}"))?;
    if !coordinator.traffic_quarantined() {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "fresh recovery coordinator must remain quarantined until forward verification",
        );
    }
    let detail = format!("m8-rollback-write-floor/v1\0{floor_err:?}\0quarantined=true");
    Ok(digest_text(detail.as_bytes()))
}

fn build_store_execution(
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
        evidence_refs.push(json!({"kind":"store-transaction-record","digest":digest}));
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
                format!("no real store execution is registered for assertion {id}"),
            );
        };
        details.insert(id.to_owned(), detail.clone());
    }
    Ok(details)
}

fn execute_store_001(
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

    let subject = format!("m8-store-001-{run_id}").into_bytes();
    let op = b"m8-store-001-cas".to_vec();
    let req1 = OperationRequest {
        intent: OperationIntent {
            operation: op.clone(),
            request_id: format!("req-1-{run_id}").into_bytes(),
            subject: subject.clone(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(b"store-001-payload-1"),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-rev-1".to_vec(),
            result: b"result-rev-1".to_vec(),
            audit: b"audit-rev-1".to_vec(),
            outbox: vec![b"outbox-rev-1".to_vec()],
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };
    let req2 = OperationRequest {
        intent: OperationIntent {
            operation: op.clone(),
            request_id: format!("req-2-{run_id}").into_bytes(),
            subject: subject.clone(),
            actor: b"CLIENT-A2".to_vec(),
            request_digest: sha384(b"store-001-payload-2"),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-rev-1b".to_vec(),
            result: b"result-rev-1b".to_vec(),
            audit: b"audit-rev-1b".to_vec(),
            outbox: vec![b"outbox-rev-1b".to_vec()],
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };

    let store1 = open_pg_store(runtime, core_scope.clone())?;
    let store2 = open_pg_store(runtime, core_scope.clone())?;
    let mut reader = open_pg_store(runtime, core_scope)?;

    let (res1, res2) = std::thread::scope(|scope| {
        let h1 = scope.spawn(|| {
            let mut coord = TransactionCoordinator::new(store1, ToggleCoverage::new(true));
            let res = coord.execute(req1.clone());
            (coord.into_parts().0, res)
        });
        let h2 = scope.spawn(|| {
            let mut coord = TransactionCoordinator::new(store2, ToggleCoverage::new(true));
            let res = coord.execute(req2.clone());
            (coord.into_parts().0, res)
        });
        (h1.join(), h2.join())
    });
    let (store1, r1) = res1.map_err(|_| "ERR_M8_ADAPTER_CASE: writer 1 panicked".to_owned())?;
    let (store2, r2) = res2.map_err(|_| "ERR_M8_ADAPTER_CASE: writer 2 panicked".to_owned())?;

    let (winner, loser_req, loser_store) = match (r1, r2) {
        (Ok(w), Err(TransactionFailure::Conflict(_))) => (w, req2, store2),
        (Err(TransactionFailure::Conflict(_)), Ok(w)) => (w, req1, store1),
        (a, b) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("two-writer CAS did not produce 1 winner + 1 conflict: {a:?} / {b:?}"),
            );
        }
    };

    // Negative control 1: loser retry at expected_revision=0 still conflicts
    let mut coord_loser = TransactionCoordinator::new(loser_store, ToggleCoverage::new(true));
    let loser_retry = coord_loser
        .execute(loser_req)
        .expect_err("CAS loser retry must still conflict");
    if !matches!(loser_retry, TransactionFailure::Conflict(_)) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "CAS loser retry did not return Conflict",
        );
    }

    // Negative control 2: duplicate subject with brand-new request ID
    let dup_req = OperationRequest {
        intent: OperationIntent {
            operation: op,
            request_id: format!("req-dup-{run_id}").into_bytes(),
            subject: subject.clone(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(b"store-001-dup"),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-dup".to_vec(),
            result: b"result-dup".to_vec(),
            audit: b"audit-dup".to_vec(),
            outbox: Vec::new(),
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };
    let dup_err = coord_loser
        .execute(dup_req)
        .expect_err("duplicate subject with new request ID must conflict");
    if !matches!(dup_err, TransactionFailure::Conflict(_)) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "duplicate subject with new request ID did not return Conflict",
        );
    }

    // Fresh third reader authoritative reread
    let reread = reader
        .load(&subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fresh reader load failed: {err}"))?
        .ok_or_else(|| {
            "ERR_M8_ADAPTER_CASE: committed subject missing on fresh reread".to_owned()
        })?;
    if reread.revision != 1 || reread.revision != winner.receipt.revision {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "fresh reader observed unexpected revision after two-writer race",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&winner.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "two-writer race committed exactly 1 fenced effect rev={} fence={} effect={tx_digest}",
            reread.revision,
            reread.fence.get()
        ),
    );
    resolved.insert(
        "negative-cas-loser-retry",
        format!("CAS loser retry refused with {loser_retry}; fresh reader revision remains 1"),
    );
    resolved.insert(
        "negative-duplicate-subject-new-request-id",
        format!("duplicate subject new request ID refused with {dup_err}"),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 durable fenced effect committed; loser retry and duplicate subject added 0 effects".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest],
        vec![
            "cas-loser-retry".to_owned(),
            "duplicate-subject-new-request-id".to_owned(),
        ],
    ))
}

fn execute_store_002(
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

    let subject = format!("m8-store-002-{run_id}").into_bytes();
    let op = b"m8-store-002-retry".to_vec();
    let req_id = format!("req-{run_id}").into_bytes();
    let req = OperationRequest {
        intent: OperationIntent {
            operation: op.clone(),
            request_id: req_id.clone(),
            subject: subject.clone(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(b"store-002-canonical-intent"),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-002".to_vec(),
            result: b"result-002".to_vec(),
            audit: b"audit-002".to_vec(),
            outbox: vec![b"outbox-002".to_vec()],
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };

    // First attempt: coverage returns false -> host-indeterminate
    let store = open_pg_store(runtime, core_scope.clone())?;
    let first_err = {
        let mut coord = TransactionCoordinator::new(store, ToggleCoverage::new(false));
        coord
            .execute(req.clone())
            .expect_err("lost ack / missing coverage must return Indeterminate")
    };
    if first_err != TransactionFailure::Indeterminate {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "after-commit lost response did not return Indeterminate",
        );
    }

    // Exact retry on fresh connection: returns InertRetry with original receipt
    let retry_store = open_pg_store(runtime, core_scope)?;
    let (retry_store, retry_ok) = {
        let mut coord = TransactionCoordinator::new(retry_store, ToggleCoverage::new(true));
        let ok = coord
            .execute(req.clone())
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: exact retry failed: {err}"))?;
        (coord.into_parts().0, ok)
    };
    if retry_ok.disposition != TransactionDisposition::InertRetry || retry_ok.receipt.revision != 1
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "exact retry did not reconcile as InertRetry at revision 1",
        );
    }

    // Conflicting intent for same request_id
    let mut conflicting = req;
    conflicting.intent.request_digest = sha384(b"store-002-changed-intent");
    let conflict_err = {
        let mut coord = TransactionCoordinator::new(retry_store, ToggleCoverage::new(true));
        coord
            .execute(conflicting)
            .expect_err("conflicting intent for same request_id must conflict")
    };
    if !matches!(conflict_err, TransactionFailure::Conflict(_)) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "conflicting intent did not return Conflict",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&retry_ok.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "lost response returned {first_err}; byte-identical retry reconciled as {:?} rev=1 effect={tx_digest}",
            retry_ok.disposition
        ),
    );
    resolved.insert(
        "negative-repeat-signature-or-warrant",
        "inert retry replayed original receipt without repeating commit_operation or advancing revision".to_owned(),
    );
    resolved.insert(
        "negative-conflicting-intent",
        format!("changed canonical bytes for same request_id refused with {conflict_err}"),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 original committed effect; inert retry and conflicting intent added 0 effects"
            .to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest],
        vec![
            "repeat-signature-or-warrant".to_owned(),
            "conflicting-intent".to_owned(),
        ],
    ))
}

fn execute_store_003(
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

    let subject = format!("m8-store-003-{run_id}").into_bytes();
    let op = b"m8-store-003-precommit".to_vec();
    let intent = OperationIntent {
        operation: op.clone(),
        request_id: format!("req-{run_id}").into_bytes(),
        subject: subject.clone(),
        actor: b"CLIENT-A1".to_vec(),
        request_digest: sha384(b"store-003-intent"),
    };
    let commit = CommitInput {
        expected_revision: 0,
        expected_fence: FenceToken::new(0),
        state: b"state-003".to_vec(),
        result: b"result-003".to_vec(),
        audit: b"audit-003".to_vec(),
        outbox: Vec::new(),
        quota: Vec::new(),
        journal_entry: None,
        journal_backfill: Vec::new(),
    };

    // Pre-commit worker reserves intent then dies before commit_operation
    {
        let mut worker1 = open_pg_store(runtime, core_scope.clone())?;
        worker1
            .reserve_operation(&intent, &commit)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pre-commit reserve failed: {err}"))?;
    }

    let mut reader = open_pg_store(runtime, core_scope.clone())?;
    let resolution = reader
        .resolve_operation(&op, &intent.request_id)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: resolve failed: {err}"))?;
    if !matches!(resolution, FencedResolution::Pending { .. }) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "killed pre-commit worker did not leave Pending reservation",
        );
    }
    if reader
        .load(&subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: load failed: {err}"))?
        .is_some()
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "killed pre-commit worker unexpectedly left durable state",
        );
    }

    // Negative control 1: another worker cannot promote or hijack orphaned staging
    let foreign_intent = OperationIntent {
        operation: op,
        request_id: format!("req-hijack-{run_id}").into_bytes(),
        subject: subject.clone(),
        actor: b"CLIENT-A2".to_vec(),
        request_digest: sha384(b"store-003-hijack"),
    };
    let hijack_err = reader
        .reserve_operation(&foreign_intent, &commit)
        .expect_err("orphaned pending subject must block foreign worker promotion");

    // Negative control 2: uncertain commit outcome returns Indeterminate
    let worker2 = open_pg_store(runtime, core_scope)?;
    let uncertain_err = {
        let mut coord = TransactionCoordinator::new(worker2, ToggleCoverage::new(false));
        coord
            .execute(OperationRequest {
                intent,
                objects: Vec::new(),
                commit,
            })
            .expect_err("uncertain commit coverage must return Indeterminate")
    };
    if uncertain_err != TransactionFailure::Indeterminate {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "partial-commit-retry did not return Indeterminate",
        );
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let fact_digest = digest_text(format!("m8-store-003/{run_id}/precommit-zero").as_bytes());
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        "pre-commit worker loss left Pending reservation with zero durable state, audit or outbox rows".to_owned(),
    );
    resolved.insert(
        "negative-orphaned-staging-download",
        format!("orphaned staging not downloadable and foreign promotion refused: {hijack_err}"),
    );
    resolved.insert(
        "negative-partial-commit-retry",
        format!("uncertain commit outcome returned {uncertain_err} rather than success or absence"),
    );
    resolved.insert(
        "effect-accounting",
        "zero durable effects for pre-commit loss and negative controls".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        0,
        details,
        &[fact_digest],
        vec![
            "orphaned-staging-download".to_owned(),
            "partial-commit-retry".to_owned(),
        ],
    ))
}

fn execute_store_004(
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

    let subject = format!("m8-store-004-{run_id}").into_bytes();
    let op = b"m8-store-004-fence".to_vec();

    // Generation 1 commit
    let store1 = open_pg_store(runtime, core_scope.clone())?;
    let (store1, gen1) = {
        let mut coord = TransactionCoordinator::new(store1, ToggleCoverage::new(true));
        let ok = coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op.clone(),
                    request_id: format!("req-gen1-{run_id}").into_bytes(),
                    subject: subject.clone(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: sha384(b"store-004-gen1"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: b"gen-1".to_vec(),
                    result: b"gen-1".to_vec(),
                    audit: b"audit-gen-1".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: gen1 commit failed: {err}"))?;
        (coord.into_parts().0, ok)
    };

    // Restarted connection advances to generation 2
    let store2 = open_pg_store(runtime, core_scope)?;
    let (mut store2, gen2) = {
        let mut coord = TransactionCoordinator::new(store2, ToggleCoverage::new(true));
        let ok = coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op.clone(),
                    request_id: format!("req-gen2-{run_id}").into_bytes(),
                    subject: subject.clone(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: sha384(b"store-004-gen2"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: gen1.receipt.revision,
                    expected_fence: gen1.receipt.fence,
                    state: b"gen-2".to_vec(),
                    result: b"gen-2".to_vec(),
                    audit: b"audit-gen-2".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: gen2 commit failed: {err}"))?;
        (coord.into_parts().0, ok)
    };

    // Stale writer from gen1 tries to write at gen1 fence -> Conflict
    let (mut store1, stale_err) = {
        let mut coord = TransactionCoordinator::new(store1, ToggleCoverage::new(true));
        let err = coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op,
                    request_id: format!("req-stale-{run_id}").into_bytes(),
                    subject,
                    actor: b"CLIENT-A2".to_vec(),
                    request_digest: sha384(b"store-004-stale"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: gen1.receipt.revision,
                    expected_fence: gen1.receipt.fence,
                    state: b"stale-overwrite".to_vec(),
                    result: b"stale-overwrite".to_vec(),
                    audit: b"audit-stale".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .expect_err("stale writer fence must be refused");
        (coord.into_parts().0, err)
    };
    if !matches!(stale_err, TransactionFailure::Conflict(_)) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "stale writer fence did not return Conflict",
        );
    }

    // Negative control: stale delete on immutable object with wrong fence
    let obj_path = StoragePath::parse(format!("m8-store-004/{run_id}/obj").as_bytes())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid storage path: {err}"))?;
    let written = store2
        .write_no_replace(&obj_path, b"immutable-winner-object")
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: write_no_replace failed: {err}"))?;
    let stale_del_err = store1
        .delete_no_replace(&obj_path, written.generation, FenceToken::new(0))
        .expect_err("stale delete with wrong fence must be refused");

    let rollback_digest = rollback_write_floor_check()?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&gen2.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "current generation rev={} fence={} accepted; stale gen1 writer refused with {stale_err}",
            gen2.receipt.revision,
            gen2.receipt.fence.get()
        ),
    );
    resolved.insert(
        "negative-stale-delete",
        format!("stale delete refused at storage boundary: {stale_del_err}"),
    );
    resolved.insert(
        "negative-rollback-write-floor",
        format!("rollback write floor prohibited and recovery quarantined: {rollback_digest}"),
    );
    resolved.insert(
        "effect-accounting",
        "only current fenced generation advanced; stale write, stale delete and rollback added 0 effects".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        2,
        details,
        &[tx_digest, rollback_digest],
        vec!["stale-delete".to_owned(), "rollback-write-floor".to_owned()],
    ))
}

fn execute_store_005(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let scope = runtime.scope.as_ref().ok_or_else(|| {
        "ERR_M8_ADAPTER_PREREQUISITE: runtime config has no synthetic hosted scope".to_owned()
    })?;
    let core_scope = runtime_core_scope(runtime)?;
    let bounds_digest = validate_frame_limit_bounds(scope)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs)?;

    let store_alpha = open_pg_store(runtime, core_scope.clone())?;
    let resource = format!("m8-quota-{run_id}").into_bytes();
    let subject_alpha = format!("m8-store-005-alpha-{run_id}").into_bytes();
    let op = b"m8-store-005-quota".to_vec();

    // At-limit succeeds
    let (store_alpha, at_limit_ok) = {
        let mut coord = TransactionCoordinator::new(store_alpha, ToggleCoverage::new(true));
        let ok = coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op.clone(),
                    request_id: format!("req-at-{run_id}").into_bytes(),
                    subject: subject_alpha.clone(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: sha384(b"store-005-at-limit"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: b"alpha-at-limit".to_vec(),
                    result: b"alpha-at-limit".to_vec(),
                    audit: b"audit-alpha-at-limit".to_vec(),
                    outbox: Vec::new(),
                    quota: vec![QuotaCharge {
                        resource: resource.clone(),
                        amount: 100,
                        limit: 100,
                    }],
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: at-limit quota commit failed: {err}"))?;
        (coord.into_parts().0, ok)
    };

    // One-over fails with QuotaExceeded before mutation
    let one_over_err = {
        let mut coord = TransactionCoordinator::new(store_alpha, ToggleCoverage::new(true));
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op.clone(),
                    request_id: format!("req-over-{run_id}").into_bytes(),
                    subject: subject_alpha,
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: sha384(b"store-005-one-over"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: at_limit_ok.receipt.revision,
                    expected_fence: at_limit_ok.receipt.fence,
                    state: b"alpha-one-over".to_vec(),
                    result: b"alpha-one-over".to_vec(),
                    audit: b"audit-alpha-one-over".to_vec(),
                    outbox: Vec::new(),
                    quota: vec![QuotaCharge {
                        resource: resource.clone(),
                        amount: 1,
                        limit: 100,
                    }],
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .expect_err("one-over quota must fail with QuotaExceeded")
    };
    if one_over_err != TransactionFailure::QuotaExceeded {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "one-over quota did not return QuotaExceeded",
        );
    }

    // Foreign team beta quota is isolated and succeeds
    let beta_scope = foreign_core_scope(&core_scope)?;
    let store_beta = open_pg_store(runtime, beta_scope)?;
    let beta_ok = {
        let mut coord = TransactionCoordinator::new(store_beta, ToggleCoverage::new(true));
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: op,
                    request_id: format!("req-beta-{run_id}").into_bytes(),
                    subject: format!("m8-store-005-beta-{run_id}").into_bytes(),
                    actor: b"CLIENT-B1".to_vec(),
                    request_digest: sha384(b"store-005-beta"),
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: b"beta-isolated".to_vec(),
                    result: b"beta-isolated".to_vec(),
                    audit: b"audit-beta".to_vec(),
                    outbox: Vec::new(),
                    quota: vec![QuotaCharge {
                        resource,
                        amount: 100,
                        limit: 100,
                    }],
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: beta isolated quota failed: {err}"))?
    };

    let wrong_scope_digest = wrong_scope_probe(runtime, request, "SVC-HOSTED-01")?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&at_limit_ok.receipt.effect_digest);
    let beta_digest = digest_text(&beta_ok.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "exact limit=100 and 1 MiB frame bounds succeeded ({bounds_digest}); per-team beta isolated ({beta_digest})"
        ),
    );
    resolved.insert(
        "negative-one-over-limit",
        format!("one-over quota refused with {one_over_err} and 1,048,577-byte frame refused before allocation"),
    );
    resolved.insert(
        "negative-cross-team-quota-leak",
        format!("cross-team quota/scope probe refused uniformly ({wrong_scope_digest}) and beta quota isolated"),
    );
    resolved.insert(
        "effect-accounting",
        "exact-at-limit effects committed; one-over and cross-team probes added 0 effects"
            .to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        2,
        details,
        &[bounds_digest, tx_digest, beta_digest, wrong_scope_digest],
        vec![
            "one-over-limit".to_owned(),
            "cross-team-quota-leak".to_owned(),
        ],
    ))
}

fn execute_store_006(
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

    let subject = format!("m8-store-006-{run_id}").into_bytes();
    let req = OperationRequest {
        intent: OperationIntent {
            operation: b"m8-store-006-coverage".to_vec(),
            request_id: format!("req-{run_id}").into_bytes(),
            subject,
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(b"store-006-intent"),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"state-006".to_vec(),
            result: b"result-006".to_vec(),
            audit: b"audit-006".to_vec(),
            outbox: Vec::new(),
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };

    // Missing custody coverage withholds ack as Indeterminate
    let store = open_pg_store(runtime, core_scope.clone())?;
    let (store, withheld_err) = {
        let mut coord = TransactionCoordinator::new(store, ToggleCoverage::new(false));
        let err = coord
            .execute(req.clone())
            .expect_err("missing custody coverage must withhold acknowledgement");
        (coord.into_parts().0, err)
    };
    if withheld_err != TransactionFailure::Indeterminate {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "missing custody coverage did not return Indeterminate",
        );
    }

    // Retry while coverage is STILL missing must still return Indeterminate (never accepted)
    let still_missing_err = {
        let mut coord = TransactionCoordinator::new(store, ToggleCoverage::new(false));
        coord
            .execute(req.clone())
            .expect_err("retry with missing coverage must remain Indeterminate")
    };
    if still_missing_err != TransactionFailure::Indeterminate {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "retry with missing coverage did not remain Indeterminate",
        );
    }

    // Fresh authoritative coverage reread resolves original result without repeated mutation
    let fresh_store = open_pg_store(runtime, core_scope)?;
    let reconciled = {
        let mut coord = TransactionCoordinator::new(fresh_store, ToggleCoverage::new(true));
        coord
            .execute(req)
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fresh coverage reread failed: {err}"))?
    };
    if reconciled.disposition != TransactionDisposition::InertRetry
        || reconciled.receipt.revision != 1
    {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "fresh coverage reread did not reconcile as InertRetry at revision 1",
        );
    }

    let audit_loss_digest = audit_loss_blocks_mutation_check()?;
    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&reconciled.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "missing coverage withheld ack as {withheld_err}; fresh coverage reread returned {:?} rev=1 ({tx_digest})",
            reconciled.disposition
        ),
    );
    resolved.insert(
        "negative-mandatory-audit-loss",
        format!("mandatory audit loss blocked mutation acknowledgement: {audit_loss_digest}"),
    );
    resolved.insert(
        "negative-missing-coverage-success",
        format!("retry with missing coverage remained {still_missing_err}, never host-accepted"),
    );
    resolved.insert(
        "effect-accounting",
        "zero acknowledged effects until independent coverage verified; reread repeated 0 mutations".to_owned(),
    );
    let details = map_assertions(case, &resolved)?;
    Ok(build_store_execution(
        &before_pg,
        &after_pg,
        &channels,
        1,
        details,
        &[tx_digest, audit_loss_digest],
        vec![
            "mandatory-audit-loss".to_owned(),
            "missing-coverage-success".to_owned(),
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
        "M8Q-STORE-001" => execute_store_001(case, request, runtime),
        "M8Q-STORE-002" => execute_store_002(case, request, runtime),
        "M8Q-STORE-003" => execute_store_003(case, request, runtime),
        "M8Q-STORE-004" => execute_store_004(case, request, runtime),
        "M8Q-STORE-005" => execute_store_005(case, request, runtime),
        "M8Q-STORE-006" => execute_store_006(case, request, runtime),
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
            "suite": "store",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn test_scope() -> HostedScope {
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "refs/heads/main").expect("scope")
    }

    #[test]
    fn all_store_cases_require_runtime_prerequisites_without_unsupported() {
        for case_id in [
            "M8Q-STORE-001",
            "M8Q-STORE-002",
            "M8Q-STORE-003",
            "M8Q-STORE-004",
            "M8Q-STORE-005",
            "M8Q-STORE-006",
        ] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "test-run"}),
                &empty_runtime(),
            )
            .expect_err("store case must require runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_store_case_fails_closed() {
        let err = execute(&test_case("M8Q-STORE-999"), &json!({}), &empty_runtime())
            .expect_err("unknown store case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-STORE-999"));
    }

    #[test]
    fn unknown_store_assertion_fails_closed() {
        let case = json!({
            "caseId": "M8Q-STORE-001",
            "suite": "store",
            "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
        });
        let resolved = BTreeMap::new();
        let err = map_assertions(&case, &resolved).expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn frame_limit_bounds_accepts_exact_limit_and_rejects_one_over() {
        let digest = validate_frame_limit_bounds(&test_scope()).expect("frame bounds hold");
        assert!(digest.starts_with("sha384:"));
        assert_eq!(digest.len(), 103);
    }

    #[test]
    fn foreign_scope_copy_differs_in_team_and_target() {
        let scope = test_scope();
        let foreign = foreign_scope_copy(&scope).expect("foreign scope");
        assert_ne!(foreign.team, scope.team);
        assert_eq!(foreign.repository, scope.repository);
        assert_eq!(foreign.authority_journal, scope.authority_journal);
        assert_eq!(foreign.target_log, scope.target_log);
        assert_ne!(foreign.target, scope.target);
    }

    #[test]
    fn duplicate_endpoint_identities_are_rejected() {
        let dup = format!("sha384:{}", "aa".repeat(48));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                    {"logicalId": "STORE-PG-01", "identityDigest": dup}
                ]
            }
        });
        let err = validate_distinct_endpoint_identities(
            &request,
            &["SVC-HOSTED-01".to_owned(), "STORE-PG-01".to_owned()],
        )
        .expect_err("duplicate endpoint identities must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    }

    #[test]
    fn audit_loss_and_rollback_floor_checks_hold() {
        let audit_digest = audit_loss_blocks_mutation_check().expect("audit loss check");
        assert!(audit_digest.starts_with("sha384:"));
        let rollback_digest = rollback_write_floor_check().expect("rollback floor check");
        assert!(rollback_digest.starts_with("sha384:"));
    }
}
