//! Disposable live-PostgreSQL prequalification for M8 STORE-003/STORE-006.
//!
//! This ignored test is opt-in because it requires the dedicated disposable
//! PostgreSQL fixture described by `scripts/m8-store-rollback-prequal.py`.
//! It uses real database transactions and row rereads; it is not qualification
//! evidence by itself and does not replace the final candidate W3 lane.

use std::env;
use std::fs;
use std::str::FromStr;
use std::thread;
use std::time::Duration;

use aws_lc_rs::digest;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{config::SslMode, Client, Config as PgConfig};
use postgres_native_tls::MakeTlsConnector;
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedCommitReceipt, FencedTransactionStore, OperationIntent, OperationRequest,
    QuotaCharge, TransactionCoordinator, TransactionCoverage, TransactionDisposition,
    TransactionFailure,
};
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use pqvcs_server_core::storage::FenceToken;
use serde_json::{json, Value};

const CONNECTION_ENV: &str = "PQVCS_M8_LIVE_PG_CONNECTION";
const ROOT_CERT_ENV: &str = "PQVCS_M8_LIVE_PG_ROOT_CERT";
const EVIDENCE_ENV: &str = "PQVCS_M8_LIVE_PG_EVIDENCE";
const RUN_ID_ENV: &str = "PQVCS_M8_LIVE_PG_RUN_ID";
const REVISION_ENV: &str = "PQVCS_M8_LIVE_PG_SOURCE_REVISION";

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let hash = digest::digest(&digest::SHA384, bytes);
    let mut out = [0; 48];
    out.copy_from_slice(hash.as_ref());
    out
}

fn scope() -> HostedScope {
    HostedScope::new(
        [0x53; 16],
        HostedRepositoryIdentity::new(
            [0x54; 16],
            1,
            b"m8-prequal-authority".to_vec(),
            b"m8-prequal-target".to_vec(),
        )
        .expect("synthetic repository identity"),
        [0x55; 16],
        [0x56; 16],
        b"refs/heads/main".to_vec(),
    )
    .expect("synthetic hosted scope")
}

fn scope_key(scope: &HostedScope) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    preimage.extend_from_slice(&scope.encode_vec().expect("scope encoding"));
    sha384(&preimage)
}

fn connection_string() -> String {
    env::var(CONNECTION_ENV).expect("live PostgreSQL connection env must be set by the harness")
}

fn root_certificate() -> Vec<u8> {
    fs::read(env::var(ROOT_CERT_ENV).expect("live PostgreSQL root certificate env must be set"))
        .expect("read live PostgreSQL root certificate")
}

fn tls_connector() -> TlsConnector {
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    builder.add_root_certificate(
        Certificate::from_pem(&root_certificate()).expect("parse PostgreSQL root certificate"),
    );
    builder.build().expect("build PostgreSQL TLS connector")
}

fn connect() -> Client {
    let mut config = PgConfig::from_str(&connection_string()).expect("parse PostgreSQL connection");
    config
        .ssl_mode(SslMode::Require)
        .connect_timeout(Duration::from_secs(5))
        .application_name("m8-store-rollback-prequal");
    config
        .connect(MakeTlsConnector::new(tls_connector()))
        .expect("connect to disposable PostgreSQL")
}

fn pg_store() -> PgHostedStore {
    let config = StoreConfig::new(connection_string())
        .expect("store config")
        .with_root_certificate_pem(root_certificate());
    PgHostedStore::new(config, scope()).expect("scope-bound PostgreSQL store")
}

fn pg_store_with_ttl(ttl: Duration) -> PgHostedStore {
    let config = StoreConfig::new(connection_string())
        .expect("store config")
        .with_root_certificate_pem(root_certificate())
        .with_pending_reservation_ttl(ttl)
        .expect("valid pending reservation ttl");
    PgHostedStore::new(config, scope()).expect("scope-bound PostgreSQL store")
}

struct FixedCoverage(bool);

impl TransactionCoverage for FixedCoverage {
    fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
        Ok(self.0)
    }
}

fn operation_request(run_id: &str, case: &str) -> OperationRequest {
    let label = format!("{case}-{run_id}");
    OperationRequest {
        intent: OperationIntent {
            operation: format!("m8q-{case}-prequal").into_bytes(),
            request_id: format!("req-{label}").into_bytes(),
            subject: format!("subject-{label}").into_bytes(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(format!("request-{label}").as_bytes()),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: format!("state-{label}").into_bytes(),
            result: format!("result-{label}").into_bytes(),
            audit: format!("audit-{label}").into_bytes(),
            outbox: vec![format!("outbox-{label}").into_bytes()],
            quota: vec![QuotaCharge {
                resource: b"write".to_vec(),
                amount: 1,
                limit: 2,
            }],
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    }
}

fn baseline_request(run_id: &str, subject: &[u8]) -> OperationRequest {
    let label = format!("store-003-baseline-{run_id}");
    OperationRequest {
        intent: OperationIntent {
            operation: b"m8q-store-003-baseline".to_vec(),
            request_id: format!("req-{label}").into_bytes(),
            subject: subject.to_vec(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: sha384(format!("request-{label}").as_bytes()),
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: format!("state-{label}").into_bytes(),
            result: format!("result-{label}").into_bytes(),
            audit: format!("audit-{label}").into_bytes(),
            outbox: vec![format!("outbox-{label}").into_bytes()],
            quota: vec![QuotaCharge {
                resource: b"write".to_vec(),
                amount: 1,
                limit: 2,
            }],
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    }
}

fn decode_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("u64 bytea"))
}

fn digest_hex(bytes: &[u8]) -> String {
    hex::encode(sha384(bytes))
}

fn snapshot(
    client: &mut Client,
    scope_key: &[u8; 48],
    subject: &[u8],
    operation: &[u8],
    request_id: &[u8],
) -> Value {
    let state_rows = client
        .query(
            "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2 ORDER BY subject",
            &[&&scope_key[..], &subject],
        )
        .expect("read state rows");
    let state: Vec<Value> = state_rows
        .iter()
        .map(|row| {
            let revision: Vec<u8> = row.get(0);
            let fence: Vec<u8> = row.get(1);
            let bytes: Vec<u8> = row.get(2);
            json!({
                "revision": decode_u64(&revision),
                "fence": decode_u64(&fence),
                "stateSha384": digest_hex(&bytes),
            })
        })
        .collect();

    let audit_rows = client
        .query(
            "SELECT audit_id,payload FROM pqvcs_hosted_store.audit WHERE scope_key=$1 AND subject=$2 ORDER BY audit_id",
            &[&&scope_key[..], &subject],
        )
        .expect("read audit rows");
    let audit: Vec<Value> = audit_rows
        .iter()
        .map(|row| {
            let payload: Vec<u8> = row.get(1);
            json!({
                "auditId": row.get::<_, i64>(0),
                "payloadSha384": digest_hex(&payload),
            })
        })
        .collect();

    let outbox_rows = client
        .query(
            "SELECT outbox_id,payload,delivered FROM pqvcs_hosted_store.outbox WHERE scope_key=$1 AND subject=$2 ORDER BY outbox_id",
            &[&&scope_key[..], &subject],
        )
        .expect("read outbox rows");
    let outbox: Vec<Value> = outbox_rows
        .iter()
        .map(|row| {
            let payload: Vec<u8> = row.get(1);
            json!({
                "outboxId": row.get::<_, i64>(0),
                "payloadSha384": digest_hex(&payload),
                "delivered": row.get::<_, bool>(2),
            })
        })
        .collect();

    let intent_rows = client
        .query(
            "SELECT status,result,revision,fence,effect_digest FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3",
            &[&&scope_key[..], &operation, &request_id],
        )
        .expect("read transaction intent rows");
    let intents: Vec<Value> = intent_rows
        .iter()
        .map(|row| {
            let result: Option<Vec<u8>> = row.get(1);
            let effect: Option<Vec<u8>> = row.get(4);
            json!({
                "status": row.get::<_, i16>(0),
                "resultSha384": result.as_deref().map(digest_hex),
                "revision": row.get::<_, Option<i64>>(2),
                "fence": row.get::<_, Option<i64>>(3),
                "effectSha384": effect.map(hex::encode),
            })
        })
        .collect();

    let quota_rows = client
        .query(
            "SELECT resource,used FROM pqvcs_hosted_store.tx_quota WHERE scope_key=$1 AND subject=$2 ORDER BY resource",
            &[&&scope_key[..], &subject],
        )
        .expect("read quota rows");
    let quota: Vec<Value> = quota_rows
        .iter()
        .map(|row| {
            let resource: Vec<u8> = row.get(0);
            json!({
                "resourceSha384": digest_hex(&resource),
                "used": row.get::<_, i64>(1),
            })
        })
        .collect();

    let journal_rows = client
        .query(
            "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 ORDER BY sequence",
            &[&&scope_key[..], &subject],
        )
        .expect("read journal rows");
    let journal: Vec<Value> = journal_rows
        .iter()
        .map(|row| {
            let sequence: Vec<u8> = row.get(0);
            let payload: Vec<u8> = row.get(1);
            json!({
                "sequence": decode_u64(&sequence),
                "payloadSha384": digest_hex(&payload),
            })
        })
        .collect();

    let fence_sequence = client
        .query_one(
            "SELECT last_value,is_called FROM pqvcs_hosted_store.fence_seq",
            &[],
        )
        .expect("read fence sequence");

    json!({
        "state": {"rowCount": state.len(), "rows": state},
        "journal": {"rowCount": journal.len(), "rows": journal},
        "audit": {"rowCount": audit.len(), "rows": audit},
        "outbox": {"rowCount": outbox.len(), "rows": outbox},
        "intent": {"rowCount": intents.len(), "rows": intents},
        "quota": {"rowCount": quota.len(), "rows": quota},
        "fenceSequence": {
            "lastValue": fence_sequence.get::<_, i64>(0),
            "isCalled": fence_sequence.get::<_, bool>(1),
        },
    })
}

fn row_count(snapshot: &Value, table: &str) -> u64 {
    snapshot[table]["rowCount"].as_u64().expect("row count")
}

fn assert_business_effect_count(snapshot: &Value, expected: u64) {
    for table in ["state", "audit", "outbox", "quota"] {
        assert_eq!(
            row_count(snapshot, table),
            expected,
            "{table} count must reflect committed business effects"
        );
    }
}

fn assert_no_target_intent(snapshot: &Value) {
    assert_eq!(row_count(snapshot, "intent"), 0);
}

fn assert_committed_target_intent(snapshot: &Value, revision: i64) {
    assert_eq!(row_count(snapshot, "intent"), 1);
    let intent = snapshot["intent"]["rows"].as_array().expect("intent rows")[0].clone();
    assert_eq!(intent["status"].as_i64(), Some(1));
    assert_eq!(intent["revision"].as_i64(), Some(revision));
    assert!(!intent["resultSha384"].is_null());
    assert!(!intent["effectSha384"].is_null());
}

fn assert_retry_added_one_effect(snapshot: &Value) {
    assert_eq!(row_count(snapshot, "state"), 1);
    assert_eq!(row_count(snapshot, "audit"), 2);
    assert_eq!(row_count(snapshot, "outbox"), 2);
    assert_eq!(row_count(snapshot, "quota"), 1);
    let state = snapshot["state"]["rows"].as_array().expect("state rows")[0].clone();
    assert_eq!(state["revision"].as_i64(), Some(2));
    let quota = snapshot["quota"]["rows"].as_array().expect("quota rows")[0].clone();
    assert_eq!(quota["used"].as_i64(), Some(2));
    assert_committed_target_intent(snapshot, 2);
}

fn assert_one_committed_effect(snapshot: &Value) {
    for table in ["state", "audit", "outbox", "quota", "intent"] {
        assert_eq!(row_count(snapshot, table), 1, "{table} must have one row");
    }
    let intent = snapshot["intent"]["rows"].as_array().expect("intent rows")[0].clone();
    assert_eq!(intent["status"].as_i64(), Some(1));
    assert_eq!(intent["revision"].as_i64(), Some(1));
    assert!(!intent["resultSha384"].is_null());
    assert!(!intent["effectSha384"].is_null());
}

fn same_durable_effects(left: &Value, right: &Value) -> bool {
    ["state", "audit", "outbox", "quota", "intent"]
        .iter()
        .all(|table| left[table] == right[table])
}

fn same_business_effects(left: &Value, right: &Value) -> bool {
    ["state", "audit", "outbox", "quota"]
        .iter()
        .all(|table| left[table] == right[table])
}

fn install_audit_failure_trigger(client: &mut Client) {
    client
        .batch_execute(
            r#"
CREATE OR REPLACE FUNCTION pqvcs_hosted_store.m8_prequal_fail_audit_insert()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'm8 prequal injected audit insert failure';
    RETURN NEW;
END;
$$;
CREATE TRIGGER m8_prequal_fail_audit_insert
BEFORE INSERT ON pqvcs_hosted_store.audit
FOR EACH ROW EXECUTE FUNCTION pqvcs_hosted_store.m8_prequal_fail_audit_insert();
"#,
        )
        .expect("install audit failure trigger");
}

fn drop_audit_failure_trigger(client: &mut Client) {
    client
        .batch_execute(
            "DROP TRIGGER IF EXISTS m8_prequal_fail_audit_insert ON pqvcs_hosted_store.audit;\
             DROP FUNCTION IF EXISTS pqvcs_hosted_store.m8_prequal_fail_audit_insert();",
        )
        .expect("drop audit failure trigger");
}

#[test]
#[ignore = "requires the dedicated disposable PostgreSQL harness"]
fn store003_rollback_and_store006_unacknowledged_commit_are_distinguished() {
    let run_id = env::var(RUN_ID_ENV).unwrap_or_else(|_| "local".to_owned());
    assert!(
        !run_id.is_empty()
            && run_id.len() <= 64
            && run_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "run id must be bounded alphanumeric/hyphen text"
    );
    let source_revision = env::var(REVISION_ENV).unwrap_or_else(|_| "unknown".to_owned());
    let evidence_path = env::var(EVIDENCE_ENV).expect("evidence output path env must be set");
    let scope = scope();
    let scope_key = scope_key(&scope);

    let schema_store = pg_store();
    schema_store.install_schema().expect("install schema");
    let tls = pg_store()
        .reread_tls_session()
        .expect("reread TLS session facts");
    assert_eq!(tls.protocol_version, "TLSv1.3");

    let mut evidence = json!({
        "schema": "pqvcs/m8-store-rollback-prequal-evidence/v1",
        "sourceRevision": source_revision,
        "runId": run_id,
        "database": "dedicated disposable podman PostgreSQL primary with synchronous standby",
        "tlsSession": {
            "ssl": tls.ssl,
            "protocolVersion": tls.protocol_version,
            "cipher": tls.cipher,
        },
        "cases": {},
    });

    let mut request003 = operation_request(&run_id, "store-003");
    let baseline003 = baseline_request(&run_id, &request003.intent.subject);
    let baseline = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(baseline003)
            .expect("baseline save must commit before fault injection")
    };
    assert_eq!(baseline.disposition, TransactionDisposition::Accepted);
    assert_eq!(baseline.receipt.revision, 1);
    request003.commit.expected_revision = baseline.receipt.revision;
    request003.commit.expected_fence = baseline.receipt.fence;

    let mut direct = connect();
    let before_fault = snapshot(
        &mut direct,
        &scope_key,
        &request003.intent.subject,
        &request003.intent.operation,
        &request003.intent.request_id,
    );
    assert_business_effect_count(&before_fault, 1);
    assert_eq!(row_count(&before_fault, "intent"), 0);

    install_audit_failure_trigger(&mut connect());
    let rollback_error = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(request003.clone())
            .expect_err("injected pre-commit audit failure must not succeed")
    };
    assert_eq!(rollback_error, TransactionFailure::Indeterminate);
    let after_rollback = snapshot(
        &mut direct,
        &scope_key,
        &request003.intent.subject,
        &request003.intent.operation,
        &request003.intent.request_id,
    );
    assert_business_effect_count(&after_rollback, 1);
    assert!(same_business_effects(&before_fault, &after_rollback));
    assert_no_target_intent(&after_rollback);
    drop_audit_failure_trigger(&mut direct);

    let retry003 = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(request003.clone())
            .expect("normal retry after rollback must save")
    };
    assert_eq!(retry003.disposition, TransactionDisposition::Accepted);
    assert_eq!(retry003.receipt.revision, 2);
    let after_retry003 = snapshot(
        &mut direct,
        &scope_key,
        &request003.intent.subject,
        &request003.intent.operation,
        &request003.intent.request_id,
    );
    assert_retry_added_one_effect(&after_retry003);
    evidence["cases"]["M8Q-STORE-003"] = json!({
        "fault": "BEFORE INSERT audit trigger raised a real PostgreSQL error after state, intent, quota and audit write ordering had begun but before COMMIT",
        "baselineOutcome": format!("{:?}", baseline.disposition),
        "beforeFailedWrite": before_fault,
        "firstOutcome": rollback_error.to_string(),
        "afterFailedWrite": after_rollback,
        "normalRetryOutcome": format!("{:?}", retry003.disposition),
        "afterNormalRetry": after_retry003,
        "distinction": "first outcome was conservative indeterminacy while row evidence proves rollback: pre-existing state/audit/outbox/quota rows were byte-digest unchanged, no partial target effects appeared, and the rolled-back pending reservation was released; the normal retry then advanced revision 1 to 2 exactly once",
    });

    // D2: an abandoned failed request must not permanently lock out future
    // requests on the same (operation, subject).
    let abandoned = operation_request(&run_id, "store-003-abandoned");
    let mut next_same_subject = operation_request(&run_id, "store-003-next");
    next_same_subject.intent.operation = abandoned.intent.operation.clone();
    next_same_subject.intent.subject = abandoned.intent.subject.clone();

    install_audit_failure_trigger(&mut connect());
    let abandoned_err = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(abandoned.clone())
            .expect_err("injected audit failure for abandoned request must not succeed")
    };
    assert_eq!(abandoned_err, TransactionFailure::Indeterminate);
    drop_audit_failure_trigger(&mut direct);

    let after_abandoned = snapshot(
        &mut direct,
        &scope_key,
        &abandoned.intent.subject,
        &abandoned.intent.operation,
        &abandoned.intent.request_id,
    );
    assert_business_effect_count(&after_abandoned, 0);
    assert_no_target_intent(&after_abandoned);

    let next_succeeded = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(next_same_subject.clone())
            .expect("new request on same (operation, subject) must succeed without retrying abandoned request")
    };
    assert_eq!(next_succeeded.disposition, TransactionDisposition::Accepted);
    assert_eq!(next_succeeded.receipt.revision, 1);

    // D2 TTL fallback: a reservation orphaned before commit_operation blocks
    // foreign requests while unexpired, then is reaped after TTL expiry.
    let orphaned = operation_request(&run_id, "store-003-orphaned");
    let mut foreign = operation_request(&run_id, "store-003-after-ttl");
    foreign.intent.operation = orphaned.intent.operation.clone();
    foreign.intent.subject = orphaned.intent.subject.clone();
    pg_store()
        .reserve_operation(&orphaned.intent, &orphaned.commit)
        .expect("seed orphaned pending reservation");
    let blocked = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator.execute(foreign.clone())
    };
    assert_eq!(
        blocked,
        Err(TransactionFailure::Conflict("durable coordinates changed"))
    );
    thread::sleep(Duration::from_millis(80));
    let reaped = {
        let mut coordinator = TransactionCoordinator::new(
            pg_store_with_ttl(Duration::from_millis(50)),
            FixedCoverage(true),
        );
        coordinator
            .execute(foreign)
            .expect("expired orphaned reservation must be reaped")
    };
    assert_eq!(reaped.disposition, TransactionDisposition::Accepted);
    assert_eq!(reaped.receipt.revision, 1);

    let request006 = operation_request(&run_id, "store-006");
    let withheld = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(false));
        coordinator
            .execute(request006.clone())
            .expect_err("missing coverage must withhold acknowledgement")
    };
    assert_eq!(withheld, TransactionFailure::Indeterminate);
    let committed_unacknowledged = snapshot(
        &mut direct,
        &scope_key,
        &request006.intent.subject,
        &request006.intent.operation,
        &request006.intent.request_id,
    );
    assert_one_committed_effect(&committed_unacknowledged);

    let still_withheld = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(false));
        coordinator
            .execute(request006.clone())
            .expect_err("retry without coverage must remain unacknowledged")
    };
    assert_eq!(still_withheld, TransactionFailure::Indeterminate);
    let after_still_withheld = snapshot(
        &mut direct,
        &scope_key,
        &request006.intent.subject,
        &request006.intent.operation,
        &request006.intent.request_id,
    );
    assert!(same_durable_effects(
        &committed_unacknowledged,
        &after_still_withheld
    ));

    let reconciled = {
        let mut coordinator = TransactionCoordinator::new(pg_store(), FixedCoverage(true));
        coordinator
            .execute(request006.clone())
            .expect("covered exact retry must reconcile")
    };
    assert_eq!(reconciled.disposition, TransactionDisposition::InertRetry);
    assert_eq!(reconciled.receipt.revision, 1);
    let after_reconcile006 = snapshot(
        &mut direct,
        &scope_key,
        &request006.intent.subject,
        &request006.intent.operation,
        &request006.intent.request_id,
    );
    assert!(same_durable_effects(
        &committed_unacknowledged,
        &after_reconcile006
    ));
    evidence["cases"]["M8Q-STORE-006"] = json!({
        "fault": "independent coverage port returned false after the real PostgreSQL commit",
        "firstOutcome": withheld.to_string(),
        "afterFirstOutcome": committed_unacknowledged,
        "retryWithoutCoverageOutcome": still_withheld.to_string(),
        "afterRetryWithoutCoverage": after_still_withheld,
        "coveredRetryOutcome": format!("{:?}", reconciled.disposition),
        "afterCoveredRetry": after_reconcile006,
        "distinction": "unlike STORE-003 rollback, row evidence shows the first write committed once (state/audit/outbox/quota present and tx_intents.status=1) but remained unacknowledged; retries added zero effects",
    });

    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&evidence).expect("encode evidence"),
    )
    .expect("write database evidence JSON");
}
