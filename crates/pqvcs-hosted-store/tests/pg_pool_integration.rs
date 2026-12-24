//! Live TLS PostgreSQL HA integration, regression, and benchmark tests for
//! bounded connection pooling, cached replication probes, and batched SQL.
//!
//! Run against a live TLSv1.3 PostgreSQL primary + synchronous standby cluster:
//! ```text
//! PQVCS_TEST_PG_URL="host=127.0.0.1 port=55432 user=pqvcs password=pqvcspass dbname=pqvcs" \
//! PQVCS_TEST_PG_STANDBY_URL="host=127.0.0.1 port=55433 user=pqvcs password=pqvcspass dbname=pqvcs" \
//! PQVCS_TEST_PG_CA_PEM="/tmp/pg_ha_test/certs/ca.crt" \
//! cargo test --locked -p pqvcs-hosted-store --test pg_pool_integration -- --ignored --nocapture --test-threads=1
//! ```

use std::env;
use std::fs;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{config::SslMode, Client, Config as PgConfig};
use postgres_native_tls::MakeTlsConnector;
use pqvcs_hosted_store::recovery::{
    recovery_genesis, CustodyReceipt, RecoveryStore, SafetyFloor, SafetyFloors, SealedJournalEntry,
    WrappedRecoveryKey,
};
use pqvcs_hosted_store::transaction::{
    CommitInput, FencedTransactionStore, ImmutableObject, OperationIntent, QuotaCharge,
    MAX_QUOTA_CHARGES, MAX_TRANSACTION_OBJECTS,
};
use pqvcs_hosted_store::{
    HostedStateStore, PendingResolution, PgHostedStore, StoreConfig, MAX_OUTBOX_ITEMS,
};
use pqvcs_server_error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let hash = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(hash.as_ref());
    out
}

fn pg_url() -> String {
    env::var("PQVCS_TEST_PG_URL").expect("PQVCS_TEST_PG_URL must be set for ignored PG tests")
}

fn pg_standby_url() -> String {
    env::var("PQVCS_TEST_PG_STANDBY_URL")
        .expect("PQVCS_TEST_PG_STANDBY_URL must be set for ignored PG tests")
}

fn ca_pem() -> Vec<u8> {
    let path = env::var("PQVCS_TEST_PG_CA_PEM")
        .expect("PQVCS_TEST_PG_CA_PEM must be set for ignored PG tests");
    fs::read(path).expect("readable CA PEM")
}

fn unique_scope(seed: u8) -> HostedScope {
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let mut team = [seed; 16];
    team.copy_from_slice(&now_nanos.to_be_bytes());
    let repo = HostedRepositoryIdentity::new(
        [seed.wrapping_add(1); 16],
        1,
        b"sha-384".to_vec(),
        b"ml-dsa-65".to_vec(),
    )
    .expect("valid repo");
    HostedScope::new(
        team,
        repo,
        [seed.wrapping_add(2); 16],
        [seed.wrapping_add(3); 16],
        format!("main-{seed}-{now_nanos}").into_bytes(),
    )
    .expect("valid scope")
}

fn admin_client(url: &str, pem: &[u8]) -> Client {
    let mut cfg: PgConfig = url.parse().expect("valid pg url");
    cfg.ssl_mode(SslMode::Require)
        .application_name("pqvcs-test-admin");
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    builder.add_root_certificate(Certificate::from_pem(pem).expect("valid CA PEM"));
    let tls = MakeTlsConnector::new(builder.build().expect("tls connector"));
    cfg.connect(tls).expect("admin pg connect")
}

fn build_store(url: &str, pem: Vec<u8>, scope: HostedScope, max_size: usize) -> PgHostedStore {
    let cfg = StoreConfig::new(url)
        .expect("valid store config")
        .with_root_certificate_pem(pem)
        .with_pool_max_size(max_size)
        .expect("valid pool max size")
        .with_probe_cache_ttl(Duration::from_secs(5));
    PgHostedStore::new(cfg, scope).expect("valid PgHostedStore")
}

fn percentile_ms(samples: &[Duration], pct: usize) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort();
    let idx = ((sorted.len() * pct).saturating_sub(1)) / 100;
    sorted[idx.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn steady_state_hosted_state_fenced_tx_and_recovery_reuse_pooled_connections() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(11);
    let mut store = build_store(&url, pem.clone(), scope.clone(), 4);
    store.install_schema().expect("install schema");

    // 1. Warm up the pool with one initial durable control-plane write sequence.
    let subject = b"control-plane/subject";
    let op = b"control-plane-op";
    let req0 = b"req-warmup";
    let dig0 = sha384(req0);
    assert_eq!(
        store.resolve(op, req0).expect("resolve"),
        PendingResolution::Absent
    );
    store
        .reserve_pending(op, req0, subject, dig0)
        .expect("reserve");
    let commit0 = store
        .commit(
            subject,
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"state-v1",
            b"audit-v1",
            &[],
        )
        .expect("commit");
    store
        .complete_pending(op, req0, dig0, b"res-v1", b"audit-done-v1", &[])
        .expect("complete");

    // Warmed pool should have opened at most 2 connections (writer + independent verifier).
    let after_warmup = store.pool_stats();
    assert!(
        after_warmup.connections_opened <= 2,
        "expected <= 2 warm connections, got {}",
        after_warmup.connections_opened
    );

    // 2. Steady-state HostedStateStore control-plane write sequence:
    //    must open 0 new TLS connections and execute <= 16 SQL round-trips.
    let req1 = b"req-steady-1";
    let dig1 = sha384(req1);
    let before = store.pool_stats();
    assert_eq!(
        store.resolve(op, req1).expect("resolve"),
        PendingResolution::Absent
    );
    store
        .reserve_pending(op, req1, subject, dig1)
        .expect("reserve");
    let commit1 = store
        .commit(
            subject,
            commit0.revision,
            commit0.fence,
            FenceToken::new(2),
            b"state-v2",
            b"audit-v2",
            &[],
        )
        .expect("commit");
    store
        .complete_pending(op, req1, dig1, b"res-v2", b"audit-done-v2", &[])
        .expect("complete");
    let after_cp = store.pool_stats();

    let cp_new_conns = after_cp.connections_opened - before.connections_opened;
    let cp_sql_rts = after_cp.sql_round_trips - before.sql_round_trips;
    assert_eq!(
        cp_new_conns, 0,
        "steady-state control-plane write opened new connections"
    );
    assert!(
        cp_sql_rts <= 16,
        "expected <= 16 SQL round-trips for steady-state control-plane write, got {cp_sql_rts}"
    );
    assert!(
        after_cp.pool_reuses > before.pool_reuses,
        "expected pooled connection reuses"
    );

    // Check pg_stat_activity bounded connection count.
    let mut admin = admin_client(&url, &pem);
    let active_pg_conns: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pqvcs-hosted-store'",
            &[],
        )
        .expect("pg_stat_activity")
        .get(0);
    assert!(
        active_pg_conns <= 4,
        "expected <= pool_max_size (4) PG connections, saw {active_pg_conns}"
    );

    // 3. Steady-state FencedTransactionStore write reuses pooled connections.
    let before_tx = store.pool_stats();
    let intent = OperationIntent {
        operation: b"fenced-op".to_vec(),
        request_id: b"fenced-req-1".to_vec(),
        subject: subject.to_vec(),
        actor: b"actor-1".to_vec(),
        request_digest: sha384(b"fenced-req-1"),
    };
    let obj_path = StoragePath::parse(b"tx/obj-1").expect("path");
    let obj = ImmutableObject {
        path: obj_path.clone(),
        bytes: b"immutable-payload-1".to_vec(),
    };
    let tx_commit = CommitInput {
        expected_revision: commit1.revision,
        expected_fence: commit1.fence,
        state: b"state-v3".to_vec(),
        result: b"tx-result-1".to_vec(),
        audit: b"tx-audit-1".to_vec(),
        outbox: vec![b"tx-outbox-1".to_vec()],
        quota: vec![QuotaCharge {
            resource: b"writes".to_vec(),
            amount: 1,
            limit: 100,
        }],
        journal_entry: None,
        journal_backfill: Vec::new(),
    };
    store
        .reserve_operation(&intent, &tx_commit)
        .expect("reserve_operation");
    store
        .write_no_replace(&obj.path, &obj.bytes)
        .expect("write_no_replace");
    let receipt = store
        .commit_operation(&intent, &[obj], &tx_commit)
        .expect("commit_operation");
    assert_eq!(receipt.revision, commit1.revision + 1);
    let after_tx = store.pool_stats();
    assert_eq!(
        after_tx.connections_opened - before_tx.connections_opened,
        0,
        "steady-state FencedTransactionStore write should open 0 new connections"
    );

    // 4. Steady-state RecoveryStore writes reuse pooled connections.
    let before_rec = store.pool_stats();
    let head0 = store
        .recovery_journal_head()
        .expect("recovery_journal_head");
    assert_eq!(head0.sequence, 0);
    let mut scope_preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    scope_preimage.extend_from_slice(&scope.encode_vec().expect("encode scope"));
    let scope_key = sha384(&scope_preimage);
    assert_eq!(head0.hash, recovery_genesis(&scope_key));

    let mk_floor = |seed: u8| SafetyFloor {
        revision: 1,
        digest: sha384(&[seed]),
    };
    let mut entry = SealedJournalEntry {
        scope: scope_key,
        sequence: 1,
        key_version: 1,
        previous_hash: head0.hash,
        floors: SafetyFloors {
            policy: mk_floor(1),
            roster: mk_floor(2),
            publication: mk_floor(3),
            writer_fence: mk_floor(4),
            deletion: mk_floor(5),
            revocation: mk_floor(6),
            cancellation: mk_floor(7),
        },
        ciphertext: b"sealed-ciphertext".to_vec(),
        entry_hash: [0u8; 48],
    };
    entry.entry_hash = sha384(&entry.canonical_bytes());
    let custody_receipt = CustodyReceipt::new(b"custody-receipt-1".to_vec()).expect("receipt");
    let head1 = store
        .append_recovery_journal(&entry, &custody_receipt)
        .expect("append_recovery_journal");
    assert_eq!(head1.sequence, 1);

    let key = WrappedRecoveryKey {
        scope: scope_key,
        version: 1,
        previous_version: 0,
        wrapped_key: vec![0xAA; 32],
        custody_receipt: b"key-custody-1".to_vec(),
    };
    store
        .record_recovery_key_rotation(&key)
        .expect("record_recovery_key_rotation");
    let restore_fence = store
        .begin_quarantine_restore(b"restore-1", &[0x99; 48])
        .expect("begin_quarantine_restore");
    assert!(restore_fence > 0);

    let after_rec = store.pool_stats();
    assert_eq!(
        after_rec.connections_opened - before_rec.connections_opened,
        0,
        "steady-state RecoveryStore writes should open 0 new connections"
    );

    // 5. Requirement 8: probe_tls_endpoint and reread_tls_session open fresh connections
    //    without touching the pool.
    let before_tls = store.pool_stats();
    let endpoint_obs = store.probe_tls_endpoint().expect("probe_tls_endpoint");
    assert_ne!(endpoint_obs.leaf_digest, [0u8; 48]);
    let session_obs = store.reread_tls_session().expect("reread_tls_session");
    assert!(session_obs.ssl);
    assert_eq!(session_obs.protocol_version, "TLSv1.3");
    let after_tls = store.pool_stats();
    assert_eq!(
        after_tls.pool_checkouts, before_tls.pool_checkouts,
        "TLS audit diagnostics must not check out pooled connections"
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn batched_fenced_transaction_preserves_ordering_digests_and_conflict_errors() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(22);
    let mut store = build_store(&url, pem.clone(), scope.clone(), 4);
    store.install_schema().expect("install schema");

    // Stage MAX_TRANSACTION_OBJECTS (64) objects in reverse order.
    let mut objects = Vec::with_capacity(MAX_TRANSACTION_OBJECTS);
    for i in (0..MAX_TRANSACTION_OBJECTS).rev() {
        let path = StoragePath::parse(format!("batch/obj-{i:03}").as_bytes()).expect("path");
        let bytes = format!("object-payload-{i:03}").into_bytes();
        store
            .write_no_replace(&path, &bytes)
            .expect("write_no_replace");
        objects.push(ImmutableObject { path, bytes });
    }

    // Build MAX_QUOTA_CHARGES (64) in reverse order.
    let mut quota = Vec::with_capacity(MAX_QUOTA_CHARGES);
    for i in (0..MAX_QUOTA_CHARGES).rev() {
        quota.push(QuotaCharge {
            resource: format!("res-{i:03}").into_bytes(),
            amount: (i as u64) + 1,
            limit: (i as u64) + 10,
        });
    }

    // Build MAX_OUTBOX_ITEMS (256) with distinct ordered payloads.
    let mut outbox = Vec::with_capacity(MAX_OUTBOX_ITEMS);
    for i in 0..MAX_OUTBOX_ITEMS {
        outbox.push(format!("outbox-item-{i:04}").into_bytes());
    }

    let intent = OperationIntent {
        operation: b"batch-op".to_vec(),
        request_id: b"batch-req-max".to_vec(),
        subject: b"batch-subject".to_vec(),
        actor: b"batch-actor".to_vec(),
        request_digest: sha384(b"batch-req-max"),
    };
    let commit = CommitInput {
        expected_revision: 0,
        expected_fence: FenceToken::new(0),
        state: b"batch-state-v1".to_vec(),
        result: b"batch-result-v1".to_vec(),
        audit: b"batch-audit-v1".to_vec(),
        outbox: outbox.clone(),
        quota: quota.clone(),
        journal_entry: None,
        journal_backfill: Vec::new(),
    };

    store
        .reserve_operation(&intent, &commit)
        .expect("reserve max-size op");

    let before_commit = store.pool_stats();
    let receipt = store
        .commit_operation(&intent, &objects, &commit)
        .expect("commit max-size op");
    let after_commit = store.pool_stats();

    let commit_sql_rts = after_commit.sql_round_trips - before_commit.sql_round_trips;
    assert!(
        commit_sql_rts <= 25,
        "expected constant batched SQL round-trips (<=25) at max limits (64 obj / 64 quota / 256 outbox), got {commit_sql_rts}"
    );
    assert_eq!(receipt.revision, 1);
    assert_eq!(receipt.state_digest, sha384(&commit.state));
    assert_eq!(receipt.audit_digest, sha384(&commit.audit));

    // Verify exact outbox ordering persisted in PostgreSQL.
    let mut scope_preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    scope_preimage.extend_from_slice(&scope.encode_vec().expect("encode scope"));
    let scope_key = sha384(&scope_preimage);
    let mut admin = admin_client(&url, &pem);
    let persisted_outbox: Vec<Vec<u8>> = admin
        .query(
            "SELECT payload FROM pqvcs_hosted_store.outbox WHERE scope_key=$1 AND subject=$2 ORDER BY outbox_id",
            &[&&scope_key[..], &intent.subject],
        )
        .expect("query outbox")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        persisted_outbox, outbox,
        "outbox insertion order must be exact"
    );

    // Verify conflict error codes:
    // 1. Re-committing already committed intent -> AlreadyExists.
    assert_eq!(
        store.commit_operation(&intent, &objects, &commit),
        Err(StorageFailure::AlreadyExists)
    );

    // 2. Quota exceeded on one of multiple resources rolls back with exact error code.
    let intent_quota = OperationIntent {
        operation: b"batch-op".to_vec(),
        request_id: b"batch-req-quota-fail".to_vec(),
        subject: b"batch-subject".to_vec(),
        actor: b"batch-actor".to_vec(),
        request_digest: sha384(b"batch-req-quota-fail"),
    };
    let mut over_quota = quota.clone();
    // res-000 already used 1 with limit 10; charging 10 pushes it to 11 > 10.
    over_quota.last_mut().expect("last").amount = 10;
    let commit_over = CommitInput {
        expected_revision: receipt.revision,
        expected_fence: receipt.fence,
        state: b"batch-state-v2".to_vec(),
        result: b"batch-result-v2".to_vec(),
        audit: b"batch-audit-v2".to_vec(),
        outbox: vec![b"should-not-persist".to_vec()],
        quota: over_quota,
        journal_entry: None,
        journal_backfill: Vec::new(),
    };
    let quota_err = store
        .reserve_operation(&intent_quota, &commit_over)
        .expect_err("quota limit must fail");
    match quota_err {
        StorageFailure::Backend(b) => {
            assert_eq!(b.kind(), BackendErrorKind::CapacityExceeded);
            assert_eq!(b.detail(), Some("transaction quota exceeded"));
        }
        other => panic!("expected transaction quota exceeded, got {other:?}"),
    }

    // 3. Stale revision -> GenerationMismatch.
    let intent_stale = OperationIntent {
        operation: b"batch-op".to_vec(),
        request_id: b"batch-req-stale".to_vec(),
        subject: b"batch-subject".to_vec(),
        actor: b"batch-actor".to_vec(),
        request_digest: sha384(b"batch-req-stale"),
    };
    let commit_stale = CommitInput {
        expected_revision: 0,
        expected_fence: receipt.fence,
        state: b"stale".to_vec(),
        result: b"stale".to_vec(),
        audit: b"stale".to_vec(),
        outbox: Vec::new(),
        quota: Vec::new(),
        journal_entry: None,
        journal_backfill: Vec::new(),
    };
    assert_eq!(
        store.reserve_operation(&intent_stale, &commit_stale),
        Err(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1
        })
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn fail_closed_on_backend_termination_and_recovery_mode() {
    let url = pg_url();
    let standby_url = pg_standby_url();
    let pem = ca_pem();
    let scope = unique_scope(33);
    let mut store = build_store(&url, pem.clone(), scope.clone(), 4);
    store.install_schema().expect("install schema");

    // Warm up pool.
    let _ = store.load(b"subj").expect("initial load");
    let before_term = store.pool_stats();

    // Terminate all pooled backend sessions server-side.
    let mut admin = admin_client(&url, &pem);
    admin
        .execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'pqvcs-hosted-store'",
            &[],
        )
        .expect("terminate backends");
    std::thread::sleep(Duration::from_millis(50));

    // Next operation on the terminated pooled socket must fail closed,
    // discard the dead connection, and invalidate the probe cache.
    let first_after_term = store.load(b"subj");
    assert!(
        first_after_term.is_err(),
        "expected terminated connection to fail closed"
    );
    let after_fail = store.pool_stats();
    assert!(
        after_fail.connections_discarded > before_term.connections_discarded,
        "terminated connection must be discarded"
    );

    // Subsequent operation recovers on a freshly opened & freshly probed connection.
    let recovered = store.load(b"subj");
    assert!(
        recovered.is_ok(),
        "store should recover with a fresh pooled connection"
    );
    let after_recover = store.pool_stats();
    assert!(
        after_recover.probe_executions > before_term.probe_executions,
        "probe cache must have been invalidated after connection error"
    );

    // Connecting to a standby in recovery (`pg_is_in_recovery() = true`) must fail closed.
    let mut standby_store = build_store(&standby_url, pem, scope, 2);
    let standby_res = standby_store.load(b"subj");
    assert!(
        matches!(
            standby_res,
            Err(StorageFailure::Backend(b)) if b.kind() == BackendErrorKind::Unavailable
        ),
        "standby in recovery must fail closed with Unavailable, got {standby_res:?}"
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn benchmark_pooled_control_plane_and_fenced_transaction() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(44);
    let mut store = build_store(&url, pem.clone(), scope, 8);
    store.install_schema().expect("install schema");

    // Warm up 2 pooled connections.
    let subject = b"bench/cp";
    let op = b"bench-op";
    let mut rev = 0u64;
    let mut fence = FenceToken::new(0);
    for i in 0..2u64 {
        let req = format!("warmup-{i}").into_bytes();
        let dig = sha384(&req);
        let _ = store.resolve(op, &req).expect("resolve");
        store
            .reserve_pending(op, &req, subject, dig)
            .expect("reserve");
        let next_fence = FenceToken::new(i + 1);
        let c = store
            .commit(subject, rev, fence, next_fence, b"state", b"audit", &[])
            .expect("commit");
        store
            .complete_pending(op, &req, dig, b"res", b"audit", &[])
            .expect("complete");
        rev = c.revision;
        fence = c.fence;
    }

    // Benchmark 1: 20 steady-state ControlPlaneService::handle write sequences.
    let iterations = 20u64;
    let cp_before = store.pool_stats();
    let mut cp_latencies = Vec::with_capacity(iterations as usize);
    for i in 0..iterations {
        let req = format!("cp-bench-{i}").into_bytes();
        let dig = sha384(&req);
        let next_fence = FenceToken::new(100 + i);
        let start = Instant::now();
        let _ = store.resolve(op, &req).expect("resolve");
        store
            .reserve_pending(op, &req, subject, dig)
            .expect("reserve");
        let c = store
            .commit(subject, rev, fence, next_fence, b"state", b"audit", &[])
            .expect("commit");
        store
            .complete_pending(op, &req, dig, b"res", b"audit", &[])
            .expect("complete");
        cp_latencies.push(start.elapsed());
        rev = c.revision;
        fence = c.fence;
    }
    let cp_after = store.pool_stats();

    let mut admin = admin_client(&url, &pem);
    let pg_conns_cp: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pqvcs-hosted-store'",
            &[],
        )
        .expect("pg_stat_activity")
        .get(0);

    println!(
        "BENCH_AFTER control_plane: iters={} p50_ms={:.2} p95_ms={:.2} new_conns={} pg_stat_activity={} sql_per_op={:.1}",
        iterations,
        percentile_ms(&cp_latencies, 50),
        percentile_ms(&cp_latencies, 95),
        cp_after.connections_opened - cp_before.connections_opened,
        pg_conns_cp,
        (cp_after.sql_round_trips - cp_before.sql_round_trips) as f64 / iterations as f64,
    );

    // Benchmark 2: 5 multi-item fenced transactions at MAX limits (64 obj, 64 quota, 256 outbox).
    let tx_iters = 5usize;
    let mut tx_latencies = Vec::with_capacity(tx_iters);
    let mut tx_sql_total = 0u64;
    let mut tx_new_conns_total = 0u64;
    for iter in 0..tx_iters {
        let mut objects = Vec::with_capacity(MAX_TRANSACTION_OBJECTS);
        for i in 0..MAX_TRANSACTION_OBJECTS {
            let path = StoragePath::parse(format!("bench/iter-{iter}/obj-{i:03}").as_bytes())
                .expect("path");
            let bytes = format!("payload-{iter}-{i:03}").into_bytes();
            store.write_no_replace(&path, &bytes).expect("stage");
            objects.push(ImmutableObject { path, bytes });
        }
        let quota: Vec<QuotaCharge> = (0..MAX_QUOTA_CHARGES)
            .map(|i| QuotaCharge {
                resource: format!("q-{i:03}").into_bytes(),
                amount: 1,
                limit: 1_000,
            })
            .collect();
        let outbox: Vec<Vec<u8>> = (0..MAX_OUTBOX_ITEMS)
            .map(|i| format!("ob-{iter}-{i:04}").into_bytes())
            .collect();
        let intent = OperationIntent {
            operation: b"bench-tx".to_vec(),
            request_id: format!("tx-req-{iter}").into_bytes(),
            subject: format!("tx-subj-{iter}").into_bytes(),
            actor: b"bench-actor".to_vec(),
            request_digest: sha384(format!("tx-req-{iter}").as_bytes()),
        };
        let commit = CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: b"tx-state".to_vec(),
            result: b"tx-result".to_vec(),
            audit: b"tx-audit".to_vec(),
            outbox,
            quota,
            journal_entry: None,
            journal_backfill: Vec::new(),
        };
        store
            .reserve_operation(&intent, &commit)
            .expect("reserve tx");

        let before = store.pool_stats();
        let start = Instant::now();
        store
            .commit_operation(&intent, &objects, &commit)
            .expect("commit max tx");
        tx_latencies.push(start.elapsed());
        let after = store.pool_stats();
        tx_sql_total += after.sql_round_trips - before.sql_round_trips;
        tx_new_conns_total += after.connections_opened - before.connections_opened;
    }

    let pg_conns_tx: i64 = admin
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pqvcs-hosted-store'",
            &[],
        )
        .expect("pg_stat_activity")
        .get(0);

    println!(
        "BENCH_AFTER fenced_tx_max(64/64/256): iters={} p50_ms={:.2} p95_ms={:.2} new_conns={} pg_stat_activity={} sql_per_commit={:.1}",
        tx_iters,
        percentile_ms(&tx_latencies, 50),
        percentile_ms(&tx_latencies, 95),
        tx_new_conns_total,
        pg_conns_tx,
        tx_sql_total as f64 / tx_iters as f64,
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn recovery_journal_digest_index_o1_lookup_and_legacy_backfill() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(55);
    let mut store = build_store(&url, pem, scope.clone(), 4);
    store.install_schema().expect("install schema");

    let mut scope_preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
    scope_preimage.extend_from_slice(&scope.encode_vec().expect("encode scope"));
    let scope_key = sha384(&scope_preimage);

    let mk_floor = |seed: u8| SafetyFloor {
        revision: 1,
        digest: sha384(&[seed]),
    };
    let floors = SafetyFloors {
        policy: mk_floor(1),
        roster: mk_floor(2),
        publication: mk_floor(3),
        writer_fence: mk_floor(4),
        deletion: mk_floor(5),
        revocation: mk_floor(6),
        cancellation: mk_floor(7),
    };
    let mk_entry = |seq: u64, prev: [u8; 48]| {
        let mut entry = SealedJournalEntry {
            scope: scope_key,
            sequence: seq,
            key_version: 1,
            previous_hash: prev,
            floors,
            ciphertext: format!("sealed-entry-{seq}").into_bytes(),
            entry_hash: [0u8; 48],
        };
        entry.entry_hash = sha384(&entry.canonical_bytes());
        entry
    };

    // 1. Insert 4 legacy unindexed rows using append_recovery_journal.
    let mut prev_hash = recovery_genesis(&scope_key);
    let mut legacy_digests = Vec::new();
    for seq in 1..=4u64 {
        let entry = mk_entry(seq, prev_hash);
        let receipt = CustodyReceipt::new(format!("rcpt-{seq}").into_bytes()).expect("receipt");
        let head = store
            .append_recovery_journal(&entry, &receipt)
            .expect("legacy append");
        prev_hash = head.hash;
        legacy_digests.push((sha384(format!("digest-{seq}").as_bytes()), seq));
    }

    // Lookup before backfill: no match, lowest_indexed_sequence == None, 1 SQL round-trip.
    let before = store.pool_stats();
    let lookup0 = store
        .lookup_recovery_journal_digest(&legacy_digests[0].0)
        .expect("lookup0");
    let after = store.pool_stats();
    assert_eq!(lookup0.matched_sequence, None);
    assert_eq!(lookup0.lowest_indexed_sequence, None);
    assert_eq!(after.sql_round_trips - before.sql_round_trips, 1);

    // 2. Backfill sequences 3..=4, verify lowest_indexed_sequence == Some(3).
    store
        .record_recovery_journal_digests(&legacy_digests[2..4])
        .expect("backfill 3..=4");
    let lookup_mid = store
        .lookup_recovery_journal_digest(&legacy_digests[2].0)
        .expect("lookup_mid");
    assert_eq!(lookup_mid.matched_sequence, Some(3));
    assert_eq!(lookup_mid.lowest_indexed_sequence, Some(3));

    // Backfill remaining 1..=2, verify lowest_indexed_sequence == Some(1).
    store
        .record_recovery_journal_digests(&legacy_digests[0..2])
        .expect("backfill 1..=2");
    let lookup_full = store
        .lookup_recovery_journal_digest(&legacy_digests[0].0)
        .expect("lookup_full");
    assert_eq!(lookup_full.matched_sequence, Some(1));
    assert_eq!(lookup_full.lowest_indexed_sequence, Some(1));

    // 3. Populate up to N = 512 entries using atomic append_recovery_journal_with_digest.
    for seq in 5..=512u64 {
        let entry = mk_entry(seq, prev_hash);
        let digest = sha384(format!("digest-{seq}").as_bytes());
        let receipt = CustodyReceipt::new(format!("rcpt-{seq}").into_bytes()).expect("receipt");
        let head = store
            .append_recovery_journal_with_digest(&entry, &receipt, &digest)
            .expect("indexed append");
        prev_hash = head.hash;
    }

    // 4. Measure 100 consecutive indexed lookups + appends starting at N = 512.
    let mut lookup_sql_total = 0u64;
    let mut latencies = Vec::with_capacity(100);
    for seq in 513..=612u64 {
        let digest = sha384(format!("digest-{seq}").as_bytes());
        let entry = mk_entry(seq, prev_hash);
        let receipt = CustodyReceipt::new(format!("rcpt-{seq}").into_bytes()).expect("receipt");

        let start = Instant::now();
        let before_lookup = store.pool_stats();
        let lookup = store
            .lookup_recovery_journal_digest(&digest)
            .expect("fresh lookup");
        let after_lookup = store.pool_stats();
        assert_eq!(lookup.matched_sequence, None);
        assert_eq!(lookup.lowest_indexed_sequence, Some(1));
        lookup_sql_total += after_lookup.sql_round_trips - before_lookup.sql_round_trips;

        let head = store
            .append_recovery_journal_with_digest(&entry, &receipt, &digest)
            .expect("indexed append");
        latencies.push(start.elapsed());
        prev_hash = head.hash;
    }
    assert_eq!(lookup_sql_total, 100);

    // Interleaved retry lookup of sequence 1 takes 1 SQL round-trip + 2 single-entry reads.
    let before_retry = store.pool_stats();
    let retry_lookup = store
        .lookup_recovery_journal_digest(&legacy_digests[0].0)
        .expect("retry lookup");
    assert_eq!(retry_lookup.matched_sequence, Some(1));
    let _matched = store.read_recovery_journal(1, 1).expect("read seq 1");
    let _head = store.read_recovery_journal(612, 612).expect("read head");
    let after_retry = store.pool_stats();
    assert_eq!(
        after_retry.sql_round_trips - before_retry.sql_round_trips,
        3
    );

    println!(
        "BENCH_AFTER recovery_digest_index(N=512..612): iters=100 p50_ms={:.2} p95_ms={:.2} lookup_sql_per_commit={:.1}",
        percentile_ms(&latencies, 50),
        percentile_ms(&latencies, 95),
        lookup_sql_total as f64 / 100.0,
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn load_journal_from_uses_primary_key_index_and_bounds_hydration_transfer() {
    let (url, pem) = (pg_url(), ca_pem());
    let mut store = build_store(&url, pem.clone(), unique_scope(88), 4);
    store.install_schema().expect("install schema");

    let subject = b"lifecycle/bounded-hydration-bench";
    assert!(store
        .load_journal_from(subject, 0)
        .expect("absent")
        .is_none());

    let mut admin = admin_client(&url, &pem);
    let (interval, trailing) = (256u64, 5u64);
    let mut next_fence = 1u64;
    let first = store
        .append_journal(
            subject,
            0,
            FenceToken::new(0),
            FenceToken::new(next_fence),
            &[0x42u8; 101],
            &[0x11u8; 256],
            b"audit",
            &[],
        )
        .expect("seed first row");
    let mut rev = first.revision;
    next_fence += 1;

    let scope_key: Vec<u8> = admin
        .query_one(
            "SELECT scope_key FROM pqvcs_hosted_store.state WHERE subject=$1",
            &[&subject.as_slice()],
        )
        .expect("scope_key")
        .get(0);

    for cycles in [5u64, 10, 20] {
        let target_total = cycles * interval + trailing;
        let mut tx = admin.transaction().expect("seed tx");
        let stmt = tx
            .prepare("INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) VALUES($1,$2,$3,$4)")
            .expect("prepare");
        while rev < target_total {
            rev += 1;
            let len = if rev % interval == 0 {
                (rev / interval) as usize * 8_192
            } else {
                256
            };
            let payload = vec![(rev & 0xff) as u8; len];
            tx.execute(
                &stmt,
                &[
                    &scope_key,
                    &subject.as_slice(),
                    &&rev.to_be_bytes()[..],
                    &payload,
                ],
            )
            .expect("insert journal");
        }
        tx.execute(
            "UPDATE pqvcs_hosted_store.state SET revision=$3, fence=$4 WHERE scope_key=$1 AND subject=$2",
            &[&scope_key, &subject.as_slice(), &&rev.to_be_bytes()[..], &&next_fence.to_be_bytes()[..]],
        )
        .expect("update head");
        tx.commit().expect("commit seed");
        next_fence += 1;

        admin
            .batch_execute("ANALYZE pqvcs_hosted_store.journal")
            .expect("analyze");
        let cp_seq = cycles * interval;
        let plan: String = admin
            .query(
                "EXPLAIN SELECT sequence,payload FROM pqvcs_hosted_store.journal \
                 WHERE scope_key=$1 AND subject=$2 AND sequence >= $3 ORDER BY sequence ASC",
                &[&scope_key, &subject.as_slice(), &&cp_seq.to_be_bytes()[..]],
            )
            .expect("explain")
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            plan.contains("Index Scan") && plan.contains("journal_pkey"),
            "got:\n{plan}"
        );

        let (mut base_t, mut opt_t) = (Vec::with_capacity(10), Vec::with_capacity(10));
        let (mut base_rows, mut base_bytes, mut opt_rows, mut opt_bytes) = (0, 0, 0, 0);
        for _ in 0..10 {
            let t0 = Instant::now();
            let s = store
                .load_journal(subject)
                .expect("load_journal")
                .expect("some");
            base_t.push(t0.elapsed());
            base_rows = s.entries.len();
            base_bytes = s.entries.iter().map(|e| e.payload.len()).sum();

            let t1 = Instant::now();
            let b = store
                .load_journal_from(subject, cp_seq)
                .expect("load_journal_from")
                .expect("some");
            opt_t.push(t1.elapsed());
            opt_rows = b.entries.len();
            opt_bytes = b.entries.iter().map(|e| e.payload.len()).sum();
        }
        assert_eq!(base_rows, target_total as usize);
        assert_eq!(opt_rows, (1 + trailing) as usize);
        println!(
            "BENCH_HYDRATION cycles={cycles} total_rows={target_total} min_seq={cp_seq} | \
             BEFORE load_journal: rows={base_rows} payload_bytes={base_bytes} p50_ms={:.3} p95_ms={:.3} | \
             AFTER load_journal_from: rows={opt_rows} payload_bytes={opt_bytes} p50_ms={:.3} p95_ms={:.3}",
            percentile_ms(&base_t, 50), percentile_ms(&base_t, 95),
            percentile_ms(&opt_t, 50), percentile_ms(&opt_t, 95),
        );
    }

    let orphan = b"lifecycle/orphan-subject";
    admin
        .execute(
            "INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) VALUES($1,$2,$3,$4)",
            &[&scope_key, &orphan.as_slice(), &&1u64.to_be_bytes()[..], &b"orphan".as_slice()],
        )
        .expect("insert orphan");
    let err = store
        .load_journal_from(orphan, 0)
        .expect_err("orphan must fail closed");
    assert!(
        matches!(err, StorageFailure::Backend(e) if e.kind() == BackendErrorKind::CorruptedState)
    );
}
