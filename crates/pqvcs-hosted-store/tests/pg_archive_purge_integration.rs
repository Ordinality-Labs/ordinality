//! Live TLS PostgreSQL HA integration and before-and-after benchmark tests for
//! single-transaction batched archive expiry deletions (`purge_archive_batch`).
//!
//! Run against a live TLSv1.3 PostgreSQL primary + synchronous standby cluster:
//! ```text
//! PQVCS_TEST_PG_URL="host=127.0.0.1 port=55432 user=pqvcs password=pqvcspass dbname=pqvcs" \
//! PQVCS_TEST_PG_CA_PEM="/tmp/pg_ha_test/certs/ca.crt" \
//! cargo test --locked -p pqvcs-hosted-store --features postgres --test pg_archive_purge_integration -- --ignored --nocapture --test-threads=1
//! ```
#![cfg(feature = "postgres")]

use std::env;
use std::fs;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{config::SslMode, Client, Config as PgConfig};
use postgres_native_tls::MakeTlsConnector;
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::HostedArchiveStore;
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
        format!("purge-{seed}-{now_nanos}").into_bytes(),
    )
    .expect("valid scope")
}

fn admin_client(url: &str, pem: &[u8]) -> Client {
    let mut cfg: PgConfig = url.parse().expect("valid pg url");
    cfg.ssl_mode(SslMode::Require)
        .application_name("pqvcs-purge-test-admin");
    let mut builder = TlsConnector::builder();
    builder.min_protocol_version(Some(Protocol::Tlsv12));
    builder.add_root_certificate(Certificate::from_pem(pem).expect("valid CA PEM"));
    let tls = MakeTlsConnector::new(builder.build().expect("tls connector"));
    cfg.connect(tls).expect("admin pg connect")
}

fn build_store(
    url: &str,
    pem: Vec<u8>,
    scope: HostedScope,
    max_object_bytes: usize,
) -> PgHostedStore {
    let cfg = StoreConfig::with_limits(
        url,
        Duration::from_secs(5),
        Duration::from_secs(60),
        max_object_bytes,
        max_object_bytes,
    )
    .expect("valid store config")
    .with_root_certificate_pem(pem)
    .with_pool_max_size(4)
    .expect("valid pool max size")
    .with_probe_cache_ttl(Duration::from_secs(5));
    PgHostedStore::new(cfg, scope).expect("valid PgHostedStore")
}

fn make_chunked_export(parts: usize, part_size: usize, seed: u64) -> ([u8; 48], Vec<u8>) {
    let mut payload = vec![0u8; parts * part_size];
    for i in 0..parts {
        let offset = i * part_size;
        payload[offset..offset + 8].copy_from_slice(&seed.to_be_bytes());
        payload[offset + 8..offset + 16].copy_from_slice(&(i as u64).to_be_bytes());
    }
    let digest = sha384(&payload);
    (digest, payload)
}

fn xact_commit_count(admin: &mut Client) -> i64 {
    admin
        .query_one(
            "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()",
            &[],
        )
        .expect("query xact_commit")
        .get(0)
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn live_pg_purge_archive_batch_correctness_and_short_circuits() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(41);
    let wrong_scope = unique_scope(42);
    let chunk_size = 4096usize;

    let mut store = build_store(&url, pem.clone(), scope.clone(), chunk_size);
    store.install_schema().expect("install schema");
    let scope_key = store.scope_key();
    let mut admin = admin_client(&url, &pem);

    // Wrong scope must fail closed even on empty batch.
    assert_eq!(
        store.purge_archive_batch(&wrong_scope, &[], &[]),
        Err(StorageFailure::PermissionDenied)
    );

    // Empty batch must not check out a connection or execute any SQL.
    let before_empty = store.pool_stats();
    store
        .purge_archive_batch(&scope, &[], &[])
        .expect("empty purge");
    let after_empty = store.pool_stats();
    assert_eq!(
        after_empty.sql_round_trips, before_empty.sql_round_trips,
        "empty purge must not execute SQL"
    );

    // Seed expired proofs (staged + published), survivor proof, single-object export,
    // chunked export, and survivor export.
    let mut expired_proofs = Vec::new();
    for i in 0..8u64 {
        let bytes = format!("expired-proof-payload-{i}").into_bytes();
        let id = sha384(&bytes);
        store
            .stage_package(&scope, &id, &bytes)
            .expect("stage expired");
        store
            .publish_package_no_replace(&scope, &id, &bytes)
            .expect("publish expired");
        expired_proofs.push(id);
    }
    let survivor_bytes = b"survivor-proof-payload".to_vec();
    let survivor_proof = sha384(&survivor_bytes);
    store
        .publish_package_no_replace(&scope, &survivor_proof, &survivor_bytes)
        .expect("publish survivor");

    let small_export_bytes = b"small-export-payload".to_vec();
    let small_export = sha384(&small_export_bytes);
    store
        .publish_export_no_replace(&scope, &small_export, &small_export_bytes)
        .expect("publish small export");

    let (chunked_export, chunked_bytes) = make_chunked_export(4, chunk_size, 701);
    store
        .publish_export_no_replace(&scope, &chunked_export, &chunked_bytes)
        .expect("publish chunked export");

    let (survivor_export, survivor_export_bytes) = make_chunked_export(2, chunk_size, 702);
    store
        .publish_export_no_replace(&scope, &survivor_export, &survivor_export_bytes)
        .expect("publish survivor export");

    let chunks_before: i64 = admin
        .query_one(
            "SELECT count(*) FROM pqvcs_hosted_store.chunks WHERE scope_key=$1",
            &[&&scope_key[..]],
        )
        .expect("count chunks")
        .get(0);

    // Purge all expired proofs + both expired exports (with a duplicate digest) in one tx.
    let before_purge = store.pool_stats();
    store
        .purge_archive_batch(
            &scope,
            &expired_proofs,
            &[small_export, chunked_export, small_export],
        )
        .expect("purge_archive_batch");
    let after_purge = store.pool_stats();
    // 1 BEGIN + 1 exact-path DELETE + 1 prefix-range DELETE + 1 COMMIT = 4 SQL round-trips.
    let purge_sql = after_purge.sql_round_trips - before_purge.sql_round_trips;
    assert_eq!(purge_sql, 4, "expected single-tx 4-statement purge");

    // Verify all expired objects and chunked parts are gone.
    for id in &expired_proofs {
        assert_eq!(
            store.read_staged_package(&scope, id),
            Err(StorageFailure::NotFound)
        );
        assert_eq!(
            store.read_published_package(&scope, id),
            Err(StorageFailure::NotFound)
        );
    }
    assert_eq!(
        store.read_export_package(&scope, &small_export),
        Err(StorageFailure::NotFound)
    );
    assert_eq!(
        store.read_export_package(&scope, &chunked_export),
        Err(StorageFailure::NotFound)
    );
    let remaining_chunked_parts: i64 = admin
        .query_one(
            "SELECT count(*) FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path LIKE $2",
            &[
                &&scope_key[..],
                &format!("archive/export/{}%", hex::encode(chunked_export)).into_bytes(),
            ],
        )
        .expect("count remaining chunked parts")
        .get(0);
    assert_eq!(remaining_chunked_parts, 0);

    // Verify survivors and chunks table are preserved.
    assert_eq!(
        store
            .read_published_package(&scope, &survivor_proof)
            .expect("survivor proof readable"),
        survivor_bytes
    );
    assert_eq!(
        store
            .read_export_package(&scope, &survivor_export)
            .expect("survivor export readable"),
        survivor_export_bytes
    );
    let chunks_after: i64 = admin
        .query_one(
            "SELECT count(*) FROM pqvcs_hosted_store.chunks WHERE scope_key=$1",
            &[&&scope_key[..]],
        )
        .expect("count chunks after")
        .get(0);
    assert_eq!(
        chunks_after, chunks_before,
        "pqvcs_hosted_store.chunks rows must be preserved"
    );
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn benchmark_live_pg_archive_purge_sequential_vs_batched() {
    let url = pg_url();
    let pem = ca_pem();
    let mut admin = admin_client(&url, &pem);
    let chunk_size = 4096usize;
    let proof_count = 32usize;
    let export_count = 8usize;

    let seed_scope = |store: &mut PgHostedStore, scope: &HostedScope, seed_offset: u64| {
        let mut proof_ids = Vec::with_capacity(proof_count);
        for i in 0..proof_count {
            let bytes = format!("bench-proof-{seed_offset}-{i}").into_bytes();
            let id = sha384(&bytes);
            store.stage_package(scope, &id, &bytes).expect("stage");
            store
                .publish_package_no_replace(scope, &id, &bytes)
                .expect("publish");
            proof_ids.push(id);
        }
        let mut export_digests = Vec::with_capacity(export_count);
        for i in 0..export_count {
            let (digest, payload) =
                make_chunked_export(3, chunk_size, seed_offset * 100 + i as u64);
            store
                .publish_export_no_replace(scope, &digest, &payload)
                .expect("publish export");
            export_digests.push(digest);
        }
        (proof_ids, export_digests)
    };

    // Baseline: sequential single-item delete_package + delete_export_package.
    let seq_scope = unique_scope(51);
    let mut seq_store = build_store(&url, pem.clone(), seq_scope.clone(), chunk_size);
    seq_store.install_schema().expect("install schema");
    let (seq_proofs, seq_exports) = seed_scope(&mut seq_store, &seq_scope, 1);

    let seq_stats_before = seq_store.pool_stats();
    let seq_commits_before = xact_commit_count(&mut admin);
    let seq_start = Instant::now();
    for id in &seq_proofs {
        seq_store
            .delete_package(&seq_scope, id)
            .expect("seq delete_package");
    }
    for digest in &seq_exports {
        seq_store
            .delete_export_package(&seq_scope, digest)
            .expect("seq delete_export_package");
    }
    let seq_elapsed = seq_start.elapsed();
    let seq_commits_after = xact_commit_count(&mut admin);
    let seq_stats_after = seq_store.pool_stats();
    let seq_sql = seq_stats_after.sql_round_trips - seq_stats_before.sql_round_trips;
    let seq_commits = seq_commits_after - seq_commits_before;

    // Batched: single-transaction purge_archive_batch.
    let batch_scope = unique_scope(52);
    let mut batch_store = build_store(&url, pem, batch_scope.clone(), chunk_size);
    let (batch_proofs, batch_exports) = seed_scope(&mut batch_store, &batch_scope, 2);

    let batch_stats_before = batch_store.pool_stats();
    let batch_commits_before = xact_commit_count(&mut admin);
    let batch_start = Instant::now();
    batch_store
        .purge_archive_batch(&batch_scope, &batch_proofs, &batch_exports)
        .expect("batched purge_archive_batch");
    let batch_elapsed = batch_start.elapsed();
    let batch_commits_after = xact_commit_count(&mut admin);
    let batch_stats_after = batch_store.pool_stats();
    let batch_sql = batch_stats_after.sql_round_trips - batch_stats_before.sql_round_trips;
    let batch_commits = batch_commits_after - batch_commits_before;

    println!(
        "BENCH_ARCHIVE_PURGE (N={proof_count}, M={export_count}): sql_round_trips sequential={seq_sql} batched={batch_sql} ({:.1}x fewer) | xact_commits sequential={seq_commits} batched={batch_commits} | wall_ms sequential={:.2} batched={:.2}",
        seq_sql as f64 / batch_sql as f64,
        seq_elapsed.as_secs_f64() * 1000.0,
        batch_elapsed.as_secs_f64() * 1000.0,
    );

    assert_eq!(seq_sql, (3 * (proof_count + export_count)) as u64);
    assert_eq!(batch_sql, 4);
    assert!(batch_commits < seq_commits);
}
