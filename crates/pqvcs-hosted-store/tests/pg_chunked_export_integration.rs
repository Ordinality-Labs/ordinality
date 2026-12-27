//! Live TLS PostgreSQL HA integration, regression, and before-and-after
//! benchmark tests for batched chunked export publish and download.
//!
//! Run against a live TLSv1.3 PostgreSQL primary + synchronous standby cluster:
//! ```text
//! PQVCS_TEST_PG_URL="host=127.0.0.1 port=55432 user=pqvcs password=pqvcspass dbname=pqvcs" \
//! PQVCS_TEST_PG_CA_PEM="/tmp/pg_ha_test/certs/ca.crt" \
//! cargo test --locked -p pqvcs-hosted-store --test pg_chunked_export_integration -- --ignored --nocapture --test-threads=1
//! ```

use std::env;
use std::fs;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{config::SslMode, Client, Config as PgConfig};
use postgres_native_tls::MakeTlsConnector;
use pqvcs_hosted_store::{PgHostedStore, StoreConfig};
use pqvcs_server_error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, HostedArchiveStore, StorageFs, StoragePath,
};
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
        format!("export-{seed}-{now_nanos}").into_bytes(),
    )
    .expect("valid scope")
}

fn admin_client(url: &str, pem: &[u8]) -> Client {
    let mut cfg: PgConfig = url.parse().expect("valid pg url");
    cfg.ssl_mode(SslMode::Require)
        .application_name("pqvcs-export-test-admin");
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

fn make_export_payload(chunk_count: usize, chunk_size: usize, seed: u64) -> Vec<u8> {
    let mut payload = vec![0u8; chunk_count * chunk_size];
    for i in 0..chunk_count {
        let offset = i * chunk_size;
        payload[offset..offset + 8].copy_from_slice(&seed.to_be_bytes());
        payload[offset + 8..offset + 16].copy_from_slice(&(i as u64).to_be_bytes());
    }
    payload
}

fn export_path_bytes(export_digest: &[u8; 48]) -> Vec<u8> {
    let mut p = b"archive/export/".to_vec();
    for byte in export_digest {
        p.extend_from_slice(format!("{byte:02x}").as_bytes());
    }
    p
}

fn export_part_path_bytes(export_digest: &[u8; 48], idx: u32) -> Vec<u8> {
    let mut p = export_path_bytes(export_digest);
    p.extend_from_slice(format!("/part/{idx:08}").as_bytes());
    p
}

/// Baseline per-chunk publish SQL loop (3N + 2 statements inside a durable tx)
/// for apples-to-apples before-and-after benchmarking against the batched path.
fn baseline_per_chunk_publish(
    client: &mut Client,
    scope_key: &[u8; 48],
    export_digest: &[u8; 48],
    bytes: &[u8],
    chunk_size: usize,
) -> (usize, Duration) {
    let start = Instant::now();
    let chunks: Vec<&[u8]> = bytes.chunks(chunk_size).collect();
    let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|c| sha384(c)).collect();
    let mut manifest = b"pqvcs/pg-chunked-export/v1\0".to_vec();
    manifest.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    manifest.extend_from_slice(export_digest);
    manifest.extend_from_slice(&(chunk_digests.len() as u32).to_be_bytes());
    for d in &chunk_digests {
        manifest.extend_from_slice(d);
    }
    let manifest_digest = sha384(&manifest);
    let manifest_path = export_path_bytes(export_digest);

    let mut sql_count = 0usize;
    client
        .batch_execute(
            "BEGIN; SET LOCAL synchronous_commit='remote_apply'; SET LOCAL statement_timeout=60000",
        )
        .expect("begin");
    sql_count += 1;

    let zero_gen = 0u64.to_be_bytes();
    for (idx, chunk) in chunks.iter().enumerate() {
        let part_path = export_part_path_bytes(export_digest, idx as u32);
        let part_digest = sha384(chunk);
        client
            .execute(
                "INSERT INTO pqvcs_hosted_store.chunks(scope_key,digest,body) VALUES($1,$2,$3) ON CONFLICT(scope_key,digest) DO NOTHING",
                &[&&scope_key[..], &&part_digest[..], chunk],
            )
            .expect("chunk insert");
        sql_count += 1;
        let fence: i64 = client
            .query_one("SELECT nextval('pqvcs_hosted_store.fence_seq')", &[])
            .expect("fence")
            .get(0);
        sql_count += 1;
        let fence_bytes = (fence as u64).to_be_bytes();
        client
            .execute(
                "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING",
                &[&&scope_key[..], &part_path, &&part_digest[..], &&zero_gen[..], &&fence_bytes[..]],
            )
            .expect("object insert");
        sql_count += 1;
    }

    client
        .execute(
            "INSERT INTO pqvcs_hosted_store.chunks(scope_key,digest,body) VALUES($1,$2,$3) ON CONFLICT(scope_key,digest) DO NOTHING",
            &[&&scope_key[..], &&manifest_digest[..], &manifest],
        )
        .expect("manifest chunk");
    sql_count += 1;
    let fence: i64 = client
        .query_one("SELECT nextval('pqvcs_hosted_store.fence_seq')", &[])
        .expect("manifest fence")
        .get(0);
    sql_count += 1;
    let fence_bytes = (fence as u64).to_be_bytes();
    client
        .execute(
            "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING",
            &[&&scope_key[..], &manifest_path, &&manifest_digest[..], &&zero_gen[..], &&fence_bytes[..]],
        )
        .expect("manifest object");
    sql_count += 1;

    client.batch_execute("COMMIT").expect("commit");
    sql_count += 1;
    (sql_count, start.elapsed())
}

/// Baseline per-chunk download SQL loop (N + 1 SELECT statements).
fn baseline_per_chunk_read(
    client: &mut Client,
    scope_key: &[u8; 48],
    export_digest: &[u8; 48],
    chunk_count: usize,
    total_len: usize,
) -> (usize, Duration) {
    let start = Instant::now();
    let mut sql_count = 0usize;
    let manifest_path = export_path_bytes(export_digest);
    let _manifest_row = client
        .query_one(
            "SELECT c.body,o.generation,o.fence,o.digest FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=$2",
            &[&&scope_key[..], &manifest_path],
        )
        .expect("manifest read");
    sql_count += 1;

    let mut out = Vec::with_capacity(total_len);
    for idx in 0..chunk_count {
        let part_path = export_part_path_bytes(export_digest, idx as u32);
        let row = client
            .query_one(
                "SELECT c.body,o.generation,o.fence,o.digest FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=$2",
                &[&&scope_key[..], &part_path],
            )
            .expect("part read");
        sql_count += 1;
        let body: Vec<u8> = row.get(0);
        out.extend_from_slice(&body);
    }
    assert_eq!(out.len(), total_len);
    assert_eq!(sha384(&out), *export_digest);
    (sql_count, start.elapsed())
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn chunked_export_batched_publish_read_retry_corrupt_and_delete() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(71);
    let chunk_size = 256 * 1024;
    let mut store = build_store(&url, pem.clone(), scope.clone(), chunk_size);
    store.install_schema().expect("install schema");

    // Warm up pool so connection establishment is excluded from round-trip counts.
    let warmup = b"warmup-small-export";
    let warmup_digest = sha384(warmup);
    assert!(store
        .publish_export_no_replace(&scope, &warmup_digest, warmup)
        .expect("warmup publish"));

    // 64 chunks x 256 KiB = 16 MiB export (with duplicate chunks to exercise dedup).
    let mut payload = make_export_payload(64, chunk_size, 42);
    // Make chunks 10..20 identical to chunk 0.
    let chunk0 = payload[0..chunk_size].to_vec();
    for i in 10..20 {
        payload[i * chunk_size..(i + 1) * chunk_size].copy_from_slice(&chunk0);
    }
    let export_digest = sha384(&payload);

    let before_pub = store.pool_stats();
    assert!(store
        .publish_export_no_replace(&scope, &export_digest, &payload)
        .expect("batched chunked publish"));
    let after_pub = store.pool_stats();
    let pub_rts = after_pub.sql_round_trips - before_pub.sql_round_trips;
    // Expected: BEGIN + 1 fence + 2 chunk batches + 1 object batch + 1 manifest chunk
    // + 1 manifest object + COMMIT + 1 verification metadata read = 9 round-trips
    // (vs 3*64 + 6 = 198 round-trips in baseline).
    assert!(
        pub_rts <= 12,
        "expected <= 12 SQL round-trips for 64-chunk batched publish, got {pub_rts}"
    );

    // Download and verify byte-exactness + bounded SQL round-trips.
    let before_read = store.pool_stats();
    let downloaded = store
        .read_export_package(&scope, &export_digest)
        .expect("batched chunked read");
    let after_read = store.pool_stats();
    let read_rts = after_read.sql_round_trips - before_read.sql_round_trips;
    assert_eq!(downloaded, payload);
    // Expected: 1 manifest read + 2 batched part reads = 3 round-trips (vs 65 in baseline).
    assert!(
        read_rts <= 4,
        "expected <= 4 SQL round-trips for 64-chunk batched read, got {read_rts}"
    );

    // Idempotent retry succeeds.
    assert!(store
        .publish_export_no_replace(&scope, &export_digest, &payload)
        .expect("idempotent retry"));

    // Tamper stored chunk length in PostgreSQL -> retry must fail closed with CorruptedState.
    let mut admin = admin_client(&url, &pem);
    let scope_key = store.scope_key();
    let chunk0_digest = sha384(&chunk0);
    admin
        .execute(
            "UPDATE pqvcs_hosted_store.chunks SET body=$3 WHERE scope_key=$1 AND digest=$2",
            &[
                &&scope_key[..],
                &&chunk0_digest[..],
                &&chunk0[..chunk0.len() - 1],
            ],
        )
        .expect("tamper chunk length");
    let retry_err = store
        .publish_export_no_replace(&scope, &export_digest, &payload)
        .unwrap_err();
    assert!(matches!(
        retry_err,
        StorageFailure::Backend(b) if b.kind() == BackendErrorKind::CorruptedState
    ));
    // Restore chunk0 body.
    admin
        .execute(
            "UPDATE pqvcs_hosted_store.chunks SET body=$3 WHERE scope_key=$1 AND digest=$2",
            &[&&scope_key[..], &&chunk0_digest[..], &chunk0],
        )
        .expect("restore chunk");

    // Delete one part row -> read_export_package must fail closed with CorruptedState.
    let part5_path = export_part_path_bytes(&export_digest, 5);
    admin
        .execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2",
            &[&&scope_key[..], &part5_path],
        )
        .expect("delete part 5");
    let missing_err = store
        .read_export_package(&scope, &export_digest)
        .unwrap_err();
    assert!(matches!(
        missing_err,
        StorageFailure::Backend(b) if b.kind() == BackendErrorKind::CorruptedState
    ));

    // delete_export_package removes manifest and all remaining parts.
    store
        .delete_export_package(&scope, &export_digest)
        .expect("delete export");
    assert_eq!(
        store.read_export_package(&scope, &export_digest),
        Err(StorageFailure::NotFound)
    );
    let remaining_parts: i64 = admin
        .query_one(
            "SELECT count(*) FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path LIKE $2",
            &[
                &&scope_key[..],
                &[export_path_bytes(&export_digest), b"%".to_vec()].concat(),
            ],
        )
        .expect("count parts")
        .get(0);
    assert_eq!(remaining_parts, 0);
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn benchmark_chunked_export_baseline_vs_batched() {
    let url = pg_url();
    let pem = ca_pem();
    let mut admin = admin_client(&url, &pem);

    for (label, chunk_count, chunk_size, seed) in [
        ("64x256KiB (16MiB)", 64usize, 256 * 1024usize, 101u64),
        ("128x1MiB (128MiB)", 128usize, 1024 * 1024usize, 202u64),
    ] {
        let payload = make_export_payload(chunk_count, chunk_size, seed);
        let export_digest = sha384(&payload);

        // Baseline scope (per-chunk SQL loop).
        let base_scope = unique_scope(seed as u8);
        let base_store = build_store(&url, pem.clone(), base_scope.clone(), chunk_size);
        base_store.install_schema().expect("install schema");
        let base_scope_key = base_store.scope_key();
        let (base_pub_sql, base_pub_dur) = baseline_per_chunk_publish(
            &mut admin,
            &base_scope_key,
            &export_digest,
            &payload,
            chunk_size,
        );
        let (base_read_sql, base_read_dur) = baseline_per_chunk_read(
            &mut admin,
            &base_scope_key,
            &export_digest,
            chunk_count,
            payload.len(),
        );

        // Batched scope (PgHostedStore::publish_export_no_replace & read_export_package).
        let batch_scope = unique_scope((seed + 10) as u8);
        let mut batch_store = build_store(&url, pem.clone(), batch_scope.clone(), chunk_size);
        // Warm up pool.
        let warm = b"warm";
        batch_store
            .publish_export_no_replace(&batch_scope, &sha384(warm), warm)
            .expect("warm");

        let before_pub = batch_store.pool_stats();
        let pub_start = Instant::now();
        batch_store
            .publish_export_no_replace(&batch_scope, &export_digest, &payload)
            .expect("batched publish");
        let batch_pub_dur = pub_start.elapsed();
        let after_pub = batch_store.pool_stats();
        let batch_pub_sql = after_pub.sql_round_trips - before_pub.sql_round_trips;

        let before_read = batch_store.pool_stats();
        let read_start = Instant::now();
        let downloaded = batch_store
            .read_export_package(&batch_scope, &export_digest)
            .expect("batched read");
        let batch_read_dur = read_start.elapsed();
        let after_read = batch_store.pool_stats();
        let batch_read_sql = after_read.sql_round_trips - before_read.sql_round_trips;
        assert_eq!(downloaded.len(), payload.len());
        assert_eq!(sha384(&downloaded), export_digest);

        println!(
            "BENCH_EXPORT {label}: publish_sql baseline={base_pub_sql} batched={batch_pub_sql} ({:.1}x fewer) | publish_ms baseline={:.2} batched={:.2} | read_sql baseline={base_read_sql} batched={batch_read_sql} ({:.1}x fewer) | read_ms baseline={:.2} batched={:.2}",
            base_pub_sql as f64 / batch_pub_sql as f64,
            base_pub_dur.as_secs_f64() * 1000.0,
            batch_pub_dur.as_secs_f64() * 1000.0,
            base_read_sql as f64 / batch_read_sql as f64,
            base_read_dur.as_secs_f64() * 1000.0,
            batch_read_dur.as_secs_f64() * 1000.0,
        );
        assert!(batch_pub_sql < base_pub_sql as u64 / 5);
        assert!(batch_read_sql < base_read_sql as u64 / 5);
    }
}

#[test]
#[ignore = "requires live TLS PostgreSQL HA cluster via PQVCS_TEST_PG_URL"]
fn create_exclusive_batch_verifies_created_rows_and_reduces_sql_round_trips() {
    let url = pg_url();
    let pem = ca_pem();
    let scope = unique_scope(91);
    let mut store = build_store(&url, pem, scope, 256 * 1024);
    store.install_schema().expect("install schema");

    // Warm up the pool so TLS handshakes and initial probes are excluded.
    let warm_path = StoragePath::parse(b"exclusive-batch/warm").expect("warm path");
    store
        .create_exclusive(&warm_path, b"warm")
        .expect("warm write");

    // 1. 64 distinct objects within one 8 MiB / 64-row budget.
    let count = 64usize;
    let paths: Vec<StoragePath> = (0..count)
        .map(|i| {
            StoragePath::parse(format!("exclusive-batch/obj/{i:04}").as_bytes()).expect("path")
        })
        .collect();
    let payloads: Vec<Vec<u8>> = (0..count)
        .map(|i| format!("exclusive-payload-{i:04}").into_bytes())
        .collect();
    let batch: Vec<(&StoragePath, &[u8])> = paths
        .iter()
        .zip(payloads.iter())
        .map(|(p, b)| (p, b.as_slice()))
        .collect();

    let before = store.pool_stats();
    let outcomes = store
        .create_exclusive_batch(&batch)
        .expect("batched create_exclusive_batch");
    let after = store.pool_stats();
    let sql_rts = after.sql_round_trips - before.sql_round_trips;

    assert_eq!(outcomes.len(), count);
    assert!(outcomes
        .iter()
        .all(|o| *o == CreateExclusiveOutcome::Created));
    // Expected: BEGIN + 1 fence + 1 chunk insert + 1 object insert + COMMIT + 1 verify SELECT = 6
    // (plus at most 1-2 cached probe refreshes), far below 3 * 64 = 192 per-item statements.
    assert!(
        sql_rts <= 10,
        "expected O(1) <= 10 SQL round-trips for 64-object batch, got {sql_rts}"
    );

    // 2. Partial conflict + shared payload + in-batch duplicate path.
    let new_path = StoragePath::parse(b"exclusive-batch/new-a").expect("new path");
    let shared_path = StoragePath::parse(b"exclusive-batch/new-b").expect("shared path");
    let mixed_outcomes = store
        .create_exclusive_batch(&[
            (&paths[0], payloads[0].as_slice()),
            (&new_path, b"shared-body"),
            (&shared_path, b"shared-body"),
            (&new_path, b"shared-body"),
        ])
        .expect("mixed batch");
    assert_eq!(
        mixed_outcomes,
        vec![
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
        ]
    );

    // 3. All-existing retry skips commit and post-commit verification.
    let before_retry = store.pool_stats();
    let retry_outcomes = store
        .create_exclusive_batch(&batch)
        .expect("all-existing retry");
    let after_retry = store.pool_stats();
    let retry_sql_rts = after_retry.sql_round_trips - before_retry.sql_round_trips;
    assert!(retry_outcomes
        .iter()
        .all(|o| *o == CreateExclusiveOutcome::AlreadyExists));
    assert!(
        retry_sql_rts <= 8,
        "expected O(1) <= 8 SQL round-trips for all-existing retry, got {retry_sql_rts}"
    );
}
