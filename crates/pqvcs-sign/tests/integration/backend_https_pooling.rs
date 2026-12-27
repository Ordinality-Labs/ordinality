//! Integration tests for HTTPS keep-alive connection pooling, parallel
//! transparency log batch submission, and `Connection: close` handling.

use std::fs;
use std::sync::Arc;

use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};

use crate::backend_https_helpers::{
    b64_std_decode, extract_json_str, node_hash, now_secs, LocalHttpsServer,
};
use crate::common::Tool;

#[test]
fn batch_sign_with_keep_alive_kms_and_tlog_reuses_tls_connections() {
    let tool = Tool::new("batch-kms-tlog-keepalive");
    let kms_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let kms_key_id = hex::encode(kms_pair.key_id().as_bytes());
    let kms_alg = std::str::from_utf8(kms_pair.alg().id()).unwrap().to_owned();
    let kms_pub_hex = hex::encode(kms_pair.public().encode());

    let kms_pair_srv = Arc::clone(&kms_pair);
    let kms_srv = LocalHttpsServer::start_keep_alive(Box::new(move |method, path, body| {
        if method == "GET" && path.starts_with("/v1/keys/") && !path.ends_with("/sign") {
            (
                200,
                format!(r#"{{"algorithm":"{kms_alg}","public_key":"{kms_pub_hex}"}}"#),
            )
        } else if method == "POST" && path.starts_with("/v1/keys/") && path.ends_with("/sign") {
            let body_str = std::str::from_utf8(body).unwrap();
            let payload_b64 = extract_json_str(body_str, "message_b64");
            let payload = b64_std_decode(&payload_b64);
            let sig = kms_pair_srv.sign(&payload).unwrap();
            (
                200,
                format!(r#"{{"signature":"{}"}}"#, hex::encode(sig.bytes())),
            )
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let log_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());
    let log_pair_srv = Arc::clone(&log_pair);
    let tlog_srv = LocalHttpsServer::start_keep_alive(Box::new(move |method, path, body| {
        if method == "POST" && path == "/v1/entries" {
            let body_str = std::str::from_utf8(body).unwrap();
            let statement_id = extract_json_str(body_str, "statement_id");
            let statement_b64 = extract_json_str(body_str, "statement_b64");
            let statement_bytes = b64_std_decode(&statement_b64);

            let integrated_time_ms = now_secs() * 1000;
            let leaf0 = leaf_hash(HashAlgorithm::Sha384, b"earlier-log-entry");
            let leaf1_payload = tlog_leaf_payload(&statement_bytes, integrated_time_ms);
            let leaf1 = leaf_hash(HashAlgorithm::Sha384, &leaf1_payload);
            let root = node_hash(HashAlgorithm::Sha384, &leaf0, &leaf1);

            let origin = "ordinality.example/tlog/v1";
            let tree_size = 2u64;
            let checkpoint_time_ms = integrated_time_ms + 50;
            let cp_payload = tlog_checkpoint_payload(
                origin,
                tree_size,
                HashAlgorithm::Sha384,
                &root,
                checkpoint_time_ms,
            );
            let cp_sig = log_pair_srv.sign(&cp_payload).unwrap();
            let proof_json = render_tlog_proof_json(
                &statement_id,
                1,
                integrated_time_ms,
                &[leaf0.to_vec()],
                origin,
                tree_size,
                HashAlgorithm::Sha384,
                &root,
                checkpoint_time_ms,
                log_pair_srv.public(),
                &cp_sig,
            );
            (200, proof_json)
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let ca_path = tool.dir().join("combined-ca.pem");
    fs::write(&ca_path, format!("{}{}", kms_srv.ca_pem, tlog_srv.ca_pem)).unwrap();

    const ARTIFACT_COUNT: usize = 20;
    let mut artifacts = Vec::with_capacity(ARTIFACT_COUNT);
    for i in 0..ARTIFACT_COUNT {
        let path = tool.dir().join(format!("artifact-{i:02}.bin"));
        fs::write(&path, format!("release artifact payload #{i:02}")).unwrap();
        artifacts.push(path);
    }

    let kms_endpoint = kms_srv.base_url();
    let tlog_url = tlog_srv.base_url();
    let mut cmd_args: Vec<String> = vec![
        "sign".to_owned(),
        "--signer-backend".to_owned(),
        "cloud-kms".to_owned(),
        "--key-uri".to_owned(),
        "kms://ordinality-test/keys/batch".to_owned(),
        "--tlog-url".to_owned(),
        tlog_url,
        "--ca-bundle".to_owned(),
        ca_path.to_str().unwrap().to_owned(),
    ];
    for a in &artifacts {
        cmd_args.push(a.to_str().unwrap().to_owned());
    }

    let started = std::time::Instant::now();
    let sign_out = tool
        .command(&cmd_args)
        .env("PQVCS_KMS_ENDPOINT", &kms_endpoint)
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let kms_conns = kms_srv.accepted_connections();
    let tlog_conns = tlog_srv.accepted_connections();
    let total_conns = kms_conns + tlog_conns;
    eprintln!(
        "BENCHMARK_20_ARTIFACTS: elapsed_ms={} kms_tls_conns={} tlog_tls_conns={} total_tls_conns={}",
        elapsed.as_millis(),
        kms_conns,
        tlog_conns,
        total_conns
    );

    let avail = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let max_kms_workers = avail.min(ARTIFACT_COUNT);
    let max_tlog_workers = avail.min(8).min(ARTIFACT_COUNT);

    // Verify deterministic output order in Human mode.
    let stdout = String::from_utf8_lossy(&sign_out.stdout);
    let tlog_lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("tlog "))
        .collect();
    assert_eq!(tlog_lines.len(), ARTIFACT_COUNT, "{stdout}");
    for (i, line) in tlog_lines.iter().enumerate() {
        let expected_name = format!("artifact-{i:02}.bin.pqsig.tlog.json");
        assert!(
            line.contains(&expected_name),
            "expected {expected_name} at index {i}, got: {line}"
        );
    }

    kms_srv.shutdown();
    tlog_srv.shutdown();

    // Connection counts must stay bounded by worker count instead of 2N + 1.
    assert!(
        kms_conns <= max_kms_workers && kms_conns < ARTIFACT_COUNT + 1,
        "expected KMS TLS connections ({kms_conns}) <= max_kms_workers ({max_kms_workers}) and < {}",
        ARTIFACT_COUNT + 1
    );
    assert!(
        tlog_conns <= max_tlog_workers && tlog_conns < ARTIFACT_COUNT,
        "expected tlog TLS connections ({tlog_conns}) <= max_tlog_workers ({max_tlog_workers}) and < {ARTIFACT_COUNT}"
    );

    // Offline verification of all 20 artifacts and sidecar proofs succeeds.
    let mut verify_args: Vec<String> = vec![
        "verify".to_owned(),
        "--offline".to_owned(),
        "--key".to_owned(),
        kms_key_id,
        "--tlog-key".to_owned(),
        log_key_id,
    ];
    for a in &artifacts {
        verify_args.push(a.to_str().unwrap().to_owned());
    }
    let verify_out = tool.run(&verify_args);
    assert!(
        verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn https_client_handles_server_connection_close_cleanly() {
    let tool = Tool::new("https-conn-close");
    let kms_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let kms_key_id = hex::encode(kms_pair.key_id().as_bytes());
    let kms_alg = std::str::from_utf8(kms_pair.alg().id()).unwrap().to_owned();
    let kms_pub_hex = hex::encode(kms_pair.public().encode());

    let kms_pair_srv = Arc::clone(&kms_pair);
    // `LocalHttpsServer::start` sends `Connection: close` and closes after every response.
    let srv = LocalHttpsServer::start(Box::new(move |method, path, body| {
        if method == "GET" && path.starts_with("/v1/keys/") && !path.ends_with("/sign") {
            (
                200,
                format!(r#"{{"algorithm":"{kms_alg}","public_key":"{kms_pub_hex}"}}"#),
            )
        } else if method == "POST" && path.starts_with("/v1/keys/") && path.ends_with("/sign") {
            let body_str = std::str::from_utf8(body).unwrap();
            let payload_b64 = extract_json_str(body_str, "message_b64");
            let payload = b64_std_decode(&payload_b64);
            let sig = kms_pair_srv.sign(&payload).unwrap();
            (
                200,
                format!(r#"{{"signature":"{}"}}"#, hex::encode(sig.bytes())),
            )
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let ca_path = tool.dir().join("close-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    let mut artifacts = Vec::new();
    for i in 0..4 {
        let path = tool.dir().join(format!("close-{i}.bin"));
        fs::write(&path, format!("connection close payload {i}")).unwrap();
        artifacts.push(path);
    }

    let mut cmd_args: Vec<String> = vec![
        "sign".to_owned(),
        "--signer-backend".to_owned(),
        "cloud-kms".to_owned(),
        "--key-uri".to_owned(),
        "kms://ordinality-test/keys/close".to_owned(),
        "--ca-bundle".to_owned(),
        ca_path.to_str().unwrap().to_owned(),
    ];
    for a in &artifacts {
        cmd_args.push(a.to_str().unwrap().to_owned());
    }

    let sign_out = tool
        .command(&cmd_args)
        .env("PQVCS_KMS_ENDPOINT", srv.base_url())
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert_eq!(srv.accepted_connections(), 5);
    srv.shutdown();

    let mut verify_args: Vec<String> = vec!["verify".to_owned(), "--key".to_owned(), kms_key_id];
    for a in &artifacts {
        verify_args.push(a.to_str().unwrap().to_owned());
    }
    let verify_out = tool.run(&verify_args);
    assert!(
        verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}
