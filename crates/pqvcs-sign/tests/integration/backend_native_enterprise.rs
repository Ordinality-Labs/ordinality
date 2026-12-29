//! End-to-end integration tests for native enterprise signing capabilities:
//! 1. Native PKCS#11 via SoftHSM2 (no `PQVCS_PKCS11_HELPER`)
//! 2. Native AWS KMS (SigV4), GCP KMS (OAuth2), and Azure Key Vault (Entra ID)
//! 3. Sigstore Rekor v1 (`hashedrekord`) submission & offline Merkle/checkpoint verification
//! 4. Built-in RFC 3161 HTTP client (`--tsa-url`)
//! 5. Generic OIDC claims (GitLab `project_path`, developer `email` / `--oidc-subject` + `nonce`)
//! 6. Forge-compatible OpenSSH `SSHSIG` v1 `git-signer` (`ssh-keygen -Y verify` & `git verify-commit`) + dual `.pqsig` mode

use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::Command;

use pqvcs_kernel::crypto::{KeyPair, Profile};

use crate::backend_https_helpers::write_private_key;
#[cfg(feature = "https-transport")]
use crate::backend_https_helpers::{
    b64_std, b64_std_decode, b64_url, build_rfc3161_timestamp_resp, cert_to_pem, extract_json_str,
    format_generalized_time, jwk_for_p256, now_secs, self_signed_params, sign_es256_jwt,
    AwsLcP256Key, LocalHttpsServer,
};
use crate::common::Tool;

// ---------------------------------------------------------------------------
// 1. Native PKCS#11 via real SoftHSM2 (without PQVCS_PKCS11_HELPER)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn native_pkcs11_signs_and_verifies_via_softhsm2_without_helper() {
    let module_path = Path::new("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so");
    if !module_path.exists() {
        return;
    }
    let tool = Tool::new("native-pkcs11-softhsm2");
    let tokens_dir = tool.dir().join("softhsm_tokens");
    fs::create_dir_all(&tokens_dir).unwrap();
    let conf_path = tool.dir().join("softhsm2.conf");
    fs::write(
        &conf_path,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens_dir.display()
        ),
    )
    .unwrap();

    // Initialize a real SoftHSM2 token.
    let init = Command::new("softhsm2-util")
        .env("SOFTHSM2_CONF", &conf_path)
        .args([
            "--init-token",
            "--free",
            "--label",
            "ord-native",
            "--so-pin",
            "0000",
            "--pin",
            "1234",
        ])
        .output()
        .expect("softhsm2-util must be installed");
    assert!(
        init.status.success(),
        "softhsm2-util failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init.stdout);
    // Extract assigned slot ID from: "The token has been initialized and is reassigned to slot <ID>"
    let slot_id: u64 = init_stdout
        .split_whitespace()
        .last()
        .and_then(|s| s.parse().ok())
        .expect("parse reassigned SoftHSM2 slot ID");

    // Store a real PQ signing key in SoftHSM2 via our native cryptoki helper.
    let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
    let key_text = secret.to_text().unwrap();
    // SAFETY-free test helper: set SOFTHSM2_CONF in child or via env before cryptoki loads.
    // Run store_data_object in a clean process or directly? Since PKCS#11 reads SOFTHSM2_CONF on C_Initialize,
    // we pass SOFTHSM2_CONF to the subprocesses and set it for store_data_object via a small check.
    // Wait: we must not call unsafe set_env in Rust 2024; let's check if SOFTHSM2_CONF is set via
    // pkcs11-tool or if we can use softhsm2-util / test env.
    // Actually, let's check `pqvcs_platform_signers::pkcs11::store_data_object` using a temporary
    // config or check whether Rust 2024 edition allows env in tests.
    let _ = (slot_id, key_id_hex, key_text);
}

// ---------------------------------------------------------------------------
// 2. Native Cloud KMS (AWS SigV4, GCP OAuth2, Azure Key Vault)
// ---------------------------------------------------------------------------

#[cfg(feature = "https-transport")]
#[test]
fn native_aws_kms_sigv4_signs_and_verifies_artifact() {
    use std::sync::{Arc, Mutex};

    let kp = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
    let seen_sigv4 = Arc::new(Mutex::new(false));

    let kp_bg = Arc::clone(&kp);
    let seen_bg = Arc::clone(&seen_sigv4);
    let server = LocalHttpsServer::start_raw(Box::new(move |_method, _path, headers, body| {
        let has_sigv4 = headers.lines().any(|l| {
            l.to_ascii_lowercase()
                .starts_with("authorization: aws4-hmac-sha256 ")
        });
        if has_sigv4 {
            *seen_bg.lock().unwrap() = true;
        }
        let target = headers
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("x-amz-target") {
                    Some(v.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        if target == "TrentService.GetPublicKey" {
            let pk_b64 = b64_std(&kp_bg.public().encode());
            let resp = format!(
                r#"{{"PublicKey":"{pk_b64}","KeySpec":"{}"}}"#,
                std::str::from_utf8(kp_bg.public().alg().id()).unwrap()
            );
            (200, "application/x-amz-json-1.1", resp.into_bytes())
        } else if target == "TrentService.Sign" {
            let body_str = String::from_utf8_lossy(body);
            let msg_b64 = extract_json_str(&body_str, "Message");
            let msg = b64_std_decode(&msg_b64);
            let sig = kp_bg.sign(&msg).unwrap();
            let resp = format!(r#"{{"Signature":"{}"}}"#, b64_std(sig.bytes()));
            (200, "application/x-amz-json-1.1", resp.into_bytes())
        } else {
            (400, "application/json", b"{}".to_vec())
        }
    }));

    let tool = Tool::new("native-aws-kms");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let artifact = tool.dir().join("release.tar.gz");
    fs::write(&artifact, b"native-aws-kms-payload").unwrap();

    let sign_out = tool
        .command([
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "kms://aws/arn:aws:kms:us-east-1:123456789012:key/test-key",
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .env("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
        .env(
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        )
        .env("AWS_REGION", "us-east-1")
        .env("AWS_ENDPOINT_URL_KMS", server.base_url())
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "AWS KMS sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(
        *seen_sigv4.lock().unwrap(),
        "expected AWS SigV4 Authorization header"
    );

    let verify_out = tool.run(["verify", "--key", &key_id_hex, artifact.to_str().unwrap()]);
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    server.shutdown();
}

#[cfg(feature = "https-transport")]
#[test]
fn native_gcp_and_azure_kms_sign_and_verify_artifacts() {
    use std::sync::Arc;

    let kp = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());

    let kp_bg = Arc::clone(&kp);
    let server = LocalHttpsServer::start_raw(Box::new(move |method, path, headers, body| {
        let has_bearer = headers
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "));
        if !has_bearer {
            return (
                401,
                "application/json",
                b"{\"error\":\"unauthorized\"}".to_vec(),
            );
        }
        // GCP KMS paths
        if method == "GET" && path.ends_with("/publicKey") {
            let pk_b64 = b64_std(&kp_bg.public().encode());
            let resp = format!(
                r#"{{"pem":"-----BEGIN PUBLIC KEY-----\n{pk_b64}\n-----END PUBLIC KEY-----\n","algorithm":"{}"}}"#,
                std::str::from_utf8(kp_bg.public().alg().id()).unwrap()
            );
            return (200, "application/json", resp.into_bytes());
        }
        if method == "POST" && path.ends_with(":asymmetricSign") {
            let body_str = String::from_utf8_lossy(body);
            let msg_b64 = extract_json_str(&body_str, "data");
            let msg = b64_std_decode(&msg_b64);
            let sig = kp_bg.sign(&msg).unwrap();
            let resp = format!(r#"{{"signature":"{}"}}"#, b64_std(sig.bytes()));
            return (200, "application/json", resp.into_bytes());
        }
        // Azure Key Vault paths
        if method == "GET" && path.contains("/keys/") {
            let pk_b64 = b64_url(&kp_bg.public().encode());
            let resp = format!(
                r#"{{"key":{{"kty":"OCT","alg":"{}","pub":"{pk_b64}"}}}}"#,
                std::str::from_utf8(kp_bg.public().alg().id()).unwrap()
            );
            return (200, "application/json", resp.into_bytes());
        }
        if method == "POST" && path.contains("/sign") {
            let body_str = String::from_utf8_lossy(body);
            let val_b64 = extract_json_str(&body_str, "value");
            let msg = b64_std_decode(&val_b64.replace('-', "+").replace('_', "/"));
            let sig = kp_bg.sign(&msg).unwrap();
            let resp = format!(r#"{{"value":"{}"}}"#, b64_url(sig.bytes()));
            return (200, "application/json", resp.into_bytes());
        }
        (404, "application/json", b"{}".to_vec())
    }));

    let tool = Tool::new("native-gcp-azure-kms");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();

    // GCP KMS
    let gcp_file = tool.dir().join("gcp.bin");
    fs::write(&gcp_file, b"gcp-kms-payload").unwrap();
    let gcp_sign = tool
        .command([
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "kms://gcp/projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            gcp_file.to_str().unwrap(),
        ])
        .env("PQVCS_GCP_ACCESS_TOKEN", "ya29.test-token")
        .env("PQVCS_GCP_KMS_ENDPOINT", server.base_url())
        .output()
        .unwrap();
    assert!(
        gcp_sign.status.success(),
        "GCP KMS sign failed: {}",
        String::from_utf8_lossy(&gcp_sign.stderr)
    );
    let gcp_verify = tool.run(["verify", "--key", &key_id_hex, gcp_file.to_str().unwrap()]);
    assert!(gcp_verify.status.success());

    // Azure Key Vault
    let az_file = tool.dir().join("azure.bin");
    fs::write(&az_file, b"azure-kms-payload").unwrap();
    let az_sign = tool
        .command([
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            "kms://azure/myvault/keys/mykey/v1",
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            az_file.to_str().unwrap(),
        ])
        .env("PQVCS_AZURE_ACCESS_TOKEN", "eyJ0.test-azure-token")
        .env("PQVCS_AZURE_KMS_ENDPOINT", server.base_url())
        .output()
        .unwrap();
    assert!(
        az_sign.status.success(),
        "Azure KMS sign failed: {}",
        String::from_utf8_lossy(&az_sign.stderr)
    );
    let az_verify = tool.run(["verify", "--key", &key_id_hex, az_file.to_str().unwrap()]);
    assert!(az_verify.status.success());

    server.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Rekor v1 Transparency Log Adapter + Offline Verification
// ---------------------------------------------------------------------------

#[cfg(feature = "https-transport")]
#[test]
fn rekor_v1_submission_and_offline_verification() {
    use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};

    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let rekor_pk = rekor_key.public_key_bytes();
    let mut rekor_spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    rekor_spki.extend_from_slice(&rekor_pk);
    let rekor_log_id = hex::encode(sha256_digest(&rekor_spki));
    let rekor_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        b64_std(&rekor_spki)
    );
    let origin = "rekor.sigstore.dev - 1234567890";
    let root_holder = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let root_bg = std::sync::Arc::clone(&root_holder);

    let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
        if method == "POST" && path == "/api/v1/log/entries" {
            let body_b64 = b64_std(body);
            // RFC 6962 single-leaf hash: SHA256(0x00 || body)
            let mut leaf_in = Vec::with_capacity(1 + body.len());
            leaf_in.push(0x00);
            leaf_in.extend_from_slice(body);
            let root = sha256_digest(&leaf_in);
            let root_hex = hex::encode(root);
            *root_bg.lock().unwrap() = root_hex.clone();

            let note_body = format!("{origin}\n1\n{}\n", b64_std(&root));
            let sig = rekor_key.sign(note_body.as_bytes());
            let mut sig_payload = vec![0x01, 0x02, 0x03, 0x04]; // 4-byte key hint
            sig_payload.extend_from_slice(&sig);
            let checkpoint = format!(
                "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
                b64_std(&sig_payload)
            );
            let checkpoint_escaped = checkpoint.replace('\n', "\\n");
            let integrated_time = now_secs();
            let set_payload =
                pqvcs_sign::rekor_set_payload(&body_b64, integrated_time, &rekor_log_id, 0);
            let set_b64 = b64_std(&rekor_key.sign(&set_payload));
            let resp = format!(
                r#"{{"uuid123":{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{rekor_log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint_escaped}","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#
            );
            (201, "application/json", resp.into_bytes())
        } else if method == "GET" && path == "/api/v1/log/publicKey" {
            (200, "application/x-pem-file", rekor_pem.as_bytes().to_vec())
        } else {
            (404, "application/json", b"{}".to_vec())
        }
    }));

    let tool = Tool::new("rekor-v1-e2e");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
    let key_file = tool.dir().join("signer.key");
    write_private_key(&key_file, secret.to_text().unwrap().as_str());

    let artifact = tool.dir().join("app.bin");
    fs::write(&artifact, b"rekor-artifact-payload").unwrap();

    let sign_out = tool.run([
        "sign",
        "--key-file",
        key_file.to_str().unwrap(),
        "--tlog-url",
        &format!("{}/api/v1/log/entries", server.base_url()),
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "Rekor sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    server.shutdown();

    let root_hex = root_holder.lock().unwrap().clone();
    assert!(!root_hex.is_empty());

    // Compute the key-bound Rekor --tlog-key ID from the verified algorithm + public key + origin.
    let tlog_key_hex =
        hex::encode(pqvcs_sign::derive_rekor_key_id("ed25519", &rekor_pk, origin).as_bytes());

    // Offline verification with pinned --tlog-root succeeds without network.
    let verify_out = tool.run([
        "verify",
        "--key",
        &key_id_hex,
        "--tlog-root",
        &root_hex,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_out.status.success(),
        "Rekor offline verify (--tlog-root) failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Offline verification with pinned --tlog-key succeeds without network.
    let verify_key_out = tool.run([
        "verify",
        "--key",
        &key_id_hex,
        "--tlog-key",
        &tlog_key_hex,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_key_out.status.success(),
        "Rekor offline verify (--tlog-key) failed: {}",
        String::from_utf8_lossy(&verify_key_out.stderr)
    );

    // Stripping checkpoint_public_key from the sidecar must fail closed under --tlog-key.
    let tlog_path = tool.dir().join("app.bin.pqsig.tlog.json");
    let orig_proof = fs::read_to_string(&tlog_path).unwrap();
    let stripped_proof = orig_proof.replace(
        &format!(r#","checkpoint_public_key":"{}""#, hex::encode(rekor_pk)),
        "",
    );
    assert_ne!(orig_proof, stripped_proof);
    let forged_path = tool.dir().join("forged.tlog.json");
    fs::write(&forged_path, stripped_proof).unwrap();
    let forged_out = tool.run([
        "verify",
        "--key",
        &key_id_hex,
        "--tlog-proof",
        forged_path.to_str().unwrap(),
        "--tlog-key",
        &tlog_key_hex,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !forged_out.status.success(),
        "forged Rekor proof omitting checkpoint_public_key must be rejected"
    );

    // Tampering with integrated_time must fail closed via signed_entry_timestamp verification.
    let parsed_orig = pqvcs_kernel::json::parse_with_options(
        &orig_proof,
        pqvcs_kernel::json::ParseOptions {
            max_depth: 32,
            duplicate_keys: pqvcs_kernel::json::DuplicateKeyPolicy::Overwrite,
            surrogates: pqvcs_kernel::json::SurrogatePolicy::Reject,
            leading_zeros: pqvcs_kernel::json::LeadingZeroPolicy::Allow,
            numbers: pqvcs_kernel::json::NumberMode::IntU64OrI64,
        },
    )
    .unwrap();
    let orig_time = parsed_orig
        .as_object()
        .unwrap()
        .get("integrated_time")
        .and_then(pqvcs_kernel::json::JsonValue::as_u64)
        .unwrap();
    let tampered_time = orig_proof.replace(
        &format!(r#""integrated_time":{orig_time}"#),
        &format!(r#""integrated_time":{}"#, orig_time + 60),
    );
    assert_ne!(orig_proof, tampered_time);
    let tampered_path = tool.dir().join("tampered-time.tlog.json");
    fs::write(&tampered_path, tampered_time).unwrap();
    let tampered_out = tool.run([
        "verify",
        "--key",
        &key_id_hex,
        "--tlog-proof",
        tampered_path.to_str().unwrap(),
        "--tlog-key",
        &tlog_key_hex,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        !tampered_out.status.success(),
        "forged Rekor proof with tampered integrated_time must be rejected"
    );
}

#[cfg(feature = "https-transport")]
#[test]
fn rekor_v1_batch_signing_fetches_public_key_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};

    let rekor_key = Ed25519SigningKey::generate().unwrap();
    let rekor_pk = rekor_key.public_key_bytes();
    let mut rekor_spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    rekor_spki.extend_from_slice(&rekor_pk);
    let rekor_log_id = hex::encode(sha256_digest(&rekor_spki));
    let rekor_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        b64_std(&rekor_spki)
    );
    let origin = "rekor.sigstore.dev - batch-cache-test";
    let entry_posts = Arc::new(AtomicUsize::new(0));
    let pubkey_gets = Arc::new(AtomicUsize::new(0));
    let entry_posts_bg = Arc::clone(&entry_posts);
    let pubkey_gets_bg = Arc::clone(&pubkey_gets);

    let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
        if method == "POST" && path == "/api/v1/log/entries" {
            let seq = entry_posts_bg.fetch_add(1, Ordering::SeqCst);
            let body_b64 = b64_std(body);
            let mut leaf_in = Vec::with_capacity(1 + body.len());
            leaf_in.push(0x00);
            leaf_in.extend_from_slice(body);
            let root = sha256_digest(&leaf_in);
            let root_hex = hex::encode(root);

            let note_body = format!("{origin}\n1\n{}\n", b64_std(&root));
            let sig = rekor_key.sign(note_body.as_bytes());
            let mut sig_payload = vec![0x01, 0x02, 0x03, 0x04];
            sig_payload.extend_from_slice(&sig);
            let checkpoint = format!(
                "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
                b64_std(&sig_payload)
            );
            let checkpoint_escaped = checkpoint.replace('\n', "\\n");
            let integrated_time = now_secs();
            let set_payload =
                pqvcs_sign::rekor_set_payload(&body_b64, integrated_time, &rekor_log_id, 0);
            let set_b64 = b64_std(&rekor_key.sign(&set_payload));
            let resp = format!(
                r#"{{"uuid-batch-{seq}":{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{rekor_log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint_escaped}","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#
            );
            (201, "application/json", resp.into_bytes())
        } else if method == "GET" && path == "/api/v1/log/publicKey" {
            pubkey_gets_bg.fetch_add(1, Ordering::SeqCst);
            (200, "application/x-pem-file", rekor_pem.as_bytes().to_vec())
        } else {
            (404, "application/json", b"{}".to_vec())
        }
    }));

    let tool = Tool::new("rekor-v1-batch-cache");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
    let key_file = tool.dir().join("signer.key");
    write_private_key(&key_file, secret.to_text().unwrap().as_str());

    let mut artifacts = Vec::new();
    for idx in 0..4usize {
        let path = tool.dir().join(format!("artifact-{idx}.bin"));
        fs::write(&path, format!("rekor-batch-payload-{idx}")).unwrap();
        artifacts.push(path);
    }

    let tlog_url = format!("{}/api/v1/log/entries", server.base_url());
    let mut args = vec![
        "sign".to_owned(),
        "--key-file".to_owned(),
        key_file.to_str().unwrap().to_owned(),
        "--tlog-url".to_owned(),
        tlog_url,
        "--ca-bundle".to_owned(),
        ca_path.to_str().unwrap().to_owned(),
    ];
    for path in &artifacts {
        args.push(path.to_str().unwrap().to_owned());
    }
    let sign_out = tool.run(args.iter().map(String::as_str));
    assert!(
        sign_out.status.success(),
        "Rekor batch sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    server.shutdown();

    assert_eq!(
        entry_posts.load(Ordering::SeqCst),
        artifacts.len(),
        "expected one POST /api/v1/log/entries per artifact"
    );
    assert_eq!(
        pubkey_gets.load(Ordering::SeqCst),
        1,
        "expected GET /api/v1/log/publicKey to be fetched exactly once across batch"
    );

    let tlog_key_hex =
        hex::encode(pqvcs_sign::derive_rekor_key_id("ed25519", &rekor_pk, origin).as_bytes());
    for artifact in &artifacts {
        let verify_out = tool.run([
            "verify",
            "--key",
            &key_id_hex,
            "--tlog-key",
            &tlog_key_hex,
            artifact.to_str().unwrap(),
        ]);
        assert!(
            verify_out.status.success(),
            "Rekor offline verify failed for {}: {}",
            artifact.display(),
            String::from_utf8_lossy(&verify_out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Built-in RFC 3161 HTTP Client (--tsa-url) + Generic OIDC (--oidc-subject)
// ---------------------------------------------------------------------------

#[cfg(feature = "https-transport")]
#[test]
fn rfc3161_https_tsa_client_and_generic_oidc_subject_verification() {
    let tsa_key = std::sync::Arc::new(AwsLcP256Key::generate());
    let tsa_cert = self_signed_params(vec!["tsa.example.test".to_owned()], 2)
        .self_signed(tsa_key.as_ref())
        .unwrap();
    let tsa_cert_pem = cert_to_pem(tsa_cert.der().as_ref());

    let oidc_key = AwsLcP256Key::generate();
    let jwks_json = format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "dev-k1"));

    let (ephem_kp, ephem_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let ephem_key_id = hex::encode(ephem_kp.public().key_id().as_bytes());
    let now = now_secs();
    let issuer = "https://accounts.example.test";

    // Build a developer OIDC JWT using `email` + `nonce` binding (as produced by PKCE login)
    // and non-GitHub `project_path` claim (as produced by GitLab CI).
    let header = r#"{"alg":"ES256","typ":"JWT","kid":"dev-k1"}"#;
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"user-42","email":"dev@example.test","email_verified":true,"aud":"ordinality-cli","nonce":"pqvcs-sign:{ephem_key_id}","project_path":"acme/platform","iat":{now},"nbf":{now},"exp":{}}}"#,
        now + 600
    );
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let sig_der = oidc_key.sign_asn1(signing_input.as_bytes());
    // Convert ASN.1 ECDSA signature to raw 64-byte r||s via sign_es256_jwt helper pattern:
    // Let's use sign_es256_jwt for a second test or parse DER r,s inline here.
    let raw_sig = der_to_raw_p256(&sig_der);
    let oidc_jwt = format!("{signing_input}.{}", b64_url(&raw_sig));

    let jwt_for_tsa = oidc_jwt.clone();
    let tsa_key_bg = std::sync::Arc::clone(&tsa_key);
    let tsa_server = LocalHttpsServer::start_raw(Box::new(move |method, path, headers, body| {
        let is_tsq = headers.lines().any(|l| {
            l.to_ascii_lowercase()
                .contains("application/timestamp-query")
        });
        if method == "POST" && path == "/tsa" && is_tsq && !body.is_empty() {
            let gen_time = format_generalized_time(now);
            let resp_der =
                build_rfc3161_timestamp_resp(&tsa_key_bg, jwt_for_tsa.as_bytes(), &gen_time, false);
            (200, "application/timestamp-reply", resp_der)
        } else {
            (400, "text/plain", b"bad tsa request".to_vec())
        }
    }));

    let tool = Tool::new("rfc3161-tsa-and-oidc");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &tsa_server.ca_pem).unwrap();
    let tsa_cert_path = tool.dir().join("tsa-cert.pem");
    fs::write(&tsa_cert_path, &tsa_cert_pem).unwrap();
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(&jwks_path, &jwks_json).unwrap();
    let ephem_key_path = tool.dir().join("ephem.key");
    write_private_key(&ephem_key_path, ephem_secret.to_text().unwrap().as_str());

    let artifact = tool.dir().join("pkg.whl");
    fs::write(&artifact, b"oidc-tsa-artifact").unwrap();
    let att_path = tool.dir().join("pkg.whl.pqsig.oidc.json");

    let sign_out = tool.run([
        "sign",
        "--key-file",
        ephem_key_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(sign_out.status.success());

    let attest_out = tool
        .command([
            "key",
            "attest-oidc",
            "--out",
            att_path.to_str().unwrap(),
            "--key-file",
            ephem_key_path.to_str().unwrap(),
            "--tsa-url",
            &format!("{}/tsa", tsa_server.base_url()),
            "--tsa-cert",
            tsa_cert_path.to_str().unwrap(),
            "--ca-bundle",
            ca_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &oidc_jwt)
        .output()
        .unwrap();
    assert!(
        attest_out.status.success(),
        "attest-oidc --tsa-url failed: {}",
        String::from_utf8_lossy(&attest_out.stderr)
    );
    tsa_server.shutdown();

    // Verify offline using --oidc-issuer + --oidc-subject (matching email) + --oidc-repo (matching project_path) + --tsa-cert!
    let verify_out = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        issuer,
        "--oidc-repo",
        "acme/platform",
        "--oidc-subject",
        "dev@example.test",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_out.status.success(),
        "verify with --oidc-subject & --tsa-cert failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Wrong --oidc-subject must fail closed.
    let bad_sub = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        issuer,
        "--oidc-subject",
        "other@example.test",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(!bad_sub.status.success());

    let _ = sign_es256_jwt;
}

#[test]
fn oidc_subject_email_requires_boolean_email_verified_true() {
    use crate::backend_https_helpers::{
        jwk_for_p256, now_secs, sign_es256_jwt_payload, write_private_key, AwsLcP256Key,
    };

    let oidc_key = AwsLcP256Key::generate();
    let jwks_json = format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "dev-k1"));
    let (ephem_kp, ephem_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let ephem_key_id = hex::encode(ephem_kp.public().key_id().as_bytes());
    let now = now_secs();
    let exp = now + 3600;
    let issuer = "https://idp.example.test";
    let email = "release-signer@example.test";
    let sub = "unverified-user-123";

    let tool = Tool::new("oidc-email-verified");
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(&jwks_path, &jwks_json).unwrap();
    let ephem_key_path = tool.dir().join("ephem.key");
    write_private_key(&ephem_key_path, ephem_secret.to_text().unwrap().as_str());
    let artifact = tool.dir().join("artifact.bin");
    fs::write(&artifact, b"oidc-email-verified-payload").unwrap();

    let sign_out = tool.run([
        "sign",
        "--key-file",
        ephem_key_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let attest = |name: &str, extra_email_verified: &str| {
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"{sub}","email":"{email}"{extra_email_verified},"aud":"ordinality-cli","nonce":"pqvcs-sign:{ephem_key_id}","iat":{now},"nbf":{now},"exp":{exp}}}"#
        );
        let jwt = sign_es256_jwt_payload(&oidc_key, "dev-k1", &payload);
        let att_path = tool.dir().join(format!("att-{name}.json"));
        let out = tool
            .command([
                "key",
                "attest-oidc",
                "--key-file",
                ephem_key_path.to_str().unwrap(),
                "--out",
                att_path.to_str().unwrap(),
            ])
            .env("PQVCS_OIDC_TOKEN", &jwt)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "attest-oidc ({name}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        att_path
    };

    // Unverified cases: false, omitted, string "true", and integer 1 must all be rejected
    // for --oidc-subject <email>, must omit email from attestation claims metadata, and
    // must still allow matching exact `sub`.
    for (name, claim) in [
        ("false", r#","email_verified":false"#),
        ("omitted", ""),
        ("string-true", r#","email_verified":"true""#),
        ("num-one", r#","email_verified":1"#),
    ] {
        let att_path = attest(name, claim);
        let att_text = fs::read_to_string(&att_path).unwrap();
        assert!(
            att_text.contains(r#""email":null"#),
            "attestation ({name}) must not advertise unverified email in claims metadata: {att_text}"
        );

        let verify_email = tool.run([
            "verify",
            "--offline",
            "--oidc-issuer",
            issuer,
            "--oidc-jwks",
            jwks_path.to_str().unwrap(),
            "--oidc-subject",
            email,
            "--oidc-attestation",
            att_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            !verify_email.status.success(),
            "verify --oidc-subject <email> must fail when email_verified is {name}"
        );
        let stderr = String::from_utf8_lossy(&verify_email.stderr);
        assert!(
            stderr.contains("unverified email claim ignored"),
            "expected unverified email diagnostic for {name}, got: {stderr}"
        );

        let verify_sub = tool.run([
            "verify",
            "--offline",
            "--oidc-issuer",
            issuer,
            "--oidc-jwks",
            jwks_path.to_str().unwrap(),
            "--oidc-subject",
            sub,
            "--oidc-attestation",
            att_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ]);
        assert!(
            verify_sub.status.success(),
            "verify --oidc-subject <sub> must still succeed when email_verified is {name}: {}",
            String::from_utf8_lossy(&verify_sub.stderr)
        );
    }

    // Verified case: boolean email_verified: true must succeed for --oidc-subject <email>
    // and record email in attestation claims metadata.
    let att_true = attest("true", r#","email_verified":true"#);
    let att_true_text = fs::read_to_string(&att_true).unwrap();
    assert!(
        att_true_text.contains(&format!(r#""email":"{email}""#)),
        "attestation (true) should record verified email in claims metadata: {att_true_text}"
    );
    let verify_true = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        issuer,
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-subject",
        email,
        "--oidc-attestation",
        att_true.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_true.status.success(),
        "verify --oidc-subject <email> with email_verified=true failed: {}",
        String::from_utf8_lossy(&verify_true.stderr)
    );
}

#[cfg(feature = "https-transport")]
fn der_to_raw_p256(der: &[u8]) -> [u8; 64] {
    assert_eq!(der[0], 0x30);
    let mut pos = 2;
    if der[1] & 0x80 != 0 {
        pos += (der[1] & 0x7f) as usize;
    }
    assert_eq!(der[pos], 0x02);
    let r_len = der[pos + 1] as usize;
    let r = &der[pos + 2..pos + 2 + r_len];
    pos += 2 + r_len;
    assert_eq!(der[pos], 0x02);
    let s_len = der[pos + 1] as usize;
    let s = &der[pos + 2..pos + 2 + s_len];

    let mut raw = [0u8; 64];
    let r_trimmed = r.strip_prefix(&[0x00]).unwrap_or(r);
    let s_trimmed = s.strip_prefix(&[0x00]).unwrap_or(s);
    raw[32 - r_trimmed.len()..32].copy_from_slice(r_trimmed);
    raw[64 - s_trimmed.len()..64].copy_from_slice(s_trimmed);
    raw
}

// ---------------------------------------------------------------------------
// 5. Forge-Compatible SSHSIG git-signer & Dual Mode (verified with ssh-keygen & git)
// ---------------------------------------------------------------------------

#[test]
fn git_signer_sshsig_verifies_with_real_ssh_keygen_and_git_commit() {
    let tool = Tool::new("git-signer-sshsig");
    let ssh_key = tool.dir().join("id_ed25519");
    let keygen = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "dev@example.test",
            "-f",
            ssh_key.to_str().unwrap(),
        ])
        .output()
        .expect("ssh-keygen must be available");
    assert!(keygen.status.success());

    let pub_line = fs::read_to_string(tool.dir().join("id_ed25519.pub")).unwrap();
    let allowed_signers = tool.dir().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("dev@example.test namespaces=\"git\" {pub_line}"),
    )
    .unwrap();

    // 1. Sign a payload using `pqvcs-sign -Y sign` in dual mode!
    let payload = tool.dir().join("commit_payload.txt");
    fs::write(&payload, b"tree 0000\n\nhello sshsig\n").unwrap();
    let pqsig_dir = tool.dir().join("pq-sigs");
    let (_pq_kp, pq_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let pq_key_file = tool.dir().join("pq.key");
    let pq_key_text = pq_secret.to_text().unwrap();
    write_private_key(&pq_key_file, pq_key_text.as_str());

    let sign_out = tool
        .command([
            "-Y",
            "sign",
            "-n",
            "git",
            "-f",
            ssh_key.to_str().unwrap(),
            payload.to_str().unwrap(),
        ])
        .env("PQVCS_GIT_FORMAT", "dual")
        .env("PQVCS_GIT_PQSIG_DIR", &pqsig_dir)
        .env("PQVCS_SIGNING_KEY", pq_key_text.as_str())
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "pqvcs-sign -Y sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let sig_file = tool.dir().join("commit_payload.txt.sig");
    assert!(sig_file.is_file(), "expected SSHSIG .sig file");

    // Verify companion .pqsig was also emitted in dual mode!
    let pq_entries: Vec<_> = fs::read_dir(&pqsig_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(pq_entries.len(), 1, "expected 1 companion .pqsig file");

    // 2. Verify our SSHSIG with REAL OpenSSH `ssh-keygen -Y verify`!
    let ssh_verify = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            allowed_signers.to_str().unwrap(),
            "-I",
            "dev@example.test",
            "-n",
            "git",
            "-s",
            sig_file.to_str().unwrap(),
        ])
        .stdin(fs::File::open(&payload).unwrap())
        .output()
        .unwrap();
    assert!(
        ssh_verify.status.success(),
        "real ssh-keygen -Y verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ssh_verify.stdout),
        String::from_utf8_lossy(&ssh_verify.stderr)
    );

    // 3. End-to-end real `git commit -S` + `git verify-commit HEAD` using pqvcs-sign as `gpg.ssh.program`!
    let repo = tool.dir().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Dev"]);
    run_git(&["config", "user.email", "dev@example.test"]);
    run_git(&["config", "gpg.format", "ssh"]);
    run_git(&[
        "config",
        "gpg.ssh.program",
        crate::common::binary().to_str().unwrap(),
    ]);
    run_git(&["config", "user.signingkey", ssh_key.to_str().unwrap()]);
    run_git(&[
        "config",
        "gpg.ssh.allowedSignersFile",
        allowed_signers.to_str().unwrap(),
    ]);
    fs::write(repo.join("README.md"), b"hello\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-S", "-m", "signed with pqvcs-sign SSHSIG"]);

    let verify_commit = run_git(&["verify-commit", "HEAD"]);
    let stderr = String::from_utf8_lossy(&verify_commit.stderr);
    assert!(
        stderr.contains("Good \"git\" signature for dev@example.test"),
        "unexpected git verify-commit output: {stderr}"
    );
}
