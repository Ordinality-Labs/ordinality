//! End-to-end mock HTTPS integration tests for batch-scoped Rekor public key
//! and checkpoint caching in `pqvcs-sign sign --tlog-url`.

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::crypto::jws::{sha256_digest, Ed25519SigningKey};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;

use crate::backend_https_helpers::{b64_std, now_secs, write_private_key, LocalHttpsServer};
use crate::common::Tool;

struct MockRekorKey {
    kp: Ed25519SigningKey,
    pk: [u8; 32],
    log_id: String,
    pem: String,
    origin: String,
}

impl MockRekorKey {
    fn generate(origin: &str) -> Self {
        let kp = Ed25519SigningKey::generate().unwrap();
        let pk = kp.public_key_bytes();
        let spki = pqvcs_sign::rekor_spki_der(&pk).unwrap();
        let log_id = hex::encode(sha256_digest(&spki));
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            b64_std(&spki)
        );
        Self {
            kp,
            pk,
            log_id,
            pem,
            origin: origin.to_owned(),
        }
    }

    fn tlog_key_hex(&self) -> String {
        hex::encode(pqvcs_sign::derive_rekor_key_id("ed25519", &self.pk, &self.origin).as_bytes())
    }

    fn sign_entry_response(&self, body: &[u8], idx: usize, tamper_checkpoint: bool) -> String {
        let body_b64 = b64_std(body);
        let root = pqvcs_sign::rekor_leaf_hash(body);
        let root_hex = hex::encode(root);
        let note_body = format!("{}\n1\n{}\n", self.origin, b64_std(&root));
        let mut sig = self.kp.sign(note_body.as_bytes());
        if tamper_checkpoint {
            sig[0] ^= 0xff;
        }
        let mut sig_payload = vec![0x01, 0x02, 0x03, 0x04];
        sig_payload.extend_from_slice(&sig);
        let checkpoint = format!(
            "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
            b64_std(&sig_payload)
        );
        let checkpoint_escaped = checkpoint.replace('\n', "\\n");
        let integrated_time = now_secs();
        let set_payload =
            pqvcs_sign::rekor_set_payload(&body_b64, integrated_time, &self.log_id, 0);
        let set_b64 = b64_std(&self.kp.sign(&set_payload));
        format!(
            r#"{{"uuid-{idx}":{{"body":"{body_b64}","integratedTime":{integrated_time},"logID":"{log_id}","logIndex":0,"verification":{{"signedEntryTimestamp":"{set_b64}","inclusionProof":{{"checkpoint":"{checkpoint_escaped}","hashes":[],"logIndex":0,"rootHash":"{root_hex}","treeSize":1}}}}}}}}"#,
            log_id = self.log_id,
        )
    }
}

#[test]
fn rekor_batch_16_and_32_files_fetch_public_key_once_and_preserve_proof_bytes() {
    for batch_size in [16usize, 32usize] {
        let rekor_key = Arc::new(MockRekorKey::generate("rekor.sigstore.dev - static-batch"));
        let post_count = Arc::new(AtomicUsize::new(0));
        let pubkey_count = Arc::new(AtomicUsize::new(0));
        let recorded_responses: Arc<Mutex<Vec<(String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));

        let key_bg = Arc::clone(&rekor_key);
        let post_bg = Arc::clone(&post_count);
        let pubkey_bg = Arc::clone(&pubkey_count);
        let resp_bg = Arc::clone(&recorded_responses);

        let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
            if method == "POST" && path == "/api/v1/log/entries" {
                let idx = post_bg.fetch_add(1, Ordering::SeqCst);
                let resp = key_bg.sign_entry_response(body, idx, false);
                let body_sha256_hint = String::from_utf8_lossy(body).into_owned();
                resp_bg
                    .lock()
                    .unwrap()
                    .push((body_sha256_hint, resp.clone()));
                (201, "application/json", resp.into_bytes())
            } else if method == "GET" && path == "/api/v1/log/publicKey" {
                pubkey_bg.fetch_add(1, Ordering::SeqCst);
                (
                    200,
                    "application/x-pem-file",
                    key_bg.pem.as_bytes().to_vec(),
                )
            } else {
                (404, "application/json", b"{}".to_vec())
            }
        }));

        let tool = Tool::new(&format!("rekor-batch-{batch_size}"));
        let ca_path = tool.dir().join("ca.pem");
        fs::write(&ca_path, &server.ca_pem).unwrap();
        let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
        let key_file = tool.dir().join("signer.key");
        write_private_key(&key_file, secret.to_text().unwrap().as_str());

        let mut files = Vec::with_capacity(batch_size);
        for i in 0..batch_size {
            let p = tool.dir().join(format!("artifact-{i:02}.bin"));
            fs::write(&p, format!("rekor-batch-{batch_size}-payload-{i:02}")).unwrap();
            files.push(p);
        }

        let mut sign_args = vec![
            "sign".to_owned(),
            "--key-file".to_owned(),
            key_file.to_str().unwrap().to_owned(),
            "--tlog-url".to_owned(),
            format!("{}/api/v1/log/entries", server.base_url()),
            "--ca-bundle".to_owned(),
            ca_path.to_str().unwrap().to_owned(),
        ];
        sign_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
        let sign_out = tool.run(&sign_args);
        assert!(
            sign_out.status.success(),
            "Rekor {batch_size}-file sign failed: {}",
            String::from_utf8_lossy(&sign_out.stderr)
        );
        server.shutdown();

        assert_eq!(post_count.load(Ordering::SeqCst), batch_size);
        assert_eq!(
            pubkey_count.load(Ordering::SeqCst),
            1,
            "expected exactly 1 GET /api/v1/log/publicKey for {batch_size}-file batch"
        );

        // Verify all sidecars offline with pinned --tlog-key.
        let tlog_key_hex = rekor_key.tlog_key_hex();
        let mut verify_args = vec![
            "verify".to_owned(),
            "--key".to_owned(),
            key_id_hex,
            "--tlog-key".to_owned(),
            tlog_key_hex,
        ];
        verify_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
        let verify_out = tool.run(&verify_args);
        assert!(
            verify_out.status.success(),
            "Rekor {batch_size}-file offline verify failed: {}",
            String::from_utf8_lossy(&verify_out.stderr)
        );

        // Verify sidecar JSON is bit-for-bit identical to convert_rekor_response_to_proof.
        let recorded = recorded_responses.lock().unwrap();
        for file in &files {
            let sig_path = format!("{}.pqsig", file.display());
            let sig_bytes = fs::read(&sig_path).unwrap();
            let sf = SignatureFile::decode(&sig_bytes).unwrap();
            let stmt_id = sf.statement_id().unwrap().to_string();
            let stmt_sha256 = hex::encode(sha256_digest(&sf.signed.payload));
            let (_, raw_resp) = recorded
                .iter()
                .find(|(req, _)| req.contains(&stmt_sha256))
                .expect("matching Rekor response");
            let (expected_json, _) =
                pqvcs_sign::convert_rekor_response_to_proof(raw_resp, &stmt_id, &rekor_key.pk)
                    .unwrap();
            let on_disk = fs::read_to_string(format!("{sig_path}.tlog.json")).unwrap();
            assert_eq!(on_disk, format!("{expected_json}\n"));
        }
    }
}

#[test]
fn rekor_batch_mid_batch_key_rotation_refreshes_once_and_verifies() {
    let key1 = Arc::new(MockRekorKey::generate("rekor.sigstore.dev - shard-1"));
    let key2 = Arc::new(MockRekorKey::generate("rekor.sigstore.dev - shard-2"));

    let post_count = Arc::new(AtomicUsize::new(0));
    let pubkey_count = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));

    let key1_bg = Arc::clone(&key1);
    let key2_bg = Arc::clone(&key2);
    let post_bg = Arc::clone(&post_count);
    let pubkey_bg = Arc::clone(&pubkey_count);
    let gate_bg = Arc::clone(&gate);

    let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
        if method == "POST" && path == "/api/v1/log/entries" {
            let idx = post_bg.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                // First entry uses Key 1.
                let resp = key1_bg.sign_entry_response(body, idx, false);
                (201, "application/json", resp.into_bytes())
            } else {
                // Wait until Key 1 has been fetched and verified by Entry 0, then serve Key 2.
                let (lock, cvar) = &*gate_bg;
                let mut rotated = lock.lock().unwrap();
                while !*rotated {
                    rotated = cvar.wait(rotated).unwrap();
                }
                drop(rotated);
                let resp = key2_bg.sign_entry_response(body, idx, false);
                (201, "application/json", resp.into_bytes())
            }
        } else if method == "GET" && path == "/api/v1/log/publicKey" {
            let n = pubkey_bg.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Serve Key 1 on initial fetch, then schedule rotation after Entry 0 verifies.
                let gate_notify = Arc::clone(&gate_bg);
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    let (lock, cvar) = &*gate_notify;
                    *lock.lock().unwrap() = true;
                    cvar.notify_all();
                });
                (
                    200,
                    "application/x-pem-file",
                    key1_bg.pem.as_bytes().to_vec(),
                )
            } else {
                (
                    200,
                    "application/x-pem-file",
                    key2_bg.pem.as_bytes().to_vec(),
                )
            }
        } else {
            (404, "application/json", b"{}".to_vec())
        }
    }));

    let tool = Tool::new("rekor-batch-rotation");
    let ca_path = tool.dir().join("ca.pem");
    fs::write(&ca_path, &server.ca_pem).unwrap();
    let (kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let key_id_hex = hex::encode(kp.public().key_id().as_bytes());
    let key_file = tool.dir().join("signer.key");
    write_private_key(&key_file, secret.to_text().unwrap().as_str());

    let batch_size = 8usize;
    let mut files = Vec::with_capacity(batch_size);
    for i in 0..batch_size {
        let p = tool.dir().join(format!("rot-{i:02}.bin"));
        fs::write(&p, format!("rotation-payload-{i:02}")).unwrap();
        files.push(p);
    }

    let mut sign_args = vec![
        "sign".to_owned(),
        "--key-file".to_owned(),
        key_file.to_str().unwrap().to_owned(),
        "--tlog-url".to_owned(),
        format!("{}/api/v1/log/entries", server.base_url()),
        "--ca-bundle".to_owned(),
        ca_path.to_str().unwrap().to_owned(),
    ];
    sign_args.extend(files.iter().map(|p| p.to_str().unwrap().to_owned()));
    let sign_out = tool.run(&sign_args);
    assert!(
        sign_out.status.success(),
        "Rekor rotation batch sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    server.shutdown();

    assert_eq!(post_count.load(Ordering::SeqCst), batch_size);
    assert_eq!(
        pubkey_count.load(Ordering::SeqCst),
        2,
        "expected 1 initial key fetch + 1 rotation refresh fetch"
    );

    // Every generated sidecar must verify offline against either Key 1 or Key 2.
    let key1_hex = key1.tlog_key_hex();
    let key2_hex = key2.tlog_key_hex();
    let mut key1_verified = 0usize;
    let mut key2_verified = 0usize;
    for file in &files {
        let proof_text = fs::read_to_string(format!("{}.pqsig.tlog.json", file.display())).unwrap();
        let expected_tlog_key = if proof_text.contains(&key1.log_id) {
            key1_verified += 1;
            &key1_hex
        } else {
            key2_verified += 1;
            &key2_hex
        };
        let verify_out = tool.run([
            "verify",
            "--key",
            &key_id_hex,
            "--tlog-key",
            expected_tlog_key,
            file.to_str().unwrap(),
        ]);
        assert!(
            verify_out.status.success(),
            "offline verify failed for {}: {}",
            file.display(),
            String::from_utf8_lossy(&verify_out.stderr)
        );
    }
    assert_eq!(key1_verified, 1);
    assert_eq!(key2_verified, batch_size - 1);
}

#[test]
fn rekor_batch_rejects_tampered_checkpoint_and_invalid_pem() {
    for mode in ["tampered_checkpoint", "invalid_pem"] {
        let rekor_key = Arc::new(MockRekorKey::generate("rekor.sigstore.dev - negative"));
        let key_bg = Arc::clone(&rekor_key);
        let tamper = mode == "tampered_checkpoint";
        let bad_pem = mode == "invalid_pem";

        let server = LocalHttpsServer::start_raw(Box::new(move |method, path, _headers, body| {
            if method == "POST" && path == "/api/v1/log/entries" {
                let resp = key_bg.sign_entry_response(body, 0, tamper);
                (201, "application/json", resp.into_bytes())
            } else if method == "GET" && path == "/api/v1/log/publicKey" {
                if bad_pem {
                    (
                        200,
                        "application/x-pem-file",
                        b"-----BEGIN PUBLIC KEY-----\nnot-valid-base64!!!\n-----END PUBLIC KEY-----\n"
                            .to_vec(),
                    )
                } else {
                    (
                        200,
                        "application/x-pem-file",
                        key_bg.pem.as_bytes().to_vec(),
                    )
                }
            } else {
                (404, "application/json", b"{}".to_vec())
            }
        }));

        let tool = Tool::new(&format!("rekor-neg-{mode}"));
        let ca_path = tool.dir().join("ca.pem");
        fs::write(&ca_path, &server.ca_pem).unwrap();
        let (_kp, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let key_file = tool.dir().join("signer.key");
        write_private_key(&key_file, secret.to_text().unwrap().as_str());

        let f0 = tool.dir().join("a.bin");
        let f1 = tool.dir().join("b.bin");
        fs::write(&f0, b"payload-a").unwrap();
        fs::write(&f1, b"payload-b").unwrap();

        let sign_out = tool.run([
            "sign",
            "--key-file",
            key_file.to_str().unwrap(),
            "--tlog-url",
            &format!("{}/api/v1/log/entries", server.base_url()),
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            f0.to_str().unwrap(),
            f1.to_str().unwrap(),
        ]);
        server.shutdown();

        assert!(
            !sign_out.status.success(),
            "mode={mode} must fail signing batch"
        );
        assert!(!tool.dir().join("a.bin.pqsig.tlog.json").exists());
        assert!(!tool.dir().join("b.bin.pqsig.tlog.json").exists());
    }
}
