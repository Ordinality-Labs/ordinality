//! Minimal local HTTPS transparency log mock server for `sign::backend_tests`
//! rollback tests.

use std::path::{Path, PathBuf};

pub(in crate::sign) struct TestTlogServer {
    pub(in crate::sign) url: String,
    pub(in crate::sign) ca_bundle: Option<PathBuf>,
    #[cfg(feature = "https-transport")]
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(feature = "https-transport")]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestTlogServer {
    #[cfg(not(feature = "https-transport"))]
    pub(in crate::sign) fn start(_dir: &Path) -> Self {
        Self {
            url: "https://127.0.0.1:1".to_owned(),
            ca_bundle: None,
        }
    }

    #[cfg(feature = "https-transport")]
    pub(in crate::sign) fn start(dir: &Path) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
        use pqvcs_kernel::crypto::{KeyPair, Profile};
        use pqvcs_kernel::hash::HashAlgorithm;
        use pqvcs_kernel::merkle::leaf_hash;
        use rcgen::{
            CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey,
            PKCS_ECDSA_P256_SHA256,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection, StreamOwned};

        struct TestP256Key {
            key_pair: EcdsaKeyPair,
            public_key: Vec<u8>,
            pkcs8: Vec<u8>,
        }
        impl PublicKeyData for TestP256Key {
            fn der_bytes(&self) -> &[u8] {
                &self.public_key
            }
            fn algorithm(&self) -> &'static SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }
        impl SigningKey for TestP256Key {
            fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
                Ok(self
                    .key_pair
                    .sign(&SystemRandom::new(), msg)
                    .unwrap()
                    .as_ref()
                    .to_vec())
            }
        }

        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref()).unwrap();
        let rc_key = TestP256Key {
            public_key: kp.public_key().as_ref().to_vec(),
            key_pair: kp,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        };
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2040, 1, 1);
        let cert = params.self_signed(&rc_key).unwrap();
        let ca_path = dir.join("test-tlog-ca.pem");
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            crate::base64::encode_standard(cert.der().as_ref())
        );
        std::fs::write(&ca_path, pem).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rc_key.pkcs8)),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let log_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let cfg = Arc::clone(&server_cfg);
                        let pair = Arc::clone(&log_pair);
                        std::thread::spawn(move || {
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, tcp);
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let mut header_end = None;
                            let mut content_len = 0usize;
                            loop {
                                match tls.read(&mut chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                                        if header_end.is_none()
                                            && let Some(pos) =
                                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            let end = pos.saturating_add(4);
                                            header_end = Some(end);
                                            let hdr = String::from_utf8_lossy(
                                                buf.get(..pos).unwrap_or_default(),
                                            );
                                            for line in hdr.lines() {
                                                if let Some(v) = line
                                                    .to_ascii_lowercase()
                                                    .strip_prefix("content-length:")
                                                {
                                                    content_len = v.trim().parse().unwrap_or(0);
                                                }
                                            }
                                        }
                                        if let Some(end) = header_end
                                            && buf.len() >= end.saturating_add(content_len)
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            let Some(end) = header_end else {
                                return;
                            };
                            let body = buf.get(end..).unwrap_or_default();
                            let Ok(body_str) = std::str::from_utf8(body) else {
                                return;
                            };
                            let Ok(crate::json::JsonValue::Object(map)) =
                                crate::json::parse_json(body_str)
                            else {
                                return;
                            };
                            let Some(crate::json::JsonValue::String(stmt_id)) =
                                map.get("statement_id")
                            else {
                                return;
                            };
                            let Some(crate::json::JsonValue::String(stmt_b64)) =
                                map.get("statement_b64")
                            else {
                                return;
                            };
                            let Ok(stmt_bytes) =
                                crate::base64::decode_standard_whitespace(stmt_b64)
                            else {
                                return;
                            };
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs()
                                .saturating_mul(1000);
                            let leaf_payload = crate::tlog::tlog_leaf_payload(&stmt_bytes, now_ms);
                            let root = leaf_hash(HashAlgorithm::Sha384, &leaf_payload);
                            let cp_payload = crate::tlog::tlog_checkpoint_payload(
                                "ordinality.example/unit-tlog/v1",
                                1,
                                HashAlgorithm::Sha384,
                                &root,
                                now_ms.saturating_add(10),
                            );
                            let Ok(cp_sig) = pair.sign(&cp_payload) else {
                                return;
                            };
                            let resp_json = crate::tlog::render_tlog_proof_json(
                                stmt_id,
                                0,
                                now_ms,
                                &[],
                                "ordinality.example/unit-tlog/v1",
                                1,
                                HashAlgorithm::Sha384,
                                &root,
                                now_ms.saturating_add(10),
                                pair.public(),
                                &cp_sig,
                            );
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp_json.len(),
                                resp_json
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url: format!("https://127.0.0.1:{port}"),
            ca_bundle: Some(ca_path),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TestTlogServer {
    fn drop(&mut self) {
        #[cfg(feature = "https-transport")]
        {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(target_os = "linux")]
use super::ArtifactError;
use super::{
    args, fs, plan, sign_batch, BatchOut, KeyPair, OutputMode, Profile, SignArgs, ToolError,
};
#[cfg(unix)]
use super::{fail_next_dir_sync_for_test, sign_with_env_and_mode, DirSyncFault, OsString};

fn assert_no_tlog_proofs(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".tlog.json"),
            "unexpected orphaned tlog proof {name} in {}",
            dir.display()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn mid_batch_staging_failure_with_tlog_leaves_no_orphaned_proofs() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-tlog-midfail-{}", std::process::id()));
    let ca_dir =
        std::env::temp_dir().join(format!("pqvcs-sign-tlog-midfail-ca-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&ca_dir).unwrap();

    let srv = TestTlogServer::start(&ca_dir);
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let a = dir.join("a");
    let b = dir.join("b");
    let c = dir.join("c");
    let d = dir.join("d");
    fs::write(&a, b"alpha").unwrap();
    std::os::unix::fs::symlink("/proc/sys/kernel/random/uuid", &b).unwrap();
    fs::write(&c, b"charlie").unwrap();
    fs::write(&d, b"delta").unwrap();

    let sign_args = SignArgs {
        files: vec![a.clone(), b.clone(), c.clone(), d.clone()],
        tlog_url: Some(srv.url.clone()),
        ca_bundle: srv.ca_bundle.clone(),
        ..args(false)
    };
    let err = sign_with_env_and_mode(
        &sign_args,
        |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
        OutputMode::JSON,
    )
    .unwrap_err();
    match err {
        ToolError::BatchSign {
            failed,
            source,
            signed,
            uncertain,
            not_signed,
        } => {
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::Verify(ArtifactError::DigestMismatch)),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty(), "{uncertain:?}");
            assert_eq!(not_signed, vec![b.clone(), c.clone(), d.clone()]);
        }
        other => panic!("{other:?}"),
    }
    assert!(dir.join("a.pqsig").is_file());
    assert!(!dir.join("b.pqsig").exists());
    assert_no_tlog_proofs(&dir);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
    drop(srv);
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&ca_dir).unwrap();
}

#[test]
fn output_exists_failure_with_tlog_leaves_no_orphaned_proofs() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-sign-tlog-outexists-{}", std::process::id()));
    let ca_dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-tlog-outexists-ca-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&ca_dir);
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(&ca_dir).unwrap();

    let srv = TestTlogServer::start(&ca_dir);
    let (key, _) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    let c = dir.join("c.bin");
    fs::write(&a, b"alpha").unwrap();
    fs::write(&b, b"beta").unwrap();
    fs::write(&c, b"charlie").unwrap();

    let sign_args = SignArgs {
        files: vec![a.clone(), b.clone(), c.clone()],
        tlog_url: Some(srv.url.clone()),
        ca_bundle: srv.ca_bundle.clone(),
        ..args(false)
    };
    let plans = plan(&sign_args, &[5, 4, 7]).unwrap();
    // Stage an OutputExists race after planning and before place_staged.
    let existing_b = dir.join("b.bin.pqsig");
    fs::write(&existing_b, b"someone else's file").unwrap();

    let key_id_hex = hex::encode(key.key_id().as_bytes());
    let mut out = BatchOut::default();
    let mut signed = Vec::new();
    let mut signatures = Vec::new();
    let mut json_files = Vec::new();
    let err = sign_batch(
        &plans,
        &key,
        &sign_args,
        Some(srv.url.as_str()),
        OutputMode::JSON,
        &key_id_hex,
        &mut out,
        &mut signed,
        &mut signatures,
        &mut json_files,
    )
    .unwrap_err();
    match err {
        ToolError::BatchSign {
            failed,
            source,
            signed,
            uncertain,
            not_signed,
        } => {
            assert_eq!(failed, b);
            assert!(
                matches!(*source, ToolError::OutputExists(ref p) if p == &existing_b),
                "{source:?}"
            );
            assert_eq!(signed, vec![a.clone()]);
            assert!(uncertain.is_empty(), "{uncertain:?}");
            assert_eq!(not_signed, vec![b.clone(), c.clone()]);
        }
        other => panic!("{other:?}"),
    }
    assert!(dir.join("a.bin.pqsig").is_file());
    assert_eq!(fs::read(&existing_b).unwrap(), b"someone else's file");
    assert!(!dir.join("c.bin.pqsig").exists());
    assert_no_tlog_proofs(&dir);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
    drop(srv);
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&ca_dir).unwrap();
}

#[cfg(unix)]
#[test]
fn dir_sync_fault_with_tlog_leaves_no_orphaned_proofs_and_exact_report() {
    let (_key, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();

    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-sign-tlog-sync-fault-{}-{:?}",
            std::process::id(),
            fault
        ));
        let ca_dir = std::env::temp_dir().join(format!(
            "pqvcs-sign-tlog-sync-fault-ca-{}-{:?}",
            std::process::id(),
            fault
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&ca_dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&ca_dir).unwrap();

        let srv = TestTlogServer::start(&ca_dir);
        let a = dir.join("a");
        let b = dir.join("b");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        fail_next_dir_sync_for_test(&dir, fault);
        let sign_args = SignArgs {
            files: vec![a.clone(), b.clone()],
            tlog_url: Some(srv.url.clone()),
            ca_bundle: srv.ca_bundle.clone(),
            ..args(false)
        };
        let err = sign_with_env_and_mode(
            &sign_args,
            |name| (name == crate::keys::SIGNING_KEY_VAR).then(|| OsString::from(&secret_text)),
            OutputMode::JSON,
        )
        .unwrap_err();
        match err {
            ToolError::BatchSign {
                failed,
                source,
                signed,
                uncertain,
                not_signed,
            } => {
                assert_eq!(failed, a);
                assert!(
                    matches!(
                        *source,
                        ToolError::PublicationUncertain { ref path, .. }
                            if path == &dir.join("a.pqsig")
                    ),
                    "{source:?}"
                );
                assert!(signed.is_empty(), "{signed:?}");
                assert_eq!(uncertain, vec![a.clone(), b.clone()]);
                assert!(not_signed.is_empty(), "{not_signed:?}");
            }
            other => panic!("{other:?}"),
        }
        assert!(dir.join("a.pqsig").is_file());
        assert!(dir.join("b.pqsig").is_file());
        assert_no_tlog_proofs(&dir);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
        drop(srv);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&ca_dir).unwrap();
    }
}
