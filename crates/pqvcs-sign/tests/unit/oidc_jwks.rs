use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_sign::base64::encode_standard;
use pqvcs_sign::oidc_jwks::{parse_jwt_compact, JwksResolver, OfflineJwks, ParsedJwt};
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

fn b64_url(input: &[u8]) -> String {
    encode_standard(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn der_ecdsa_p256_to_raw(der: &[u8]) -> Vec<u8> {
    let mut pos = 2;
    if der[1] & 0x80 != 0 {
        pos += (der[1] & 0x7f) as usize;
    }
    let r_len = der[pos + 1] as usize;
    let r = &der[pos + 2..pos + 2 + r_len];
    pos += 2 + r_len;
    let s_len = der[pos + 1] as usize;
    let s = &der[pos + 2..pos + 2 + s_len];
    let mut raw = [0u8; 64];
    let r_trimmed = r.strip_prefix(&[0x00]).unwrap_or(r);
    let s_trimmed = s.strip_prefix(&[0x00]).unwrap_or(s);
    raw[32 - r_trimmed.len()..32].copy_from_slice(r_trimmed);
    raw[64 - s_trimmed.len()..64].copy_from_slice(s_trimmed);
    raw.to_vec()
}

fn gen_p256_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap()
}

fn jwk_json(key: &EcdsaKeyPair, kid: &str) -> String {
    let pub_raw = key.public_key().as_ref();
    let x = b64_url(&pub_raw[1..33]);
    let y = b64_url(&pub_raw[33..65]);
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
    )
}

fn sign_jwt(key: &EcdsaKeyPair, kid: &str, issuer: &str) -> ParsedJwt {
    let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"repo:o/r:ref:refs/heads/main","aud":"pqvcs-sign:abc","iat":100,"exp":9999999999}}"#
    );
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let rng = SystemRandom::new();
    let sig_der = key.sign(&rng, signing_input.as_bytes()).unwrap();
    let sig_raw = der_ecdsa_p256_to_raw(sig_der.as_ref());
    let compact = format!("{signing_input}.{}", b64_url(&sig_raw));
    parse_jwt_compact(&compact).unwrap()
}

#[test]
fn cached_kid_verifies_without_blocking_during_online_refresh_and_coalesces() {
    let key1 = gen_p256_key();
    let key2 = gen_p256_key();
    let jwk1 = jwk_json(&key1, "kid-1");
    let jwk2 = jwk_json(&key2, "kid-2");

    // Self-signed TLS cert for 127.0.0.1.
    struct TestKey {
        kp: EcdsaKeyPair,
        pub_bytes: Vec<u8>,
        pkcs8: Vec<u8>,
    }
    impl PublicKeyData for TestKey {
        fn der_bytes(&self) -> &[u8] {
            &self.pub_bytes
        }
        fn algorithm(&self) -> &'static SignatureAlgorithm {
            &PKCS_ECDSA_P256_SHA256
        }
    }
    impl SigningKey for TestKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            let rng = SystemRandom::new();
            Ok(self.kp.sign(&rng, msg).unwrap().as_ref().to_vec())
        }
    }
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref().to_vec();
    let cert_key = TestKey {
        kp,
        pub_bytes,
        pkcs8: pkcs8_doc.as_ref().to_vec(),
    };
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    let cert = params.self_signed(&cert_key).unwrap();
    let ca_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_standard(cert.der().as_ref())
    );
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.pkcs8));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let discovery_hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let stop_bg = Arc::clone(&stop);
    let hits_bg = Arc::clone(&discovery_hits);
    let issuer = format!("https://127.0.0.1:{port}");
    let issuer_srv = issuer.clone();
    let jwks_body = format!(r#"{{"keys":[{jwk1},{jwk2}]}}"#);

    let srv_handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let cfg = Arc::clone(&server_cfg);
                    let iss = issuer_srv.clone();
                    let jwks_doc = jwks_body.clone();
                    let entered = Arc::clone(&entered_tx);
                    let release = Arc::clone(&release_rx);
                    let hits = Arc::clone(&hits_bg);
                    thread::spawn(move || {
                        let Ok(conn) = ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = StreamOwned::new(conn, tcp);
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        loop {
                            let header_end = loop {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos;
                                }
                                match tls.read(&mut chunk) {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                }
                            };
                            let hdrs = String::from_utf8_lossy(&buf[..header_end]);
                            let path = hdrs
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let body = if path == "/.well-known/openid-configuration" {
                                hits.fetch_add(1, Ordering::Relaxed);
                                if let Some(tx) = entered.lock().unwrap().take() {
                                    let _ = tx.send(());
                                    let _ = release
                                        .lock()
                                        .unwrap()
                                        .recv_timeout(Duration::from_secs(5));
                                }
                                format!(r#"{{"issuer":"{iss}","jwks_uri":"{iss}/jwks.json"}}"#)
                            } else {
                                jwks_doc.clone()
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                body.len()
                            );
                            if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                                return;
                            }
                            buf.drain(..header_end + 4);
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let dir = std::env::temp_dir().join(format!("pqvcs-jwks-conc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    fs::write(&ca_path, &ca_pem).unwrap();

    let initial_jwks = OfflineJwks::parse(&format!(r#"{{"keys":[{jwk1}]}}"#)).unwrap();
    let resolver = Arc::new(JwksResolver::new_for_test_with_loaded(
        issuer.clone(),
        Some(ca_path),
        initial_jwks,
    ));

    let jwt1 = sign_jwt(&key1, "kid-1", &issuer);
    let jwt2 = sign_jwt(&key2, "kid-2", &issuer);

    // Worker A triggers an online refresh for rotated `kid-2` and blocks in `fetch_and_cache_jwks`.
    let r_a = Arc::clone(&resolver);
    let j2_a = jwt2.clone();
    let worker_a = thread::spawn(move || r_a.verify_jwt(&j2_a));

    // Wait until Worker A is actively blocked inside the HTTPS discovery request.
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("worker A should enter fetch_and_cache_jwks");

    // Worker B also misses on `kid-2` and waits on `refresh_lock` to coalesce.
    let r_b = Arc::clone(&resolver);
    let j2_b = jwt2.clone();
    let worker_b = thread::spawn(move || r_b.verify_jwt(&j2_b));

    // While Worker A is blocked in HTTPS I/O and Worker B is waiting on refresh_lock,
    // a worker verifying cached `kid-1` MUST complete immediately without blocking.
    resolver
        .verify_jwt(&jwt1)
        .expect("cached kid-1 must verify without blocking behind refresh");

    // Unblock Worker A's HTTPS refresh; both Worker A and Worker B must succeed
    // with only a single discovery fetch (coalesced refresh).
    release_tx.send(()).unwrap();
    worker_a.join().unwrap().expect("worker A verify kid-2");
    worker_b.join().unwrap().expect("worker B verify kid-2");
    assert_eq!(discovery_hits.load(Ordering::Relaxed), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    let _ = fs::remove_dir_all(&dir);
}
