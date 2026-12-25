//! End-to-end integration tests for pluggable hardware/KMS/keychain signers,
//! online HTTPS OIDC discovery & JWKS caching (with offline fallback and `kid`
//! rotation), transparency log submission & offline Merkle inclusion proof
//! verification, and RFC 3161 CMS SignedData + TSTInfo verification.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::merkle::leaf_hash;
use pqvcs_sign::tlog::{render_tlog_proof_json, tlog_checkpoint_payload, tlog_leaf_payload};
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::common::Tool;

struct AwsLcP256Key {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl AwsLcP256Key {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref()).unwrap();
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        }
    }

    fn sign_asn1(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.key_pair.sign(&rng, msg).unwrap().as_ref().to_vec()
    }
}

impl PublicKeyData for AwsLcP256Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for AwsLcP256Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.sign_asn1(msg))
    }
}

fn cert_to_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64_std(der)
    )
}

fn write_private_key(path: &std::path::Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn self_signed_params(subject_alt_names: Vec<String>, serial: u8) -> CertificateParams {
    let mut params = CertificateParams::new(subject_alt_names).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    params
}

fn node_hash(alg: HashAlgorithm, left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + left.len() + right.len());
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    alg.digest(&buf)
}

// ---------------------------------------------------------------------------
// Minimal TLS 1.3 HTTPS test server using rcgen + rustls (aws-lc-rs)
// ---------------------------------------------------------------------------

type RouteHandler = Box<dyn Fn(&str, &str, &[u8]) -> (u16, String) + Send + Sync + 'static>;

struct LocalHttpsServer {
    port: u16,
    ca_pem: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalHttpsServer {
    fn start(handler: RouteHandler) -> Self {
        let cert_key = AwsLcP256Key::generate();
        let params = self_signed_params(vec!["127.0.0.1".to_owned()], 1);
        let cert = params.self_signed(&cert_key).unwrap();
        let ca_pem = cert_to_pem(cert.der().as_ref());
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.pkcs8.clone()));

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

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let cfg = Arc::clone(&server_cfg);
                        let h = Arc::clone(&handler);
                        thread::spawn(move || {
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
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&chunk[..n]);
                                        if header_end.is_none() {
                                            if let Some(pos) =
                                                buf.windows(4).position(|w| w == b"\r\n\r\n")
                                            {
                                                header_end = Some(pos);
                                                let hdrs = String::from_utf8_lossy(&buf[..pos]);
                                                for line in hdrs.lines() {
                                                    if let Some((k, v)) = line.split_once(':') {
                                                        if k.trim()
                                                            .eq_ignore_ascii_case("content-length")
                                                        {
                                                            content_len =
                                                                v.trim().parse().unwrap_or(0);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(pos) = header_end {
                                            if buf.len() >= pos + 4 + content_len {
                                                break;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let Some(pos) = header_end else {
                                return;
                            };
                            let hdrs = String::from_utf8_lossy(&buf[..pos]);
                            let first_line = hdrs.lines().next().unwrap_or("");
                            let mut parts = first_line.split_whitespace();
                            let method = parts.next().unwrap_or("GET");
                            let path = parts.next().unwrap_or("/");
                            let body = &buf[pos + 4..buf.len().min(pos + 4 + content_len)];

                            let (status, resp_body) = h(method, path, body);
                            let reason = if status == 200 { "OK" } else { "ERROR" };
                            let resp = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.flush();
                            tls.conn.send_close_notify();
                            let _ = tls.flush();
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            ca_pem,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalHttpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Base64 / Base64URL + ES256 JWT + RFC 3161 DER test helpers
// ---------------------------------------------------------------------------

fn b64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_url(input: &[u8]) -> String {
    b64_std(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

fn b64_std_decode(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte"),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

/// Extracts a JSON string field from a simple JSON object in tests.
fn extract_json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).expect("missing key") + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("unterminated string");
    rest[..end].to_owned()
}

/// Converts an ASN.1 DER ECDSA P-256 signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// into the 64-byte fixed-width `r || s` representation required by JWS ES256.
fn der_ecdsa_p256_to_raw(der: &[u8]) -> Vec<u8> {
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
    raw.to_vec()
}

fn jwk_for_p256(key: &AwsLcP256Key, kid: &str) -> String {
    let pub_raw = &key.public_key;
    assert_eq!(pub_raw.len(), 65);
    assert_eq!(pub_raw[0], 0x04);
    let x = b64_url(&pub_raw[1..33]);
    let y = b64_url(&pub_raw[33..65]);
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
    )
}

fn sign_es256_jwt(
    key: &AwsLcP256Key,
    kid: &str,
    issuer: &str,
    repo: &str,
    ephemeral_key_id: &str,
    iat: u64,
    exp: u64,
) -> String {
    let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"pqvcs-sign:{ephemeral_key_id}","repository":"{repo}","iat":{iat},"nbf":{iat},"exp":{exp}}}"#
    );
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let sig_der = key.sign_asn1(signing_input.as_bytes());
    let sig_raw = der_ecdsa_p256_to_raw(&sig_der);
    format!("{signing_input}.{}", b64_url(&sig_raw))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push(((value.len() >> 8) & 0xff) as u8);
        out.push((value.len() & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

/// Builds a real DER-encoded RFC 3161 `TimeStampResp` signed by `tsa_key` (P-256).
fn build_rfc3161_timestamp_resp(
    tsa_key: &AwsLcP256Key,
    data_to_timestamp: &[u8],
    gen_time_utc: &str,
    corrupt_sig: bool,
) -> Vec<u8> {
    let oid_sha256 = der_tlv(
        0x06,
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    );
    let oid_ecdsa_sha256 = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let oid_signed_data = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02],
    );
    let oid_tst_info = der_tlv(
        0x06,
        &[
            0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
        ],
    );
    let oid_policy = der_tlv(0x06, &[0x2a, 0x03, 0x04]);

    let digest = sha256_digest(data_to_timestamp);
    let hash_alg_id = der_seq(std::slice::from_ref(&oid_sha256));
    let msg_imprint = der_seq(&[hash_alg_id.clone(), der_tlv(0x04, &digest)]);
    let tst_info = der_seq(&[
        der_tlv(0x02, &[0x01]), // version = 1
        oid_policy,
        msg_imprint,
        der_tlv(0x02, &[0x01]), // serialNumber = 1
        der_tlv(0x18, gen_time_utc.as_bytes()),
    ]);

    let mut sig = tsa_key.sign_asn1(&tst_info);
    if corrupt_sig {
        if let Some(last) = sig.last_mut() {
            *last ^= 0xff;
        }
    }

    // SignerInfo (direct signature over TSTInfo, no signedAttrs).
    let signer_info = der_seq(&[
        der_tlv(0x02, &[0x01]),                        // version = 1
        der_seq(&[der_seq(&[]), der_tlv(0x02, &[1])]), // sid (issuerAndSerialNumber)
        hash_alg_id.clone(),                           // digestAlgorithm
        der_seq(&[oid_ecdsa_sha256]),                  // signatureAlgorithm
        der_tlv(0x04, &sig),                           // signature
    ]);

    let encap_content_info = der_seq(&[oid_tst_info, der_tlv(0xa0, &der_tlv(0x04, &tst_info))]);

    let signed_data = der_seq(&[
        der_tlv(0x02, &[0x03]), // version = 3
        der_set(&[hash_alg_id]),
        encap_content_info,
        der_set(&[signer_info]),
    ]);

    let content_info = der_seq(&[oid_signed_data, der_tlv(0xa0, &signed_data)]);
    let pki_status_info = der_seq(&[der_tlv(0x02, &[0x00])]); // granted = 0
    der_seq(&[pki_status_info, content_info])
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn format_generalized_time(unix_secs: u64) -> String {
    // Civil date conversion (Howard Hinnant algorithm).
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    format!("{year:04}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z")
}

// ---------------------------------------------------------------------------
// 1. Pluggable Signer Backends: OS Keychain, PKCS#11, and Cloud KMS
// ---------------------------------------------------------------------------

#[test]
fn os_keychain_and_pkcs11_signers_key_sign_and_verify() {
    let tool = Tool::new("pluggable-keychain-pkcs11");
    let keychain_dir = tool.dir().join("keychain-store");
    let pkcs11_dir = tool.dir().join("pkcs11-tokens");
    fs::create_dir_all(&keychain_dir).unwrap();
    fs::create_dir_all(&pkcs11_dir).unwrap();

    // Provision a real key inside the keychain store directory (`<dir>/<service>/<account>`).
    let (kc_pair, kc_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(
        &keychain_dir.join("pqvcs-sign").join("prod"),
        kc_secret.to_text().unwrap().as_str(),
    );
    let kc_key_id = hex::encode(kc_pair.key_id().as_bytes());

    let artifact_kc = tool.dir().join("kc-release.bin");
    fs::write(&artifact_kc, b"os-keychain signed artifact").unwrap();

    let key_out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "os-keychain",
            "--key-uri",
            "keychain://pqvcs-sign/prod",
        ])
        .env("PQVCS_KEYCHAIN_STORE_DIR", &keychain_dir)
        .output()
        .unwrap();
    assert!(
        key_out.status.success(),
        "{}",
        String::from_utf8_lossy(&key_out.stderr)
    );
    let key_json = String::from_utf8_lossy(&key_out.stdout);
    assert!(
        key_json.contains("\"backend\":\"os-keychain\""),
        "{key_json}"
    );
    assert!(key_json.contains(&kc_key_id), "{key_json}");

    let sign_out = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "os-keychain",
            "--key-uri",
            "keychain://pqvcs-sign/prod",
            artifact_kc.to_str().unwrap(),
        ])
        .env("PQVCS_KEYCHAIN_STORE_DIR", &keychain_dir)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_out.stdout).contains("\"backend\":\"os-keychain\""));

    let verify_kc = tool.run(["verify", "--key", &kc_key_id, artifact_kc.to_str().unwrap()]);
    assert!(
        verify_kc.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_kc.stderr)
    );

    // Provision a real key inside the PKCS#11 token store directory (`<dir>/<token>/<object>`).
    let (hsm_pair, hsm_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    write_private_key(
        &pkcs11_dir.join("yubihsm").join("hsm-key"),
        hsm_secret.to_text().unwrap().as_str(),
    );
    let hsm_key_id = hex::encode(hsm_pair.key_id().as_bytes());

    let artifact_hsm = tool.dir().join("hsm-release.bin");
    fs::write(&artifact_hsm, b"pkcs11 hsm signed artifact").unwrap();

    let sign_hsm = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "pkcs11",
            "--key-uri",
            "pkcs11:token=yubihsm;object=hsm-key",
            artifact_hsm.to_str().unwrap(),
        ])
        .env("PQVCS_PKCS11_TOKEN_DIR", &pkcs11_dir)
        .output()
        .unwrap();
    assert!(
        sign_hsm.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_hsm.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_hsm.stdout).contains("\"backend\":\"pkcs11\""));

    let verify_hsm = tool.run([
        "verify",
        "--key",
        &hsm_key_id,
        "--profile",
        "strict",
        artifact_hsm.to_str().unwrap(),
    ]);
    assert!(
        verify_hsm.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_hsm.stderr)
    );
}

#[test]
fn cloud_kms_https_signer_never_exposes_private_key_to_cli() {
    let tool = Tool::new("cloud-kms-https");
    let kms_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let kms_key_id = hex::encode(kms_pair.key_id().as_bytes());
    let kms_alg = std::str::from_utf8(kms_pair.alg().id()).unwrap().to_owned();
    let kms_pub_hex = hex::encode(kms_pair.public().encode());

    let pair_for_srv = Arc::clone(&kms_pair);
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
            let sig = pair_for_srv.sign(&payload).unwrap();
            (
                200,
                format!(r#"{{"signature":"{}"}}"#, hex::encode(sig.bytes())),
            )
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    let ca_path = tool.dir().join("kms-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    let kms_endpoint = srv.base_url();
    let key_uri = "kms://ordinality-test/keys/prod-release";
    let artifact = tool.dir().join("kms-artifact.tar.gz");
    fs::write(&artifact, b"cloud-kms-signed-release-bytes").unwrap();

    // `pqvcs-sign key` queries the KMS public key without any local private key.
    let key_out = tool
        .command([
            "--json",
            "key",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            key_uri,
            "--ca-bundle",
            ca_path.to_str().unwrap(),
        ])
        .env("PQVCS_KMS_ENDPOINT", &kms_endpoint)
        .output()
        .unwrap();
    assert!(
        key_out.status.success(),
        "{}",
        String::from_utf8_lossy(&key_out.stderr)
    );
    let key_json = String::from_utf8_lossy(&key_out.stdout);
    assert!(key_json.contains("\"backend\":\"cloud-kms\""), "{key_json}");
    assert!(key_json.contains(&kms_key_id), "{key_json}");

    // `pqvcs-sign sign` delegates signing over HTTPS to the KMS server.
    let sign_out = tool
        .command([
            "--json",
            "sign",
            "--signer-backend",
            "cloud-kms",
            "--key-uri",
            key_uri,
            "--ca-bundle",
            ca_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .env("PQVCS_KMS_ENDPOINT", &kms_endpoint)
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sign_out.stdout).contains("\"backend\":\"cloud-kms\""));

    srv.shutdown();

    // Offline verification succeeds against the KMS public Key_ID.
    let verify_out = tool.run(["verify", "--key", &kms_key_id, artifact.to_str().unwrap()]);
    assert!(
        verify_out.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

// ---------------------------------------------------------------------------
// 2. Online HTTPS OIDC Discovery, JWKS Caching, kid Rotation, & Offline Mode
// ---------------------------------------------------------------------------

#[test]
fn oidc_online_https_discovery_caches_jwks_rotates_kid_and_enforces_offline() {
    let tool = Tool::new("oidc-https-discovery");
    let oidc_key_1 = AwsLcP256Key::generate();
    let oidc_key_2 = AwsLcP256Key::generate();

    let jwk1 = jwk_for_p256(&oidc_key_1, "kid-1");
    let jwk2 = jwk_for_p256(&oidc_key_2, "kid-2");
    let phase = Arc::new(AtomicUsize::new(1));
    let jwks_hits = Arc::new(AtomicUsize::new(0));

    let phase_srv = Arc::clone(&phase);
    let hits_srv = Arc::clone(&jwks_hits);
    let port_holder = Arc::new(AtomicUsize::new(0));
    let port_srv = Arc::clone(&port_holder);

    let srv = LocalHttpsServer::start(Box::new(move |_method, path, _body| {
        let p = port_srv.load(Ordering::Relaxed);
        let issuer = format!("https://127.0.0.1:{p}");
        if path == "/.well-known/openid-configuration" {
            (
                200,
                format!(r#"{{"issuer":"{issuer}","jwks_uri":"{issuer}/jwks.json"}}"#),
            )
        } else if path == "/jwks.json" {
            hits_srv.fetch_add(1, Ordering::Relaxed);
            if phase_srv.load(Ordering::Relaxed) == 1 {
                (200, format!(r#"{{"keys":[{jwk1}]}}"#))
            } else {
                (200, format!(r#"{{"keys":[{jwk2}]}}"#))
            }
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));
    port_holder.store(srv.port as usize, Ordering::Relaxed);

    let issuer = srv.base_url();
    let ca_path = tool.dir().join("oidc-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    // Generate ephemeral key #1, sign artifact, and attest with kid-1 JWT.
    let eph1_path = tool.dir().join("eph1.key");
    let (eph1_pair, eph1_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&eph1_path, eph1_secret.to_text().unwrap().as_str());
    let eph1_id = hex::encode(eph1_pair.key_id().as_bytes());

    let artifact1 = tool.dir().join("release1.bin");
    fs::write(&artifact1, b"oidc online discovery artifact 1").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph1_path.to_str().unwrap(),
            artifact1.to_str().unwrap(),
        ])
        .status
        .success());

    let now = now_secs();
    let jwt1 = sign_es256_jwt(
        &oidc_key_1,
        "kid-1",
        &issuer,
        "Ordinality-Labs/demo",
        &eph1_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att1 = tool.dir().join("release1.bin.pqsig.oidc.json");
    let att1_out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph1_path.to_str().unwrap(),
            "--out",
            att1.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt1)
        .output()
        .unwrap();
    assert!(
        att1_out.status.success(),
        "{}",
        String::from_utf8_lossy(&att1_out.stderr)
    );

    // 1. Strict `--offline` BEFORE cache is populated must fail cleanly.
    let offline_miss = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact1.to_str().unwrap(),
    ]);
    assert_eq!(offline_miss.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&offline_miss.stderr)
            .contains("\"kind\":\"oidc_verification_failed\""),
        "{}",
        String::from_utf8_lossy(&offline_miss.stderr)
    );

    // 2. Online discovery fetches JWKS, verifies artifact1, and populates cache.
    let online_ok = tool.run([
        "verify",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        online_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&online_ok.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 1);

    // 3. Now `--offline` succeeds using the cached JWKS without contacting the server!
    let offline_hit = tool.run([
        "verify",
        "--offline",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact1.to_str().unwrap(),
    ]);
    assert!(
        offline_hit.status.success(),
        "{}",
        String::from_utf8_lossy(&offline_hit.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 1);

    // 4. Rotate server to kid-2 and verify artifact2 signed with kid-2 -> triggers auto-refresh!
    phase.store(2, Ordering::Relaxed);
    let eph2_path = tool.dir().join("eph2.key");
    let (eph2_pair, eph2_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&eph2_path, eph2_secret.to_text().unwrap().as_str());
    let eph2_id = hex::encode(eph2_pair.key_id().as_bytes());

    let artifact2 = tool.dir().join("release2.bin");
    fs::write(&artifact2, b"oidc rotated kid artifact 2").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph2_path.to_str().unwrap(),
            artifact2.to_str().unwrap(),
        ])
        .status
        .success());
    let jwt2 = sign_es256_jwt(
        &oidc_key_2,
        "kid-2",
        &issuer,
        "Ordinality-Labs/demo",
        &eph2_id,
        now.saturating_sub(60),
        now + 600,
    );
    let att2 = tool.dir().join("release2.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph2_path.to_str().unwrap(),
            "--out",
            att2.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt2)
        .output()
        .unwrap()
        .status
        .success());

    let rotated_ok = tool.run([
        "verify",
        "--oidc-issuer",
        &issuer,
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact2.to_str().unwrap(),
    ]);
    assert!(
        rotated_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated_ok.stderr)
    );
    assert_eq!(jwks_hits.load(Ordering::Relaxed), 2);

    // 5. Unpinned / mismatched issuer is strictly refused.
    let bad_issuer = tool.run([
        "--json",
        "verify",
        "--oidc-issuer",
        "http://127.0.0.1:1",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        artifact2.to_str().unwrap(),
    ]);
    assert_eq!(bad_issuer.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_issuer.stderr).contains("non-HTTPS"));

    srv.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Transparency Log Submission, Offline Merkle Verification, & OIDC Window
// ---------------------------------------------------------------------------

#[test]
fn tlog_submission_and_offline_merkle_inclusion_verification() {
    let tool = Tool::new("tlog-merkle");
    let log_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());
    let root_holder = Arc::new(std::sync::Mutex::new(String::new()));

    let log_pair_srv = Arc::clone(&log_pair);
    let root_srv = Arc::clone(&root_holder);
    let srv = LocalHttpsServer::start(Box::new(move |method, path, body| {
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
            let root_hex = hex::encode(&root);
            *root_srv.lock().unwrap() = root_hex;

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

    let ca_path = tool.dir().join("tlog-ca.pem");
    fs::write(&ca_path, &srv.ca_pem).unwrap();

    let key_path = tool.dir().join("signer.key");
    let (signer_pair, signer_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    write_private_key(&key_path, signer_secret.to_text().unwrap().as_str());
    let signer_key_id = hex::encode(signer_pair.key_id().as_bytes());

    let artifact = tool.dir().join("logged-release.tar.gz");
    fs::write(&artifact, b"artifact recorded in transparency log").unwrap();

    let tlog_url = srv.base_url();
    let sign_out = tool.run([
        "sign",
        "--key-file",
        key_path.to_str().unwrap(),
        "--tlog-url",
        &tlog_url,
        "--ca-bundle",
        ca_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let proof_path = tool.dir().join("logged-release.tar.gz.pqsig.tlog.json");
    assert!(proof_path.is_file(), "expected sidecar .tlog.json proof");

    let expected_root = root_holder.lock().unwrap().clone();
    srv.shutdown();

    // 1. Offline verification with pinned --tlog-key and --tlog-root passes.
    let verify_ok = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-root",
        &expected_root,
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(verify_json.contains("\"tlog\":{"), "{verify_json}");
    assert!(verify_json.contains(&expected_root), "{verify_json}");

    // 2. Wrong --tlog-root is rejected with tlog_verification_failed.
    let bad_root = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-root",
        &"00".repeat(48),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_root.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_root.stderr).contains("\"kind\":\"tlog_verification_failed\"")
    );

    // 3. Tampered inclusion proof sibling hash is rejected offline.
    let raw_proof = fs::read_to_string(&proof_path).unwrap();
    let tampered_proof = tool.dir().join("tampered.tlog.json");
    let leaf0_hex = hex::encode(leaf_hash(HashAlgorithm::Sha384, b"earlier-log-entry"));
    let bad_leaf_hex = hex::encode(leaf_hash(HashAlgorithm::Sha384, b"tampered-sibling"));
    fs::write(
        &tampered_proof,
        raw_proof.replace(&leaf0_hex, &bad_leaf_hex),
    )
    .unwrap();

    let bad_inclusion = tool.run([
        "--json",
        "verify",
        "--offline",
        "--key",
        &signer_key_id,
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        tampered_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_inclusion.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_inclusion.stderr)
        .contains("\"kind\":\"tlog_verification_failed\""));
}

#[test]
fn tlog_witnessed_time_validates_expired_oidc_jwt_and_rejects_out_of_window() {
    let tool = Tool::new("tlog-oidc-window");
    let oidc_key = AwsLcP256Key::generate();
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "k-exp")),
    )
    .unwrap();

    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("old-release.bin");
    fs::write(&artifact, b"artifact signed during historical OIDC window").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let sig_bytes = fs::read(tool.dir().join("old-release.bin.pqsig")).unwrap();
    let sig_file = SignatureFile::decode(&sig_bytes).unwrap();
    let stmt_id = sig_file.statement_id().unwrap().to_string();
    let signing_secs = sig_file.statement().unwrap().record.claims.signing_time / 1000;

    // OIDC token window covers signing_secs (even though it could be historical).
    let issuer = "https://token.actions.githubusercontent.com";
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k-exp",
        issuer,
        "Ordinality-Labs/demo",
        &eph_id,
        signing_secs.saturating_sub(120),
        signing_secs + 120,
    );
    let att_path = tool.dir().join("old-release.bin.pqsig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--out",
            att_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());

    let log_pair = KeyPair::generate(Profile::Default).unwrap();
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());

    // Build a tlog proof whose integrated_time_ms is INSIDE the JWT window.
    let write_proof = |path: &std::path::Path, integrated_time_ms: u64| {
        let leaf_payload = tlog_leaf_payload(&sig_file.signed.payload, integrated_time_ms);
        let root = leaf_hash(HashAlgorithm::Sha384, &leaf_payload);
        let cp_payload = tlog_checkpoint_payload(
            "ordinality.example/tlog/v1",
            1,
            HashAlgorithm::Sha384,
            &root,
            integrated_time_ms + 10,
        );
        let cp_sig = log_pair.sign(&cp_payload).unwrap();
        let json = render_tlog_proof_json(
            &stmt_id,
            0,
            integrated_time_ms,
            &[],
            "ordinality.example/tlog/v1",
            1,
            HashAlgorithm::Sha384,
            &root,
            integrated_time_ms + 10,
            log_pair.public(),
            &cp_sig,
        );
        fs::write(path, json).unwrap();
    };

    let good_proof = tool.dir().join("good.tlog.json");
    write_proof(&good_proof, signing_secs * 1000);
    let ok = tool.run([
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        good_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Build a tlog proof whose integrated_time_ms is AFTER the JWT expiration + skew.
    let late_proof = tool.dir().join("late.tlog.json");
    write_proof(&late_proof, (signing_secs + 1000) * 1000);
    let rejected = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tlog-key",
        &log_key_id,
        "--tlog-proof",
        late_proof.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("transparency log integrated_time"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );
}

// ---------------------------------------------------------------------------
// 4. RFC 3161 CMS SignedData + TSTInfo Cryptographic TSA Verification
// ---------------------------------------------------------------------------

#[test]
fn rfc3161_timestamp_token_verified_against_trusted_tsa_cert_and_rejects_tampering() {
    let tool = Tool::new("rfc3161-tsa");
    let oidc_key = AwsLcP256Key::generate();
    let jwks_path = tool.dir().join("jwks.json");
    fs::write(
        &jwks_path,
        format!(r#"{{"keys":[{}]}}"#, jwk_for_p256(&oidc_key, "k-tsa")),
    )
    .unwrap();

    // Generate trusted TSA keypair & X.509 certificate, plus an untrusted one.
    let tsa_key = AwsLcP256Key::generate();
    let tsa_cert = self_signed_params(vec!["tsa.ordinality.example".to_owned()], 2)
        .self_signed(&tsa_key)
        .unwrap();
    let tsa_cert_path = tool.dir().join("tsa.pem");
    fs::write(&tsa_cert_path, cert_to_pem(tsa_cert.der().as_ref())).unwrap();

    let untrusted_key = AwsLcP256Key::generate();
    let untrusted_cert = self_signed_params(vec!["rogue.example".to_owned()], 3)
        .self_signed(&untrusted_key)
        .unwrap();
    let untrusted_cert_path = tool.dir().join("untrusted-tsa.pem");
    fs::write(
        &untrusted_cert_path,
        cert_to_pem(untrusted_cert.der().as_ref()),
    )
    .unwrap();

    let (eph_pair, eph_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let eph_path = tool.dir().join("eph.key");
    write_private_key(&eph_path, eph_secret.to_text().unwrap().as_str());
    let eph_id = hex::encode(eph_pair.key_id().as_bytes());

    let artifact = tool.dir().join("tsa-release.bin");
    fs::write(&artifact, b"rfc3161 timestamped artifact").unwrap();
    assert!(tool
        .run([
            "sign",
            "--key-file",
            eph_path.to_str().unwrap(),
            artifact.to_str().unwrap(),
        ])
        .status
        .success());

    let now = now_secs();
    let jwt = sign_es256_jwt(
        &oidc_key,
        "k-tsa",
        "https://token.actions.githubusercontent.com",
        "Ordinality-Labs/demo",
        &eph_id,
        now.saturating_sub(60),
        now + 600,
    );
    let gen_time = format_generalized_time(now);

    // 1. Valid RFC 3161 TimeStampResp passes with --tsa-cert.
    let good_tsr = build_rfc3161_timestamp_resp(&tsa_key, jwt.as_bytes(), &gen_time, false);
    let good_tsr_path = tool.dir().join("good.tsr");
    fs::write(&good_tsr_path, &good_tsr).unwrap();

    let att_path = tool.dir().join("tsa-release.bin.pqsig.oidc.json");
    let att_out = tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            good_tsr_path.to_str().unwrap(),
            "--out",
            att_path.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap();
    assert!(
        att_out.status.success(),
        "{}",
        String::from_utf8_lossy(&att_out.stderr)
    );

    let verify_ok = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert!(
        verify_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let verify_json = String::from_utf8_lossy(&verify_ok.stdout);
    assert!(
        verify_json.contains(&format!("\"verified_timestamp_secs\":{now}")),
        "{verify_json}"
    );

    // 2. Untrusted TSA cert is rejected.
    let bad_cert = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--tsa-cert",
        untrusted_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_cert.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_cert.stderr).contains("\"kind\":\"oidc_verification_failed\"")
    );

    // 3. Wrong messageImprint is rejected.
    let wrong_imprint_tsr =
        build_rfc3161_timestamp_resp(&tsa_key, b"different-oidc-token", &gen_time, false);
    let wrong_imprint_path = tool.dir().join("wrong-imprint.tsr");
    fs::write(&wrong_imprint_path, &wrong_imprint_tsr).unwrap();
    let att_wrong = tool.dir().join("wrong-imprint.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            wrong_imprint_path.to_str().unwrap(),
            "--out",
            att_wrong.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());
    let bad_imprint = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-attestation",
        att_wrong.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_imprint.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_imprint.stderr).contains("messageImprint"),
        "{}",
        String::from_utf8_lossy(&bad_imprint.stderr)
    );

    // 4. Tampered CMS signature is rejected.
    let bad_sig_tsr = build_rfc3161_timestamp_resp(&tsa_key, jwt.as_bytes(), &gen_time, true);
    let bad_sig_path = tool.dir().join("bad-sig.tsr");
    fs::write(&bad_sig_path, &bad_sig_tsr).unwrap();
    let att_bad_sig = tool.dir().join("bad-sig.oidc.json");
    assert!(tool
        .command([
            "key",
            "attest-oidc",
            "--key-file",
            eph_path.to_str().unwrap(),
            "--timestamp-token",
            bad_sig_path.to_str().unwrap(),
            "--out",
            att_bad_sig.to_str().unwrap(),
        ])
        .env("PQVCS_OIDC_TOKEN", &jwt)
        .output()
        .unwrap()
        .status
        .success());
    let bad_sig_res = tool.run([
        "--json",
        "verify",
        "--offline",
        "--oidc-repo",
        "Ordinality-Labs/demo",
        "--oidc-jwks",
        jwks_path.to_str().unwrap(),
        "--oidc-attestation",
        att_bad_sig.to_str().unwrap(),
        "--tsa-cert",
        tsa_cert_path.to_str().unwrap(),
        artifact.to_str().unwrap(),
    ]);
    assert_eq!(bad_sig_res.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_sig_res.stderr)
        .contains("\"kind\":\"oidc_verification_failed\""));
}
