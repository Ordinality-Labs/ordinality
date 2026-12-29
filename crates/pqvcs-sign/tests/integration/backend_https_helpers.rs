//! End-to-end integration tests for pluggable hardware/KMS/keychain signers,
//! online HTTPS OIDC discovery & JWKS caching (with offline fallback and `kid`
//! rotation), transparency log submission & offline Merkle inclusion proof
//! verification, and RFC 3161 CMS SignedData + TSTInfo verification.

use std::fs;
#[cfg(feature = "https-transport")]
use std::io::{Read, Write};
#[cfg(feature = "https-transport")]
use std::net::TcpListener;
#[cfg(feature = "https-transport")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "https-transport")]
use std::sync::Arc;
#[cfg(feature = "https-transport")]
use std::thread;
#[cfg(feature = "https-transport")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_kernel::crypto::jws::sha256_digest;
#[cfg(feature = "https-transport")]
use pqvcs_kernel::hash::HashAlgorithm;
use rcgen::{
    CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
};
#[cfg(feature = "https-transport")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(feature = "https-transport")]
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub(crate) struct AwsLcP256Key {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    #[cfg(feature = "https-transport")]
    pkcs8: Vec<u8>,
}

impl AwsLcP256Key {
    pub(crate) fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref()).unwrap();
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            #[cfg(feature = "https-transport")]
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        }
    }

    pub(crate) fn sign_asn1(&self, msg: &[u8]) -> Vec<u8> {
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

pub(crate) fn cert_to_pem(der: &[u8]) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64_std(der)
    )
}

pub(crate) fn write_private_key(path: &std::path::Path, text: &str) {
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

pub(crate) fn self_signed_params(subject_alt_names: Vec<String>, serial: u8) -> CertificateParams {
    let mut params = CertificateParams::new(subject_alt_names).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2040, 1, 1);
    params
}

#[cfg(feature = "https-transport")]
pub(crate) fn node_hash(alg: HashAlgorithm, left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + left.len() + right.len());
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    alg.digest(&buf)
}

// ---------------------------------------------------------------------------
// Minimal TLS 1.3 HTTPS test server using rcgen + rustls (aws-lc-rs)
// ---------------------------------------------------------------------------

#[cfg(feature = "https-transport")]
pub(crate) type RouteHandler =
    Box<dyn Fn(&str, &str, &[u8]) -> (u16, String) + Send + Sync + 'static>;

#[cfg(feature = "https-transport")]
pub(crate) type RawRouteHandler =
    Box<dyn Fn(&str, &str, &str, &[u8]) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static>;

#[cfg(feature = "https-transport")]
pub(crate) struct LocalHttpsServer {
    pub(crate) port: u16,
    pub(crate) ca_pem: String,
    accepted_connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

#[cfg(feature = "https-transport")]
impl LocalHttpsServer {
    pub(crate) fn start(handler: RouteHandler) -> Self {
        Self::start_with_keep_alive(handler, false)
    }

    pub(crate) fn start_keep_alive(handler: RouteHandler) -> Self {
        Self::start_with_keep_alive(handler, true)
    }

    pub(crate) fn start_with_keep_alive(handler: RouteHandler, keep_alive: bool) -> Self {
        Self::start_raw_with_keep_alive(
            Box::new(move |method, path, _headers, body| {
                let (status, resp) = handler(method, path, body);
                (status, "application/json", resp.into_bytes())
            }),
            keep_alive,
        )
    }

    pub(crate) fn start_raw(handler: RawRouteHandler) -> Self {
        Self::start_raw_with_keep_alive(handler, false)
    }

    pub(crate) fn start_raw_with_keep_alive(handler: RawRouteHandler, keep_alive: bool) -> Self {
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
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_connections);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        accepted_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(if keep_alive {
                            Duration::from_millis(250)
                        } else {
                            Duration::from_secs(5)
                        }));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let cfg = Arc::clone(&server_cfg);
                        let h = Arc::clone(&handler);
                        let stop_conn = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, tcp);
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            loop {
                                let mut header_end = None;
                                let mut content_len = 0usize;
                                let mut client_close = false;
                                loop {
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos);
                                        let hdrs = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdrs.lines() {
                                            if let Some((k, v)) = line.split_once(':') {
                                                if k.trim().eq_ignore_ascii_case("content-length") {
                                                    content_len = v.trim().parse().unwrap_or(0);
                                                } else if k
                                                    .trim()
                                                    .eq_ignore_ascii_case("connection")
                                                    && v.to_ascii_lowercase().contains("close")
                                                {
                                                    client_close = true;
                                                }
                                            }
                                        }
                                    }
                                    if let Some(pos) = header_end
                                        && buf.len() >= pos + 4 + content_len
                                    {
                                        break;
                                    }
                                    match tls.read(&mut chunk) {
                                        Ok(0) => return,
                                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                            ) =>
                                        {
                                            if stop_conn.load(Ordering::Relaxed) {
                                                return;
                                            }
                                            if !keep_alive {
                                                return;
                                            }
                                        }
                                        Err(_) => return,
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
                                let body_end = pos + 4 + content_len;
                                let body = &buf[pos + 4..buf.len().min(body_end)];

                                let (status, content_type, resp_body) =
                                    h(method, path, &hdrs, body);
                                let reason = if (200..=299).contains(&status) {
                                    "OK"
                                } else {
                                    "ERROR"
                                };
                                let close_after = !keep_alive || client_close;
                                let conn_hdr = if close_after { "close" } else { "keep-alive" };
                                let resp_head = format!(
                                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                                    resp_body.len()
                                );
                                if tls.write_all(resp_head.as_bytes()).is_err()
                                    || tls.write_all(&resp_body).is_err()
                                    || tls.flush().is_err()
                                {
                                    return;
                                }
                                buf.drain(..buf.len().min(body_end));
                                if close_after {
                                    tls.conn.send_close_notify();
                                    let _ = tls.flush();
                                    return;
                                }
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

        Self {
            port,
            ca_pem,
            accepted_connections,
            stop,
            handle: Some(handle),
        }
    }

    pub(crate) fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::Relaxed)
    }

    pub(crate) fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    pub(crate) fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(feature = "https-transport")]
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

pub(crate) fn b64_std(input: &[u8]) -> String {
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

pub(crate) fn b64_url(input: &[u8]) -> String {
    b64_std(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

#[cfg(feature = "https-transport")]
pub(crate) fn b64_std_decode(input: &str) -> Vec<u8> {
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
#[cfg(feature = "https-transport")]
pub(crate) fn extract_json_str(json: &str, key: &str) -> String {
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

pub(crate) fn jwk_for_p256(key: &AwsLcP256Key, kid: &str) -> String {
    let pub_raw = &key.public_key;
    assert_eq!(pub_raw.len(), 65);
    assert_eq!(pub_raw[0], 0x04);
    let x = b64_url(&pub_raw[1..33]);
    let y = b64_url(&pub_raw[33..65]);
    format!(
        r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
    )
}

pub(crate) fn sign_es256_jwt_payload(key: &AwsLcP256Key, kid: &str, payload: &str) -> String {
    let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
    let signing_input = format!(
        "{}.{}",
        b64_url(header.as_bytes()),
        b64_url(payload.as_bytes())
    );
    let sig_der = key.sign_asn1(signing_input.as_bytes());
    let sig_raw = der_ecdsa_p256_to_raw(&sig_der);
    format!("{signing_input}.{}", b64_url(&sig_raw))
}

pub(crate) fn sign_es256_jwt(
    key: &AwsLcP256Key,
    kid: &str,
    issuer: &str,
    repo: &str,
    ephemeral_key_id: &str,
    iat: u64,
    exp: u64,
) -> String {
    let payload = format!(
        r#"{{"iss":"{issuer}","sub":"repo:{repo}:ref:refs/heads/main","aud":"pqvcs-sign:{ephemeral_key_id}","repository":"{repo}","iat":{iat},"nbf":{iat},"exp":{exp}}}"#
    );
    sign_es256_jwt_payload(key, kid, &payload)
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
pub(crate) fn build_rfc3161_timestamp_resp(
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
    if corrupt_sig && let Some(last) = sig.last_mut() {
        *last ^= 0xff;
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

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn format_generalized_time(unix_secs: u64) -> String {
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

#[cfg(feature = "https-transport")]
pub(crate) struct OverlapMockServers {
    pub(crate) kms_srv: LocalHttpsServer,
    pub(crate) tlog_srv: LocalHttpsServer,
    pub(crate) kms_key_id: String,
    pub(crate) log_key_id: String,
    pub(crate) overlap_observed: Arc<AtomicBool>,
    pub(crate) tlog_posts: Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
}

#[cfg(feature = "https-transport")]
pub(crate) fn start_overlap_kms_and_tlog_servers() -> OverlapMockServers {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    let kms_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let kms_key_id = hex::encode(kms_pair.key_id().as_bytes());
    let kms_alg = std::str::from_utf8(kms_pair.alg().id()).unwrap().to_owned();
    let kms_pub_hex = hex::encode(kms_pair.public().encode());

    let kms_sign_seq = Arc::new(AtomicUsize::new(0));
    let tlog_posts = Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    let overlap_observed = Arc::new(AtomicBool::new(false));

    let kms_pair_srv = Arc::clone(&kms_pair);
    let kms_seq_srv = Arc::clone(&kms_sign_seq);
    let gate_kms = Arc::clone(&tlog_posts);
    let overlap_kms = Arc::clone(&overlap_observed);
    let kms_srv = LocalHttpsServer::start_keep_alive(Box::new(move |method, path, body| {
        if method == "POST"
            && path.ends_with("/sign")
            && kms_seq_srv.fetch_add(1, Ordering::Relaxed) >= 1
        {
            let (lock, cvar) = &*gate_kms;
            let (guard, _) = cvar
                .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(5), |p| *p == 0)
                .unwrap();
            if *guard > 0 {
                overlap_kms.store(true, Ordering::Relaxed);
            }
        }
        mock_kms_route(&kms_pair_srv, &kms_alg, &kms_pub_hex, method, path, body)
    }));

    let log_pair = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let log_key_id = hex::encode(log_pair.key_id().as_bytes());
    let log_pair_srv = Arc::clone(&log_pair);
    let gate_tlog = Arc::clone(&tlog_posts);
    let tlog_srv = LocalHttpsServer::start_keep_alive(Box::new(move |method, path, body| {
        if method == "POST" && path == "/v1/entries" {
            let (lock, cvar) = &*gate_tlog;
            *lock.lock().unwrap() += 1;
            cvar.notify_all();
            (200, mock_tlog_entry_response(&log_pair_srv, body).0)
        } else {
            (404, r#"{"error":"not found"}"#.to_owned())
        }
    }));

    OverlapMockServers {
        kms_srv,
        tlog_srv,
        kms_key_id,
        log_key_id,
        overlap_observed,
        tlog_posts,
    }
}

#[cfg(feature = "https-transport")]
pub(crate) fn mock_kms_route(
    kms_pair: &pqvcs_kernel::crypto::KeyPair,
    kms_alg: &str,
    kms_pub_hex: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, String) {
    if method == "GET" && path.starts_with("/v1/keys/") && !path.ends_with("/sign") {
        (
            200,
            format!(r#"{{"algorithm":"{kms_alg}","public_key":"{kms_pub_hex}"}}"#),
        )
    } else if method == "POST" && path.starts_with("/v1/keys/") && path.ends_with("/sign") {
        let body_str = std::str::from_utf8(body).unwrap();
        let payload = b64_std_decode(&extract_json_str(body_str, "message_b64"));
        let sig = kms_pair.sign(&payload).unwrap();
        (
            200,
            format!(r#"{{"signature":"{}"}}"#, hex::encode(sig.bytes())),
        )
    } else {
        (404, r#"{"error":"not found"}"#.to_owned())
    }
}

#[cfg(feature = "https-transport")]
pub(crate) fn mock_tlog_entry_response(
    log_pair: &pqvcs_kernel::crypto::KeyPair,
    body: &[u8],
) -> (String, String) {
    let body_str = std::str::from_utf8(body).unwrap();
    let statement_id = extract_json_str(body_str, "statement_id");
    let statement_b64 = extract_json_str(body_str, "statement_b64");
    let statement_bytes = b64_std_decode(&statement_b64);

    let integrated_time_ms = now_secs() * 1000;
    let leaf0 = pqvcs_kernel::merkle::leaf_hash(HashAlgorithm::Sha384, b"earlier-log-entry");
    let leaf1_payload = pqvcs_sign::tlog::tlog_leaf_payload(&statement_bytes, integrated_time_ms);
    let leaf1 = pqvcs_kernel::merkle::leaf_hash(HashAlgorithm::Sha384, &leaf1_payload);
    let root = node_hash(HashAlgorithm::Sha384, &leaf0, &leaf1);
    let root_hex = hex::encode(&root);

    let origin = "ordinality.example/tlog/v1";
    let tree_size = 2u64;
    let checkpoint_time_ms = integrated_time_ms + 50;
    let cp_payload = pqvcs_sign::tlog::tlog_checkpoint_payload(
        origin,
        tree_size,
        HashAlgorithm::Sha384,
        &root,
        checkpoint_time_ms,
    );
    let cp_sig = log_pair.sign(&cp_payload).unwrap();
    let proof_json = pqvcs_sign::tlog::render_tlog_proof_json(
        &statement_id,
        1,
        integrated_time_ms,
        &[leaf0.to_vec()],
        origin,
        tree_size,
        HashAlgorithm::Sha384,
        &root,
        checkpoint_time_ms,
        log_pair.public(),
        &cp_sig,
    );
    (proof_json, root_hex)
}
