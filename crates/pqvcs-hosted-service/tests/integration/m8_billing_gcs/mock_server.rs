//! Local TLS 1.3 mock GCS JSON-API server and HTTP GCE Metadata server with
//! atomic instrumentation counters for keep-alive reuse, conditional reads,
//! token caching/401 refresh, 412 CAS conflicts, and stale-socket recovery.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;

struct TestEcdsaKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl TestEcdsaKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate P-256 key");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).expect("kp");
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            pkcs8: pkcs8.as_ref().to_vec(),
        }
    }
}

impl PublicKeyData for TestEcdsaKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestEcdsaKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = SystemRandom::new();
        self.key_pair
            .sign(&rng, msg)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

fn der_to_pem_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn generate_local_tls13_bundle() -> (Vec<u8>, Arc<ServerConfig>) {
    let ca_key = TestEcdsaKey::generate();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Ordinality GCS Mock CA");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[1]));
    ca_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2039, 12, 31);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_pem = der_to_pem_cert(ca_cert.der()).into_bytes();

    let leaf_key = TestEcdsaKey::generate();
    let mut leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    leaf_params.serial_number = Some(SerialNumber::from_slice(&[2]));
    leaf_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2039, 12, 31);
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server")
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                CertificateDer::from(ca_cert.der().to_vec()),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.pkcs8)),
        )
        .expect("server cert");

    (ca_pem, Arc::new(server_config))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct MockCounters {
    pub tls_handshakes: usize,
    pub metadata_fetches: usize,
    pub gcs_gets_total: usize,
    pub gcs_gets_200: usize,
    pub gcs_gets_304: usize,
    pub gcs_posts_total: usize,
    pub gcs_posts_200: usize,
    pub gcs_posts_412: usize,
    pub gcs_401s: usize,
    pub gcs_response_body_bytes: u64,
}

#[derive(Default)]
struct SharedCounters {
    tls_handshakes: AtomicUsize,
    metadata_fetches: AtomicUsize,
    gcs_gets_total: AtomicUsize,
    gcs_gets_200: AtomicUsize,
    gcs_gets_304: AtomicUsize,
    gcs_posts_total: AtomicUsize,
    gcs_posts_200: AtomicUsize,
    gcs_posts_412: AtomicUsize,
    gcs_401s: AtomicUsize,
    gcs_response_body_bytes: AtomicU64,
}

impl SharedCounters {
    fn snapshot(&self) -> MockCounters {
        MockCounters {
            tls_handshakes: self.tls_handshakes.load(Ordering::SeqCst),
            metadata_fetches: self.metadata_fetches.load(Ordering::SeqCst),
            gcs_gets_total: self.gcs_gets_total.load(Ordering::SeqCst),
            gcs_gets_200: self.gcs_gets_200.load(Ordering::SeqCst),
            gcs_gets_304: self.gcs_gets_304.load(Ordering::SeqCst),
            gcs_posts_total: self.gcs_posts_total.load(Ordering::SeqCst),
            gcs_posts_200: self.gcs_posts_200.load(Ordering::SeqCst),
            gcs_posts_412: self.gcs_posts_412.load(Ordering::SeqCst),
            gcs_401s: self.gcs_401s.load(Ordering::SeqCst),
            gcs_response_body_bytes: self.gcs_response_body_bytes.load(Ordering::SeqCst),
        }
    }

    fn reset(&self) {
        self.tls_handshakes.store(0, Ordering::SeqCst);
        self.metadata_fetches.store(0, Ordering::SeqCst);
        self.gcs_gets_total.store(0, Ordering::SeqCst);
        self.gcs_gets_200.store(0, Ordering::SeqCst);
        self.gcs_gets_304.store(0, Ordering::SeqCst);
        self.gcs_posts_total.store(0, Ordering::SeqCst);
        self.gcs_posts_200.store(0, Ordering::SeqCst);
        self.gcs_posts_412.store(0, Ordering::SeqCst);
        self.gcs_401s.store(0, Ordering::SeqCst);
        self.gcs_response_body_bytes.store(0, Ordering::SeqCst);
    }
}

struct GcsObjectState {
    bytes: Option<Vec<u8>>,
    generation: u64,
    etag: String,
    expected_token: String,
    use_chunked: bool,
    drop_next_reused_request: bool,
    force_next_post_412: bool,
}

struct MetadataState {
    next_token: String,
    expires_in: u64,
}

pub(super) struct MockGcsAndMetadataEnv {
    pub gcs_port: u16,
    pub metadata_port: u16,
    pub ca_pem: Vec<u8>,
    counters: Arc<SharedCounters>,
    gcs_state: Arc<Mutex<GcsObjectState>>,
    meta_state: Arc<Mutex<MetadataState>>,
    stop: Arc<AtomicBool>,
    gcs_handle: Option<thread::JoinHandle<()>>,
    meta_handle: Option<thread::JoinHandle<()>>,
}

impl MockGcsAndMetadataEnv {
    pub fn start(initial_state_json: Option<Vec<u8>>) -> Self {
        let (ca_pem, server_config) = generate_local_tls13_bundle();
        let counters = Arc::new(SharedCounters::default());
        let initial_gen = u64::from(initial_state_json.is_some());
        let gcs_state = Arc::new(Mutex::new(GcsObjectState {
            bytes: initial_state_json,
            generation: initial_gen,
            etag: format!("\"gen-{initial_gen}\""),
            expected_token: "meta_tok_v1".to_owned(),
            use_chunked: false,
            drop_next_reused_request: false,
            force_next_post_412: false,
        }));
        let meta_state = Arc::new(Mutex::new(MetadataState {
            next_token: "meta_tok_v1".to_owned(),
            expires_in: 3600,
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let gcs_listener =
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind mock gcs");
        gcs_listener.set_nonblocking(true).expect("nonblocking");
        let gcs_port = gcs_listener.local_addr().unwrap().port();

        let meta_listener =
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind mock meta");
        meta_listener.set_nonblocking(true).expect("nonblocking");
        let metadata_port = meta_listener.local_addr().unwrap().port();

        let gcs_handle = {
            let counters = Arc::clone(&counters);
            let gcs_state = Arc::clone(&gcs_state);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match gcs_listener.accept() {
                        Ok((stream, _)) => {
                            let cfg = Arc::clone(&server_config);
                            let counters = Arc::clone(&counters);
                            let gcs_state = Arc::clone(&gcs_state);
                            let stop = Arc::clone(&stop);
                            thread::spawn(move || {
                                handle_gcs_connection(stream, cfg, counters, gcs_state, stop);
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        let meta_handle = {
            let counters = Arc::clone(&counters);
            let meta_state = Arc::clone(&meta_state);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match meta_listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            let _ = stream.read(&mut buf);
                            counters.metadata_fetches.fetch_add(1, Ordering::SeqCst);
                            let (tok, exp) = {
                                let guard = meta_state.lock().unwrap();
                                (guard.next_token.clone(), guard.expires_in)
                            };
                            let body = json!({
                                "access_token": tok,
                                "expires_in": exp,
                                "token_type": "Bearer",
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };

        Self {
            gcs_port,
            metadata_port,
            ca_pem,
            counters,
            gcs_state,
            meta_state,
            stop,
            gcs_handle: Some(gcs_handle),
            meta_handle: Some(meta_handle),
        }
    }

    pub fn counters(&self) -> MockCounters {
        self.counters.snapshot()
    }

    pub fn reset_counters(&self) {
        self.counters.reset();
    }

    pub fn rotate_token(&self, new_token: &str) {
        self.gcs_state.lock().unwrap().expected_token = new_token.to_owned();
        self.meta_state.lock().unwrap().next_token = new_token.to_owned();
    }

    pub fn set_chunked(&self, enabled: bool) {
        self.gcs_state.lock().unwrap().use_chunked = enabled;
    }

    pub fn drop_next_reused_connection(&self) {
        self.gcs_state.lock().unwrap().drop_next_reused_request = true;
    }

    pub fn force_next_post_412(&self) {
        self.gcs_state.lock().unwrap().force_next_post_412 = true;
    }
}

impl Drop for MockGcsAndMetadataEnv {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.gcs_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.meta_handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_gcs_connection(
    stream: TcpStream,
    server_config: Arc<ServerConfig>,
    counters: Arc<SharedCounters>,
    gcs_state: Arc<Mutex<GcsObjectState>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);

    let conn = ServerConnection::new(server_config).expect("server conn");
    let mut tls = StreamOwned::new(conn, stream);
    counters.tls_handshakes.fetch_add(1, Ordering::SeqCst);

    let mut req_count = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let Some((method, path, headers, body)) = read_http_request(&mut tls, &stop) else {
            break;
        };
        req_count += 1;

        if req_count > 1 {
            let should_drop = {
                let mut guard = gcs_state.lock().unwrap();
                let flag = guard.drop_next_reused_request;
                guard.drop_next_reused_request = false;
                flag
            };
            if should_drop {
                // Simulate a stale idle socket closing before any response bytes are written.
                break;
            }
        }

        let auth_ok = {
            let expected = gcs_state.lock().unwrap().expected_token.clone();
            parse_header(&headers, "authorization")
                .is_some_and(|v| v == format!("Bearer {expected}"))
        };
        if !auth_ok {
            counters.gcs_401s.fetch_add(1, Ordering::SeqCst);
            let msg = r#"{"error":{"code":401,"message":"Invalid Credentials"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{msg}",
                msg.len()
            );
            if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                break;
            }
            continue;
        }

        let client_closes = parse_header(&headers, "connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
        let conn_hdr = if client_closes { "close" } else { "keep-alive" };

        if method == "GET" {
            counters.gcs_gets_total.fetch_add(1, Ordering::SeqCst);
            let if_none_match = parse_header(&headers, "if-none-match");
            let (bytes_opt, gen_num, etag, chunked) = {
                let guard = gcs_state.lock().unwrap();
                (
                    guard.bytes.clone(),
                    guard.generation,
                    guard.etag.clone(),
                    guard.use_chunked,
                )
            };
            match bytes_opt {
                None => {
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                    );
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        break;
                    }
                }
                Some(_) if if_none_match.is_some_and(|v| v == etag) => {
                    counters.gcs_gets_304.fetch_add(1, Ordering::SeqCst);
                    let resp = format!(
                        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nx-goog-generation: {gen_num}\r\nConnection: {conn_hdr}\r\n\r\n"
                    );
                    if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                        break;
                    }
                }
                Some(data) => {
                    counters.gcs_gets_200.fetch_add(1, Ordering::SeqCst);
                    counters
                        .gcs_response_body_bytes
                        .fetch_add(data.len() as u64, Ordering::SeqCst);
                    if write_ok_response(&mut tls, &data, gen_num, &etag, conn_hdr, chunked)
                        .is_err()
                    {
                        break;
                    }
                }
            }
        } else if method == "POST" {
            counters.gcs_posts_total.fetch_add(1, Ordering::SeqCst);
            let expected_gen = parse_query_u64(&path, "ifGenerationMatch");
            let mut guard = gcs_state.lock().unwrap();
            let forced_412 = if guard.force_next_post_412 {
                guard.force_next_post_412 = false;
                guard.generation += 1;
                guard.etag = format!("\"gen-{}\"", guard.generation);
                true
            } else {
                false
            };
            if forced_412 || expected_gen.is_some_and(|eg| eg != guard.generation) {
                let chunked = guard.use_chunked;
                drop(guard);
                counters.gcs_posts_412.fetch_add(1, Ordering::SeqCst);
                let msg = br#"{"error":{"code":412,"message":"Precondition Failed"}}"#;
                let resp_ok = if chunked {
                    write_chunked_status(&mut tls, "412 Precondition Failed", msg, conn_hdr)
                } else {
                    let head = format!(
                        "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                        msg.len()
                    );
                    tls.write_all(head.as_bytes())
                        .and_then(|()| tls.write_all(msg))
                        .and_then(|()| tls.flush())
                };
                if resp_ok.is_err() {
                    break;
                }
            } else {
                guard.generation += 1;
                guard.etag = format!("\"gen-{}\"", guard.generation);
                guard.bytes = Some(body);
                let new_gen = guard.generation;
                let new_etag = guard.etag.clone();
                let chunked = guard.use_chunked;
                drop(guard);
                counters.gcs_posts_200.fetch_add(1, Ordering::SeqCst);
                let resp_json = json!({
                    "generation": new_gen.to_string(),
                    "etag": new_etag.trim_matches('"'),
                })
                .to_string();
                counters
                    .gcs_response_body_bytes
                    .fetch_add(resp_json.len() as u64, Ordering::SeqCst);
                if write_ok_response(
                    &mut tls,
                    resp_json.as_bytes(),
                    new_gen,
                    &new_etag,
                    conn_hdr,
                    chunked,
                )
                .is_err()
                {
                    break;
                }
            }
        } else {
            break;
        }

        if client_closes {
            break;
        }
    }
}

fn write_ok_response<W: Write>(
    w: &mut W,
    body: &[u8],
    gen_num: u64,
    etag: &str,
    conn_hdr: &str,
    chunked: bool,
) -> io::Result<()> {
    if chunked {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nx-goog-generation: {gen_num}\r\nTransfer-Encoding: chunked\r\nConnection: {conn_hdr}\r\n\r\n"
        );
        w.write_all(head.as_bytes())?;
        for chunk in body.chunks(16 * 1024) {
            w.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())?;
            w.write_all(chunk)?;
            w.write_all(b"\r\n")?;
        }
        w.write_all(b"0\r\n\r\n")?;
        w.flush()
    } else {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nx-goog-generation: {gen_num}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            body.len()
        );
        w.write_all(head.as_bytes())?;
        w.write_all(body)?;
        w.flush()
    }
}

fn write_chunked_status<W: Write>(
    w: &mut W,
    status: &str,
    body: &[u8],
    conn_hdr: &str,
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: {conn_hdr}\r\n\r\n"
    );
    w.write_all(head.as_bytes())?;
    w.write_all(format!("{:x}\r\n", body.len()).as_bytes())?;
    w.write_all(body)?;
    w.write_all(b"\r\n0\r\n\r\n")?;
    w.flush()
}

fn read_http_request<R: Read>(
    reader: &mut R,
    stop: &AtomicBool,
) -> Option<(String, String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        match reader.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?.to_owned();
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let content_len = parse_header(&head, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let rem = content_len - body.len();
        let take = rem.min(tmp.len());
        match reader.read(&mut tmp[..take]) {
            Ok(0) => return None,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
    body.truncate(content_len);
    Some((method, path, head, body))
}

fn parse_header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn parse_query_u64(path: &str, key: &str) -> Option<u64> {
    let query = path.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            v.parse::<u64>().ok()
        } else {
            None
        }
    })
}
