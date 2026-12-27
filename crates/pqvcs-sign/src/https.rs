//! Bounded, HTTPS-only HTTP/1.1 client over `rustls` (with `aws-lc-rs`).
//!
//! Used for opt-in OIDC discovery (`/.well-known/openid-configuration`), JWKS
//! fetching, transparency log submission, and HTTPS cloud KMS signing.
//!
//! Guardrails:
//! - Strictly rejects non-`https://` URLs.
//! - Always verifies TLS certificates via `rustls` + `aws-lc-rs` (never disables verification).
//! - Enforces connect, read, and write timeouts.
//! - Enforces strict response body byte limits (`Read::take(max_bytes + 1)`).

#[cfg(feature = "https-transport")]
use std::collections::HashMap;
#[cfg(feature = "https-transport")]
use std::io::{ErrorKind, Read, Write};
#[cfg(feature = "https-transport")]
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
#[cfg(feature = "https-transport")]
use std::path::PathBuf;
#[cfg(all(test, feature = "https-transport"))]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "https-transport")]
use std::sync::{Arc, Mutex, OnceLock};
#[cfg(feature = "https-transport")]
use std::time::{Duration, Instant, SystemTime};

#[cfg(feature = "https-transport")]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(feature = "https-transport")]
use rustls::pki_types::{CertificateDer, ServerName};
#[cfg(feature = "https-transport")]
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::base64::decode_standard_whitespace;
#[cfg(feature = "https-transport")]
use crate::regular_file::read_regular_file_bounded;

/// Environment variable overriding the trusted PEM CA bundle for HTTPS fetches.
#[cfg(feature = "https-transport")]
pub const CA_BUNDLE_VAR: &str = "PQVCS_CA_BUNDLE";

/// Default TCP connect timeout.
#[cfg(feature = "https-transport")]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default socket read/write timeout.
#[cfg(feature = "https-transport")]
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum size of a PEM CA bundle file (4 MiB).
#[cfg(feature = "https-transport")]
const MAX_CA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum HTTP response header block size (16 KiB).
#[cfg(feature = "https-transport")]
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum chunk size header line length (1 KiB).
#[cfg(feature = "https-transport")]
const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Maximum number of cached `ClientConfig` entries per process.
#[cfg(feature = "https-transport")]
const MAX_TLS_CONFIG_CACHE_ENTRIES: usize = 64;
/// Idle TTL for pooled HTTP/1.1 keep-alive connections.
#[cfg(feature = "https-transport")]
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
/// Maximum number of idle pooled sockets retained per origin.
#[cfg(feature = "https-transport")]
const MAX_IDLE_PER_ORIGIN: usize = 8;
/// Maximum number of distinct origins tracked in the connection pool.
#[cfg(feature = "https-transport")]
const MAX_POOL_ORIGINS: usize = 32;

#[cfg(not(feature = "https-transport"))]
const HTTPS_TRANSPORT_DISABLED_MSG: &str = "online HTTPS transport requires building pqvcs-sign with --features https-transport (for offline verification, pass --oidc-jwks or --offline)";

/// Parsed HTTPS URL (`https://<host>[:<port>][<path>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub struct HttpsUrl {
    /// Hostname or IP literal (without brackets for IPv6).
    pub host: String,
    /// TCP port (default 443).
    pub port: u16,
    /// Request target starting with `/` (includes query string if present).
    pub path_and_query: String,
    /// Value for the HTTP `Host` header.
    pub host_header: String,
}

impl HttpsUrl {
    /// Parses and validates an `https://` URL. Rejects `http://`, userinfo,
    /// control characters, fragments, and malformed hosts/ports.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some(rest) = trimmed.strip_prefix("https://") else {
            return Err(format!(
                "URL must use https:// scheme (refused '{trimmed}')"
            ));
        };
        if rest.is_empty() || rest.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("HTTPS URL contains invalid characters".to_owned());
        }
        let without_fragment = rest.split('#').next().unwrap_or(rest);
        let (authority, path_and_query) = match without_fragment.find('/') {
            Some(idx) => (
                without_fragment.get(..idx).unwrap_or(""),
                without_fragment.get(idx..).unwrap_or("/"),
            ),
            None => (without_fragment, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("HTTPS URL authority is empty or contains credentials".to_owned());
        }
        let (host, port, host_header) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let Some((ipv6, tail)) = after_bracket.split_once(']') else {
                return Err("HTTPS URL has unterminated IPv6 literal".to_owned());
            };
            if ipv6.is_empty() {
                return Err("HTTPS URL has empty IPv6 host".to_owned());
            }
            let port = if tail.is_empty() {
                443
            } else if let Some(p_str) = tail.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?
            } else {
                return Err("HTTPS URL has unexpected characters after IPv6 host".to_owned());
            };
            let hdr = if port == 443 {
                format!("[{ipv6}]")
            } else {
                format!("[{ipv6}]:{port}")
            };
            (ipv6.to_owned(), port, hdr)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err("HTTPS URL has invalid host".to_owned());
            }
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid HTTPS port '{p_str}'"))?;
            let hdr = if port == 443 {
                h.to_owned()
            } else {
                format!("{h}:{port}")
            };
            (h.to_owned(), port, hdr)
        } else {
            (authority.to_owned(), 443, authority.to_owned())
        };
        if port == 0 {
            return Err("HTTPS URL port must not be 0".to_owned());
        }
        Ok(Self {
            host,
            port,
            path_and_query: path_and_query.to_owned(),
            host_header,
        })
    }
}

/// Decodes all `-----BEGIN CERTIFICATE-----` blocks from a PEM document into
/// DER certificates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
            continue;
        }
        if line == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid PEM certificate base64: {e}"))?;
            if !der.is_empty() {
                certs.push(der);
            }
            b64.clear();
            continue;
        }
        if in_cert {
            b64.push_str(line);
        }
    }
    if certs.is_empty() {
        return Err("no PEM certificates found".to_owned());
    }
    Ok(certs)
}

#[cfg(feature = "https-transport")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaFileIdentity {
    canonical_path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
}

#[cfg(feature = "https-transport")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaCacheKey {
    files: Vec<CaFileIdentity>,
}

#[cfg(feature = "https-transport")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OriginKey {
    host: String,
    port: u16,
    ca_key: CaCacheKey,
}

#[cfg(feature = "https-transport")]
struct PooledConn {
    stream: StreamOwned<ClientConnection, TcpStream>,
    last_used: Instant,
}

#[cfg(feature = "https-transport")]
static TLS_CONFIG_CACHE: OnceLock<Mutex<HashMap<CaCacheKey, Arc<ClientConfig>>>> = OnceLock::new();

#[cfg(feature = "https-transport")]
static CONN_POOL: OnceLock<Mutex<HashMap<OriginKey, Vec<PooledConn>>>> = OnceLock::new();

#[cfg(all(test, feature = "https-transport"))]
static LOAD_ROOT_STORE_CALLS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "https-transport")]
fn resolve_ca_bundle_paths(ca_bundle: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(p) = ca_bundle {
        paths.push(p.to_path_buf());
    } else if let Some(env_p) = std::env::var_os(CA_BUNDLE_VAR).filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(env_p));
    } else {
        if let Some(ssl_cert) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(ssl_cert));
        }
        for candidate in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/ca-bundle.pem",
            "/usr/local/etc/openssl/cert.pem",
        ] {
            let p = PathBuf::from(candidate);
            if p.is_file() {
                paths.push(p);
                break;
            }
        }
    }
    if paths.is_empty() {
        return Err(format!(
            "no trusted CA certificate bundle found; pass --ca-bundle <PATH> or set {CA_BUNDLE_VAR}"
        ));
    }
    Ok(paths)
}

#[cfg(feature = "https-transport")]
fn ca_cache_key_for_paths(paths: &[PathBuf]) -> Result<CaCacheKey, String> {
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let canonical_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let meta = std::fs::metadata(&canonical_path)
            .map_err(|e| format!("failed to read CA bundle {}: {e}", path.display()))?;
        files.push(CaFileIdentity {
            canonical_path,
            len: meta.len(),
            modified: meta.modified().ok(),
        });
    }
    Ok(CaCacheKey { files })
}

#[cfg(feature = "https-transport")]
fn load_root_store(paths: &[PathBuf]) -> Result<RootCertStore, String> {
    #[cfg(test)]
    LOAD_ROOT_STORE_CALLS.fetch_add(1, Ordering::Relaxed);

    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    for path in paths {
        let bytes = match read_regular_file_bounded(path, MAX_CA_BUNDLE_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => {
                return Err(format!("CA bundle {} exceeds 4 MiB", path.display()));
            }
            Err(e) => {
                return Err(format!("failed to read CA bundle {}: {e}", path.display()));
            }
        };
        let ders = if let Ok(text) = std::str::from_utf8(&bytes) {
            if text.contains("-----BEGIN CERTIFICATE-----") {
                parse_pem_certificates(text)
                    .map_err(|e| format!("CA bundle {}: {e}", path.display()))?
            } else {
                vec![bytes]
            }
        } else {
            vec![bytes]
        };
        for der in ders {
            store
                .add(CertificateDer::from(der))
                .map_err(|e| format!("invalid CA certificate in {}: {e}", path.display()))?;
            added = added.saturating_add(1);
        }
    }
    if added == 0 {
        return Err("CA bundle contained no usable certificates".to_owned());
    }
    Ok(store)
}

#[cfg(feature = "https-transport")]
fn build_tls_config(ca_bundle: Option<&Path>) -> Result<(CaCacheKey, Arc<ClientConfig>), String> {
    let paths = resolve_ca_bundle_paths(ca_bundle)?;
    let key = ca_cache_key_for_paths(&paths)?;
    let cache = TLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(existing) = guard.get(&key)
    {
        return Ok((key, Arc::clone(existing)));
    }

    let roots = load_root_store(&paths)?;
    let config = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS configuration error: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    if let Ok(mut guard) = cache.lock() {
        if !guard.contains_key(&key) && guard.len() >= MAX_TLS_CONFIG_CACHE_ENTRIES {
            guard.clear();
        }
        let cached = guard
            .entry(key.clone())
            .or_insert_with(|| Arc::clone(&config));
        return Ok((key, Arc::clone(cached)));
    }
    Ok((key, config))
}

#[cfg(feature = "https-transport")]
fn is_pooled_stream_alive(stream: &StreamOwned<ClientConnection, TcpStream>) -> bool {
    let sock = &stream.sock;
    if sock.set_nonblocking(true).is_err() {
        return false;
    }
    let mut probe = [0u8; 1];
    let alive = matches!(
        sock.peek(&mut probe),
        Err(ref e) if e.kind() == ErrorKind::WouldBlock
    );
    if sock.set_nonblocking(false).is_err() {
        return false;
    }
    alive
}

#[cfg(feature = "https-transport")]
fn take_pooled_conn(origin: &OriginKey) -> Option<StreamOwned<ClientConnection, TcpStream>> {
    let pool = CONN_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = pool.lock().ok()?;
    let conns = guard.get_mut(origin)?;
    conns.retain(|c| c.last_used.elapsed() <= POOL_IDLE_TTL);
    while let Some(candidate) = conns.pop() {
        if is_pooled_stream_alive(&candidate.stream) {
            return Some(candidate.stream);
        }
    }
    None
}

#[cfg(feature = "https-transport")]
fn return_pooled_conn(origin: OriginKey, stream: StreamOwned<ClientConnection, TcpStream>) {
    let pool = CONN_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut guard) = pool.lock() else {
        return;
    };
    if !guard.contains_key(&origin) && guard.len() >= MAX_POOL_ORIGINS {
        guard.retain(|_, conns| {
            conns.retain(|c| c.last_used.elapsed() <= POOL_IDLE_TTL);
            !conns.is_empty()
        });
        if guard.len() >= MAX_POOL_ORIGINS {
            return;
        }
    }
    let entry = guard.entry(origin).or_default();
    entry.retain(|c| c.last_used.elapsed() <= POOL_IDLE_TTL);
    if entry.len() < MAX_IDLE_PER_ORIGIN {
        entry.push(PooledConn {
            stream,
            last_used: Instant::now(),
        });
    }
}

#[cfg(feature = "https-transport")]
fn open_tls_stream(
    parsed: &HttpsUrl,
    tls_config: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| format!("invalid TLS server name '{}'", parsed.host))?;

    let addrs: Vec<_> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {e}", parsed.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for '{}'", parsed.host));
    }
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "TCP connect to {}:{} failed: {}",
            parsed.host,
            parsed.port,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_owned())
        )
    })?;
    let _ = tcp.set_nodelay(true);
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let conn = ClientConnection::new(tls_config, server_name)
        .map_err(|e| format!("TLS connection init failed: {e}"))?;
    Ok(StreamOwned::new(conn, tcp))
}

#[cfg(feature = "https-transport")]
fn write_http_request<W: Write>(
    writer: &mut W,
    header_bytes: &[u8],
    body: Option<&[u8]>,
) -> Result<(), String> {
    if let Some(payload) = body {
        let mut combined = Vec::with_capacity(header_bytes.len().saturating_add(payload.len()));
        combined.extend_from_slice(header_bytes);
        combined.extend_from_slice(payload);
        writer
            .write_all(&combined)
            .map_err(|e| format!("HTTPS write failed: {e}"))?;
    } else {
        writer
            .write_all(header_bytes)
            .map_err(|e| format!("HTTPS write failed: {e}"))?;
    }
    writer
        .flush()
        .map_err(|e| format!("HTTPS flush failed: {e}"))?;
    Ok(())
}

/// Performs a bounded HTTPS `GET` request and returns the UTF-8 response body.
#[cfg(feature = "https-transport")]
pub fn https_get_utf8(
    url: &str,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<String, String> {
    let body = https_request("GET", url, None, max_body_bytes, ca_bundle, bearer_token)?;
    String::from_utf8(body).map_err(|_| "HTTPS response body is not valid UTF-8".to_owned())
}

/// Fails closed when `pqvcs-sign` is built without `--features https-transport`.
#[cfg(not(feature = "https-transport"))]
pub fn https_get_utf8(
    _url: &str,
    _max_body_bytes: usize,
    _ca_bundle: Option<&Path>,
    _bearer_token: Option<&str>,
) -> Result<String, String> {
    Err(HTTPS_TRANSPORT_DISABLED_MSG.to_owned())
}

/// Performs a bounded HTTPS `POST` request with a JSON body and returns the
/// UTF-8 response body.
#[cfg(feature = "https-transport")]
pub fn https_post_json_utf8(
    url: &str,
    json_body: &str,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<String, String> {
    let body = https_request(
        "POST",
        url,
        Some(json_body.as_bytes()),
        max_body_bytes,
        ca_bundle,
        bearer_token,
    )?;
    String::from_utf8(body).map_err(|_| "HTTPS response body is not valid UTF-8".to_owned())
}

/// Fails closed when `pqvcs-sign` is built without `--features https-transport`.
#[cfg(not(feature = "https-transport"))]
pub fn https_post_json_utf8(
    _url: &str,
    _json_body: &str,
    _max_body_bytes: usize,
    _ca_bundle: Option<&Path>,
    _bearer_token: Option<&str>,
) -> Result<String, String> {
    Err(HTTPS_TRANSPORT_DISABLED_MSG.to_owned())
}

#[cfg(feature = "https-transport")]
fn https_request(
    method: &str,
    raw_url: &str,
    body: Option<&[u8]>,
    max_body_bytes: usize,
    ca_bundle: Option<&Path>,
    bearer_token: Option<&str>,
) -> Result<Vec<u8>, String> {
    let parsed = HttpsUrl::parse(raw_url)?;
    let (ca_key, tls_config) = build_tls_config(ca_bundle)?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pqvcs-sign/0.1\r\nAccept: application/json\r\nConnection: keep-alive\r\n",
        parsed.path_and_query, parsed.host_header
    );
    if let Some(token) = bearer_token {
        if token.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err("bearer token contains invalid control characters".to_owned());
        }
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");

    let origin = OriginKey {
        host: parsed.host.clone(),
        port: parsed.port,
        ca_key,
    };

    if let Some(mut pooled) = take_pooled_conn(&origin)
        && write_http_request(&mut pooled, req.as_bytes(), body).is_ok()
    {
        let (resp_body, reusable) = read_http_response(&mut pooled, max_body_bytes, &parsed.host)?;
        if reusable {
            return_pooled_conn(origin, pooled);
        }
        return Ok(resp_body);
    }

    let mut stream = open_tls_stream(&parsed, tls_config)?;
    write_http_request(&mut stream, req.as_bytes(), body)?;
    let (resp_body, reusable) = read_http_response(&mut stream, max_body_bytes, &parsed.host)?;
    if reusable {
        return_pooled_conn(origin, stream);
    }
    Ok(resp_body)
}

#[cfg(feature = "https-transport")]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(all(test, feature = "https-transport"))]
fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<Vec<u8>, String> {
    let mut cursor = std::io::Cursor::new(raw);
    read_http_response(&mut cursor, max_body_bytes, "test").map(|(body, _)| body)
}

#[cfg(feature = "https-transport")]
fn read_http_response<R: Read>(
    reader: &mut R,
    max_body_bytes: usize,
    host: &str,
) -> Result<(Vec<u8>, bool), String> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_read_cap = MAX_HEADER_BYTES.saturating_add(4);
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > header_read_cap {
            return Err("HTTP response headers exceeded 16 KiB".to_owned());
        }
        match reader.read(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err("empty HTTP response".to_owned());
                }
                return Err("malformed HTTP response: missing header terminator".to_owned());
            }
            Ok(n) => {
                raw.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                if raw.is_empty() {
                    return Err("empty HTTP response".to_owned());
                }
                return Err("malformed HTTP response: missing header terminator".to_owned());
            }
            Err(e) => return Err(format!("HTTPS read failed: {e}")),
        }
    };
    if header_end > MAX_HEADER_BYTES {
        return Err("HTTP response headers exceeded 16 KiB".to_owned());
    }
    let header_bytes = raw.get(..header_end).unwrap_or_default();
    let leftover = raw.get(header_end.saturating_add(4)..).unwrap_or_default();
    let header_text =
        std::str::from_utf8(header_bytes).map_err(|_| "HTTP headers are not UTF-8".to_owned())?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response".to_owned())?;
    let (is_http_10, status_code) = parse_status_line(status_line)?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTPS server returned HTTP status {status_code}"));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lower == "transfer-encoding"
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name_lower == "content-length" {
                let parsed_len = val_trimmed
                    .parse::<usize>()
                    .map_err(|_| "invalid HTTP Content-Length header".to_owned())?;
                if let Some(prev) = content_length
                    && prev != parsed_len
                {
                    return Err("conflicting HTTP Content-Length headers".to_owned());
                }
                content_length = Some(parsed_len);
            } else if name_lower == "connection" {
                for token in val_trimmed.split(',') {
                    let t = token.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            }
        }
    }
    let server_close = conn_close || (is_http_10 && !conn_keep_alive);

    if is_chunked {
        let (decoded, had_extra) = read_chunked_body(reader, leftover, max_body_bytes)?;
        return Ok((decoded, !server_close && !had_extra));
    }

    if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(format!(
                "HTTPS response Content-Length ({len}) exceeds limit of {max_body_bytes} bytes"
            ));
        }
        if leftover.len() > len {
            let slice = leftover.get(..len).unwrap_or_default();
            return Ok((slice.to_vec(), false));
        }
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(leftover);
        let mut buf = [0u8; 8192];
        while body.len() < len {
            let want = len.saturating_sub(body.len()).min(buf.len());
            let target = buf.get_mut(..want).unwrap_or_default();
            match reader.read(target) {
                Ok(0) => return Err("truncated HTTPS response body".to_owned()),
                Ok(n) => body.extend_from_slice(buf.get(..n).unwrap_or_default()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err("truncated HTTPS response body".to_owned());
                }
                Err(e) => return Err(format!("HTTPS read failed: {e}")),
            }
        }
        return Ok((body, !server_close));
    }

    // Close-delimited HTTP/1.1 response: read until EOF (never reusable).
    if leftover.len() > max_body_bytes {
        return Err(format!(
            "HTTPS response from '{host}' exceeded size limit of {max_body_bytes} bytes"
        ));
    }
    let mut body = leftover.to_vec();
    let remaining_cap = max_body_bytes.saturating_sub(body.len()).saturating_add(1);
    let cap_u64 = u64::try_from(remaining_cap).unwrap_or(u64::MAX);
    match Read::take(reader, cap_u64).read_to_end(&mut body) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof && !body.is_empty() => {
            // Some HTTP/1.1 servers close TCP after writing the response without
            // sending a TLS close_notify alert.
        }
        Err(e) => return Err(format!("HTTPS read failed: {e}")),
    }
    if body.len() > max_body_bytes {
        return Err(format!(
            "HTTPS response from '{host}' exceeded size limit of {max_body_bytes} bytes"
        ));
    }
    Ok((body, false))
}

#[cfg(feature = "https-transport")]
fn parse_status_line(status_line: &str) -> Result<(bool, u16), String> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_owned())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP response version '{version}'"));
    }
    let is_http_10 = version == "HTTP/1.0";
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    let code = code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code '{code_str}'"))?;
    Ok((is_http_10, code))
}

#[cfg(feature = "https-transport")]
struct PrefixReader<'a, R: Read> {
    initial: &'a [u8],
    pos: usize,
    reader: &'a mut R,
}

#[cfg(feature = "https-transport")]
impl<'a, R: Read> PrefixReader<'a, R> {
    fn read_byte(&mut self) -> Result<Option<u8>, String> {
        if let Some(&b) = self.initial.get(self.pos) {
            self.pos = self.pos.saturating_add(1);
            return Ok(Some(b));
        }
        let mut single = [0u8; 1];
        loop {
            match self.reader.read(&mut single) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(single.first().copied()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(format!("HTTPS read failed: {e}")),
            }
        }
    }

    fn read_line_crlf(&mut self, max_len: usize) -> Result<Vec<u8>, String> {
        let mut line = Vec::new();
        loop {
            let Some(b) = self.read_byte()? else {
                return Err("malformed chunked HTTP body".to_owned());
            };
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len().saturating_sub(2));
                return Ok(line);
            }
            if line.len() > max_len {
                return Err("malformed chunked HTTP body".to_owned());
            }
        }
    }

    fn read_exact_into(&mut self, out: &mut Vec<u8>, mut count: usize) -> Result<(), String> {
        if count == 0 {
            return Ok(());
        }
        let avail = self.initial.len().saturating_sub(self.pos);
        if avail > 0 {
            let take = avail.min(count);
            let end = self.pos.saturating_add(take);
            out.extend_from_slice(self.initial.get(self.pos..end).unwrap_or_default());
            self.pos = end;
            count = count.saturating_sub(take);
        }
        let mut buf = [0u8; 8192];
        while count > 0 {
            let want = count.min(buf.len());
            let target = buf.get_mut(..want).unwrap_or_default();
            match self.reader.read(target) {
                Ok(0) => return Err("truncated HTTP chunk".to_owned()),
                Ok(n) => {
                    out.extend_from_slice(buf.get(..n).unwrap_or_default());
                    count = count.saturating_sub(n);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    return Err("truncated HTTP chunk".to_owned());
                }
                Err(e) => return Err(format!("HTTPS read failed: {e}")),
            }
        }
        Ok(())
    }

    fn has_buffered_leftover(&self) -> bool {
        self.pos < self.initial.len()
    }
}

#[cfg(feature = "https-transport")]
fn read_chunked_body<R: Read>(
    reader: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut pr = PrefixReader {
        initial,
        pos: 0,
        reader,
    };
    let mut out = Vec::new();
    loop {
        let size_bytes = pr.read_line_crlf(MAX_CHUNK_LINE_BYTES)?;
        let size_line =
            std::str::from_utf8(&size_bytes).map_err(|_| "invalid chunk size line".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = pr.read_line_crlf(MAX_HEADER_BYTES)?;
                if trailer.is_empty() {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len().saturating_add(2));
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err("HTTP chunked trailers exceeded 16 KiB".to_owned());
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(format!(
                "chunked HTTPS response exceeded limit of {max_body_bytes} bytes"
            ));
        }
        pr.read_exact_into(&mut out, chunk_len)?;
        let b0 = pr
            .read_byte()?
            .ok_or_else(|| "truncated HTTP chunk trailer".to_owned())?;
        let b1 = pr
            .read_byte()?
            .ok_or_else(|| "truncated HTTP chunk trailer".to_owned())?;
        if b0 != b'\r' || b1 != b'\n' {
            return Err("missing CRLF after HTTP chunk".to_owned());
        }
    }
    Ok((out, pr.has_buffered_leftover()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_enforces_https_scheme_and_rejects_http() {
        assert!(HttpsUrl::parse("http://example.com/.well-known/openid-configuration").is_err());
        assert!(HttpsUrl::parse("https://user:pass@example.com/jwks").is_err());
        let parsed =
            HttpsUrl::parse("https://127.0.0.1:8443/.well-known/openid-configuration").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path_and_query, "/.well-known/openid-configuration");
        assert_eq!(parsed.host_header, "127.0.0.1:8443");
    }

    #[cfg(feature = "https-transport")]
    #[test]
    fn parse_chunked_http_response_enforces_size_limit() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let body = parse_http_response(raw, 64).unwrap();
        assert_eq!(body, b"hello world");
        assert!(parse_http_response(raw, 8).is_err());
    }

    #[cfg(feature = "https-transport")]
    #[test]
    fn read_http_response_tracks_keep_alive_and_connection_close() {
        let keep_alive_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
        let (body, reusable) =
            read_http_response(&mut std::io::Cursor::new(keep_alive_resp), 64, "test").unwrap();
        assert_eq!(body, b"hello");
        assert!(reusable);

        let close_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld";
        let (body, reusable) =
            read_http_response(&mut std::io::Cursor::new(close_resp), 64, "test").unwrap();
        assert_eq!(body, b"world");
        assert!(!reusable);

        let chunked_keep =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        let (body, reusable) =
            read_http_response(&mut std::io::Cursor::new(chunked_keep), 64, "test").unwrap();
        assert_eq!(body, b"ok");
        assert!(reusable);

        let close_delimited = b"HTTP/1.1 200 OK\r\n\r\neof-body";
        let (body, reusable) =
            read_http_response(&mut std::io::Cursor::new(close_delimited), 64, "test").unwrap();
        assert_eq!(body, b"eof-body");
        assert!(!reusable);
    }

    #[cfg(feature = "https-transport")]
    #[test]
    fn build_tls_config_caches_per_ca_bundle_and_invalidates_on_change() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
        use rcgen::{
            CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey,
            PKCS_ECDSA_P256_SHA256,
        };

        struct TestKey {
            kp: EcdsaKeyPair,
            pub_bytes: Vec<u8>,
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
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        let cert_key = TestKey { kp, pub_bytes };
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2040, 1, 1);
        let cert = params.self_signed(&cert_key).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            crate::base64::encode_standard(cert.der().as_ref())
        );

        let dir = std::env::temp_dir().join(format!("pqvcs-https-ca-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, &pem).unwrap();

        let before = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
        let (key1, cfg1) = build_tls_config(Some(&ca_path)).unwrap();
        let after_first = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
        assert_eq!(after_first, before + 1);

        let (key2, cfg2) = build_tls_config(Some(&ca_path)).unwrap();
        let after_second = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
        assert_eq!(after_second, after_first);
        assert_eq!(key1, key2);
        assert!(Arc::ptr_eq(&cfg1, &cfg2));

        // Modify the CA bundle file (appending a newline changes file length) -> cache must invalidate.
        std::fs::write(&ca_path, format!("{pem}\n")).unwrap();
        let (key3, cfg3) = build_tls_config(Some(&ca_path)).unwrap();
        let after_update = LOAD_ROOT_STORE_CALLS.load(Ordering::Relaxed);
        assert_eq!(after_update, after_second + 1);
        assert_ne!(key1, key3);
        assert!(!Arc::ptr_eq(&cfg1, &cfg3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(feature = "https-transport"))]
    #[test]
    fn disabled_https_transport_fails_closed_with_feature_guidance() {
        let get_err = https_get_utf8("https://example.com/jwks", 1024, None, None).unwrap_err();
        assert!(get_err.contains("--features https-transport"), "{get_err}");
        assert!(get_err.contains("--oidc-jwks"), "{get_err}");
        assert!(get_err.contains("--offline"), "{get_err}");

        let post_err =
            https_post_json_utf8("https://example.com/v1/entries", "{}", 1024, None, None)
                .unwrap_err();
        assert!(
            post_err.contains("--features https-transport"),
            "{post_err}"
        );
    }
}
