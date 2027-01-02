//! Durable Google Cloud Storage (GCS) JSON-API backend for [`super::store::BillingStore`].
//!
//! Uses TLS 1.3 (`rustls` + `aws-lc-rs`) with a cached `ClientConfig` and trusted
//! system root certificates (or an explicit test CA override), cached GCE Metadata
//! Server OAuth2 tokens on Cloud Run, pooled HTTP/1.1 keep-alive connections,
//! conditional `If-None-Match` reads, and `ifGenerationMatch` optimistic concurrency
//! control so multiple Cloud Run instances share consistent billing state across
//! restarts and scaling events.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::Value;

use super::stripe::{build_tls13_root_store, form_urlencode, split_http_response};
use super::BillingError;

const DEFAULT_GCS_HOST: &str = "storage.googleapis.com";
const DEFAULT_GCS_PORT: u16 = 443;
const DEFAULT_GCS_OBJECT: &str = "billing-state.json";
const MAX_GCS_STATE_BYTES: usize = 8 * 1024 * 1024;
const MAX_GCS_HEADER_BYTES: usize = 16 * 1024;
const METADATA_TOKEN_HOST: &str = "metadata.google.internal";
const METADATA_TOKEN_PORT: u16 = 80;
const METADATA_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const MAX_IDLE_CONNECTIONS: usize = 8;
const MAX_IDLE_AGE: Duration = Duration::from_secs(60);

/// Configuration for persisting [`super::BillingService`] state in a GCS bucket.
#[derive(Debug, Clone)]
pub struct GcsStoreConfig {
    /// Target GCS bucket name (e.g. `ordinality-spannercg-billing-state`).
    pub bucket: String,
    /// Object name inside the bucket (defaults to `billing-state.json`).
    pub object: String,
    /// GCS API hostname (defaults to `storage.googleapis.com`).
    pub api_host: String,
    /// GCS API port (defaults to `443`).
    pub api_port: u16,
    /// Optional PEM CA certificate override for local TLS 1.3 integration tests.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Optional static OAuth2 bearer token override (used by tests; Cloud Run
    /// fetches short-lived tokens from the GCE Metadata Server when `None`).
    pub bearer_token_override: Option<String>,
}

impl GcsStoreConfig {
    /// Creates a production GCS store configuration for `bucket` using
    /// `storage.googleapis.com:443` and GCE Metadata Server authentication.
    pub fn new(bucket: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            object: DEFAULT_GCS_OBJECT.to_owned(),
            api_host: DEFAULT_GCS_HOST.to_owned(),
            api_port: DEFAULT_GCS_PORT,
            ca_cert_pem: None,
            bearer_token_override: None,
        }
    }
}

/// Result of conditionally reading a billing state snapshot from GCS.
pub(super) enum GcsReadOutcome {
    /// Object was downloaded (HTTP 200).
    Modified {
        bytes: Vec<u8>,
        generation: u64,
        etag: Option<String>,
    },
    /// Object matched `If-None-Match` (HTTP 304); local state is still current.
    NotModified,
    /// Object does not exist yet (HTTP 404).
    NotFound,
}

/// Result of writing a billing state snapshot to GCS with `ifGenerationMatch`.
pub(super) enum GcsWriteOutcome {
    /// Object was written cleanly and now has the returned generation and ETag.
    Written {
        generation: u64,
        etag: Option<String>,
    },
    /// Another Cloud Run instance updated the object concurrently (HTTP 412).
    PreconditionFailed,
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

struct PooledTlsStream {
    stream: StreamOwned<ClientConnection, TcpStream>,
    last_used: Instant,
}

enum SendError {
    StaleConnection,
    Fatal(BillingError),
}

struct HttpResponse {
    status: u16,
    headers: String,
    body: Vec<u8>,
    keep_alive: bool,
}

/// TLS 1.3 GCS JSON-API client with cached TLS config, cached GCE metadata
/// OAuth2 tokens, keep-alive connection pooling, conditional reads, and
/// `ifGenerationMatch` optimistic concurrency.
pub(super) struct GcsStateClient {
    config: GcsStoreConfig,
    tls_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    host_header: String,
    metadata_host: String,
    metadata_port: u16,
    token_cache: Mutex<Option<CachedToken>>,
    pool: Mutex<Vec<PooledTlsStream>>,
}

impl GcsStateClient {
    pub(super) fn new(config: GcsStoreConfig) -> Result<Self, BillingError> {
        if config.bucket.trim().is_empty() {
            return Err(BillingError::InvalidRequest(
                "GCS billing state bucket must not be empty".to_owned(),
            ));
        }
        if config.object.trim().is_empty() {
            return Err(BillingError::InvalidRequest(
                "GCS billing state object name must not be empty".to_owned(),
            ));
        }
        let roots = build_tls13_root_store(config.ca_cert_pem.as_deref())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BillingError::Upstream(format!("GCS TLS 1.3 config failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(config.api_host.clone())
            .map_err(|_| BillingError::Upstream("invalid GCS API host".to_owned()))?;
        let host_header = if config.api_port == 443 {
            config.api_host.clone()
        } else {
            format!("{}:{}", config.api_host, config.api_port)
        };
        let (metadata_host, metadata_port) = resolve_metadata_endpoint();

        Ok(Self {
            config,
            tls_config: Arc::new(tls_cfg),
            server_name,
            host_header,
            metadata_host,
            metadata_port,
            token_cache: Mutex::new(None),
            pool: Mutex::new(Vec::new()),
        })
    }

    /// Reads the current billing state object conditionally using `If-None-Match`.
    /// Returns [`GcsReadOutcome::NotModified`] on HTTP 304 and
    /// [`GcsReadOutcome::NotFound`] on HTTP 404.
    pub(super) fn read_state_if_changed(
        &self,
        if_none_match: Option<&str>,
    ) -> Result<GcsReadOutcome, BillingError> {
        let path = format!(
            "/storage/v1/b/{}/o/{}?alt=media",
            form_urlencode(&self.config.bucket),
            form_urlencode(&self.config.object),
        );
        let (status, headers, body) =
            self.request_with_auth("GET", &path, None, None, if_none_match)?;
        if status == 304 {
            return Ok(GcsReadOutcome::NotModified);
        }
        if status == 404 {
            return Ok(GcsReadOutcome::NotFound);
        }
        if !(200..300).contains(&status) {
            return Err(BillingError::Upstream(format!(
                "GCS read billing state returned HTTP {status}"
            )));
        }
        let generation = parse_header_u64(&headers, "x-goog-generation").unwrap_or(0);
        let etag = parse_header_str(&headers, "etag").map(ToOwned::to_owned);
        Ok(GcsReadOutcome::Modified {
            bytes: body,
            generation,
            etag,
        })
    }

    /// Atomically writes `payload` only if the current GCS object generation
    /// equals `expected_generation` (`0` requires object non-existence).
    pub(super) fn write_state_cas(
        &self,
        payload: &[u8],
        expected_generation: u64,
    ) -> Result<GcsWriteOutcome, BillingError> {
        let path = format!(
            "/upload/storage/v1/b/{}/o?uploadType=media&name={}&ifGenerationMatch={expected_generation}",
            form_urlencode(&self.config.bucket),
            form_urlencode(&self.config.object),
        );
        let (status, headers, body) =
            self.request_with_auth("POST", &path, Some("application/json"), Some(payload), None)?;
        if status == 412 {
            return Ok(GcsWriteOutcome::PreconditionFailed);
        }
        if !(200..300).contains(&status) {
            return Err(BillingError::Upstream(format!(
                "GCS write billing state returned HTTP {status}"
            )));
        }
        let parsed_body = serde_json::from_slice::<Value>(&body).ok();
        let generation = parse_header_u64(&headers, "x-goog-generation")
            .or_else(|| {
                parsed_body.as_ref().and_then(|v| {
                    v.get("generation").and_then(|g| {
                        g.as_u64()
                            .or_else(|| g.as_str().and_then(|s| s.parse().ok()))
                    })
                })
            })
            .unwrap_or(expected_generation.saturating_add(1));
        let etag = parse_header_str(&headers, "etag")
            .map(ToOwned::to_owned)
            .or_else(|| {
                parsed_body
                    .as_ref()
                    .and_then(|v| v.get("etag"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(normalize_etag)
            });
        Ok(GcsWriteOutcome::Written { generation, etag })
    }

    fn access_token(&self, stale_token: Option<&str>) -> Result<String, BillingError> {
        if let Some(tok) = &self.config.bearer_token_override {
            return Ok(tok.clone());
        }
        let mut guard = self
            .token_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some(cached) = guard.as_ref() {
            let matches_stale = stale_token.is_some_and(|stale| cached.token == stale);
            let still_fresh = now
                .checked_add(TOKEN_REFRESH_MARGIN)
                .is_some_and(|deadline| deadline < cached.expires_at);
            if !matches_stale && still_fresh {
                return Ok(cached.token.clone());
            }
        }
        let (token, expires_in_secs) =
            fetch_gce_metadata_token(&self.metadata_host, self.metadata_port)?;
        let expires_at = Instant::now() + Duration::from_secs(expires_in_secs);
        *guard = Some(CachedToken {
            token: token.clone(),
            expires_at,
        });
        Ok(token)
    }

    fn request_with_auth(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, String, Vec<u8>), BillingError> {
        let token = self.access_token(None)?;
        let resp = self.request(method, path, &token, content_type, body, if_none_match)?;
        if resp.0 == 401 && self.config.bearer_token_override.is_none() {
            let refreshed = self.access_token(Some(&token))?;
            return self.request(method, path, &refreshed, content_type, body, if_none_match);
        }
        Ok(resp)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        bearer_token: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
        if_none_match: Option<&str>,
    ) -> Result<(u16, String, Vec<u8>), BillingError> {
        let payload = body.unwrap_or(&[]);
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {bearer_token}\r\n\
             Connection: keep-alive\r\n",
            self.host_header,
        );
        if let Some(etag) = if_none_match {
            head.push_str(&format!("If-None-Match: {etag}\r\n"));
        }
        if let Some(ct) = content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if !payload.is_empty() || method == "POST" {
            head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        head.push_str("\r\n");

        if let Some(mut pooled) = self.take_pooled_connection() {
            match send_http11_request(&mut pooled, head.as_bytes(), payload, true) {
                Ok(resp) => {
                    if resp.keep_alive {
                        self.return_pooled_connection(pooled);
                    }
                    return Ok((resp.status, resp.headers, resp.body));
                }
                Err(SendError::StaleConnection) => {
                    // Pooled socket was closed or reset while idle; dial fresh below.
                }
                Err(SendError::Fatal(err)) => return Err(err),
            }
        }

        let mut fresh = self.dial_tls_connection()?;
        match send_http11_request(&mut fresh, head.as_bytes(), payload, false) {
            Ok(resp) => {
                if resp.keep_alive {
                    self.return_pooled_connection(fresh);
                }
                Ok((resp.status, resp.headers, resp.body))
            }
            Err(SendError::Fatal(err)) => Err(err),
            Err(SendError::StaleConnection) => Err(BillingError::Upstream(
                "GCS connection closed before response".to_owned(),
            )),
        }
    }

    fn take_pooled_connection(&self) -> Option<StreamOwned<ClientConnection, TcpStream>> {
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        while let Some(entry) = pool.pop() {
            if now.saturating_duration_since(entry.last_used) <= MAX_IDLE_AGE {
                return Some(entry.stream);
            }
        }
        None
    }

    fn return_pooled_connection(&self, stream: StreamOwned<ClientConnection, TcpStream>) {
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        if pool.len() < MAX_IDLE_CONNECTIONS {
            pool.push(PooledTlsStream {
                stream,
                last_used: Instant::now(),
            });
        }
    }

    fn dial_tls_connection(
        &self,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, BillingError> {
        let tcp = TcpStream::connect((self.config.api_host.as_str(), self.config.api_port))
            .map_err(|err| BillingError::Upstream(format!("connect GCS API: {err}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_nodelay(true);
        let conn = ClientConnection::new(Arc::clone(&self.tls_config), self.server_name.clone())
            .map_err(|err| BillingError::Upstream(format!("init GCS TLS: {err}")))?;
        Ok(StreamOwned::new(conn, tcp))
    }
}

fn send_http11_request<S: Read + Write>(
    stream: &mut S,
    head: &[u8],
    payload: &[u8],
    allow_stale_retry: bool,
) -> Result<HttpResponse, SendError> {
    let write_res = stream
        .write_all(head)
        .and_then(|()| {
            if payload.is_empty() {
                Ok(())
            } else {
                stream.write_all(payload)
            }
        })
        .and_then(|()| stream.flush());
    if let Err(err) = write_res {
        if allow_stale_retry {
            return Err(SendError::StaleConnection);
        }
        return Err(SendError::Fatal(BillingError::Upstream(format!(
            "write GCS request: {err}"
        ))));
    }

    read_http11_response(stream, allow_stale_retry)
}

fn read_http11_response<R: Read>(
    reader: &mut R,
    allow_stale_retry: bool,
) -> Result<HttpResponse, SendError> {
    let mut header_buf = Vec::with_capacity(512);
    let mut scratch = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        if header_buf.len() >= MAX_GCS_HEADER_BYTES {
            return Err(SendError::Fatal(BillingError::Upstream(
                "GCS HTTP response headers exceed maximum allowed size".to_owned(),
            )));
        }
        let max_read = (MAX_GCS_HEADER_BYTES - header_buf.len()).min(scratch.len());
        match reader.read(&mut scratch[..max_read]) {
            Ok(0) => {
                if allow_stale_retry && header_buf.is_empty() {
                    return Err(SendError::StaleConnection);
                }
                return Err(SendError::Fatal(BillingError::Upstream(
                    "GCS connection closed while reading response headers".to_owned(),
                )));
            }
            Ok(n) => header_buf.extend_from_slice(&scratch[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if allow_stale_retry && header_buf.is_empty() {
                    return Err(SendError::StaleConnection);
                }
                return Err(SendError::Fatal(BillingError::Upstream(format!(
                    "read GCS response headers: {err}"
                ))));
            }
        }
    };

    let head_str = std::str::from_utf8(&header_buf[..header_end])
        .map_err(|_| {
            SendError::Fatal(BillingError::Upstream(
                "non-UTF-8 GCS HTTP headers".to_owned(),
            ))
        })?
        .to_owned();
    let leftover = &header_buf[header_end + 4..];

    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            SendError::Fatal(BillingError::Upstream(
                "invalid GCS HTTP status line".to_owned(),
            ))
        })?;

    let server_closes = parse_header_str(&head_str, "connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
    let is_chunked = parse_header_str(&head_str, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length =
        parse_header_u64(&head_str, "content-length").and_then(|v| usize::try_from(v).ok());

    let no_body_status = status == 304 || status == 204 || (100..200).contains(&status);
    if no_body_status {
        return Ok(HttpResponse {
            status,
            headers: head_str,
            body: Vec::new(),
            keep_alive: !server_closes && leftover.is_empty(),
        });
    }

    if is_chunked {
        let body =
            read_chunked_stream(reader, leftover, MAX_GCS_STATE_BYTES).map_err(SendError::Fatal)?;
        return Ok(HttpResponse {
            status,
            headers: head_str,
            body,
            keep_alive: !server_closes,
        });
    }

    if let Some(len) = content_length {
        if len > MAX_GCS_STATE_BYTES {
            return Err(SendError::Fatal(BillingError::Upstream(
                "GCS HTTP response body exceeds maximum allowed size".to_owned(),
            )));
        }
        let mut body = Vec::with_capacity(len);
        let copy_len = leftover.len().min(len);
        body.extend_from_slice(&leftover[..copy_len]);
        let extra_bytes = leftover.len() > len;
        let remaining = len - copy_len;
        if remaining > 0 {
            let start = body.len();
            body.resize(len, 0);
            reader.read_exact(&mut body[start..]).map_err(|err| {
                SendError::Fatal(BillingError::Upstream(format!(
                    "read GCS HTTP response body: {err}"
                )))
            })?;
        }
        return Ok(HttpResponse {
            status,
            headers: head_str,
            body,
            keep_alive: !server_closes && !extra_bytes,
        });
    }

    // Close-delimited fallback when neither Content-Length nor Transfer-Encoding is sent.
    let mut body = Vec::from(leftover);
    if body.len() > MAX_GCS_STATE_BYTES {
        return Err(SendError::Fatal(BillingError::Upstream(
            "GCS HTTP response body exceeds maximum allowed size".to_owned(),
        )));
    }
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if body.len().saturating_add(n) > MAX_GCS_STATE_BYTES {
                    return Err(SendError::Fatal(BillingError::Upstream(
                        "GCS HTTP response body exceeds maximum allowed size".to_owned(),
                    )));
                }
                body.extend_from_slice(&scratch[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => {
                return Err(SendError::Fatal(BillingError::Upstream(format!(
                    "read GCS HTTP response body: {err}"
                ))));
            }
        }
    }
    Ok(HttpResponse {
        status,
        headers: head_str,
        body,
        keep_alive: false,
    })
}

fn read_chunked_stream<R: Read>(
    reader: &mut R,
    initial_leftover: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, BillingError> {
    let mut cursor = ChunkCursor {
        reader,
        buf: initial_leftover,
    };
    let mut out = Vec::new();
    loop {
        let size_line = cursor.read_crlf_line(128)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| BillingError::Upstream("invalid chunked hex length".to_owned()))?;
        if chunk_len == 0 {
            // Drain optional trailer headers until the terminating empty CRLF line.
            loop {
                let trailer = cursor.read_crlf_line(4096)?;
                if trailer.is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(BillingError::Upstream(
                "chunked HTTP response exceeds maximum allowed size".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        cursor.read_exact(&mut out[start..])?;
        let mut crlf = [0u8; 2];
        cursor.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(BillingError::Upstream(
                "malformed chunked HTTP framing".to_owned(),
            ));
        }
    }
    Ok(out)
}

struct ChunkCursor<'a, R: Read> {
    reader: &'a mut R,
    buf: &'a [u8],
}

impl<R: Read> ChunkCursor<'_, R> {
    fn read_byte(&mut self) -> Result<u8, BillingError> {
        if let Some((&b, rest)) = self.buf.split_first() {
            self.buf = rest;
            return Ok(b);
        }
        let mut one = [0u8; 1];
        self.reader
            .read_exact(&mut one)
            .map_err(|err| BillingError::Upstream(format!("read chunked GCS response: {err}")))?;
        Ok(one[0])
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Result<(), BillingError> {
        if !self.buf.is_empty() {
            let take = self.buf.len().min(dst.len());
            dst[..take].copy_from_slice(&self.buf[..take]);
            self.buf = &self.buf[take..];
            dst = &mut dst[take..];
        }
        if !dst.is_empty() {
            self.reader.read_exact(dst).map_err(|err| {
                BillingError::Upstream(format!("read chunked GCS response: {err}"))
            })?;
        }
        Ok(())
    }

    fn read_crlf_line(&mut self, max_len: usize) -> Result<String, BillingError> {
        let mut line = Vec::new();
        loop {
            let b = self.read_byte()?;
            line.push(b);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return String::from_utf8(line).map_err(|_| {
                    BillingError::Upstream("invalid UTF-8 in chunked framing".to_owned())
                });
            }
            if line.len() > max_len {
                return Err(BillingError::Upstream(
                    "chunked header line exceeds limit".to_owned(),
                ));
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn resolve_metadata_endpoint() -> (String, u16) {
    if let Ok(raw) = std::env::var("GCE_METADATA_HOST") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            if let Some((host, port_str)) = trimmed.rsplit_once(':')
                && let Ok(port) = port_str.parse::<u16>()
                && !host.is_empty()
            {
                return (host.to_owned(), port);
            }
            return (trimmed.to_owned(), METADATA_TOKEN_PORT);
        }
    }
    (METADATA_TOKEN_HOST.to_owned(), METADATA_TOKEN_PORT)
}

fn fetch_gce_metadata_token(host: &str, port: u16) -> Result<(String, u64), BillingError> {
    let mut tcp = TcpStream::connect((host, port)).map_err(|err| {
        BillingError::Upstream(format!("connect GCE metadata server for GCS token: {err}"))
    })?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let host_header = if port == 80 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {METADATA_TOKEN_PATH} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Metadata-Flavor: Google\r\n\
         Connection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes())
        .and_then(|()| tcp.flush())
        .map_err(|err| BillingError::Upstream(format!("write GCE metadata request: {err}")))?;
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    let (head, body) = split_http_response(&raw)?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(502);
    if !(200..300).contains(&status) {
        return Err(BillingError::Upstream(format!(
            "GCE metadata server returned HTTP {status}"
        )));
    }
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::Upstream(format!("parse GCE metadata token JSON: {err}")))?;
    let token = val
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            BillingError::Upstream("GCE metadata response missing `access_token`".to_owned())
        })?;
    let expires_in = val.get("expires_in").and_then(Value::as_u64).unwrap_or(0);
    Ok((token, expires_in))
}

fn normalize_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') || trimmed.starts_with("W/\"") {
        trimmed.to_owned()
    } else {
        format!("\"{trimmed}\"")
    }
}

fn parse_header_str<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    headers.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            let val = v.trim();
            if val.is_empty() {
                None
            } else {
                Some(val)
            }
        } else {
            None
        }
    })
}

fn parse_header_u64(headers: &str, name: &str) -> Option<u64> {
    parse_header_str(headers, name).and_then(|v| v.parse::<u64>().ok())
}
