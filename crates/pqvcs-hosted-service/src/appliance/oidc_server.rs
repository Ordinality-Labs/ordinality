//! TLS 1.3 HTTPS OIDC token-exchange server backed by a nonblocking accept loop
//! and a bounded standard-library worker thread pool.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::admin_api::{handle_admin_request, AdminAuthConfig, HttpRequestContext, HttpResponse};
use super::iam::{exchange_oidc_token, exchange_saml_assertion, load_iam_state};
use super::jwks_cache::with_allowed_private_jwks_hosts;
use super::license_status_api::handle_license_status_request;
use super::observability::{
    render_prometheus_metrics, HttpMetrics, ReadinessChecker, SiemMetrics,
    DEFAULT_READYZ_CACHE_TTL, DEFAULT_SIEM_MAX_LAG_BYTES,
};
use super::saml::{build_sp_login_redirect, render_sp_metadata_xml};
use super::scim_api::{handle_scim_request, percent_decode};
use super::siem_forwarder::{SiemForwarderHandle, SiemPushConfig, SiemPushForwarder};

/// Default bounded HTTP request size limit (64 KiB) for OIDC and admin routes.
const MAX_HTTP_REQUEST_BYTES: usize = 64 * 1024;
/// Extended bounded HTTP request size limit (512 KiB) for signed SAML 2.0 POST
/// assertions (`/v1/saml/acs`) and SCIM 2.0 directory payloads (`/scim/v2/*`).
const MAX_SAML_OR_SCIM_HTTP_REQUEST_BYTES: usize = 512 * 1024;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(10);
const READ_POLL_INTERVAL: Duration = Duration::from_millis(200);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(2);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(5);
const MIN_OIDC_WORKERS: usize = 4;
const MAX_OIDC_WORKERS: usize = 8;
const MIN_OIDC_QUEUE_CAPACITY: usize = 16;
const MAX_OIDC_QUEUE_CAPACITY: usize = 32;

fn default_oidc_worker_count() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(MIN_OIDC_WORKERS)
        .clamp(MIN_OIDC_WORKERS, MAX_OIDC_WORKERS)
}

fn default_oidc_queue_capacity(worker_count: usize) -> usize {
    worker_count
        .saturating_mul(4)
        .clamp(MIN_OIDC_QUEUE_CAPACITY, MAX_OIDC_QUEUE_CAPACITY)
}

/// TLS 1.3 HTTPS server exposing `/v1/oidc/exchange`, `/v1/admin/*`,
/// `/scim/v2/*`, `/healthz`, `/readyz`, and `/metrics`.
pub struct OidcExchangeServer {
    appliance_dir: PathBuf,
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
    auth_config: Arc<AdminAuthConfig>,
    siem_push: Option<SiemPushConfig>,
    postgres_url: Option<String>,
    readyz_cache_ttl: Duration,
    siem_max_lag_bytes: u64,
    allowed_private_jwks_hosts: Arc<[String]>,
    worker_count: usize,
    queue_capacity: usize,
}

/// Handle to a running background [`OidcExchangeServer`].
pub struct OidcExchangeServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    siem_stop: Option<Arc<AtomicBool>>,
    join: Option<JoinHandle<()>>,
}

impl OidcExchangeServerHandle {
    /// Bound socket address of the OIDC HTTPS server.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals the background SIEM forwarder (if configured) to stop without
    /// stopping the HTTPS server itself.
    pub fn stop_siem_forwarder(&self) {
        if let Some(siem_stop) = &self.siem_stop {
            siem_stop.store(true, Ordering::SeqCst);
        }
    }

    /// Signals the background server to shut down and joins its thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for OidcExchangeServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl OidcExchangeServer {
    /// Binds a TLS 1.3 OIDC token-exchange HTTPS server using the appliance's
    /// `tls/service.der` and `tls/service.key.der`.
    pub fn bind(appliance_dir: PathBuf, bind_addr: SocketAddr) -> Result<Self, String> {
        let cert_der = std::fs::read(appliance_dir.join("tls").join("service.der"))
            .map_err(|err| format!("read tls/service.der: {err}"))?;
        let key_der = std::fs::read(appliance_dir.join("tls").join("service.key.der"))
            .map_err(|err| format!("read tls/service.key.der: {err}"))?;
        let ca_der = std::fs::read(appliance_dir.join("tls").join("ca.der"))
            .map_err(|err| format!("read tls/ca.der: {err}"))?;
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(CertificateDer::from(ca_der))
            .map_err(|_| "load tls/ca.der for optional operator mTLS".to_owned())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .allow_unauthenticated()
        .build()
        .map_err(|err| format!("configure optional mTLS verifier: {err}"))?;
        let tls_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| format!("configure TLS 1.3 for OIDC server: {err}"))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .map_err(|err| format!("load OIDC server certificate: {err}"))?;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("bind OIDC server on {bind_addr}: {err}"))?;
        let worker_count = default_oidc_worker_count();
        let queue_capacity = default_oidc_queue_capacity(worker_count);
        Ok(Self {
            appliance_dir,
            listener,
            tls_config: Arc::new(tls_config),
            auth_config: Arc::new(AdminAuthConfig::default()),
            siem_push: None,
            postgres_url: None,
            readyz_cache_ttl: DEFAULT_READYZ_CACHE_TTL,
            siem_max_lag_bytes: DEFAULT_SIEM_MAX_LAG_BYTES,
            allowed_private_jwks_hosts: Arc::from([]),
            worker_count,
            queue_capacity,
        })
    }

    /// Configures scoped bearer tokens for `/v1/admin/*` and `/scim/v2/*`.
    #[must_use]
    pub fn with_admin_auth(mut self, auth_config: AdminAuthConfig) -> Self {
        self.auth_config = Arc::new(auth_config);
        self
    }

    /// Configures an explicit host-side allowlist of private JWKS hosts for
    /// internal enterprise IdPs.
    #[must_use]
    pub fn with_allowed_private_jwks_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_private_jwks_hosts = Arc::from(hosts);
        self
    }

    /// Configures a decoupled background SIEM push forwarder managed alongside
    /// the HTTPS server lifecycle.
    #[must_use]
    pub fn with_siem_push(mut self, siem_push: SiemPushConfig) -> Self {
        self.siem_push = Some(siem_push);
        self
    }

    /// Configures an explicit PostgreSQL URL for `/readyz` reachability checks.
    #[must_use]
    pub fn with_postgres_url(mut self, postgres_url: String) -> Self {
        self.postgres_url = Some(postgres_url);
        self
    }

    /// Configures the cache TTL for expensive `/readyz` checks (license and PostgreSQL).
    #[must_use]
    pub fn with_readyz_cache_ttl(mut self, ttl: Duration) -> Self {
        self.readyz_cache_ttl = ttl;
        self
    }

    /// Configures the maximum unsent SIEM byte lag permitted before `/readyz` fails closed.
    #[must_use]
    pub fn with_siem_max_lag_bytes(mut self, max_lag_bytes: u64) -> Self {
        self.siem_max_lag_bytes = max_lag_bytes;
        self
    }

    /// Configures a custom worker thread count and bounded pending-connection
    /// queue capacity.
    #[must_use]
    pub fn with_worker_pool(mut self, worker_count: usize, queue_capacity: usize) -> Self {
        self.worker_count = worker_count.max(1);
        self.queue_capacity = queue_capacity.max(1);
        self
    }
    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.listener
            .local_addr()
            .map_err(|err| format!("local_addr: {err}"))
    }

    /// Spawns the server loop in a background thread, failing fast if
    /// configured SIEM push settings are invalid or cannot be initialized.
    pub fn spawn(mut self) -> Result<OidcExchangeServerHandle, String> {
        let addr = self.local_addr()?;
        let siem_handle = match self.siem_push.take() {
            Some(cfg) => Some(SiemPushForwarder::spawn(cfg)?),
            None => None,
        };
        let siem_stop = siem_handle.as_ref().map(SiemForwarderHandle::stop_flag);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            self.serve_loop_with_siem(siem_handle, &stop_flag);
        });
        Ok(OidcExchangeServerHandle {
            addr,
            stop,
            siem_stop,
            join: Some(join),
        })
    }

    /// Runs the nonblocking accept loop backed by a bounded queue and fixed
    /// worker thread pool until `stop` becomes `true`, returning a startup
    /// error if configured SIEM push settings fail to initialize.
    pub fn try_serve_loop(mut self, stop: &AtomicBool) -> Result<(), String> {
        let siem_handle = match self.siem_push.take() {
            Some(cfg) => Some(SiemPushForwarder::spawn(cfg)?),
            None => None,
        };
        self.serve_loop_with_siem(siem_handle, stop);
        Ok(())
    }

    fn serve_loop_with_siem(self, siem_handle: Option<SiemForwarderHandle>, stop: &AtomicBool) {
        let worker_count = self.worker_count.max(1);
        let queue_capacity = self.queue_capacity.max(1);
        if self.listener.set_nonblocking(true).is_err() {
            if let Some(handle) = siem_handle {
                handle.shutdown();
            }
            return;
        }

        let (tx, rx) = mpsc::sync_channel::<TcpStream>(queue_capacity);
        let rx = Arc::new(Mutex::new(rx));
        let tls_config = self.tls_config;
        let auth_config = self.auth_config;
        let allowed_private_jwks_hosts = self.allowed_private_jwks_hosts;
        let appliance_dir = self.appliance_dir;
        let http_metrics = Arc::new(HttpMetrics::new());
        let siem_metrics = siem_handle.as_ref().map(SiemForwarderHandle::metrics);
        let readiness = Arc::new(ReadinessChecker::new(
            appliance_dir.clone(),
            self.postgres_url,
            siem_metrics.clone(),
            self.siem_max_lag_bytes,
            self.readyz_cache_ttl,
        ));

        thread::scope(|scope| {
            let mut workers = Vec::with_capacity(worker_count);
            for index in 0..worker_count {
                let rx = Arc::clone(&rx);
                let tls_config = Arc::clone(&tls_config);
                let auth_config = Arc::clone(&auth_config);
                let http_metrics = Arc::clone(&http_metrics);
                let siem_metrics = siem_metrics.clone();
                let readiness = Arc::clone(&readiness);
                let allowed_private_jwks_hosts = Arc::clone(&allowed_private_jwks_hosts);
                let appliance_dir = appliance_dir.as_path();
                match thread::Builder::new()
                    .name(format!("oidc-exchange-worker-{index}"))
                    .spawn_scoped(scope, move || loop {
                        let stream = {
                            let Ok(guard) = rx.lock() else {
                                break;
                            };
                            match guard.recv() {
                                Ok(stream) => stream,
                                Err(_) => break,
                            }
                        };
                        if stop.load(Ordering::SeqCst) {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            break;
                        }
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            with_allowed_private_jwks_hosts(&allowed_private_jwks_hosts, || {
                                handle_tls_connection(
                                    stream,
                                    &tls_config,
                                    &auth_config,
                                    appliance_dir,
                                    &http_metrics,
                                    siem_metrics.as_deref(),
                                    &readiness,
                                    stop,
                                );
                            });
                        }));
                    }) {
                    Ok(handle) => workers.push(handle),
                    Err(_) => {
                        if workers.is_empty() {
                            drop(tx);
                            return;
                        }
                        break;
                    }
                }
            }

            while !stop.load(Ordering::SeqCst) {
                match self.listener.accept() {
                    Ok((stream, _)) => match tx.try_send(stream) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(stream)) => {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                        }
                        Err(mpsc::TrySendError::Disconnected(stream)) => {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            break;
                        }
                    },
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        thread::sleep(ACCEPT_ERROR_BACKOFF);
                    }
                }
            }

            drop(tx);
            for handle in workers {
                let _ = handle.join();
            }
        });
        if let Some(handle) = siem_handle {
            handle.shutdown();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_tls_connection(
    stream: TcpStream,
    tls_config: &Arc<ServerConfig>,
    auth_config: &AdminAuthConfig,
    appliance_dir: &Path,
    http_metrics: &HttpMetrics,
    siem_metrics: Option<&SiemMetrics>,
    readiness: &ReadinessChecker,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(READ_POLL_INTERVAL));
    let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));
    let Ok(conn) = ServerConnection::new(Arc::clone(tls_config)) else {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };
    let mut tls = StreamOwned::new(conn, stream);
    let _ = handle_http_connection(
        &mut tls,
        auth_config,
        appliance_dir,
        http_metrics,
        siem_metrics,
        readiness,
        stop,
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestFramingError {
    InvalidContentLength,
    ContentLengthTooLarge,
    ConflictingTransferEncoding,
    UnsupportedTransferEncoding,
}

pub(super) fn parse_content_length(head: &str) -> Result<usize, RequestFramingError> {
    let mut parsed: Option<usize> = None;
    let mut has_content_length = false;
    let mut has_transfer_encoding = false;
    let mut content_length_err: Option<RequestFramingError> = None;

    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let name = k.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
            if content_length_err.is_some() {
                continue;
            }
            let val = v.trim();
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                content_length_err = Some(RequestFramingError::InvalidContentLength);
                continue;
            }
            let len = match val.parse::<usize>() {
                Ok(len) => len,
                Err(_) if parsed.is_some() => {
                    content_length_err = Some(RequestFramingError::InvalidContentLength);
                    continue;
                }
                Err(_) => {
                    content_length_err = Some(RequestFramingError::ContentLengthTooLarge);
                    continue;
                }
            };
            if parsed.is_some_and(|prev| prev != len) {
                content_length_err = Some(RequestFramingError::InvalidContentLength);
                continue;
            }
            parsed = Some(len);
        }
    }

    if has_transfer_encoding {
        if has_content_length {
            return Err(RequestFramingError::ConflictingTransferEncoding);
        }
        return Err(RequestFramingError::UnsupportedTransferEncoding);
    }
    if let Some(err) = content_length_err {
        return Err(err);
    }
    Ok(parsed.unwrap_or(0))
}

fn handle_http_connection(
    stream: &mut StreamOwned<ServerConnection, TcpStream>,
    auth_config: &AdminAuthConfig,
    appliance_dir: &Path,
    http_metrics: &HttpMetrics,
    siem_metrics: Option<&SiemMetrics>,
    readiness: &ReadinessChecker,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut framing: Option<(usize, usize, usize)> = None;
    let mut max_request_bytes = MAX_HTTP_REQUEST_BYTES;
    let read_deadline = Instant::now() + CONNECTION_IO_TIMEOUT;

    loop {
        if stop.load(Ordering::SeqCst) {
            return Err("OIDC server shutting down".to_owned());
        }
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if stop.load(Ordering::SeqCst) {
                    return Err("OIDC server shutting down".to_owned());
                }
                if Instant::now() >= read_deadline {
                    return Err("read OIDC request: timed out".to_owned());
                }
                continue;
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("read OIDC request: {err}")),
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max_request_bytes {
            write_http_json(
                stream,
                413,
                "Payload Too Large",
                &json!({"error": "request too large"}),
            )?;
            return Ok(());
        }
        if framing.is_none()
            && let Some(pos) = find_header_end(&buf)
        {
            let Ok(head_str) = buf
                .get(..pos)
                .ok_or(())
                .and_then(|b| std::str::from_utf8(b).map_err(|_| ()))
            else {
                return write_http_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "malformed HTTP headers"}),
                );
            };
            let req_path = head_str
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .map(|t| t.split_once('?').map_or(t, |(p, _)| p))
                .unwrap_or("");
            if req_path == "/v1/saml/acs" || req_path.starts_with("/scim/v2/") {
                max_request_bytes = MAX_SAML_OR_SCIM_HTTP_REQUEST_BYTES;
            }
            let content_length = match parse_content_length(head_str) {
                Ok(len) => len,
                Err(RequestFramingError::InvalidContentLength) => {
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": "invalid Content-Length header"}),
                    );
                }
                Err(RequestFramingError::ConflictingTransferEncoding) => {
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": "conflicting Transfer-Encoding and Content-Length headers"}),
                    );
                }
                Err(RequestFramingError::UnsupportedTransferEncoding) => {
                    return write_http_json(
                        stream,
                        501,
                        "Not Implemented",
                        &json!({"error": "Transfer-Encoding is not supported"}),
                    );
                }
                Err(RequestFramingError::ContentLengthTooLarge) => {
                    return write_http_json(
                        stream,
                        413,
                        "Payload Too Large",
                        &json!({"error": "request too large"}),
                    );
                }
            };
            let body_start = pos.checked_add(4);
            let expected_len = body_start.and_then(|s| s.checked_add(content_length));
            let (Some(body_start), Some(expected_len)) = (body_start, expected_len) else {
                return write_http_json(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request too large"}),
                );
            };
            if expected_len > max_request_bytes {
                return write_http_json(
                    stream,
                    413,
                    "Payload Too Large",
                    &json!({"error": "request too large"}),
                );
            }
            framing = Some((pos, body_start, expected_len));
        }
        if let Some((_, _, expected_len)) = framing
            && buf.len() >= expected_len
        {
            break;
        }
    }

    let Some((pos, body_start, expected_len)) = framing else {
        write_http_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
        )?;
        return Ok(());
    };
    let head_str = buf
        .get(..pos)
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let authorization = extract_header_value(head_str, "authorization");
    let peer_leaf_der = stream
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec());
    let body_end = buf.len().min(expected_len);
    let Some(body) = buf.get(body_start..body_end) else {
        return write_http_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
        );
    };

    if path.starts_with("/v1/admin/") || path.starts_with("/scim/v2/") {
        let req = HttpRequestContext {
            appliance_dir,
            auth_config,
            peer_leaf_der: peer_leaf_der.as_deref(),
            authorization_header: authorization,
            method,
            path,
            query,
            body,
        };
        let resp = if path == "/v1/admin/license-status" {
            handle_license_status_request(&req)
        } else if path.starts_with("/v1/admin/") {
            handle_admin_request(&req)
        } else {
            handle_scim_request(&req)
        };
        http_metrics.record(path, resp.status);
        return write_http_response(stream, &resp);
    }

    match (method, path) {
        ("GET", "/healthz") => {
            http_metrics.record(path, 200);
            write_http_json(stream, 200, "OK", &json!({"status": "ok"}))
        }
        ("GET", "/readyz") => {
            let (ready, body) = readiness.check();
            let (status, reason) = if ready {
                (200, "OK")
            } else {
                (503, "Service Unavailable")
            };
            http_metrics.record(path, status);
            write_http_json(stream, status, reason, &body)
        }
        ("GET", "/metrics") => {
            http_metrics.record(path, 200);
            let body = render_prometheus_metrics(http_metrics, siem_metrics);
            write_http_text(
                stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            )
        }
        ("POST", "/v1/oidc/exchange") => {
            let parsed: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(err) => {
                    http_metrics.record(path, 400);
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": format!("invalid JSON body: {err}")}),
                    );
                }
            };
            let Some(id_token) = parsed.get("id_token").and_then(Value::as_str) else {
                http_metrics.record(path, 400);
                return write_http_json(
                    stream,
                    400,
                    "Bad Request",
                    &json!({"error": "missing id_token"}),
                );
            };
            let repo_id = parsed
                .get("repository_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            match exchange_oidc_token(appliance_dir, id_token, repo_id, now_ms) {
                Ok(result) => {
                    http_metrics.record(path, 200);
                    write_http_json(
                        stream,
                        200,
                        "OK",
                        &json!({
                            "schema": "pqvcs/oidc-exchange-response/v1",
                            "identity": result.peer_identity,
                            "subject": result.subject,
                            "expires_at_ms": result.expires_at_ms,
                            "leaf_digest_hex": result.leaf_digest_hex,
                            "grants": result.grants,
                            "repository_ids": result.repository_ids,
                            "credentials_conf": result.credentials_conf,
                        }),
                    )
                }
                Err(err) => {
                    eprintln!("oidc-exchange error: {err}");
                    let (code, reason, client_error) = sanitize_oidc_exchange_error(&err);
                    http_metrics.record(path, code);
                    write_http_json(stream, code, reason, &json!({"error": client_error}))
                }
            }
        }
        ("GET", "/v1/saml/metadata") => {
            let resp = handle_saml_metadata(appliance_dir);
            http_metrics.record(path, resp.status);
            write_http_response(stream, &resp)
        }
        ("GET", "/v1/saml/login") => {
            let resp = handle_saml_login(appliance_dir, query);
            http_metrics.record(path, resp.status);
            write_http_response(stream, &resp)
        }
        ("POST", "/v1/saml/acs") => {
            let resp = handle_saml_acs(appliance_dir, body);
            http_metrics.record(path, resp.status);
            write_http_response(stream, &resp)
        }
        _ => {
            http_metrics.record(path, 404);
            write_http_json(stream, 404, "Not Found", &json!({"error": "not found"}))
        }
    }
}

fn extract_license_error_code(err: &str) -> Option<&str> {
    let start = err.find("ERR_LICENSE_")?;
    let tail = &err[start..];
    let len = tail
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    (len > "ERR_LICENSE_".len()).then_some(&tail[..len])
}

fn sanitize_oidc_exchange_error(err: &str) -> (u16, &'static str, String) {
    if let Some(license_code) = extract_license_error_code(err) {
        (
            403,
            "Forbidden",
            format!("{license_code}: OIDC token exchange denied"),
        )
    } else if err.contains("host-deny-scope") {
        (
            403,
            "Forbidden",
            "host-deny-scope: OIDC authentication denied".to_owned(),
        )
    } else {
        (401, "Unauthorized", "OIDC authentication failed".to_owned())
    }
}

fn handle_saml_metadata(appliance_dir: &Path) -> HttpResponse {
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => {
            return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}))
        }
    };
    let Some(saml) = state.saml.as_ref() else {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": "SAML 2.0 is not configured on this appliance"}),
        );
    };
    HttpResponse::xml("application/samlmetadata+xml", render_sp_metadata_xml(saml))
}

fn handle_saml_login(appliance_dir: &Path, query: Option<&str>) -> HttpResponse {
    let state = match load_iam_state(appliance_dir) {
        Ok(s) => s,
        Err(err) => {
            return HttpResponse::json(500, "Internal Server Error", &json!({"error": err}))
        }
    };
    let Some(saml) = state.saml.as_ref() else {
        return HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": "SAML 2.0 is not configured on this appliance"}),
        );
    };
    let relay_state = query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == "RelayState" || k == "relay_state" {
                percent_decode(v).ok()
            } else {
                None
            }
        })
    });
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    match build_sp_login_redirect(saml, relay_state.as_deref(), now_secs) {
        Ok((req_id, location)) => {
            HttpResponse::redirect(location, vec![("X-SAML-Request-ID".to_owned(), req_id)])
        }
        Err(err) => HttpResponse::json(500, "Internal Server Error", &json!({"error": err})),
    }
}

fn handle_saml_acs(appliance_dir: &Path, body: &[u8]) -> HttpResponse {
    let (saml_response, repo_id) = match extract_saml_acs_params(body) {
        Ok(v) => v,
        Err(err) => return HttpResponse::json(400, "Bad Request", &json!({"error": err})),
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    match exchange_saml_assertion(appliance_dir, &saml_response, repo_id.as_deref(), now_ms) {
        Ok(result) => HttpResponse::json(
            200,
            "OK",
            &json!({
                "schema": "pqvcs/saml-exchange-response/v1",
                "identity": result.peer_identity,
                "subject": result.subject,
                "expires_at_ms": result.expires_at_ms,
                "leaf_digest_hex": result.leaf_digest_hex,
                "grants": result.grants,
                "repository_ids": result.repository_ids,
                "credentials_conf": result.credentials_conf,
            }),
        ),
        Err(err) => {
            let (code, reason) = if err.contains("host-deny-scope") || err.contains("ERR_LICENSE_")
            {
                (403, "Forbidden")
            } else {
                (401, "Unauthorized")
            };
            HttpResponse::json(code, reason, &json!({"error": err}))
        }
    }
}

fn extract_saml_acs_params(body: &[u8]) -> Result<(String, Option<String>), String> {
    let text = std::str::from_utf8(body)
        .map_err(|_| "SAML ACS body must be valid UTF-8".to_owned())?
        .trim();
    if text.starts_with('{') {
        let parsed: Value =
            serde_json::from_str(text).map_err(|err| format!("invalid JSON body: {err}"))?;
        let saml_resp = parsed
            .get("saml_response")
            .or_else(|| parsed.get("SAMLResponse"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing saml_response".to_owned())?
            .to_owned();
        let repo_id = parsed
            .get("repository_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        return Ok((saml_resp, repo_id));
    }

    let mut saml_response: Option<String> = None;
    let mut repo_id: Option<String> = None;
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode(k)?;
        let val = percent_decode(v)?;
        match key.as_str() {
            "SAMLResponse" => saml_response = Some(val),
            "repository_id" if !val.trim().is_empty() => repo_id = Some(val),
            _ => {}
        }
    }
    let saml_resp = saml_response
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "missing SAMLResponse form field".to_owned())?;
    Ok((saml_resp, repo_id))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn extract_header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn write_http_response<S: Write>(stream: &mut S, resp: &HttpResponse) -> Result<(), String> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| {
            if !resp.body.is_empty() {
                stream.write_all(&resp.body)
            } else {
                Ok(())
            }
        })
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write HTTP response: {err}"))
}

fn write_http_text<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> Result<(), String> {
    let payload = body.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write HTTP text response: {err}"))
}

fn write_http_json<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<(), String> {
    let payload = serde_json::to_string(body).map_err(|err| format!("encode JSON: {err}"))?;
    write_http_text(stream, status, reason, "application/json", &payload)
}
