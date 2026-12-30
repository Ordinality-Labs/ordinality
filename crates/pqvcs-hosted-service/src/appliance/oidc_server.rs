//! TLS 1.3 HTTPS OIDC token-exchange server backed by a nonblocking accept loop
//! and a bounded standard-library worker thread pool.

#[cfg(test)]
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(not(unix))]
use pqvcs_hosted_net::ParkedSession;
use pqvcs_hosted_net::{
    serve_accept_loop_with_reactor, CancellationToken, KeepAliveConfig, WorkItem, WorkerOutcome,
    DEFAULT_SERVER_MAX_IDLE_CONNECTIONS,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};

use super::admin_api::{handle_admin_request, AdminAuthConfig, HttpRequestContext, HttpResponse};
use super::http_keepalive::{
    drive_http_session_with, establish_http_tls_session, read_http_request,
    request_wants_keep_alive, write_http_json, write_http_response_with_keep_alive,
    write_http_text, HttpStepOutcome, ParkedHttpSession, ReadHttpRequestResult,
};
use super::iam::{exchange_oidc_token, exchange_saml_assertion, load_iam_state};
use super::jwks_cache::with_allowed_private_jwks_hosts;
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
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(5);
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
    keep_alive: KeepAliveConfig,
    max_idle_connections: usize,
    accepted_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
}

/// Handle to a running background [`OidcExchangeServer`].
pub struct OidcExchangeServerHandle {
    addr: SocketAddr,
    cancel: CancellationToken,
    siem_stop: Option<Arc<AtomicBool>>,
    accepted_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    join: Option<JoinHandle<()>>,
}

impl OidcExchangeServerHandle {
    /// Bound socket address of the OIDC HTTPS server.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Number of TCP connections accepted by this server.
    #[must_use]
    pub fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }

    /// Number of TLS 1.3 handshakes completed by this server.
    #[must_use]
    pub fn tls_handshakes(&self) -> usize {
        self.tls_handshakes.load(Ordering::SeqCst)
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
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for OidcExchangeServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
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
            keep_alive: KeepAliveConfig::default(),
            max_idle_connections: DEFAULT_SERVER_MAX_IDLE_CONNECTIONS,
            accepted_connections: Arc::new(AtomicUsize::new(0)),
            tls_handshakes: Arc::new(AtomicUsize::new(0)),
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

    /// Configures HTTP/1.1 persistent keep-alive bounds.
    #[must_use]
    pub fn with_keep_alive(mut self, keep_alive: KeepAliveConfig) -> Self {
        self.keep_alive = keep_alive;
        self
    }

    /// Configures the maximum number of idle keep-alive TLS sessions parked in the reactor.
    #[must_use]
    pub fn with_max_idle_connections(mut self, max_idle_connections: usize) -> Self {
        self.max_idle_connections = max_idle_connections;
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
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let accepted_connections = Arc::clone(&self.accepted_connections);
        let tls_handshakes = Arc::clone(&self.tls_handshakes);
        let join = thread::spawn(move || {
            self.serve_loop_with_siem(siem_handle, &cancel_bg);
        });
        Ok(OidcExchangeServerHandle {
            addr,
            cancel,
            siem_stop,
            accepted_connections,
            tls_handshakes,
            join: Some(join),
        })
    }

    /// Runs the nonblocking accept loop backed by a bounded queue, idle
    /// keep-alive reactor, and fixed worker thread pool until `stop` becomes
    /// `true`, returning a startup error if configured SIEM push settings fail
    /// to initialize.
    pub fn try_serve_loop(mut self, stop: &AtomicBool) -> Result<(), String> {
        let siem_handle = match self.siem_push.take() {
            Some(cfg) => Some(SiemPushForwarder::spawn(cfg)?),
            None => None,
        };
        let cancel = CancellationToken::new();
        if stop.load(Ordering::SeqCst) {
            cancel.cancel();
        }
        let finished = AtomicBool::new(false);
        thread::scope(|scope| {
            let cancel_watcher = cancel.clone();
            let finished_ref = &finished;
            let watcher = thread::Builder::new()
                .name("oidc-stop-watcher".to_owned())
                .spawn_scoped(scope, move || {
                    while !finished_ref.load(Ordering::Acquire) {
                        if stop.load(Ordering::SeqCst) {
                            cancel_watcher.cancel();
                            break;
                        }
                        thread::sleep(STOP_POLL_INTERVAL);
                    }
                });
            self.serve_loop_with_siem(siem_handle, &cancel);
            finished.store(true, Ordering::Release);
            if let Ok(handle) = watcher {
                let _ = handle.join();
            }
        });
        Ok(())
    }

    fn serve_loop_with_siem(
        self,
        siem_handle: Option<SiemForwarderHandle>,
        cancel: &CancellationToken,
    ) {
        let worker_count = self.worker_count.max(1);
        let queue_capacity = self.queue_capacity.max(1);
        let max_idle_connections = self.max_idle_connections;
        let keep_alive = self.keep_alive;
        let tls_config = self.tls_config;
        let auth_config = self.auth_config;
        let allowed_private_jwks_hosts = self.allowed_private_jwks_hosts;
        let appliance_dir = Arc::new(self.appliance_dir);
        let http_metrics = Arc::new(HttpMetrics::new());
        let siem_metrics = siem_handle.as_ref().map(SiemForwarderHandle::metrics);
        let readiness = Arc::new(ReadinessChecker::new(
            (*appliance_dir).clone(),
            self.postgres_url,
            siem_metrics.clone(),
            self.siem_max_lag_bytes,
            self.readyz_cache_ttl,
        ));
        let accepted_connections = self.accepted_connections;
        let tls_handshakes = self.tls_handshakes;

        let _ = serve_accept_loop_with_reactor(
            &self.listener,
            cancel,
            worker_count,
            queue_capacity,
            max_idle_connections,
            move |work: WorkItem<ParkedHttpSession>, worker_cancel| {
                with_allowed_private_jwks_hosts(&allowed_private_jwks_hosts, || match work {
                    WorkItem::New(stream) => {
                        accepted_connections.fetch_add(1, Ordering::SeqCst);
                        let Some(session) = establish_http_tls_session(
                            stream,
                            &tls_config,
                            keep_alive,
                            READ_POLL_INTERVAL,
                            CONNECTION_IO_TIMEOUT,
                            worker_cancel,
                        ) else {
                            return WorkerOutcome::Done;
                        };
                        tls_handshakes.fetch_add(1, Ordering::SeqCst);
                        drive_http_session(
                            session,
                            None,
                            max_idle_connections,
                            &auth_config,
                            &appliance_dir,
                            &http_metrics,
                            siem_metrics.as_deref(),
                            &readiness,
                            worker_cancel,
                        )
                    }
                    WorkItem::Parked { session, deadline } => {
                        #[cfg(not(unix))]
                        if super::http_keepalive::configure_http_socket(
                            session.tcp_stream(),
                            READ_POLL_INTERVAL,
                            CONNECTION_IO_TIMEOUT,
                        )
                        .is_err()
                        {
                            session.close_clean();
                            return WorkerOutcome::Done;
                        }
                        drive_http_session(
                            session,
                            Some(deadline),
                            max_idle_connections,
                            &auth_config,
                            &appliance_dir,
                            &http_metrics,
                            siem_metrics.as_deref(),
                            &readiness,
                            worker_cancel,
                        )
                    }
                })
            },
        );

        if let Some(handle) = siem_handle {
            handle.shutdown();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_http_session(
    session: ParkedHttpSession,
    current_deadline: Option<Instant>,
    max_idle_connections: usize,
    auth_config: &AdminAuthConfig,
    appliance_dir: &Path,
    http_metrics: &HttpMetrics,
    siem_metrics: Option<&SiemMetrics>,
    readiness: &ReadinessChecker,
    cancel: &CancellationToken,
) -> WorkerOutcome<ParkedHttpSession> {
    drive_http_session_with(
        session,
        current_deadline,
        max_idle_connections,
        cancel,
        |sess, deadline| {
            handle_http_request_step(
                sess,
                deadline,
                max_idle_connections,
                auth_config,
                appliance_dir,
                http_metrics,
                siem_metrics,
                readiness,
                cancel,
            )
        },
    )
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

#[allow(clippy::too_many_arguments)]
fn handle_http_request_step(
    session: &mut ParkedHttpSession,
    current_deadline: Option<Instant>,
    max_idle_connections: usize,
    auth_config: &AdminAuthConfig,
    appliance_dir: &Path,
    http_metrics: &HttpMetrics,
    siem_metrics: Option<&SiemMetrics>,
    readiness: &ReadinessChecker,
    cancel: &CancellationToken,
) -> HttpStepOutcome {
    let parsed = match read_http_request(
        session,
        current_deadline,
        MAX_HTTP_REQUEST_BYTES,
        MAX_SAML_OR_SCIM_HTTP_REQUEST_BYTES,
        CONNECTION_IO_TIMEOUT,
        cancel,
    ) {
        ReadHttpRequestResult::Request(req) => req,
        ReadHttpRequestResult::WouldBlock => return HttpStepOutcome::WouldBlock,
        ReadHttpRequestResult::Close => return HttpStepOutcome::Close,
    };
    let head_str = parsed.head.as_str();
    let body = parsed.body.as_slice();
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let http_version = parts.next().unwrap_or("");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let authorization = extract_header_value(head_str, "authorization");
    let keep_alive = request_wants_keep_alive(http_version, head_str)
        && session.can_keep_alive_after_current(Instant::now(), max_idle_connections, cancel);
    let peer_leaf_der = session.peer_leaf_der.as_deref();
    let stream = &mut session.stream;

    let write_res = if path.starts_with("/v1/admin/") || path.starts_with("/scim/v2/") {
        let req = HttpRequestContext {
            appliance_dir,
            auth_config,
            peer_leaf_der,
            authorization_header: authorization,
            method,
            path,
            query,
            body,
        };
        let resp = if path.starts_with("/v1/admin/") {
            handle_admin_request(&req)
        } else {
            handle_scim_request(&req)
        };
        http_metrics.record(path, resp.status);
        write_http_response_with_keep_alive(stream, &resp, keep_alive)
    } else {
        match (method, path) {
            ("GET", "/healthz") => {
                http_metrics.record(path, 200);
                write_http_json(stream, 200, "OK", &json!({"status": "ok"}), keep_alive)
            }
            ("GET", "/readyz") => {
                let (ready, body) = readiness.check();
                let (status, reason) = if ready {
                    (200, "OK")
                } else {
                    (503, "Service Unavailable")
                };
                http_metrics.record(path, status);
                write_http_json(stream, status, reason, &body, keep_alive)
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
                    keep_alive,
                )
            }
            ("POST", "/v1/oidc/exchange") => {
                let parsed: Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(err) => {
                        http_metrics.record(path, 400);
                        return if write_http_json(
                            stream,
                            400,
                            "Bad Request",
                            &json!({"error": format!("invalid JSON body: {err}")}),
                            keep_alive,
                        )
                        .is_ok()
                            && keep_alive
                        {
                            HttpStepOutcome::KeepAlive
                        } else {
                            HttpStepOutcome::Close
                        };
                    }
                };
                let Some(id_token) = parsed.get("id_token").and_then(Value::as_str) else {
                    http_metrics.record(path, 400);
                    return if write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": "missing id_token"}),
                        keep_alive,
                    )
                    .is_ok()
                        && keep_alive
                    {
                        HttpStepOutcome::KeepAlive
                    } else {
                        HttpStepOutcome::Close
                    };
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
                            keep_alive,
                        )
                    }
                    Err(err) => {
                        eprintln!("oidc-exchange error: {err}");
                        let (code, reason, client_error) =
                            sanitize_auth_exchange_error("OIDC", &err);
                        http_metrics.record(path, code);
                        write_http_json(
                            stream,
                            code,
                            reason,
                            &json!({"error": client_error}),
                            keep_alive,
                        )
                    }
                }
            }
            ("GET", "/v1/saml/metadata") => {
                let resp = handle_saml_metadata(appliance_dir);
                http_metrics.record(path, resp.status);
                write_http_response_with_keep_alive(stream, &resp, keep_alive)
            }
            ("GET", "/v1/saml/login") => {
                let resp = handle_saml_login(appliance_dir, query);
                http_metrics.record(path, resp.status);
                write_http_response_with_keep_alive(stream, &resp, keep_alive)
            }
            ("POST", "/v1/saml/acs") => {
                let resp = handle_saml_acs(appliance_dir, body);
                http_metrics.record(path, resp.status);
                write_http_response_with_keep_alive(stream, &resp, keep_alive)
            }
            _ => {
                http_metrics.record(path, 404);
                write_http_json(
                    stream,
                    404,
                    "Not Found",
                    &json!({"error": "not found"}),
                    keep_alive,
                )
            }
        }
    };

    if write_res.is_ok() && keep_alive {
        HttpStepOutcome::KeepAlive
    } else {
        HttpStepOutcome::Close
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

fn sanitize_auth_exchange_error(protocol: &str, err: &str) -> (u16, &'static str, String) {
    if let Some(code) = extract_license_error_code(err) {
        let msg = format!("{code}: {protocol} authentication denied");
        (403, "Forbidden", msg)
    } else if err.contains("host-deny-scope") {
        let msg = format!("host-deny-scope: {protocol} authentication denied");
        (403, "Forbidden", msg)
    } else {
        let msg = format!("{protocol} authentication failed");
        (401, "Unauthorized", msg)
    }
}

fn internal_server_error(context: &str, err: &str) -> HttpResponse {
    eprintln!("{context}: {err}");
    let body = json!({"error": "internal server error"});
    HttpResponse::json(500, "Internal Server Error", &body)
}

fn load_saml_config(
    appliance_dir: &Path,
    context: &str,
) -> Result<super::SamlConfig, HttpResponse> {
    let state =
        load_iam_state(appliance_dir).map_err(|err| internal_server_error(context, &err))?;
    state.saml.ok_or_else(|| {
        HttpResponse::json(
            404,
            "Not Found",
            &json!({"error": "SAML 2.0 is not configured on this appliance"}),
        )
    })
}

fn handle_saml_metadata(appliance_dir: &Path) -> HttpResponse {
    match load_saml_config(appliance_dir, "saml-metadata error") {
        Ok(saml) => HttpResponse::xml(
            "application/samlmetadata+xml",
            render_sp_metadata_xml(&saml),
        ),
        Err(resp) => resp,
    }
}

fn handle_saml_login(appliance_dir: &Path, query: Option<&str>) -> HttpResponse {
    let saml = match load_saml_config(appliance_dir, "saml-login error") {
        Ok(s) => s,
        Err(resp) => return resp,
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
    match build_sp_login_redirect(&saml, relay_state.as_deref(), now_secs) {
        Ok((req_id, location)) => {
            HttpResponse::redirect(location, vec![("X-SAML-Request-ID".to_owned(), req_id)])
        }
        Err(err) => internal_server_error("saml-login redirect error", &err),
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
            eprintln!("saml-acs error: {err}");
            let (code, reason, client_error) = sanitize_auth_exchange_error("SAML", &err);
            HttpResponse::json(code, reason, &json!({"error": client_error}))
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

#[cfg(test)]
pub(super) fn write_http_response<S: Write>(
    stream: &mut S,
    resp: &HttpResponse,
) -> Result<(), String> {
    write_http_response_with_keep_alive(stream, resp, false)
}
