//! Standalone HTTP/1.1 server for the isolated billing and ML-DSA-87
//! license-signing service.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{json, Value};

use crate::license::current_time_ms;

use super::{
    BillingError, BillingService, CheckoutRequest, IssuedLicenseRecord, PilotTrialRequest,
    PortalAuthRequest, StripeClient, WebhookOutcome,
};

const MAX_BILLING_REQUEST_BYTES: usize = 256 * 1024;
const MIN_HTTP_WORKERS: usize = 4;
const MAX_HTTP_WORKERS: usize = 32;
const WORKER_QUEUE_MULTIPLIER: usize = 4;

/// Isolated HTTP server exposing `/v1/billing/*` endpoints.
pub struct BillingHttpServer<S: StripeClient + 'static> {
    listener: TcpListener,
    service: Arc<BillingService<S>>,
    allowed_origin: String,
}

/// Handle to a running background [`BillingHttpServer`].
pub struct BillingHttpServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl BillingHttpServerHandle {
    /// Bound socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops the server and joins its listener and worker threads.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(wake_addr(self.addr));
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BillingHttpServerHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

impl<S: StripeClient + 'static> BillingHttpServer<S> {
    /// Binds the billing HTTP server on `bind_addr`.
    pub fn bind(
        bind_addr: SocketAddr,
        service: BillingService<S>,
        allowed_origin: impl Into<String>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("bind billing server on {bind_addr}: {err}"))?;
        listener
            .set_nonblocking(false)
            .map_err(|err| format!("configure billing listener: {err}"))?;
        Ok(Self {
            listener,
            service: Arc::new(service),
            allowed_origin: allowed_origin.into(),
        })
    }

    /// Spawns the server on a background accept loop backed by a bounded
    /// worker pool and returns its handle.
    pub fn spawn(self) -> Result<BillingHttpServerHandle, String> {
        let addr = self
            .listener
            .local_addr()
            .map_err(|err| format!("billing local_addr: {err}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let service = self.service;
        let allowed_origin = self.allowed_origin;
        let listener = self.listener;
        let pool = HttpWorkerPool::new(default_worker_count(), service, allowed_origin)?;
        let join = thread::Builder::new()
            .name("billing-http-accept".to_owned())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(conn) = stream {
                        if stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        pool.dispatch(conn);
                    }
                }
                pool.shutdown();
            })
            .map_err(|err| format!("spawn billing accept thread: {err}"))?;
        Ok(BillingHttpServerHandle {
            addr,
            stop,
            join: Some(join),
        })
    }

    /// Runs the server in the foreground with a bounded worker pool until
    /// process termination.
    pub fn serve_forever(self) -> Result<(), String> {
        let pool = HttpWorkerPool::new(default_worker_count(), self.service, self.allowed_origin)?;
        for conn in self.listener.incoming().flatten() {
            pool.dispatch(conn);
        }
        pool.shutdown();
        Ok(())
    }
}

struct HttpWorkerPool {
    sender: Option<mpsc::SyncSender<TcpStream>>,
    workers: Vec<JoinHandle<()>>,
}

impl HttpWorkerPool {
    fn new<S: StripeClient + 'static>(
        worker_count: usize,
        service: Arc<BillingService<S>>,
        allowed_origin: String,
    ) -> Result<Self, String> {
        let count = worker_count.max(1);
        let queue_capacity = count.saturating_mul(WORKER_QUEUE_MULTIPLIER);
        let (tx, rx) = mpsc::sync_channel::<TcpStream>(queue_capacity);
        let shared_rx = Arc::new(Mutex::new(rx));
        let origin = Arc::new(allowed_origin);
        let mut workers = Vec::with_capacity(count);
        for idx in 0..count {
            let rx_clone = Arc::clone(&shared_rx);
            let svc_clone = Arc::clone(&service);
            let origin_clone = Arc::clone(&origin);
            let handle = thread::Builder::new()
                .name(format!("billing-http-worker-{idx}"))
                .spawn(move || loop {
                    let next = {
                        let guard = rx_clone.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.recv()
                    };
                    match next {
                        Ok(mut stream) => {
                            let _ = handle_connection(&mut stream, &svc_clone, &origin_clone);
                        }
                        Err(_) => break,
                    }
                })
                .map_err(|err| format!("spawn billing worker thread {idx}: {err}"))?;
            workers.push(handle);
        }
        Ok(Self {
            sender: Some(tx),
            workers,
        })
    }

    fn dispatch(&self, stream: TcpStream) {
        if let Some(tx) = &self.sender {
            let _ = tx.send(stream);
        }
    }

    fn shutdown(mut self) {
        drop(self.sender.take());
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

fn default_worker_count() -> usize {
    thread::available_parallelism()
        .map(|n| n.get().clamp(MIN_HTTP_WORKERS, MAX_HTTP_WORKERS))
        .unwrap_or(8)
}

fn wake_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    }
}

fn handle_connection<S: StripeClient>(
    stream: &mut TcpStream,
    service: &BillingService<S>,
    allowed_origin: &str,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    while buf.len() < MAX_BILLING_REQUEST_BYTES {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = find_header_end(&buf)
        {
            header_end = Some(pos);
            content_length = parse_content_length(&buf[..pos]);
        }
        if let Some(end) = header_end
            && buf.len() >= end + 4 + content_length
        {
            break;
        }
    }

    let Some(end) = header_end else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
            allowed_origin,
        );
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let body = &buf[end + 4..buf.len().min(end + 4 + content_length)];
    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut auth_header: Option<String> = None;
    let mut stripe_sig_header: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("stripe-signature") {
                stripe_sig_header = Some(v.trim().to_owned());
            }
        }
    }

    if method == "OPTIONS" {
        let resp = format!(
            "HTTP/1.1 204 No Content\r\n\
             Access-Control-Allow-Origin: {allowed_origin}\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization, Stripe-Signature\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        return stream.write_all(resp.as_bytes());
    }

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    match (method, path) {
        ("GET", "/healthz") => {
            write_json(stream, 200, "OK", &json!({"status": "ok"}), allowed_origin)
        }
        ("POST", "/v1/billing/checkout") => {
            match parse_checkout_req(body).and_then(|req| service.create_team_checkout(req)) {
                Ok(res) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "session_id": res.session_id,
                        "checkout_url": res.checkout_url,
                        "annual_total_usd": res.annual_total_usd,
                    }),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/pilot") => {
            match parse_pilot_req(body).and_then(|req| service.issue_pilot_license(req, now_ms)) {
                Ok(rec) => write_json(
                    stream,
                    200,
                    "OK",
                    &license_record_json(&rec, true),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/webhook/stripe") => {
            let sig = stripe_sig_header.as_deref().unwrap_or("");
            match service.handle_stripe_webhook(sig, body, now_ms) {
                Ok(WebhookOutcome::Issued(rec)) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "status": "issued",
                        "license_id": rec.license_id,
                        "tenant_id_hex": rec.tenant_id_hex,
                        "max_seats": rec.max_seats,
                    }),
                    allowed_origin,
                ),
                Ok(WebhookOutcome::Duplicate {
                    event_id,
                    license_id,
                }) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "status": "duplicate",
                        "event_id": event_id,
                        "license_id": license_id,
                    }),
                    allowed_origin,
                ),
                Ok(WebhookOutcome::Ignored { event_type }) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "ignored", "event_type": event_type}),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/portal/auth") => {
            match parse_portal_auth_req(body)
                .and_then(|req| service.authenticate_portal_owner(req, now_secs))
            {
                Ok(res) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "access_token": res.access_token,
                        "expires_at_secs": res.expires_at_secs,
                        "tenant_id_hex": res.tenant_id_hex,
                        "email": res.email,
                    }),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/portal/session") => {
            let tok = auth_header.as_deref().unwrap_or("");
            let return_url = serde_json::from_slice::<Value>(body).ok().and_then(|v| {
                v.get("return_url")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });
            match service.create_portal_session(tok, return_url.as_deref(), now_secs) {
                Ok(res) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"portal_url": res.portal_url}),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("GET", "/v1/billing/portal/licenses") => {
            let tok = auth_header.as_deref().unwrap_or("");
            match service.list_portal_licenses(tok, now_secs) {
                Ok(items) => {
                    let list: Vec<Value> = items
                        .iter()
                        .map(|r| license_record_json(r, false))
                        .collect();
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({"licenses": list}),
                        allowed_origin,
                    )
                }
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("GET", p) if p.starts_with("/v1/billing/portal/licenses/") && p.ends_with("/download") => {
            let tok = auth_header.as_deref().unwrap_or("");
            let id = p
                .trim_start_matches("/v1/billing/portal/licenses/")
                .trim_end_matches("/download");
            match service.download_portal_license(tok, id, now_secs) {
                Ok(rec) => write_text(
                    stream,
                    200,
                    "OK",
                    &rec.license_text,
                    allowed_origin,
                    &format!(
                        "attachment; filename=\"ordinality-{}-{}.license.txt\"",
                        rec.tenant_id_hex, rec.license_id
                    ),
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        _ => write_json(
            stream,
            404,
            "Not Found",
            &json!({"error": "route not found"}),
            allowed_origin,
        ),
    }
}

fn license_record_json(rec: &IssuedLicenseRecord, include_text: bool) -> Value {
    let mut obj = json!({
        "license_id": rec.license_id,
        "tenant_id_hex": rec.tenant_id_hex,
        "billing_email": rec.billing_email,
        "tier": rec.tier,
        "max_seats": rec.max_seats,
        "max_repos": rec.max_repos,
        "issued_at_ms": rec.issued_at_ms,
        "expires_at_ms": rec.expires_at_ms,
        "source_event": rec.source_event,
    });
    if include_text && let Some(map) = obj.as_object_mut() {
        map.insert(
            "license_text".to_owned(),
            Value::String(rec.license_text.clone()),
        );
    }
    obj
}

fn parse_checkout_req(body: &[u8]) -> Result<CheckoutRequest, BillingError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::InvalidRequest(format!("invalid JSON: {err}")))?;
    Ok(CheckoutRequest {
        email: val
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        tenant_id_hex: val
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        max_seats: val.get("max_seats").and_then(Value::as_u64).unwrap_or(0),
        max_repos: val.get("max_repos").and_then(Value::as_u64).unwrap_or(50),
        success_url: val
            .get("success_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        cancel_url: val
            .get("cancel_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    })
}

fn parse_pilot_req(body: &[u8]) -> Result<PilotTrialRequest, BillingError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::InvalidRequest(format!("invalid JSON: {err}")))?;
    Ok(PilotTrialRequest {
        work_email: val
            .get("work_email")
            .or_else(|| val.get("email"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        tenant_id_hex: val
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        max_seats: val.get("max_seats").and_then(Value::as_u64).unwrap_or(25),
        max_repos: val.get("max_repos").and_then(Value::as_u64).unwrap_or(25),
        organization: val
            .get("organization")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

fn parse_portal_auth_req(body: &[u8]) -> Result<PortalAuthRequest, BillingError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::InvalidRequest(format!("invalid JSON: {err}")))?;
    Ok(PortalAuthRequest {
        email: val
            .get("email")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        tenant_id_hex: val
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

fn write_billing_error(
    stream: &mut TcpStream,
    err: &BillingError,
    allowed_origin: &str,
) -> std::io::Result<()> {
    let (status, reason) = err.http_status();
    write_json(
        stream,
        status,
        reason,
        &json!({"error": err.to_string(), "code": err.code()}),
        allowed_origin,
    )
}

fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
    allowed_origin: &str,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Access-Control-Allow-Origin: {allowed_origin}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&bytes)
}

fn write_text(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    allowed_origin: &str,
    content_disposition: &str,
) -> std::io::Result<()> {
    let bytes = body.as_bytes();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Disposition: {content_disposition}\r\n\
         Access-Control-Allow-Origin: {allowed_origin}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(bytes)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_content_length(header_bytes: &[u8]) -> usize {
    let text = String::from_utf8_lossy(header_bytes);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            return n.min(MAX_BILLING_REQUEST_BYTES);
        }
    }
    0
}
