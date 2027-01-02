//! Standalone HTTP/1.1 server for the isolated billing and ML-DSA-87
//! license-signing service.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pqvcs_hosted_net::{
    serve_accept_loop_with_reactor, CancellationToken, ParkedSession, WorkItem, WorkerOutcome,
};
use serde_json::{json, Value};

use crate::license::current_time_ms;

use super::{
    BillingError, BillingService, CheckoutRequest, IssuedLicenseRecord, PilotTrialRequest,
    PortalAuthRequest, StripeClient, WebhookOutcome,
};

const MAX_BILLING_REQUEST_BYTES: usize = 256 * 1024;
const TOTAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const READ_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MIN_BILLING_WORKERS: usize = 4;
const MAX_BILLING_WORKERS: usize = 8;
const MIN_BILLING_QUEUE_CAPACITY: usize = 16;
const MAX_BILLING_QUEUE_CAPACITY: usize = 32;

fn default_billing_worker_count() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(MIN_BILLING_WORKERS)
        .clamp(MIN_BILLING_WORKERS, MAX_BILLING_WORKERS)
}

fn default_billing_queue_capacity(worker_count: usize) -> usize {
    worker_count
        .saturating_mul(4)
        .clamp(MIN_BILLING_QUEUE_CAPACITY, MAX_BILLING_QUEUE_CAPACITY)
}

/// Billing HTTP uses `Connection: close` and never parks idle connections.
enum NoParkedSession {}

impl ParkedSession for NoParkedSession {
    fn tcp_stream(&self) -> &TcpStream {
        match *self {}
    }

    fn close_clean(self) {
        match self {}
    }
}

/// Isolated HTTP server exposing `/v1/billing/*` endpoints.
pub struct BillingHttpServer<S: StripeClient + 'static> {
    listener: TcpListener,
    service: Arc<BillingService<S>>,
    allowed_origin: Arc<str>,
    worker_count: usize,
    queue_capacity: usize,
    request_timeout: Duration,
}

/// Handle to a running background [`BillingHttpServer`].
pub struct BillingHttpServerHandle {
    addr: SocketAddr,
    cancel: CancellationToken,
    join: Option<JoinHandle<()>>,
}

impl BillingHttpServerHandle {
    /// Bound socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops the server and joins its listener and worker threads.
    pub fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BillingHttpServerHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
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
        let worker_count = default_billing_worker_count();
        let queue_capacity = default_billing_queue_capacity(worker_count);
        Ok(Self {
            listener,
            service: Arc::new(service),
            allowed_origin: Arc::from(allowed_origin.into()),
            worker_count,
            queue_capacity,
            request_timeout: TOTAL_REQUEST_TIMEOUT,
        })
    }

    /// Configures a custom worker thread count and bounded pending-connection
    /// queue capacity.
    #[must_use]
    pub fn with_worker_pool(mut self, worker_count: usize, queue_capacity: usize) -> Self {
        self.worker_count = worker_count.max(1);
        self.queue_capacity = queue_capacity.max(1);
        self
    }

    /// Configures the wall-clock deadline enforced while reading a single HTTP
    /// request.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Spawns the server on a background thread and returns its handle.
    pub fn spawn(self) -> Result<BillingHttpServerHandle, String> {
        let addr = self
            .listener
            .local_addr()
            .map_err(|err| format!("billing local_addr: {err}"))?;
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let join = thread::spawn(move || {
            let _ = self.serve_loop(&worker_cancel);
        });
        Ok(BillingHttpServerHandle {
            addr,
            cancel,
            join: Some(join),
        })
    }

    /// Runs the server in the foreground until process termination.
    pub fn serve_forever(self) -> Result<(), String> {
        let cancel = CancellationToken::new();
        self.serve_loop(&cancel)
    }

    fn serve_loop(self, cancel: &CancellationToken) -> Result<(), String> {
        let service = self.service;
        let allowed_origin = self.allowed_origin;
        let request_timeout = self.request_timeout;
        serve_accept_loop_with_reactor::<NoParkedSession, _>(
            &self.listener,
            cancel,
            self.worker_count.max(1),
            self.queue_capacity.max(1),
            0,
            move |work: WorkItem<NoParkedSession>, worker_cancel: &CancellationToken| match work {
                WorkItem::New(mut stream) => {
                    let _ = handle_connection(
                        &mut stream,
                        &service,
                        &allowed_origin,
                        request_timeout,
                        worker_cancel,
                    );
                    WorkerOutcome::Done
                }
                WorkItem::Parked { session, .. } => match session {},
            },
        )
        .map_err(|err| format!("billing accept loop: {err}"))
    }
}

fn handle_connection<S: StripeClient>(
    stream: &mut TcpStream,
    service: &BillingService<S>,
    allowed_origin: &str,
    request_timeout: Duration,
    cancel: &CancellationToken,
) -> std::io::Result<()> {
    if stream.set_nonblocking(false).is_err() {
        return Ok(());
    }
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(request_timeout.max(Duration::from_millis(100))));

    let deadline = Instant::now() + request_timeout;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;
    let mut timed_out = false;

    while buf.len() < MAX_BILLING_REQUEST_BYTES {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            timed_out = true;
            break;
        };
        if remaining.is_zero() {
            timed_out = true;
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining.min(READ_POLL_INTERVAL)));
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    break;
                }
                continue;
            }
            Err(_) => return Ok(()),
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

    if cancel.is_cancelled() {
        return Ok(());
    }
    if timed_out {
        return write_json(
            stream,
            408,
            "Request Timeout",
            &json!({"error": "request timeout"}),
            allowed_origin,
        );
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
    let client_ip = stream.peer_addr().ok().map(|addr| addr.ip().to_string());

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
        ("POST", "/v1/billing/pilot/challenge") => {
            match parse_pilot_challenge_req(body).and_then(|(email, tenant, org)| {
                service.request_pilot_challenge_from_ip(
                    &email,
                    &tenant,
                    &org,
                    client_ip.as_deref(),
                    now_secs,
                )
            }) {
                Ok((message, expires_in_secs)) => write_json(
                    stream,
                    202,
                    "Accepted",
                    &json!({
                        "status": "accepted",
                        "message": message,
                        "expires_in_secs": expires_in_secs,
                    }),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/pilot") => {
            match parse_pilot_req(body).and_then(|req| {
                service.issue_pilot_license_from_ip(req, client_ip.as_deref(), now_ms)
            }) {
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
                Ok(WebhookOutcome::StatusUpdated {
                    event_type,
                    tenant_id_hex,
                    subscription_status,
                }) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "status": "status_updated",
                        "event_type": event_type,
                        "tenant_id_hex": tenant_id_hex,
                        "subscription_status": subscription_status,
                    }),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/portal/auth/challenge" | "/v1/portal/auth/challenge") => {
            match parse_portal_challenge_req(body).and_then(|(email, tenant)| {
                service.request_portal_challenge_from_ip(
                    &email,
                    &tenant,
                    client_ip.as_deref(),
                    now_secs,
                )
            }) {
                Ok((message, expires_in_secs)) => write_json(
                    stream,
                    202,
                    "Accepted",
                    &json!({
                        "status": "accepted",
                        "message": message,
                        "expires_in_secs": expires_in_secs,
                    }),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/portal/auth" | "/v1/portal/auth") => {
            match parse_portal_auth_req(body).and_then(|req| {
                service.authenticate_portal_owner_from_ip(req, client_ip.as_deref(), now_secs)
            }) {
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
        ("POST", "/v1/billing/portal/logout" | "/v1/portal/logout") => {
            let tok = auth_header.as_deref().unwrap_or("");
            match service.revoke_portal_session(tok, now_secs) {
                Ok(()) => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "signed_out"}),
                    allowed_origin,
                ),
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("POST", "/v1/billing/portal/session" | "/v1/portal/session") => {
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
        ("GET", "/v1/billing/portal/licenses" | "/v1/portal/licenses") => {
            let tok = auth_header.as_deref().unwrap_or("");
            match service.list_portal_licenses(tok, now_secs) {
                Ok(items) => {
                    let subscription_status = service
                        .portal_subscription_status(tok, now_secs)
                        .ok()
                        .flatten();
                    let list: Vec<Value> = items
                        .iter()
                        .map(|r| license_record_json(r, false))
                        .collect();
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({
                            "licenses": list,
                            "subscription_status": subscription_status,
                        }),
                        allowed_origin,
                    )
                }
                Err(err) => write_billing_error(stream, &err, allowed_origin),
            }
        }
        ("GET", p)
            if (p.starts_with("/v1/billing/portal/licenses/")
                || p.starts_with("/v1/portal/licenses/"))
                && p.ends_with("/download") =>
        {
            let tok = auth_header.as_deref().unwrap_or("");
            let id = p
                .strip_prefix("/v1/billing/portal/licenses/")
                .or_else(|| p.strip_prefix("/v1/portal/licenses/"))
                .unwrap_or("")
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

fn parse_pilot_challenge_req(body: &[u8]) -> Result<(String, String, String), BillingError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::InvalidRequest(format!("invalid JSON: {err}")))?;
    Ok((
        val.get("work_email")
            .or_else(|| val.get("email"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        val.get("tenant_id_hex")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        val.get("organization")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    ))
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
        challenge_code: val
            .get("challenge_code")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

fn parse_portal_challenge_req(body: &[u8]) -> Result<(String, String), BillingError> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|err| BillingError::InvalidRequest(format!("invalid JSON: {err}")))?;
    Ok((
        val.get("email")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        val.get("tenant_id_hex")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    ))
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
        challenge_code: val
            .get("challenge_code")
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
