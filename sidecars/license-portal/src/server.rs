//! HTTP server for the external Ordinality self-serve licensing web portal.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::billing::PaymentProcessor;
use crate::signing_enclave::{
    EnclaveError, IsolatedSigningService, PilotIssueRequest, SigningEnclave, TeamIssueRequest,
    TEAM_ANNUAL_DURATION_MS,
};
use crate::ui::PORTAL_HTML;

const MAX_REQUEST_BYTES: usize = 65_536;

/// External self-serve licensing portal HTTP server.
pub struct LicensePortalServer<E: SigningEnclave + 'static, P: PaymentProcessor + 'static> {
    listener: TcpListener,
    signer: Arc<IsolatedSigningService<E>>,
    payments: Arc<P>,
}

/// Handle to a background [`LicensePortalServer`]. Shuts down on drop.
pub struct LicensePortalHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl LicensePortalHandle {
    /// Bound socket address of the portal server.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Gracefully stops the background portal server.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for LicensePortalHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl<E: SigningEnclave + 'static, P: PaymentProcessor + 'static> LicensePortalServer<E, P> {
    /// Binds the portal HTTP server to `bind_addr`.
    pub fn bind(
        bind_addr: SocketAddr,
        signer: Arc<IsolatedSigningService<E>>,
        payments: Arc<P>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("bind license portal on {bind_addr}: {err}"))?;
        Ok(Self {
            listener,
            signer,
            payments,
        })
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.listener
            .local_addr()
            .map_err(|err| format!("local_addr: {err}"))
    }

    /// Spawns the portal accept loop in a background thread.
    pub fn spawn(self) -> Result<LicensePortalHandle, String> {
        let addr = self.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || self.serve_loop(&stop_flag));
        Ok(LicensePortalHandle {
            addr,
            stop,
            join: Some(join),
        })
    }

    /// Runs the HTTP accept loop until `stop` becomes `true`.
    pub fn serve_loop(self, stop: &AtomicBool) {
        let _ = self.listener.set_nonblocking(true);
        while !stop.load(Ordering::SeqCst) {
            match self.listener.accept() {
                Ok((mut stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = handle_connection(
                        &mut stream,
                        &peer.ip().to_string(),
                        &self.signer,
                        self.payments.as_ref(),
                    );
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn handle_connection<E: SigningEnclave, P: PaymentProcessor>(
    stream: &mut TcpStream,
    peer_ip: &str,
    signer: &IsolatedSigningService<E>,
    payments: &P,
) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut framing: Option<(usize, usize, usize)> = None;
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("read request: {err}")),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return write_json(
                stream,
                413,
                "Payload Too Large",
                &json!({"error": "request too large"}),
            );
        }
        if framing.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
            let content_len = parse_header(head, "content-length")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let body_start = pos + 4;
            framing = Some((pos, body_start, body_start.saturating_add(content_len)));
        }
        if let Some((_, _, expected)) = framing
            && buf.len() >= expected
        {
            break;
        }
    }
    let Some((pos, body_start, expected)) = framing else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
        );
    };
    let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let body = &buf[body_start..buf.len().min(expected)];

    match (method, path) {
        ("GET", "/") => write_html(stream, 200, "OK", PORTAL_HTML),
        ("GET", "/healthz") => write_json(
            stream,
            200,
            "OK",
            &json!({
                "status": "ok",
                "issuer_key_id_hex": hex::encode(signer.issuer_public_key().key_id().as_bytes()),
            }),
        ),
        ("POST", "/api/v1/pilot/issue") => handle_pilot_issue(stream, peer_ip, body, signer),
        ("POST", "/api/v1/checkout/team") => handle_team_checkout(stream, body, payments),
        ("POST", "/api/v1/webhooks/payment") => {
            handle_payment_webhook(stream, head, body, payments)
        }
        ("POST", "/api/v1/licenses/issue") => handle_license_issue(stream, body, signer, payments),
        _ => write_json(stream, 404, "Not Found", &json!({"error": "not found"})),
    }
}

fn handle_pilot_issue<E: SigningEnclave>(
    stream: &mut TcpStream,
    peer_ip: &str,
    body: &[u8],
    signer: &IsolatedSigningService<E>,
) -> Result<(), String> {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "invalid JSON"}),
        );
    };
    let Some(tenant_id_hex) = val.get("tenant_id_hex").and_then(Value::as_str) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "missing tenant_id_hex"}),
        );
    };
    let client_key = val
        .get("client_key")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(peer_ip);
    let max_seats = val.get("max_seats").and_then(Value::as_u64).unwrap_or(25);
    let max_repos = val.get("max_repos").and_then(Value::as_u64).unwrap_or(25);
    let req = PilotIssueRequest {
        tenant_id_hex: tenant_id_hex.to_owned(),
        client_key: client_key.to_owned(),
        max_seats,
        max_repos,
    };
    match signer.issue_pilot(&req, now_ms()) {
        Ok(signed) => {
            let text = signed
                .encode_text()
                .map_err(|err| format!("encode license: {err}"))?;
            write_json(
                stream,
                200,
                "OK",
                &json!({
                    "tier": signed.payload.tier.as_str(),
                    "tenant_id_hex": hex::encode(signed.payload.tenant_id),
                    "max_seats": signed.payload.max_seats,
                    "max_repos": signed.payload.max_repos,
                    "expires_at_ms": signed.payload.expires_at_ms,
                    "license_text": text,
                }),
            )
        }
        Err(EnclaveError::RateLimited(msg)) => write_json(
            stream,
            429,
            "Too Many Requests",
            &json!({"code": "ERR_PORTAL_RATE_LIMITED", "error": msg}),
        ),
        Err(err) => write_json(
            stream,
            400,
            "Bad Request",
            &json!({"code": err.code(), "error": err.to_string()}),
        ),
    }
}

fn handle_team_checkout<P: PaymentProcessor>(
    stream: &mut TcpStream,
    body: &[u8],
    payments: &P,
) -> Result<(), String> {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "invalid JSON"}),
        );
    };
    let Some(tenant_id_hex) = val.get("tenant_id_hex").and_then(Value::as_str) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "missing tenant_id_hex"}),
        );
    };
    let Some(customer_email) = val.get("customer_email").and_then(Value::as_str) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "missing customer_email"}),
        );
    };
    let max_seats = val.get("max_seats").and_then(Value::as_u64).unwrap_or(10);
    let max_repos = val.get("max_repos").and_then(Value::as_u64).unwrap_or(25);
    let is_renewal = val
        .get("is_renewal")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut extra_quotas = BTreeMap::new();
    if let Some(obj) = val.get("extra_quotas").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(num) = v.as_u64() {
                extra_quotas.insert(k.clone(), num);
            }
        }
    }
    match payments.create_team_checkout(
        tenant_id_hex,
        customer_email,
        max_seats,
        max_repos,
        is_renewal,
        extra_quotas,
    ) {
        Ok(session) => write_json(
            stream,
            200,
            "OK",
            &json!({
                "session_id": session.session_id,
                "status": session.status.as_str(),
                "tenant_id_hex": session.tenant_id_hex,
                "max_seats": session.max_seats,
                "max_repos": session.max_repos,
                "is_renewal": session.is_renewal,
                "amount_cents_usd": session.amount_cents_usd,
                "checkout_url": session.checkout_url,
            }),
        ),
        Err(err) => write_json(stream, 400, "Bad Request", &json!({"error": err})),
    }
}

fn handle_payment_webhook<P: PaymentProcessor>(
    stream: &mut TcpStream,
    head: &str,
    body: &[u8],
    payments: &P,
) -> Result<(), String> {
    let Some(sig) = parse_header(head, "stripe-signature") else {
        return write_json(
            stream,
            401,
            "Unauthorized",
            &json!({"error": "missing Stripe-Signature header"}),
        );
    };
    if !payments.verify_webhook_signature(sig, body) {
        return write_json(
            stream,
            401,
            "Unauthorized",
            &json!({"error": "invalid webhook signature"}),
        );
    }
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "invalid JSON"}),
        );
    };
    let Some(session_id) = val.get("session_id").and_then(Value::as_str) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "missing session_id"}),
        );
    };
    match payments.mark_paid(session_id) {
        Ok(session) => write_json(
            stream,
            200,
            "OK",
            &json!({
                "session_id": session.session_id,
                "status": session.status.as_str(),
            }),
        ),
        Err(err) => write_json(stream, 404, "Not Found", &json!({"error": err})),
    }
}

fn handle_license_issue<E: SigningEnclave, P: PaymentProcessor>(
    stream: &mut TcpStream,
    body: &[u8],
    signer: &IsolatedSigningService<E>,
    payments: &P,
) -> Result<(), String> {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "invalid JSON"}),
        );
    };
    let Some(session_id) = val.get("session_id").and_then(Value::as_str) else {
        return write_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "missing session_id"}),
        );
    };
    let session = match payments.mark_issued(session_id) {
        Ok(s) => s,
        Err(err) if err.contains("PAYMENT_REQUIRED") => {
            return write_json(stream, 402, "Payment Required", &json!({"error": err}));
        }
        Err(err) => return write_json(stream, 404, "Not Found", &json!({"error": err})),
    };
    let req = TeamIssueRequest {
        tenant_id_hex: session.tenant_id_hex,
        max_seats: session.max_seats,
        max_repos: session.max_repos,
        duration_ms: TEAM_ANNUAL_DURATION_MS,
        extra_quotas: session.extra_quotas,
    };
    match signer.issue_team(&req, now_ms()) {
        Ok(signed) => {
            let text = signed
                .encode_text()
                .map_err(|err| format!("encode license: {err}"))?;
            write_json(
                stream,
                200,
                "OK",
                &json!({
                    "session_id": session.session_id,
                    "tier": signed.payload.tier.as_str(),
                    "tenant_id_hex": hex::encode(signed.payload.tenant_id),
                    "max_seats": signed.payload.max_seats,
                    "max_repos": signed.payload.max_repos,
                    "expires_at_ms": signed.payload.expires_at_ms,
                    "license_text": text,
                }),
            )
        }
        Err(err) => write_json(
            stream,
            400,
            "Bad Request",
            &json!({"code": err.code(), "error": err.to_string()}),
        ),
    }
}

fn parse_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}

fn write_html(stream: &mut TcpStream, status: u16, reason: &str, html: &str) -> Result<(), String> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        html.len()
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.write_all(html.as_bytes()))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write html response: {err}"))
}

fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<(), String> {
    let payload = serde_json::to_vec(body).map_err(|err| format!("encode JSON: {err}"))?;
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(resp.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write json response: {err}"))
}
