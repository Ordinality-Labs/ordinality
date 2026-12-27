//! TLS 1.3 HTTPS token-exchange server for `ord hosted login`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::iam::exchange_oidc_token;

const MAX_HTTP_REQUEST_BYTES: usize = 65_536;

/// TLS 1.3 HTTPS server exposing `/v1/oidc/exchange`, `/healthz`, and `/readyz`
/// for `ord hosted login`.
pub struct OidcExchangeServer {
    appliance_dir: PathBuf,
    listener: TcpListener,
    tls_config: Arc<ServerConfig>,
}

/// Handle to a running background [`OidcExchangeServer`].
pub struct OidcExchangeServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl OidcExchangeServerHandle {
    /// Bound socket address of the OIDC HTTPS server.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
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
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| format!("configure TLS 1.3 for OIDC server: {err}"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
            )
            .map_err(|err| format!("load OIDC server certificate: {err}"))?;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("bind OIDC server on {bind_addr}: {err}"))?;
        Ok(Self {
            appliance_dir,
            listener,
            tls_config: Arc::new(tls_config),
        })
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.listener
            .local_addr()
            .map_err(|err| format!("local_addr: {err}"))
    }

    /// Spawns the server loop in a background thread.
    pub fn spawn(self) -> Result<OidcExchangeServerHandle, String> {
        let addr = self.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            self.serve_loop(&stop_flag);
        });
        Ok(OidcExchangeServerHandle {
            addr,
            stop,
            join: Some(join),
        })
    }

    /// Runs the blocking accept loop until `stop` becomes `true`.
    pub fn serve_loop(self, stop: &AtomicBool) {
        let _ = self.listener.set_nonblocking(false);
        for incoming in self.listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            let Ok(conn) = ServerConnection::new(Arc::clone(&self.tls_config)) else {
                continue;
            };
            let mut tls = StreamOwned::new(conn, stream);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = handle_http_connection(&mut tls, &self.appliance_dir);
            }));
        }
    }
}

enum ContentLengthError {
    Invalid,
    TooLarge,
}

fn parse_content_length(head: &str) -> Result<usize, ContentLengthError> {
    let mut parsed: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let val = v.trim();
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ContentLengthError::Invalid);
            }
            let len = match val.parse::<usize>() {
                Ok(len) => len,
                Err(_) if parsed.is_some() => return Err(ContentLengthError::Invalid),
                Err(_) => return Err(ContentLengthError::TooLarge),
            };
            if parsed.is_some_and(|prev| prev != len) {
                return Err(ContentLengthError::Invalid);
            }
            parsed = Some(len);
        }
    }
    Ok(parsed.unwrap_or(0))
}

fn handle_http_connection<S: Read + Write>(
    stream: &mut S,
    appliance_dir: &std::path::Path,
) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut framing: Option<(usize, usize, usize)> = None;

    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|err| format!("read OIDC request: {err}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HTTP_REQUEST_BYTES {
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
            let content_length = match parse_content_length(head_str) {
                Ok(len) => len,
                Err(ContentLengthError::Invalid) => {
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": "invalid Content-Length header"}),
                    );
                }
                Err(ContentLengthError::TooLarge) => {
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
            if expected_len > MAX_HTTP_REQUEST_BYTES {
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
    let path = parts.next().unwrap_or("");
    let body_end = buf.len().min(expected_len);
    let Some(body) = buf.get(body_start..body_end) else {
        return write_http_json(
            stream,
            400,
            "Bad Request",
            &json!({"error": "malformed HTTP request"}),
        );
    };

    match (method, path) {
        ("GET", "/healthz") => write_http_json(stream, 200, "OK", &json!({"status": "ok"})),
        ("GET", "/readyz") => write_http_json(stream, 200, "OK", &json!({"status": "ready"})),
        ("POST", "/v1/oidc/exchange") => {
            let parsed: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(err) => {
                    return write_http_json(
                        stream,
                        400,
                        "Bad Request",
                        &json!({"error": format!("invalid JSON body: {err}")}),
                    );
                }
            };
            let Some(id_token) = parsed.get("id_token").and_then(Value::as_str) else {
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
                Ok(result) => write_http_json(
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
                ),
                Err(err) => {
                    let (code, reason) =
                        if err.contains("host-deny-scope") || err.contains("ERR_LICENSE_") {
                            (403, "Forbidden")
                        } else {
                            (401, "Unauthorized")
                        };
                    write_http_json(stream, code, reason, &json!({"error": err}))
                }
            }
        }
        _ => write_http_json(stream, 404, "Not Found", &json!({"error": "not found"})),
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_json<S: Write>(
    stream: &mut S,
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
        .map_err(|err| format!("write OIDC response: {err}"))
}
