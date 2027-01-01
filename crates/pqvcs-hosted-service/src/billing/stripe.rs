//! Stripe webhook HMAC-SHA256 signature verification and TLS 1.3 Stripe API client.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{constant_time, hmac};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;

use super::BillingError;

const MAX_STRIPE_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_STRIPE_HEADER_BYTES: usize = 16 * 1024;
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Parameters for creating a Stripe Checkout Session.
#[derive(Debug, Clone)]
pub struct StripeCheckoutParams {
    /// Customer email pre-populated in Stripe Checkout.
    pub customer_email: String,
    /// Stripe Price ID for the Team annual seat plan.
    pub price_id: String,
    /// Seat quantity (`1..=50`).
    pub quantity: u64,
    /// 32-char lowercase hex tenant ID embedded in session & subscription metadata.
    pub tenant_id_hex: String,
    /// Licensed repository count (`1..=50`) embedded in metadata.
    pub max_repos: u64,
    /// Redirect URL after successful payment.
    pub success_url: String,
    /// Redirect URL if checkout is cancelled.
    pub cancel_url: String,
}

/// Abstract Stripe API client enabling deterministic offline tests and real
/// TLS 1.3 Stripe API integration.
pub trait StripeClient: Send + Sync {
    /// Creates a Stripe Checkout Session and returns `(session_id, checkout_url)`.
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError>;

    /// Creates a Stripe Customer Portal Session and returns the hosted portal URL.
    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        return_url: &str,
    ) -> Result<String, BillingError>;
}

/// Computes a Stripe `v1` HMAC-SHA256 webhook signature (`t=<ts>,v1=<hex>`).
pub fn compute_stripe_signature(secret: &str, timestamp_secs: u64, raw_body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(timestamp_secs.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(raw_body);
    let tag = ctx.sign();
    format!("t={timestamp_secs},v1={}", hex::encode(tag.as_ref()))
}

/// Verifies a `Stripe-Signature` header (`t=<ts>,v1=<hex>`) against `raw_body`
/// using constant-time HMAC-SHA256 verification and replay-window enforcement.
pub fn verify_stripe_webhook_signature(
    secret: &str,
    signature_header: &str,
    raw_body: &[u8],
    now_secs: u64,
    tolerance_secs: u64,
) -> Result<u64, BillingError> {
    if secret.trim().is_empty() {
        return Err(BillingError::Unauthorized(
            "Stripe webhook secret is not configured".to_owned(),
        ));
    }
    let mut timestamp: Option<u64> = None;
    let mut v1_sigs: Vec<Vec<u8>> = Vec::new();
    for part in signature_header.split(',') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim() {
            "t" => {
                let parsed = v.trim().parse::<u64>().map_err(|_| {
                    BillingError::Unauthorized("malformed Stripe-Signature timestamp".to_owned())
                })?;
                timestamp = Some(parsed);
            }
            "v1" => {
                let decoded = hex::decode(v.trim()).map_err(|_| {
                    BillingError::Unauthorized("malformed Stripe-Signature v1 hex".to_owned())
                })?;
                v1_sigs.push(decoded);
            }
            _ => {}
        }
    }
    let ts = timestamp.ok_or_else(|| {
        BillingError::Unauthorized("Stripe-Signature header missing `t` timestamp".to_owned())
    })?;
    if v1_sigs.is_empty() {
        return Err(BillingError::Unauthorized(
            "Stripe-Signature header missing `v1` signature".to_owned(),
        ));
    }
    let skew = now_secs.abs_diff(ts);
    if skew > tolerance_secs {
        return Err(BillingError::Unauthorized(format!(
            "Stripe webhook timestamp outside replay tolerance ({skew}s > {tolerance_secs}s)"
        )));
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(ts.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(raw_body);
    let expected = ctx.sign();

    let matched = v1_sigs
        .iter()
        .any(|cand| constant_time::verify_slices_are_equal(cand, expected.as_ref()).is_ok());
    if !matched {
        return Err(BillingError::Unauthorized(
            "Stripe webhook HMAC-SHA256 signature verification failed".to_owned(),
        ));
    }
    Ok(ts)
}

/// Production TLS 1.3 HTTP client for the Stripe REST API (`api.stripe.com`).
#[derive(Debug, Clone)]
pub struct HttpStripeClient {
    api_key: String,
    api_host: String,
    api_port: u16,
    ca_cert_pem: Option<Vec<u8>>,
}

impl HttpStripeClient {
    /// Creates a new TLS 1.3 Stripe API client using `STRIPE_SECRET_KEY`.
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            api_host: "api.stripe.com".to_owned(),
            api_port: 443,
            ca_cert_pem: None,
        }
    }

    /// Overrides the target Stripe API host and port (used by local TLS 1.3 tests).
    pub fn with_endpoint(mut self, host: impl Into<String>, port: u16) -> Self {
        self.api_host = host.into();
        self.api_port = port;
        self
    }

    /// Configures an explicit PEM CA certificate bundle override (used by local
    /// TLS 1.3 tests or private CA environments).
    pub fn with_ca_cert_pem(mut self, ca_cert_pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(ca_cert_pem);
        self
    }

    fn post_form(&self, path: &str, pairs: &[(&str, String)]) -> Result<Value, BillingError> {
        let body: String = pairs
            .iter()
            .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let roots = build_tls13_root_store(self.ca_cert_pem.as_deref())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BillingError::Upstream(format!("TLS 1.3 config failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(self.api_host.clone())
            .map_err(|_| BillingError::Upstream("invalid Stripe API host".to_owned()))?;
        let tcp = TcpStream::connect((self.api_host.as_str(), self.api_port))
            .map_err(|err| BillingError::Upstream(format!("connect Stripe API: {err}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|err| BillingError::Upstream(format!("init Stripe TLS: {err}")))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let host_header = if self.api_port == 443 {
            self.api_host.clone()
        } else {
            format!("{}:{}", self.api_host, self.api_port)
        };
        let request = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Authorization: Bearer {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            self.api_key,
            body.len()
        );
        tls.write_all(request.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|err| BillingError::Upstream(format!("write Stripe request: {err}")))?;
        let raw = read_bounded_tls_response(
            &mut tls,
            MAX_STRIPE_RESPONSE_BYTES + MAX_STRIPE_HEADER_BYTES,
        )?;
        let (head, raw_body) = split_http_response(&raw)?;
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                BillingError::Upstream("malformed Stripe HTTP status line".to_owned())
            })?;
        let is_chunked = head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let decoded_body = if is_chunked {
            decode_chunked_body(raw_body, MAX_STRIPE_RESPONSE_BYTES)?
        } else {
            if raw_body.len() > MAX_STRIPE_RESPONSE_BYTES {
                return Err(BillingError::Upstream(
                    "Stripe HTTP response body exceeds maximum allowed size".to_owned(),
                ));
            }
            raw_body.to_vec()
        };
        if !(200..300).contains(&status) {
            let msg = serde_json::from_slice::<Value>(&decoded_body)
                .ok()
                .and_then(|json| {
                    json.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| {
                    let snippet = String::from_utf8_lossy(&decoded_body);
                    let trimmed = snippet.trim();
                    if trimmed.is_empty() {
                        "Stripe API error".to_owned()
                    } else {
                        trimmed.chars().take(200).collect()
                    }
                });
            return Err(BillingError::Upstream(format!(
                "Stripe returned HTTP {status}: {msg}"
            )));
        }
        serde_json::from_slice(&decoded_body)
            .map_err(|err| BillingError::Upstream(format!("parse Stripe JSON: {err}")))
    }
}

impl StripeClient for HttpStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        let pairs = vec![
            ("mode", "subscription".to_owned()),
            ("customer_email", params.customer_email.clone()),
            ("line_items[0][price]", params.price_id.clone()),
            ("line_items[0][quantity]", params.quantity.to_string()),
            ("success_url", params.success_url.clone()),
            ("cancel_url", params.cancel_url.clone()),
            ("metadata[tenant_id_hex]", params.tenant_id_hex.clone()),
            ("metadata[tier]", "team".to_owned()),
            ("metadata[max_seats]", params.quantity.to_string()),
            ("metadata[max_repos]", params.max_repos.to_string()),
            (
                "subscription_data[metadata][tenant_id_hex]",
                params.tenant_id_hex.clone(),
            ),
            (
                "subscription_data[metadata][max_repos]",
                params.max_repos.to_string(),
            ),
        ];
        let json = self.post_form("/v1/checkout/sessions", &pairs)?;
        let id = json
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BillingError::Upstream("Stripe checkout response missing `id`".to_owned())
            })?
            .to_owned();
        let url = json
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BillingError::Upstream("Stripe checkout response missing `url`".to_owned())
            })?
            .to_owned();
        Ok((id, url))
    }

    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        return_url: &str,
    ) -> Result<String, BillingError> {
        let pairs = vec![
            ("customer", customer_id.to_owned()),
            ("return_url", return_url.to_owned()),
        ];
        let json = self.post_form("/v1/billing_portal/sessions", &pairs)?;
        json.get("url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                BillingError::Upstream("Stripe portal response missing `url`".to_owned())
            })
    }
}

pub(super) fn build_tls13_root_store(
    ca_cert_pem: Option<&[u8]>,
) -> Result<RootCertStore, BillingError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_cert_pem {
        let mut added = 0usize;
        for cert in rustls_pemfile_certs(pem) {
            if roots.add(cert).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            return Err(BillingError::Upstream(
                "configured CA certificate override contained no valid certificates".to_owned(),
            ));
        }
        return Ok(roots);
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE")
        && !env_path.trim().is_empty()
    {
        candidates.push(env_path);
    }
    candidates.extend(SYSTEM_CA_BUNDLE_PATHS.iter().map(|p| (*p).to_owned()));

    for candidate in candidates {
        let path = Path::new(&candidate);
        if let Ok(bytes) = fs::read(path) {
            let mut added = 0usize;
            for cert in rustls_pemfile_certs(&bytes) {
                if roots.add(cert).is_ok() {
                    added += 1;
                }
            }
            if added > 0 {
                return Ok(roots);
            }
        }
    }
    Err(BillingError::Upstream(
        "no trusted public TLS root CA certificates found (set SSL_CERT_FILE or install ca-certificates)".to_owned(),
    ))
}

pub(super) fn read_bounded_tls_response<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, BillingError> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > max_bytes {
                    return Err(BillingError::Upstream(
                        "upstream HTTP response exceeds maximum allowed size".to_owned(),
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {
                break;
            }
            Err(err) => {
                return Err(BillingError::Upstream(format!(
                    "read upstream TLS response: {err}"
                )));
            }
        }
    }
    Ok(raw)
}

pub(super) fn split_http_response(raw: &[u8]) -> Result<(&str, &[u8]), BillingError> {
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(BillingError::Upstream(
            "malformed upstream HTTP response".to_owned(),
        ));
    };
    let head = std::str::from_utf8(&raw[..pos])
        .map_err(|_| BillingError::Upstream("non-UTF-8 upstream HTTP headers".to_owned()))?;
    Ok((head, &raw[pos + 4..]))
}

pub(super) fn decode_chunked_body(
    mut input: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, BillingError> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(BillingError::Upstream(
                "truncated chunked HTTP response".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| BillingError::Upstream("invalid chunked size header".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| BillingError::Upstream("invalid chunked hex length".to_owned()))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(BillingError::Upstream(
                "chunked HTTP response exceeds maximum allowed size".to_owned(),
            ));
        }
        if input.len() < chunk_len + 2 || &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(BillingError::Upstream(
                "malformed chunked HTTP framing".to_owned(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

pub(super) fn form_urlencode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push_str(&format!("%{other:02X}"));
            }
        }
    }
    out
}

fn rustls_pemfile_certs(pem_bytes: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let text = String::from_utf8_lossy(pem_bytes);
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            in_block = false;
            if let Ok(der) = decode_base64_simple(&b64) {
                certs.push(rustls::pki_types::CertificateDer::from(der));
            }
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    certs
}

fn decode_base64_simple(input: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return Err(()),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}
