//! Stripe webhook HMAC-SHA256 signature verification and TLS 1.3 Stripe API client.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{constant_time, hmac};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::Value;

use super::BillingError;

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

    fn post_form(&self, path: &str, pairs: &[(&str, String)]) -> Result<Value, BillingError> {
        let body: String = pairs
            .iter()
            .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let mut roots = RootCertStore::empty();
        if let Some(pem) = &self.ca_cert_pem {
            let mut cursor = std::io::Cursor::new(pem);
            for cert in rustls_pemfile_certs(&mut cursor) {
                let _ = roots.add(cert);
            }
        }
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

        let request = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n\
             {body}",
            self.api_host,
            self.api_key,
            body.len()
        );
        tls.write_all(request.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|err| BillingError::Upstream(format!("write Stripe request: {err}")))?;
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
            return Err(BillingError::Upstream(
                "malformed Stripe HTTP response".to_owned(),
            ));
        };
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or(502);
        let json: Value = serde_json::from_str(resp_body.trim())
            .map_err(|err| BillingError::Upstream(format!("parse Stripe JSON: {err}")))?;
        if !(200..300).contains(&status) {
            let msg = json
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Stripe API error");
            return Err(BillingError::Upstream(format!(
                "Stripe returned HTTP {status}: {msg}"
            )));
        }
        Ok(json)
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

fn form_urlencode(input: &str) -> String {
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

fn rustls_pemfile_certs(
    cursor: &mut std::io::Cursor<&Vec<u8>>,
) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let text = String::from_utf8_lossy(cursor.get_ref());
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
