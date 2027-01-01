//! Durable Google Cloud Storage (GCS) JSON-API backend for [`super::store::BillingStore`].
//!
//! Uses TLS 1.3 (`rustls` + `aws-lc-rs`) with trusted system root certificates
//! (or an explicit test CA override), GCE Metadata Server OAuth2 tokens on
//! Cloud Run, and `ifGenerationMatch` optimistic concurrency control so
//! multiple Cloud Run instances share consistent billing state across restarts
//! and scaling events.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::Value;

use super::stripe::{
    build_tls13_root_store, decode_chunked_body, form_urlencode, read_bounded_tls_response,
    split_http_response,
};
use super::BillingError;

const DEFAULT_GCS_HOST: &str = "storage.googleapis.com";
const DEFAULT_GCS_PORT: u16 = 443;
const DEFAULT_GCS_OBJECT: &str = "billing-state.json";
const MAX_GCS_STATE_BYTES: usize = 8 * 1024 * 1024;
const METADATA_TOKEN_HOST: &str = "metadata.google.internal";
const METADATA_TOKEN_PATH: &str = "/computeMetadata/v1/instance/service-accounts/default/token";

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

/// Result of writing a billing state snapshot to GCS with `ifGenerationMatch`.
pub(super) enum GcsWriteOutcome {
    /// Object was written cleanly and now has the returned generation number.
    Written(u64),
    /// Another Cloud Run instance updated the object concurrently (HTTP 412).
    PreconditionFailed,
}

/// Minimal TLS 1.3 GCS JSON-API client with optimistic concurrency (`ifGenerationMatch`).
#[derive(Debug, Clone)]
pub(super) struct GcsStateClient {
    config: GcsStoreConfig,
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
        Ok(Self { config })
    }

    /// Reads the current billing state object and its GCS generation.
    /// Returns `Ok(None)` if the object does not exist yet (HTTP 404).
    pub(super) fn read_state(&self) -> Result<Option<(Vec<u8>, u64)>, BillingError> {
        let token = self.access_token()?;
        let path = format!(
            "/storage/v1/b/{}/o/{}?alt=media",
            form_urlencode(&self.config.bucket),
            form_urlencode(&self.config.object),
        );
        let (status, headers, body) = self.request("GET", &path, &token, None, None)?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(BillingError::Upstream(format!(
                "GCS read billing state returned HTTP {status}"
            )));
        }
        let generation = parse_header_u64(&headers, "x-goog-generation").unwrap_or(0);
        Ok(Some((body, generation)))
    }

    /// Atomically writes `payload` only if the current GCS object generation
    /// equals `expected_generation` (`0` requires object non-existence).
    pub(super) fn write_state_cas(
        &self,
        payload: &[u8],
        expected_generation: u64,
    ) -> Result<GcsWriteOutcome, BillingError> {
        let token = self.access_token()?;
        let path = format!(
            "/upload/storage/v1/b/{}/o?uploadType=media&name={}&ifGenerationMatch={expected_generation}",
            form_urlencode(&self.config.bucket),
            form_urlencode(&self.config.object),
        );
        let (status, headers, body) = self.request(
            "POST",
            &path,
            &token,
            Some("application/json"),
            Some(payload),
        )?;
        if status == 412 {
            return Ok(GcsWriteOutcome::PreconditionFailed);
        }
        if !(200..300).contains(&status) {
            return Err(BillingError::Upstream(format!(
                "GCS write billing state returned HTTP {status}"
            )));
        }
        let new_gen = parse_header_u64(&headers, "x-goog-generation")
            .or_else(|| {
                serde_json::from_slice::<Value>(&body).ok().and_then(|v| {
                    v.get("generation").and_then(|g| {
                        g.as_u64()
                            .or_else(|| g.as_str().and_then(|s| s.parse().ok()))
                    })
                })
            })
            .unwrap_or(expected_generation.saturating_add(1));
        Ok(GcsWriteOutcome::Written(new_gen))
    }

    fn access_token(&self) -> Result<String, BillingError> {
        if let Some(tok) = &self.config.bearer_token_override {
            return Ok(tok.clone());
        }
        fetch_gce_metadata_token()
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        bearer_token: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, String, Vec<u8>), BillingError> {
        let roots = build_tls13_root_store(self.config.ca_cert_pem.as_deref())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BillingError::Upstream(format!("GCS TLS 1.3 config failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(self.config.api_host.clone())
            .map_err(|_| BillingError::Upstream("invalid GCS API host".to_owned()))?;
        let tcp = TcpStream::connect((self.config.api_host.as_str(), self.config.api_port))
            .map_err(|err| BillingError::Upstream(format!("connect GCS API: {err}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|err| BillingError::Upstream(format!("init GCS TLS: {err}")))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let host_header = if self.config.api_port == 443 {
            self.config.api_host.clone()
        } else {
            format!("{}:{}", self.config.api_host, self.config.api_port)
        };
        let payload = body.unwrap_or(&[]);
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Authorization: Bearer {bearer_token}\r\n\
             Connection: close\r\n"
        );
        if let Some(ct) = content_type {
            head.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if !payload.is_empty() || method == "POST" {
            head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        head.push_str("\r\n");

        tls.write_all(head.as_bytes())
            .and_then(|()| {
                if payload.is_empty() {
                    Ok(())
                } else {
                    tls.write_all(payload)
                }
            })
            .and_then(|()| tls.flush())
            .map_err(|err| BillingError::Upstream(format!("write GCS request: {err}")))?;

        let raw = read_bounded_tls_response(&mut tls, MAX_GCS_STATE_BYTES + 16 * 1024)?;
        let (head_str, raw_body) = split_http_response(&raw)?;
        let status = head_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| BillingError::Upstream("invalid GCS HTTP status line".to_owned()))?;
        let is_chunked = head_str.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        let decoded = if is_chunked {
            decode_chunked_body(raw_body, MAX_GCS_STATE_BYTES)?
        } else {
            raw_body.to_vec()
        };
        Ok((status, head_str.to_owned(), decoded))
    }
}

fn fetch_gce_metadata_token() -> Result<String, BillingError> {
    let mut tcp = TcpStream::connect((METADATA_TOKEN_HOST, 80)).map_err(|err| {
        BillingError::Upstream(format!("connect GCE metadata server for GCS token: {err}"))
    })?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "GET {METADATA_TOKEN_PATH} HTTP/1.1\r\n\
         Host: {METADATA_TOKEN_HOST}\r\n\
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
    val.get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            BillingError::Upstream("GCE metadata response missing `access_token`".to_owned())
        })
}

fn parse_header_u64(headers: &str, name: &str) -> Option<u64> {
    headers.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            v.trim().parse::<u64>().ok()
        } else {
            None
        }
    })
}
