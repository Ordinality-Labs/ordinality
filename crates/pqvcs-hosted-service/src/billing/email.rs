//! Out-of-band email delivery interface for customer billing portal login challenges.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::json;

use super::stripe::build_tls13_root_store;
use super::BillingError;

/// Abstract email delivery provider for billing portal and Pilot verification challenges.
pub trait PortalEmailSender: Send + Sync {
    /// Sends a single-use portal verification code to `to_email` (strictly `customer.billing_email`).
    fn send_portal_challenge(
        &self,
        to_email: &str,
        tenant_id_hex: &str,
        verification_code: &str,
        expires_in_secs: u64,
    ) -> Result<(), BillingError>;

    /// Sends a single-use Pilot work-email verification code to `to_email`.
    fn send_pilot_challenge(
        &self,
        to_email: &str,
        tenant_id_hex: &str,
        verification_code: &str,
        expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        self.send_portal_challenge(to_email, tenant_id_hex, verification_code, expires_in_secs)
    }
}

/// Fail-closed default [`PortalEmailSender`] used when no email provider is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredPortalEmailSender;

impl PortalEmailSender for UnconfiguredPortalEmailSender {
    fn send_portal_challenge(
        &self,
        _to_email: &str,
        _tenant_id_hex: &str,
        _verification_code: &str,
        _expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        Err(BillingError::Upstream(
            "portal email delivery provider is not configured".to_owned(),
        ))
    }
}

/// Production TLS 1.3 HTTPS JSON email delivery client for transactional email APIs.
#[derive(Debug, Clone)]
pub struct HttpPortalEmailSender {
    api_host: String,
    api_port: u16,
    api_path: String,
    api_key: String,
    from_email: String,
    ca_cert_pem: Option<Vec<u8>>,
}

impl HttpPortalEmailSender {
    /// Creates a TLS 1.3 email sender targeting an `https://` JSON endpoint.
    pub fn from_https_url(
        api_url: &str,
        api_key: impl Into<String>,
        from_email: impl Into<String>,
    ) -> Result<Self, BillingError> {
        let rest = api_url.trim().strip_prefix("https://").ok_or_else(|| {
            BillingError::InvalidRequest("portal email API URL must start with https://".to_owned())
        })?;
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(BillingError::InvalidRequest(
                "portal email API URL missing host".to_owned(),
            ));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let parsed = p.parse::<u16>().map_err(|_| {
                    BillingError::InvalidRequest("portal email API URL has invalid port".to_owned())
                })?;
                (h, parsed)
            }
            None => (authority, 443),
        };
        if host.is_empty() {
            return Err(BillingError::InvalidRequest(
                "portal email API URL missing host".to_owned(),
            ));
        }
        Ok(Self {
            api_host: host.to_owned(),
            api_port: port,
            api_path: path_part.to_owned(),
            api_key: api_key.into(),
            from_email: from_email.into(),
            ca_cert_pem: None,
        })
    }

    /// Configures an explicit PEM CA certificate bundle override for TLS 1.3 verification.
    pub fn with_ca_cert_pem(mut self, ca_cert_pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(ca_cert_pem);
        self
    }

    fn post_email_json(
        &self,
        to_email: &str,
        subject: &str,
        text: String,
    ) -> Result<(), BillingError> {
        let payload = json!({
            "from": self.from_email,
            "to": to_email,
            "subject": subject,
            "text": text,
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|err| BillingError::Upstream(format!("encode portal email JSON: {err}")))?;

        let roots = build_tls13_root_store(self.ca_cert_pem.as_deref())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BillingError::Upstream(format!("email TLS 1.3 config failed: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = ServerName::try_from(self.api_host.clone())
            .map_err(|_| BillingError::Upstream("invalid email API host".to_owned()))?;
        let tcp = TcpStream::connect((self.api_host.as_str(), self.api_port))
            .map_err(|err| BillingError::Upstream(format!("connect email API: {err}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
            .map_err(|err| BillingError::Upstream(format!("init email TLS: {err}")))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let head = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            self.api_path,
            self.api_host,
            self.api_key,
            body.len()
        );
        tls.write_all(head.as_bytes())
            .and_then(|()| tls.write_all(&body))
            .and_then(|()| tls.flush())
            .map_err(|err| BillingError::Upstream(format!("write email API request: {err}")))?;
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let Some((resp_head, _)) = text.split_once("\r\n\r\n") else {
            return Err(BillingError::Upstream(
                "malformed email API HTTP response".to_owned(),
            ));
        };
        let status: u16 = resp_head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or(502);
        if !(200..300).contains(&status) {
            return Err(BillingError::Upstream(format!(
                "email API returned HTTP {status}"
            )));
        }
        Ok(())
    }
}

impl PortalEmailSender for HttpPortalEmailSender {
    fn send_portal_challenge(
        &self,
        to_email: &str,
        tenant_id_hex: &str,
        verification_code: &str,
        expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        self.post_email_json(
            to_email,
            "Ordinality Billing Portal Verification Code",
            format!(
                "Your Ordinality billing portal verification code for tenant {tenant_id_hex} is: {verification_code}\n\n\
                 This code expires in {} minutes and can only be used once.",
                expires_in_secs.div_ceil(60).max(1),
            ),
        )
    }

    fn send_pilot_challenge(
        &self,
        to_email: &str,
        tenant_id_hex: &str,
        verification_code: &str,
        expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        self.post_email_json(
            to_email,
            "Ordinality 30-Day Pilot Verification Code",
            format!(
                "Your Ordinality 30-day Pilot verification code for tenant {tenant_id_hex} is: {verification_code}\n\n\
                 This code expires in {} minutes and can only be used once.",
                expires_in_secs.div_ceil(60).max(1),
            ),
        )
    }
}
