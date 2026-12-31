//! Cached `rustls` (`aws-lc-rs`) TLS configuration and PEM CA bundle loader.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

use crate::error::CliError;

const CA_BUNDLE_ENV: &str = "ORD_FORGE_CA_BUNDLE";
const MAX_CA_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaKey(Vec<(PathBuf, u64, Option<SystemTime>)>);

static TLS_CACHE: OnceLock<Mutex<HashMap<CaKey, Arc<ClientConfig>>>> = OnceLock::new();

pub(crate) fn cached_tls_config() -> Result<Arc<ClientConfig>, CliError> {
    let paths = resolve_ca_bundle_paths()?;
    let mut key_parts = Vec::with_capacity(paths.len());
    for p in &paths {
        let meta = std::fs::metadata(p).map_err(|e| {
            CliError::Forge(format!("failed to read CA bundle {}: {e}", p.display()))
        })?;
        key_parts.push((p.clone(), meta.len(), meta.modified().ok()));
    }
    let key = CaKey(key_parts);
    let cache = TLS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cfg) = guard.get(&key)
    {
        return Ok(Arc::clone(cfg));
    }

    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    for path in &paths {
        let bytes = std::fs::read(path).map_err(|e| {
            CliError::Forge(format!("failed to read CA bundle {}: {e}", path.display()))
        })?;
        if bytes.len() > MAX_CA_BUNDLE_BYTES {
            return Err(CliError::Forge(format!(
                "CA bundle {} exceeds 4 MiB",
                path.display()
            )));
        }
        let text = String::from_utf8_lossy(&bytes);
        for der in parse_pem_certs(&text)? {
            store
                .add(CertificateDer::from(der))
                .map_err(|e| CliError::Forge(format!("invalid CA certificate: {e}")))?;
            added = added.saturating_add(1);
        }
    }
    if added == 0 {
        return Err(CliError::Forge(
            "CA bundle contained no usable certificates".to_owned(),
        ));
    }
    let cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| CliError::Forge(format!("TLS configuration error: {e}")))?
            .with_root_certificates(store)
            .with_no_client_auth(),
    );
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, Arc::clone(&cfg));
    }
    Ok(cfg)
}

fn resolve_ca_bundle_paths() -> Result<Vec<PathBuf>, CliError> {
    let mut paths = Vec::new();
    for env_var in [CA_BUNDLE_ENV, "PQVCS_CA_BUNDLE", "SSL_CERT_FILE"] {
        if let Ok(val) = crate::env::var(env_var)
            && !val.trim().is_empty()
        {
            paths.push(PathBuf::from(val.trim()));
            return Ok(paths);
        }
    }
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/ca-bundle.pem",
        "/usr/local/etc/openssl/cert.pem",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            paths.push(p);
            return Ok(paths);
        }
    }
    Err(CliError::Forge(format!(
        "no trusted CA certificate bundle found; set {CA_BUNDLE_ENV} or SSL_CERT_FILE"
    )))
}

fn parse_pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if line == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = base64_decode(&b64)?;
            if !der.is_empty() {
                certs.push(der);
            }
            b64.clear();
        } else if in_cert {
            b64.push_str(line);
        }
    }
    Ok(certs)
}

fn base64_decode(input: &str) -> Result<Vec<u8>, CliError> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val = match b {
            b'A'..=b'Z' => b.saturating_sub(b'A'),
            b'a'..=b'z' => b.saturating_sub(b'a').saturating_add(26),
            b'0'..=b'9' => b.saturating_sub(b'0').saturating_add(52),
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(CliError::Forge(
                    "invalid base64 in PEM certificate".to_owned(),
                ))
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}
