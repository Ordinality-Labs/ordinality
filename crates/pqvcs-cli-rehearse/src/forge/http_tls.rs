//! Cached `rustls` (`aws-lc-rs`) TLS configuration with explicit CA bundle and native OS trust store loading.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

use crate::error::CliError;

pub(crate) const CA_BUNDLE_ENV: &str = "ORD_FORGE_CA_BUNDLE";
const MAX_CA_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CaKey {
    ExplicitFile(PathBuf, u64, Option<SystemTime>),
    NativeOs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CaSource {
    ExplicitFile(PathBuf),
    NativeOs,
}

static TLS_CACHE: OnceLock<Mutex<HashMap<CaKey, Arc<ClientConfig>>>> = OnceLock::new();

pub(crate) fn resolve_ca_source() -> CaSource {
    for env_var in [CA_BUNDLE_ENV, "PQVCS_CA_BUNDLE", "SSL_CERT_FILE"] {
        if let Ok(val) = crate::env::var(env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return CaSource::ExplicitFile(PathBuf::from(trimmed));
            }
        }
    }
    CaSource::NativeOs
}

pub(crate) fn cached_tls_config() -> Result<Arc<ClientConfig>, CliError> {
    let source = resolve_ca_source();
    let key = match &source {
        CaSource::ExplicitFile(p) => {
            let meta = std::fs::metadata(p).map_err(|e| {
                CliError::Forge(format!("failed to read CA bundle {}: {e}", p.display()))
            })?;
            CaKey::ExplicitFile(p.clone(), meta.len(), meta.modified().ok())
        }
        CaSource::NativeOs => CaKey::NativeOs,
    };

    let cache = TLS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cfg) = guard.get(&key)
    {
        return Ok(Arc::clone(cfg));
    }

    let store = build_root_cert_store(&source)?;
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

fn build_root_cert_store(source: &CaSource) -> Result<RootCertStore, CliError> {
    match source {
        CaSource::ExplicitFile(path) => {
            let ders = load_pem_file(path)?;
            let mut store = RootCertStore::empty();
            let mut added = 0usize;
            for der in ders {
                store
                    .add(CertificateDer::from(der))
                    .map_err(|e| CliError::Forge(format!("invalid CA certificate: {e}")))?;
                added = added.saturating_add(1);
            }
            if added == 0 {
                return Err(CliError::Forge(
                    "CA bundle contained no usable certificates".to_owned(),
                ));
            }
            Ok(store)
        }
        CaSource::NativeOs => {
            let ders = load_native_os_certs()?;
            let mut store = RootCertStore::empty();
            let (added, _ignored) =
                store.add_parsable_certificates(ders.into_iter().map(CertificateDer::from));
            if added == 0 {
                return Err(CliError::Forge(format!(
                    "no usable CA certificates found in OS trust store; set {CA_BUNDLE_ENV} or SSL_CERT_FILE"
                )));
            }
            Ok(store)
        }
    }
}

fn load_pem_file(path: &Path) -> Result<Vec<Vec<u8>>, CliError> {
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
    parse_pem_certs(&text)
}

#[cfg(target_os = "windows")]
fn load_native_os_certs() -> Result<Vec<Vec<u8>>, CliError> {
    super::http_tls_windows::load_windows_root_certs()
}

#[cfg(target_os = "macos")]
fn load_native_os_certs() -> Result<Vec<Vec<u8>>, CliError> {
    use std::process::{Command, Stdio};

    let mut certs = Vec::new();
    let keychains = [
        "/System/Library/Keychains/SystemRootCertificates.keychain",
        "/Library/Keychains/System.keychain",
    ];
    for keychain in keychains {
        if !Path::new(keychain).exists() {
            continue;
        }
        let Ok(out) = Command::new("/usr/bin/security")
            .args(["find-certificate", "-a", "-p", keychain])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Ok(parsed) = parse_pem_certs(&text) {
                certs.extend(parsed);
            }
        }
    }
    if !certs.is_empty() {
        return Ok(certs);
    }
    for fallback in ["/etc/ssl/cert.pem", "/usr/local/etc/openssl/cert.pem"] {
        let p = Path::new(fallback);
        if p.is_file()
            && let Ok(parsed) = load_pem_file(p)
            && !parsed.is_empty()
        {
            return Ok(parsed);
        }
    }
    Err(CliError::Forge(format!(
        "no trusted CA certificates found in macOS keychains; set {CA_BUNDLE_ENV} or SSL_CERT_FILE"
    )))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn load_native_os_certs() -> Result<Vec<Vec<u8>>, CliError> {
    const UNIX_CA_BUNDLES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
        "/var/lib/ca-certificates/ca-bundle.pem",
        "/usr/local/etc/openssl/cert.pem",
    ];
    for candidate in UNIX_CA_BUNDLES {
        let p = Path::new(candidate);
        if p.is_file() {
            let parsed = load_pem_file(p)?;
            if !parsed.is_empty() {
                return Ok(parsed);
            }
        }
    }

    let mut dirs = Vec::new();
    if let Ok(val) = crate::env::var("SSL_CERT_DIR") {
        for part in val.split(':') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                dirs.push(PathBuf::from(trimmed));
            }
        }
    }
    dirs.push(PathBuf::from("/etc/ssl/certs"));

    let mut certs = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_cert_ext = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pem") || e.eq_ignore_ascii_case("crt"));
            if is_cert_ext
                && path.is_file()
                && let Ok(parsed) = load_pem_file(&path)
            {
                certs.extend(parsed);
            }
        }
        if !certs.is_empty() {
            return Ok(certs);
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
