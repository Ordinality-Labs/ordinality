//! OIDC JWKS discovery, per-issuer caching, and bounded file loaders for `oidc`.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use pqvcs_kernel::crypto::jws::sha384_digest;
use pqvcs_keystore::KeyStore;

use crate::error::ToolError;
use crate::https::{https_get_utf8, HttpsUrl};
use crate::json::{parse_json, JsonValue};
use crate::keys::{create_temp, sync_dir, KEY_DIR_NAME, KEY_DIR_VAR};
use crate::oidc::{
    JwtVerifyErr, OfflineJwks, ParsedJwt, MAX_OIDC_FILE_LEN, OIDC_CACHE_DIR, OIDC_FILE_READ_CAP,
    OIDC_JWKS_FILE_VAR, TSA_CERT_FILE_VAR,
};
use crate::regular_file::open_regular_file;
use crate::rfc3161::{parse_tsa_certificates, TrustedTsaKeys};

/// Computes the deterministic local cache path for a pinned OIDC issuer URL:
/// `<key_store>/oidc-cache/<sha384(issuer)>.jwks.json`.
pub(crate) fn issuer_jwks_cache_path(issuer: &str) -> Option<PathBuf> {
    let store = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))?;
    let digest = sha384_digest(issuer.trim_end_matches('/').as_bytes());
    let file_name = format!("{}.jwks.json", hex::encode(digest));
    Some(store.path(OIDC_CACHE_DIR).join(file_name))
}

/// Thread-safe OIDC JWKS resolver supporting explicit offline snapshots,
/// pinned local cache, and online HTTPS OIDC discovery with automatic refresh
/// on `kid` rotation.
#[derive(Debug)]
pub(crate) struct JwksResolver {
    issuer: String,
    offline: bool,
    explicit_only: bool,
    ca_bundle: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    loaded: RwLock<Option<Arc<OfflineJwks>>>,
    refresh_lock: Mutex<()>,
}

impl JwksResolver {
    /// Wraps an already-loaded [`OfflineJwks`] in a strictly offline resolver.
    pub(crate) fn from_offline_jwks(issuer: &str, jwks: OfflineJwks) -> Self {
        Self {
            issuer: issuer.to_owned(),
            offline: true,
            explicit_only: true,
            ca_bundle: None,
            cache_path: None,
            loaded: RwLock::new(Some(Arc::new(jwks))),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Wraps an already-loaded [`OfflineJwks`] in an online-capable resolver
    /// for unit tests verifying that online refresh is never triggered
    /// speculatively before TSA and binding checks succeed.
    #[cfg(test)]
    pub(crate) fn from_cached_online_for_test(issuer: &str, jwks: OfflineJwks) -> Self {
        Self {
            issuer: issuer.to_owned(),
            offline: false,
            explicit_only: false,
            ca_bundle: None,
            cache_path: None,
            loaded: RwLock::new(Some(Arc::new(jwks))),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Initializes a JWKS resolver for `issuer`.
    ///
    /// Resolution order:
    /// 1. Explicit `--oidc-jwks` or `PQVCS_OIDC_JWKS_FILE` (always offline).
    /// 2. Pinned per-issuer cache `<key_store>/oidc-cache/<sha384(issuer)>.jwks.json`.
    /// 3. Legacy `<key_store>/oidc-jwks.json`.
    /// 4. If not `offline`: HTTPS OIDC discovery (`<issuer>/.well-known/openid-configuration`
    ///    -> `jwks_uri`) with atomic cache write.
    pub(crate) fn new(
        issuer: &str,
        explicit_jwks: Option<&Path>,
        offline: bool,
        ca_bundle: Option<&Path>,
    ) -> Result<Self, ToolError> {
        let explicit_path = explicit_jwks.map(Path::to_path_buf).or_else(|| {
            std::env::var_os(OIDC_JWKS_FILE_VAR)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        if let Some(path) = explicit_path {
            let text = read_bounded_utf8(&path, "OIDC JWKS")?;
            let jwks = OfflineJwks::parse(&text).map_err(|reason| {
                ToolError::OidcVerification(format!("invalid JWKS {}: {reason}", path.display()))
            })?;
            return Ok(Self::from_offline_jwks(issuer, jwks));
        }

        let cache_path = issuer_jwks_cache_path(issuer);
        let legacy_path = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))
            .map(|store| store.path("oidc-jwks.json"));

        let cached_jwks = if let Some(ref cp) = cache_path {
            if cp.is_file() {
                let text = read_bounded_utf8(cp, "cached OIDC JWKS")?;
                Some(OfflineJwks::parse(&text).map_err(|reason| {
                    ToolError::OidcVerification(format!(
                        "invalid cached JWKS {}: {reason}",
                        cp.display()
                    ))
                })?)
            } else {
                None
            }
        } else {
            None
        };
        let cached_jwks = match cached_jwks {
            Some(j) => Some(j),
            None => match legacy_path {
                Some(ref lp) if lp.is_file() => {
                    let text = read_bounded_utf8(lp, "OIDC JWKS")?;
                    Some(OfflineJwks::parse(&text).map_err(|reason| {
                        ToolError::OidcVerification(format!(
                            "invalid JWKS {}: {reason}",
                            lp.display()
                        ))
                    })?)
                }
                _ => None,
            },
        };

        let resolver = Self {
            issuer: issuer.to_owned(),
            offline,
            explicit_only: false,
            ca_bundle: ca_bundle.map(Path::to_path_buf),
            cache_path,
            loaded: RwLock::new(cached_jwks.map(Arc::new)),
            refresh_lock: Mutex::new(()),
        };

        // Ensure we have a usable JWKS up front (or fetch via HTTPS discovery when online).
        let has_loaded = resolver.loaded.read().map(|g| g.is_some()).unwrap_or(false);
        if !has_loaded {
            if offline {
                return Err(ToolError::OidcVerification(format!(
                    "offline mode: no OIDC JWKS snapshot or cached JWKS found for issuer '{issuer}'; pass --oidc-jwks <path>, set {OIDC_JWKS_FILE_VAR}, or run without --offline"
                )));
            }
            let fresh = Arc::new(resolver.fetch_and_cache_jwks()?);
            if let Ok(mut guard) = resolver.loaded.write() {
                *guard = Some(fresh);
            }
        }

        Ok(resolver)
    }

    fn fetch_and_cache_jwks(&self) -> Result<OfflineJwks, ToolError> {
        let issuer_trimmed = self.issuer.trim_end_matches('/');
        // Enforce HTTPS-only pinned issuer before any network call.
        HttpsUrl::parse(issuer_trimmed).map_err(|e| {
            ToolError::OidcVerification(format!(
                "refusing OIDC discovery for non-HTTPS issuer '{}': {e}",
                self.issuer
            ))
        })?;
        let discovery_url = format!("{issuer_trimmed}/.well-known/openid-configuration");
        let discovery_text = https_get_utf8(
            &discovery_url,
            MAX_OIDC_FILE_LEN,
            self.ca_bundle.as_deref(),
            None,
        )
        .map_err(|e| {
            #[cfg(not(feature = "https-transport"))]
            {
                let _ = e;
                ToolError::OidcVerification(crate::https::https_transport_disabled_error(
                    "online OIDC discovery",
                    Some("for offline verification, pass --oidc-jwks or --offline"),
                ))
            }
            #[cfg(feature = "https-transport")]
            {
                ToolError::OidcVerification(format!(
                    "OIDC discovery fetch failed for '{discovery_url}': {e}"
                ))
            }
        })?;

        let root = parse_json(&discovery_text).map_err(|e| {
            ToolError::OidcVerification(format!("invalid OIDC discovery JSON: {e}"))
        })?;
        let obj = root.as_object().ok_or_else(|| {
            ToolError::OidcVerification("OIDC discovery document must be a JSON object".to_owned())
        })?;
        let doc_issuer = obj
            .get("issuer")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::OidcVerification("OIDC discovery document missing 'issuer'".to_owned())
            })?;
        if doc_issuer.trim_end_matches('/') != issuer_trimmed {
            return Err(ToolError::OidcVerification(format!(
                "OIDC discovery issuer mismatch: expected '{}', got '{doc_issuer}'",
                self.issuer
            )));
        }
        let jwks_uri = obj
            .get("jwks_uri")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::OidcVerification("OIDC discovery document missing 'jwks_uri'".to_owned())
            })?;
        HttpsUrl::parse(jwks_uri).map_err(|e| {
            ToolError::OidcVerification(format!(
                "OIDC discovery returned non-HTTPS jwks_uri '{jwks_uri}': {e}"
            ))
        })?;

        let jwks_text =
            https_get_utf8(jwks_uri, MAX_OIDC_FILE_LEN, self.ca_bundle.as_deref(), None).map_err(
                |e| {
                    #[cfg(not(feature = "https-transport"))]
                    {
                        let _ = e;
                        ToolError::OidcVerification(crate::https::https_transport_disabled_error(
                            "online OIDC JWKS fetch",
                            Some("for offline verification, pass --oidc-jwks or --offline"),
                        ))
                    }
                    #[cfg(feature = "https-transport")]
                    {
                        ToolError::OidcVerification(format!(
                            "OIDC JWKS fetch failed for '{jwks_uri}': {e}"
                        ))
                    }
                },
            )?;
        let jwks = OfflineJwks::parse(&jwks_text).map_err(|reason| {
            ToolError::OidcVerification(format!(
                "invalid OIDC JWKS fetched from '{jwks_uri}': {reason}"
            ))
        })?;

        if let Some(ref cache_path) = self.cache_path {
            write_text_atomic(cache_path, &jwks_text)?;
        }
        Ok(jwks)
    }

    /// Clones the currently cached [`OfflineJwks`] snapshot under a short read
    /// lock without performing any network I/O.
    pub(crate) fn cached_jwks(&self) -> Result<Option<Arc<OfflineJwks>>, ToolError> {
        Ok(self
            .loaded
            .read()
            .map_err(|_| ToolError::OidcVerification("JWKS resolver lock poisoned".to_owned()))?
            .clone())
    }

    /// Completes JWT verification given a previously evaluated cached-JWKS
    /// `cached_result` (if any), running online HTTPS refresh on
    /// [`JwtVerifyErr::UnknownKid`] only on the calling thread.
    pub(crate) fn finish_jwt_verification(
        &self,
        jwt: &ParsedJwt,
        snapshot: Option<Arc<OfflineJwks>>,
        cached_result: Option<Result<(), JwtVerifyErr>>,
    ) -> Result<(), ToolError> {
        match cached_result {
            Some(Ok(())) => return Ok(()),
            Some(Err(JwtVerifyErr::BadSignature(msg))) => {
                return Err(ToolError::OidcVerification(msg));
            }
            Some(Err(JwtVerifyErr::UnknownKid(msg))) => {
                if self.offline || self.explicit_only {
                    return Err(ToolError::OidcVerification(msg));
                }
            }
            None => {
                if self.offline || self.explicit_only {
                    return Err(ToolError::OidcVerification(
                        "missing offline OIDC JWKS snapshot".to_owned(),
                    ));
                }
            }
        }

        // Serialize online refreshes without blocking readers using cached keys.
        let _refresh_guard = self
            .refresh_lock
            .lock()
            .map_err(|_| ToolError::OidcVerification("JWKS refresh lock poisoned".to_owned()))?;

        // Double-check whether another worker already refreshed the cached JWKS.
        let latest = self.cached_jwks()?;
        let refreshed_by_peer = match (&snapshot, &latest) {
            (Some(prev), Some(curr)) => !Arc::ptr_eq(prev, curr),
            (None, Some(_)) => true,
            _ => false,
        };
        if refreshed_by_peer && let Some(ref jwks) = latest {
            match jwks.verify_jwt_classified(jwt) {
                Ok(()) => return Ok(()),
                Err(JwtVerifyErr::BadSignature(msg)) => {
                    return Err(ToolError::OidcVerification(msg));
                }
                Err(JwtVerifyErr::UnknownKid(_)) => {}
            }
        }

        let fresh = Arc::new(self.fetch_and_cache_jwks()?);
        fresh.verify_jwt(jwt).map_err(ToolError::OidcVerification)?;
        let mut write_guard = self
            .loaded
            .write()
            .map_err(|_| ToolError::OidcVerification("JWKS resolver lock poisoned".to_owned()))?;
        *write_guard = Some(fresh);
        Ok(())
    }

    pub(crate) fn verify_jwt(&self, jwt: &ParsedJwt) -> Result<(), ToolError> {
        // Clone the cached JWKS Arc under a short read lock and verify without
        // holding any lock across signature checks or network I/O.
        let snapshot = self.cached_jwks()?;
        let cached_result = snapshot
            .as_ref()
            .map(|jwks| jwks.verify_jwt_classified(jwt));
        self.finish_jwt_verification(jwt, snapshot, cached_result)
    }
}

fn write_text_atomic(path: &Path, text: &str) -> Result<(), ToolError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    if let Err(source) = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    if let Err(source) = sync_dir(dir) {
        return Err(ToolError::PublicationUncertain {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Loads an optional trusted RFC 3161 TSA certificate (PEM or DER) from
/// `--tsa-cert` or `PQVCS_TSA_CERT_FILE`.
pub(crate) fn load_tsa_cert(explicit_path: Option<&Path>) -> Result<Option<Vec<u8>>, ToolError> {
    let path = if let Some(p) = explicit_path {
        Some(p.to_path_buf())
    } else {
        std::env::var_os(TSA_CERT_FILE_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    match path {
        Some(p) => Ok(Some(read_bounded_bytes(&p, "RFC 3161 TSA certificate")?)),
        None => Ok(None),
    }
}

/// Loads and pre-parses optional trusted RFC 3161 TSA certificate public keys
/// from `--tsa-cert` or `PQVCS_TSA_CERT_FILE`.
pub(crate) fn load_trusted_tsa_keys(
    explicit_path: Option<&Path>,
) -> Result<Option<Arc<TrustedTsaKeys>>, ToolError> {
    match load_tsa_cert(explicit_path)? {
        Some(bytes) => {
            let keys = parse_tsa_certificates(&bytes).map_err(ToolError::OidcVerification)?;
            Ok(Some(Arc::new(keys)))
        }
        None => Ok(None),
    }
}

/// Loads an offline JWKS snapshot from `--oidc-jwks`, `PQVCS_OIDC_JWKS_FILE`,
/// or `<key_store>/oidc-jwks.json`.
#[allow(dead_code)]
pub(crate) fn load_offline_jwks(explicit_path: Option<&Path>) -> Result<OfflineJwks, ToolError> {
    let path = if let Some(p) = explicit_path {
        p.to_path_buf()
    } else if let Some(env_path) = std::env::var_os(OIDC_JWKS_FILE_VAR).filter(|v| !v.is_empty()) {
        PathBuf::from(env_path)
    } else if let Some(store) = KeyStore::locate(KEY_DIR_VAR, KEY_DIR_NAME, |k| std::env::var_os(k))
    {
        let candidate = store.path("oidc-jwks.json");
        if candidate.is_file() {
            candidate
        } else {
            return Err(ToolError::OidcVerification(format!(
                "no offline OIDC JWKS snapshot found; pass --oidc-jwks <path> or set {OIDC_JWKS_FILE_VAR}"
            )));
        }
    } else {
        return Err(ToolError::OidcVerification(format!(
            "no offline OIDC JWKS snapshot found; pass --oidc-jwks <path> or set {OIDC_JWKS_FILE_VAR}"
        )));
    };

    let text = read_bounded_utf8(&path, "OIDC JWKS")?;
    OfflineJwks::parse(&text).map_err(|reason| {
        ToolError::OidcVerification(format!("invalid JWKS {}: {reason}", path.display()))
    })
}

pub(crate) fn read_bounded_bytes(path: &Path, label: &str) -> Result<Vec<u8>, ToolError> {
    let mut file = open_regular_file(path).map_err(|e| match e {
        ToolError::NotRegularFile(p) => {
            ToolError::OidcVerification(format!("{label} {} is not a regular file", p.display()))
        }
        ToolError::Io { path, source } => {
            ToolError::OidcVerification(format!("{label} {}: {source}", path.display()))
        }
        other => other,
    })?;
    let mut bytes = Vec::new();
    Read::take(&mut file, OIDC_FILE_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|source| {
            ToolError::OidcVerification(format!("{label} {}: {source}", path.display()))
        })?;
    if bytes.len() > MAX_OIDC_FILE_LEN {
        return Err(ToolError::OidcVerification(format!(
            "{label} {} is larger than 128 KiB",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(crate) fn read_bounded_utf8(path: &Path, label: &str) -> Result<String, ToolError> {
    let bytes = read_bounded_bytes(path, label)?;
    String::from_utf8(bytes).map_err(|_| {
        ToolError::OidcVerification(format!("{label} {} is not valid UTF-8", path.display()))
    })
}

#[cfg(all(test, feature = "https-transport"))]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
    use rcgen::{
        CertificateParams, PublicKeyData, SignatureAlgorithm, SigningKey, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    use super::*;
    use crate::base64::encode_standard;
    use crate::oidc::parse_jwt_compact;

    fn b64_url(input: &[u8]) -> String {
        encode_standard(input)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    }

    fn der_ecdsa_p256_to_raw(der: &[u8]) -> Vec<u8> {
        let mut pos = 2;
        if der[1] & 0x80 != 0 {
            pos += (der[1] & 0x7f) as usize;
        }
        let r_len = der[pos + 1] as usize;
        let r = &der[pos + 2..pos + 2 + r_len];
        pos += 2 + r_len;
        let s_len = der[pos + 1] as usize;
        let s = &der[pos + 2..pos + 2 + s_len];
        let mut raw = [0u8; 64];
        let r_trimmed = r.strip_prefix(&[0x00]).unwrap_or(r);
        let s_trimmed = s.strip_prefix(&[0x00]).unwrap_or(s);
        raw[32 - r_trimmed.len()..32].copy_from_slice(r_trimmed);
        raw[64 - s_trimmed.len()..64].copy_from_slice(s_trimmed);
        raw.to_vec()
    }

    fn gen_p256_key() -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap()
    }

    fn jwk_json(key: &EcdsaKeyPair, kid: &str) -> String {
        let pub_raw = key.public_key().as_ref();
        let x = b64_url(&pub_raw[1..33]);
        let y = b64_url(&pub_raw[33..65]);
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
        )
    }

    fn sign_jwt(key: &EcdsaKeyPair, kid: &str, issuer: &str) -> ParsedJwt {
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{issuer}","sub":"repo:o/r:ref:refs/heads/main","aud":"pqvcs-sign:abc","iat":100,"exp":9999999999}}"#
        );
        let signing_input = format!(
            "{}.{}",
            b64_url(header.as_bytes()),
            b64_url(payload.as_bytes())
        );
        let rng = SystemRandom::new();
        let sig_der = key.sign(&rng, signing_input.as_bytes()).unwrap();
        let sig_raw = der_ecdsa_p256_to_raw(sig_der.as_ref());
        let compact = format!("{signing_input}.{}", b64_url(&sig_raw));
        parse_jwt_compact(&compact).unwrap()
    }

    #[test]
    fn cached_kid_verifies_without_blocking_during_online_refresh_and_coalesces() {
        let key1 = gen_p256_key();
        let key2 = gen_p256_key();
        let jwk1 = jwk_json(&key1, "kid-1");
        let jwk2 = jwk_json(&key2, "kid-2");

        // Self-signed TLS cert for 127.0.0.1.
        struct TestKey {
            kp: EcdsaKeyPair,
            pub_bytes: Vec<u8>,
            pkcs8: Vec<u8>,
        }
        impl PublicKeyData for TestKey {
            fn der_bytes(&self) -> &[u8] {
                &self.pub_bytes
            }
            fn algorithm(&self) -> &'static SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }
        impl SigningKey for TestKey {
            fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
                let rng = SystemRandom::new();
                Ok(self.kp.sign(&rng, msg).unwrap().as_ref().to_vec())
            }
        }
        let rng = SystemRandom::new();
        let pkcs8_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_doc.as_ref()).unwrap();
        let pub_bytes = kp.public_key().as_ref().to_vec();
        let cert_key = TestKey {
            kp,
            pub_bytes,
            pkcs8: pkcs8_doc.as_ref().to_vec(),
        };
        let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[1]));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2040, 1, 1);
        let cert = params.self_signed(&cert_key).unwrap();
        let ca_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            encode_standard(cert.der().as_ref())
        );
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_key.pkcs8));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let discovery_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let stop_bg = Arc::clone(&stop);
        let hits_bg = Arc::clone(&discovery_hits);
        let issuer = format!("https://127.0.0.1:{port}");
        let issuer_srv = issuer.clone();
        let jwks_body = format!(r#"{{"keys":[{jwk1},{jwk2}]}}"#);

        let srv_handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let cfg = Arc::clone(&server_cfg);
                        let iss = issuer_srv.clone();
                        let jwks_doc = jwks_body.clone();
                        let entered = Arc::clone(&entered_tx);
                        let release = Arc::clone(&release_rx);
                        let hits = Arc::clone(&hits_bg);
                        thread::spawn(move || {
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, tcp);
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            loop {
                                let header_end = loop {
                                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        break pos;
                                    }
                                    match tls.read(&mut chunk) {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                                    }
                                };
                                let hdrs = String::from_utf8_lossy(&buf[..header_end]);
                                let path = hdrs
                                    .lines()
                                    .next()
                                    .and_then(|l| l.split_whitespace().nth(1))
                                    .unwrap_or("/");
                                let body = if path == "/.well-known/openid-configuration" {
                                    hits.fetch_add(1, Ordering::Relaxed);
                                    if let Some(tx) = entered.lock().unwrap().take() {
                                        let _ = tx.send(());
                                        let _ = release
                                            .lock()
                                            .unwrap()
                                            .recv_timeout(Duration::from_secs(5));
                                    }
                                    format!(r#"{{"issuer":"{iss}","jwks_uri":"{iss}/jwks.json"}}"#)
                                } else {
                                    jwks_doc.clone()
                                };
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                    body.len()
                                );
                                if tls.write_all(resp.as_bytes()).is_err() || tls.flush().is_err() {
                                    return;
                                }
                                buf.drain(..header_end + 4);
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("pqvcs-jwks-conc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        fs::write(&ca_path, &ca_pem).unwrap();

        let initial_jwks = OfflineJwks::parse(&format!(r#"{{"keys":[{jwk1}]}}"#)).unwrap();
        let resolver = Arc::new(JwksResolver {
            issuer: issuer.clone(),
            offline: false,
            explicit_only: false,
            ca_bundle: Some(ca_path),
            cache_path: None,
            loaded: RwLock::new(Some(Arc::new(initial_jwks))),
            refresh_lock: Mutex::new(()),
        });

        let jwt1 = sign_jwt(&key1, "kid-1", &issuer);
        let jwt2 = sign_jwt(&key2, "kid-2", &issuer);

        // Worker A triggers an online refresh for rotated `kid-2` and blocks in `fetch_and_cache_jwks`.
        let r_a = Arc::clone(&resolver);
        let j2_a = jwt2.clone();
        let worker_a = thread::spawn(move || r_a.verify_jwt(&j2_a));

        // Wait until Worker A is actively blocked inside the HTTPS discovery request.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("worker A should enter fetch_and_cache_jwks");

        // Worker B also misses on `kid-2` and waits on `refresh_lock` to coalesce.
        let r_b = Arc::clone(&resolver);
        let j2_b = jwt2.clone();
        let worker_b = thread::spawn(move || r_b.verify_jwt(&j2_b));

        // While Worker A is blocked in HTTPS I/O and Worker B is waiting on refresh_lock,
        // a worker verifying cached `kid-1` MUST complete immediately without blocking.
        resolver
            .verify_jwt(&jwt1)
            .expect("cached kid-1 must verify without blocking behind refresh");

        // Unblock Worker A's HTTPS refresh; both Worker A and Worker B must succeed
        // with only a single discovery fetch (coalesced refresh).
        release_tx.send(()).unwrap();
        worker_a.join().unwrap().expect("worker A verify kid-2");
        worker_b.join().unwrap().expect("worker B verify kid-2");
        assert_eq!(discovery_hits.load(Ordering::Relaxed), 1);

        stop.store(true, Ordering::Relaxed);
        let _ = srv_handle.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
