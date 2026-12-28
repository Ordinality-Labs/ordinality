//! Process-local single-flight cache for parsed Sigstore Rekor public keys.
//!
//! Caches hex-encoded raw public key bytes keyed by the normalized
//! `/api/v1/log/publicKey` URL and resolved CA bundle identity so batch signing
//! across multiple workers fetches and parses the log public key once instead
//! of once per artifact.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError, RwLock};
use std::time::SystemTime;

use pqvcs_kernel::hash::ObjectId;

use crate::error::ToolError;
use crate::https::HttpsUrl;
use crate::tlog::VerifiedTlogProof;

use super::{
    convert_rekor_response_to_proof, parse_rekor_public_key_pem, verify_rekor_proof_parsed,
};

/// Environment variable overriding the trusted PEM CA bundle for HTTPS fetches.
const PQVCS_CA_BUNDLE_ENV: &str = "PQVCS_CA_BUNDLE";

/// Maximum number of cached Rekor public keys per process, matching
/// `MAX_TLS_CONFIG_CACHE_ENTRIES` in `https.rs`.
pub(super) const MAX_REKOR_PUBKEY_CACHE_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CaFileIdentity {
    canonical_path: PathBuf,
    len: Option<u64>,
    modified: Option<SystemTime>,
}

/// Identity of the effective CA bundle trust store used for an HTTPS fetch.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum CaBundleIdentity {
    Explicit(CaFileIdentity),
    EnvPqvcs(CaFileIdentity),
    SystemDefault {
        ssl_cert_file: Option<CaFileIdentity>,
    },
}

impl CaBundleIdentity {
    fn from_path(path: &Path) -> CaFileIdentity {
        let canonical_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let (len, modified) = match std::fs::metadata(&canonical_path) {
            Ok(meta) => (Some(meta.len()), meta.modified().ok()),
            Err(_) => (None, None),
        };
        CaFileIdentity {
            canonical_path,
            len,
            modified,
        }
    }

    pub(super) fn resolve_with_env(
        ca_bundle: Option<&Path>,
        pqvcs_ca_bundle_env: Option<&OsStr>,
        ssl_cert_file_env: Option<&OsStr>,
    ) -> Self {
        if let Some(p) = ca_bundle {
            return Self::Explicit(Self::from_path(p));
        }
        if let Some(env_p) = pqvcs_ca_bundle_env.filter(|v| !v.is_empty()) {
            return Self::EnvPqvcs(Self::from_path(Path::new(env_p)));
        }
        let ssl_cert_file = ssl_cert_file_env
            .filter(|v| !v.is_empty())
            .map(|p| Self::from_path(Path::new(p)));
        Self::SystemDefault { ssl_cert_file }
    }

    pub(super) fn resolve(ca_bundle: Option<&Path>) -> Self {
        let pqvcs_env = std::env::var_os(PQVCS_CA_BUNDLE_ENV);
        let ssl_env = std::env::var_os("SSL_CERT_FILE");
        Self::resolve_with_env(ca_bundle, pqvcs_env.as_deref(), ssl_env.as_deref())
    }
}

/// Normalizes a Rekor `/api/v1/log/publicKey` URL so equivalent URLs (host case,
/// explicit `:443`, surrounding whitespace) share a single cache entry.
pub(super) fn normalize_pubkey_url(url: &str) -> String {
    if let Ok(parsed) = HttpsUrl::parse(url) {
        let host = parsed.host.to_ascii_lowercase();
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        if parsed.port == 443 {
            format!("https://{host_fmt}{}", parsed.path_and_query)
        } else {
            format!(
                "https://{host_fmt}:{}{}",
                parsed.port, parsed.path_and_query
            )
        }
    } else {
        url.trim().to_owned()
    }
}

/// Cache key combining the normalized `/api/v1/log/publicKey` URL and CA bundle identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct RekorPubkeyCacheKey {
    pubkey_url: String,
    ca_bundle: CaBundleIdentity,
}

impl RekorPubkeyCacheKey {
    pub(super) fn new(pubkey_url: &str, ca_bundle: CaBundleIdentity) -> Self {
        Self {
            pubkey_url: normalize_pubkey_url(pubkey_url),
            ca_bundle,
        }
    }
}

/// Thread-safe, bounded Rekor public key cache with single-flight miss coordination.
///
/// Lock hierarchy is strictly `in_flight` -> `entries.read()`. Write locks on
/// `entries` are always released before acquiring `in_flight` to prevent deadlocks.
#[derive(Debug, Default)]
pub(super) struct RekorPubkeyCache {
    entries: RwLock<HashMap<RekorPubkeyCacheKey, String>>,
    in_flight: Mutex<HashSet<RekorPubkeyCacheKey>>,
    notify: Condvar,
}

/// RAII guard that removes an in-flight key and wakes waiting threads on drop,
/// ensuring error and panic safety.
struct InFlightGuard<'a> {
    cache: &'a RekorPubkeyCache,
    key: RekorPubkeyCacheKey,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .cache
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.remove(&self.key);
        self.cache.notify.notify_all();
    }
}

impl RekorPubkeyCache {
    fn get_cached(&self, key: &RekorPubkeyCacheKey) -> Option<String> {
        let guard = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    /// Returns `(pubkey_hex, from_cache)`.
    ///
    /// On a miss, coordinates single-flight execution of `fetch_pem`, parses
    /// the PEM payload, and caches the hex-encoded public key only on success.
    /// Failed fetches and invalid PEM payloads are never cached.
    pub(super) fn get_or_fetch<F>(
        &self,
        key: RekorPubkeyCacheKey,
        fetch_pem: F,
    ) -> Result<(String, bool), ToolError>
    where
        F: FnOnce() -> Result<String, ToolError>,
    {
        if let Some(hex_key) = self.get_cached(&key) {
            return Ok((hex_key, true));
        }

        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(hex_key) = self.get_cached(&key) {
                return Ok((hex_key, true));
            }
            if in_flight.contains(&key) {
                in_flight = self
                    .notify
                    .wait(in_flight)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            in_flight.insert(key.clone());
            break;
        }
        drop(in_flight);

        let _guard = InFlightGuard {
            cache: self,
            key: key.clone(),
        };
        let pubkey_pem = fetch_pem()?;
        let pubkey_bytes =
            parse_rekor_public_key_pem(&pubkey_pem).map_err(ToolError::TlogVerification)?;
        let pubkey_hex = hex::encode(pubkey_bytes);
        {
            let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
            if !entries.contains_key(&key) && entries.len() >= MAX_REKOR_PUBKEY_CACHE_ENTRIES {
                entries.clear();
            }
            entries.insert(key, pubkey_hex.clone());
        }
        Ok((pubkey_hex, false))
    }

    /// Evicts `key` only if the currently cached hex value still equals `expected_hex`,
    /// avoiding clobbering a newer key already refreshed by another worker.
    pub(super) fn evict_if_matches(&self, key: &RekorPubkeyCacheKey, expected_hex: &str) {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        if entries.get(key).map(String::as_str) == Some(expected_hex) {
            entries.remove(key);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

static REKOR_PUBKEY_CACHE: OnceLock<RekorPubkeyCache> = OnceLock::new();

pub(super) fn global_rekor_pubkey_cache() -> &'static RekorPubkeyCache {
    REKOR_PUBKEY_CACHE.get_or_init(RekorPubkeyCache::default)
}

fn is_rekor_key_mismatch_error(err: &ToolError) -> bool {
    let ToolError::TlogVerification(msg) = err else {
        return false;
    };
    msg.contains("logID does not match")
        || msg.contains("log_id does not match")
        || msg.contains("checkpoint signature verification failed")
        || msg.contains("signed_entry_timestamp signature verification failed")
}

fn convert_and_verify_with_hex_key(
    resp_json: &str,
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    pubkey_hex: &str,
) -> Result<(String, VerifiedTlogProof), ToolError> {
    let pubkey_bytes = hex::decode(pubkey_hex).map_err(|_| {
        ToolError::TlogVerification("invalid cached Rekor public key hex".to_owned())
    })?;
    let (proof_json, parsed_proof) =
        convert_rekor_response_to_proof(resp_json, &statement_id.to_string(), &pubkey_bytes)?;
    let verified = verify_rekor_proof_parsed(
        &parsed_proof,
        statement_bytes,
        statement_id,
        None,
        None,
        false,
        None,
    )?;
    Ok((proof_json, verified))
}

/// Resolves the Rekor public key via `cache`, converts and verifies the entry
/// response, and on a cached-key `logID` or checkpoint/SET signature mismatch
/// evicts that stale entry and retries once with a fresh fetch.
pub(super) fn verify_rekor_submission_with_cache<F>(
    cache: &RekorPubkeyCache,
    cache_key: RekorPubkeyCacheKey,
    resp_json: &str,
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    mut fetch_pem: F,
) -> Result<(String, VerifiedTlogProof), ToolError>
where
    F: FnMut() -> Result<String, ToolError>,
{
    let (pubkey_hex, from_cache) = cache.get_or_fetch(cache_key.clone(), &mut fetch_pem)?;
    match convert_and_verify_with_hex_key(resp_json, statement_bytes, statement_id, &pubkey_hex) {
        Ok(res) => Ok(res),
        Err(err) if from_cache && is_rekor_key_mismatch_error(&err) => {
            cache.evict_if_matches(&cache_key, &pubkey_hex);
            let (fresh_hex, _) = cache.get_or_fetch(cache_key, fetch_pem)?;
            convert_and_verify_with_hex_key(resp_json, statement_bytes, statement_id, &fresh_hex)
        }
        Err(err) => Err(err),
    }
}
