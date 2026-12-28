//! Batch-scoped, thread-safe, single-flight cache for Rekor public keys.
//!
//! Coordinates concurrent misses and key-rotation refreshes per normalized
//! `(base_url, ca_bundle)` using `std::sync` primitives (`RwLock`, `Mutex`,
//! `Condvar`, `Arc`) with zero external dependencies. Failed HTTP fetches,
//! malformed PEM keys, and keys that fail proof verification are never cached.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use pqvcs_kernel::crypto::jws::sha256_digest;

use crate::base64::decode_standard_whitespace;

use super::{rekor_spki_der, REKOR_ALG_ECDSA_P256, REKOR_ALG_ED25519};

/// DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 keys (RFC 8410).
pub(super) const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// DER SubjectPublicKeyInfo prefix for 65-byte uncompressed ECDSA P-256 keys (RFC 5480).
pub(super) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Returns the canonical `checkpoint_key_algorithm` name for raw Rekor public key bytes.
pub(crate) fn rekor_key_algorithm_for_bytes(pk_bytes: &[u8]) -> Result<&'static str, String> {
    if pk_bytes.len() == 32 {
        Ok(REKOR_ALG_ED25519)
    } else if pk_bytes.len() == 65 && pk_bytes.first() == Some(&0x04) {
        Ok(REKOR_ALG_ECDSA_P256)
    } else {
        Err(
            "unsupported Rekor checkpoint_public_key format (expected 32-byte Ed25519 or 65-byte uncompressed P-256 key)"
                .to_owned(),
        )
    }
}

/// Validates that `checkpoint_key_algorithm` is supported and matches `pk_bytes`.
pub(super) fn validate_rekor_public_key(algorithm: &str, pk_bytes: &[u8]) -> Result<(), String> {
    match algorithm {
        REKOR_ALG_ED25519 if pk_bytes.len() == 32 => Ok(()),
        REKOR_ALG_ECDSA_P256 if pk_bytes.len() == 65 && pk_bytes.first() == Some(&0x04) => Ok(()),
        REKOR_ALG_ED25519 | REKOR_ALG_ECDSA_P256 => Err(format!(
            "Rekor checkpoint_public_key length/format does not match checkpoint_key_algorithm '{algorithm}'"
        )),
        other => Err(format!(
            "unsupported Rekor checkpoint_key_algorithm '{other}' (expected 'ed25519' or 'ecdsa-p256')"
        )),
    }
}

/// Computes the standard Rekor v1 `logID` (`hex(SHA-256(DER_SPKI(pk_bytes)))`).
pub(crate) fn rekor_log_id_for_public_key(pk_bytes: &[u8]) -> Result<String, String> {
    let spki = rekor_spki_der(pk_bytes)?;
    Ok(hex::encode(sha256_digest(&spki)))
}

/// Decodes a PEM `PUBLIC KEY` (DER SPKI) from Rekor's `/api/v1/log/publicKey`
/// endpoint into raw Ed25519 (32 bytes) or uncompressed ECDSA P-256 (65 bytes) key bytes.
pub(crate) fn parse_rekor_public_key_pem(pem: &str) -> Result<Vec<u8>, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PUBLIC KEY-----" {
            in_block = true;
            b64.clear();
            continue;
        }
        if trimmed == "-----END PUBLIC KEY-----" && in_block {
            let der = decode_standard_whitespace(&b64)
                .map_err(|e| format!("invalid Rekor public key PEM base64: {e}"))?;
            if let Some(raw) = der.strip_prefix(&ED25519_SPKI_PREFIX)
                && raw.len() == 32
            {
                return Ok(raw.to_vec());
            }
            if let Some(raw) = der.strip_prefix(&P256_SPKI_PREFIX)
                && raw.len() == 65
                && raw.first() == Some(&0x04)
            {
                return Ok(raw.to_vec());
            }
            return Err(
                "unsupported Rekor public key SPKI (expected Ed25519 or uncompressed P-256)"
                    .to_owned(),
            );
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    Err("Rekor public key response missing PEM PUBLIC KEY block".to_owned())
}

/// Normalizes a Rekor transparency log URL to its base endpoint (trimming
/// whitespace, trailing slashes, and any `/api/v1/log/entries` suffix).
pub(crate) fn normalize_rekor_base_url(tlog_url: &str) -> &str {
    let trimmed = tlog_url.trim().trim_end_matches('/');
    trimmed
        .strip_suffix("/api/v1/log/entries")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
}

/// Normalized cache key identifying a Rekor server endpoint and TLS trust root.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RekorKeyCacheKey {
    base_url: String,
    ca_bundle: Option<PathBuf>,
}

impl RekorKeyCacheKey {
    /// Builds a normalized cache key from a Rekor URL and optional CA bundle path.
    pub(crate) fn new(tlog_url: &str, ca_bundle: Option<&Path>) -> Self {
        let base_url = normalize_rekor_base_url(tlog_url).to_owned();
        let ca_bundle =
            ca_bundle.map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
        Self {
            base_url,
            ca_bundle,
        }
    }
}

/// Parsed and validated Rekor checkpoint public key and derived metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedRekorPublicKey {
    /// Raw public key bytes (32-byte Ed25519 or 65-byte uncompressed P-256).
    pub(crate) raw_bytes: Vec<u8>,
    /// Lowercase hex encoding of `raw_bytes`.
    pub(crate) hex: String,
    /// Derived Rekor v1 `logID` (`hex(SHA-256(DER_SPKI(raw_bytes)))`).
    pub(crate) log_id: String,
    /// Canonical `checkpoint_key_algorithm` identifier (`ed25519` or `ecdsa-p256`).
    pub(crate) algorithm: &'static str,
}

impl CachedRekorPublicKey {
    /// Parses a PEM `PUBLIC KEY` from `/api/v1/log/publicKey` and derives its
    /// algorithm, hex encoding, and `log_id`.
    pub(crate) fn from_pem(pem: &str) -> Result<Self, String> {
        let raw_bytes = parse_rekor_public_key_pem(pem)?;
        Self::from_raw_bytes(raw_bytes)
    }

    /// Validates raw Rekor public key bytes and derives its algorithm, hex
    /// encoding, and `log_id`.
    pub(crate) fn from_raw_bytes(raw_bytes: Vec<u8>) -> Result<Self, String> {
        let algorithm = rekor_key_algorithm_for_bytes(&raw_bytes)?;
        let log_id = rekor_log_id_for_public_key(&raw_bytes)?;
        let hex = hex::encode(&raw_bytes);
        Ok(Self {
            raw_bytes,
            hex,
            log_id,
            algorithm,
        })
    }
}

/// Thread-safe, single-flight cache for Rekor public keys scoped to a single
/// signing batch.
///
/// Lock hierarchy is strictly `in_flight` -> `cached.read()`. Write locks on
/// `cached` are always acquired and released without holding `in_flight`, and
/// neither lock is held while executing `fetch` or `verify`.
#[derive(Debug, Default)]
pub(crate) struct RekorPublicKeyCache {
    cached: RwLock<HashMap<RekorKeyCacheKey, Arc<CachedRekorPublicKey>>>,
    in_flight: Mutex<HashSet<RekorKeyCacheKey>>,
    notify: Condvar,
}

/// RAII guard that removes an in-flight cache key and wakes waiting workers on
/// drop, guaranteeing panic and error safety.
struct InFlightGuard<'a> {
    cache: &'a RekorPublicKeyCache,
    key: RekorKeyCacheKey,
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

impl RekorPublicKeyCache {
    fn get_cached(&self, key: &RekorKeyCacheKey) -> Option<Arc<CachedRekorPublicKey>> {
        let guard = self.cached.read().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    #[cfg(test)]
    pub(crate) fn cached_key(&self, key: &RekorKeyCacheKey) -> Option<Arc<CachedRekorPublicKey>> {
        self.get_cached(key)
    }

    fn insert_cached(&self, key: RekorKeyCacheKey, value: Arc<CachedRekorPublicKey>) {
        let mut guard = self.cached.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert(key, value);
    }

    /// Resolves the Rekor public key for `cache_key` and verifies an entry with
    /// `entry_log_id`, coalescing concurrent cold-cache fetches and refreshing
    /// once on `log_id` mismatch or verification failure.
    ///
    /// - Cold cache: one leader runs `fetch()` + `verify(fresh_key)` while peer
    ///   workers wait on the single-flight slot. The key is cached only if both
    ///   `fetch` and `verify` succeed.
    /// - Warm cache: if `cached.log_id` matches `entry_log_id` (case-insensitive)
    ///   and `verify(&cached)` succeeds, returns immediately without calling
    ///   `fetch`.
    /// - Rotation / stale key: if `cached.log_id` mismatches or `verify(&cached)`
    ///   fails, coordinates one fresh `fetch()` + `verify(fresh_key)` and replaces
    ///   the cached entry only if verification succeeds.
    pub(crate) fn resolve_and_verify<T, E, Fetch, Verify>(
        &self,
        cache_key: RekorKeyCacheKey,
        entry_log_id: &str,
        mut fetch: Fetch,
        mut verify: Verify,
    ) -> Result<T, E>
    where
        Fetch: FnMut() -> Result<CachedRekorPublicKey, E>,
        Verify: FnMut(&CachedRekorPublicKey) -> Result<T, E>,
    {
        // Step 1: Fast path on warm cache, or single-flight initialization on cold cache.
        let stale_key = if let Some(existing) = self.get_cached(&cache_key) {
            if existing.log_id.eq_ignore_ascii_case(entry_log_id)
                && let Ok(out) = verify(&existing)
            {
                return Ok(out);
            }
            existing
        } else {
            let mut in_flight = self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let existing_after_wait = loop {
                if let Some(existing) = self.get_cached(&cache_key) {
                    break Some(existing);
                }
                if in_flight.contains(&cache_key) {
                    in_flight = self
                        .notify
                        .wait(in_flight)
                        .unwrap_or_else(PoisonError::into_inner);
                    continue;
                }
                in_flight.insert(cache_key.clone());
                break None;
            };
            drop(in_flight);

            match existing_after_wait {
                None => {
                    // We are the cold-cache leader: fetch and verify once; cache only on success.
                    let _guard = InFlightGuard {
                        cache: self,
                        key: cache_key.clone(),
                    };
                    let fresh = Arc::new(fetch()?);
                    let out = verify(&fresh)?;
                    self.insert_cached(cache_key, fresh);
                    return Ok(out);
                }
                Some(existing) => {
                    if existing.log_id.eq_ignore_ascii_case(entry_log_id)
                        && let Ok(out) = verify(&existing)
                    {
                        return Ok(out);
                    }
                    existing
                }
            }
        };

        // Step 2: Warm-cache entry mismatched log_id or failed verification.
        // Coordinate at most one fresh fetch, reusing a concurrent peer's refresh if it already
        // replaced `stale_key` with a different verified key.
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let refreshed_by_peer = loop {
            if let Some(current) = self.get_cached(&cache_key)
                && !Arc::ptr_eq(&current, &stale_key)
                && current.as_ref() != stale_key.as_ref()
            {
                break Some(current);
            }
            if in_flight.contains(&cache_key) {
                in_flight = self
                    .notify
                    .wait(in_flight)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            in_flight.insert(cache_key.clone());
            break None;
        };
        drop(in_flight);

        if let Some(peer_key) = refreshed_by_peer {
            if peer_key.log_id.eq_ignore_ascii_case(entry_log_id)
                && let Ok(out) = verify(&peer_key)
            {
                return Ok(out);
            }
            // Peer refreshed to a key that still doesn't verify this entry; run one fresh fetch
            // of our own and only replace the cache if verification succeeds.
            let fresh = Arc::new(fetch()?);
            let out = verify(&fresh)?;
            self.insert_cached(cache_key, fresh);
            return Ok(out);
        }

        let _guard = InFlightGuard {
            cache: self,
            key: cache_key.clone(),
        };
        let fresh = Arc::new(fetch()?);
        let out = verify(&fresh)?;
        self.insert_cached(cache_key, fresh);
        Ok(out)
    }
}
