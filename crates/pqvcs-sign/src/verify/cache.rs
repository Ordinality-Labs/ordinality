//! Batch-scoped, thread-safe, verified-only caches for `VerifyContext`.
//!
//! Coordinates concurrent misses on the same transparency log checkpoint or
//! OIDC attestation content + policy digest using single-flight synchronization
//! over `std::sync` primitives (`RwLock`, `Mutex`, `Condvar`, `Arc`) with zero
//! external dependencies. Failed verifications are never cached.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use pqvcs_kernel::crypto::{KeyId, SigAlgorithm};
use pqvcs_kernel::hash::HashAlgorithm;

use crate::oidc::{JwksResolver, VerifiedOidcAttestation};
use crate::rfc3161::TrustedTsaKeys;

/// Domain tag for canonical transparency log checkpoint cache keys.
const CHECKPOINT_CACHE_KEY_TAG: &[u8] = b"pqvcs/tlog-checkpoint-cache-key/v1\0";
/// Domain tag for canonical Rekor checkpoint cache keys.
const REKOR_CHECKPOINT_CACHE_KEY_TAG: &[u8] = b"pqvcs/rekor-checkpoint-cache-key/v1\0";
/// Domain tag for canonical OIDC attestation cache keys.
const OIDC_ATTESTATION_CACHE_KEY_TAG: &[u8] = b"pqvcs/oidc-attestation-cache-key/v1\0";

/// Canonical SHA-384 digest identifying a signed transparency log checkpoint.
///
/// Commits to all signed checkpoint fields (`origin`, `tree_size`, `hash_alg`,
/// `root_hash`, `checkpoint_time_ms`) as well as the checkpoint's operator
/// identity and signature (`log_key_id`, `log_alg`, `log_pk_bytes`,
/// `cp_sig_bytes`) using length-prefixed framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CheckpointCacheKey([u8; 48]);

impl CheckpointCacheKey {
    /// Computes the canonical SHA-384 cache key for a transparency log
    /// checkpoint.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compute(
        origin: &str,
        tree_size: u64,
        hash_alg: HashAlgorithm,
        root_hash: &[u8],
        checkpoint_time_ms: u64,
        log_key_id: &KeyId,
        log_alg: SigAlgorithm,
        log_pk_bytes: &[u8],
        cp_sig_bytes: &[u8],
    ) -> Self {
        let origin_bytes = origin.as_bytes();
        let hash_alg_bytes = hash_alg.name().as_bytes();
        let log_alg_bytes = log_alg.id();
        let origin_len = len_be(origin_bytes);
        let tree_size_be = tree_size.to_be_bytes();
        let hash_alg_len = len_be(hash_alg_bytes);
        let root_hash_len = len_be(root_hash);
        let checkpoint_time_be = checkpoint_time_ms.to_be_bytes();
        let log_alg_len = len_be(log_alg_bytes);
        let log_pk_len = len_be(log_pk_bytes);
        let cp_sig_len = len_be(cp_sig_bytes);

        let digest = HashAlgorithm::Sha384.digest_slices(&[
            CHECKPOINT_CACHE_KEY_TAG,
            &origin_len,
            origin_bytes,
            &tree_size_be,
            &hash_alg_len,
            hash_alg_bytes,
            &root_hash_len,
            root_hash,
            &checkpoint_time_be,
            log_key_id.as_bytes(),
            &log_alg_len,
            log_alg_bytes,
            &log_pk_len,
            log_pk_bytes,
            &cp_sig_len,
            cp_sig_bytes,
        ]);
        let mut out = [0u8; 48];
        if let Some(src) = digest.get(..48) {
            out.copy_from_slice(src);
        }
        Self(out)
    }
}

/// Canonical SHA-384 digest identifying a Sigstore Rekor signed checkpoint note
/// and the public key used to verify it.
///
/// Commits to `log_id`, `tree_size`, `root_hash`, the full signed `note_body`,
/// all checkpoint signature entries (signer name and raw signature bytes
/// including the 4-byte key hint), and the checkpoint public key bytes using
/// length-prefixed framing under a distinct domain tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RekorCheckpointCacheKey([u8; 48]);

impl RekorCheckpointCacheKey {
    /// Computes the canonical SHA-384 cache key for a Rekor signed checkpoint.
    pub(crate) fn compute(
        log_id: &str,
        tree_size: u64,
        root_hash: &[u8],
        note_body: &str,
        signatures: &[(String, Vec<u8>)],
        pk_bytes: &[u8],
    ) -> Self {
        let log_id_bytes = log_id.as_bytes();
        let note_body_bytes = note_body.as_bytes();
        let mut buf = Vec::with_capacity(
            REKOR_CHECKPOINT_CACHE_KEY_TAG
                .len()
                .saturating_add(log_id_bytes.len())
                .saturating_add(root_hash.len())
                .saturating_add(note_body_bytes.len())
                .saturating_add(pk_bytes.len())
                .saturating_add(signatures.len().saturating_mul(96))
                .saturating_add(64),
        );
        buf.extend_from_slice(REKOR_CHECKPOINT_CACHE_KEY_TAG);
        buf.extend_from_slice(&len_be(log_id_bytes));
        buf.extend_from_slice(log_id_bytes);
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(&len_be(root_hash));
        buf.extend_from_slice(root_hash);
        buf.extend_from_slice(&len_be(note_body_bytes));
        buf.extend_from_slice(note_body_bytes);
        buf.extend_from_slice(&len_be(pk_bytes));
        buf.extend_from_slice(pk_bytes);
        buf.extend_from_slice(&(signatures.len() as u64).to_be_bytes());
        for (name, sig_bytes) in signatures {
            let name_bytes = name.as_bytes();
            buf.extend_from_slice(&len_be(name_bytes));
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(&len_be(sig_bytes));
            buf.extend_from_slice(sig_bytes);
        }

        let digest = HashAlgorithm::Sha384.digest_slices(&[&buf]);
        let mut out = [0u8; 48];
        if let Some(src) = digest.get(..48) {
            out.copy_from_slice(src);
        }
        Self(out)
    }
}

/// Canonical SHA-384 digest identifying raw OIDC attestation bytes and all
/// verification policy inputs under which they are verified.
///
/// Commits to the exact raw UTF-8 attestation bytes, normalized
/// `expected_issuer`, optional `expected_repo`, `JwksResolver` trust-root and
/// mode inputs (normalized issuer, offline/explicit-only flags, CA bundle
/// identity, cache path, and canonical loaded JWKS material), and optional
/// `TrustedTsaKeys` presence and canonical key material using length-prefixed
/// framing under a distinct domain tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct OidcAttestationCacheKey([u8; 48]);

impl OidcAttestationCacheKey {
    /// Computes the canonical SHA-384 cache key for an OIDC attestation payload
    /// and its verification policy inputs.
    pub(super) fn compute(
        raw_attestation: &[u8],
        expected_issuer: &str,
        expected_repo: Option<&str>,
        resolver: &JwksResolver,
        tsa_keys: Option<&TrustedTsaKeys>,
    ) -> Self {
        let normalized_issuer = expected_issuer.trim_end_matches('/').as_bytes();
        let raw_len = len_be(raw_attestation);
        let mut policy_buf = Vec::with_capacity(
            normalized_issuer
                .len()
                .saturating_add(expected_repo.map_or(0, str::len))
                .saturating_add(256),
        );
        push_len_prefixed(&mut policy_buf, normalized_issuer);
        push_opt_len_prefixed(&mut policy_buf, expected_repo.map(str::as_bytes));
        resolver.append_policy_key_bytes(&mut policy_buf);
        match tsa_keys {
            Some(keys) => {
                policy_buf.push(1);
                keys.append_policy_key_bytes(&mut policy_buf);
            }
            None => policy_buf.push(0),
        }

        let digest = HashAlgorithm::Sha384.digest_slices(&[
            OIDC_ATTESTATION_CACHE_KEY_TAG,
            &raw_len,
            raw_attestation,
            &policy_buf,
        ]);
        let mut out = [0u8; 48];
        if let Some(src) = digest.get(..48) {
            out.copy_from_slice(src);
        }
        Self(out)
    }
}

fn len_be(bytes: &[u8]) -> [u8; 8] {
    (bytes.len() as u64).to_be_bytes()
}

pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&len_be(bytes));
    out.extend_from_slice(bytes);
}

pub(crate) fn push_opt_len_prefixed(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(b) => {
            out.push(1);
            push_len_prefixed(out, b);
        }
        None => out.push(0),
    }
}

/// Thread-safe, verified-only cache with single-flight miss coordination.
///
/// Lock hierarchy is strictly `in_flight` -> `verified.read()`. Write locks on
/// `verified` are always released before acquiring `in_flight` to prevent
/// deadlocks.
#[derive(Debug)]
struct SingleFlightCache<K, V> {
    verified: RwLock<HashMap<K, V>>,
    in_flight: Mutex<HashSet<K>>,
    notify: Condvar,
}

impl<K, V> Default for SingleFlightCache<K, V> {
    fn default() -> Self {
        Self {
            verified: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashSet::new()),
            notify: Condvar::new(),
        }
    }
}

/// RAII guard that removes an in-flight key and wakes waiting workers on drop,
/// ensuring panic and error safety.
struct InFlightGuard<'a, K: Eq + Hash, V> {
    cache: &'a SingleFlightCache<K, V>,
    key: K,
}

impl<K: Eq + Hash, V> Drop for InFlightGuard<'_, K, V> {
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

impl<K, V> SingleFlightCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn get_verified(&self, key: &K) -> Option<V> {
        let guard = self.verified.read().unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    /// Returns a cached verified value for `key` if present, or coordinates
    /// single-flight execution of `verify` on a miss.
    ///
    /// Inserts into the cache only when `verify` returns `Ok(val)`. If `verify`
    /// returns `Err(e)`, nothing is cached and waiting threads wake up to run
    /// their own verification.
    fn get_or_verify<E, F>(&self, key: K, verify: F) -> Result<V, E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        if let Some(val) = self.get_verified(&key) {
            return Ok(val);
        }

        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(val) = self.get_verified(&key) {
                return Ok(val);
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
        let value = verify()?;
        {
            let mut verified = self
                .verified
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            verified.insert(key, value.clone());
        }
        Ok(value)
    }
}

/// Batch-scoped cache held by [`super::VerifyContext`] for verified
/// transparency log checkpoints and verified OIDC attestations.
#[derive(Debug, Default)]
pub(crate) struct BatchVerifyCache {
    checkpoints: SingleFlightCache<CheckpointCacheKey, ()>,
    rekor_checkpoints: SingleFlightCache<RekorCheckpointCacheKey, ()>,
    oidc_attestations: SingleFlightCache<OidcAttestationCacheKey, Arc<VerifiedOidcAttestation>>,
    #[cfg(test)]
    tlog_checkpoint_verifications: AtomicUsize,
    #[cfg(test)]
    rekor_checkpoint_verifications: AtomicUsize,
    #[cfg(test)]
    oidc_attestation_verifications: AtomicUsize,
}

impl BatchVerifyCache {
    /// Returns `true` if `key` has already been cryptographically verified in
    /// this batch.
    pub(crate) fn contains_checkpoint(&self, key: &CheckpointCacheKey) -> bool {
        self.checkpoints.get_verified(key).is_some()
    }

    /// Coordinates single-flight verification of a transparency log checkpoint.
    ///
    /// `verify` is invoked only on a cache miss and only by one leader thread
    /// per unique `key`. `key` is cached only when `verify` returns `Ok(())`.
    pub(crate) fn get_or_verify_checkpoint<E, F>(
        &self,
        key: CheckpointCacheKey,
        verify: F,
    ) -> Result<(), E>
    where
        F: FnOnce() -> Result<(), E>,
    {
        self.checkpoints.get_or_verify(key, || {
            #[cfg(test)]
            self.tlog_checkpoint_verifications
                .fetch_add(1, Ordering::Relaxed);
            verify()
        })
    }

    /// Returns `true` if `key` has already been cryptographically verified in
    /// this batch.
    #[cfg(test)]
    pub(crate) fn contains_rekor_checkpoint(&self, key: &RekorCheckpointCacheKey) -> bool {
        self.rekor_checkpoints.get_verified(key).is_some()
    }

    /// Coordinates single-flight verification of a Sigstore Rekor checkpoint
    /// signature.
    ///
    /// `verify` is invoked only on a cache miss and only by one leader thread
    /// per unique `key`. `key` is cached only when `verify` returns `Ok(())`.
    pub(crate) fn get_or_verify_rekor_checkpoint<E, F>(
        &self,
        key: RekorCheckpointCacheKey,
        verify: F,
    ) -> Result<(), E>
    where
        F: FnOnce() -> Result<(), E>,
    {
        self.rekor_checkpoints.get_or_verify(key, || {
            #[cfg(test)]
            self.rekor_checkpoint_verifications
                .fetch_add(1, Ordering::Relaxed);
            verify()
        })
    }

    /// Returns `true` if `key` has already been cryptographically verified in
    /// this batch.
    #[cfg(test)]
    pub(super) fn contains_oidc_attestation(&self, key: &OidcAttestationCacheKey) -> bool {
        self.oidc_attestations.get_verified(key).is_some()
    }

    /// Coordinates single-flight verification of an OIDC attestation keyed by
    /// its canonical content and policy digest within this batch invocation.
    ///
    /// `verify` is invoked only on a cache miss and only by one leader thread
    /// per unique `key`. The resulting attestation is cached only when
    /// `verify` returns `Ok(...)`.
    pub(super) fn get_or_verify_oidc<E, F>(
        &self,
        key: OidcAttestationCacheKey,
        verify: F,
    ) -> Result<Arc<VerifiedOidcAttestation>, E>
    where
        F: FnOnce() -> Result<VerifiedOidcAttestation, E>,
    {
        self.oidc_attestations.get_or_verify(key, || {
            #[cfg(test)]
            self.oidc_attestation_verifications
                .fetch_add(1, Ordering::Relaxed);
            verify().map(Arc::new)
        })
    }

    /// Number of times transparency log checkpoint signature verification ran
    /// on cache misses in this batch.
    #[cfg(test)]
    pub(crate) fn tlog_checkpoint_verifications(&self) -> usize {
        self.tlog_checkpoint_verifications.load(Ordering::Relaxed)
    }

    /// Number of times Rekor checkpoint signature verification ran on cache
    /// misses in this batch.
    #[cfg(test)]
    pub(crate) fn rekor_checkpoint_verifications(&self) -> usize {
        self.rekor_checkpoint_verifications.load(Ordering::Relaxed)
    }

    /// Number of times OIDC attestation verification ran on cache misses in
    /// this batch.
    #[cfg(test)]
    pub(crate) fn oidc_attestation_verifications(&self) -> usize {
        self.oidc_attestation_verifications.load(Ordering::Relaxed)
    }
}
