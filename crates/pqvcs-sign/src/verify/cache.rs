//! Batch-scoped, thread-safe, verified-only caches for `VerifyContext`.
//!
//! Coordinates concurrent misses on the same transparency log checkpoint or
//! OIDC attestation path using single-flight synchronization over `std::sync`
//! primitives (`RwLock`, `Mutex`, `Condvar`, `Arc`) with zero external
//! dependencies. Failed verifications are never cached.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};

use pqvcs_kernel::crypto::{KeyId, SigAlgorithm};
use pqvcs_kernel::hash::HashAlgorithm;

use crate::oidc::VerifiedOidcAttestation;

/// Domain tag for canonical transparency log checkpoint cache keys.
const CHECKPOINT_CACHE_KEY_TAG: &[u8] = b"pqvcs/tlog-checkpoint-cache-key/v1\0";

/// Canonical SHA-384 digest identifying a signed transparency log checkpoint.
///
/// Commits to all signed checkpoint fields (`origin`, `tree_size`, `hash_alg`,
/// `root_hash`, `checkpoint_time_ms`) as well as the checkpoint's operator
/// identity and signature (`log_key_id`, `log_alg`, `log_pk_bytes`,
/// `cp_sig_bytes`) using length-prefixed framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CheckpointCacheKey([u8; 48]);

impl CheckpointCacheKey {
    /// Computes the canonical SHA-384 cache key for a transparency log
    /// checkpoint.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn compute(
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

fn len_be(bytes: &[u8]) -> [u8; 8] {
    (bytes.len() as u64).to_be_bytes()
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
#[doc(hidden)]
pub struct BatchVerifyCache {
    checkpoints: SingleFlightCache<CheckpointCacheKey, ()>,
    oidc_attestations: SingleFlightCache<PathBuf, Arc<VerifiedOidcAttestation>>,
    #[cfg(debug_assertions)]
    tlog_checkpoint_verifications: AtomicUsize,
    #[cfg(debug_assertions)]
    oidc_attestation_verifications: AtomicUsize,
}

impl BatchVerifyCache {
    /// Returns `true` if `key` has already been cryptographically verified in
    /// this batch.
    #[doc(hidden)]
    pub fn contains_checkpoint(&self, key: &CheckpointCacheKey) -> bool {
        self.checkpoints.get_verified(key).is_some()
    }

    /// Coordinates single-flight verification of a transparency log checkpoint.
    ///
    /// `verify` is invoked only on a cache miss and only by one leader thread
    /// per unique `key`. `key` is cached only when `verify` returns `Ok(())`.
    #[doc(hidden)]
    pub fn get_or_verify_checkpoint<E, F>(
        &self,
        key: CheckpointCacheKey,
        verify: F,
    ) -> Result<(), E>
    where
        F: FnOnce() -> Result<(), E>,
    {
        self.checkpoints.get_or_verify(key, || {
            #[cfg(debug_assertions)]
            self.tlog_checkpoint_verifications
                .fetch_add(1, Ordering::Relaxed);
            verify()
        })
    }

    /// Coordinates single-flight verification of an OIDC attestation file keyed
    /// by its resolved path within this batch invocation.
    ///
    /// `verify` is invoked only on a cache miss and only by one leader thread
    /// per unique `path`. The resulting attestation is cached only when
    /// `verify` returns `Ok(...)`.
    pub(crate) fn get_or_verify_oidc<E, F>(
        &self,
        path: &Path,
        verify: F,
    ) -> Result<Arc<VerifiedOidcAttestation>, E>
    where
        F: FnOnce() -> Result<VerifiedOidcAttestation, E>,
    {
        self.oidc_attestations
            .get_or_verify(path.to_path_buf(), || {
                #[cfg(debug_assertions)]
                self.oidc_attestation_verifications
                    .fetch_add(1, Ordering::Relaxed);
                verify().map(Arc::new)
            })
    }

    /// Number of times transparency log checkpoint signature verification ran
    /// on cache misses in this batch.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn tlog_checkpoint_verifications(&self) -> usize {
        self.tlog_checkpoint_verifications.load(Ordering::Relaxed)
    }

    /// Number of times OIDC attestation verification ran on cache misses in
    /// this batch.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn oidc_attestation_verifications(&self) -> usize {
        self.oidc_attestation_verifications.load(Ordering::Relaxed)
    }
}
