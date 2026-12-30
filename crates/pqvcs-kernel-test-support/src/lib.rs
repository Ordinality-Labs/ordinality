//! `pqvcs-kernel-test-support`: dev-only shared `ObjectStore` test doubles for
//! `pqvcs-kernel` and CLI unit/integration tests.
//!
//! This crate is never a normal or build dependency of any workspace crate.

#![forbid(unsafe_code)]
#![allow(
    missing_docs,
    missing_debug_implementations,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-kernel-test-support is dev-only and must never be compiled into a release build"
);

use std::collections::HashMap;
use std::sync::Mutex;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

pub mod sim;

#[derive(Default)]
struct StoreCounters {
    gets: Vec<ObjectId>,
    put_ids: Vec<ObjectId>,
    put_payloads: Vec<Vec<u8>>,
    single_puts: usize,
    put_batch_sizes: Vec<usize>,
    put_prepared_batches: usize,
    put_prepared_objects: usize,
}

/// Thread-safe [`ObjectStore`] spy wrapping any owned or borrowed store `S`.
///
/// Records every `get`, `put`, `put_batch`, `put_prepared_batch`,
/// `put_prepared_batch_reclaim`, and `get_batch` call while forwarding all
/// operations to the inner store.
pub struct CountingStore<S> {
    inner: S,
    counters: Mutex<StoreCounters>,
}

impl<S> CountingStore<S> {
    /// Wraps `inner` with fresh zeroed counters.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            counters: Mutex::new(StoreCounters::default()),
        }
    }

    /// Returns a shared reference to the wrapped store without recording a call.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped store without recording a call.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreCounters> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns all [`ObjectId`]s requested via `get` (and `get_batch`) in call order.
    pub fn get_ids(&self) -> Vec<ObjectId> {
        self.lock().gets.clone()
    }

    /// Returns the total number of `get` calls recorded.
    pub fn get_count(&self) -> usize {
        self.lock().gets.len()
    }

    /// Returns how many times `id` was requested via `get`.
    pub fn get_count_for(&self, id: &ObjectId) -> usize {
        self.lock().gets.iter().filter(|seen| *seen == id).count()
    }

    /// Returns the maximum number of `get` calls recorded for any single object.
    pub fn max_gets_per_object(&self) -> usize {
        let guard = self.lock();
        let mut counts: HashMap<&ObjectId, usize> = HashMap::new();
        for id in &guard.gets {
            *counts.entry(id).or_insert(0) += 1;
        }
        counts.into_values().max().unwrap_or(0)
    }

    /// Returns all [`ObjectId`]s returned by successful `put` calls in call order.
    pub fn put_ids(&self) -> Vec<ObjectId> {
        self.lock().put_ids.clone()
    }

    /// Returns all encoded payloads passed to `put` in call order.
    pub fn put_payloads(&self) -> Vec<Vec<u8>> {
        self.lock().put_payloads.clone()
    }

    /// Returns the number of direct single-object `put` calls recorded.
    pub fn single_put_count(&self) -> usize {
        self.lock().single_puts
    }

    /// Returns the batch size of each `put_batch` call in call order.
    pub fn put_batch_sizes(&self) -> Vec<usize> {
        self.lock().put_batch_sizes.clone()
    }

    /// Returns the number of `put_prepared_batch` (or reclaim) calls recorded.
    pub fn put_prepared_batch_count(&self) -> usize {
        self.lock().put_prepared_batches
    }

    /// Returns the total number of objects passed to `put_prepared_batch` (or reclaim).
    pub fn put_prepared_object_count(&self) -> usize {
        self.lock().put_prepared_objects
    }

    /// Clears all recorded counters and call logs.
    pub fn reset(&self) {
        let mut guard = self.lock();
        guard.gets.clear();
        guard.put_ids.clear();
        guard.put_payloads.clear();
        guard.single_puts = 0;
        guard.put_batch_sizes.clear();
        guard.put_prepared_batches = 0;
        guard.put_prepared_objects = 0;
    }
}

impl CountingStore<MemoryStore> {
    /// Creates a [`CountingStore`] backed by a fresh [`MemoryStore`] using `alg`.
    pub fn memory(alg: HashAlgorithm) -> Self {
        Self::new(MemoryStore::new(alg))
    }
}

impl<S: ObjectStore> ObjectStore for CountingStore<S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        {
            let mut guard = self.lock();
            guard.single_puts += 1;
            guard.put_payloads.push(encoded.to_vec());
        }
        let id = self.inner.put(encoded)?;
        self.lock().put_ids.push(id.clone());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.lock().gets.push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.lock().put_batch_sizes.push(encoded.len());
        self.inner.put_batch(encoded)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        {
            let mut guard = self.lock();
            guard.put_prepared_batches += 1;
            guard.put_prepared_objects += objects.len();
        }
        self.inner.put_prepared_batch(objects)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        {
            let mut guard = self.lock();
            guard.put_prepared_batches += 1;
            guard.put_prepared_objects += objects.len();
        }
        self.inner.put_prepared_batch_reclaim(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        {
            let mut guard = self.lock();
            guard.gets.extend(ids.iter().map(|id| (*id).clone()));
        }
        self.inner.get_batch(ids)
    }
}
