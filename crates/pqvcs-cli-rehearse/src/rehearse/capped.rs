//! The disposable store of a rehearsal: an in-memory overlay with a byte cap.
//!
//! Every new object lives only in memory. Nothing here calls `persist`, so
//! dropping the store is the whole cleanup, on success, error or interrupt.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

use crate::wc::overlay::ScanOverlayStore;

/// Default cap on new object bytes held in memory (1 GiB).
pub const DEFAULT_CAP_BYTES: u64 = 1 << 30;

/// Returns the effective rehearsal overlay byte cap.
///
/// In debug/test builds, `ORD_TEST_OVERLAY_CAP_BYTES` may override the byte cap
/// (via thread-local `test_env`) so integration tests can exercise overlay-cap
/// exhaustion without writing multi-megabyte fixture blobs. Release builds
/// ignore the variable and always return `cap_bytes` unchanged.
#[cfg(any(test, debug_assertions))]
pub(crate) fn effective_cap_bytes(cap_bytes: u64) -> u64 {
    pqvcs_cli_core::env::var("ORD_TEST_OVERLAY_CAP_BYTES")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(cap_bytes)
}

/// Returns `cap_bytes` unchanged in release builds.
#[cfg(not(any(test, debug_assertions)))]
pub(crate) const fn effective_cap_bytes(cap_bytes: u64) -> u64 {
    cap_bytes
}

const CAP_MESSAGE: &str = "rehearsal overlay cap reached";

/// Counts each distinct new object once and refuses writes past the cap.
pub(crate) struct CappedStore<'a> {
    inner: &'a ScanOverlayStore<'a>,
    cap: u64,
    used: Cell<u64>,
    seen: RefCell<HashSet<ObjectId>>,
    hit: Cell<bool>,
}

impl<'a> CappedStore<'a> {
    pub(crate) fn new(inner: &'a ScanOverlayStore<'a>, cap: u64) -> Self {
        Self {
            inner,
            cap,
            used: Cell::new(0),
            seen: RefCell::new(HashSet::new()),
            hit: Cell::new(false),
        }
    }

    /// Whether a write was refused because of the cap.
    pub(crate) fn cap_reached(&self) -> bool {
        self.hit.get()
    }

    /// Total distinct object bytes recorded by the overlay so far.
    #[cfg(test)]
    pub(crate) fn used_bytes(&self) -> u64 {
        self.used.get()
    }

    fn record_written(&self, id: &ObjectId, len: usize) -> Result<(), KernelError> {
        if self.seen.borrow_mut().insert(id.clone()) {
            let len = u64::try_from(len).unwrap_or(u64::MAX);
            let used = self.used.get().saturating_add(len);
            self.used.set(used);
            if used > self.cap {
                self.hit.set(true);
                return Err(KernelError::InvalidParams(CAP_MESSAGE));
            }
        }
        Ok(())
    }
}

impl ObjectStore for CappedStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        if self.hit.get() {
            return Err(KernelError::InvalidParams(CAP_MESSAGE));
        }
        let id = self.inner.put(encoded)?;
        self.record_written(&id, encoded.len())?;
        Ok(id)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if self.hit.get() {
            return Err(KernelError::InvalidParams(CAP_MESSAGE));
        }
        let mut ids = Vec::with_capacity(objects.len());
        for prepared in objects {
            let len = prepared.as_bytes().len();
            let id = self
                .inner
                .put_prepared_batch(vec![prepared])?
                .into_iter()
                .next()
                .ok_or(KernelError::InvalidParams(
                    "overlay returned empty batch result",
                ))?;
            self.record_written(&id, len)?;
            ids.push(id);
        }
        Ok(ids)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.inner.get_batch(ids)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

#[cfg(test)]
mod tests;
