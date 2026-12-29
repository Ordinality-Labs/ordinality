//! The disposable store of a rehearsal: an in-memory overlay with a byte cap.
//!
//! Every new object lives only in memory. Nothing here calls `persist`, so
//! dropping the store is the whole cleanup, on success, error or interrupt.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::overlay::ScanOverlayStore;

/// Default cap on new object bytes held in memory (1 GiB).
pub const DEFAULT_CAP_BYTES: u64 = 1 << 30;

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
}

impl ObjectStore for CappedStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        if self.hit.get() {
            return Err(KernelError::InvalidParams(CAP_MESSAGE));
        }
        let id = self.inner.put(encoded)?;
        if self.seen.borrow_mut().insert(id.clone()) {
            let len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
            let used = self.used.get().saturating_add(len);
            self.used.set(used);
            if used > self.cap {
                self.hit.set(true);
                return Err(KernelError::InvalidParams(CAP_MESSAGE));
            }
        }
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}
