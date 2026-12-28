//! Decoupled, slot-indexed handle pool with bounded second-chance (CLOCK) eviction.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use super::super::pack::VerifiedPackFile;

/// Per-packfile handle slot accessed directly by integer `pack_slot` index
/// from a merged index snapshot without hashing a `PathBuf` or acquiring the
/// index `RwLock`.
#[derive(Debug)]
pub(super) struct PackHandleSlot {
    pack_path: PathBuf,
    handle: RwLock<Option<Arc<VerifiedPackFile>>>,
    /// Second-chance (CLOCK) reference bit; only written when currently `false`.
    referenced: AtomicBool,
}

impl PackHandleSlot {
    fn new(pack_path: PathBuf) -> Self {
        Self {
            pack_path,
            handle: RwLock::new(None),
            referenced: AtomicBool::new(false),
        }
    }

    pub(super) fn pack_path(&self) -> &Path {
        &self.pack_path
    }

    pub(super) fn try_get_cached(&self) -> Option<Arc<VerifiedPackFile>> {
        let guard = self.handle.read().unwrap_or_else(PoisonError::into_inner);
        let pack = guard.as_ref().map(Arc::clone)?;
        if !self.referenced.load(Ordering::Relaxed) {
            self.referenced.store(true, Ordering::Relaxed);
        }
        Some(pack)
    }

    fn clear_handle(&self) -> Option<u64> {
        let mut guard = self.handle.write().unwrap_or_else(PoisonError::into_inner);
        self.referenced.store(false, Ordering::Relaxed);
        guard.take().map(|pack| pack.pack_id())
    }
}

#[derive(Debug, Default)]
struct HandlePoolInner {
    by_path: HashMap<PathBuf, Arc<PackHandleSlot>>,
    open_ring: Vec<Arc<PackHandleSlot>>,
    clock_hand: usize,
}

impl HandlePoolInner {
    fn remove_from_ring(&mut self, slot: &Arc<PackHandleSlot>) {
        if let Some(pos) = self
            .open_ring
            .iter()
            .position(|entry| Arc::ptr_eq(entry, slot))
        {
            self.open_ring.remove(pos);
            if pos < self.clock_hand {
                self.clock_hand = self.clock_hand.saturating_sub(1);
            }
            if self.open_ring.is_empty() || self.clock_hand >= self.open_ring.len() {
                self.clock_hand = 0;
            }
        }
    }

    fn evict_one_clock(&mut self) -> Option<u64> {
        let len = self.open_ring.len();
        if len == 0 {
            self.clock_hand = 0;
            return None;
        }
        if self.clock_hand >= len {
            self.clock_hand = 0;
        }

        // Bound sweeps to at most 2 * len so concurrent readers flipping bits
        // cannot starve eviction.
        let max_steps = len.saturating_mul(2);
        let mut victim_idx = self.clock_hand;
        for _ in 0..max_steps {
            let Some(candidate) = self.open_ring.get(self.clock_hand) else {
                self.clock_hand = 0;
                break;
            };
            if candidate.referenced.swap(false, Ordering::AcqRel) {
                let next = self.clock_hand.saturating_add(1);
                self.clock_hand = if next >= len { 0 } else { next };
                victim_idx = self.clock_hand;
            } else {
                victim_idx = self.clock_hand;
                break;
            }
        }

        let victim = self.open_ring.remove(victim_idx);
        if self.open_ring.is_empty() || victim_idx >= self.open_ring.len() {
            self.clock_hand = 0;
        } else {
            self.clock_hand = victim_idx;
        }
        victim.clear_handle()
    }
}

/// Decoupled, slot-indexed handle pool with bounded second-chance (CLOCK) eviction.
#[derive(Debug)]
pub(super) struct PackHandlePool {
    max_open_handles: usize,
    inner: Mutex<HandlePoolInner>,
}

impl PackHandlePool {
    pub(super) fn new(max_open_handles: usize) -> Self {
        Self {
            max_open_handles,
            inner: Mutex::new(HandlePoolInner::default()),
        }
    }

    pub(super) fn get_or_create_slots(&self, pack_paths: &[&Path]) -> Arc<[Arc<PackHandleSlot>]> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut slots = Vec::with_capacity(pack_paths.len());
        for &path in pack_paths {
            let slot = if let Some(existing) = inner.by_path.get(path) {
                Arc::clone(existing)
            } else {
                let created = Arc::new(PackHandleSlot::new(path.to_path_buf()));
                inner
                    .by_path
                    .insert(path.to_path_buf(), Arc::clone(&created));
                created
            };
            slots.push(slot);
        }
        Arc::from(slots)
    }

    pub(super) fn install_or_get(
        &self,
        slot: &Arc<PackHandleSlot>,
        opened: Arc<VerifiedPackFile>,
    ) -> (Arc<VerifiedPackFile>, Vec<u64>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = slot.try_get_cached() {
            return (existing, Vec::new());
        }

        let mut evicted_ids = Vec::new();
        while inner.open_ring.len() >= self.max_open_handles {
            if let Some(pack_id) = inner.evict_one_clock() {
                evicted_ids.push(pack_id);
            } else {
                break;
            }
        }

        {
            let mut guard = slot.handle.write().unwrap_or_else(PoisonError::into_inner);
            *guard = Some(Arc::clone(&opened));
        }
        slot.referenced.store(true, Ordering::Release);
        inner.open_ring.push(Arc::clone(slot));
        (opened, evicted_ids)
    }

    pub(super) fn evict_paths(&self, pack_paths: &[PathBuf]) -> Vec<u64> {
        let mut evicted_ids = Vec::new();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for path in pack_paths {
            if let Some(slot) = inner.by_path.remove(path) {
                inner.remove_from_ring(&slot);
                if let Some(pack_id) = slot.clear_handle() {
                    evicted_ids.push(pack_id);
                }
            }
        }
        evicted_ids
    }

    pub(super) fn evict_slot(&self, slot: &Arc<PackHandleSlot>) -> Option<u64> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.remove_from_ring(slot);
        slot.clear_handle()
    }

    pub(super) fn clear_all(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for slot in inner.open_ring.drain(..) {
            let _ = slot.clear_handle();
        }
        inner.by_path.clear();
        inner.clock_hand = 0;
    }

    pub(super) fn open_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open_ring
            .len()
    }
}
