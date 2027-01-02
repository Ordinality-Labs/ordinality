//! Bounded work queue, waitable directory completion slots, and live atomic
//! accounting shared between the parallel scan coordinator and worker threads.

use std::collections::BinaryHeap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use pqvcs_kernel::KernelError;

use crate::wc::ignore::IgnoreRules;
use crate::wc::state::WcRecord;

use super::super::dir_fd::{DirFdBudget, OwnedDirAnchor, SharedDirFd};
use super::super::helpers::DirListingEntry;
use super::{active_preread_budget, DirResult};

pub(in crate::wc::scan) fn worker_panic_kernel_err() -> KernelError {
    KernelError::Io(io::Error::other("parallel worker thread panicked"))
}

/// Waitable completion slot for one child directory or flat-directory chunk.
pub(in crate::wc::scan) struct DirSlot {
    inner: Mutex<Option<DirResult>>,
}

impl DirSlot {
    pub(in crate::wc::scan) fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    fn id(&self) -> usize {
        std::ptr::from_ref(self) as usize
    }

    /// Publishes `result` and wakes the coordinator if it is waiting on this
    /// slot.
    pub(in crate::wc::scan) fn complete(&self, result: DirResult, queue: &WorkQueue) {
        *self.inner.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
        queue.notify_slot_ready(self.id());
        #[cfg(test)]
        queue.maybe_wait_for_preread_drain();
    }

    /// Takes the completed [`DirResult`], blocking until a worker finishes it
    /// or aborts on panic.
    pub(in crate::wc::scan) fn wait_take(
        &self,
        queue: &WorkQueue,
    ) -> Result<DirResult, KernelError> {
        if let Some(res) = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            return Ok(res);
        }
        queue.wait_for_slot(self)
    }
}

pub(in crate::wc::scan) enum WorkItem {
    Dir {
        abs: PathBuf,
        anchor: OwnedDirAnchor,
        rel: Vec<u8>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        slot: Arc<DirSlot>,
    },
    Chunk {
        abs: Arc<PathBuf>,
        dir_fd: SharedDirFd,
        rel: Arc<Vec<u8>>,
        chunk_idx: usize,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        entries: Vec<DirListingEntry>,
        slot: Arc<DirSlot>,
    },
}

struct PrioritizedWorkItem(WorkItem);

impl PrioritizedWorkItem {
    fn key(&self) -> (&[u8], usize) {
        match &self.0 {
            WorkItem::Dir { rel, .. } => (rel.as_slice(), 0),
            WorkItem::Chunk { rel, chunk_idx, .. } => (rel.as_slice(), *chunk_idx),
        }
    }
}

fn cmp_lex_key(a: (&[u8], usize), b: (&[u8], usize)) -> std::cmp::Ordering {
    a.0.split(|&c| c == b'/')
        .cmp(b.0.split(|&c| c == b'/'))
        .then_with(|| a.1.cmp(&b.1))
}

impl PartialEq for PrioritizedWorkItem {
    fn eq(&self, other: &Self) -> bool {
        cmp_lex_key(self.key(), other.key()) == std::cmp::Ordering::Equal
    }
}

impl Eq for PrioritizedWorkItem {}

impl PartialOrd for PrioritizedWorkItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrioritizedWorkItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reverse ordering so `BinaryHeap::pop` yields the lexicographically
        // earliest directory or flat-directory chunk first.
        cmp_lex_key(other.key(), self.key())
    }
}

struct QueueState {
    queue: BinaryHeap<PrioritizedWorkItem>,
    in_flight: usize,
    waiters: usize,
    aborted: bool,
}

struct ResultWaitState {
    waiting_slot: Option<usize>,
    aborted: bool,
}

#[cfg(test)]
std::thread_local! {
    static WAIT_FOR_PREREAD_DRAIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(in crate::wc::scan) fn set_wait_for_preread_drain(enabled: bool) {
    WAIT_FOR_PREREAD_DRAIN.with(|c| c.set(enabled));
}

pub(in crate::wc::scan) struct WorkQueue {
    lock: Mutex<QueueState>,
    cv: Condvar,
    result_lock: Mutex<ResultWaitState>,
    result_cv: Condvar,
    panicked: AtomicBool,
    preread_bytes: AtomicUsize,
    preread_budget: usize,
    dirty_candidate_count: AtomicU64,
    dirty_candidate_bytes: AtomicU64,
    pub(in crate::wc::scan) fd_budget: DirFdBudget,
    #[cfg(test)]
    preread_files: AtomicUsize,
    #[cfg(test)]
    preread_fallbacks: AtomicUsize,
    #[cfg(test)]
    notify_count: AtomicUsize,
    #[cfg(test)]
    wait_for_preread_drain: bool,
    #[cfg(test)]
    preread_drain_lock: Mutex<bool>,
    #[cfg(test)]
    preread_drain_cv: Condvar,
}

impl WorkQueue {
    pub(in crate::wc::scan) fn new() -> Self {
        Self {
            lock: Mutex::new(QueueState {
                queue: BinaryHeap::new(),
                in_flight: 0,
                waiters: 0,
                aborted: false,
            }),
            cv: Condvar::new(),
            result_lock: Mutex::new(ResultWaitState {
                waiting_slot: None,
                aborted: false,
            }),
            result_cv: Condvar::new(),
            panicked: AtomicBool::new(false),
            preread_bytes: AtomicUsize::new(0),
            preread_budget: active_preread_budget(),
            dirty_candidate_count: AtomicU64::new(0),
            dirty_candidate_bytes: AtomicU64::new(0),
            fd_budget: DirFdBudget::new(),
            #[cfg(test)]
            preread_files: AtomicUsize::new(0),
            #[cfg(test)]
            preread_fallbacks: AtomicUsize::new(0),
            #[cfg(test)]
            notify_count: AtomicUsize::new(0),
            #[cfg(test)]
            wait_for_preread_drain: WAIT_FOR_PREREAD_DRAIN.with(std::cell::Cell::get),
            #[cfg(test)]
            preread_drain_lock: Mutex::new(false),
            #[cfg(test)]
            preread_drain_cv: Condvar::new(),
        }
    }

    /// Attempts to reserve `bytes` from the shared pre-read memory budget.
    ///
    /// Always non-blocking so workers never deadlock waiting on the
    /// coordinator.
    pub(in crate::wc::scan) fn try_reserve_preread(&self, bytes: usize) -> bool {
        let mut current = self.preread_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > self.preread_budget {
                return false;
            }
            match self.preread_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Releases `bytes` back to the shared pre-read memory budget.
    pub(in crate::wc::scan) fn release_preread(&self, bytes: usize) {
        if bytes > 0 {
            let prev = self.preread_bytes.fetch_sub(bytes, Ordering::AcqRel);
            #[cfg(test)]
            if self.wait_for_preread_drain && prev == bytes {
                let _guard = self
                    .preread_drain_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                self.preread_drain_cv.notify_all();
            }
            #[cfg(not(test))]
            let _ = prev;
        }
    }

    #[cfg(test)]
    fn maybe_wait_for_preread_drain(&self) {
        if !self.wait_for_preread_drain || self.preread_bytes.load(Ordering::Acquire) == 0 {
            return;
        }
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(2);
        let mut aborted = self
            .preread_drain_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !*aborted && self.preread_bytes.load(Ordering::Acquire) > 0 {
            let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                *aborted = true;
                self.preread_drain_cv.notify_all();
                break;
            };
            if remaining.is_zero() {
                *aborted = true;
                self.preread_drain_cv.notify_all();
                break;
            }
            let (next, wait_res) = self
                .preread_drain_cv
                .wait_timeout(aborted, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            aborted = next;
            if wait_res.timed_out() {
                *aborted = true;
                self.preread_drain_cv.notify_all();
                break;
            }
        }
    }

    /// Reconciles an initial pre-read estimate `est` against `actual` bytes.
    pub(in crate::wc::scan) fn adjust_preread_budget(&self, est: usize, actual: usize) -> bool {
        if actual < est {
            self.release_preread(est.saturating_sub(actual));
            true
        } else if actual > est && !self.try_reserve_preread(actual.saturating_sub(est)) {
            self.release_preread(est);
            false
        } else {
            true
        }
    }

    /// Records a dirty file or symlink candidate whose size/mtime differs from
    /// its recorded state so the coordinator can hint batch packfile promotion
    /// before its first flush.
    pub(in crate::wc::scan) fn note_dirty_candidate(
        &self,
        old_rec: Option<&WcRecord>,
        size: u64,
        mtime: u64,
        count_bytes: bool,
    ) {
        let changed = old_rec.is_none_or(|r| r.size != size || r.mtime_ns != mtime || mtime == 0);
        if changed {
            self.dirty_candidate_count.fetch_add(1, Ordering::Relaxed);
            if count_bytes {
                self.dirty_candidate_bytes
                    .fetch_add(size, Ordering::Relaxed);
            }
        }
    }

    /// Returns the live dirty candidate count and byte total observed so far.
    pub(in crate::wc::scan) fn dirty_candidates(&self) -> (u64, u64) {
        (
            self.dirty_candidate_count.load(Ordering::Relaxed),
            self.dirty_candidate_bytes.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn note_preread_file(&self) {
        self.preread_files.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn note_preread_fallback(&self) {
        self.preread_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn preread_stats(&self) -> (usize, usize) {
        (
            self.preread_files.load(Ordering::Relaxed),
            self.preread_fallbacks.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn new_with_budget(budget: usize) -> Self {
        let mut q = Self::new();
        q.preread_budget = budget;
        q
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn preread_bytes_used(&self) -> usize {
        self.preread_bytes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn set_in_flight_for_test(&self, in_flight: usize) {
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight = in_flight;
    }

    fn notify_one(&self) {
        #[cfg(test)]
        self.notify_count.fetch_add(1, Ordering::Relaxed);
        self.cv.notify_one();
    }

    fn notify_all(&self) {
        #[cfg(test)]
        self.notify_count.fetch_add(1, Ordering::Relaxed);
        self.cv.notify_all();
    }

    #[cfg(test)]
    pub(in crate::wc::scan) fn notify_count(&self) -> usize {
        self.notify_count.load(Ordering::Relaxed)
    }

    fn notify_slot_ready(&self, slot_id: usize) {
        let state = self
            .result_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.waiting_slot == Some(slot_id) {
            drop(state);
            self.result_cv.notify_one();
        }
    }

    fn wait_for_slot(&self, slot: &DirSlot) -> Result<DirResult, KernelError> {
        let slot_id = slot.id();
        let mut state = self
            .result_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(res) = slot
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                state.waiting_slot = None;
                return Ok(res);
            }
            if state.aborted {
                state.waiting_slot = None;
                return Err(worker_panic_kernel_err());
            }
            state.waiting_slot = Some(slot_id);
            state = self
                .result_cv
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(in crate::wc::scan) fn push_many(&self, items: &mut Vec<WorkItem>) {
        self.push_iter(items.drain(..));
    }

    pub(in crate::wc::scan) fn push_iter<I>(&self, items: I)
    where
        I: ExactSizeIterator<Item = WorkItem>,
    {
        let count = items.len();
        if count == 0 {
            return;
        }
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.aborted {
            drop(state);
            for _ in items {}
            return;
        }
        state.in_flight = state.in_flight.saturating_add(count);
        state.queue.extend(items.map(PrioritizedWorkItem));
        let waiters = state.waiters;
        drop(state);
        if waiters == 0 {
            return;
        }
        if count == 1 || waiters == 1 {
            self.notify_one();
        } else {
            self.notify_all();
        }
    }

    pub(in crate::wc::scan) fn queued_len(&self) -> usize {
        self.lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }

    fn pop_locked(&self, mut state: MutexGuard<'_, QueueState>) -> Option<WorkItem> {
        loop {
            if state.aborted {
                return None;
            }
            if let Some(item) = state.queue.pop() {
                return Some(item.0);
            }
            if state.in_flight == 0 {
                return None;
            }
            state.waiters = state.waiters.saturating_add(1);
            state = self.cv.wait(state).unwrap_or_else(PoisonError::into_inner);
            state.waiters = state.waiters.saturating_sub(1);
        }
    }

    pub(in crate::wc::scan) fn pop(&self) -> Option<WorkItem> {
        let state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.pop_locked(state)
    }

    pub(in crate::wc::scan) fn finish_and_pop(&self) -> Option<WorkItem> {
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.aborted {
            return None;
        }
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.in_flight == 0 {
            let notify = state.waiters > 0;
            drop(state);
            if notify {
                self.notify_all();
            }
            return None;
        }
        self.pop_locked(state)
    }

    /// Cancels queued work so background workers exit promptly when the
    /// coordinator stops early (for example on an `ObjectStore` error).
    pub(in crate::wc::scan) fn cancel(&self) {
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted = true;
        state.queue.clear();
        state.in_flight = 0;
        let notify = state.waiters > 0;
        drop(state);
        if notify {
            self.notify_all();
        }
        #[cfg(test)]
        if self.wait_for_preread_drain {
            let mut aborted = self
                .preread_drain_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *aborted = true;
            drop(aborted);
            self.preread_drain_cv.notify_all();
        }
    }

    /// Marks the scan panicked, cancels queued worker tasks, and immediately
    /// wakes any coordinator thread waiting on a [`DirSlot`].
    pub(in crate::wc::scan) fn abort_on_panic(&self) {
        self.panicked.store(true, Ordering::Release);
        self.cancel();
        let mut wait = self
            .result_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        wait.aborted = true;
        let notify = wait.waiting_slot.is_some();
        drop(wait);
        if notify {
            self.result_cv.notify_all();
        }
    }

    pub(in crate::wc::scan) fn is_panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }
}
