//! Parallel directory subtree traversal coordinator and deterministic merge.
//!
//! Coordinates a bounded, lazily initialized worker pool patterned after
//! `pqvcs_kernel::store::BatchWorkerPool`. Workers perform `list_dir`,
//! nested-repository checks, `.gitignore` loading, ignore filtering,
//! `symlink_metadata`, and `old_state.is_fresh` fast-path classification,
//! while all `ObjectStore` writes (including `!Sync` `ScanOverlayStore`) and
//! mutable `Scan` accumulator updates remain strictly on the coordinator
//! thread, replayed in exact lexicographic order.

use std::collections::VecDeque;
use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(test)]
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::IgnoreRules;
use crate::wc::state::{Entry, PathState, WcFingerprint};

use super::batch::FileOutcome;
use super::helpers::{DirListingEntry, Warning};
use super::meta::{EntryMeta, LazyPath};
use super::parallel_worker::{walk_dir_task, worker_loop};
use super::paths::store_blob;
use super::{Scan, ScanInput};

/// Upper bound on total worker threads (including the calling thread) for
/// parallel working-copy walks, matching `pqvcs_kernel::store::MAX_PARALLEL_WORKERS`.
pub(super) const MAX_PARALLEL_WORKERS: usize = 16;

/// Minimum tracked entry count (or scoped entry count) required before
/// spawning background worker threads. Keeps small repositories (e.g. 100
/// files) and narrow `path_scope` walks strictly inline on the calling thread.
pub(super) const PARALLEL_MIN_ENTRIES: usize = 256;

/// Minimum top-level subdirectories required to dispatch an initially empty
/// repository (`old.is_empty()`) in parallel when root has fewer than
/// [`PARALLEL_MIN_ENTRIES`] direct entries.
const PARALLEL_MIN_ROOT_SUBDIRS_WHEN_EMPTY: usize = 16;

/// Minimum entries in a single directory before chunking its entries across
/// workers (accelerates large flat directories).
pub(super) const FILE_CHUNK_MIN_ENTRIES: usize = 128;

/// Number of entries per parallel flat-directory chunk.
pub(super) const FILE_CHUNK_SIZE: usize = 64;

/// Maximum total pre-read blob bytes held in RAM across parallel workers before
/// falling back to deferred coordinator reads (`WalkEvent::DirtyFile`).
pub(super) const PARALLEL_PREREAD_BUDGET_BYTES: usize = 64 << 20;

/// Returns the bounded parallel worker budget for this process.
pub(super) fn default_worker_budget() -> usize {
    #[cfg(test)]
    WORKER_BUDGET_PROBES.with(|c| c.set(c.get().saturating_add(1)));
    pqvcs_kernel::store::worker_budget(MAX_PARALLEL_WORKERS)
}

#[cfg(test)]
std::thread_local! {
    static LAST_SCAN_BG_THREADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_SCAN_LOOKUP_SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_SCAN_QUEUE_NOTIFIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_SCAN_PREREAD_FILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_SCAN_PREREAD_FALLBACKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PREREAD_BUDGET_OVERRIDE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static WORKER_BUDGET_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn last_scan_bg_threads() -> usize {
    LAST_SCAN_BG_THREADS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn last_scan_lookup_searches() -> usize {
    LAST_SCAN_LOOKUP_SEARCHES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn last_scan_queue_notifies() -> usize {
    LAST_SCAN_QUEUE_NOTIFIES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn last_scan_preread_files() -> usize {
    LAST_SCAN_PREREAD_FILES.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn last_scan_preread_fallbacks() -> usize {
    LAST_SCAN_PREREAD_FALLBACKS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn set_preread_budget_override(limit: Option<usize>) {
    PREREAD_BUDGET_OVERRIDE.with(|c| c.set(limit));
}

#[cfg(test)]
fn active_preread_budget() -> usize {
    PREREAD_BUDGET_OVERRIDE
        .with(std::cell::Cell::get)
        .unwrap_or(PARALLEL_PREREAD_BUDGET_BYTES)
}

#[cfg(not(test))]
fn active_preread_budget() -> usize {
    PARALLEL_PREREAD_BUDGET_BYTES
}

#[cfg(test)]
pub(super) fn reset_worker_budget_probe_count() {
    WORKER_BUDGET_PROBES.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn worker_budget_probe_count() -> usize {
    WORKER_BUDGET_PROBES.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_bg_threads(count: usize) {
    LAST_SCAN_BG_THREADS.with(|c| c.set(count));
}

#[cfg(test)]
fn record_lookup_searches(count: usize) {
    LAST_SCAN_LOOKUP_SEARCHES.with(|c| c.set(count));
}

#[cfg(test)]
fn record_queue_notifies(count: usize) {
    LAST_SCAN_QUEUE_NOTIFIES.with(|c| c.set(count));
}

#[cfg(test)]
fn record_preread_stats(preread_files: usize, fallbacks: usize) {
    LAST_SCAN_PREREAD_FILES.with(|c| c.set(preread_files));
    LAST_SCAN_PREREAD_FALLBACKS.with(|c| c.set(fallbacks));
}

/// Ordered traversal result for one directory or flat-directory chunk.
pub(super) struct DirResult {
    pub(super) events: Vec<WalkEvent>,
    #[cfg(any(test, debug_assertions))]
    pub(super) file_opens: usize,
    #[cfg(test)]
    pub(super) metadata_log: Vec<PathBuf>,
}

/// One deterministic event emitted by a worker during subtree traversal.
pub(super) enum WalkEvent {
    /// Child directory or flat-directory chunk result to replay in-place.
    Subtree(Arc<OnceLock<DirResult>>),
    /// Fast-path fresh file or symlink matching `old[old_idx]` and
    /// `old_state.records[rec_idx]` exactly.
    FreshUnchanged { old_idx: usize, rec_idx: usize },
    /// Fast-path fresh file requiring `apply_file_outcome` on the coordinator.
    FreshFile {
        path: Vec<u8>,
        size: u64,
        mtime: u64,
        fingerprint: Option<WcFingerprint>,
        kind: EntryKind,
        git_link_target: Option<ObjectId>,
        id: ObjectId,
        rec_idx: Option<usize>,
    },
    /// Fast-path fresh symlink requiring `record` on the coordinator.
    FreshSymlink {
        path: Vec<u8>,
        entry: Entry,
        size: u64,
        mtime: u64,
    },
    /// Dirty small file already read into a canonical pre-prefixed `Blob`
    /// buffer on a worker thread, ready to enqueue into `small_batch`.
    PreReadFile {
        encoded: Vec<u8>,
        path: Vec<u8>,
        size: u64,
        mtime: u64,
        fingerprint: Option<WcFingerprint>,
        kind: EntryKind,
        git_link_target: Option<ObjectId>,
        rec_idx: Option<usize>,
    },
    /// Dirty symlink whose target bytes were already read on a worker thread.
    PreReadSymlink {
        path: Vec<u8>,
        target_bytes: Vec<u8>,
        size: u64,
        mtime: u64,
    },
    /// Dirty, untracked, or non-fresh regular file to open/hash on coordinator.
    DirtyFile {
        abs: PathBuf,
        path: Vec<u8>,
        meta: EntryMeta,
        old_idx: Option<usize>,
        rec_idx: Option<usize>,
    },
    /// Dirty, untracked, or non-fresh symlink to read_link/store on coordinator.
    DirtySymlink {
        abs: PathBuf,
        path: Vec<u8>,
        meta: EntryMeta,
        old_idx: Option<usize>,
        rec_idx: Option<usize>,
    },
    /// Watched path observed on disk.
    MarkSeen(Vec<u8>),
    /// Watched path vanished before being read.
    UnmarkSeen(Vec<u8>),
    /// Path whose previous entries and records are kept.
    Kept(Vec<u8>),
    /// Untracked file over `max_new_file_size`.
    TooLarge(Vec<u8>, u64),
    /// Warning emitted during traversal.
    Warning(Warning),
}

pub(super) enum WorkItem {
    Dir {
        abs: PathBuf,
        rel: Vec<u8>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        slot: Arc<OnceLock<DirResult>>,
    },
    Chunk {
        abs: Arc<PathBuf>,
        #[cfg(unix)]
        dir_fd: Option<Arc<OwnedFd>>,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        entries: Vec<DirListingEntry>,
        slot: Arc<OnceLock<DirResult>>,
    },
}

struct QueueState {
    queue: VecDeque<WorkItem>,
    in_flight: usize,
    waiters: usize,
    aborted: bool,
}

pub(super) struct WorkQueue {
    lock: Mutex<QueueState>,
    cv: Condvar,
    panicked: AtomicBool,
    preread_bytes: AtomicUsize,
    preread_budget: usize,
    #[cfg(test)]
    preread_files: AtomicUsize,
    #[cfg(test)]
    preread_fallbacks: AtomicUsize,
    #[cfg(test)]
    notify_count: AtomicUsize,
}

impl WorkQueue {
    fn new() -> Self {
        Self {
            lock: Mutex::new(QueueState {
                queue: VecDeque::new(),
                in_flight: 0,
                waiters: 0,
                aborted: false,
            }),
            cv: Condvar::new(),
            panicked: AtomicBool::new(false),
            preread_bytes: AtomicUsize::new(0),
            preread_budget: active_preread_budget(),
            #[cfg(test)]
            preread_files: AtomicUsize::new(0),
            #[cfg(test)]
            preread_fallbacks: AtomicUsize::new(0),
            #[cfg(test)]
            notify_count: AtomicUsize::new(0),
        }
    }

    /// Attempts to reserve `bytes` from the shared pre-read memory budget.
    pub(super) fn try_reserve_preread(&self, bytes: usize) -> bool {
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
    pub(super) fn release_preread(&self, bytes: usize) {
        if bytes > 0 {
            self.preread_bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
    }

    #[cfg(test)]
    pub(super) fn note_preread_file(&self) {
        self.preread_files.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn note_preread_fallback(&self) {
        self.preread_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn new_with_budget(budget: usize) -> Self {
        let mut q = Self::new();
        q.preread_budget = budget;
        q
    }

    #[cfg(test)]
    pub(super) fn preread_bytes_used(&self) -> usize {
        self.preread_bytes.load(Ordering::Relaxed)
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
    fn notify_count(&self) -> usize {
        self.notify_count.load(Ordering::Relaxed)
    }

    pub(super) fn push_many(&self, items: &mut Vec<WorkItem>) {
        let count = items.len();
        if count == 0 {
            return;
        }
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.aborted {
            items.clear();
            return;
        }
        state.in_flight = state.in_flight.saturating_add(count);
        state.queue.extend(items.drain(..));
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

    fn queued_len(&self) -> usize {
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
            if let Some(item) = state.queue.pop_front() {
                return Some(item);
            }
            if state.in_flight == 0 {
                return None;
            }
            state.waiters = state.waiters.saturating_add(1);
            state = self.cv.wait(state).unwrap_or_else(PoisonError::into_inner);
            state.waiters = state.waiters.saturating_sub(1);
        }
    }

    pub(super) fn pop(&self) -> Option<WorkItem> {
        let state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.pop_locked(state)
    }

    pub(super) fn finish_and_pop(&self) -> Option<WorkItem> {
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

    pub(super) fn abort_on_panic(&self) {
        self.panicked.store(true, Ordering::Release);
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted = true;
        state.queue.clear();
        state.in_flight = 0;
        let notify = state.waiters > 0;
        drop(state);
        if notify {
            self.notify_all();
        }
    }

    pub(super) fn is_panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }
}

/// Estimates how many tracked entries in `input.old` fall within `path_scope`.
fn estimated_scoped_entries(input: &ScanInput<'_>) -> usize {
    if !input.has_path_scope() {
        return input.old.len();
    }
    if input.old.is_empty() || input.folding.any() {
        return 0;
    }
    let mut total: usize = 0;
    for scope in &input.path_scope {
        if input.old.contains_key(scope) {
            total = total.saturating_add(1);
        }
        let desc = input.old.descendant_indices(scope);
        total = total.saturating_add(desc.end.saturating_sub(desc.start));
    }
    total
}

/// Decides whether the scan is eligible for parallel dispatch before touching
/// the filesystem or probing `default_worker_budget()`.
fn should_enter_parallel(
    input: &ScanInput<'_>,
    worker_override: Option<usize>,
    min_entries: usize,
) -> bool {
    if worker_override.is_some_and(|w| w <= 1) {
        return false;
    }
    if min_entries == 0 {
        return true;
    }
    if input.has_path_scope() {
        return estimated_scoped_entries(input) >= min_entries;
    }
    input.old.len() >= min_entries || input.old.is_empty()
}

#[cfg(test)]
struct MetadataLogRestoreGuard {
    saved: Option<Vec<PathBuf>>,
}

#[cfg(test)]
impl MetadataLogRestoreGuard {
    fn suspend() -> (Self, bool) {
        let saved = super::helpers::take_symlink_metadata_log_state();
        let enabled = saved.is_some();
        (Self { saved }, enabled)
    }

    fn restore(mut self) {
        super::helpers::set_symlink_metadata_log_state(self.saved.take());
    }
}

#[cfg(test)]
impl Drop for MetadataLogRestoreGuard {
    fn drop(&mut self) {
        if let Some(saved) = self.saved.take() {
            super::helpers::set_symlink_metadata_log_state(Some(saved));
        }
    }
}

/// Counts dirty regular files and symlinks (plus total raw file bytes) in a
/// completed [`DirResult`] tree so [`Scan`] can hint the expected batch size
/// before staging its first object.
fn count_dirty_candidates(root: &DirResult) -> (u64, u64) {
    let mut count: u64 = 0;
    let mut bytes: u64 = 0;
    let mut stack: Vec<&DirResult> = vec![root];
    while let Some(dir) = stack.pop() {
        for event in &dir.events {
            match event {
                WalkEvent::Subtree(slot) => {
                    if let Some(child) = slot.get() {
                        stack.push(child);
                    }
                }
                WalkEvent::PreReadFile { size, .. } => {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(*size);
                }
                WalkEvent::PreReadSymlink { .. } => {
                    count = count.saturating_add(1);
                }
                WalkEvent::DirtyFile { meta, .. } => {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(meta.len());
                }
                WalkEvent::DirtySymlink { .. } => {
                    count = count.saturating_add(1);
                }
                WalkEvent::FreshUnchanged { .. }
                | WalkEvent::FreshFile { .. }
                | WalkEvent::FreshSymlink { .. }
                | WalkEvent::MarkSeen(_)
                | WalkEvent::UnmarkSeen(_)
                | WalkEvent::Kept(_)
                | WalkEvent::TooLarge(_, _)
                | WalkEvent::Warning(_) => {}
            }
        }
    }
    (count, bytes)
}

impl<'a> Scan<'a> {
    /// Entry point for Steps 1 to 3: dispatches inline for small trees, narrow
    /// `path_scope` walks, or single-worker budgets; otherwise traverses
    /// subtrees in parallel and merges results deterministically.
    pub(super) fn walk_root(
        &mut self,
        root: &Path,
        initial_in_scope: bool,
        worker_override: Option<usize>,
        min_entries: usize,
    ) -> Result<(), CliError> {
        #[cfg(test)]
        {
            record_bg_threads(0);
            record_lookup_searches(0);
            record_queue_notifies(0);
            record_preread_stats(0, 0);
        }

        let res = if !should_enter_parallel(&self.input, worker_override, min_entries) {
            self.walk(root, b"", false, initial_in_scope)
        } else {
            self.walk_parallel(root, initial_in_scope, worker_override, min_entries)
        };
        #[cfg(test)]
        record_lookup_searches(self.input.lookup_binary_searches.load(Ordering::Relaxed));
        res
    }

    fn walk_parallel(
        &mut self,
        root: &Path,
        initial_in_scope: bool,
        worker_override: Option<usize>,
        min_entries: usize,
    ) -> Result<(), CliError> {
        #[cfg(test)]
        let (log_guard, log_metadata) = MetadataLogRestoreGuard::suspend();

        let queue = WorkQueue::new();
        let root_rules = Arc::new(self.rules.clone());

        // Process the root directory on the calling thread first so unreadable
        // roots, empty/small untracked repos, and zero-subdir repos spawn zero
        // background threads.
        let mut root_pending = Vec::new();
        let root_result = {
            #[cfg(test)]
            if log_metadata {
                super::helpers::set_symlink_metadata_log_state(Some(Vec::new()));
            }
            let res = walk_dir_task(
                root,
                b"",
                false,
                initial_in_scope,
                root_rules,
                &self.input,
                &queue,
                &mut root_pending,
            );
            #[cfg(test)]
            let res = if log_metadata {
                let mut res = res;
                res.metadata_log =
                    super::helpers::take_symlink_metadata_log_state().unwrap_or_default();
                res
            } else {
                res
            };
            res
        };
        queue.push_many(&mut root_pending);

        let queued = queue.queued_len();
        let bg_workers = if queued == 0 {
            0
        } else if self.input.old.is_empty() && min_entries > 0 {
            let min_tasks = PARALLEL_MIN_ROOT_SUBDIRS_WHEN_EMPTY.min(
                min_entries.saturating_add(FILE_CHUNK_SIZE.saturating_sub(1)) / FILE_CHUNK_SIZE,
            );
            if queued >= min_tasks.max(2) {
                let max_workers = worker_override.unwrap_or_else(default_worker_budget);
                queued.saturating_sub(1).min(max_workers.saturating_sub(1))
            } else {
                0
            }
        } else if self.input.old.len() >= min_entries || min_entries == 0 {
            let max_workers = worker_override.unwrap_or_else(default_worker_budget);
            max_workers.saturating_sub(1)
        } else if queued <= 1 {
            0
        } else {
            let max_workers = worker_override.unwrap_or_else(default_worker_budget);
            queued.saturating_sub(1).min(max_workers.saturating_sub(1))
        };

        #[cfg(test)]
        record_bg_threads(bg_workers);

        if bg_workers == 0 {
            worker_loop(
                &queue,
                &self.input,
                #[cfg(test)]
                log_metadata,
            );
        } else {
            let input = &self.input;
            let queue_ref = &queue;
            std::thread::scope(|scope| {
                for worker_idx in 0..bg_workers {
                    let _ = std::thread::Builder::new()
                        .name(format!("ord-wc-scan-{worker_idx}"))
                        .spawn_scoped(scope, move || {
                            worker_loop(
                                queue_ref,
                                input,
                                #[cfg(test)]
                                log_metadata,
                            );
                        });
                }
                worker_loop(
                    queue_ref,
                    input,
                    #[cfg(test)]
                    log_metadata,
                );
            });
        }

        #[cfg(test)]
        {
            record_queue_notifies(queue.notify_count());
            record_preread_stats(
                queue.preread_files.load(Ordering::Relaxed),
                queue.preread_fallbacks.load(Ordering::Relaxed),
            );
            log_guard.restore();
        }

        if queue.is_panicked() {
            return Err(
                KernelError::Io(io::Error::other("parallel worker thread panicked")).into(),
            );
        }

        self.apply_dir_result(root_result)
    }

    /// Replays a `DirResult` tree iteratively in exact depth-first
    /// lexicographic order on the coordinator thread.
    fn apply_dir_result(&mut self, root: DirResult) -> Result<(), CliError> {
        let (dirty_count, dirty_bytes) = count_dirty_candidates(&root);
        if dirty_count > 0 {
            self.batch.hint_expected_size(dirty_count, dirty_bytes);
        }
        #[cfg(any(test, debug_assertions))]
        super::helpers::add_file_open_count(root.file_opens);
        #[cfg(test)]
        if !root.metadata_log.is_empty() {
            super::helpers::append_symlink_metadata_log(root.metadata_log);
        }
        let mut stack: Vec<std::vec::IntoIter<WalkEvent>> = vec![root.events.into_iter()];
        while let Some(iter) = stack.last_mut() {
            let Some(event) = iter.next() else {
                stack.pop();
                continue;
            };
            match event {
                WalkEvent::Subtree(slot) => {
                    let child = Arc::try_unwrap(slot)
                        .ok()
                        .and_then(OnceLock::into_inner)
                        .ok_or_else(|| {
                            KernelError::Io(io::Error::other("missing parallel subtree result"))
                        })?;
                    #[cfg(any(test, debug_assertions))]
                    super::helpers::add_file_open_count(child.file_opens);
                    #[cfg(test)]
                    if !child.metadata_log.is_empty() {
                        super::helpers::append_symlink_metadata_log(child.metadata_log);
                    }
                    stack.push(child.events.into_iter());
                }
                WalkEvent::FreshUnchanged { old_idx, rec_idx } => {
                    if let Some(slot) = self.visited_old.get_mut(old_idx) {
                        *slot = true;
                    }
                    if let Some(slot) = self.visited_records.get_mut(rec_idx) {
                        *slot = true;
                    }
                }
                WalkEvent::FreshFile {
                    path,
                    size,
                    mtime,
                    fingerprint,
                    kind,
                    git_link_target,
                    id,
                    rec_idx,
                } => {
                    let old_state = rec_idx
                        .and_then(|i| self.input.old_state.records.get_index(i))
                        .map(|(_, r)| &r.state);
                    self.apply_file_outcome(
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint,
                            kind,
                            git_link_target,
                            old_state,
                        },
                        id,
                    )?;
                }
                WalkEvent::FreshSymlink {
                    path,
                    entry,
                    size,
                    mtime,
                } => {
                    self.record(
                        path,
                        PathState::Normal(entry.clone()),
                        entry,
                        size,
                        mtime,
                        None,
                    );
                }
                WalkEvent::PreReadFile {
                    encoded,
                    path,
                    size,
                    mtime,
                    fingerprint,
                    kind,
                    git_link_target,
                    rec_idx,
                } => {
                    let old_state = rec_idx
                        .and_then(|i| self.input.old_state.records.get_index(i))
                        .map(|(_, r)| &r.state);
                    self.enqueue_small_file(
                        encoded,
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint,
                            kind,
                            git_link_target,
                            old_state,
                        },
                    )?;
                }
                WalkEvent::PreReadSymlink {
                    path,
                    target_bytes,
                    size,
                    mtime,
                } => {
                    let target = store_blob(self.batch, &target_bytes)?;
                    let entry = Entry {
                        kind: EntryKind::Symlink,
                        target,
                    };
                    self.record(
                        path,
                        PathState::Normal(entry.clone()),
                        entry,
                        size,
                        mtime,
                        None,
                    );
                }
                WalkEvent::DirtyFile {
                    abs,
                    path,
                    meta,
                    old_idx,
                    rec_idx,
                } => {
                    let lookup = self.input.lookup_from_indices(old_idx, rec_idx);
                    self.file(LazyPath::Full(&abs), &path, &meta, lookup)?;
                }
                WalkEvent::DirtySymlink {
                    abs,
                    path,
                    meta,
                    old_idx,
                    rec_idx,
                } => {
                    let lookup = self.input.lookup_from_indices(old_idx, rec_idx);
                    self.symlink(LazyPath::Full(&abs), &path, &meta, lookup)?;
                }
                WalkEvent::MarkSeen(path) => self.mark_seen(&path),
                WalkEvent::UnmarkSeen(path) => self.unmark_seen(&path),
                WalkEvent::Kept(path) => self.kept.push(path),
                WalkEvent::TooLarge(path, size) => self.report.too_large.push((path, size)),
                WalkEvent::Warning(w) => self.warn(w),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn run_panic_shutdown_probe(bg_workers: usize) -> Result<(), CliError> {
    let queue = WorkQueue::new();
    let probe_count = bg_workers.max(2);
    {
        let mut state = queue.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight = probe_count;
    }
    std::thread::scope(|scope| {
        for worker_idx in 0..bg_workers {
            let queue_ref = &queue;
            let _ = std::thread::Builder::new()
                .name(format!("ord-wc-scan-panic-{worker_idx}"))
                .spawn_scoped(scope, move || {
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        if worker_idx == 0 {
                            panic!("intentional worker panic for shutdown test");
                        }
                        let _ = queue_ref.pop();
                    }));
                    if outcome.is_err() {
                        queue_ref.abort_on_panic();
                    }
                });
        }
        let _ = queue.pop();
    });
    if queue.is_panicked() {
        return Err(KernelError::Io(io::Error::other("parallel worker thread panicked")).into());
    }
    Ok(())
}
