//! Parallel directory subtree traversal coordinator and deterministic merge.
//!
//! Coordinates a bounded, lazily initialized worker pool patterned after
//! `pqvcs_kernel::store::BatchWorkerPool`. Workers perform `list_dir`,
//! nested-repository checks, `.gitignore` loading, ignore filtering,
//! `symlink_metadata`, and `old_state.is_fresh` fast-path classification,
//! while all `ObjectStore` writes (including `!Sync` `ScanOverlayStore`) and
//! mutable `Scan` accumulator updates remain strictly on the coordinator
//! thread, replayed in exact lexicographic order.

#[cfg(test)]
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::Arc;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::wc::state::{Entry, PathState, WcFingerprint};

use super::batch::FileOutcome;
use super::dir_fd::{DirAnchor, OwnedDirAnchor};
use super::helpers::Warning;
use super::meta::{EntryMeta, LazyPath, PreReadBlob};
mod queue;

use super::parallel_worker::{walk_dir_task, worker_loop};
use super::paths::store_blob;
use super::{Scan, ScanInput};
#[cfg(test)]
pub(super) use queue::set_wait_for_preread_drain;
pub(super) use queue::{DirSlot, WorkItem, WorkQueue};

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
pub(super) fn active_preread_budget() -> usize {
    PREREAD_BUDGET_OVERRIDE
        .with(std::cell::Cell::get)
        .unwrap_or(PARALLEL_PREREAD_BUDGET_BYTES)
}

#[cfg(not(test))]
pub(super) fn active_preread_budget() -> usize {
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

impl DirResult {
    pub(super) fn empty(events: Vec<WalkEvent>) -> Self {
        Self {
            events,
            #[cfg(any(test, debug_assertions))]
            file_opens: 0,
            #[cfg(test)]
            metadata_log: Vec::new(),
        }
    }
}

/// Deferred dirty file or symlink entry replayed on the coordinator thread.
pub(super) struct DirtyEntry {
    pub(super) abs: PathBuf,
    pub(super) anchor: OwnedDirAnchor,
    pub(super) path: Vec<u8>,
    pub(super) meta: EntryMeta,
    pub(super) old_idx: Option<usize>,
    pub(super) rec_idx: Option<usize>,
}

/// One deterministic event emitted by a worker during subtree traversal.
pub(super) enum WalkEvent {
    /// Child directory or flat-directory chunk result to replay in-place.
    Subtree(Arc<DirSlot>),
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
        blob: PreReadBlob,
        path: Vec<u8>,
        git_link_target: Option<ObjectId>,
        rec_idx: Option<usize>,
        reserved_bytes: usize,
    },
    /// Dirty symlink whose target bytes were already read on a worker thread.
    PreReadSymlink {
        path: Vec<u8>,
        target_bytes: Vec<u8>,
        size: u64,
        mtime: u64,
        reserved_bytes: usize,
    },
    /// Dirty, untracked, or non-fresh regular file to open/hash on coordinator.
    DirtyFile(DirtyEntry),
    /// Dirty, untracked, or non-fresh symlink to read_link/store on coordinator.
    DirtySymlink(DirtyEntry),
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

struct CancelOnDrop<'a>(&'a WorkQueue);

impl Drop for CancelOnDrop<'_> {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn worker_panic_err() -> CliError {
    queue::worker_panic_kernel_err().into()
}

fn maybe_hint_expected_size(
    batch: &dyn ObjectStore,
    queue: &WorkQueue,
    hinted_count: &mut u64,
    hinted_bytes: &mut u64,
) {
    let (count, bytes) = queue.dirty_candidates();
    if count > *hinted_count || bytes > *hinted_bytes {
        batch.hint_expected_size(count, bytes);
        *hinted_count = count;
        *hinted_bytes = bytes;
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

        let res = if !should_enter_parallel(self.input, worker_override, min_entries) {
            self.walk(root, DirAnchor::none(), b"", false, initial_in_scope)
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
                OwnedDirAnchor::none(),
                b"",
                false,
                initial_in_scope,
                root_rules,
                self.input,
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

        let apply_res = if bg_workers == 0 {
            worker_loop(
                &queue,
                self.input,
                #[cfg(test)]
                log_metadata,
            );
            #[cfg(test)]
            log_guard.restore();
            if queue.is_panicked() {
                Err(worker_panic_err())
            } else {
                self.apply_dir_result(root_result, &queue)
            }
        } else {
            #[cfg(test)]
            log_guard.restore();
            let input = self.input;
            let queue_ref = &queue;
            std::thread::scope(|scope| {
                let mut spawned = 0usize;
                for worker_idx in 0..bg_workers {
                    if std::thread::Builder::new()
                        .name(format!("ord-wc-scan-{worker_idx}"))
                        .spawn_scoped(scope, move || {
                            worker_loop(
                                queue_ref,
                                input,
                                #[cfg(test)]
                                log_metadata,
                            );
                        })
                        .is_ok()
                    {
                        spawned = spawned.saturating_add(1);
                    }
                }
                if spawned == 0 {
                    worker_loop(
                        queue_ref,
                        input,
                        #[cfg(test)]
                        log_metadata,
                    );
                }
                let cancel = CancelOnDrop(queue_ref);
                let res = self.apply_dir_result(root_result, queue_ref);
                if res.is_ok() {
                    std::mem::forget(cancel);
                }
                res
            })
        };

        #[cfg(test)]
        {
            record_queue_notifies(queue.notify_count());
            let (preread_files, preread_fallbacks) = queue.preread_stats();
            record_preread_stats(preread_files, preread_fallbacks);
            #[cfg(unix)]
            super::dir_fd::record_peak_retained_fds(queue.fd_budget.peak());
        }

        if queue.is_panicked() {
            return Err(worker_panic_err());
        }

        #[cfg(test)]
        if apply_res.is_ok() {
            debug_assert_eq!(
                queue.preread_bytes_used(),
                0,
                "all reserved pre-read bytes must be released by coordinator replay"
            );
        }

        apply_res
    }

    /// Replays a `DirResult` tree iteratively in exact depth-first
    /// lexicographic order on the coordinator thread, streaming completed
    /// child slots as background workers finish them.
    pub(super) fn apply_dir_result(
        &mut self,
        root: DirResult,
        queue: &WorkQueue,
    ) -> Result<(), CliError> {
        #[cfg(any(test, debug_assertions))]
        super::helpers::add_file_open_count(root.file_opens);
        #[cfg(test)]
        if !root.metadata_log.is_empty() {
            super::helpers::append_symlink_metadata_log(root.metadata_log);
        }
        let mut hinted_count: u64 = 0;
        let mut hinted_bytes: u64 = 0;
        maybe_hint_expected_size(self.batch, queue, &mut hinted_count, &mut hinted_bytes);

        let mut stack: Vec<std::vec::IntoIter<WalkEvent>> = vec![root.events.into_iter()];
        while let Some(iter) = stack.last_mut() {
            let Some(event) = iter.next() else {
                stack.pop();
                continue;
            };
            match event {
                WalkEvent::Subtree(slot) => {
                    let child = slot.wait_take(queue)?;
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
                    blob,
                    path,
                    git_link_target,
                    rec_idx,
                    reserved_bytes,
                } => {
                    maybe_hint_expected_size(
                        self.batch,
                        queue,
                        &mut hinted_count,
                        &mut hinted_bytes,
                    );
                    let old_state = rec_idx
                        .and_then(|i| self.input.old_state.records.get_index(i))
                        .map(|(_, r)| &r.state);
                    let res = self.enqueue_small_file(
                        blob.encoded,
                        FileOutcome {
                            path,
                            size: blob.size,
                            mtime: blob.mtime,
                            fingerprint: blob.fingerprint,
                            kind: blob.kind,
                            git_link_target,
                            old_state,
                        },
                    );
                    queue.release_preread(reserved_bytes);
                    res?;
                }
                WalkEvent::PreReadSymlink {
                    path,
                    target_bytes,
                    size,
                    mtime,
                    reserved_bytes,
                } => {
                    maybe_hint_expected_size(
                        self.batch,
                        queue,
                        &mut hinted_count,
                        &mut hinted_bytes,
                    );
                    let target = store_blob(self.batch, &target_bytes);
                    queue.release_preread(reserved_bytes);
                    let target = target?;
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
                WalkEvent::DirtyFile(d) => {
                    maybe_hint_expected_size(
                        self.batch,
                        queue,
                        &mut hinted_count,
                        &mut hinted_bytes,
                    );
                    let lookup = self.input.lookup_from_indices(d.old_idx, d.rec_idx);
                    self.file(
                        LazyPath::Full(&d.abs),
                        d.anchor.as_anchor(),
                        &d.path,
                        &d.meta,
                        lookup,
                    )?;
                }
                WalkEvent::DirtySymlink(d) => {
                    maybe_hint_expected_size(
                        self.batch,
                        queue,
                        &mut hinted_count,
                        &mut hinted_bytes,
                    );
                    let lookup = self.input.lookup_from_indices(d.old_idx, d.rec_idx);
                    self.symlink(
                        LazyPath::Full(&d.abs),
                        d.anchor.as_anchor(),
                        &d.path,
                        &d.meta,
                        lookup,
                    )?;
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
    queue.set_in_flight_for_test(probe_count);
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
        return Err(worker_panic_err());
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn run_coordinator_slot_panic_probe(bg_workers: usize) -> Result<(), CliError> {
    let queue = WorkQueue::new();
    let slot = Arc::new(DirSlot::new());
    let probe_count = bg_workers.max(2);
    queue.set_in_flight_for_test(probe_count);
    let wait_res = std::thread::scope(|scope| {
        for worker_idx in 0..bg_workers {
            let queue_ref = &queue;
            let _ = std::thread::Builder::new()
                .name(format!("ord-wc-scan-slot-panic-{worker_idx}"))
                .spawn_scoped(scope, move || {
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        if worker_idx == 0 {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            panic!("intentional worker panic while coordinator waits on slot");
                        }
                        let _ = queue_ref.pop();
                    }));
                    if outcome.is_err() {
                        queue_ref.abort_on_panic();
                    }
                });
        }
        slot.wait_take(&queue)
    });
    if queue.is_panicked() {
        return Err(worker_panic_err());
    }
    let _ = wait_res?;
    Ok(())
}
