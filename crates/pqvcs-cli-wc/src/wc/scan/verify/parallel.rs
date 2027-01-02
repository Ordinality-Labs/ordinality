//! Bounded parallel FD-anchored working-copy verification with early
//! cancellation and ignore pruning.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::Metadata;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::FsEntryKind;
use pqvcs_kernel::history::check_entry_name;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::WcState;

use super::super::dir_fd::{DirFdBudget, DirFdSlot, OwnedDirAnchor, SharedDirFd};
use super::super::helpers::{has_nested_repository, DirListingEntry};
use super::super::meta::{
    list_dir_with_handle, preclassify_entry, probe_entry_meta, DirEntryKind, DirListing, EntryMeta,
    PreClassifiedEntry,
};
use super::super::parallel::{default_worker_budget, FILE_CHUNK_MIN_ENTRIES, FILE_CHUNK_SIZE};
use super::{read_dir_gitignore, verify_tracked_meta};

#[cfg(test)]
std::thread_local! {
    static LAST_VERIFY_BG_THREADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn record_verify_bg_threads(count: usize) {
    LAST_VERIFY_BG_THREADS.with(|c| c.set(count));
}

#[cfg(test)]
pub(super) fn last_verify_bg_threads() -> usize {
    LAST_VERIFY_BG_THREADS.with(std::cell::Cell::get)
}

enum VerifyWorkItem {
    Dir {
        abs: PathBuf,
        anchor: OwnedDirAnchor,
        rel: Vec<u8>,
        ignored: bool,
        rules: Arc<IgnoreRules>,
    },
    Chunk {
        abs: Arc<PathBuf>,
        dir_fd: SharedDirFd,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        rules: Arc<IgnoreRules>,
        entries: Vec<DirListingEntry>,
    },
}

struct VerifyQueueState {
    queue: VecDeque<VerifyWorkItem>,
    in_flight: usize,
    waiters: usize,
    aborted: bool,
}

struct VerifyQueue {
    lock: Mutex<VerifyQueueState>,
    cv: Condvar,
    cancelled: AtomicBool,
    panicked: AtomicBool,
    fd_budget: DirFdBudget,
}

impl VerifyQueue {
    fn new() -> Self {
        Self {
            lock: Mutex::new(VerifyQueueState {
                queue: VecDeque::new(),
                in_flight: 0,
                waiters: 0,
                aborted: false,
            }),
            cv: Condvar::new(),
            cancelled: AtomicBool::new(false),
            panicked: AtomicBool::new(false),
            fd_budget: DirFdBudget::new(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    fn is_panicked(&self) -> bool {
        self.panicked.load(Ordering::Acquire)
    }

    fn queued_len(&self) -> usize {
        self.lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }

    fn push_many(&self, items: &mut Vec<VerifyWorkItem>) {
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
            self.cv.notify_one();
        } else {
            self.cv.notify_all();
        }
    }

    fn pop_locked(&self, mut state: MutexGuard<'_, VerifyQueueState>) -> Option<VerifyWorkItem> {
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

    fn pop(&self) -> Option<VerifyWorkItem> {
        let state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.pop_locked(state)
    }

    fn finish_and_pop(&self) -> Option<VerifyWorkItem> {
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if state.aborted {
            return None;
        }
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.in_flight == 0 {
            let notify = state.waiters > 0;
            drop(state);
            if notify {
                self.cv.notify_all();
            }
            return None;
        }
        self.pop_locked(state)
    }

    fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted = true;
        state.queue.clear();
        state.in_flight = 0;
        let notify = state.waiters > 0;
        drop(state);
        if notify {
            self.cv.notify_all();
        }
    }

    fn abort_on_panic(&self) {
        self.panicked.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
        let mut state = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.aborted = true;
        state.queue.clear();
        state.in_flight = 0;
        let notify = state.waiters > 0;
        drop(state);
        if notify {
            self.cv.notify_all();
        }
    }
}

struct SharedVerifyState<'a> {
    state: &'a WcState,
    visited: Vec<AtomicBool>,
    visited_count: AtomicUsize,
    #[cfg(test)]
    metadata_log: Option<Mutex<Vec<PathBuf>>>,
}

impl<'a> SharedVerifyState<'a> {
    fn new(state: &'a WcState, #[cfg(test)] log_metadata: bool) -> Self {
        let mut visited = Vec::with_capacity(state.records.len());
        visited.resize_with(state.records.len(), || AtomicBool::new(false));
        Self {
            state,
            visited,
            visited_count: AtomicUsize::new(0),
            #[cfg(test)]
            metadata_log: log_metadata.then(|| Mutex::new(Vec::new())),
        }
    }

    fn mark_visited(&self, idx: usize) -> bool {
        let Some(slot) = self.visited.get(idx) else {
            return false;
        };
        if slot.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.visited_count.fetch_add(1, Ordering::Relaxed);
        true
    }
}

#[cfg(test)]
struct VerifyMetadataLogGuard {
    saved: Option<Vec<PathBuf>>,
}

#[cfg(test)]
impl VerifyMetadataLogGuard {
    fn suspend() -> (Self, bool) {
        let saved = super::super::helpers::take_symlink_metadata_log_state();
        let enabled = saved.is_some();
        (Self { saved }, enabled)
    }

    fn restore(mut self, collected: Vec<PathBuf>) {
        super::super::helpers::set_symlink_metadata_log_state(self.saved.take());
        if !collected.is_empty() {
            super::super::helpers::append_symlink_metadata_log(collected);
        }
    }
}

#[cfg(test)]
impl Drop for VerifyMetadataLogGuard {
    fn drop(&mut self) {
        if let Some(saved) = self.saved.take() {
            super::super::helpers::set_symlink_metadata_log_state(Some(saved));
        }
    }
}

#[cfg(test)]
fn flush_worker_metadata_log(shared: &SharedVerifyState<'_>) {
    if let Some(log) = &shared.metadata_log {
        let entries = super::super::helpers::take_symlink_metadata_log_state().unwrap_or_default();
        if !entries.is_empty() {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(entries);
        }
    }
}

pub(super) fn verify_parallel(
    root: &Path,
    state: &WcState,
    rules: IgnoreRules,
    worker_override: Option<usize>,
) -> Result<bool, CliError> {
    #[cfg(test)]
    let (log_guard, log_metadata) = VerifyMetadataLogGuard::suspend();

    let queue = VerifyQueue::new();
    let shared = SharedVerifyState::new(
        state,
        #[cfg(test)]
        log_metadata,
    );
    let root_rules = Arc::new(rules);

    // Walk the root directory on the calling thread first so unreadable roots,
    // immediate root mismatches, and zero-subdir repos spawn zero threads.
    let mut root_pending = Vec::new();
    {
        #[cfg(test)]
        if log_metadata {
            super::super::helpers::set_symlink_metadata_log_state(Some(Vec::new()));
        }
        verify_walk_dir(
            root,
            OwnedDirAnchor::none(),
            b"",
            false,
            root_rules,
            &shared,
            &queue,
            &mut root_pending,
        );
        #[cfg(test)]
        flush_worker_metadata_log(&shared);
    }

    if !queue.is_cancelled() {
        queue.push_many(&mut root_pending);
    } else {
        root_pending.clear();
    }

    let queued = queue.queued_len();
    let bg_workers = if queued == 0 || queue.is_cancelled() {
        0
    } else {
        let max_workers = worker_override.unwrap_or_else(default_worker_budget);
        max_workers.saturating_sub(1)
    };

    #[cfg(test)]
    record_verify_bg_threads(bg_workers);

    if !queue.is_cancelled() && queued > 0 {
        if bg_workers == 0 {
            verify_worker_loop(&queue, &shared);
        } else {
            let queue_ref = &queue;
            let shared_ref = &shared;
            std::thread::scope(|scope| {
                for worker_idx in 0..bg_workers {
                    let _ = std::thread::Builder::new()
                        .name(format!("ord-wc-verify-{worker_idx}"))
                        .spawn_scoped(scope, move || {
                            verify_worker_loop(queue_ref, shared_ref);
                        });
                }
                verify_worker_loop(queue_ref, shared_ref);
            });
        }
    }

    #[cfg(test)]
    {
        #[cfg(unix)]
        super::super::dir_fd::record_peak_retained_fds(queue.fd_budget.peak());
        let collected = shared
            .metadata_log
            .map(|m| m.into_inner().unwrap_or_else(PoisonError::into_inner))
            .unwrap_or_default();
        log_guard.restore(collected);
    }

    if queue.is_panicked() {
        return Err(
            KernelError::Io(io::Error::other("parallel verify worker thread panicked")).into(),
        );
    }
    if queue.is_cancelled() {
        return Ok(false);
    }
    Ok(shared.visited_count.load(Ordering::Acquire) == state.records.len())
}

fn verify_worker_loop(queue: &VerifyQueue, shared: &SharedVerifyState<'_>) {
    #[cfg(test)]
    let log_metadata = shared.metadata_log.is_some();

    let mut pending = Vec::new();
    let mut current = queue.pop();
    while let Some(item) = current {
        if queue.is_cancelled() {
            drop(item);
            return;
        }
        pending.clear();
        #[cfg(test)]
        if log_metadata {
            super::super::helpers::set_symlink_metadata_log_state(Some(Vec::new()));
        }
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            run_verify_item(item, shared, queue, &mut pending);
        }));
        #[cfg(test)]
        if log_metadata {
            flush_worker_metadata_log(shared);
        }
        if outcome.is_err() {
            queue.abort_on_panic();
            return;
        }
        if queue.is_cancelled() {
            pending.clear();
            return;
        }
        if let Some(next) = pending.pop() {
            if !pending.is_empty() {
                queue.push_many(&mut pending);
            }
            current = Some(next);
        } else {
            current = queue.finish_and_pop();
        }
    }
}

fn run_verify_item(
    item: VerifyWorkItem,
    shared: &SharedVerifyState<'_>,
    queue: &VerifyQueue,
    pending: &mut Vec<VerifyWorkItem>,
) {
    match item {
        VerifyWorkItem::Dir {
            abs,
            anchor,
            rel,
            ignored,
            rules,
        } => {
            verify_walk_dir(&abs, anchor, &rel, ignored, rules, shared, queue, pending);
        }
        VerifyWorkItem::Chunk {
            abs,
            dir_fd,
            rel,
            ignored,
            rules,
            entries,
        } => {
            let mut dir_fd_slot = DirFdSlot::from_retained(dir_fd);
            verify_process_entries(
                &abs,
                &mut dir_fd_slot,
                &rel,
                ignored,
                &rules,
                entries,
                shared,
                queue,
                pending,
            );
            dir_fd_slot.release();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_walk_dir(
    abs: &Path,
    anchor: OwnedDirAnchor,
    rel: &[u8],
    ignored: bool,
    rules: Arc<IgnoreRules>,
    shared: &SharedVerifyState<'_>,
    queue: &VerifyQueue,
    pending: &mut Vec<VerifyWorkItem>,
) {
    if queue.is_cancelled() {
        anchor.release();
        return;
    }
    let listing = list_dir_with_handle(abs, anchor.as_anchor());
    anchor.release();
    let Ok(DirListing {
        entries: names,
        #[cfg(unix)]
        dir_fd,
    }) = listing
    else {
        queue.cancel();
        return;
    };
    if queue.is_cancelled() {
        #[cfg(unix)]
        drop(dir_fd);
        return;
    }
    if !rel.is_empty() && !matches!(has_nested_repository(abs, &names), Ok(false)) {
        #[cfg(unix)]
        drop(dir_fd);
        queue.cancel();
        return;
    }
    let mut local_rules = rules;
    if !ignored {
        match read_dir_gitignore(abs, &names) {
            Ok(Some(c)) => {
                if let Some(scoped) = local_rules.with_scope(rel, &c) {
                    local_rules = Arc::new(scoped);
                }
            }
            Ok(None) => {}
            Err(()) => {
                #[cfg(unix)]
                drop(dir_fd);
                queue.cancel();
                return;
            }
        }
    }

    let mut dir_fd_slot = DirFdSlot::new(
        #[cfg(unix)]
        dir_fd,
    );

    if names.len() >= FILE_CHUNK_MIN_ENTRIES {
        let abs_arc = Arc::new(abs.to_path_buf());
        let rel_arc = Arc::new(rel.to_vec());
        let chunk_fd = dir_fd_slot.retain(&queue.fd_budget);
        let mut iter = names.into_iter();
        loop {
            let chunk: Vec<DirListingEntry> = iter.by_ref().take(FILE_CHUNK_SIZE).collect();
            if chunk.is_empty() {
                break;
            }
            pending.push(VerifyWorkItem::Chunk {
                abs: Arc::clone(&abs_arc),
                dir_fd: chunk_fd.clone(),
                rel: Arc::clone(&rel_arc),
                ignored,
                rules: Arc::clone(&local_rules),
                entries: chunk,
            });
        }
        dir_fd_slot.release();
    } else {
        verify_process_entries(
            abs,
            &mut dir_fd_slot,
            rel,
            ignored,
            &local_rules,
            names,
            shared,
            queue,
            pending,
        );
        dir_fd_slot.release();
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_process_entries(
    abs: &Path,
    dir_fd: &mut DirFdSlot,
    rel: &[u8],
    ignored: bool,
    rules: &Arc<IgnoreRules>,
    entries: Vec<DirListingEntry>,
    shared: &SharedVerifyState<'_>,
    queue: &VerifyQueue,
    pending: &mut Vec<VerifyWorkItem>,
) {
    let mut path_buf = Vec::with_capacity(rel.len().saturating_add(64));
    path_buf.extend_from_slice(rel);
    if !rel.is_empty() {
        path_buf.push(b'/');
    }
    let prefix_len = path_buf.len();

    for mut dir_entry in entries {
        if queue.is_cancelled() {
            return;
        }
        let Some(name) = dir_entry.name.as_deref() else {
            queue.cancel();
            return;
        };
        if name == b".ord" || name == b".git" || (rel.is_empty() && name.starts_with(b".ord-init-"))
        {
            continue;
        }
        if check_entry_name(name).is_err() || is_hfs_repository_alias(name) {
            queue.cancel();
            return;
        }
        path_buf.truncate(prefix_len);
        path_buf.extend_from_slice(name);
        let path = path_buf.as_slice();
        let cached_ft = dir_entry.file_type;
        let cached_meta = dir_entry.take_metadata();
        if !verify_parallel_entry(
            abs,
            dir_fd,
            &dir_entry.os,
            path,
            prefix_len,
            ignored,
            cached_ft,
            cached_meta,
            rules,
            shared,
            queue,
            pending,
        ) {
            queue.cancel();
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_parallel_entry(
    dir_abs: &Path,
    dir_fd: &mut DirFdSlot,
    name_os: &OsStr,
    path: &[u8],
    basename_start: usize,
    ignored: bool,
    cached_ft: Option<DirEntryKind>,
    cached_meta: Option<Metadata>,
    rules: &Arc<IgnoreRules>,
    shared: &SharedVerifyState<'_>,
    queue: &VerifyQueue,
    pending: &mut Vec<VerifyWorkItem>,
) -> bool {
    let basename = path.get(basename_start..).unwrap_or(path);
    let prechecked_idx = match preclassify_entry(cached_ft, cached_meta.as_ref()) {
        PreClassifiedEntry::RealDir => {
            let dir_ignored =
                ignored || rules.is_ignored_in_scope_with_basename(path, basename, true);
            if dir_ignored && !shared.state.records.any_under(path, |_| true) {
                return true;
            }
            pending.push(VerifyWorkItem::Dir {
                abs: dir_abs.join(name_os),
                anchor: dir_fd.retain_anchor(&queue.fd_budget, name_os),
                rel: path.to_vec(),
                ignored: dir_ignored,
                rules: Arc::clone(rules),
            });
            return true;
        }
        PreClassifiedEntry::PrunableNonDir => match shared.state.records.index_of(path) {
            Some(idx) => Some(idx),
            None => {
                return ignored || rules.is_ignored_in_scope_with_basename(path, basename, false);
            }
        },
        PreClassifiedEntry::Unknown => None,
    };

    let meta = match cached_meta {
        Some(m) => EntryMeta::Std(m),
        None => match probe_entry_meta(
            dir_abs,
            #[cfg(unix)]
            dir_fd.as_fd(),
            name_os,
        ) {
            Ok(m) => m,
            Err(_) => return false,
        },
    };
    let coarse_kind = meta.classify_without_path();
    if coarse_kind == FsEntryKind::RealDir {
        if prechecked_idx.is_some() {
            return false;
        }
        let dir_ignored = ignored || rules.is_ignored_in_scope_with_basename(path, basename, true);
        if dir_ignored && !shared.state.records.any_under(path, |_| true) {
            return true;
        }
        pending.push(VerifyWorkItem::Dir {
            abs: dir_abs.join(name_os),
            anchor: dir_fd.retain_anchor(&queue.fd_budget, name_os),
            rel: path.to_vec(),
            ignored: dir_ignored,
            rules: Arc::clone(rules),
        });
        return true;
    }

    let idx = match prechecked_idx {
        Some(idx) => idx,
        None => match shared.state.records.index_of(path) {
            Some(idx) => idx,
            None => {
                return ignored || rules.is_ignored_in_scope_with_basename(path, basename, false);
            }
        },
    };

    if !shared.mark_visited(idx) {
        return false;
    }
    verify_tracked_meta(shared.state, idx, dir_abs, name_os, &meta, coarse_kind)
}

#[cfg(test)]
pub(super) fn run_verify_panic_shutdown_probe(bg_workers: usize) -> Result<bool, CliError> {
    let queue = VerifyQueue::new();
    let probe_count = bg_workers.max(2);
    {
        let mut state = queue.lock.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight = probe_count;
    }
    std::thread::scope(|scope| {
        for worker_idx in 0..bg_workers {
            let queue_ref = &queue;
            let _ = std::thread::Builder::new()
                .name(format!("ord-wc-verify-panic-{worker_idx}"))
                .spawn_scoped(scope, move || {
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        if worker_idx == 0 {
                            panic!("intentional verify worker panic for shutdown test");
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
        return Err(
            KernelError::Io(io::Error::other("parallel verify worker thread panicked")).into(),
        );
    }
    Ok(!queue.is_cancelled())
}
