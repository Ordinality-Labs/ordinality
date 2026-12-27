//! Bounded parallel directory traversal and metadata checking for [`Scan`].
//!
//! Runs read-only `list_dir`, nested-repository checks, `.gitignore` reads,
//! `symlink_metadata`, and clean-file freshness checks on `std::thread::scope`
//! workers while preserving exact depth-first pre-order and keeping all dirty
//! file reads, `FILE_OPEN_COUNT` accounting, and `!Sync` `ObjectStore` writes
//! on the main thread.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::NameFolding;
use crate::wc::state::{Entry, FlatEntries, PathState, WcState};

use super::batch::FileOutcome;
use super::helpers::{is_symlink_metadata_log_active, scan_worker_count, DirListingEntry, Warning};
use super::paths::{folded_path_key, under};
use super::{Scan, ScopeMatch};

mod worker;
use worker::Worker;

/// Minimum entry count in a single directory to split into parallel chunks.
const PARALLEL_FLAT_THRESHOLD: usize = 256;

/// Number of directory entries per parallel chunk for large flat directories.
const PARALLEL_CHUNK_SIZE: usize = 128;

/// Minimum previously tracked file count to parallelize even a single-subdir root.
const PARALLEL_TRACKED_THRESHOLD: usize = 128;

/// Read-only view of [`Scan`] shared across worker threads.
struct ParallelCtx<'a, 'b> {
    max_new: u64,
    include: &'a [Vec<u8>],
    path_scope: &'b [Vec<u8>],
    scope_folded: &'b [Vec<u8>],
    old: &'a FlatEntries,
    old_state: &'a WcState,
    symlinks_as_files: bool,
    folding: NameFolding,
    skip_paths: &'b BTreeSet<Vec<u8>>,
    skip_folded: &'b BTreeSet<Vec<u8>>,
    watch_seen: &'b HashSet<&'a [u8]>,
}

impl<'a> ParallelCtx<'a, '_> {
    fn scope_match(&self, path: &[u8]) -> ScopeMatch {
        if self.path_scope.is_empty() {
            return ScopeMatch::InScope;
        }
        let mut ancestor = false;
        if self.folding.any() {
            let folded = folded_path_key(self.folding, path);
            for scope in self.scope_folded {
                if under(&folded, scope) {
                    return ScopeMatch::InScope;
                }
                if under(scope, &folded) {
                    ancestor = true;
                }
            }
        } else {
            for scope in self.path_scope {
                if under(path, scope) {
                    return ScopeMatch::InScope;
                }
                if under(scope, path) {
                    ancestor = true;
                }
            }
        }
        if ancestor {
            ScopeMatch::AncestorOnly
        } else {
            ScopeMatch::Outside
        }
    }

    fn is_skipped(&self, path: &[u8]) -> bool {
        if self.skip_paths.is_empty() {
            return false;
        }
        self.skip_paths.contains(path)
            || (self.folding.any()
                && self
                    .skip_folded
                    .contains(&folded_path_key(self.folding, path)))
    }

    fn tracked_under(&self, path: &[u8]) -> bool {
        self.old
            .any_under(path, |entry| entry.kind != EntryKind::Directory)
            || self
                .old_state
                .records
                .any_under(path, |r| !matches!(r.state, PathState::Normal(_)))
    }

    fn watched_key(&self, path: &[u8]) -> Option<&'a [u8]> {
        if self.watch_seen.is_empty() {
            return None;
        }
        self.watch_seen.get(path).copied()
    }
}

/// One ordered event produced by a worker thread, replayed in exact depth-first
/// pre-order on the main thread.
enum WalkEvent<'a> {
    Slot(usize),
    Warn(Warning),
    Keep(Vec<u8>),
    Unreadable {
        path: Vec<u8>,
        error: String,
    },
    MarkSeen(&'a [u8]),
    UnmarkSeen(Vec<u8>),
    TooLarge(Vec<u8>, u64),
    /// Fast path for a clean tracked regular file whose `WcRecord` and `Entry`
    /// are unchanged and already fresh.
    UnchangedTracked {
        entry_idx: usize,
        rec_idx: usize,
    },
    CleanFile {
        outcome: FileOutcome<'a>,
        id: ObjectId,
    },
    CleanSymlink {
        path: Vec<u8>,
        entry: Entry,
        size: u64,
        mtime: u64,
        old_entry_idx: Option<usize>,
        old_rec_idx: Option<usize>,
    },
    DirtyFile {
        abs: PathBuf,
        path: Vec<u8>,
        meta: Metadata,
        old_entry_idx: Option<usize>,
        old_rec_idx: Option<usize>,
    },
    DirtySymlink {
        abs: PathBuf,
        path: Vec<u8>,
        meta: Metadata,
        old_entry_idx: Option<usize>,
        old_rec_idx: Option<usize>,
    },
}

enum WorkItem {
    Dir {
        slot: usize,
        abs: PathBuf,
        rel: Vec<u8>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
    },
    Entries {
        slot: usize,
        parent_abs: Arc<PathBuf>,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        entries: Vec<DirListingEntry>,
    },
}

struct QueueState {
    pending: VecDeque<WorkItem>,
    in_flight: usize,
    next_slot: usize,
}

struct WorkQueue<'a> {
    state: Mutex<QueueState>,
    cvar: Condvar,
    results: Mutex<Vec<Option<Vec<WalkEvent<'a>>>>>,
}

impl<'a> WorkQueue<'a> {
    fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                pending: VecDeque::new(),
                in_flight: 0,
                next_slot: 1,
            }),
            cvar: Condvar::new(),
            results: Mutex::new(vec![None]),
        }
    }

    fn alloc_and_push_dir(
        &self,
        abs: PathBuf,
        rel: Vec<u8>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
    ) -> usize {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = st.next_slot;
        st.next_slot = st.next_slot.saturating_add(1);
        st.pending.push_back(WorkItem::Dir {
            slot,
            abs,
            rel,
            ignored,
            in_scope,
            rules,
        });
        self.cvar.notify_one();
        slot
    }

    fn alloc_and_push_chunks(
        &self,
        parent_abs: Arc<PathBuf>,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        in_scope: bool,
        rules: Arc<IgnoreRules>,
        mut entries: Vec<DirListingEntry>,
    ) -> Vec<WalkEvent<'a>> {
        let cap = entries
            .len()
            .saturating_add(PARALLEL_CHUNK_SIZE.saturating_sub(1))
            .checked_div(PARALLEL_CHUNK_SIZE)
            .unwrap_or(0);
        let mut events = Vec::with_capacity(cap);
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !entries.is_empty() {
            let chunk_len = entries.len().min(PARALLEL_CHUNK_SIZE);
            let chunk: Vec<DirListingEntry> = entries.drain(..chunk_len).collect();
            let slot = st.next_slot;
            st.next_slot = st.next_slot.saturating_add(1);
            st.pending.push_back(WorkItem::Entries {
                slot,
                parent_abs: Arc::clone(&parent_abs),
                rel: Arc::clone(&rel),
                ignored,
                in_scope,
                rules: Arc::clone(&rules),
                entries: chunk,
            });
            events.push(WalkEvent::Slot(slot));
        }
        self.cvar.notify_all();
        events
    }

    fn store_result(&self, slot: usize, events: Vec<WalkEvent<'a>>) {
        let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        if results.len() <= slot {
            results.resize_with(slot.saturating_add(1), || None);
        }
        if let Some(cell) = results.get_mut(slot) {
            *cell = Some(events);
        }
    }

    fn pop(&self) -> Option<WorkItem> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(item) = st.pending.pop_front() {
                st.in_flight = st.in_flight.saturating_add(1);
                return Some(item);
            }
            if st.in_flight == 0 {
                self.cvar.notify_all();
                return None;
            }
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn finish_one(&self) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.in_flight = st.in_flight.saturating_sub(1);
        if st.in_flight == 0 && st.pending.is_empty() {
            self.cvar.notify_all();
        }
    }
}

struct InFlightGuard<'q, 'a>(&'q WorkQueue<'a>);

impl Drop for InFlightGuard<'_, '_> {
    fn drop(&mut self) {
        self.0.finish_one();
    }
}

impl<'a> Scan<'a> {
    /// Whether this directory should switch from single-threaded traversal to
    /// the bounded `std::thread::scope` worker pool.
    pub(super) fn should_walk_parallel(&self, names: &[DirListingEntry]) -> bool {
        if scan_worker_count() <= 1 || is_symlink_metadata_log_active() {
            return false;
        }
        if names.len() >= PARALLEL_FLAT_THRESHOLD {
            return true;
        }
        let mut dir_count = 0usize;
        for entry in names {
            let Some(name) = entry.name.as_deref() else {
                continue;
            };
            if name == b".ord" || name == b".git" {
                continue;
            }
            if entry
                .file_type
                .is_some_and(|ft| ft.is_dir() && !ft.is_symlink())
            {
                dir_count = dir_count.saturating_add(1);
                if dir_count >= 2 {
                    return true;
                }
            }
        }
        dir_count >= 1 && self.old.len() >= PARALLEL_TRACKED_THRESHOLD
    }

    /// Parallelizes traversal of `abs` (whose `list_dir` and `.gitignore` have
    /// already been loaded) across bounded `std::thread::scope` workers, then
    /// replays collected events in exact depth-first pre-order on the main thread.
    pub(super) fn walk_parallel(
        &mut self,
        abs: &Path,
        rel: &[u8],
        ignored: bool,
        in_scope: bool,
        names: Vec<DirListingEntry>,
    ) -> Result<(), CliError> {
        let worker_count = scan_worker_count();
        let rules = Arc::new(self.rules.clone());
        let mut slots = {
            let ctx = ParallelCtx {
                max_new: self.max_new,
                include: self.include,
                path_scope: &self.path_scope,
                scope_folded: &self.scope_folded,
                old: self.old,
                old_state: self.old_state,
                symlinks_as_files: self.symlinks_as_files,
                folding: self.folding,
                skip_paths: &self.skip_paths,
                skip_folded: &self.skip_folded,
                watch_seen: &self.watch_seen,
            };
            let queue = WorkQueue::new();
            let parent_abs = Arc::new(abs.to_path_buf());
            let rel_arc = Arc::new(rel.to_vec());
            if names.len() >= PARALLEL_FLAT_THRESHOLD {
                let root_events = queue
                    .alloc_and_push_chunks(parent_abs, rel_arc, ignored, in_scope, rules, names);
                queue.store_result(0, root_events);
            } else {
                let mut st = queue.state.lock().unwrap_or_else(PoisonError::into_inner);
                st.pending.push_back(WorkItem::Entries {
                    slot: 0,
                    parent_abs,
                    rel: rel_arc,
                    ignored,
                    in_scope,
                    rules,
                    entries: names,
                });
            }

            std::thread::scope(|scope| {
                let bg = worker_count.saturating_sub(1);
                let mut handles = Vec::with_capacity(bg);
                for _ in 0..bg {
                    let worker = Worker {
                        ctx: &ctx,
                        queue: &queue,
                    };
                    handles.push(scope.spawn(move || worker.run()));
                }
                Worker {
                    ctx: &ctx,
                    queue: &queue,
                }
                .run();
                for handle in handles {
                    if let Err(payload) = handle.join() {
                        std::panic::resume_unwind(payload);
                    }
                }
            });

            queue
                .results
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
        };

        self.replay_slot(&mut slots, 0)
    }

    fn replay_slot(
        &mut self,
        slots: &mut [Option<Vec<WalkEvent<'a>>>],
        root_slot: usize,
    ) -> Result<(), CliError> {
        let Some(root_events) = slots.get_mut(root_slot).and_then(Option::take) else {
            return Ok(());
        };
        let mut stack = vec![root_events.into_iter()];
        while let Some(iter) = stack.last_mut() {
            let Some(event) = iter.next() else {
                stack.pop();
                continue;
            };
            match event {
                WalkEvent::Slot(child_slot) => {
                    if let Some(child_events) = slots.get_mut(child_slot).and_then(Option::take) {
                        stack.push(child_events.into_iter());
                    }
                }
                WalkEvent::Warn(w) => self.warn(w),
                WalkEvent::Keep(p) => self.kept.push(p),
                WalkEvent::Unreadable { path, error } => self.unreadable(&path, &error),
                WalkEvent::MarkSeen(watched) => {
                    self.seen.insert(watched);
                }
                WalkEvent::UnmarkSeen(path) => self.unmark_seen(&path),
                WalkEvent::TooLarge(path, size) => self.report.too_large.push((path, size)),
                WalkEvent::UnchangedTracked { entry_idx, rec_idx } => {
                    if let Some(slot) = self.visited_records.get_mut(rec_idx) {
                        *slot = true;
                    }
                    if !self.upserts.is_empty()
                        && let Some((path, _)) = self.old_state.records.get_index(rec_idx)
                    {
                        self.upserts.remove(path);
                    }
                    if let Some(slot) = self.visited_old.get_mut(entry_idx) {
                        *slot = true;
                    }
                    if !self.entry_delta.is_empty()
                        && let Some((path, _)) = self.old.get_index(entry_idx)
                    {
                        self.entry_delta.remove(path);
                    }
                }
                WalkEvent::CleanFile { outcome, id } => {
                    self.apply_file_outcome(outcome, id)?;
                }
                WalkEvent::CleanSymlink {
                    path,
                    entry,
                    size,
                    mtime,
                    old_entry_idx,
                    old_rec_idx,
                } => {
                    self.record_at(
                        path,
                        old_entry_idx,
                        old_rec_idx,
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
                    old_entry_idx,
                    old_rec_idx,
                } => {
                    let old_entry =
                        old_entry_idx.and_then(|i| self.old.get_index(i).map(|(_, e)| (i, e)));
                    let old_rec = old_rec_idx
                        .and_then(|i| self.old_state.records.get_index(i).map(|(_, r)| (i, r)));
                    self.file(&abs, path, &meta, old_entry, old_rec)?;
                }
                WalkEvent::DirtySymlink {
                    abs,
                    path,
                    meta,
                    old_entry_idx,
                    old_rec_idx,
                } => {
                    let old_rec = old_rec_idx
                        .and_then(|i| self.old_state.records.get_index(i).map(|(_, r)| r));
                    self.symlink(&abs, path, &meta, old_entry_idx, old_rec_idx, old_rec)?;
                }
            }
        }
        Ok(())
    }
}
