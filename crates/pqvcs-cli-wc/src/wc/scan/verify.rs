//! Fast stat-only verification that a working copy still matches a prior
//! [`WcState`] snapshot without opening or re-hashing regular files.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::history::{check_entry_name, EntryKind};

use crate::wc::file_kind;
use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, PathState, WcRecord, WcState};
use crate::wc::tree::join;

use super::helpers::{
    has_nested_repository, is_symlink_metadata_log_active, list_dir, load_git_excludes,
    scan_worker_count, symlink_metadata, DirListingEntry,
};

/// Minimum entry count in a single directory to split into parallel chunks.
const PARALLEL_FLAT_THRESHOLD: usize = 256;

/// Number of directory entries per parallel chunk for large flat directories.
const PARALLEL_CHUNK_SIZE: usize = 128;

/// Minimum tracked record count to parallelize even a single-subdir root.
const PARALLEL_TRACKED_THRESHOLD: usize = 128;

/// Verifies via directory listing and `symlink_metadata` alone that the
/// working copy on disk still matches `state` with no added, deleted,
/// modified, or newly unignored entries.
///
/// Any ambiguity (non-normal `PathState`, submodules, sparse checkout rules,
/// symlink-as-file mode, unreadable directories/excludes, nested repositories,
/// invalid names, or records not yet satisfying [`WcState::is_fresh`])
/// conservatively returns `Ok(false)` so the caller falls back to a full scan.
pub fn verify_wc_matches_state(
    repo: &Repo,
    state: &WcState,
    git_rules: &GitWcRules,
) -> Result<bool, CliError> {
    if git_rules.symlinks_as_files || !git_rules.sparse.is_empty() {
        return Ok(false);
    }
    for rec in state.records.values() {
        match &rec.state {
            PathState::Normal(entry) if entry.kind != EntryKind::Submodule => {}
            _ => return Ok(false),
        }
    }

    let mut rules = IgnoreRules::with_ignore_case(git_rules.ignore_case);
    if load_git_excludes(
        repo.root(),
        repo.dir(),
        git_rules.excludes.as_deref(),
        &mut rules,
    )
    .is_err()
    {
        return Ok(false);
    }

    let Ok(names) = list_dir(repo.root()) else {
        return Ok(false);
    };
    if !load_dir_gitignore(repo.root(), b"", false, &names, &mut rules) {
        return Ok(false);
    }

    if should_verify_parallel(&names, state.records.len()) {
        return Ok(verify_parallel(repo.root(), state, rules, names));
    }

    let mut verifier = Verifier {
        state,
        rules,
        visited: vec![false; state.records.len()],
        visited_count: 0,
    };
    if !verifier.walk_entries(repo.root(), b"", false, names) {
        return Ok(false);
    }
    Ok(verifier.visited_count == state.records.len())
}

fn should_verify_parallel(names: &[DirListingEntry], record_count: usize) -> bool {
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
    dir_count >= 1 && record_count >= PARALLEL_TRACKED_THRESHOLD
}

/// Reads `.gitignore` in `abs` if present and `!ignored`, returning `false` on
/// an unreadable `.gitignore`. For non-root directories, pushes a scope and
/// sets `pushed` to `true` when a scope was added.
fn load_dir_gitignore(
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    names: &[DirListingEntry],
    rules: &mut IgnoreRules,
) -> bool {
    load_dir_gitignore_scoped(abs, rel, ignored, names, rules).is_some()
}

fn load_dir_gitignore_scoped(
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    names: &[DirListingEntry],
    rules: &mut IgnoreRules,
) -> Option<bool> {
    if ignored
        || !names.iter().any(|entry| {
            entry
                .name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
        })
    {
        return Some(false);
    }
    let file = abs.join(".gitignore");
    match symlink_metadata(&file).and_then(|m| {
        if m.is_file() {
            fs::read(&file).map(Some)
        } else {
            Ok(None)
        }
    }) {
        Ok(Some(c)) => {
            if rel.is_empty() {
                rules.add_file(b"", &c);
                Some(false)
            } else {
                Some(rules.push_scope(rel, &c))
            }
        }
        Ok(None) => Some(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn verify_record_metadata(state: &WcState, rec: &WcRecord, meta: &Metadata) -> bool {
    let PathState::Normal(entry) = &rec.state else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        if entry.kind != EntryKind::Symlink {
            return false;
        }
    } else if ft.is_file() {
        let kind = file_kind::classify_regular_file(meta, Some(entry.kind));
        if kind != entry.kind {
            return false;
        }
    } else {
        return false;
    }
    let mtime = mtime_ns(meta);
    let fp = fingerprint_of_metadata(meta);
    state.is_fresh(rec, meta.len(), mtime, fp)
}

struct Verifier<'a> {
    state: &'a WcState,
    rules: IgnoreRules,
    visited: Vec<bool>,
    visited_count: usize,
}

impl Verifier<'_> {
    fn walk(&mut self, abs: &Path, rel: &[u8], ignored: bool) -> bool {
        let Ok(names) = list_dir(abs) else {
            return false;
        };
        if !rel.is_empty() && !matches!(has_nested_repository(abs, &names), Ok(false)) {
            return false;
        }
        let Some(pushed_scope) =
            load_dir_gitignore_scoped(abs, rel, ignored, &names, &mut self.rules)
        else {
            return false;
        };
        let ok = self.walk_entries(abs, rel, ignored, names);
        if pushed_scope {
            self.rules.pop_scope();
        }
        ok
    }

    fn walk_entries(
        &mut self,
        abs: &Path,
        rel: &[u8],
        ignored: bool,
        names: Vec<DirListingEntry>,
    ) -> bool {
        for mut dir_entry in names {
            let Some(name) = dir_entry.name.take() else {
                return false;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            if check_entry_name(&name).is_err() || is_hfs_repository_alias(&name) {
                return false;
            }
            let path = join(rel, &name);
            let basename_start = path.len().saturating_sub(name.len());
            let cached_ft = dir_entry.file_type;
            let cached_meta = dir_entry.take_metadata();
            if !self.entry(
                abs,
                &dir_entry.os,
                &path,
                basename_start,
                ignored,
                cached_ft,
                cached_meta,
            ) {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        parent_abs: &Path,
        os_name: &OsStr,
        path: &[u8],
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<fs::FileType>,
        cached_meta: Option<Metadata>,
    ) -> bool {
        let basename = path.get(basename_start..).unwrap_or(path);
        if let Some(ft) = cached_ft {
            if ft.is_dir() && !ft.is_symlink() {
                let dir_ignored = ignored
                    || self
                        .rules
                        .is_ignored_in_scope_with_basename(path, basename, true);
                if dir_ignored && !self.state.records.any_under(path, |_| true) {
                    return true;
                }
                let child_abs = parent_abs.join(os_name);
                return self.walk(&child_abs, path, dir_ignored);
            }
            if ft.is_file() || ft.is_symlink() {
                let Some((idx, rec)) = self.state.records.get_with_index(path) else {
                    return ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(path, basename, false);
                };
                let Some(slot) = self.visited.get_mut(idx) else {
                    return false;
                };
                if *slot {
                    return false;
                }
                *slot = true;
                self.visited_count = self.visited_count.saturating_add(1);
                let meta = match cached_meta {
                    Some(m) => m,
                    None => match symlink_metadata(&parent_abs.join(os_name)) {
                        Ok(m) => m,
                        Err(_) => return false,
                    },
                };
                return verify_record_metadata(self.state, rec, &meta);
            }
        }
        let child_abs = parent_abs.join(os_name);
        let meta = match cached_meta {
            Some(m) => m,
            None => match symlink_metadata(&child_abs) {
                Ok(m) => m,
                Err(_) => return false,
            },
        };
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            let dir_ignored = ignored
                || self
                    .rules
                    .is_ignored_in_scope_with_basename(path, basename, true);
            if dir_ignored && !self.state.records.any_under(path, |_| true) {
                return true;
            }
            return self.walk(&child_abs, path, dir_ignored);
        }
        let Some((idx, rec)) = self.state.records.get_with_index(path) else {
            // Unrecorded entry is only acceptable if ignored.
            return ignored
                || self
                    .rules
                    .is_ignored_in_scope_with_basename(path, basename, false);
        };
        let Some(slot) = self.visited.get_mut(idx) else {
            return false;
        };
        if *slot {
            return false;
        }
        *slot = true;
        self.visited_count = self.visited_count.saturating_add(1);
        verify_record_metadata(self.state, rec, &meta)
    }
}

enum VerifyWork {
    Dir {
        abs: PathBuf,
        rel: Vec<u8>,
        ignored: bool,
        rules: Arc<IgnoreRules>,
    },
    Entries {
        parent_abs: Arc<PathBuf>,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        rules: Arc<IgnoreRules>,
        entries: Vec<DirListingEntry>,
    },
}

struct VerifyQueueState {
    pending: VecDeque<VerifyWork>,
    in_flight: usize,
}

struct VerifyQueue<'a> {
    state: &'a WcState,
    visited: Vec<AtomicBool>,
    aborted: AtomicBool,
    total_visited: AtomicUsize,
    queue: Mutex<VerifyQueueState>,
    cvar: Condvar,
}

impl<'a> VerifyQueue<'a> {
    fn new(state: &'a WcState) -> Self {
        let mut visited = Vec::with_capacity(state.records.len());
        visited.resize_with(state.records.len(), || AtomicBool::new(false));
        Self {
            state,
            visited,
            aborted: AtomicBool::new(false),
            total_visited: AtomicUsize::new(0),
            queue: Mutex::new(VerifyQueueState {
                pending: VecDeque::new(),
                in_flight: 0,
            }),
            cvar: Condvar::new(),
        }
    }

    fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Relaxed)
    }

    fn abort(&self) {
        if !self.aborted.swap(true, Ordering::Relaxed) {
            let _lock = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            self.cvar.notify_all();
        }
    }

    fn push_dir(&self, abs: PathBuf, rel: Vec<u8>, ignored: bool, rules: Arc<IgnoreRules>) {
        if self.is_aborted() {
            return;
        }
        let mut st = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        st.pending.push_back(VerifyWork::Dir {
            abs,
            rel,
            ignored,
            rules,
        });
        self.cvar.notify_one();
    }

    fn push_chunks(
        &self,
        parent_abs: Arc<PathBuf>,
        rel: Arc<Vec<u8>>,
        ignored: bool,
        rules: Arc<IgnoreRules>,
        mut entries: Vec<DirListingEntry>,
    ) {
        if self.is_aborted() {
            return;
        }
        let mut st = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        while !entries.is_empty() {
            let chunk_len = entries.len().min(PARALLEL_CHUNK_SIZE);
            let chunk: Vec<DirListingEntry> = entries.drain(..chunk_len).collect();
            st.pending.push_back(VerifyWork::Entries {
                parent_abs: Arc::clone(&parent_abs),
                rel: Arc::clone(&rel),
                ignored,
                rules: Arc::clone(&rules),
                entries: chunk,
            });
        }
        self.cvar.notify_all();
    }

    fn pop(&self) -> Option<VerifyWork> {
        let mut st = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.is_aborted() {
                self.cvar.notify_all();
                return None;
            }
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
        let mut st = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        st.in_flight = st.in_flight.saturating_sub(1);
        if self.is_aborted() || (st.in_flight == 0 && st.pending.is_empty()) {
            self.cvar.notify_all();
        }
    }
}

struct VerifyInFlightGuard<'q, 'a>(&'q VerifyQueue<'a>);

impl Drop for VerifyInFlightGuard<'_, '_> {
    fn drop(&mut self) {
        self.0.finish_one();
    }
}

fn verify_parallel(
    root: &Path,
    state: &WcState,
    rules: IgnoreRules,
    names: Vec<DirListingEntry>,
) -> bool {
    let worker_count = scan_worker_count();
    let queue = VerifyQueue::new(state);
    let rules = Arc::new(rules);
    let root_abs = Arc::new(root.to_path_buf());
    let root_rel = Arc::new(Vec::new());
    if names.len() >= PARALLEL_FLAT_THRESHOLD {
        queue.push_chunks(root_abs, root_rel, false, rules, names);
    } else {
        let mut st = queue.queue.lock().unwrap_or_else(PoisonError::into_inner);
        st.pending.push_back(VerifyWork::Entries {
            parent_abs: root_abs,
            rel: root_rel,
            ignored: false,
            rules,
            entries: names,
        });
    }

    std::thread::scope(|scope| {
        let bg = worker_count.saturating_sub(1);
        let mut handles = Vec::with_capacity(bg);
        for _ in 0..bg {
            handles.push(scope.spawn(|| verify_worker_loop(&queue)));
        }
        verify_worker_loop(&queue);
        for handle in handles {
            if let Err(payload) = handle.join() {
                std::panic::resume_unwind(payload);
            }
        }
    });

    !queue.is_aborted() && queue.total_visited.load(Ordering::Relaxed) == state.records.len()
}

fn verify_worker_loop(queue: &VerifyQueue<'_>) {
    let mut local_visited = 0usize;
    while let Some(item) = queue.pop() {
        let _guard = VerifyInFlightGuard(queue);
        if queue.is_aborted() {
            break;
        }
        let ok = match item {
            VerifyWork::Dir {
                abs,
                rel,
                ignored,
                rules,
            } => verify_dir_parallel(queue, &abs, &rel, ignored, rules, &mut local_visited),
            VerifyWork::Entries {
                parent_abs,
                rel,
                ignored,
                rules,
                entries,
            } => verify_entries_parallel(
                queue,
                &parent_abs,
                &rel,
                ignored,
                &rules,
                entries,
                &mut local_visited,
            ),
        };
        if !ok {
            queue.abort();
            break;
        }
    }
    if local_visited > 0 {
        queue
            .total_visited
            .fetch_add(local_visited, Ordering::Relaxed);
    }
}

fn verify_dir_parallel(
    queue: &VerifyQueue<'_>,
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    mut rules: Arc<IgnoreRules>,
    local_visited: &mut usize,
) -> bool {
    let Ok(names) = list_dir(abs) else {
        return false;
    };
    if !rel.is_empty() && !matches!(has_nested_repository(abs, &names), Ok(false)) {
        return false;
    }
    if !ignored
        && names.iter().any(|entry| {
            entry
                .name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
        })
    {
        let file = abs.join(".gitignore");
        match symlink_metadata(&file).and_then(|m| {
            if m.is_file() {
                fs::read(&file).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(c)) => {
                let mut cloned = (*rules).clone();
                if rel.is_empty() {
                    cloned.add_file(b"", &c);
                } else {
                    let _ = cloned.push_scope(rel, &c);
                }
                rules = Arc::new(cloned);
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    if names.len() >= PARALLEL_FLAT_THRESHOLD {
        queue.push_chunks(
            Arc::new(abs.to_path_buf()),
            Arc::new(rel.to_vec()),
            ignored,
            rules,
            names,
        );
        return true;
    }
    verify_entries_parallel(queue, abs, rel, ignored, &rules, names, local_visited)
}

fn verify_entries_parallel(
    queue: &VerifyQueue<'_>,
    parent_abs: &Path,
    rel: &[u8],
    ignored: bool,
    rules: &Arc<IgnoreRules>,
    entries: Vec<DirListingEntry>,
    local_visited: &mut usize,
) -> bool {
    for mut dir_entry in entries {
        if queue.is_aborted() {
            return false;
        }
        let Some(name) = dir_entry.name.take() else {
            return false;
        };
        if name == b".ord" || name == b".git" || (rel.is_empty() && name.starts_with(b".ord-init-"))
        {
            continue;
        }
        if check_entry_name(&name).is_err() || is_hfs_repository_alias(&name) {
            return false;
        }
        let path = join(rel, &name);
        let basename_start = path.len().saturating_sub(name.len());
        let cached_ft = dir_entry.file_type;
        let cached_meta = dir_entry.take_metadata();
        if !verify_entry_parallel(
            queue,
            parent_abs,
            &dir_entry.os,
            path,
            basename_start,
            ignored,
            rules,
            cached_ft,
            cached_meta,
            local_visited,
        ) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn verify_entry_parallel(
    queue: &VerifyQueue<'_>,
    parent_abs: &Path,
    os_name: &OsStr,
    path: Vec<u8>,
    basename_start: usize,
    ignored: bool,
    rules: &Arc<IgnoreRules>,
    cached_ft: Option<fs::FileType>,
    cached_meta: Option<Metadata>,
    local_visited: &mut usize,
) -> bool {
    let basename = path.get(basename_start..).unwrap_or(&path);
    if let Some(ft) = cached_ft {
        if ft.is_dir() && !ft.is_symlink() {
            let dir_ignored =
                ignored || rules.is_ignored_in_scope_with_basename(&path, basename, true);
            if dir_ignored && !queue.state.records.any_under(&path, |_| true) {
                return true;
            }
            let child_abs = parent_abs.join(os_name);
            queue.push_dir(child_abs, path, dir_ignored, Arc::clone(rules));
            return true;
        }
        if ft.is_file() || ft.is_symlink() {
            let Some((idx, rec)) = queue.state.records.get_with_index(&path) else {
                return ignored || rules.is_ignored_in_scope_with_basename(&path, basename, false);
            };
            let Some(slot) = queue.visited.get(idx) else {
                return false;
            };
            if slot.swap(true, Ordering::Relaxed) {
                return false;
            }
            *local_visited = local_visited.saturating_add(1);
            let meta = match cached_meta {
                Some(m) => m,
                None => match symlink_metadata(&parent_abs.join(os_name)) {
                    Ok(m) => m,
                    Err(_) => return false,
                },
            };
            return verify_record_metadata(queue.state, rec, &meta);
        }
    }
    let child_abs = parent_abs.join(os_name);
    let meta = match cached_meta {
        Some(m) => m,
        None => match symlink_metadata(&child_abs) {
            Ok(m) => m,
            Err(_) => return false,
        },
    };
    let ft = meta.file_type();
    if ft.is_dir() && !ft.is_symlink() {
        let dir_ignored = ignored || rules.is_ignored_in_scope_with_basename(&path, basename, true);
        if dir_ignored && !queue.state.records.any_under(&path, |_| true) {
            return true;
        }
        queue.push_dir(child_abs, path, dir_ignored, Arc::clone(rules));
        return true;
    }
    let Some((idx, rec)) = queue.state.records.get_with_index(&path) else {
        return ignored || rules.is_ignored_in_scope_with_basename(&path, basename, false);
    };
    let Some(slot) = queue.visited.get(idx) else {
        return false;
    };
    if slot.swap(true, Ordering::Relaxed) {
        return false;
    }
    *local_visited = local_visited.saturating_add(1);
    verify_record_metadata(queue.state, rec, &meta)
}
