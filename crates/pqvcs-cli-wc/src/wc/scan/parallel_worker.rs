//! Worker-thread directory listing, ignore filtering, metadata probing, and
//! freshness classification for parallel working-copy walks.

use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_kernel::chunk::{
    read_blob_from_reader, read_small_file_blob, SmallFileBlob, CHUNK_THRESHOLD,
};
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::regular_file::open_read_only;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::PathState;
use crate::wc::tree::join;

use super::helpers::{
    has_nested_repository, nested_repository, symlink_metadata, DirListingEntry, Warning,
};
use super::input::EntryLookup;
use super::meta::{
    list_dir_with_handle, probe_entry_meta, DirEntryKind, DirListing, EntryMeta, LazyPath,
};
use super::parallel::{
    DirResult, WalkEvent, WorkItem, WorkQueue, FILE_CHUNK_MIN_ENTRIES, FILE_CHUNK_SIZE,
};
use super::paths::{os_bytes, under};
use super::{ScanInput, ScopeMatch};

/// Conservative upper bound on canonical `Blob` header framing overhead when
/// reserving pre-read bytes prior to reading a small file.
const BLOB_HEADER_ESTIMATE: usize = 32;

pub(super) fn worker_loop(
    queue: &WorkQueue,
    input: &ScanInput<'_>,
    #[cfg(test)] log_metadata: bool,
) {
    let mut pending = Vec::new();
    let mut current = queue.pop();
    while let Some(item) = current {
        pending.clear();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            run_work_item(
                item,
                input,
                queue,
                &mut pending,
                #[cfg(test)]
                log_metadata,
            );
        }));
        if outcome.is_err() {
            #[cfg(test)]
            if log_metadata {
                let _ = super::helpers::take_symlink_metadata_log_state();
            }
            queue.abort_on_panic();
            return;
        }
        if queue.is_panicked() {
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

fn run_work_item(
    item: WorkItem,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    pending: &mut Vec<WorkItem>,
    #[cfg(test)] log_metadata: bool,
) {
    #[cfg(test)]
    if log_metadata {
        super::helpers::set_symlink_metadata_log_state(Some(Vec::new()));
    }
    match item {
        WorkItem::Dir {
            abs,
            rel,
            ignored,
            in_scope,
            rules,
            slot,
        } => {
            #[allow(unused_mut)]
            let mut result =
                walk_dir_task(&abs, &rel, ignored, in_scope, rules, input, queue, pending);
            #[cfg(test)]
            if log_metadata {
                result.metadata_log =
                    super::helpers::take_symlink_metadata_log_state().unwrap_or_default();
            }
            let _ = slot.set(result);
        }
        WorkItem::Chunk {
            abs,
            #[cfg(unix)]
            dir_fd,
            rel,
            ignored,
            in_scope,
            rules,
            entries,
            slot,
        } => {
            let mut events = Vec::with_capacity(entries.len());
            #[cfg(any(test, debug_assertions))]
            let mut file_opens = 0usize;
            process_entries(
                &abs,
                #[cfg(unix)]
                dir_fd.as_deref().map(AsFd::as_fd),
                &rel,
                ignored,
                in_scope,
                &rules,
                entries,
                input,
                queue,
                pending,
                &mut events,
                #[cfg(any(test, debug_assertions))]
                &mut file_opens,
            );
            #[cfg(unix)]
            drop(dir_fd);
            #[cfg(test)]
            let metadata_log = if log_metadata {
                super::helpers::take_symlink_metadata_log_state().unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = slot.set(DirResult {
                events,
                #[cfg(any(test, debug_assertions))]
                file_opens,
                #[cfg(test)]
                metadata_log,
            });
        }
    }
}

fn emit_unreadable(events: &mut Vec<WalkEvent>, path: Vec<u8>, error: String) {
    events.push(WalkEvent::Kept(path.clone()));
    events.push(WalkEvent::Warning(Warning::Unreadable { path, error }));
}

fn empty_dir_result(events: Vec<WalkEvent>) -> DirResult {
    DirResult {
        events,
        #[cfg(any(test, debug_assertions))]
        file_opens: 0,
        #[cfg(test)]
        metadata_log: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn walk_dir_task(
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    in_scope: bool,
    rules: Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    pending: &mut Vec<WorkItem>,
) -> DirResult {
    let mut events = Vec::new();
    let DirListing {
        entries: names,
        #[cfg(unix)]
        dir_fd,
    } = match list_dir_with_handle(abs) {
        Ok(listing) => listing,
        Err(e) if !rel.is_empty() && e.kind() == io::ErrorKind::NotFound => {
            if input.is_watched(rel) {
                events.push(WalkEvent::UnmarkSeen(rel.to_vec()));
            }
            return empty_dir_result(events);
        }
        Err(e) => {
            if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                if input.tracked_under(rel) {
                    events.push(WalkEvent::Kept(rel.to_vec()));
                    events.push(WalkEvent::Warning(Warning::NestedRepository {
                        path: rel.to_vec(),
                    }));
                }
                return empty_dir_result(events);
            }
            emit_unreadable(&mut events, rel.to_vec(), e.to_string());
            return empty_dir_result(events);
        }
    };
    if !rel.is_empty() {
        let is_nested = match has_nested_repository(abs, &names) {
            Ok(nested) => nested,
            Err(e) => {
                emit_unreadable(&mut events, rel.to_vec(), e.to_string());
                return empty_dir_result(events);
            }
        };
        if is_nested {
            if input.tracked_under(rel) {
                events.push(WalkEvent::Kept(rel.to_vec()));
                events.push(WalkEvent::Warning(Warning::NestedRepository {
                    path: rel.to_vec(),
                }));
            }
            return empty_dir_result(events);
        }
    }
    let mut local_rules = rules;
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
            if classify_metadata(&m) == FsEntryKind::RealFile {
                fs::read(&file).map(Some)
            } else {
                Ok(None)
            }
        }) {
            Ok(Some(c)) => {
                let mut cloned = (*local_rules).clone();
                if rel.is_empty() {
                    cloned.add_file(b"", &c);
                    local_rules = Arc::new(cloned);
                } else if cloned.push_scope(rel, &c) {
                    local_rules = Arc::new(cloned);
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                emit_unreadable(&mut events, rel.to_vec(), format!(".gitignore: {e}"));
                return empty_dir_result(events);
            }
        }
    }

    #[cfg(any(test, debug_assertions))]
    let mut file_opens = 0usize;

    if names.len() >= FILE_CHUNK_MIN_ENTRIES {
        let abs_arc = Arc::new(abs.to_path_buf());
        let rel_arc = Arc::new(rel.to_vec());
        let mut iter = names.into_iter();
        loop {
            let chunk: Vec<DirListingEntry> = iter.by_ref().take(FILE_CHUNK_SIZE).collect();
            if chunk.is_empty() {
                break;
            }
            let slot = Arc::new(OnceLock::new());
            events.push(WalkEvent::Subtree(Arc::clone(&slot)));
            pending.push(WorkItem::Chunk {
                abs: Arc::clone(&abs_arc),
                #[cfg(unix)]
                dir_fd: dir_fd.as_ref().map(Arc::clone),
                rel: Arc::clone(&rel_arc),
                ignored,
                in_scope,
                rules: Arc::clone(&local_rules),
                entries: chunk,
                slot,
            });
        }
        #[cfg(unix)]
        drop(dir_fd);
    } else {
        events.reserve(names.len());
        process_entries(
            abs,
            #[cfg(unix)]
            dir_fd.as_deref().map(AsFd::as_fd),
            rel,
            ignored,
            in_scope,
            &local_rules,
            names,
            input,
            queue,
            pending,
            &mut events,
            #[cfg(any(test, debug_assertions))]
            &mut file_opens,
        );
        #[cfg(unix)]
        drop(dir_fd);
    }

    DirResult {
        events,
        #[cfg(any(test, debug_assertions))]
        file_opens,
        #[cfg(test)]
        metadata_log: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn process_entries(
    abs: &Path,
    #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
    rel: &[u8],
    ignored: bool,
    in_scope: bool,
    rules: &Arc<IgnoreRules>,
    entries: Vec<DirListingEntry>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    pending: &mut Vec<WorkItem>,
    events: &mut Vec<WalkEvent>,
    #[cfg(any(test, debug_assertions))] file_opens: &mut usize,
) {
    let mut path_buf = Vec::with_capacity(rel.len().saturating_add(64));
    path_buf.extend_from_slice(rel);
    if !rel.is_empty() {
        path_buf.push(b'/');
    }
    let prefix_len = path_buf.len();

    for mut dir_entry in entries {
        let Some(name) = dir_entry.name.as_deref() else {
            if in_scope {
                let lossy = dir_entry.os.to_string_lossy().into_owned().into_bytes();
                events.push(WalkEvent::Warning(Warning::BadName {
                    path: join(rel, &lossy),
                }));
            }
            continue;
        };
        if name == b".ord" || name == b".git" || (rel.is_empty() && name.starts_with(b".ord-init-"))
        {
            continue;
        }
        path_buf.truncate(prefix_len);
        path_buf.extend_from_slice(name);
        let path = path_buf.as_slice();
        let entry_scope = if in_scope {
            ScopeMatch::InScope
        } else {
            input.scope_match(path)
        };
        if entry_scope == ScopeMatch::Outside {
            continue;
        }
        let hfs_alias = is_hfs_repository_alias(name);
        if check_entry_name(name).is_err() || hfs_alias {
            if hfs_alias && input.tracked_under(path) {
                events.push(WalkEvent::Kept(path.to_vec()));
            }
            events.push(WalkEvent::Warning(Warning::BadName {
                path: path.to_vec(),
            }));
            continue;
        }
        let basename_start = prefix_len;
        let cached_ft = dir_entry.file_type;
        let cached_meta = dir_entry.take_metadata();
        if entry_scope == ScopeMatch::AncestorOnly {
            process_ancestor_dir(
                abs,
                #[cfg(unix)]
                dir_fd,
                &dir_entry.os,
                path,
                basename_start,
                ignored,
                cached_ft,
                cached_meta,
                rules,
                input,
                pending,
                events,
            );
        } else {
            process_entry(
                abs,
                #[cfg(unix)]
                dir_fd,
                &dir_entry.os,
                path,
                basename_start,
                ignored,
                cached_ft,
                cached_meta,
                rules,
                input,
                queue,
                pending,
                events,
                #[cfg(any(test, debug_assertions))]
                file_opens,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_ancestor_dir(
    dir_abs: &Path,
    #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
    name_os: &OsStr,
    path: &[u8],
    basename_start: usize,
    ignored: bool,
    cached_ft: Option<DirEntryKind>,
    cached_meta: Option<Metadata>,
    rules: &Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    pending: &mut Vec<WorkItem>,
    events: &mut Vec<WalkEvent>,
) {
    if input.is_skipped(path) {
        return;
    }
    #[cfg(unix)]
    if let Some(ft) = cached_ft {
        if ft == DirEntryKind::Dir {
            if input.is_watched(path) {
                events.push(WalkEvent::MarkSeen(path.to_vec()));
            }
            process_entry_dir(
                dir_abs.join(name_os),
                path.to_vec(),
                basename_start,
                ignored,
                false,
                rules,
                input,
                pending,
                events,
            );
        }
        return;
    }
    #[cfg(not(unix))]
    let _ = cached_ft;
    let meta = match cached_meta {
        Some(m) => EntryMeta::Std(m),
        None => match probe_entry_meta(
            dir_abs,
            #[cfg(unix)]
            dir_fd,
            name_os,
        ) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                if input.is_watched(path) {
                    events.push(WalkEvent::MarkSeen(path.to_vec()));
                }
                emit_unreadable(events, path.to_vec(), e.to_string());
                return;
            }
        },
    };
    if meta.classify_without_path() == FsEntryKind::RealDir {
        if input.is_watched(path) {
            events.push(WalkEvent::MarkSeen(path.to_vec()));
        }
        process_entry_dir(
            dir_abs.join(name_os),
            path.to_vec(),
            basename_start,
            ignored,
            false,
            rules,
            input,
            pending,
            events,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn process_entry_dir(
    abs: PathBuf,
    path: Vec<u8>,
    basename_start: usize,
    ignored: bool,
    in_scope: bool,
    rules: &Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    pending: &mut Vec<WorkItem>,
    events: &mut Vec<WalkEvent>,
) {
    if input
        .old
        .get_ref(&path)
        .is_some_and(|(kind, _)| kind == EntryKind::Submodule)
    {
        match nested_repository(&abs) {
            Ok(false) => {}
            Ok(true) => {
                if input.tracked_under(&path) {
                    events.push(WalkEvent::Kept(path.clone()));
                    events.push(WalkEvent::Warning(Warning::NestedRepository { path }));
                }
            }
            Err(e) => emit_unreadable(events, path, e.to_string()),
        }
        return;
    }
    let basename = path.get(basename_start..).unwrap_or(&path);
    let ignored = ignored || rules.is_ignored_in_scope_with_basename(&path, basename, true);
    if ignored && !input.tracked_under(&path) {
        return;
    }
    let slot = Arc::new(OnceLock::new());
    events.push(WalkEvent::Subtree(Arc::clone(&slot)));
    pending.push(WorkItem::Dir {
        abs,
        rel: path,
        ignored,
        in_scope,
        rules: Arc::clone(rules),
        slot,
    });
}

#[allow(clippy::too_many_arguments)]
fn process_entry(
    dir_abs: &Path,
    #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
    name_os: &OsStr,
    path: &[u8],
    basename_start: usize,
    ignored: bool,
    cached_ft: Option<DirEntryKind>,
    cached_meta: Option<Metadata>,
    rules: &Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    pending: &mut Vec<WorkItem>,
    events: &mut Vec<WalkEvent>,
    #[cfg(any(test, debug_assertions))] file_opens: &mut usize,
) {
    if input.is_skipped(path) {
        return;
    }
    #[cfg(unix)]
    let prechecked = if let Some(ft) = cached_ft {
        if ft == DirEntryKind::Dir {
            if input.is_watched(path) {
                events.push(WalkEvent::MarkSeen(path.to_vec()));
            }
            process_entry_dir(
                dir_abs.join(name_os),
                path.to_vec(),
                basename_start,
                ignored,
                true,
                rules,
                input,
                pending,
                events,
            );
            return;
        }
        if matches!(ft, DirEntryKind::File | DirEntryKind::Symlink) {
            let lookup = input.lookup_entry(path);
            let has_nondirectory_entry = lookup
                .old_entry
                .is_some_and(|(k, _)| k != EntryKind::Directory);
            let checkout_record = lookup
                .old_rec
                .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
            let basename = path.get(basename_start..).unwrap_or(path);
            if !has_nondirectory_entry
                && !checkout_record
                && (ignored || rules.is_ignored_in_scope_with_basename(path, basename, false))
            {
                return;
            }
            Some(lookup)
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(not(unix))]
    let prechecked = {
        let _ = cached_ft;
        None
    };
    let meta = match cached_meta {
        Some(m) => EntryMeta::Std(m),
        None => match probe_entry_meta(
            dir_abs,
            #[cfg(unix)]
            dir_fd,
            name_os,
        ) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                if input.is_watched(path) {
                    events.push(WalkEvent::MarkSeen(path.to_vec()));
                }
                emit_unreadable(events, path.to_vec(), e.to_string());
                return;
            }
        },
    };
    if input.is_watched(path) {
        events.push(WalkEvent::MarkSeen(path.to_vec()));
    }
    let lazy_abs = LazyPath::Child {
        dir: dir_abs,
        name: name_os,
    };
    let kind = meta.classify_at(&lazy_abs);
    if kind == FsEntryKind::RealDir {
        process_entry_dir(
            dir_abs.join(name_os),
            path.to_vec(),
            basename_start,
            ignored,
            true,
            rules,
            input,
            pending,
            events,
        );
        return;
    }
    let lookup = match prechecked {
        Some(l) => l,
        None => {
            let lookup = input.lookup_entry(path);
            let has_nondirectory_entry = lookup
                .old_entry
                .is_some_and(|(k, _)| k != EntryKind::Directory);
            let checkout_record = lookup
                .old_rec
                .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
            let basename = path.get(basename_start..).unwrap_or(path);
            if !has_nondirectory_entry
                && !checkout_record
                && (ignored || rules.is_ignored_in_scope_with_basename(path, basename, false))
            {
                return;
            }
            lookup
        }
    };
    if matches!(
        lookup.old_rec.map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ) {
        return;
    }
    match kind {
        FsEntryKind::Symlink => {
            classify_symlink(dir_abs, name_os, path, meta, lookup, input, queue, events)
        }
        FsEntryKind::RealFile => classify_file(
            dir_abs,
            name_os,
            path,
            meta,
            lookup,
            input,
            queue,
            events,
            #[cfg(any(test, debug_assertions))]
            file_opens,
        ),
        FsEntryKind::RealDir | FsEntryKind::ReparsePoint | FsEntryKind::Other => {
            let owned = path.to_vec();
            events.push(WalkEvent::Kept(owned.clone()));
            events.push(WalkEvent::Warning(Warning::OtherKind { path: owned }));
        }
    }
}

fn adjust_preread_budget(queue: &WorkQueue, est: usize, actual: usize) -> bool {
    if actual < est {
        queue.release_preread(est.saturating_sub(actual));
        true
    } else if actual > est && !queue.try_reserve_preread(actual.saturating_sub(est)) {
        queue.release_preread(est);
        false
    } else {
        true
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn classify_symlink(
    dir_abs: &Path,
    name_os: &OsStr,
    path: &[u8],
    meta: EntryMeta,
    lookup: EntryLookup<'_>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    events: &mut Vec<WalkEvent>,
) {
    let mtime = meta.mtime_ns();
    let fp = meta.fingerprint();
    if let Some(rec) = lookup.old_rec
        && let PathState::Normal(entry) = &rec.state
        && entry.kind == EntryKind::Symlink
        && input.old_state.is_fresh(rec, meta.len(), mtime, fp)
    {
        if let (Some(oi), Some((ok, ot)), Some(ri)) =
            (lookup.old_idx, lookup.old_entry, lookup.rec_idx)
            && ok == entry.kind
            && *ot == entry.target
            && rec.size == meta.len()
            && rec.mtime_ns == mtime
            && rec.fingerprint.is_none()
        {
            events.push(WalkEvent::FreshUnchanged {
                old_idx: oi,
                rec_idx: ri,
            });
        } else {
            events.push(WalkEvent::FreshSymlink {
                path: path.to_vec(),
                entry: entry.clone(),
                size: meta.len(),
                mtime,
            });
        }
        return;
    }
    let abs = dir_abs.join(name_os);
    let est = usize::try_from(meta.len()).unwrap_or(usize::MAX).max(1);
    if !queue.try_reserve_preread(est) {
        events.push(WalkEvent::DirtySymlink {
            abs,
            path: path.to_vec(),
            meta,
            old_idx: lookup.old_idx,
            rec_idx: lookup.rec_idx,
        });
        return;
    }
    let target = match fs::read_link(&abs) {
        Ok(t) => t,
        Err(e) => {
            handle_preread_io_err(events, queue, path, est, e);
            return;
        }
    };
    let Some(target_bytes) = os_bytes(target.as_os_str()) else {
        queue.release_preread(est);
        emit_unreadable(
            events,
            path.to_vec(),
            "the link target isn't valid Unicode".to_string(),
        );
        return;
    };
    if !adjust_preread_budget(queue, est, target_bytes.len().max(1)) {
        events.push(WalkEvent::DirtySymlink {
            abs,
            path: path.to_vec(),
            meta,
            old_idx: lookup.old_idx,
            rec_idx: lookup.rec_idx,
        });
        return;
    }
    events.push(WalkEvent::PreReadSymlink {
        path: path.to_vec(),
        target_bytes,
        size: meta.len(),
        mtime,
    });
}

fn emit_dirty_file(
    events: &mut Vec<WalkEvent>,
    queue: &WorkQueue,
    abs: PathBuf,
    path: &[u8],
    meta: EntryMeta,
    lookup: EntryLookup<'_>,
) {
    #[cfg(test)]
    queue.note_preread_fallback();
    #[cfg(not(test))]
    let _ = queue;
    events.push(WalkEvent::DirtyFile {
        abs,
        path: path.to_vec(),
        meta,
        old_idx: lookup.old_idx,
        rec_idx: lookup.rec_idx,
    });
}

fn handle_preread_io_err(
    events: &mut Vec<WalkEvent>,
    queue: &WorkQueue,
    path: &[u8],
    est: usize,
    err: io::Error,
) {
    queue.release_preread(est);
    if err.kind() == io::ErrorKind::NotFound {
        events.push(WalkEvent::UnmarkSeen(path.to_vec()));
    } else {
        emit_unreadable(events, path.to_vec(), err.to_string());
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn classify_file(
    dir_abs: &Path,
    name_os: &OsStr,
    path: &[u8],
    meta: EntryMeta,
    lookup: EntryLookup<'_>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    events: &mut Vec<WalkEvent>,
    #[cfg(any(test, debug_assertions))] file_opens: &mut usize,
) {
    let mtime = meta.mtime_ns();
    let state = lookup.old_rec.map(|r| &r.state);
    let kind = meta.classify_regular_file(lookup.old_entry.map(|(k, _)| k));
    let git_link_target =
        if input.symlinks_as_files && !matches!(state, Some(PathState::SymlinkAsFile { .. })) {
            lookup
                .old_entry
                .filter(|(k, _)| *k == EntryKind::Symlink)
                .map(|(_, target)| target.clone())
        } else {
            None
        };
    let known = match (lookup.old_rec, state) {
        (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
        (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
            s.disk_content().map(|id| (r, id))
        }
        _ => None,
    };
    let has_nondirectory_entry = lookup
        .old_entry
        .is_some_and(|(k, _)| k != EntryKind::Directory);
    if matches!(state, None | Some(PathState::Normal(_)))
        && !has_nondirectory_entry
        && input.max_new != 0
        && meta.len() > input.max_new
        && !input.include.iter().any(|p| under(path, p))
    {
        events.push(WalkEvent::TooLarge(path.to_vec(), meta.len()));
        return;
    }
    if let Some((rec, id)) = known {
        let current_fp = meta.fingerprint();
        if input.old_state.is_fresh(rec, meta.len(), mtime, current_fp) {
            let lazy_abs = LazyPath::Child {
                dir: dir_abs,
                name: name_os,
            };
            let fp = meta.file_fingerprint(&lazy_abs, meta.len(), mtime);
            if git_link_target.is_none()
                && let (Some(oi), Some((ok, ot)), Some(ri)) =
                    (lookup.old_idx, lookup.old_entry, lookup.rec_idx)
                && let PathState::Normal(entry) = &rec.state
                && ok == entry.kind
                && *ot == entry.target
                && rec.size == meta.len()
                && rec.mtime_ns == mtime
                && rec.fingerprint == fp
            {
                events.push(WalkEvent::FreshUnchanged {
                    old_idx: oi,
                    rec_idx: ri,
                });
            } else {
                events.push(WalkEvent::FreshFile {
                    path: path.to_vec(),
                    size: meta.len(),
                    mtime,
                    fingerprint: fp,
                    kind,
                    git_link_target,
                    id: id.clone(),
                    rec_idx: lookup.rec_idx,
                });
            }
            return;
        }
    }

    let abs = dir_abs.join(name_os);
    let est = usize::try_from(meta.len())
        .unwrap_or(usize::MAX)
        .saturating_add(BLOB_HEADER_ESTIMATE);
    if meta.len() >= CHUNK_THRESHOLD || !queue.try_reserve_preread(est) {
        emit_dirty_file(events, queue, abs, path, meta, lookup);
        return;
    }

    #[cfg(any(test, debug_assertions))]
    {
        *file_opens = file_opens.saturating_add(1);
    }
    let mut file = match open_read_only(&abs) {
        Ok(f) => f,
        Err(e) => {
            handle_preread_io_err(events, queue, path, est, e);
            return;
        }
    };
    let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
    let (encoded, size) = if link {
        match read_blob_from_reader(&mut file, meta.len()) {
            Ok(pair) => pair,
            Err(KernelError::Io(e)) => {
                handle_preread_io_err(events, queue, path, est, e);
                return;
            }
            Err(_) => {
                queue.release_preread(est);
                emit_dirty_file(events, queue, abs, path, meta, lookup);
                return;
            }
        }
    } else {
        match read_small_file_blob(&mut file, meta.len()) {
            Ok(SmallFileBlob::Blob { encoded, len }) => (encoded, len),
            Ok(SmallFileBlob::ReachedThreshold { .. }) => {
                queue.release_preread(est);
                emit_dirty_file(events, queue, abs, path, meta, lookup);
                return;
            }
            Err(e) => {
                handle_preread_io_err(events, queue, path, est, e);
                return;
            }
        }
    };
    if !adjust_preread_budget(queue, est, encoded.len().max(1)) {
        emit_dirty_file(events, queue, abs, path, meta, lookup);
        return;
    }
    let fp = meta.file_fingerprint(&LazyPath::Full(&abs), size, mtime);
    #[cfg(test)]
    queue.note_preread_file();
    events.push(WalkEvent::PreReadFile {
        encoded,
        path: path.to_vec(),
        size,
        mtime,
        fingerprint: fp,
        kind,
        git_link_target,
        rec_idx: lookup.rec_idx,
    });
}
