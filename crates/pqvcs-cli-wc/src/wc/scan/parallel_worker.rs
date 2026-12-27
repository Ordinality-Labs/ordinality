//! Worker-thread directory listing, ignore filtering, metadata probing, and
//! freshness classification for parallel working-copy walks.

use std::fs::{self, Metadata};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use pqvcs_cli_core::helpers::{classify_metadata, classify_metadata_at, FsEntryKind};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind};

use crate::wc::file_kind;
use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, PathState, WcRecord};
use crate::wc::tree::join;

use super::batch::file_fingerprint;
use super::helpers::{
    has_nested_repository, list_dir, nested_repository, symlink_metadata, DirListingEntry, Warning,
};
use super::parallel::{
    DirResult, WalkEvent, WorkItem, WorkQueue, FILE_CHUNK_MIN_ENTRIES, FILE_CHUNK_SIZE,
};
use super::paths::under;
use super::{ScanInput, ScopeMatch};

pub(super) fn worker_loop(
    queue: &WorkQueue,
    input: &ScanInput<'_>,
    #[cfg(debug_assertions)] log_metadata: bool,
) {
    while let Some(item) = queue.pop() {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            run_work_item(
                item,
                input,
                queue,
                #[cfg(debug_assertions)]
                log_metadata,
            );
        }));
        if outcome.is_err() {
            #[cfg(debug_assertions)]
            if log_metadata {
                let _ = super::helpers::take_symlink_metadata_log_state();
            }
            queue.abort_on_panic();
            return;
        }
        queue.finish_one();
    }
}

fn run_work_item(
    item: WorkItem,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    #[cfg(debug_assertions)] log_metadata: bool,
) {
    #[cfg(debug_assertions)]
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
            let mut result = walk_dir_task(&abs, &rel, ignored, in_scope, rules, input, queue);
            #[cfg(debug_assertions)]
            if log_metadata {
                result.metadata_log =
                    super::helpers::take_symlink_metadata_log_state().unwrap_or_default();
            }
            let _ = slot.set(result);
        }
        WorkItem::Chunk {
            abs,
            rel,
            ignored,
            in_scope,
            rules,
            entries,
            slot,
        } => {
            let mut events = Vec::with_capacity(entries.len());
            process_entries(
                &abs,
                &rel,
                ignored,
                in_scope,
                &rules,
                entries,
                input,
                queue,
                &mut events,
            );
            #[cfg(debug_assertions)]
            let metadata_log = if log_metadata {
                super::helpers::take_symlink_metadata_log_state().unwrap_or_default()
            } else {
                Vec::new()
            };
            let _ = slot.set(DirResult {
                events,
                #[cfg(debug_assertions)]
                metadata_log,
            });
        }
    }
}

fn emit_unreadable(events: &mut Vec<WalkEvent>, path: Vec<u8>, error: String) {
    events.push(WalkEvent::Kept(path.clone()));
    events.push(WalkEvent::Warning(Warning::Unreadable { path, error }));
}

pub(super) fn walk_dir_task(
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    in_scope: bool,
    rules: Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
) -> DirResult {
    let mut events = Vec::new();
    let names = match list_dir(abs) {
        Ok(n) => n,
        Err(e) if !rel.is_empty() && e.kind() == io::ErrorKind::NotFound => {
            if input.is_watched(rel) {
                events.push(WalkEvent::UnmarkSeen(rel.to_vec()));
            }
            return DirResult {
                events,
                #[cfg(debug_assertions)]
                metadata_log: Vec::new(),
            };
        }
        Err(e) => {
            if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                if input.tracked_under(rel) {
                    events.push(WalkEvent::Kept(rel.to_vec()));
                    events.push(WalkEvent::Warning(Warning::NestedRepository {
                        path: rel.to_vec(),
                    }));
                }
                return DirResult {
                    events,
                    #[cfg(debug_assertions)]
                    metadata_log: Vec::new(),
                };
            }
            emit_unreadable(&mut events, rel.to_vec(), e.to_string());
            return DirResult {
                events,
                #[cfg(debug_assertions)]
                metadata_log: Vec::new(),
            };
        }
    };
    if !rel.is_empty() {
        let is_nested = match has_nested_repository(abs, &names) {
            Ok(nested) => nested,
            Err(e) => {
                emit_unreadable(&mut events, rel.to_vec(), e.to_string());
                return DirResult {
                    events,
                    #[cfg(debug_assertions)]
                    metadata_log: Vec::new(),
                };
            }
        };
        if is_nested {
            if input.tracked_under(rel) {
                events.push(WalkEvent::Kept(rel.to_vec()));
                events.push(WalkEvent::Warning(Warning::NestedRepository {
                    path: rel.to_vec(),
                }));
            }
            return DirResult {
                events,
                #[cfg(debug_assertions)]
                metadata_log: Vec::new(),
            };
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
                return DirResult {
                    events,
                    #[cfg(debug_assertions)]
                    metadata_log: Vec::new(),
                };
            }
        }
    }

    if names.len() >= FILE_CHUNK_MIN_ENTRIES {
        let abs_arc = Arc::new(abs.to_path_buf());
        let rel_arc = Arc::new(rel.to_vec());
        let mut iter = names.into_iter();
        let mut chunks = Vec::new();
        loop {
            let chunk: Vec<DirListingEntry> = iter.by_ref().take(FILE_CHUNK_SIZE).collect();
            if chunk.is_empty() {
                break;
            }
            let slot = Arc::new(OnceLock::new());
            events.push(WalkEvent::Subtree(Arc::clone(&slot)));
            chunks.push(WorkItem::Chunk {
                abs: Arc::clone(&abs_arc),
                rel: Arc::clone(&rel_arc),
                ignored,
                in_scope,
                rules: Arc::clone(&local_rules),
                entries: chunk,
                slot,
            });
        }
        queue.push_many(chunks);
    } else {
        events.reserve(names.len());
        process_entries(
            abs,
            rel,
            ignored,
            in_scope,
            &local_rules,
            names,
            input,
            queue,
            &mut events,
        );
    }

    DirResult {
        events,
        #[cfg(debug_assertions)]
        metadata_log: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn process_entries(
    abs: &Path,
    rel: &[u8],
    ignored: bool,
    in_scope: bool,
    rules: &Arc<IgnoreRules>,
    entries: Vec<DirListingEntry>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    events: &mut Vec<WalkEvent>,
) {
    for mut dir_entry in entries {
        let Some(name) = dir_entry.name.take() else {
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
        let path = join(rel, &name);
        let entry_scope = if in_scope {
            ScopeMatch::InScope
        } else {
            input.scope_match(&path)
        };
        if entry_scope == ScopeMatch::Outside {
            continue;
        }
        let hfs_alias = is_hfs_repository_alias(&name);
        if check_entry_name(&name).is_err() || hfs_alias {
            if hfs_alias && input.tracked_under(&path) {
                events.push(WalkEvent::Kept(path.clone()));
            }
            events.push(WalkEvent::Warning(Warning::BadName { path }));
            continue;
        }
        let basename_start = path.len().saturating_sub(name.len());
        let cached_ft = dir_entry.file_type;
        let cached_meta = dir_entry.take_metadata();
        let child_abs = abs.join(&dir_entry.os);
        if entry_scope == ScopeMatch::AncestorOnly {
            process_ancestor_dir(
                child_abs,
                path,
                basename_start,
                ignored,
                cached_ft,
                cached_meta,
                rules,
                input,
                queue,
                events,
            );
        } else {
            process_entry(
                child_abs,
                path,
                basename_start,
                ignored,
                cached_ft,
                cached_meta,
                rules,
                input,
                queue,
                events,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_ancestor_dir(
    abs: PathBuf,
    path: Vec<u8>,
    basename_start: usize,
    ignored: bool,
    cached_ft: Option<fs::FileType>,
    cached_meta: Option<Metadata>,
    rules: &Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    events: &mut Vec<WalkEvent>,
) {
    if input.is_skipped(&path) {
        return;
    }
    #[cfg(unix)]
    if let Some(ft) = cached_ft {
        if ft.is_dir() && !ft.is_symlink() {
            if input.is_watched(&path) {
                events.push(WalkEvent::MarkSeen(path.clone()));
            }
            process_entry_dir(
                abs,
                path,
                basename_start,
                ignored,
                false,
                rules,
                input,
                queue,
                events,
            );
        }
        return;
    }
    #[cfg(not(unix))]
    let _ = cached_ft;
    let meta = match cached_meta {
        Some(m) => m,
        None => match symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                if input.is_watched(&path) {
                    events.push(WalkEvent::MarkSeen(path.clone()));
                }
                emit_unreadable(events, path, e.to_string());
                return;
            }
        },
    };
    if classify_metadata(&meta) == FsEntryKind::RealDir {
        if input.is_watched(&path) {
            events.push(WalkEvent::MarkSeen(path.clone()));
        }
        process_entry_dir(
            abs,
            path,
            basename_start,
            ignored,
            false,
            rules,
            input,
            queue,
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
    queue: &WorkQueue,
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
    queue.push_one(WorkItem::Dir {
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
    abs: PathBuf,
    path: Vec<u8>,
    basename_start: usize,
    ignored: bool,
    cached_ft: Option<fs::FileType>,
    cached_meta: Option<Metadata>,
    rules: &Arc<IgnoreRules>,
    input: &ScanInput<'_>,
    queue: &WorkQueue,
    events: &mut Vec<WalkEvent>,
) {
    if input.is_skipped(&path) {
        return;
    }
    #[cfg(unix)]
    let prechecked = if let Some(ft) = cached_ft {
        if ft.is_dir() && !ft.is_symlink() {
            if input.is_watched(&path) {
                events.push(WalkEvent::MarkSeen(path.clone()));
            }
            process_entry_dir(
                abs,
                path,
                basename_start,
                ignored,
                true,
                rules,
                input,
                queue,
                events,
            );
            return;
        }
        if ft.is_file() || ft.is_symlink() {
            let old_idx = input.old.index_of(&path);
            let old_entry =
                old_idx.and_then(|i| input.old.get_index_ref(i).map(|(_, k, t)| (k, t)));
            let rec_idx = input.old_state.records.index_of(&path);
            let old_rec =
                rec_idx.and_then(|i| input.old_state.records.get_index(i).map(|(_, r)| r));
            let has_nondirectory_entry = old_entry.is_some_and(|(k, _)| k != EntryKind::Directory);
            let checkout_record = old_rec.is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
            let basename = path.get(basename_start..).unwrap_or(&path);
            if !has_nondirectory_entry
                && !checkout_record
                && (ignored || rules.is_ignored_in_scope_with_basename(&path, basename, false))
            {
                return;
            }
            Some((old_idx, old_entry, rec_idx, old_rec))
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
        Some(m) => m,
        None => match symlink_metadata(&abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                if input.is_watched(&path) {
                    events.push(WalkEvent::MarkSeen(path.clone()));
                }
                emit_unreadable(events, path, e.to_string());
                return;
            }
        },
    };
    if input.is_watched(&path) {
        events.push(WalkEvent::MarkSeen(path.clone()));
    }
    let kind = classify_metadata_at(&abs, &meta);
    if kind == FsEntryKind::RealDir {
        process_entry_dir(
            abs,
            path,
            basename_start,
            ignored,
            true,
            rules,
            input,
            queue,
            events,
        );
        return;
    }
    let (old_idx, old_entry, rec_idx, old_rec) = match prechecked {
        Some(quad) => quad,
        None => {
            let old_idx = input.old.index_of(&path);
            let old_entry =
                old_idx.and_then(|i| input.old.get_index_ref(i).map(|(_, k, t)| (k, t)));
            let rec_idx = input.old_state.records.index_of(&path);
            let old_rec =
                rec_idx.and_then(|i| input.old_state.records.get_index(i).map(|(_, r)| r));
            let has_nondirectory_entry = old_entry.is_some_and(|(k, _)| k != EntryKind::Directory);
            let checkout_record = old_rec.is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
            let basename = path.get(basename_start..).unwrap_or(&path);
            if !has_nondirectory_entry
                && !checkout_record
                && (ignored || rules.is_ignored_in_scope_with_basename(&path, basename, false))
            {
                return;
            }
            (old_idx, old_entry, rec_idx, old_rec)
        }
    };
    if matches!(
        old_rec.map(|r| &r.state),
        Some(PathState::Unmaterialized { .. })
    ) {
        return;
    }
    match kind {
        FsEntryKind::Symlink => classify_symlink(
            abs, path, meta, old_idx, old_entry, rec_idx, old_rec, input, events,
        ),
        FsEntryKind::RealFile => classify_file(
            abs, path, meta, old_idx, old_entry, rec_idx, old_rec, input, events,
        ),
        FsEntryKind::RealDir | FsEntryKind::ReparsePoint | FsEntryKind::Other => {
            events.push(WalkEvent::Kept(path.clone()));
            events.push(WalkEvent::Warning(Warning::OtherKind { path }));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_symlink(
    abs: PathBuf,
    path: Vec<u8>,
    meta: Metadata,
    old_idx: Option<usize>,
    old_entry: Option<(EntryKind, &ObjectId)>,
    rec_idx: Option<usize>,
    old_rec: Option<&WcRecord>,
    input: &ScanInput<'_>,
    events: &mut Vec<WalkEvent>,
) {
    let mtime = mtime_ns(&meta);
    let fp = fingerprint_of_metadata(&meta);
    if let Some(rec) = old_rec
        && let PathState::Normal(entry) = &rec.state
        && entry.kind == EntryKind::Symlink
        && input.old_state.is_fresh(rec, meta.len(), mtime, fp)
    {
        if let (Some(oi), Some((ok, ot)), Some(ri)) = (old_idx, old_entry, rec_idx)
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
                path,
                entry: entry.clone(),
                size: meta.len(),
                mtime,
            });
        }
        return;
    }
    events.push(WalkEvent::DirtySymlink { abs, path, meta });
}

#[allow(clippy::too_many_arguments)]
fn classify_file(
    abs: PathBuf,
    path: Vec<u8>,
    meta: Metadata,
    old_idx: Option<usize>,
    old_entry: Option<(EntryKind, &ObjectId)>,
    rec_idx: Option<usize>,
    old_rec: Option<&WcRecord>,
    input: &ScanInput<'_>,
    events: &mut Vec<WalkEvent>,
) {
    let mtime = mtime_ns(&meta);
    let state = old_rec.map(|r| &r.state);
    let kind = file_kind::classify_regular_file(&meta, old_entry.map(|(k, _)| k));
    let git_link_target =
        if input.symlinks_as_files && !matches!(state, Some(PathState::SymlinkAsFile { .. })) {
            old_entry
                .filter(|(k, _)| *k == EntryKind::Symlink)
                .map(|(_, target)| target.clone())
        } else {
            None
        };
    let known = match (old_rec, state) {
        (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
        (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
            s.disk_content().map(|id| (r, id))
        }
        _ => None,
    };
    let has_nondirectory_entry = old_entry.is_some_and(|(k, _)| k != EntryKind::Directory);
    if matches!(state, None | Some(PathState::Normal(_)))
        && !has_nondirectory_entry
        && input.max_new != 0
        && meta.len() > input.max_new
        && !input.include.iter().any(|p| under(&path, p))
    {
        events.push(WalkEvent::TooLarge(path, meta.len()));
        return;
    }
    if let Some((rec, id)) = known {
        let current_fp = fingerprint_of_metadata(&meta);
        if input.old_state.is_fresh(rec, meta.len(), mtime, current_fp) {
            let fp = file_fingerprint(&abs, &meta, meta.len(), mtime);
            if git_link_target.is_none()
                && let (Some(oi), Some((ok, ot)), Some(ri)) = (old_idx, old_entry, rec_idx)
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
                    path,
                    size: meta.len(),
                    mtime,
                    fingerprint: fp,
                    kind,
                    git_link_target,
                    id: id.clone(),
                    rec_idx,
                });
            }
            return;
        }
    }
    events.push(WalkEvent::DirtyFile { abs, path, meta });
}
