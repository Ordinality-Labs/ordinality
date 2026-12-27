//! Worker-thread directory and entry scanning logic for parallel [`super::Scan`].

use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pqvcs_kernel::history::{check_entry_name, EntryKind};

use crate::wc::file_kind;
use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{fingerprint_of_metadata, mtime_ns, Entry, PathState, WcRecord};
use crate::wc::tree::join;

use super::super::batch::{file_fingerprint, FileOutcome};
use super::super::helpers::{
    has_nested_repository, list_dir, nested_repository, symlink_metadata, DirListingEntry, Warning,
};
use super::super::paths::under;
use super::super::ScopeMatch;
use super::{InFlightGuard, ParallelCtx, WalkEvent, WorkItem, WorkQueue, PARALLEL_FLAT_THRESHOLD};

/// Directory-level context passed across per-entry worker helpers.
struct DirFrame<'r> {
    parent_abs: &'r Path,
    rel: &'r [u8],
    ignored: bool,
    in_scope: bool,
    rules: &'r Arc<IgnoreRules>,
}

/// Worker handle bundling shared read-only context and the work queue.
pub(super) struct Worker<'a, 'b, 'q> {
    pub(super) ctx: &'b ParallelCtx<'a, 'b>,
    pub(super) queue: &'q WorkQueue<'a>,
}

impl<'a> Worker<'a, '_, '_> {
    pub(super) fn run(&self) {
        while let Some(item) = self.queue.pop() {
            let _guard = InFlightGuard(self.queue);
            match item {
                WorkItem::Dir {
                    slot,
                    abs,
                    rel,
                    ignored,
                    in_scope,
                    rules,
                } => {
                    let events = self.process_dir(&abs, &rel, ignored, in_scope, rules);
                    self.queue.store_result(slot, events);
                }
                WorkItem::Entries {
                    slot,
                    parent_abs,
                    rel,
                    ignored,
                    in_scope,
                    rules,
                    entries,
                } => {
                    let mut events = Vec::with_capacity(entries.len());
                    let frame = DirFrame {
                        parent_abs: &parent_abs,
                        rel: &rel,
                        ignored,
                        in_scope,
                        rules: &rules,
                    };
                    self.process_entries(&frame, entries, &mut events);
                    self.queue.store_result(slot, events);
                }
            }
        }
    }

    fn process_dir(
        &self,
        abs: &Path,
        rel: &[u8],
        ignored: bool,
        in_scope: bool,
        mut rules: Arc<IgnoreRules>,
    ) -> Vec<WalkEvent<'a>> {
        let mut events = Vec::new();
        let names = match list_dir(abs) {
            Ok(n) => n,
            Err(e) if !rel.is_empty() && e.kind() == io::ErrorKind::NotFound => {
                events.push(WalkEvent::UnmarkSeen(rel.to_vec()));
                return events;
            }
            Err(e) => {
                if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                    if self.ctx.tracked_under(rel) {
                        events.push(WalkEvent::Keep(rel.to_vec()));
                        events.push(WalkEvent::Warn(Warning::NestedRepository {
                            path: rel.to_vec(),
                        }));
                    }
                    return events;
                }
                events.push(WalkEvent::Unreadable {
                    path: rel.to_vec(),
                    error: e.to_string(),
                });
                return events;
            }
        };
        if !rel.is_empty() {
            match has_nested_repository(abs, &names) {
                Ok(true) => {
                    if self.ctx.tracked_under(rel) {
                        events.push(WalkEvent::Keep(rel.to_vec()));
                        events.push(WalkEvent::Warn(Warning::NestedRepository {
                            path: rel.to_vec(),
                        }));
                    }
                    return events;
                }
                Ok(false) => {}
                Err(e) => {
                    events.push(WalkEvent::Unreadable {
                        path: rel.to_vec(),
                        error: e.to_string(),
                    });
                    return events;
                }
            }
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
                Err(e) => {
                    events.push(WalkEvent::Unreadable {
                        path: rel.to_vec(),
                        error: format!(".gitignore: {e}"),
                    });
                    return events;
                }
            }
        }
        if names.len() >= PARALLEL_FLAT_THRESHOLD {
            return self.queue.alloc_and_push_chunks(
                Arc::new(abs.to_path_buf()),
                Arc::new(rel.to_vec()),
                ignored,
                in_scope,
                rules,
                names,
            );
        }
        events.reserve(names.len());
        let frame = DirFrame {
            parent_abs: abs,
            rel,
            ignored,
            in_scope,
            rules: &rules,
        };
        self.process_entries(&frame, names, &mut events);
        events
    }

    fn process_entries(
        &self,
        frame: &DirFrame<'_>,
        entries: Vec<DirListingEntry>,
        events: &mut Vec<WalkEvent<'a>>,
    ) {
        for mut dir_entry in entries {
            let Some(name) = dir_entry.name.take() else {
                if frame.in_scope {
                    let lossy = dir_entry.os.to_string_lossy().into_owned().into_bytes();
                    events.push(WalkEvent::Warn(Warning::BadName {
                        path: join(frame.rel, &lossy),
                    }));
                }
                continue;
            };
            if name == b".ord"
                || name == b".git"
                || (frame.rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            let path = join(frame.rel, &name);
            let entry_scope = if frame.in_scope {
                ScopeMatch::InScope
            } else {
                self.ctx.scope_match(&path)
            };
            if entry_scope == ScopeMatch::Outside {
                continue;
            }
            let hfs_alias = is_hfs_repository_alias(&name);
            if check_entry_name(&name).is_err() || hfs_alias {
                if hfs_alias && self.ctx.tracked_under(&path) {
                    events.push(WalkEvent::Keep(path.clone()));
                }
                events.push(WalkEvent::Warn(Warning::BadName { path }));
                continue;
            }
            let basename_start = path.len().saturating_sub(name.len());
            let cached_ft = dir_entry.file_type;
            let cached_meta = dir_entry.take_metadata();
            if entry_scope == ScopeMatch::AncestorOnly {
                self.process_ancestor_dir(
                    frame,
                    &dir_entry.os,
                    path,
                    basename_start,
                    cached_ft,
                    cached_meta,
                    events,
                );
            } else {
                self.process_entry(
                    frame,
                    &dir_entry.os,
                    path,
                    basename_start,
                    cached_ft,
                    cached_meta,
                    events,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_dir(
        &self,
        frame: &DirFrame<'_>,
        os_name: &OsStr,
        joined_abs: Option<PathBuf>,
        path: Vec<u8>,
        basename_start: usize,
        in_scope: bool,
        events: &mut Vec<WalkEvent<'a>>,
    ) {
        if self
            .ctx
            .old
            .get(&path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule)
        {
            let abs = joined_abs.unwrap_or_else(|| frame.parent_abs.join(os_name));
            match nested_repository(&abs) {
                Ok(false) => {}
                Ok(true) => {
                    if self.ctx.tracked_under(&path) {
                        events.push(WalkEvent::Keep(path.clone()));
                        events.push(WalkEvent::Warn(Warning::NestedRepository { path }));
                    }
                }
                Err(e) => events.push(WalkEvent::Unreadable {
                    path,
                    error: e.to_string(),
                }),
            }
            return;
        }
        let basename = path.get(basename_start..).unwrap_or(&path);
        let ignored = frame.ignored
            || frame
                .rules
                .is_ignored_in_scope_with_basename(&path, basename, true);
        if ignored && !self.ctx.tracked_under(&path) {
            return;
        }
        let abs = joined_abs.unwrap_or_else(|| frame.parent_abs.join(os_name));
        let slot =
            self.queue
                .alloc_and_push_dir(abs, path, ignored, in_scope, Arc::clone(frame.rules));
        events.push(WalkEvent::Slot(slot));
    }

    #[allow(clippy::too_many_arguments)]
    fn process_ancestor_dir(
        &self,
        frame: &DirFrame<'_>,
        os_name: &OsStr,
        path: Vec<u8>,
        basename_start: usize,
        cached_ft: Option<fs::FileType>,
        cached_meta: Option<Metadata>,
        events: &mut Vec<WalkEvent<'a>>,
    ) {
        if self.ctx.is_skipped(&path) {
            return;
        }
        if let Some(ft) = cached_ft {
            if ft.is_dir() && !ft.is_symlink() {
                if let Some(watched) = self.ctx.watched_key(&path) {
                    events.push(WalkEvent::MarkSeen(watched));
                }
                self.enqueue_dir(frame, os_name, None, path, basename_start, false, events);
            }
            return;
        }
        let child_abs = frame.parent_abs.join(os_name);
        let meta = match cached_meta {
            Some(m) => m,
            None => match symlink_metadata(&child_abs) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                Err(e) => {
                    if let Some(watched) = self.ctx.watched_key(&path) {
                        events.push(WalkEvent::MarkSeen(watched));
                    }
                    events.push(WalkEvent::Unreadable {
                        path,
                        error: e.to_string(),
                    });
                    return;
                }
            },
        };
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            if let Some(watched) = self.ctx.watched_key(&path) {
                events.push(WalkEvent::MarkSeen(watched));
            }
            self.enqueue_dir(
                frame,
                os_name,
                Some(child_abs),
                path,
                basename_start,
                false,
                events,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_entry(
        &self,
        frame: &DirFrame<'_>,
        os_name: &OsStr,
        path: Vec<u8>,
        basename_start: usize,
        cached_ft: Option<fs::FileType>,
        cached_meta: Option<Metadata>,
        events: &mut Vec<WalkEvent<'a>>,
    ) {
        if self.ctx.is_skipped(&path) {
            return;
        }
        let mut prechecked = None;
        if let Some(ft) = cached_ft {
            if ft.is_dir() && !ft.is_symlink() {
                if let Some(watched) = self.ctx.watched_key(&path) {
                    events.push(WalkEvent::MarkSeen(watched));
                }
                self.enqueue_dir(frame, os_name, None, path, basename_start, true, events);
                return;
            }
            if ft.is_file() || ft.is_symlink() {
                let old_entry = self.ctx.old.get_with_index(&path);
                let old_rec = self.ctx.old_state.records.get_with_index(&path);
                let has_nondirectory_entry =
                    old_entry.is_some_and(|(_, entry)| entry.kind != EntryKind::Directory);
                let checkout_record =
                    old_rec.is_some_and(|(_, r)| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(&path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (frame.ignored
                        || frame
                            .rules
                            .is_ignored_in_scope_with_basename(&path, basename, false))
                {
                    return;
                }
                prechecked = Some((old_entry, old_rec));
            }
        }
        let child_abs = frame.parent_abs.join(os_name);
        let meta = match cached_meta {
            Some(m) => m,
            None => match symlink_metadata(&child_abs) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                Err(e) => {
                    if let Some(watched) = self.ctx.watched_key(&path) {
                        events.push(WalkEvent::MarkSeen(watched));
                    }
                    events.push(WalkEvent::Unreadable {
                        path,
                        error: e.to_string(),
                    });
                    return;
                }
            },
        };
        if let Some(watched) = self.ctx.watched_key(&path) {
            events.push(WalkEvent::MarkSeen(watched));
        }
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            self.enqueue_dir(
                frame,
                os_name,
                Some(child_abs),
                path,
                basename_start,
                true,
                events,
            );
            return;
        }
        let (old_entry, old_rec) = match prechecked {
            Some(pair) => pair,
            None => {
                let old_entry = self.ctx.old.get_with_index(&path);
                let old_rec = self.ctx.old_state.records.get_with_index(&path);
                let has_nondirectory_entry =
                    old_entry.is_some_and(|(_, entry)| entry.kind != EntryKind::Directory);
                let checkout_record =
                    old_rec.is_some_and(|(_, r)| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(&path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (frame.ignored
                        || frame
                            .rules
                            .is_ignored_in_scope_with_basename(&path, basename, false))
                {
                    return;
                }
                (old_entry, old_rec)
            }
        };
        let (old_entry_idx, old_entry) = match old_entry {
            Some((idx, entry)) => (Some(idx), Some(entry)),
            None => (None, None),
        };
        let (old_rec_idx, old_rec) = match old_rec {
            Some((idx, rec)) => (Some(idx), Some(rec)),
            None => (None, None),
        };
        if matches!(
            old_rec.map(|r| &r.state),
            Some(PathState::Unmaterialized { .. })
        ) {
            return;
        }
        if ft.is_symlink() {
            let mtime = mtime_ns(&meta);
            let fp = fingerprint_of_metadata(&meta);
            if let Some(rec) = old_rec
                && let PathState::Normal(entry) = &rec.state
                && entry.kind == EntryKind::Symlink
                && self.ctx.old_state.is_fresh(rec, meta.len(), mtime, fp)
            {
                events.push(WalkEvent::CleanSymlink {
                    path,
                    entry: entry.clone(),
                    size: meta.len(),
                    mtime,
                    old_entry_idx,
                    old_rec_idx,
                });
            } else {
                events.push(WalkEvent::DirtySymlink {
                    abs: child_abs,
                    path,
                    meta,
                    old_entry_idx,
                    old_rec_idx,
                });
            }
        } else if ft.is_file() {
            self.process_regular_file(
                child_abs,
                path,
                meta,
                old_entry_idx,
                old_entry,
                old_rec_idx,
                old_rec,
                events,
            );
        } else {
            events.push(WalkEvent::Keep(path.clone()));
            events.push(WalkEvent::Warn(Warning::OtherKind { path }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_regular_file(
        &self,
        child_abs: PathBuf,
        path: Vec<u8>,
        meta: Metadata,
        old_entry_idx: Option<usize>,
        old_entry: Option<&'a Entry>,
        old_rec_idx: Option<usize>,
        old_rec: Option<&'a WcRecord>,
        events: &mut Vec<WalkEvent<'a>>,
    ) {
        let mtime = mtime_ns(&meta);
        let state = old_rec.map(|r| &r.state);
        let kind = file_kind::classify_regular_file(&meta, old_entry.map(|e| e.kind));
        let git_link_target = if self.ctx.symlinks_as_files
            && !matches!(state, Some(PathState::SymlinkAsFile { .. }))
        {
            old_entry
                .filter(|entry| entry.kind == EntryKind::Symlink)
                .map(|entry| entry.target.clone())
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
        let has_nondirectory_entry =
            old_entry.is_some_and(|entry| entry.kind != EntryKind::Directory);
        if matches!(state, None | Some(PathState::Normal(_)))
            && !has_nondirectory_entry
            && self.ctx.max_new != 0
            && meta.len() > self.ctx.max_new
            && !self.ctx.include.iter().any(|p| under(&path, p))
        {
            events.push(WalkEvent::TooLarge(path, meta.len()));
            return;
        }
        if let Some((rec, id)) = known {
            let current_fp = fingerprint_of_metadata(&meta);
            if self
                .ctx
                .old_state
                .is_fresh(rec, meta.len(), mtime, current_fp)
            {
                let fp = file_fingerprint(&child_abs, &meta, meta.len(), mtime);
                if git_link_target.is_none()
                    && let (Some(entry_idx), Some(old_e), Some(rec_idx)) =
                        (old_entry_idx, old_entry, old_rec_idx)
                    && let PathState::Normal(e) = &rec.state
                    && *old_e == *e
                    && rec.size == meta.len()
                    && rec.mtime_ns == mtime
                    && rec.fingerprint == fp
                {
                    events.push(WalkEvent::UnchangedTracked { entry_idx, rec_idx });
                    return;
                }
                events.push(WalkEvent::CleanFile {
                    outcome: FileOutcome {
                        path,
                        size: meta.len(),
                        mtime,
                        fingerprint: fp,
                        kind,
                        git_link_target,
                        old_state: state,
                        old_entry_idx,
                        old_rec_idx,
                    },
                    id: id.clone(),
                });
                return;
            }
        }
        events.push(WalkEvent::DirtyFile {
            abs: child_abs,
            path,
            meta,
            old_entry_idx,
            old_rec_idx,
        });
    }
}
