//! Directory traversal and per-entry scanning for [`Scan`].

use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::{classify_metadata, os_bytes, FsEntryKind};
use pqvcs_kernel::chunk::{
    read_blob_from_reader, read_small_file_blob, SmallFileBlob, CHUNK_THRESHOLD,
};
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::regular_file::open_read_only;
use pqvcs_kernel::KernelError;

use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{reason, Entry, PathState, WcFingerprint, WcRecord};
use crate::wc::tree::join;

use super::batch::{FileOutcome, Read};
use super::helpers::{has_nested_repository, nested_repository, symlink_metadata, Warning};
use super::input::EntryLookup;
use super::meta::{
    list_dir_with_handle, probe_entry_meta, DirEntryKind, DirListing, EntryMeta, LazyPath,
};
use super::paths::{ancestors, store_blob, under};
use super::{Scan, ScopeMatch};

impl<'a> Scan<'a> {
    /// Steps 1 to 3 for the directory `abs`, at `rel` (`b""` for the root).
    /// `ignored` says whether an ancestor is ignored. `in_scope` is `true`
    /// when the entire subtree under `rel` is within [`Scan::path_scope`].
    pub(super) fn walk(
        &mut self,
        abs: &Path,
        rel: &[u8],
        ignored: bool,
        in_scope: bool,
    ) -> Result<(), CliError> {
        let DirListing {
            entries: names,
            #[cfg(unix)]
            dir_fd,
        } = match list_dir_with_handle(abs) {
            Ok(listing) => listing,
            Err(e) if !rel.is_empty() && e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(rel);
                return Ok(());
            }
            Err(e) => {
                // An execute-only (`0111`) nested repository fails `list_dir`
                // with `PermissionDenied` but still allows `symlink_metadata`
                // on `.ord`/`.git`. Fall back to `nested_repository` on
                // non-root `list_dir` failures so `Warning::NestedRepository`
                // and tracked-entry retention still fire.
                if !rel.is_empty() && matches!(nested_repository(abs), Ok(true)) {
                    if self.tracked_under(rel) {
                        self.kept.push(rel.to_vec());
                        self.warn(Warning::NestedRepository { path: rel.to_vec() });
                    }
                    return Ok(());
                }
                self.unreadable(rel, &e);
                return Ok(());
            }
        };
        if !rel.is_empty() {
            let is_nested = match has_nested_repository(abs, &names) {
                Ok(nested) => nested,
                Err(e) => {
                    self.unreadable(rel, &e);
                    return Ok(());
                }
            };
            if is_nested {
                if self.tracked_under(rel) {
                    self.kept.push(rel.to_vec());
                    self.warn(Warning::NestedRepository { path: rel.to_vec() });
                }
                return Ok(());
            }
        }
        // A `.gitignore` this directory can't read would let ignored files in,
        // so the whole directory is kept as it was instead.
        // Gate the probe on a case-insensitive listing check, then open by
        // name so the disk's own name rules apply: a case-insensitive disk
        // finds `.GitIgnore` too, as Git does there.
        let mut pushed_scope = false;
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
                    if rel.is_empty() {
                        self.rules.add_file(b"", &c);
                    } else {
                        pushed_scope = self.rules.push_scope(rel, &c);
                    }
                }
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.unreadable(rel, &format_args!(".gitignore: {e}"));
                    return Ok(());
                }
            }
        }
        let mut result = Ok(());
        let mut path_buf = Vec::with_capacity(rel.len().saturating_add(64));
        path_buf.extend_from_slice(rel);
        if !rel.is_empty() {
            path_buf.push(b'/');
        }
        let prefix_len = path_buf.len();
        #[cfg(unix)]
        let borrowed_fd = dir_fd.as_deref().map(AsFd::as_fd);
        for mut dir_entry in names {
            let Some(name) = dir_entry.name.as_deref() else {
                if in_scope {
                    let lossy = dir_entry.os.to_string_lossy().into_owned().into_bytes();
                    self.warn(Warning::BadName {
                        path: join(rel, &lossy),
                    });
                }
                continue;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            path_buf.truncate(prefix_len);
            path_buf.extend_from_slice(name);
            let path = path_buf.as_slice();
            let entry_scope = if in_scope {
                ScopeMatch::InScope
            } else {
                self.scope_match(path)
            };
            if entry_scope == ScopeMatch::Outside {
                continue;
            }
            let hfs_alias = is_hfs_repository_alias(name);
            if check_entry_name(name).is_err() || hfs_alias {
                if hfs_alias && self.tracked_under(path) {
                    self.kept.push(path.to_vec());
                }
                self.warn(Warning::BadName {
                    path: path.to_vec(),
                });
                continue;
            }
            let basename_start = prefix_len;
            let cached_ft = dir_entry.file_type;
            let cached_meta = dir_entry.take_metadata();
            let entry_res = if entry_scope == ScopeMatch::AncestorOnly {
                self.descend_ancestor_dir(
                    abs,
                    #[cfg(unix)]
                    borrowed_fd,
                    &dir_entry.os,
                    path,
                    basename_start,
                    ignored,
                    cached_ft,
                    cached_meta,
                )
            } else {
                self.entry(
                    abs,
                    #[cfg(unix)]
                    borrowed_fd,
                    &dir_entry.os,
                    path,
                    basename_start,
                    ignored,
                    cached_ft,
                    cached_meta,
                )
            };
            if let Err(e) = entry_res {
                result = Err(e);
                break;
            }
        }
        #[cfg(unix)]
        drop(dir_fd);
        if pushed_scope {
            self.rules.pop_scope();
        }
        result
    }

    /// Descends into a proper ancestor directory of [`Scan::path_scope`]
    /// without scanning non-directory entries at the ancestor path itself.
    #[allow(clippy::too_many_arguments)]
    fn descend_ancestor_dir(
        &mut self,
        dir_abs: &Path,
        #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
        name_os: &OsStr,
        path: &[u8],
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<DirEntryKind>,
        cached_meta: Option<Metadata>,
    ) -> Result<(), CliError> {
        if self.is_skipped(path) {
            return Ok(());
        }
        #[cfg(unix)]
        if let Some(ft) = cached_ft {
            if ft == DirEntryKind::Dir {
                self.mark_seen(path);
                let child_abs = dir_abs.join(name_os);
                return self.entry_dir(&child_abs, path, basename_start, ignored, false);
            }
            return Ok(());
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
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    self.mark_seen(path);
                    self.unreadable(path, &e);
                    return Ok(());
                }
            },
        };
        if meta.classify_without_path() == FsEntryKind::RealDir {
            self.mark_seen(path);
            let child_abs = dir_abs.join(name_os);
            return self.entry_dir(&child_abs, path, basename_start, ignored, false);
        }
        Ok(())
    }

    /// Whether `path` matches a skip-worktree or preserved-conflict entry
    /// (exact or under the volume's `NameFolding`).
    fn is_skipped(&self, path: &[u8]) -> bool {
        self.input.is_skipped(path)
    }

    /// Directory handling for Step 3: submodule non-descent, ignore filtering,
    /// and recursive walk.
    fn entry_dir(
        &mut self,
        abs: &Path,
        path: &[u8],
        basename_start: usize,
        ignored: bool,
        in_scope: bool,
    ) -> Result<(), CliError> {
        // A Submodule_Entry is kept whole and its path is not entered,
        // whatever the submodule checkout holds (Requirement 11.2). Check
        // for nested-repository markers directly here so checked-out
        // submodules still emit `Warning::NestedRepository` without
        // listing their contents.
        if self
            .input
            .old
            .get_ref(path)
            .is_some_and(|(kind, _)| kind == EntryKind::Submodule)
        {
            match nested_repository(abs) {
                Ok(false) => {}
                Ok(true) => {
                    if self.tracked_under(path) {
                        let owned = path.to_vec();
                        self.kept.push(owned.clone());
                        self.warn(Warning::NestedRepository { path: owned });
                    }
                }
                Err(e) => self.unreadable(path, &e),
            }
            return Ok(());
        }
        let basename = path.get(basename_start..).unwrap_or(path);
        let ignored = ignored
            || self
                .rules
                .is_ignored_in_scope_with_basename(path, basename, true);
        if ignored && !self.tracked_under(path) {
            return Ok(());
        }
        self.walk(abs, path, ignored, in_scope)
    }

    /// Step 3 for one directory entry.
    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        dir_abs: &Path,
        #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
        name_os: &OsStr,
        path: &[u8],
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<DirEntryKind>,
        cached_meta: Option<Metadata>,
    ) -> Result<(), CliError> {
        // Git's sparse checkout or `ord resolve`'s preserved conflict list owns
        // this path. It is added back from the Tree in step 4, whatever is or
        // is not on disk here.
        if self.is_skipped(path) {
            return Ok(());
        }
        #[cfg(unix)]
        let prechecked = if let Some(ft) = cached_ft {
            if ft == DirEntryKind::Dir {
                self.mark_seen(path);
                let child_abs = dir_abs.join(name_os);
                return self.entry_dir(&child_abs, path, basename_start, ignored, true);
            }
            if matches!(ft, DirEntryKind::File | DirEntryKind::Symlink) {
                // A file or link has nothing below it, so only an entry or a
                // Checkout record at exactly this path makes it tracked.
                let lookup = self.input.lookup_entry(path);
                // Empty-directory markers are Git round-trip metadata, not
                // tracked file content, so they do not make a replacement file
                // tracked.
                let has_nondirectory_entry = lookup
                    .old_entry
                    .is_some_and(|(kind, _)| kind != EntryKind::Directory);
                let checkout_record = lookup
                    .old_rec
                    .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(path, basename, false))
                {
                    return Ok(());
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
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    self.mark_seen(path);
                    self.unreadable(path, &e);
                    return Ok(());
                }
            },
        };
        self.mark_seen(path);
        let lazy_abs = LazyPath::Child {
            dir: dir_abs,
            name: name_os,
        };
        let kind = meta.classify_at(&lazy_abs);
        if kind == FsEntryKind::RealDir {
            let child_abs = dir_abs.join(name_os);
            return self.entry_dir(&child_abs, path, basename_start, ignored, true);
        }
        let lookup = match prechecked {
            Some(l) => l,
            None => {
                // A file or link has nothing below it, so only an entry or a
                // Checkout record at exactly this path makes it tracked.
                let lookup = self.input.lookup_entry(path);
                // Empty-directory markers are Git round-trip metadata, not
                // tracked file content, so they do not make a replacement file
                // tracked.
                let has_nondirectory_entry = lookup
                    .old_entry
                    .is_some_and(|(kind, _)| kind != EntryKind::Directory);
                let checkout_record = lookup
                    .old_rec
                    .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
                let basename = path.get(basename_start..).unwrap_or(path);
                if !has_nondirectory_entry
                    && !checkout_record
                    && (ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(path, basename, false))
                {
                    return Ok(());
                }
                lookup
            }
        };
        // Step 4 keeps an Unmaterialized_Path's entry over whatever is here,
        // file, link or anything else, and warns.
        if matches!(
            lookup.old_rec.map(|r| &r.state),
            Some(PathState::Unmaterialized { .. })
        ) {
            return Ok(());
        }
        match kind {
            FsEntryKind::Symlink => self.symlink(lazy_abs, path, &meta, lookup),
            FsEntryKind::RealFile => self.file(lazy_abs, path, &meta, lookup),
            FsEntryKind::RealDir | FsEntryKind::ReparsePoint | FsEntryKind::Other => {
                // A socket, device, FIFO, or Windows reparse point (such as an
                // NTFS junction): nothing to read, so the previous entry stays
                // rather than reading as deleted.
                let owned = path.to_vec();
                self.kept.push(owned.clone());
                self.warn(Warning::OtherKind { path: owned });
                Ok(())
            }
        }
    }

    pub(super) fn symlink(
        &mut self,
        abs: LazyPath<'_>,
        path: &[u8],
        meta: &EntryMeta,
        lookup: EntryLookup<'a>,
    ) -> Result<(), CliError> {
        let mtime = meta.mtime_ns();
        let fp = meta.fingerprint();
        if let Some(rec) = lookup.old_rec
            && let PathState::Normal(entry) = &rec.state
            && entry.kind == EntryKind::Symlink
            && self.input.old_state.is_fresh(rec, meta.len(), mtime, fp)
        {
            if let (Some(oi), Some((ok, ot)), Some(ri)) =
                (lookup.old_idx, lookup.old_entry, lookup.rec_idx)
                && ok == entry.kind
                && *ot == entry.target
                && rec.size == meta.len()
                && rec.mtime_ns == mtime
                && rec.fingerprint.is_none()
            {
                if let Some(slot) = self.visited_old.get_mut(oi) {
                    *slot = true;
                }
                if let Some(slot) = self.visited_records.get_mut(ri) {
                    *slot = true;
                }
                return Ok(());
            }
            let entry = entry.clone();
            self.record(
                path.to_vec(),
                PathState::Normal(entry.clone()),
                entry,
                meta.len(),
                mtime,
                None,
            );
            return Ok(());
        }
        let abs_path = abs.to_cow();
        let target = match fs::read_link(abs_path.as_ref()) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(path, &e);
                return Ok(());
            }
        };
        let Some(bytes) = os_bytes(target.as_os_str()) else {
            self.unreadable(path, &"the link target isn't valid Unicode");
            return Ok(());
        };
        let target = store_blob(self.batch, &bytes)?;
        let entry = Entry {
            kind: EntryKind::Symlink,
            target,
        };
        self.record(
            path.to_vec(),
            PathState::Normal(entry.clone()),
            entry,
            meta.len(),
            mtime,
            None,
        );
        Ok(())
    }

    pub(super) fn record(
        &mut self,
        path: Vec<u8>,
        state: PathState,
        entry: Entry,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) {
        self.record_state_only(
            &path,
            WcRecord {
                state,
                size,
                mtime_ns,
                fingerprint,
            },
        );
        self.set_logical_entry(path, entry);
    }

    pub(super) fn file(
        &mut self,
        abs: LazyPath<'_>,
        path: &[u8],
        meta: &EntryMeta,
        lookup: EntryLookup<'a>,
    ) -> Result<(), CliError> {
        let mtime = meta.mtime_ns();
        let rec = lookup.old_rec;
        let state = rec.map(|r| &r.state);
        let kind = meta.classify_regular_file(lookup.old_entry.map(|(k, _)| k));
        let git_link_target = if self.input.symlinks_as_files
            && !matches!(state, Some(PathState::SymlinkAsFile { .. }))
        {
            lookup
                .old_entry
                .filter(|(k, _)| *k == EntryKind::Symlink)
                .map(|(_, target)| target.clone())
        } else {
            None
        };
        let known = match (rec, state) {
            (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
            (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
                s.disk_content().map(|id| (r, id))
            }
            _ => None,
        };
        // Pending_Paths, conflicts and links written as files are Checkout's
        // own, so the size cap is only for plain untracked files.
        let has_nondirectory_entry = lookup
            .old_entry
            .is_some_and(|(k, _)| k != EntryKind::Directory);
        if matches!(state, None | Some(PathState::Normal(_)))
            && !has_nondirectory_entry
            && self.input.max_new != 0
            && meta.len() > self.input.max_new
            && !self.input.include.iter().any(|p| under(path, p))
        {
            self.report.too_large.push((path.to_vec(), meta.len()));
            return Ok(());
        }
        // Fast path: unchanged file matching its WC_State record (Requirement 8.7).
        if let Some((rec, id)) = known {
            let current_fp = meta.fingerprint();
            if self
                .input
                .old_state
                .is_fresh(rec, meta.len(), mtime, current_fp)
            {
                let fp = meta.file_fingerprint(&abs, meta.len(), mtime);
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
                    if let Some(slot) = self.visited_old.get_mut(oi) {
                        *slot = true;
                    }
                    if let Some(slot) = self.visited_records.get_mut(ri) {
                        *slot = true;
                    }
                    return Ok(());
                }
                self.apply_file_outcome(
                    FileOutcome {
                        path: path.to_vec(),
                        size: meta.len(),
                        mtime,
                        fingerprint: fp,
                        kind,
                        git_link_target,
                        old_state: state,
                    },
                    id.clone(),
                )?;
                return Ok(());
            }
        }
        #[cfg(any(test, debug_assertions))]
        super::helpers::note_file_open();
        let abs_path = abs.to_cow();
        let abs_full = LazyPath::Full(abs_path.as_ref());
        let mut file = match open_read_only(abs_path.as_ref()) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.unmark_seen(path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(path, &e);
                return Ok(());
            }
        };
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        if link {
            let (encoded, size) = match read_blob_from_reader(&mut file, meta.len()) {
                Ok(pair) => pair,
                Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    self.unmark_seen(path);
                    return Ok(());
                }
                Err(KernelError::Io(e)) => {
                    self.unreadable(path, &e);
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            let fp = meta.file_fingerprint(&abs_full, size, mtime);
            return self.enqueue_small_file(
                encoded,
                FileOutcome {
                    path: path.to_vec(),
                    size,
                    mtime,
                    fingerprint: fp,
                    kind,
                    git_link_target,
                    old_state: state,
                },
            );
        }
        if meta.len() < CHUNK_THRESHOLD {
            match read_small_file_blob(&mut file, meta.len()) {
                Ok(SmallFileBlob::Blob { encoded, len: size }) => {
                    let fp = meta.file_fingerprint(&abs_full, size, mtime);
                    return self.enqueue_small_file(
                        encoded,
                        FileOutcome {
                            path: path.to_vec(),
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                    );
                }
                Ok(SmallFileBlob::ReachedThreshold { prefix }) => {
                    let (id, size) = match self.store_streamed_file(path, Some(prefix), file)? {
                        Read::Stored(id, size) => (id, size),
                        Read::Gone | Read::Failed => return Ok(()),
                    };
                    let fp = meta.file_fingerprint(&abs_full, size, mtime);
                    self.apply_file_outcome(
                        FileOutcome {
                            path: path.to_vec(),
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                        id,
                    )?;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.unmark_seen(path);
                    return Ok(());
                }
                Err(e) => {
                    self.unreadable(path, &e);
                    return Ok(());
                }
            }
        }
        let (id, size) = match self.store_streamed_file(path, None, file)? {
            Read::Stored(id, size) => (id, size),
            Read::Gone | Read::Failed => return Ok(()),
        };
        let fp = meta.file_fingerprint(&abs_full, size, mtime);
        self.apply_file_outcome(
            FileOutcome {
                path: path.to_vec(),
                size,
                mtime,
                fingerprint: fp,
                kind,
                git_link_target,
                old_state: state,
            },
            id,
        )?;
        Ok(())
    }

    /// Whether scanning or another keep rule already put a structurally
    /// overlapping entry in the logical new Tree.
    pub(super) fn overlaps_new_entry(&self, path: &[u8]) -> bool {
        self.logical_has_under(path)
            || ancestors(path).any(|ancestor| self.logical_contains(ancestor))
    }

    /// Step 4, and the paths kept in step 3.
    ///
    /// Returns `true` when any restored non-directory kept entry did not have a
    /// matching record in `old_state.records`.
    pub(super) fn add_back(&mut self, opaque: &[Vec<u8>]) -> bool {
        let old = self.input.old;
        let old_state = self.input.old_state;
        let mut kept_missing_record = false;
        for prefix in std::mem::take(&mut self.kept) {
            old.for_each_under(&prefix, |k, kind, target| {
                let recorded_by_opaque = kind == EntryKind::Submodule
                    && (!self.has_path_scope() || self.in_path_scope(k));
                if kind != EntryKind::Directory
                    && !recorded_by_opaque
                    && old_state.records.get(k).and_then(|r| r.state.entry_ref())
                        != Some((kind, target))
                {
                    kept_missing_record = true;
                }
                self.put_entry(
                    k.to_vec(),
                    Entry {
                        kind,
                        target: target.clone(),
                    },
                );
            });
            for k in old_state.records.keys_under(&prefix) {
                if let Some(r) = old_state.records.get(&k) {
                    // Not looked at now, so never trusted without reading.
                    let rec = WcRecord {
                        mtime_ns: 0,
                        fingerprint: None,
                        ..r.clone()
                    };
                    self.record_state_only(&k, rec);
                }
            }
        }
        for path in opaque {
            if self.has_path_scope() && !self.in_path_scope(path) {
                continue;
            }
            let Some((e_kind, e_target)) = old.get_ref(path) else {
                continue;
            };
            let e = Entry {
                kind: e_kind,
                target: e_target.clone(),
            };
            if e.kind != EntryKind::Submodule {
                if e.kind == EntryKind::Directory && self.overlaps_new_entry(path) {
                    continue;
                }
                self.put_entry(path.clone(), e);
                continue;
            }
            // Checkout never writes a submodule, so it is an
            // Unmaterialized_Path even without Checkout's record, never a
            // deletion. A record already there is kept, but its entry follows
            // the current Tree: the record may have been written for an older
            // submodule commit before a restore that Checkout did not touch.
            let reason = old_state
                .records
                .get(path)
                .and_then(|r| match &r.state {
                    PathState::Unmaterialized { reason: why, .. } => Some(why.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| reason::UNSUPPORTED_KIND.to_vec());
            let kept = self.logical_get_ref(path) == Some((e.kind, &e.target));
            let displaced = self.put_entry(path.clone(), e.clone());
            if !kept && (displaced || self.seen.contains(path.as_slice())) {
                self.warn(Warning::UnmaterializedKept { path: path.clone() });
            }
            self.record_state_only(
                path,
                WcRecord {
                    state: PathState::Unmaterialized { entry: e, reason },
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
            );
        }
        for (idx, (path, rec)) in old_state.records.iter().enumerate() {
            if self.visited_records.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let keep = match &rec.state {
                // Requirement 8.9.
                PathState::Unmaterialized { entry, .. } => {
                    let displaced = self.put_entry(path.to_vec(), entry.clone());
                    if displaced || self.seen.contains(path) {
                        self.warn(Warning::UnmaterializedKept {
                            path: path.to_vec(),
                        });
                    }
                    true
                }
                // Not on disk at all: a Pending_Path's file gone missing is
                // not a deletion to record (Requirement 8.12), and a conflict
                // that Checkout wrote no file for is untouched (Requirement 8.10).
                PathState::Pending {
                    wanted: Some(w), ..
                } if !self.seen.contains(path) => {
                    self.put_entry(path.to_vec(), w.clone());
                    true
                }
                PathState::ConflictWritten {
                    conflict,
                    written: None,
                } if !self.seen.contains(path) => {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    self.put_entry(path.to_vec(), entry);
                    true
                }
                _ => false,
            };
            if keep {
                let rec = WcRecord {
                    mtime_ns: 0,
                    fingerprint: None,
                    ..rec.clone()
                };
                self.record_state_only(path, rec);
            }
        }
        kept_missing_record
    }
}
