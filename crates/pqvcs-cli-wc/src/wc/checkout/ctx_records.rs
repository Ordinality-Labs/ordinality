#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::{BTreeSet, HashMap};
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::ops::Bound::{Excluded, Included};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
#[cfg(unix)]
use rustix::fs::{statat, symlinkat, unlinkat, AtFlags, FileType};

use crate::wc::state::{self, Entry, PathState, WcRecord};
#[cfg(not(any(target_os = "linux", windows)))]
use crate::wc::state::{fingerprint_of_metadata, mtime_ns};
use crate::wc::tree::EmptyDirs;

use super::dir_cache;
#[cfg(unix)]
use super::dir_cache::DirLookup;
#[cfg(not(target_os = "linux"))]
use super::path_helpers::abs_path;
#[cfg(windows)]
use super::path_helpers::no_link_privilege;
use super::path_helpers::{
    ancestors, descendant_bounds, is_busy, is_dir_link, is_real_dir, note_key_probe, note_key_scan,
    os_name, remove_entry, split_last,
};
use super::staging::PreparedWrite;
#[cfg(any(unix, windows))]
use super::staging::RecordMetadata;
use super::sync::PendingSync;
#[cfg(test)]
use super::test_probes::legacy_drop;
use super::{Ctx, Disk, StagedLink};

impl<'a> Ctx<'a> {
    /// Effective record for `path` in the updated `WcState`.
    pub(super) fn next_record(&self, path: &[u8]) -> Option<&WcRecord> {
        match self.next_delta.get(path) {
            Some(opt) => opt.as_ref(),
            None => self.old.records.get(path),
        }
    }

    /// Marks `path` as removed in the updated `WcState`.
    pub(super) fn next_remove(&mut self, path: &[u8]) {
        if self.old.records.contains_key(path) {
            self.next_delta.insert(path.to_vec(), None);
        } else {
            self.next_delta.remove(path);
        }
    }

    /// Iterates over all effective `(path, record)` pairs in the updated `WcState`.
    pub(super) fn next_records_iter(&self) -> impl Iterator<Item = (&[u8], &WcRecord)> {
        let old_unchanged = self
            .old
            .records
            .iter()
            .filter(|(k, _)| !self.next_delta.contains_key(*k));
        let delta_present = self
            .next_delta
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|r| (k.as_slice(), r)));
        old_unchanged.chain(delta_present)
    }

    /// Removes the records at, below and (leaf records) above `path`.
    pub(super) fn drop_record(&mut self, path: &[u8]) {
        self.drop_record_keeping(path, |_| false);
    }

    /// Like [`drop_record`], but keeps records above or below `path` matching
    /// `keep` so a blocked file-directory replacement retains both sides across
    /// initial checkout and failed retries.
    pub(super) fn drop_record_keeping(&mut self, path: &[u8], keep: impl Fn(&WcRecord) -> bool) {
        #[cfg(test)]
        if legacy_drop::enabled() {
            let mut merged = self.old.records.clone();
            for (k, v) in &self.next_delta {
                match v {
                    Some(r) => {
                        merged.insert(k.clone(), r.clone());
                    }
                    None => {
                        merged.remove(k);
                    }
                }
            }
            legacy_drop::drop_records_keeping(&mut merged, path, keep);
            let mut new_delta = BTreeMap::new();
            for k in self.old.records.keys() {
                if !merged.contains_key(k) {
                    new_delta.insert(k.to_vec(), None);
                }
            }
            for (k, v) in &merged {
                if self.old.records.get(k) != Some(v) {
                    new_delta.insert(k.to_vec(), Some(v.clone()));
                }
            }
            self.next_delta = new_delta;
            return;
        }
        note_key_probe();
        self.next_remove(path);
        let (start, end) = descendant_bounds(path);
        let delta_below: Vec<Vec<u8>> = self
            .next_delta
            .range((Included(start.clone()), Excluded(end.clone())))
            .inspect(|_| note_key_scan())
            .filter(|(_, opt)| opt.as_ref().is_some_and(|r| !keep(r)))
            .map(|(k, _)| k.clone())
            .collect();
        let old_below: Vec<Vec<u8>> = self
            .old
            .records
            .range((Included(start.as_slice()), Excluded(end.as_slice())))
            .inspect(|_| note_key_scan())
            .filter(|(k, r)| !self.next_delta.contains_key(*k) && !keep(r))
            .map(|(k, _)| k.to_vec())
            .collect();
        for k in delta_below {
            note_key_probe();
            self.next_remove(&k);
        }
        for k in old_below {
            note_key_probe();
            self.next_delta.insert(k, None);
        }
        for a in ancestors(path) {
            note_key_probe();
            if self.next_record(a).is_some_and(|r| !keep(r)) {
                self.next_remove(a);
            }
        }
    }

    /// Records `state` at `path`, with the disk's size and modification time.
    pub(super) fn set_record(&mut self, path: &[u8], state: PathState) {
        self.set_record_with_metadata(
            path,
            state,
            #[cfg(any(unix, windows))]
            None,
        );
    }

    pub(super) fn set_record_with_metadata(
        &mut self,
        path: &[u8],
        state: PathState,
        #[cfg(any(unix, windows))] captured: Option<RecordMetadata>,
    ) {
        let (size, mtime, fingerprint) = if matches!(&state, PathState::Unmaterialized { .. }) {
            (0, 0, None)
        } else {
            #[cfg(unix)]
            {
                if let Some(meta) = captured {
                    dir_cache::note_unix_set_record_captured_hit();
                    meta
                } else {
                    dir_cache::note_unix_set_record_stat();
                    let (parent, name) = split_last(path);
                    let root = self.repo.root();
                    match os_name(name) {
                        Some(name_os) => match self.dir_cache.resolve(root, parent) {
                            Ok(DirLookup::Dir(parent_fd)) => {
                                match statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) {
                                    Ok(st) => {
                                        #[allow(clippy::unnecessary_cast)]
                                        if FileType::from_raw_mode(st.st_mode as _)
                                            == FileType::RegularFile
                                        {
                                            dir_cache::FileFingerprint::from_stat(&st)
                                                .to_record_metadata()
                                        } else {
                                            (
                                                u64::try_from(st.st_size).unwrap_or(0),
                                                dir_cache::stat_mtime_ns(&st),
                                                None,
                                            )
                                        }
                                    }
                                    Err(_) => (0, 0, None),
                                }
                            }
                            #[cfg(not(target_os = "linux"))]
                            Ok(DirLookup::SearchOnly) => abs_path(root, path)
                                .and_then(|a| fs::symlink_metadata(a).ok())
                                .map_or((0, 0, None), |m| {
                                    let fp = m
                                        .file_type()
                                        .is_file()
                                        .then(|| fingerprint_of_metadata(&m))
                                        .flatten();
                                    (m.len(), mtime_ns(&m), fp)
                                }),
                            _ => (0, 0, None),
                        },
                        None => (0, 0, None),
                    }
                }
            }
            #[cfg(windows)]
            {
                if let Some(meta) = captured {
                    dir_cache::note_windows_set_record_captured_hit();
                    meta
                } else {
                    dir_cache::note_windows_set_record_path_open();
                    abs_path(self.root(), path)
                        .and_then(|a| {
                            pqvcs_cli_core::windows_file_info::record_metadata_for_path(&a).ok()
                        })
                        .unwrap_or((0, 0, None))
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                abs_path(self.root(), path)
                    .and_then(|a| fs::symlink_metadata(a).ok())
                    .map_or((0, 0, None), |m| {
                        let fp = m
                            .file_type()
                            .is_file()
                            .then(|| fingerprint_of_metadata(&m))
                            .flatten();
                        (m.len(), mtime_ns(&m), fp)
                    })
            }
        };
        match &state {
            PathState::Unmaterialized { .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Pending { wanted: None, .. })
            }),
            PathState::Pending { wanted: None, .. } => self.drop_record_keeping(path, |r| {
                matches!(r.state, PathState::Unmaterialized { .. })
            }),
            _ => self.drop_record(path),
        }
        self.next_delta.insert(
            path.to_vec(),
            Some(WcRecord {
                state,
                size,
                mtime_ns: mtime,
                fingerprint,
            }),
        );
    }

    pub(super) fn unmat(&mut self, path: &[u8], entry: &Entry, reason: &[u8]) {
        self.set_record(
            path,
            PathState::Unmaterialized {
                entry: entry.clone(),
                reason: reason.to_vec(),
            },
        );
        self.report.unmaterialized.push(path.to_vec());
    }

    /// Leaves `path` for the following Snapshot, which re-reads it.
    pub(super) fn leave(&mut self, path: &[u8]) {
        if let Some(mut r) = self.next_record(path).cloned() {
            r.mtime_ns = 0;
            r.fingerprint = None;
            self.next_delta.insert(path.to_vec(), Some(r));
        }
        self.report.left.push(path.to_vec());
    }

    /// Makes `path` a Pending_Path (Requirements 9.5, 9.11). Without a stored
    /// content for what is there, it stays as it is for the next Snapshot.
    pub(super) fn pending(&mut self, path: &[u8], wanted: Option<&Entry>, reason: &[u8]) {
        let Some(disk) = self.known.get(path).cloned() else {
            match wanted {
                Some(e) => self.unmat(path, e, reason),
                None => self.leave(path),
            }
            return;
        };
        #[cfg(any(unix, windows))]
        let captured = self.prepass_files.get(path).and_then(|pf| {
            matches!(&pf.disk, Disk::File { content: Some(id), .. } if *id == disk)
                .then(|| pf.fingerprint.to_record_metadata())
        });
        self.set_record_with_metadata(
            path,
            PathState::Pending {
                wanted: wanted.cloned(),
                disk,
                reason: reason.to_vec(),
            },
            #[cfg(any(unix, windows))]
            captured,
        );
        self.report.pending.push(path.to_vec());
    }

    /// The record a path gets when the disk holds its target entry `e`.
    pub(super) fn done_state(&mut self, e: &Entry, disk: &Disk) -> Result<PathState, CliError> {
        Ok(match e.kind {
            EntryKind::Conflict => PathState::ConflictWritten {
                conflict: e.target.clone(),
                written: self.conflict_content(&e.target)?.map(|(id, _)| id),
            },
            EntryKind::Symlink if matches!(disk, Disk::File { .. }) => PathState::SymlinkAsFile {
                target: e.target.clone(),
            },
            _ => PathState::Normal(e.clone()),
        })
    }

    /// Whether the link at `path` with target text `target` names a
    /// directory of the target Tree.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn link_names_dir(&mut self, path: &[u8], target: &[u8]) -> bool {
        if target.first().is_some_and(|b| matches!(b, b'/' | b'\\')) || target.contains(&b':') {
            return false;
        }
        let (parent, _) = split_last(path);
        let mut parts: Vec<&[u8]> = if parent.is_empty() {
            Vec::new()
        } else {
            parent.split(|&b| b == b'/').collect()
        };
        for c in target.split(|&b| b == b'/' || b == b'\\') {
            match c {
                b"" | b"." => {}
                b".." => {
                    if parts.pop().is_none() {
                        return false;
                    }
                }
                c => parts.push(c),
            }
        }
        if parts.is_empty() {
            // The working-copy root itself (escapes were rejected above).
            return !target.is_empty();
        }
        let want = parts.join(&b'/');
        if self.has_materialized_to_dir(&want).unwrap_or(false) {
            return true;
        }
        self.folding.any()
            && self
                .cache
                .has_folded_descendant_not_under(
                    &self.to_root,
                    &parts,
                    EmptyDirs::Omit,
                    &self.to_unmat,
                    self.folding,
                )
                .unwrap_or(false)
    }

    /// Stages a symlink at a temporary path next to `abs` holding `target`.
    /// Returns `(temp_path, is_dir_link, fallback_pending_sync)` where a
    /// non-`None` [`PendingSync`] indicates the link fell back to a plain
    /// staged file whose durability barrier is queued with the batch
    /// (Requirement 10.5).
    #[cfg(unix)]
    pub(super) fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        #[cfg(test)]
        if self.force_link_fallback {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        }
        #[cfg(not(test))]
        let _ = use_syncfs;
        use std::os::unix::ffi::OsStrExt;
        let temp = self.temp_path(abs);
        let temp_name = temp
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
        let (parent, _) = split_last(path);
        let root = self.repo.root();
        let res = match self.dir_cache.resolve(root, parent) {
            Ok(DirLookup::Dir(parent_fd)) => {
                let r = symlinkat(OsStr::from_bytes(target), parent_fd, temp_name)
                    .map_err(io::Error::from);
                if r.is_err() {
                    let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                }
                r
            }
            Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
            }
            #[cfg(not(target_os = "linux"))]
            Ok(DirLookup::SearchOnly) => {
                let r = std::os::unix::fs::symlink(OsStr::from_bytes(target), &temp);
                if r.is_err() {
                    let _ = fs::remove_file(&temp);
                }
                r
            }
            Err(CliError::Io { source, .. }) => Err(source),
            Err(_) => Err(io::Error::other("failed to resolve parent directory")),
        };
        res?;
        Ok((temp, false, PendingSync::None))
    }

    #[cfg(windows)]
    pub(super) fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        #[cfg(test)]
        if self.force_link_fallback {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        }
        let Ok(text) = std::str::from_utf8(target) else {
            let (temp, pending_sync) =
                self.stage_regular_file(path, abs, target, false, use_syncfs)?;
            return Ok((temp, false, pending_sync));
        };
        let is_dir = self.link_names_dir(path, target);
        let temp = self.temp_path(abs);
        let made = if is_dir {
            std::os::windows::fs::symlink_dir(text, &temp)
        } else {
            std::os::windows::fs::symlink_file(text, &temp)
        };
        match made {
            Ok(()) => Ok((temp, is_dir, PendingSync::None)),
            Err(e) if no_link_privilege(&e) => {
                let (temp, pending_sync) =
                    self.stage_regular_file(path, abs, target, false, use_syncfs)?;
                Ok((temp, false, pending_sync))
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub(super) fn stage_link(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &[u8],
        use_syncfs: bool,
    ) -> io::Result<StagedLink> {
        let (temp, pending_sync) = self.stage_regular_file(path, abs, target, false, use_syncfs)?;
        Ok((temp, false, pending_sync))
    }

    /// Removes abandoned temporary files/links owned by this checkout's
    /// marker nonce before recovery runs. `staging` holds the parents of the
    /// write plan's paths, the only directories a write stages into: a
    /// directory there that can't be read fails recovery. The root and the
    /// other target directories are cleaned as far as they can be read.
    pub(super) fn cleanup_abandoned_temps(
        &mut self,
        nonce: &str,
        staging: &BTreeSet<Vec<u8>>,
    ) -> Result<(), CliError> {
        let tag = format!(".ord-tmp-{nonce}-");
        let root = self.root().to_path_buf();
        let to_dirs =
            self.cache
                .collect_dirs_not_under(&self.to_root, EmptyDirs::Omit, &self.to_unmat)?;
        let dirs: BTreeSet<Vec<u8>> = std::iter::once(Vec::new())
            .chain(to_dirs)
            .chain(staging.iter().cloned())
            .collect();
        'dirs: for dir in dirs {
            let strict = staging.contains(&dir);
            let mut cur = root.to_path_buf();
            if !dir.is_empty() {
                for comp in dir.split(|&b| b == b'/') {
                    let Some(os) = os_name(comp) else {
                        continue 'dirs;
                    };
                    cur.push(os);
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if is_real_dir(&m) => {}
                        Ok(_) => continue 'dirs,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            continue 'dirs;
                        }
                        Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                        Err(_) => continue 'dirs,
                    }
                }
            }
            let rd = match fs::read_dir(&cur) {
                Ok(rd) => rd,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                Err(_) => continue,
            };
            for entry in rd {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) if strict => return Err(CliError::io(cur.as_path(), e)),
                    Err(_) => continue 'dirs,
                };
                let name = entry.file_name();
                let lossy = name.to_string_lossy();
                let Some((prefix, seq)) = lossy.rsplit_once(&tag) else {
                    continue;
                };
                if !prefix.starts_with('.')
                    || seq.is_empty()
                    || !seq.bytes().all(|b| b.is_ascii_digit())
                {
                    continue;
                }
                let entry_path = entry.path();
                if let Ok(m) = fs::symlink_metadata(&entry_path)
                    && !is_real_dir(&m)
                {
                    let _ = remove_entry(&entry_path, is_dir_link(&m));
                }
            }
        }
        Ok(())
    }

    /// Stages a regular file, retrying once after invalidating cached ancestors
    /// and recreating missing parents if an external process removed an empty
    /// parent directory after planning.
    pub(super) fn stage_file_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
        use_syncfs: bool,
    ) -> Result<Result<(PathBuf, PendingSync), PreparedWrite>, CliError> {
        match self.stage_regular_file(path, abs, bytes, exec, use_syncfs) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_regular_file(path, abs, bytes, exec, use_syncfs) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }

    /// Stages a stored regular/executable object by streaming it directly to a
    /// temporary file, retrying once after invalidating cached ancestors and
    /// recreating missing parents if an external process removed an empty
    /// parent directory after planning.
    pub(super) fn stage_object_file_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &ObjectId,
        exec: bool,
        use_syncfs: bool,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<Result<(PathBuf, PendingSync), PreparedWrite>, CliError> {
        match self.stage_object_regular_file(path, abs, target, exec, use_syncfs, prefetched)? {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self
                    .stage_object_regular_file(path, abs, target, exec, use_syncfs, prefetched)?
                {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }

    /// Stages a symlink, retrying once after invalidating cached ancestors if
    /// an external process removed an empty parent directory after planning.
    pub(super) fn stage_link_recreating_parents(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        use_syncfs: bool,
    ) -> Result<Result<StagedLink, PreparedWrite>, CliError> {
        match self.stage_link(path, abs, bytes, use_syncfs) {
            Ok(staged) => Ok(Ok(staged)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(first) = ancestors(path).next() {
                    self.invalidate_dir_cache(first);
                }
                if let Err(r) = self.make_parents(path)? {
                    return Ok(Err(PreparedWrite::Unmat(r)));
                }
                match self.stage_link(path, abs, bytes, use_syncfs) {
                    Ok(staged) => Ok(Ok(staged)),
                    Err(err) if is_busy(&err) => {
                        Ok(Err(PreparedWrite::Pending(state::reason::IN_USE)))
                    }
                    Err(err) => Err(CliError::io(abs, err)),
                }
            }
            Err(err) if is_busy(&err) => Ok(Err(PreparedWrite::Pending(state::reason::IN_USE))),
            Err(err) => Err(CliError::io(abs, err)),
        }
    }
}
