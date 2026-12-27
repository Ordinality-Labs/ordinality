//! Settled Step 3 prepass and Step 4 fingerprint reuse helpers for checkout.

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(windows)]
use std::path::Path;

#[cfg(unix)]
use rustix::fs::{statat, AtFlags, FileType};

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::hash::ObjectId;
#[cfg(any(unix, windows))]
use pqvcs_kernel::store::{ObjectStore, PackIndexSnapshot};

#[cfg(any(unix, windows))]
use super::dir_cache::{note_recheck_hit, note_settled_prepass_hit, FileFingerprint, PrepassFile};
#[cfg(unix)]
use super::dir_cache::{stat_exec_bit, stat_of_unix, DirLookup};
#[cfg(unix)]
use super::os_name;
#[cfg(windows)]
use super::{abs_path, Stat};
#[cfg(any(unix, windows))]
use super::{split_last, EntryKind, PathState, Repo, WcFingerprint, WcState};
use super::{Action, CliError, Ctx, Disk, EmptyDirs, Entry, Mode};
#[cfg(any(unix, windows))]
use crate::wc::state::FAST_PATH_MARGIN_NS;

impl<'a> Ctx<'a> {
    /// Attempts to satisfy Step 3 regular-file inspection via a single
    /// `statat(SYMLINK_NOFOLLOW)` when `.ord/wc-state` recorded a settled
    /// strong Unix fingerprint `(dev, ino, size, mtime_ns, ctime_ns, mode)` and
    /// the recorded content object exists in the store.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_settled_prepass(
        repo: &Repo,
        pack_snapshot: Option<&PackIndexSnapshot>,
        old: &WcState,
        observed_ns: u64,
        prepass_files: &mut HashMap<Vec<u8>, PrepassFile>,
        parent_fd: BorrowedFd<'_>,
        name_os: &OsStr,
        path: &[u8],
    ) -> Result<Option<Disk>, CliError> {
        let Some(rec) = old.records.get(path) else {
            return Ok(None);
        };
        if matches!(
            rec.state,
            PathState::Normal(Entry {
                kind: EntryKind::Symlink,
                ..
            })
        ) {
            return Ok(None);
        }
        let Some(WcFingerprint::Unix {
            dev,
            ino,
            ctime_ns,
            mode,
        }) = rec.fingerprint
        else {
            return Ok(None);
        };
        let Some(recorded_id) = rec.state.disk_content() else {
            return Ok(None);
        };
        if rec.mtime_ns == 0 || ctime_ns == 0 {
            return Ok(None);
        }
        let old_written_ns = old.written_ms.checked_mul(1_000_000);
        let threshold = ctime_ns.checked_add(FAST_PATH_MARGIN_NS);
        let settled = matches!(
            (threshold, old_written_ns),
            (Some(t), Some(w)) if t < w && t < observed_ns
        );
        if !settled {
            return Ok(None);
        }
        let Ok(st) = statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) else {
            return Ok(None);
        };
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
            return Ok(None);
        }
        let fp = FileFingerprint::from_stat(&st);
        if fp.dev != dev
            || fp.ino != ino
            || fp.size != rec.size
            || fp.mtime_ns != rec.mtime_ns
            || fp.ctime_ns != ctime_ns
            || fp.mode != mode
        {
            return Ok(None);
        }
        let recorded_id = recorded_id.clone();
        let in_pack_snapshot = match pack_snapshot {
            Some(snapshot) => snapshot.contains(&recorded_id)?,
            None => false,
        };
        if !in_pack_snapshot && !repo.store().contains(&recorded_id)? {
            return Ok(None);
        }
        let stat = stat_of_unix(&st);
        let exec = stat_exec_bit(&st);
        let disk = Disk::File {
            stat,
            content: Some(recorded_id),
            exec,
        };
        prepass_files.insert(
            path.to_vec(),
            PrepassFile {
                fingerprint: fp,
                observed_ns,
                disk: disk.clone(),
            },
        );
        note_settled_prepass_hit();
        Ok(Some(disk))
    }

    /// Attempts to satisfy Step 3 regular-file inspection on Windows via a
    /// single `GetFileInformationByHandle` metadata query (without reading
    /// file bytes or following reparse points) when `.ord/wc-state` recorded a
    /// settled strong Windows fingerprint and the recorded object exists in
    /// the store.
    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_settled_prepass_windows(
        repo: &Repo,
        pack_snapshot: Option<&PackIndexSnapshot>,
        old: &WcState,
        observed_ns: u64,
        prepass_files: &mut HashMap<Vec<u8>, PrepassFile>,
        abs: &Path,
        path: &[u8],
    ) -> Result<Option<Disk>, CliError> {
        let Some(rec) = old.records.get(path) else {
            return Ok(None);
        };
        if matches!(
            rec.state,
            PathState::Normal(Entry {
                kind: EntryKind::Symlink,
                ..
            })
        ) {
            return Ok(None);
        }
        let Some(WcFingerprint::Windows {
            volume_serial,
            file_index,
            creation_time_ns,
            file_attributes,
        }) = rec.fingerprint
        else {
            return Ok(None);
        };
        if !pqvcs_cli_core::windows_file_info::is_regular_file_attributes(file_attributes) {
            return Ok(None);
        }
        let Some(recorded_id) = rec.state.disk_content() else {
            return Ok(None);
        };
        if rec.mtime_ns == 0 || creation_time_ns == 0 {
            return Ok(None);
        }
        let latest_ts = rec.mtime_ns.max(creation_time_ns);
        let old_written_ns = old.written_ms.checked_mul(1_000_000);
        let threshold = latest_ts.checked_add(FAST_PATH_MARGIN_NS);
        let settled = matches!(
            (threshold, old_written_ns),
            (Some(t), Some(w)) if t < w && t < observed_ns
        );
        if !settled {
            return Ok(None);
        }
        let Ok(Some(info)) = pqvcs_cli_core::windows_file_info::regular_file_info_for_path(abs)
        else {
            return Ok(None);
        };
        if info.volume_serial != volume_serial
            || info.file_index != file_index
            || info.size != rec.size
            || info.mtime_ns != rec.mtime_ns
            || info.creation_time_ns != creation_time_ns
            || info.file_attributes != file_attributes
        {
            return Ok(None);
        }
        let recorded_id = recorded_id.clone();
        let in_pack_snapshot = match pack_snapshot {
            Some(snapshot) => snapshot.contains(&recorded_id)?,
            None => false,
        };
        if !in_pack_snapshot && !repo.store().contains(&recorded_id)? {
            return Ok(None);
        }
        let stat = Stat {
            kind: 1,
            len: info.size,
            mtime: info.mtime_ns,
            readonly: info.is_readonly(),
        };
        let fp = FileFingerprint::from_windows_info(&info);
        let disk = Disk::File {
            stat,
            content: Some(recorded_id),
            exec: false,
        };
        prepass_files.insert(
            path.to_vec(),
            PrepassFile {
                fingerprint: fp,
                observed_ns,
                disk: disk.clone(),
            },
        );
        note_settled_prepass_hit();
        Ok(Some(disk))
    }

    /// Attempts to reuse the Step 3 regular-file inspection result via
    /// `statat(SYMLINK_NOFOLLOW)` against the cached parent FD. Succeeds only
    /// when every fingerprint field matches `(dev, ino, size, mtime_ns,
    /// ctime_ns, mode)`, `ctime` is strictly older than the racy-clean
    /// threshold, and the stored content is already known.
    #[cfg(unix)]
    pub(super) fn try_reuse_prepass(&mut self, path: &[u8]) -> Result<Option<Disk>, CliError> {
        let Some(cached) = self.prepass_files.get(path).cloned() else {
            return Ok(None);
        };
        let Some(id) = cached.disk.content() else {
            return Ok(None);
        };
        if !self.is_stored(path, id) {
            return Ok(None);
        }
        let fp = cached.fingerprint;
        if fp.ctime_ns == 0 || fp.mtime_ns == 0 {
            return Ok(None);
        }
        if !fp
            .ctime_ns
            .checked_add(FAST_PATH_MARGIN_NS)
            .is_some_and(|threshold| threshold < cached.observed_ns)
        {
            return Ok(None);
        }
        let (parent, name) = split_last(path);
        let Some(name_os) = os_name(name) else {
            return Ok(None);
        };
        let root = self.repo.root();
        let parent_fd = match self.dir_cache.resolve(root, parent)? {
            DirLookup::Dir(fd) => fd,
            _ => return Ok(None),
        };
        let Ok(st) = statat(parent_fd, name_os, AtFlags::SYMLINK_NOFOLLOW) else {
            return Ok(None);
        };
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
            return Ok(None);
        }
        if FileFingerprint::from_stat(&st) != fp {
            return Ok(None);
        }
        note_recheck_hit();
        Ok(Some(cached.disk))
    }

    /// Attempts to reuse the Step 3 regular-file inspection result on Windows
    /// via `GetFileInformationByHandle` (without following reparse points).
    /// Succeeds only when every fingerprint field matches, both `mtime_ns` and
    /// `creation_time_ns` are strictly older than the racy-clean threshold,
    /// ancestors remain verified real directories, the path is not an 8.3
    /// alias, and the stored content is already known.
    #[cfg(windows)]
    pub(super) fn try_reuse_prepass(&mut self, path: &[u8]) -> Result<Option<Disk>, CliError> {
        let Some(cached) = self.prepass_files.get(path).cloned() else {
            return Ok(None);
        };
        let Some(id) = cached.disk.content() else {
            return Ok(None);
        };
        if !self.is_stored(path, id) {
            return Ok(None);
        }
        let fp = cached.fingerprint;
        if fp.mtime_ns == 0 || fp.creation_time_ns == 0 {
            return Ok(None);
        }
        let latest_ts = fp.mtime_ns.max(fp.creation_time_ns);
        if !latest_ts
            .checked_add(FAST_PATH_MARGIN_NS)
            .is_some_and(|threshold| threshold < cached.observed_ns)
        {
            return Ok(None);
        }
        let (parent, _) = split_last(path);
        if !self.is_real_dir_cached(parent)? {
            return Ok(None);
        }
        if self.is_alias(path)? {
            return Ok(None);
        }
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(None);
        };
        let Ok(Some(info)) = pqvcs_cli_core::windows_file_info::regular_file_info_for_path(&abs)
        else {
            return Ok(None);
        };
        if FileFingerprint::from_windows_info(&info) != fp {
            return Ok(None);
        }
        note_recheck_hit();
        Ok(Some(cached.disk))
    }

    /// Runs Step 3 (the rescue pre-pass) over planned removals and writes,
    /// capturing a shared `PackIndexSnapshot` once so settled packed files
    /// avoid per-file loose probes and packs-dir stats.
    pub(super) fn run_rescue_prepass(
        &mut self,
        from: &ObjectId,
        mode: Mode,
        removals: &[Vec<u8>],
        writes: &[(Vec<u8>, Entry)],
    ) -> Result<HashMap<Vec<u8>, Action>, CliError> {
        let mut actions: HashMap<Vec<u8>, Action> = HashMap::new();
        let mut rescue = Vec::new();
        let mut looked: HashSet<Vec<u8>> = HashSet::new();
        let rescue_batch = self.repo.store().batch();
        #[cfg(any(unix, windows))]
        {
            self.prepass_pack_snapshot = Some(self.repo.store().pack_index_snapshot()?);
        }
        let changes = removals
            .iter()
            .map(|p| (p, None))
            .chain(writes.iter().map(|(p, e)| (p, Some(e))));
        for (path, want) in changes {
            let disk = self.inspect_with_store(&rescue_batch, path, true)?;
            let other_case_path = if !disk.is_absent() {
                self.actual_disk_path(path)?
            } else {
                None
            };
            let had = if mode == Mode::Resume && self.was_materialized(path) {
                self.cache.flat_entry_at_with(from, path, EmptyDirs::Omit)?
            } else {
                None
            };
            let mut action = match (&other_case_path, want) {
                // A differently-cased entry on disk means `path` itself is absent:
                // never delete another spelling on removal.
                (Some(_), None) => Action::Done,
                // A differently-cased entry on disk cannot satisfy a write target.
                (Some(actual), Some(_)) => {
                    if mode == Mode::Resume {
                        match actions.get(actual) {
                            Some(Action::Proceed) => Action::Proceed,
                            _ => Action::Left,
                        }
                    } else if actions.contains_key(actual) {
                        Action::Proceed
                    } else if self.prepass_content(actual, &disk, &mut rescue).is_none() {
                        Action::Left
                    } else {
                        Action::Proceed
                    }
                }
                (None, _) => {
                    if self.holds_with_store(&rescue_batch, &disk, want, true)? {
                        Action::Done
                    } else if (mode == Mode::Resume
                        && !self.holds_with_store(&rescue_batch, &disk, had.as_ref(), false)?)
                        || self.prepass_content(path, &disk, &mut rescue).is_none()
                    {
                        Action::Left
                    } else {
                        Action::Proceed
                    }
                }
            };
            // In resume mode, propagate a leave decision from a blocking ancestor
            // to dependent writes so recovery never removes an edited or newly
            // created parent file. The blocker is looked up by its on-disk
            // spelling: on a case-insensitive disk `CONFIG` blocks `config/x`.
            if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action)
                && mode == Mode::Resume
            {
                let a = self.actual_disk_path(a)?.unwrap_or_else(|| a.clone());
                let leave_blocker = match actions.get(&a) {
                    Some(Action::Left) => true,
                    Some(Action::Proceed) => false,
                    _ => {
                        let in_way = self.inspect_with_store(&rescue_batch, &a, true)?;
                        let had_a = if self.was_materialized(&a) {
                            self.cache.flat_entry_at_with(from, &a, EmptyDirs::Omit)?
                        } else {
                            None
                        };
                        !self.holds_with_store(&rescue_batch, &in_way, had_a.as_ref(), false)?
                    }
                };
                if leave_blocker {
                    action = Action::Left;
                }
            }
            looked.insert(path.clone());
            if action == Action::Done {
                match want {
                    Some(e) => {
                        let st = self.done_state(e, &disk)?;
                        self.set_record(path, st);
                    }
                    None => {
                        self.next_remove(path);
                    }
                }
            }
            actions.insert(path.clone(), action);
            // Something that isn't a directory where a directory must go.
            if let (Disk::Blocked(a), Some(_), Action::Proceed) = (&disk, want, action)
                && looked.insert(a.clone())
            {
                let in_way = self.inspect_with_store(&rescue_batch, a, true)?;
                // What can't be stored there stays, and the write is refused later.
                let _ = self.prepass_content(a, &in_way, &mut rescue);
            }
        }
        self.rescue_with_batch(rescue_batch, rescue)?;
        Ok(actions)
    }
}
