//! Settled Step 3 prepass and Step 4 fingerprint reuse helpers for checkout.

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::ffi::OsStr;
use std::io;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(windows)]
use std::path::Path;

use pqvcs_kernel::chunk::{store_file_reader, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;
#[cfg(any(unix, windows))]
use pqvcs_kernel_store::PackIndexSnapshot;
#[cfg(unix)]
use rustix::fs::{statat, AtFlags, FileType};

#[cfg(windows)]
use super::dir_cache::note_file_read;
#[cfg(windows)]
use super::dir_cache::probe::{note_windows_inspect_metadata_open, note_windows_inspect_read_open};
#[cfg(any(unix, windows))]
use super::dir_cache::{note_recheck_hit, note_settled_prepass_hit, FileFingerprint, PrepassFile};
#[cfg(unix)]
use super::dir_cache::{stat_exec_bit, stat_of_unix, DirLookup};
#[cfg(unix)]
use super::os_name;
#[cfg(windows)]
use super::{abs_path, is_busy, Stat};
#[cfg(any(unix, windows))]
use super::{split_last, EntryKind, PathState, Repo, WcFingerprint};
use super::{Action, CliError, Ctx, Disk, EmptyDirs, Entry, Mode, WcState};
#[cfg(unix)]
use crate::wc::state::unix_fingerprint_settled_threshold_ns;
#[cfg(windows)]
use crate::wc::state::FAST_PATH_MARGIN_NS;

/// Buffered reader wrapper that records file read I/O errors so checkout
/// inspection can distinguish unreadable working-copy files (which fall back
/// to recorded metadata) from object store failures (which must propagate).
struct FallibleReader<R> {
    inner: io::BufReader<R>,
    read_err: Option<io::Error>,
}

impl<R: io::Read> FallibleReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: io::BufReader::with_capacity(64 * 1024, inner),
            read_err: None,
        }
    }
}

impl<R: io::Read> io::Read for FallibleReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.inner.read(buf) {
            Ok(n) => Ok(n),
            Err(err) => {
                let kind = err.kind();
                self.read_err = Some(err);
                Err(io::Error::new(kind, "checkout file read failed"))
            }
        }
    }
}

/// In-memory settled-prepass eligibility record for a Windows regular file.
#[cfg(windows)]
struct WindowsSettledCandidate<'a> {
    volume_serial: u32,
    file_index: u64,
    size: u64,
    mtime_ns: u64,
    creation_time_ns: u64,
    file_attributes: u32,
    recorded_id: &'a ObjectId,
}

#[cfg(windows)]
impl WindowsSettledCandidate<'_> {
    fn matches(&self, info: &pqvcs_cli_core::windows_file_info::WindowsFileInfo) -> bool {
        info.volume_serial == self.volume_serial
            && info.file_index == self.file_index
            && info.size == self.size
            && info.mtime_ns == self.mtime_ns
            && info.creation_time_ns == self.creation_time_ns
            && info.file_attributes == self.file_attributes
    }
}

impl<'a> Ctx<'a> {
    /// Streams a regular file from `file` into `store` via `store_file_reader`,
    /// falling back to `recorded_content_in` only when reading `file` fails.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn store_regular_file_reader<R: io::Read>(
        store: &dyn ObjectStore,
        alg: HashAlgorithm,
        params: &ChunkerParams,
        old: &WcState,
        path: &[u8],
        len: u64,
        mtime: u64,
        file: R,
    ) -> Result<Option<ObjectId>, CliError> {
        let mut reader = FallibleReader::new(file);
        match store_file_reader(store, alg, &mut reader, params) {
            Ok((id, _)) => Ok(Some(id)),
            Err(err) => {
                if reader.read_err.is_some() {
                    Ok(Self::recorded_content_in(old, path, len, mtime, false))
                } else {
                    Err(err.into())
                }
            }
        }
    }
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
        let threshold = unix_fingerprint_settled_threshold_ns(rec.mtime_ns, ctime_ns);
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
        let exists = match pack_snapshot {
            Some(snapshot) => repo
                .store()
                .contains_with_snapshot(&recorded_id, snapshot)?,
            None => repo.store().contains(&recorded_id)?,
        };
        if !exists {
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

    /// Checks `.ord/wc-state` settled-prepass eligibility for a Windows regular
    /// file purely in memory before opening the path.
    #[cfg(windows)]
    fn windows_settled_candidate<'b>(
        old: &'b WcState,
        observed_ns: u64,
        path: &[u8],
    ) -> Option<WindowsSettledCandidate<'b>> {
        let rec = old.records.get(path)?;
        if matches!(
            rec.state,
            PathState::Normal(Entry {
                kind: EntryKind::Symlink,
                ..
            })
        ) {
            return None;
        }
        let Some(WcFingerprint::Windows {
            volume_serial,
            file_index,
            creation_time_ns,
            file_attributes,
        }) = rec.fingerprint
        else {
            return None;
        };
        if !pqvcs_cli_core::windows_file_info::is_regular_file_attributes(file_attributes) {
            return None;
        }
        let recorded_id = rec.state.disk_content()?;
        if rec.mtime_ns == 0 || creation_time_ns == 0 {
            return None;
        }
        let latest_ts = rec.mtime_ns.max(creation_time_ns);
        let old_written_ns = old.written_ms.checked_mul(1_000_000);
        let threshold = latest_ts.checked_add(FAST_PATH_MARGIN_NS);
        let settled = matches!(
            (threshold, old_written_ns),
            (Some(t), Some(w)) if t < w && t < observed_ns
        );
        settled.then_some(WindowsSettledCandidate {
            volume_serial,
            file_index,
            size: rec.size,
            mtime_ns: rec.mtime_ns,
            creation_time_ns,
            file_attributes,
            recorded_id,
        })
    }

    /// Compares `info` against an in-memory [`WindowsSettledCandidate`] and,
    /// when the fingerprint matches and the recorded object exists in the
    /// store, records the settled prepass hit without reading file bytes.
    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    fn try_match_settled_windows(
        repo: &Repo,
        pack_snapshot: Option<&PackIndexSnapshot>,
        observed_ns: u64,
        prepass_files: &mut HashMap<Vec<u8>, PrepassFile>,
        path: &[u8],
        candidate: &WindowsSettledCandidate<'_>,
        info: &pqvcs_cli_core::windows_file_info::WindowsFileInfo,
    ) -> Result<Option<Disk>, CliError> {
        if !candidate.matches(info) {
            return Ok(None);
        }
        let recorded_id = candidate.recorded_id.clone();
        let exists = match pack_snapshot {
            Some(snapshot) => repo
                .store()
                .contains_with_snapshot(&recorded_id, snapshot)?,
            None => repo.store().contains(&recorded_id)?,
        };
        if !exists {
            return Ok(None);
        }
        let stat = Stat {
            kind: 1,
            len: info.size,
            mtime: info.mtime_ns,
            readonly: info.is_readonly(),
        };
        let fp = FileFingerprint::from_windows_info(info);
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

    /// Inspects a Windows regular file in a single no-follow handle open via
    /// [`pqvcs_cli_core::windows_file_info::open_regular_file_read_nofollow`].
    ///
    /// Evaluates settled-prepass eligibility in memory before opening; on a
    /// settled match, returns the recorded `ObjectId` without reading file
    /// bytes; on a mismatch or store miss, streams bytes from the already-open
    /// handle; on a sharing or permission error for a settled-eligible file,
    /// falls back to metadata-only `access_mode(0)` inspection to preserve
    /// exclusively locked settled hits.
    #[cfg(windows)]
    pub(super) fn try_inspect_windows_regular_file_with_store(
        &mut self,
        store: &dyn ObjectStore,
        abs: &Path,
        path: &[u8],
        allow_settled: bool,
    ) -> Result<Option<Disk>, CliError> {
        const ERROR_LOCK_VIOLATION: i32 = 33;
        let settled_candidate = if allow_settled {
            Self::windows_settled_candidate(&self.old, self.observed_ns, path)
        } else {
            None
        };
        note_windows_inspect_read_open();
        match pqvcs_cli_core::windows_file_info::open_regular_file_read_nofollow(abs) {
            Ok(Some((file, info))) => {
                if let Some(candidate) = settled_candidate.as_ref()
                    && let Some(disk) = Self::try_match_settled_windows(
                        self.repo,
                        self.prepass_pack_snapshot.as_ref(),
                        self.observed_ns,
                        &mut self.prepass_files,
                        path,
                        candidate,
                        &info,
                    )?
                {
                    drop(file);
                    return Ok(Some(disk));
                }
                let stat = Stat {
                    kind: 1,
                    len: info.size,
                    mtime: info.mtime_ns,
                    readonly: info.is_readonly(),
                };
                let fp = FileFingerprint::from_windows_info(&info);
                note_file_read();
                let content = Self::store_regular_file_reader(
                    store,
                    self.repo.config().hash,
                    &self.params,
                    &self.old,
                    path,
                    stat.len,
                    stat.mtime,
                    file,
                )?;
                let disk = Disk::File {
                    stat,
                    content,
                    exec: false,
                };
                if matches!(
                    disk,
                    Disk::File {
                        content: Some(_),
                        ..
                    }
                ) {
                    let observed_ns = self.observed_ns;
                    self.prepass_files.insert(
                        path.to_vec(),
                        PrepassFile {
                            fingerprint: fp,
                            observed_ns,
                            disk: disk.clone(),
                        },
                    );
                }
                Ok(Some(disk))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(Disk::Absent)),
            Err(e) => {
                if (is_busy(&e) || e.raw_os_error() == Some(ERROR_LOCK_VIOLATION))
                    && let Some(candidate) = settled_candidate.as_ref()
                {
                    note_windows_inspect_metadata_open();
                    if let Ok(Some(info)) =
                        pqvcs_cli_core::windows_file_info::regular_file_info_for_path(abs)
                        && let Some(disk) = Self::try_match_settled_windows(
                            self.repo,
                            self.prepass_pack_snapshot.as_ref(),
                            self.observed_ns,
                            &mut self.prepass_files,
                            path,
                            candidate,
                            &info,
                        )?
                    {
                        return Ok(Some(disk));
                    }
                }
                Ok(None)
            }
            Ok(None) => Ok(None),
        }
    }

    /// Attempts to reuse the Step 3 regular-file inspection result via
    /// `statat(SYMLINK_NOFOLLOW)` against the cached parent FD. Succeeds only
    /// when every fingerprint field matches `(dev, ino, size, mtime_ns,
    /// ctime_ns, mode)`, both `mtime_ns` and `ctime_ns` are strictly older than
    /// the racy-clean threshold, and the stored content is already known.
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
        if !unix_fingerprint_settled_threshold_ns(fp.mtime_ns, fp.ctime_ns)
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
                        #[cfg(any(unix, windows))]
                        let captured = if matches!(disk, Disk::File { .. }) {
                            self.prepass_files
                                .remove(path)
                                .map(|pf| pf.fingerprint.to_record_metadata())
                        } else {
                            None
                        };
                        self.set_record_with_metadata(
                            path,
                            st,
                            #[cfg(any(unix, windows))]
                            captured,
                        );
                    }
                    None => {
                        self.next_remove(path);
                    }
                }
            }
            actions.insert(path.clone(), action);
            if disk.is_absent()
                && other_case_path.is_none()
                && want.is_some()
                && action == Action::Proceed
            {
                self.prepass_absent.insert(path.clone());
            }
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

#[cfg(test)]
mod tests {
    use std::io;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::{MemoryStore, ObjectStore};
    use pqvcs_kernel::KernelError;

    use super::Ctx;
    use crate::wc::state::{Entry, PathState, WcRecord, WcState};

    struct FailingReader;

    impl io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "busy"))
        }
    }

    struct FailingStore;

    impl ObjectStore for FailingStore {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            Err(KernelError::Io(io::Error::other("disk full")))
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            Err(KernelError::NotFound(id.clone()))
        }

        fn contains(&self, _id: &ObjectId) -> Result<bool, KernelError> {
            Ok(false)
        }
    }

    #[test]
    fn store_regular_file_reader_matches_store_file_for_small_and_chunked_files() {
        let alg = HashAlgorithm::Sha384;
        let params = ChunkerParams::default();
        let old = WcState::default();

        // Small blob (< 1 MiB) and multi-chunk file (> 1 MiB).
        let small = b"hello streamed checkout inspection\n".to_vec();
        let mut large = vec![0u8; 2 * 1024 * 1024 + 123];
        for (i, b) in large.iter_mut().enumerate() {
            *b = (i.wrapping_mul(73) & 0xff) as u8;
        }

        for payload in [&small, &large] {
            let expected_store = MemoryStore::new(alg);
            let expected_id = store_file(&expected_store, alg, payload, &params).unwrap();

            let streamed_store = MemoryStore::new(alg);
            let got = Ctx::store_regular_file_reader(
                &streamed_store,
                alg,
                &params,
                &old,
                b"asset.bin",
                payload.len() as u64,
                1234,
                io::Cursor::new(payload.as_slice()),
            )
            .unwrap();
            assert_eq!(got, Some(expected_id));
        }
    }

    #[test]
    fn store_regular_file_reader_distinguishes_read_fallback_from_store_error() {
        let alg = HashAlgorithm::Sha384;
        let params = ChunkerParams::default();
        let store = MemoryStore::new(alg);
        let recorded_id = store_file(&store, alg, b"recorded-bytes", &params).unwrap();

        let mut old = WcState::default();
        old.records.insert(
            b"locked.bin".to_vec(),
            WcRecord {
                size: 14,
                mtime_ns: 999,
                fingerprint: None,
                state: PathState::Normal(Entry {
                    kind: EntryKind::File,
                    target: recorded_id.clone(),
                }),
            },
        );

        // File read failure falls back to recorded content when size+mtime match.
        let fallback = Ctx::store_regular_file_reader(
            &store,
            alg,
            &params,
            &old,
            b"locked.bin",
            14,
            999,
            FailingReader,
        )
        .unwrap();
        assert_eq!(fallback, Some(recorded_id));

        // Object store failure must propagate as Err instead of falling back.
        let err = Ctx::store_regular_file_reader(
            &FailingStore,
            alg,
            &params,
            &old,
            b"locked.bin",
            14,
            999,
            io::Cursor::new(b"fresh-bytes".as_slice()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("disk full"), "got {err}");
    }
}
