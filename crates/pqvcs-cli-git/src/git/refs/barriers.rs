//! Scoped durability barriers for Git ref and `HEAD` transactions.

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
#[cfg(target_os = "linux")]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
#[cfg(debug_assertions)]
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::{loose_ref_path, valid_update_name, HeadUpdate, RefUpdate};
#[cfg(debug_assertions)]
use pqvcs_cli_core::repo::dir_flush_log;
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::CliError;
#[cfg(target_os = "linux")]
use pqvcs_kernel::atomic_rename::is_syncfs_unsupported;
use pqvcs_kernel_store::fs::run_sync_batch;
#[cfg(target_os = "linux")]
use pqvcs_kernel_store::fs::SYNC_INLINE_THRESHOLD;

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod file_sync_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LOG: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(path: &Path) {
        LOG.with(|log| log.borrow_mut().push(path.to_path_buf()));
    }

    #[doc(hidden)]
    pub fn take() -> Vec<PathBuf> {
        LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
    }
}

/// Low-level per-file or per-directory barrier syscall event recorded in debug
/// builds for ordering and fallback verification.
#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BarrierEvent {
    /// A per-file `sync_all()` call completed for the given path.
    FileSync(PathBuf),
    /// A per-directory `flush_dir_raw()` call executed for the given directory.
    DirFlush(PathBuf),
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod barrier_event_log {
    use std::cell::RefCell;

    use super::BarrierEvent;

    thread_local! {
        static EVENTS: RefCell<Vec<BarrierEvent>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn extend(events: impl IntoIterator<Item = BarrierEvent>) {
        EVENTS.with(|log| log.borrow_mut().extend(events));
    }

    #[doc(hidden)]
    pub fn take() -> Vec<BarrierEvent> {
        EVENTS.with(|log| std::mem::take(&mut *log.borrow_mut()))
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
        fail_errno: Option<i32>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    #[doc(hidden)]
    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    #[doc(hidden)]
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
            state.fail_errno = None;
        });
    }

    #[doc(hidden)]
    pub fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = None;
            state.fail_errno = Some(errno);
        });
    }

    #[doc(hidden)]
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            state.fail_errno = None;
            calls
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if let Some(errno) = state.fail_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected syncfs failure"));
            }
            Ok(())
        })
    }
}

/// Adds `dir` and every ancestor through `root` to `dirs`. `dir` itself
/// must already be inside `root`; malformed or nonrepresentable ref names
/// were rejected before the transaction.
fn add_dir_chain(dirs: &mut BTreeSet<PathBuf>, root: &Path, mut dir: PathBuf) {
    if !dir.starts_with(root) {
        return;
    }
    loop {
        let at_root = dir == root;
        dirs.insert(dir.clone());
        if at_root || !dir.pop() {
            break;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileStamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            modified,
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified,
        })
    }
}

fn snapshot_reftable_dir(dir: &Path) -> BTreeMap<OsString, FileStamp> {
    let mut tables = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(stamp) = file_stamp(&entry.path()) {
                tables.insert(entry.file_name(), stamp);
            }
        }
    }
    tables
}

pub(super) enum BarrierSnapshot {
    Files {
        has_deletions: bool,
        packed_refs: Option<FileStamp>,
    },
    Reftable {
        common_tables: BTreeMap<OsString, FileStamp>,
        worktree_tables: Option<BTreeMap<OsString, FileStamp>>,
    },
}

impl BarrierSnapshot {
    pub(super) fn capture(cfg: &GitConfig, git: &Git, updates: &[RefUpdate]) -> Self {
        match cfg.ref_storage {
            RefStorage::Files => Self::Files {
                has_deletions: updates.iter().any(|u| u.new.is_none()),
                packed_refs: file_stamp(&git.common_dir().join("packed-refs")),
            },
            RefStorage::Reftable => {
                let common_tables = snapshot_reftable_dir(&git.common_dir().join("reftable"));
                let worktree_tables = (git.git_dir() != git.common_dir())
                    .then(|| snapshot_reftable_dir(&git.git_dir().join("reftable")));
                Self::Reftable {
                    common_tables,
                    worktree_tables,
                }
            }
        }
    }
}

/// Syncs `path` when it is a regular file, returning `Ok(true)` if `sync_all`
/// was invoked or `Ok(false)` if `path` was absent or not a regular file.
/// Missing paths are deletions whose durability is the parent directory's
/// barrier, and other file types are not ref data Git wrote.
fn sync_file_if_present_raw(path: &Path) -> Result<bool, CliError> {
    match fs::metadata(path) {
        // Windows' FlushFileBuffers needs a write handle; opening for write
        // does not itself modify the already committed ref file.
        Ok(metadata) if metadata.is_file() => {
            match OpenOptions::new().read(true).write(true).open(path) {
                Ok(file) => file
                    .sync_all()
                    .map(|()| true)
                    .map_err(|error| CliError::io(path, error)),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    Ok(false)
                }
                Err(error) => Err(CliError::io(path, error)),
            }
        }
        Ok(_) => Ok(false),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(CliError::io(path, error)),
    }
}

fn flush_dir_if_present_raw(dir: &Path) -> Result<(), CliError> {
    match flush_dir_raw(dir) {
        Ok(()) => Ok(()),
        Err(CliError::Io { source, .. })
            if matches!(
                source.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn collect_reftable_dir(
    reftable_dir: &Path,
    before_tables: Option<&BTreeMap<OsString, FileStamp>>,
    files: &mut BTreeSet<PathBuf>,
    dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    files.insert(reftable_dir.join("tables.list"));
    match fs::read_dir(reftable_dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| CliError::io(reftable_dir, error))?;
                let file_name = entry.file_name();
                if file_name == OsStr::new("tables.list") {
                    continue;
                }
                let path = entry.path();
                if entry
                    .file_type()
                    .map_err(|error| CliError::io(path.as_path(), error))?
                    .is_file()
                {
                    let should_sync = match before_tables {
                        None => true,
                        Some(before) => match before.get(&file_name) {
                            None => true,
                            Some(old_stamp) => file_stamp(&path).as_ref() != Some(old_stamp),
                        },
                    };
                    if should_sync {
                        files.insert(path);
                    }
                }
            }
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(error) => return Err(CliError::io(reftable_dir, error)),
    }
    dirs.insert(reftable_dir.to_path_buf());
    Ok(())
}

#[cfg(target_os = "linux")]
enum SyncFsOutcome {
    Synced,
    Unsupported,
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(target_os = "linux")]
fn try_syncfs_barriers(
    git_dir: &Path,
    dirs: &BTreeSet<PathBuf>,
) -> Result<SyncFsOutcome, CliError> {
    let mut unique_devs = HashSet::new();
    let mut targets = Vec::new();

    let git_meta = fs::metadata(git_dir).map_err(|error| CliError::io(git_dir, error))?;
    if unique_devs.insert(git_meta.dev()) {
        targets.push(git_dir.to_path_buf());
    }

    for dir in dirs {
        match fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {
                if unique_devs.insert(meta.dev()) {
                    targets.push(dir.clone());
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(CliError::io(dir.as_path(), error)),
        }
    }

    for target in &targets {
        let handle = match File::open(target) {
            Ok(handle) => handle,
            Err(error)
                if target != git_dir
                    && matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
            {
                continue;
            }
            Err(error) => return Err(CliError::io(target.as_path(), error)),
        };
        if let Err(err) = syncfs_dir(&handle) {
            if is_syncfs_unsupported(&err)
                || err.raw_os_error() == Some(rustix::io::Errno::INVAL.raw_os_error())
            {
                return Ok(SyncFsOutcome::Unsupported);
            }
            return Err(CliError::io(target.as_path(), err));
        }
    }
    Ok(SyncFsOutcome::Synced)
}

fn flush_barriers_two_phase(
    files: BTreeSet<PathBuf>,
    dirs: BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    let file_vec: Vec<PathBuf> = files.into_iter().collect();

    #[cfg(debug_assertions)]
    let events = Arc::new(Mutex::new(Vec::<BarrierEvent>::new()));

    // Phase 1: sync all ref / HEAD / packed-refs / reftable files before
    // flushing any containing directory.
    #[cfg(debug_assertions)]
    let phase1_res = {
        let synced_files = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
        let synced_files_worker = Arc::clone(&synced_files);
        let events_worker = Arc::clone(&events);
        let res = run_sync_batch(file_vec, move |path| {
            if sync_file_if_present_raw(&path)? {
                synced_files_worker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(path.clone());
                events_worker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(BarrierEvent::FileSync(path));
            }
            Ok(())
        });
        for path in synced_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            file_sync_log::record(&path);
        }
        res
    };
    #[cfg(not(debug_assertions))]
    let phase1_res = run_sync_batch(file_vec, |path| {
        let _ = sync_file_if_present_raw(&path)?;
        Ok(())
    });

    if let Err(err) = phase1_res {
        #[cfg(debug_assertions)]
        barrier_event_log::extend(
            events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .drain(..),
        );
        return Err(err);
    }

    // Phase 2: filter to surviving real directories and flush them after all
    // Phase 1 file syncs have completed.
    let mut surviving_dirs = Vec::with_capacity(dirs.len());
    for dir in dirs {
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => surviving_dirs.push(dir),
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => {
                #[cfg(debug_assertions)]
                barrier_event_log::extend(
                    events
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .drain(..),
                );
                return Err(CliError::io(dir.as_path(), error));
            }
        }
    }

    #[cfg(debug_assertions)]
    for dir in &surviving_dirs {
        dir_flush_log::record(dir);
    }

    #[cfg(debug_assertions)]
    let phase2_res = {
        let events_worker = Arc::clone(&events);
        let res = run_sync_batch(surviving_dirs, move |dir| {
            events_worker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(BarrierEvent::DirFlush(dir.clone()));
            flush_dir_if_present_raw(&dir)
        });
        barrier_event_log::extend(
            events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .drain(..),
        );
        res
    };
    #[cfg(not(debug_assertions))]
    let phase2_res = run_sync_batch(surviving_dirs, |dir| flush_dir_if_present_raw(&dir));

    phase2_res
}

/// Syncs the files and directories that make the named ref and/or `HEAD`
/// changes durable. Git versions before its `core.fsync=reference` support do
/// not necessarily flush the committed lockfile data themselves, so the bridge
/// syncs the final loose ref, HEAD, packed-refs or reftable files before
/// flushing each containing directory. Missing leaf directories are skipped
/// because deleting the last ref in a namespace may remove them. Reflog
/// durability is deliberately Git's own concern: recovery never depends on
/// reflog entries.
pub fn flush_barriers<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    flush_barriers_with_snapshot(cfg, git, ref_names, flush_head, None)
}

fn collect_barrier_paths(
    cfg: &GitConfig,
    git: &Git,
    names: &[Vec<u8>],
    flush_head: bool,
    flush_index: bool,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>), CliError> {
    if names.iter().any(|name| !valid_update_name(name)) {
        return Err(CliError::GitData("ref update is not a Managed_Ref"));
    }
    let git_dir = git.git_dir();
    let common_dir = git.common_dir();
    let mut files = BTreeSet::new();
    let mut dirs = BTreeSet::new();
    match cfg.ref_storage {
        RefStorage::Files => {
            if !names.is_empty() {
                let packed_path = common_dir.join("packed-refs");
                let sync_packed = match snapshot {
                    Some(BarrierSnapshot::Files {
                        has_deletions,
                        packed_refs,
                    }) => *has_deletions || file_stamp(&packed_path) != *packed_refs,
                    _ => true,
                };
                if sync_packed {
                    files.insert(packed_path);
                    dirs.insert(common_dir.to_path_buf());
                }
                for name in names {
                    let path = loose_ref_path(common_dir, name)?;
                    if let Some(parent) = path.parent() {
                        add_dir_chain(&mut dirs, common_dir, parent.to_path_buf());
                    }
                    files.insert(path);
                }
            }
            if flush_head {
                files.insert(git_dir.join("HEAD"));
                dirs.insert(git_dir.to_path_buf());
            }
        }
        RefStorage::Reftable => {
            let (common_before, worktree_before) = match snapshot {
                Some(BarrierSnapshot::Reftable {
                    common_tables,
                    worktree_tables,
                }) => (Some(common_tables), worktree_tables.as_ref()),
                _ => (None, None),
            };
            let is_linked_worktree = git_dir != common_dir;
            if !names.is_empty() || (flush_head && !is_linked_worktree) {
                collect_reftable_dir(
                    &common_dir.join("reftable"),
                    common_before,
                    &mut files,
                    &mut dirs,
                )?;
            }
            if flush_head {
                if is_linked_worktree {
                    collect_reftable_dir(
                        &git_dir.join("reftable"),
                        worktree_before,
                        &mut files,
                        &mut dirs,
                    )?;
                }
                files.insert(git_dir.join("HEAD"));
                dirs.insert(git_dir.to_path_buf());
            }
        }
    }
    if flush_index {
        let index_path = git.index_path();
        if let Some(parent) = index_path.parent() {
            dirs.insert(parent.to_path_buf());
        }
        files.insert(index_path);
        dirs.insert(git_dir.to_path_buf());
    }
    Ok((files, dirs))
}

/// Flushes deferred Git refs, `HEAD`, `.git/index`, and their parent
/// directories using targeted two-phase file-then-directory barriers without
/// re-attempting `syncfs(2)` (used on Linux `ENOSYS`/`EPERM` fallback).
#[cfg(target_os = "linux")]
pub(crate) fn flush_barriers_targeted<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
    flush_index: bool,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    let names: Vec<Vec<u8>> = ref_names
        .into_iter()
        .map(|name| name.as_ref().to_vec())
        .collect();
    if names.is_empty() && !flush_head && !flush_index {
        return Ok(());
    }
    let (files, dirs) = collect_barrier_paths(cfg, git, &names, flush_head, flush_index, None)?;
    flush_barriers_two_phase(files, dirs)
}

fn flush_barriers_with_snapshot<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    let names: Vec<Vec<u8>> = ref_names
        .into_iter()
        .map(|name| name.as_ref().to_vec())
        .collect();
    if names.is_empty() && !flush_head {
        return Ok(());
    }
    let (files, dirs) = collect_barrier_paths(cfg, git, &names, flush_head, false, snapshot)?;

    #[cfg(target_os = "linux")]
    if files.len().saturating_add(dirs.len()) > SYNC_INLINE_THRESHOLD {
        match try_syncfs_barriers(git.git_dir(), &dirs)? {
            SyncFsOutcome::Synced => {
                #[cfg(debug_assertions)]
                {
                    for file in &files {
                        if fs::metadata(file).is_ok_and(|meta| meta.is_file()) {
                            file_sync_log::record(file);
                        }
                    }
                    for dir in &dirs {
                        if fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
                            dir_flush_log::record(dir);
                        }
                    }
                }
                return Ok(());
            }
            SyncFsOutcome::Unsupported => {}
        }
    }

    flush_barriers_two_phase(files, dirs)
}

pub(super) fn flush_transaction_dirs_scoped(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError> {
    flush_barriers_with_snapshot(
        cfg,
        git,
        updates.iter().map(|update| update.name.as_slice()),
        head.is_some(),
        snapshot,
    )
}
