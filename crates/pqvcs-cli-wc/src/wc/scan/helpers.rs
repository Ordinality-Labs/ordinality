//! Warning/report types and directory helpers for working-copy snapshot scanning.

use std::collections::{BTreeMap, HashSet};
#[cfg(all(test, unix))]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::{is_any_repository_alias, Problem};
use crate::wc::state::{FlatEntries, PathState, WcRecord, WcState, WcStateDelta};
use crate::wc::tree::SnapshotTreeState;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::{TreeStatsIndex, TreeStatsRecord};
use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;

use super::meta::{list_dir_std, DirEntryKind};
use super::visited::VisitedTracker;

#[cfg(test)]
std::thread_local! {
    static WATCH_SEEN_RECORD_SWEEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FINALIZE_DELTA_DELETE_SWEEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_helper_sweep_counts() {
    WATCH_SEEN_RECORD_SWEEPS.with(|c| c.set(0));
    FINALIZE_DELTA_DELETE_SWEEPS.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn watch_seen_record_sweeps() -> usize {
    WATCH_SEEN_RECORD_SWEEPS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn finalize_delta_delete_sweeps() -> usize {
    FINALIZE_DELTA_DELETE_SWEEPS.with(std::cell::Cell::get)
}

/// Something a Snapshot skipped or kept, named for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A file or directory couldn't be read; its previous entries were kept
    /// (Requirement 8.8).
    Unreadable {
        /// The path, `/`-separated.
        path: Vec<u8>,
        /// The error, as text.
        error: String,
    },
    /// A directory below the root holds `.ord` or `.git`; its previous
    /// entries were kept (Requirement 8.5).
    NestedRepository {
        /// The directory.
        path: Vec<u8>,
    },
    /// A socket, device or FIFO; its previous entries were kept.
    OtherKind {
        /// The path.
        path: Vec<u8>,
    },
    /// A name a Tree can't hold, a repository alias, or on Windows one
    /// that isn't valid Unicode (Requirement 10.6); skipped.
    BadName {
        /// The path, escaped where it isn't UTF-8.
        path: Vec<u8>,
    },
    /// An Unmaterialized_Path's entry was kept over what the disk has there
    /// (Requirement 8.9).
    UnmaterializedKept {
        /// The path.
        path: Vec<u8>,
    },
    /// A new path that another supported platform can't hold as it is
    /// (Requirement 10.9). It is still recorded.
    Portability {
        /// The path.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, error } => {
                write!(f, "can't read {}, keeping it as it was: {error}", escape(path))
            }
            Self::NestedRepository { path } => write!(
                f,
                "{} holds another repository, keeping it as it was",
                escape(path)
            ),
            Self::OtherKind { path } => write!(
                f,
                "{} is not a file, directory or symlink, keeping it as it was",
                escape(path)
            ),
            Self::BadName { path } => write!(f, "skipping {}: name not allowed", escape(path)),
            Self::UnmaterializedKept { path } => write!(
                f,
                "{} couldn't be written on this disk; keeping the recorded version, not what is there now",
                escape(path)
            ),
            Self::Portability { path, problem } => write!(
                f,
                "{} may not work on other systems: {}",
                escape(path),
                problem.reason()
            ),
        }
    }
}

/// What a Snapshot did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    /// The snapshot Operation's Op_ID, or `None` when nothing changed
    /// (Requirements 8.2, 8.3).
    pub op: Option<ObjectId>,
    /// Untracked files over `max_new_file_size` that weren't added, with
    /// their sizes (Requirement 8.11).
    pub too_large: Vec<(Vec<u8>, u64)>,
    /// Warnings, in the order found.
    pub warnings: Vec<Warning>,
}

/// What [`super::scan_revision`] found, before any Operation is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionScan {
    /// When the Working_Copy's Tree differs: the new View and the new
    /// Revision it names, both already stored and flushed.
    pub changed: Option<(View, ObjectId)>,
    /// All revisions created by this snapshot (the rewritten working copy plus
    /// any strict descendants replayed when `@` is mid-stack).
    pub created: Vec<ObjectId>,
    /// The new WC_State, not yet saved. Save it only after the Operation
    /// naming the Revision is appended: until then it describes files the
    /// Operation_Log doesn't hold, and Checkout would replace them unrescued.
    pub state: WcState,
    /// Whether [`super::record_scan`] must save `state` to disk: true when the
    /// working copy changed, `wc-state` did not yet exist on disk, `records`
    /// differ, or any record newly satisfies [`WcState::is_fresh`] under the
    /// new `written_ms`.
    pub(crate) save_state: bool,
    /// Optional incremental delta against the previously loaded on-disk
    /// `.ord/wc-state` snapshot. `None` when no base snapshot existed on disk
    /// or when no persistence is needed.
    pub(crate) state_delta: Option<WcStateDelta>,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
    /// Loaded `View`, working-copy `Change`, flattened entries, and decoded
    /// tree cache retained from this scan for downstream reuse in the same
    /// command invocation.
    pub(crate) snapshot_tree: Option<SnapshotTreeState>,
    /// Newly computed verified [`TreeStatsRecord`] entries (including subtree
    /// conflict state) deferred until this scan is actually persisted to `.ord/`
    /// (never written on read-only or refused scans).
    pub(crate) pending_tree_stats: Vec<(ObjectId, TreeStatsRecord)>,
    /// The `Option<ObjectId>` observed from `.ord/wc-rev` when this scan
    /// validated the workspace against the persisted view (`None` when the scan
    /// used an explicit view and did not read `.ord/wc-rev`).
    pub(crate) observed_wc_rev: Option<Option<ObjectId>>,
}

impl RevisionScan {
    /// All revisions created by this snapshot (the rewritten working copy plus
    /// any strict descendants replayed when `@` is mid-stack).
    pub fn created_revisions(&self) -> &[ObjectId] {
        &self.created
    }

    /// Whether `state` should be persisted to disk even when the working copy
    /// did not change.
    pub fn save_state(&self) -> bool {
        self.save_state
    }

    /// The incremental delta to append to `.ord/wc-state.journal`, if any.
    pub fn state_delta(&self) -> Option<&WcStateDelta> {
        self.state_delta.as_ref()
    }

    /// Persists `self.state` to `.ord/`, appending a journal delta frame when
    /// possible or compacting / writing a full `.ord/wc-state` snapshot, and
    /// flushes any newly computed tree stats to `.ord/tree-stats.cache`.
    pub fn persist_state(&mut self, repo: &Repo) -> Result<(), CliError> {
        self.state
            .save_with_delta(repo, self.state_delta.as_ref())?;
        if !self.pending_tree_stats.is_empty() {
            TreeStatsIndex::persist_records(repo, &self.pending_tree_stats);
            self.pending_tree_stats.clear();
        }
        Ok(())
    }

    /// Takes the retained [`SnapshotTreeState`] from this scan, if requested.
    pub fn take_snapshot_tree(&mut self) -> Option<SnapshotTreeState> {
        self.snapshot_tree.take()
    }

    /// Takes the `.ord/wc-rev` value observed during this scan, if `.ord/wc-rev`
    /// was read (`Some(None)` means `.ord/wc-rev` was absent).
    pub fn take_observed_wc_rev(&mut self) -> Option<Option<ObjectId>> {
        self.observed_wc_rev.take()
    }

    /// Returns all created revisions from this scan, falling back to `fallback`.
    pub fn created_or_single<'a>(&'a self, fallback: &'a ObjectId) -> &'a [ObjectId] {
        Self::slice_or_single(&self.created, fallback)
    }

    /// Returns `created` when non-empty, or a single-element slice of `fallback`.
    pub fn slice_or_single<'a>(created: &'a [ObjectId], fallback: &'a ObjectId) -> &'a [ObjectId] {
        if created.is_empty() {
            std::slice::from_ref(fallback)
        } else {
            created
        }
    }
}

#[cfg(any(test, debug_assertions))]
impl RevisionScan {
    /// Constructs a synthetic [`RevisionScan`] for tests without widening
    /// `save_state` visibility in production builds.
    pub fn synthetic(
        changed: Option<(View, ObjectId)>,
        state: WcState,
        report: SnapshotReport,
    ) -> Self {
        let created = changed
            .as_ref()
            .map(|(_, rev)| vec![rev.clone()])
            .unwrap_or_default();
        Self {
            changed,
            created,
            state,
            save_state: true,
            state_delta: None,
            report,
            snapshot_tree: None,
            pending_tree_stats: Vec::new(),
            observed_wc_rev: None,
        }
    }
}

/// Returns the active workspace's working-copy revision from `view` together
/// with the `Option<ObjectId>` read from `.ord/wc-rev`, failing with
/// [`CliError::StaleWorkspace`] if `.ord/wc-rev` disagrees.
pub(super) fn checked_workspace_working_copy_with_wc_rev(
    repo: &Repo,
    view: &View,
) -> Result<(ObjectId, Option<ObjectId>), CliError> {
    let ws_rev = repo.workspace_working_copy(view)?.clone();
    let local_rev = repo.read_wc_rev()?;
    if let Some(ref local) = local_rev
        && *local != ws_rev
    {
        return Err(CliError::StaleWorkspace {
            workspace: repo.workspace_name().to_owned(),
        });
    }
    Ok((ws_rev, local_rev))
}

/// Starting view and working-copy metadata resolved for a scan.
pub(super) struct ResolvedScanView {
    pub(super) view_id: ObjectId,
    pub(super) view: View,
    pub(super) ws_rev: ObjectId,
    pub(super) observed_wc_rev: Option<Option<ObjectId>>,
}

/// Resolves the scan's starting view, working-copy revision, and observed
/// `.ord/wc-rev` value.
pub(super) fn resolve_scan_view(
    repo: &Repo,
    idx: &OpIndex,
    explicit_view: super::input::ExplicitView<'_>,
    scan_store: &dyn ObjectStore,
) -> Result<ResolvedScanView, CliError> {
    match explicit_view {
        super::input::ExplicitView::Staged { view_id, view } => {
            let ws_rev = repo.workspace_working_copy(view)?.clone();
            Ok(ResolvedScanView {
                view_id: view_id.clone(),
                view: view.clone(),
                ws_rev,
                observed_wc_rev: None,
            })
        }
        super::input::ExplicitView::Checked { view_id, view } => {
            let (ws_rev, local_rev) = checked_workspace_working_copy_with_wc_rev(repo, view)?;
            Ok(ResolvedScanView {
                view_id: view_id.clone(),
                view: view.clone(),
                ws_rev,
                observed_wc_rev: Some(local_rev),
            })
        }
        super::input::ExplicitView::LoadCurrent => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "snapshot needs the init operation first",
                ))?;
            let view = View::decode(&scan_store.get(&view_id)?).map_err(KernelError::from)?;
            let (ws_rev, local_rev) = checked_workspace_working_copy_with_wc_rev(repo, &view)?;
            Ok(ResolvedScanView {
                view_id,
                view,
                ws_rev,
                observed_wc_rev: Some(local_rev),
            })
        }
    }
}

/// One entry returned by [`list_dir`], retaining the cached file type (and
/// cached metadata on Windows, where `FindNextFile` already provides it).
pub(super) struct DirListingEntry {
    pub(super) name: Option<Vec<u8>>,
    pub(super) os: OsString,
    pub(super) file_type: Option<DirEntryKind>,
    #[cfg(windows)]
    pub(super) metadata: Option<fs::Metadata>,
}

impl DirListingEntry {
    #[cfg(windows)]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        self.metadata.take()
    }

    #[cfg(not(windows))]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        None
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
pub(super) fn list_dir(dir: &Path) -> io::Result<Vec<DirListingEntry>> {
    list_dir_std(dir)
}

/// Whether the directory `dir` holds a `.ord` or `.git` entry of any kind.
pub(super) fn nested_repository(dir: &Path) -> io::Result<bool> {
    for name in [".ord", ".git"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

pub(super) const READ_BUF_CAPACITY: usize = 256 << 10;

#[cfg(test)]
thread_local! {
    pub(super) static SYMLINK_METADATA_LOG: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn take_symlink_metadata_log_state() -> Option<Vec<std::path::PathBuf>> {
    SYMLINK_METADATA_LOG.with(|log| log.borrow_mut().take())
}

#[cfg(test)]
pub(super) fn set_symlink_metadata_log_state(state: Option<Vec<std::path::PathBuf>>) {
    SYMLINK_METADATA_LOG.with(|log| {
        *log.borrow_mut() = state;
    });
}

#[cfg(test)]
pub(super) fn append_symlink_metadata_log(paths: Vec<std::path::PathBuf>) {
    SYMLINK_METADATA_LOG.with(|log| {
        if let Some(existing) = log.borrow_mut().as_mut() {
            existing.extend(paths);
        }
    });
}

#[cfg(all(test, unix))]
pub(super) fn log_symlink_metadata_entry(dir_abs: &Path, name_os: &OsStr) {
    SYMLINK_METADATA_LOG.with(|log| {
        if let Some(paths) = log.borrow_mut().as_mut() {
            paths.push(dir_abs.join(name_os));
        }
    });
}

pub(super) fn symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
    #[cfg(test)]
    SYMLINK_METADATA_LOG.with(|log| {
        if let Some(paths) = log.borrow_mut().as_mut() {
            paths.push(path.to_path_buf());
        }
    });
    fs::symlink_metadata(path)
}

pub(super) struct ReusableBufReader<'a, R> {
    inner: R,
    buf: &'a mut [u8],
    pos: usize,
    cap: usize,
    pub(super) read_err: Option<io::Error>,
}

impl<'a, R> ReusableBufReader<'a, R> {
    pub(super) fn new(inner: R, buf: &'a mut [u8]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            cap: 0,
            read_err: None,
        }
    }
}

impl<R: io::Read> io::Read for ReusableBufReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(avail) = self.buf.get(self.pos..self.cap)
            && !avail.is_empty()
        {
            let n = avail.len().min(out.len());
            if let (Some(dst), Some(src)) = (out.get_mut(..n), avail.get(..n)) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(n);
            return Ok(n);
        }
        if out.len() >= self.buf.len() {
            return match self.inner.read(out) {
                Ok(n) => Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                Err(e) => {
                    let kind = e.kind();
                    let msg = e.to_string();
                    self.read_err = Some(e);
                    Err(io::Error::new(kind, msg))
                }
            };
        }
        match self.inner.read(self.buf) {
            Ok(0) => Ok(0),
            Ok(n) => {
                let to_copy = n.min(out.len());
                if let (Some(dst), Some(src)) = (out.get_mut(..to_copy), self.buf.get(..to_copy)) {
                    dst.copy_from_slice(src);
                }
                self.pos = to_copy;
                self.cap = n;
                Ok(to_copy)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                self.read_err = Some(e);
                Err(io::Error::new(kind, msg))
            }
        }
    }
}

pub(super) fn build_watch_seen<'a>(
    opaque: &'a [Vec<u8>],
    old: &'a FlatEntries,
    old_state: &'a WcState,
) -> HashSet<&'a [u8]> {
    let mut watch_seen: HashSet<&'a [u8]> = HashSet::new();
    for path in opaque {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule)
        {
            watch_seen.insert(path.as_slice());
        }
    }
    if old_state.has_unmaterialized() || old_state.has_pending() || old_state.has_conflicts() {
        #[cfg(test)]
        WATCH_SEEN_RECORD_SWEEPS.with(|c| c.set(c.get().saturating_add(1)));
        for (path, rec) in old_state.records.iter() {
            if matches!(
                rec.state,
                PathState::Unmaterialized { .. }
                    | PathState::Pending { .. }
                    | PathState::ConflictWritten { written: None, .. }
            ) {
                watch_seen.insert(path);
            }
        }
    }
    watch_seen
}

/// Whether a directory with listing `names` holds a `.ord` or `.git` entry or
/// any repository-alias spelling (ASCII/Unicode case variants, trailing dots or
/// spaces, NTFS stream suffixes, Windows 8.3 short names, or HFS+ ignorable-
/// codepoint aliases), without issuing extra `symlink_metadata` probes.
pub(super) fn has_nested_repository(_abs: &Path, names: &[DirListingEntry]) -> io::Result<bool> {
    Ok(names
        .iter()
        .any(|entry| entry.name.as_deref().is_some_and(is_any_repository_alias)))
}

pub(super) fn build_watch_seen_from_state<'a>(
    opaque_submodules: &'a [Vec<u8>],
    old_state: &'a WcState,
) -> HashSet<&'a [u8]> {
    let mut watch_seen: HashSet<&'a [u8]> = HashSet::new();
    for path in opaque_submodules {
        watch_seen.insert(path.as_slice());
    }
    if old_state.has_unmaterialized() || old_state.has_pending() || old_state.has_conflicts() {
        #[cfg(test)]
        WATCH_SEEN_RECORD_SWEEPS.with(|c| c.set(c.get().saturating_add(1)));
        for (path, rec) in old_state.records.iter() {
            if matches!(
                rec.state,
                PathState::Unmaterialized { .. }
                    | PathState::Pending { .. }
                    | PathState::ConflictWritten { written: None, .. }
            ) {
                watch_seen.insert(path);
            }
        }
    }
    watch_seen
}

/// Applies the tracked scan delta onto `old_state` when persistence is needed
/// and returns `(save_state, state_delta)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_state_delta(
    old_state: &mut WcState,
    visited: &VisitedTracker,
    upserts: BTreeMap<Vec<u8>, WcRecord>,
    gains_freshness: bool,
    changed: bool,
    state_existed: bool,
    started: u64,
    new_base_tree: Option<ObjectId>,
    new_base_tree_stats: Option<pqvcs_cli_core::wc::tree::TreeStats>,
    has_empty_dirs: bool,
) -> (bool, Option<WcStateDelta>) {
    let deletes: Vec<Vec<u8>> = if visited.all_records_visited() {
        Vec::new()
    } else {
        #[cfg(test)]
        FINALIZE_DELTA_DELETE_SWEEPS.with(|c| c.set(c.get().saturating_add(1)));
        let mut out = Vec::with_capacity(visited.unvisited_records_count());
        visited.for_each_unvisited_record(|idx| {
            if let Some((path, _)) = old_state.records.get_index(idx) {
                out.push(path.to_vec());
            }
        });
        out
    };
    let records_changed = !upserts.is_empty() || !deletes.is_empty();
    let gains_freshness = !records_changed && gains_freshness;
    let upserts_vec: Vec<(Vec<u8>, WcRecord)> = upserts.into_iter().collect();
    let new_summary_flags = if new_base_tree.is_some() {
        old_state.apply_delta_and_update_summary_flags(&upserts_vec, &deletes, has_empty_dirs)
    } else {
        if records_changed {
            old_state.records.apply_delta(&upserts_vec, &deletes);
        }
        0
    };
    let new_base_tree_stats = new_base_tree.as_ref().and(new_base_tree_stats);
    let base_changed =
        old_state.base_tree != new_base_tree || old_state.summary_flags != new_summary_flags;
    let stats_changed = old_state.base_tree_stats != new_base_tree_stats;
    let save_state = changed
        || !state_existed
        || records_changed
        || base_changed
        || gains_freshness
        || old_state.journal_had_truncated_tail();
    let state_delta = if save_state {
        old_state.written_ms = started;
        old_state.set_base_tree_with_stats(
            new_base_tree.clone(),
            new_summary_flags,
            new_base_tree_stats,
        );
        if state_existed {
            Some(if records_changed || base_changed || stats_changed {
                WcStateDelta::Records {
                    written_ms: started,
                    upserts: upserts_vec,
                    deletes,
                    base_tree: new_base_tree,
                    summary_flags: new_summary_flags,
                    base_tree_stats: new_base_tree_stats,
                }
            } else {
                WcStateDelta::TimestampOnly {
                    written_ms: started,
                }
            })
        } else {
            None
        }
    } else {
        None
    };
    (save_state, state_delta)
}

#[cfg(any(test, debug_assertions))]
std::thread_local! {
    static FILE_OPEN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
pub(super) fn note_file_open() {
    FILE_OPEN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(any(test, debug_assertions))]
pub(super) fn add_file_open_count(count: usize) {
    if count > 0 {
        FILE_OPEN_COUNT.with(|c| c.set(c.get().saturating_add(count)));
    }
}

/// Resets the test-only regular-file open counter to zero on the current thread.
#[cfg(any(test, debug_assertions))]
pub fn reset_file_open_count() {
    FILE_OPEN_COUNT.with(|c| c.set(0));
}

/// Loads colocated Git exclude files into `rules`. Returns `Ok(())` when all
/// present exclude files were read, or `Err((path, message))` on the first
/// unreadable/invalid exclude file.
pub(super) fn load_git_excludes(
    root: &Path,
    ord_dir: &Path,
    pre_resolved: Option<&[(ExcludeSource, PathBuf)]>,
    rules: &mut IgnoreRules,
) -> Result<(), (PathBuf, String)> {
    let fallback;
    let files: &[(ExcludeSource, PathBuf)] = match pre_resolved {
        Some(files) => files,
        None => match git_excludes(root, ord_dir) {
            Some(files) => {
                fallback = files;
                &fallback
            }
            None => return Ok(()),
        },
    };
    for (source, path) in files {
        let read = match source {
            ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
            ExcludeSource::ExcludesFile => {
                read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
            }
        };
        match read {
            Ok(BoundedFile::Bytes(contents)) => rules.add_exclude_file(*source, &contents),
            Ok(BoundedFile::NotFound) => {}
            Ok(BoundedFile::NotRegular) => {
                return Err((path.clone(), "expected a regular file".to_string()));
            }
            Ok(BoundedFile::TooLarge) => {
                return Err((
                    path.clone(),
                    format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                ));
            }
            Err(e) => return Err((path.clone(), e.to_string())),
        }
    }
    Ok(())
}

/// Returns the number of regular files opened by working-copy scans on the
/// current thread.
#[cfg(any(test, debug_assertions))]
pub fn file_open_count() -> usize {
    FILE_OPEN_COUNT.with(std::cell::Cell::get)
}
