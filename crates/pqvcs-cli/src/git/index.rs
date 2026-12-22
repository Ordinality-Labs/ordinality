//! Git index updates, sparse checkout and in-progress operations.
//!
//! Step 5 of the export (design.md, "CLI: export"): after `HEAD`'s commit
//! changed, the index is reset to the new commit's tree, staged work that
//! exists only in the index is rescued first, sparse-checkout skip-worktree
//! marks are restored, and Unmaterialized/Pending paths are marked
//! skip-worktree in every export. While a Git operation is in progress,
//! `HEAD` and the index are left alone (Requirement 11.4). `.git/index.lock`
//! contention is retried after 50, 100, 200, 400 and 800 ms; if the lock is
//! still held the update is reported as pending (never an error) so the
//! caller can write `index = pending` into the export marker, print a status
//! line and retry at the start of the next command (Requirement 8.9).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::HashAlgorithm;

use super::binary::Git;
use super::config::{GitConfig, RefStorage};
use super::sync::fault;
use crate::repo::{flush_dir, Repo};
use crate::CliError;

/// The waits between tries of an index update blocked by `.git/index.lock`
/// (Requirement 8.9).
pub const INDEX_LOCK_BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];

/// Counter for unique temporary index files inside `.git/`.
static TEMP_INDEX_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Raw bytes of `.git/index` at capture time, or `None` when `.git/index` did
/// not exist. Used as the compare-and-swap precondition under `.git/index.lock`
/// so an index reset never overwrites staging written after capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSnapshot(Option<Vec<u8>>);

/// The staged tree and raw `.git/index` snapshot captured together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedIndex {
    /// The tree ID produced by `git write-tree` on `snapshot`.
    pub staged: GitId,
    /// The exact `.git/index` bytes that `staged` was computed from.
    pub snapshot: IndexSnapshot,
}

/// Reads the current `.git/index` bytes, or `None` if `.git/index` is absent.
pub fn snapshot_index(git_dir: &Path) -> Result<IndexSnapshot, CliError> {
    let path = git_dir.join("index");
    match fs::read(&path) {
        Ok(bytes) => Ok(IndexSnapshot(Some(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(IndexSnapshot(None)),
        Err(e) => Err(io_err(&path, e)),
    }
}

/// A temporary index file inside `.git/`, removed on drop.
struct TempIndex {
    path: PathBuf,
}

impl TempIndex {
    fn new(git_dir: &Path) -> Self {
        let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = git_dir.join(format!("ord-index.{}.{seq}.tmp", std::process::id()));
        Self { path }
    }
}

impl Drop for TempIndex {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let mut lock = self.path.as_os_str().to_os_string();
        lock.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock));
    }
}

/// The first bytes of a Bridge-owned `.git/index.lock`. Git index data starts
/// with `DIRC`, so this text prefix cannot be mistaken for a lock Git itself
/// was writing when it died.
const INDEX_LOCK_OWNER_MAGIC: &[u8] = b"ord-index-lock/v1\n";

/// A Bridge-owned `.git/index.lock` held only as a mutual-exclusion marker.
///
/// Unlike Git's own use of the path, the replacement index is never written
/// into this file. Keeping the owner record stable means an interrupted
/// Bridge update is distinguishable from a foreign Git lock after the process
/// is gone. Callers hold the repository write lock, so a live Ordinality
/// process cannot own a lock seen by a later command in the same repository.
fn is_lock_acquire_contention(error: &io::Error) -> bool {
    #[cfg(windows)]
    let windows_in_use = matches!(error.raw_os_error(), Some(32 | 33));
    #[cfg(not(windows))]
    let windows_in_use = false;
    error.kind() == io::ErrorKind::AlreadyExists || windows_in_use
}

struct OwnedIndexLock {
    path: Option<PathBuf>,
}

impl OwnedIndexLock {
    /// Acquires `.git/index.lock`; `None` when a lock already exists. The
    /// owner record is written and flushed in a unique temporary file and
    /// atomically hard-linked into place, so the lock never appears empty or
    /// partially identified on filesystems with hard links. Other filesystems
    /// fall back to `create_new` plus an immediate write.
    fn acquire(git_dir: &Path) -> Result<Option<Self>, CliError> {
        let lock = lock_path(git_dir);
        let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = git_dir.join(format!("ord-index-lock.{}.{seq}.tmp", std::process::id()));
        let text = format!(
            "{}pid = {}\nsequence = {seq}\n",
            String::from_utf8_lossy(INDEX_LOCK_OWNER_MAGIC),
            std::process::id()
        );
        let write_file = |path: &Path| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| {
                    file.write_all(text.as_bytes())
                        .and_then(|()| file.sync_all())
                })
        };
        if let Err(error) = write_file(&temp) {
            let _ = fs::remove_file(&temp);
            return Err(io_err(&temp, error));
        }
        match fs::hard_link(&temp, &lock) {
            Ok(()) => {
                let _ = fs::remove_file(&temp);
                return Ok(Some(Self { path: Some(lock) }));
            }
            Err(error) if is_lock_acquire_contention(&error) => {
                let _ = fs::remove_file(&temp);
                return Ok(None);
            }
            Err(_) => {
                let _ = fs::remove_file(&temp);
            }
        }
        match write_file(&lock) {
            Ok(()) => Ok(Some(Self { path: Some(lock) })),
            Err(error) if is_lock_acquire_contention(&error) => Ok(None),
            Err(error) => Err(io_err(&lock, error)),
        }
    }

    /// Removes the lock. The caller flushes `.git` once after this removal
    /// and the index rename together.
    fn remove(mut self) -> Result<(), CliError> {
        if let Some(path) = self.path.take() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(io_err(&path, error)),
            }
        }
        Ok(())
    }
}

impl Drop for OwnedIndexLock {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Whether `path` is a lock written by this implementation. Only the stable
/// prefix is tested: even a torn fallback write that preserves the prefix is
/// Bridge-owned, while a Git index temp file starts with `DIRC`.
fn is_owned_index_lock(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => return Ok(false),
        Err(error) => return Err(io_err(path, error)),
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => return Ok(false),
        Err(error) => return Err(io_err(path, error)),
    };
    let mut bytes = vec![0; INDEX_LOCK_OWNER_MAGIC.len()];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(bytes == INDEX_LOCK_OWNER_MAGIC),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => Ok(false),
        Err(error) => Err(io_err(path, error)),
    }
}

/// Whether a `.git` entry is a temporary file name this module creates (or a
/// leftover legacy `sor-index*` temporary file from an earlier preview binary):
/// exactly `ord-index.<pid>.<seq>.tmp` / `sor-index.<pid>.<seq>.tmp`, Git's
/// `<that>.lock` beside it, or `ord-index-lock.<pid>.<seq>.tmp` /
/// `sor-index-lock.<pid>.<seq>.tmp`, where `<pid>` and `<seq>` are decimal.
/// Anything else, such as a user's alternate `GIT_INDEX_FILE` that merely
/// shares the prefix and suffix, is not Bridge-owned and is left alone.
fn is_index_temp_name(name: &str) -> bool {
    fn pid_seq_tmp(rest: &str) -> bool {
        let Some(core) = rest.strip_suffix(".tmp") else {
            return false;
        };
        let is_decimal = |part: Option<&str>| {
            part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        };
        let mut parts = core.split('.');
        is_decimal(parts.next()) && is_decimal(parts.next()) && parts.next().is_none()
    }
    if let Some(rest) = name
        .strip_prefix("ord-index.")
        .or_else(|| name.strip_prefix("sor-index."))
    {
        return pid_seq_tmp(rest.strip_suffix(".lock").unwrap_or(rest));
    }
    if let Some(rest) = name
        .strip_prefix("ord-index-lock.")
        .or_else(|| name.strip_prefix("sor-index-lock."))
    {
        return pid_seq_tmp(rest);
    }
    false
}

/// Removes Bridge-owned index locks and temporary index files left by a
/// crashed or killed process. Foreign locks and lock contents are left alone:
/// they may belong to Git itself, and deleting them could corrupt a live or
/// independently recoverable Git operation.
///
/// This is safe for bridge artifacts because callers reach it only while
/// holding the repository write lock; no other Ordinality command can be in
/// the middle of an index update for this repository. Returns whether anything
/// was removed.
fn recover_interrupted_index_update(git_dir: &Path) -> Result<bool, CliError> {
    let mut recovered = false;
    let lock = lock_path(git_dir);
    if is_owned_index_lock(&lock)? {
        match fs::remove_file(&lock) {
            Ok(()) => recovered = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_err(&lock, error)),
        }
    }

    let entries = fs::read_dir(git_dir).map_err(|error| io_err(git_dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_err(git_dir, error))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_index_temp_name(name) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_err(&path, error)),
        };
        if metadata.is_dir() {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => recovered = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_err(&path, error)),
        }
    }
    if recovered {
        flush_dir(git_dir)?;
    }
    Ok(recovered)
}

/// The state file remembering which paths the Bridge marked skip-worktree:
/// `.sor/git/skip-worktree`, NUL-separated sorted paths.
pub const SKIP_WORKTREE_FILE: &str = "skip-worktree";

/// The state file remembering which index bytes the Bridge last installed and
/// the Git tree those bytes represent: `.sor/git/last-index-state`.
const LAST_INDEX_STATE_FILE: &str = "last-index-state";

/// Reports the name of the Git operation in progress, if there is one.
///
/// The operation names are for user messages such as
/// [`CliError::GitInProgress`]. Rebase directories win over the other files:
/// an interactive rebase that stopped at a merge conflict leaves both
/// `rebase-merge/` and `MERGE_HEAD`, and the operation in progress is the
/// rebase. A lone `sequencer/` is a multi-commit cherry-pick or revert
/// sequence between steps, reported as "sequencer".
pub fn in_progress(git_dir: &Path) -> Result<Option<&'static str>, CliError> {
    let markers: &[(&str, bool, &'static str)] = &[
        ("rebase-merge", true, "rebase"),
        ("rebase-apply", true, "rebase"),
        ("MERGE_HEAD", false, "merge"),
        ("CHERRY_PICK_HEAD", false, "cherry-pick"),
        ("REVERT_HEAD", false, "revert"),
        ("BISECT_LOG", false, "bisect"),
        ("sequencer", true, "sequencer"),
    ];
    for (name, is_dir, operation) in markers {
        let path = git_dir.join(name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() == *is_dir => return Ok(Some(operation)),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Ok(None)
}

/// Tracks per-export index preflight checks so adjacent steps within one
/// export do not repeat `recover_interrupted_index_update` or unlocked
/// `in_progress` scans.
#[derive(Debug, Default)]
pub(crate) struct IndexSession {
    recovered: bool,
    in_progress_checked: bool,
}

impl IndexSession {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn invalidate_in_progress(&mut self) {
        self.in_progress_checked = false;
    }

    fn ensure_ready(&mut self, git_dir: &Path) -> Result<Option<&'static str>, CliError> {
        if !self.recovered {
            recover_interrupted_index_update(git_dir)?;
            self.recovered = true;
        }
        if !self.in_progress_checked {
            if let Some(operation) = in_progress(git_dir)? {
                return Ok(Some(operation));
            }
            self.in_progress_checked = true;
        }
        Ok(None)
    }
}

/// The outcome of [`capture_staged_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureOutcome {
    /// The staged tree equals the old `HEAD` tree or the working copy's
    /// Clean_Conversion: nothing in the index needs rescuing. Carries the
    /// staged tree and index snapshot so the subsequent reset verifies that
    /// `.git/index` still holds what this capture decided about.
    Clean(CapturedIndex),
    /// The staged tree exists only in the index: the caller must import this
    /// Git tree as a Rescue_Revision and record M2's rescue Operation before
    /// the index is reset. The data fits M2's rescue shape in ops.rs and
    /// wc/checkout.rs: `op_type::RESCUE` keeps the View unchanged and adds
    /// the Rescue_Revision built from this tree, parented on the
    /// Working_Copy_Change's Revision before the command.
    Rescue(CapturedIndex),
    /// `.git/index.lock` was held through every retry. Nothing ran and no
    /// rescue was detected; the caller retries by calling [`capture_staged_once`]
    /// again at the start of the next command.
    Pending,
    /// A Git operation is in progress; nothing was touched.
    InProgress(&'static str),
}

/// Captures what the index holds staged in a single non-sleeping attempt, for
/// the rescue decision of export step 5 (Requirement 8.6). Callers drive the
/// Requirement 8.9 retry backoff loop across the whole capture-rescue-reset
/// cycle.
///
/// Runs `git write-tree` and compares the tree with the old `HEAD` commit's
/// tree and with the Clean_Conversion of the Working_Copy as last
/// snapshotted. `old_head_tree` is `None` when `HEAD` is unborn; the empty
/// tree is then the initial index state, not index-only content to rescue.
/// `working_copy_tree` is `None` when the caller did not compute the working
/// copy's Git tree; the rescue is then reported whenever the staged tree
/// differs from the old `HEAD` tree (safe direction: a rescue too many,
/// never one too few).
///
/// The caller checks [`in_progress`] before this capture: a conflicted index
/// makes `write-tree` fail. While a Git operation is in progress the whole
/// index update is skipped (Requirement 11.4); the capture reports it as
/// well so a caller that forgot still gets a clean outcome.
pub fn capture_staged_once(
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
) -> Result<CaptureOutcome, CliError> {
    capture_staged_with(git, old_head_tree, working_copy_tree, &[])
}

pub(crate) fn capture_staged_once_in_session(
    session: &mut IndexSession,
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
) -> Result<CaptureOutcome, CliError> {
    capture_staged_with_session(session, git, old_head_tree, working_copy_tree, &[])
}

/// What an index reset replaces the index with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetTarget {
    /// The tree of this commit, after `HEAD` moved to it.
    Commit(GitId),
    /// No entries, after `HEAD` became unborn.
    Empty,
}

/// The Git_ID of the empty tree in `format`.
pub fn empty_tree(format: ObjectFormat) -> GitId {
    git_object_id(format, GitObjectType::Tree, b"")
}

/// The state the caller keeps for retrying a pending index reset.
///
/// Everything the retry needs that cannot be listed again: after a partial
/// first attempt `read-tree` has dropped the sparse marks from the index, so
/// re-listing would find nothing. Serialized into the export marker by the
/// caller in whatever form it chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReset {
    /// What the index must be reset to.
    pub target: ResetTarget,
    /// The sparse-checkout paths captured before the first reset attempt.
    /// Empty when sparse checkout is off or no path was marked.
    pub sparse: Vec<Vec<u8>>,
}

/// The outcome of [`reset_to_head`] and [`retry_pending_reset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetOutcome {
    /// The index was reset to the commit's tree, sparse-checkout
    /// skip-worktree marks were set again and the stat information refreshed.
    Updated,
    /// `.git/index` changed since the captured snapshot; the index was left
    /// untouched so the caller can recapture and rescue before retrying.
    Changed(PendingReset),
    /// `.git/index.lock` was held; the index was left untouched. The caller
    /// retries the capture-rescue-reset cycle under [`INDEX_LOCK_BACKOFF_MS`]
    /// and, if still locked, writes `index = pending` into the export marker.
    Pending(PendingReset),
    /// A Git operation is in progress: `HEAD` and the index were left alone
    /// (Requirement 11.4).
    InProgress(&'static str),
}

/// Atomically resets the Git index to `target` if `.git/index` still matches
/// `expected` under `.git/index.lock` (Requirements 8.5, 8.6, 8.9, 11.4).
///
/// Builds the replacement index in a private temporary file (`git read-tree`,
/// sparse `update-index --skip-worktree`, `update-index -q --refresh`) and
/// flushes it, then acquires an owned `.git/index.lock`, verifies `.git/index`
/// still equals `expected`, renames the replacement over `.git/index`, removes
/// the owned lock and flushes `.git`. If `.git/index` changed since capture,
/// leaves it untouched and returns [`ResetOutcome::Changed`]. A crashed
/// attempt leaves an owned textual lock or recognisable temporary files, both
/// of which the next bridge command removes before retrying.
pub fn reset_to_head(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with(git, cfg, target, expected, ResetPlan::Fresh, target_tree)
}

pub(crate) fn reset_to_head_in_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with_session(
        session,
        git,
        cfg,
        target,
        expected,
        ResetPlan::Fresh,
        target_tree,
    )
}

/// Retries a pending index reset, preserving the sparse paths captured before
/// the first attempt, only if `.git/index` still matches `expected` under
/// `.git/index.lock` (Requirement 8.9).
pub fn retry_pending_reset(
    git: &Git,
    cfg: &GitConfig,
    pending: &PendingReset,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with(
        git,
        cfg,
        &pending.target,
        expected,
        ResetPlan::Resume(&pending.sparse),
        target_tree,
    )
}

pub(crate) fn retry_pending_reset_in_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    pending: &PendingReset,
    expected: &IndexSnapshot,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    reset_with_session(
        session,
        git,
        cfg,
        &pending.target,
        expected,
        ResetPlan::Resume(&pending.sparse),
        target_tree,
    )
}

/// Whether the sparse set is listed fresh or carried in from the first try.
enum ResetPlan<'a> {
    Fresh,
    Resume(&'a [Vec<u8>]),
}

/// The outcome of [`mark_skip_worktree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkOutcome {
    /// The skip-worktree bits and the remembered set are updated.
    Applied,
    /// `.git/index.lock` was held through every retry; nothing was applied.
    /// The caller treats the index update as pending like a pending reset
    /// and retries the marking at the start of the next command.
    Pending,
    /// A Git operation is in progress: the index was left alone
    /// (Requirement 11.4).
    InProgress(&'static str),
}

/// Marks and clears skip-worktree bits for the Bridge's own paths
/// (Requirement 8.7).
///
/// In every export the caller passes the paths WC_State reports as
/// Unmaterialized or Pending in `mark`, and the paths the Bridge marked
/// earlier that are now normal in `unmark` (both computed from WC_State and
/// [`bridge_marked`]). `mark` wins when a path is in both lists.
///
/// The Bridge remembers exactly what it marked in `.sor/git/skip-worktree`
/// (NUL-separated sorted paths), because the index itself cannot tell a
/// Bridge mark from a sparse-checkout mark: clearing a sparse mark would
/// make `git status` show the path as deleted. Paths not in the index are
/// dropped from both lists first, because `git update-index` fails on them.
pub fn mark_skip_worktree(
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
) -> Result<MarkOutcome, CliError> {
    mark_with(git, repo, mark, unmark, &INDEX_LOCK_BACKOFF_MS)
}

pub(crate) fn mark_skip_worktree_in_session(
    session: &mut IndexSession,
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
) -> Result<MarkOutcome, CliError> {
    mark_with_session(session, git, repo, mark, unmark, &INDEX_LOCK_BACKOFF_MS)
}

/// The paths the Bridge has marked skip-worktree, remembered in
/// `.sor/git/skip-worktree`.
///
/// The caller subtracts the paths that are still Unmaterialized or Pending
/// in WC_State to compute the `unmark` list of [`mark_skip_worktree`], and
/// subtracts this set from a sparse listing to find the paths Git's sparse
/// checkout itself marked (Requirement 11.3).
pub fn bridge_marked(repo: &Repo) -> Result<BTreeSet<Vec<u8>>, CliError> {
    read_marked(&state_path(repo))
}

/// The paths marked skip-worktree in the Git index (Requirement 11.3).
///
/// Runs `git ls-files -z -t` and returns the paths tagged `S`, sorted. When
/// `core.sparseCheckout` is false and `.git/info/sparse-checkout` does not
/// exist, returns empty without starting a Git process: nothing is sparse.
/// The set holds both Git's sparse-checkout marks and the Bridge's own
/// marks; [`bridge_marked`] tells them apart.
pub fn sparse_paths(git: &Git, cfg: &GitConfig) -> Result<Vec<Vec<u8>>, CliError> {
    if !cfg.sparse_checkout && !info_sparse_exists(git.git_dir()) {
        return Ok(Vec::new());
    }
    let output = git.run(
        &[OsStr::new("ls-files"), OsStr::new("-z"), OsStr::new("-t")],
        b"",
    )?;
    parse_ls_files_t(&output)
}

/// Parses `git ls-files -z -t` output into the paths tagged `S`, sorted.
fn parse_ls_files_t(output: &[u8]) -> Result<Vec<Vec<u8>>, CliError> {
    let mut paths = BTreeSet::new();
    for record in output.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let (tag, tail) = record
            .split_at_checked(1)
            .ok_or(CliError::GitData("malformed git ls-files output"))?;
        let Some(path) = tail.strip_prefix(b" ") else {
            return Err(CliError::GitData("malformed git ls-files output"));
        };
        if path.is_empty() {
            return Err(CliError::GitData("malformed git ls-files output"));
        }
        if tag == b"S" {
            paths.insert(path.to_vec());
        }
    }
    Ok(paths.into_iter().collect())
}

/// Whether `.git/info/sparse-checkout` exists.
fn info_sparse_exists(git_dir: &Path) -> bool {
    git_dir
        .join("info")
        .join("sparse-checkout")
        .try_exists()
        .unwrap_or(false)
}

enum CaptureRead {
    Cached(GitId),
    Written(Vec<u8>),
}

fn capture_staged_with(
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
    schedule: &[u64],
) -> Result<CaptureOutcome, CliError> {
    let mut session = IndexSession::new();
    capture_staged_with_session(
        &mut session,
        git,
        old_head_tree,
        working_copy_tree,
        schedule,
    )
}

fn capture_staged_with_session(
    session: &mut IndexSession,
    git: &Git,
    old_head_tree: Option<&GitId>,
    working_copy_tree: Option<&GitId>,
    schedule: &[u64],
) -> Result<CaptureOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(CaptureOutcome::InProgress(operation));
    }
    let outcome = retry_loop(git.git_dir(), schedule, || {
        let snapshot = snapshot_index(git.git_dir())?;
        if let Some(tree) = cached_index_tree(git, &snapshot, old_head_tree) {
            return Ok((CaptureRead::Cached(tree), snapshot));
        }
        let temp = TempIndex::new(git.git_dir());
        if let Some(bytes) = &snapshot.0 {
            fs::write(&temp.path, bytes).map_err(|e| io_err(&temp.path, e))?;
        }
        let output = git.run_in(
            git.work_tree(),
            &temp.path,
            &[OsStr::new("write-tree")],
            b"",
        )?;
        Ok((CaptureRead::Written(output), snapshot))
    })?;
    let Some((read, snapshot)) = outcome else {
        return Ok(CaptureOutcome::Pending);
    };
    let staged = match read {
        CaptureRead::Cached(tree) => tree,
        CaptureRead::Written(output) => {
            let hex_id = trim_newline(&output);
            let Some(bytes) = hex::decode(hex_id).ok() else {
                return Err(CliError::GitData("malformed git write-tree output"));
            };
            let format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return Err(CliError::GitData("malformed git write-tree output")),
            };
            let Ok(staged) = GitId::new(format, &bytes) else {
                return Err(CliError::GitData("malformed git write-tree output"));
            };
            staged
        }
    };
    let captured = CapturedIndex { staged, snapshot };
    let unborn_empty_index =
        old_head_tree.is_none() && captured.staged == empty_tree(captured.staged.format());
    if Some(&captured.staged) == old_head_tree
        || Some(&captured.staged) == working_copy_tree
        || unborn_empty_index
    {
        return Ok(CaptureOutcome::Clean(captured));
    }
    Ok(CaptureOutcome::Rescue(captured))
}

fn reset_with(
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    plan: ResetPlan<'_>,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    let mut session = IndexSession::new();
    reset_with_session(&mut session, git, cfg, target, expected, plan, target_tree)
}

fn reset_with_session(
    session: &mut IndexSession,
    git: &Git,
    cfg: &GitConfig,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    plan: ResetPlan<'_>,
    target_tree: Option<&GitId>,
) -> Result<ResetOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(ResetOutcome::InProgress(operation));
    }
    let mut sparse = match (plan, target) {
        (_, ResetTarget::Empty) => Vec::new(),
        (ResetPlan::Fresh, ResetTarget::Commit(_)) => sparse_paths(git, cfg)?,
        (ResetPlan::Resume(sparse), ResetTarget::Commit(_)) => sparse.to_vec(),
    };
    let tree_ish = match target {
        ResetTarget::Commit(id) => hex::encode(id.bytes()),
        ResetTarget::Empty => "--empty".to_owned(),
    };
    let temp = TempIndex::new(git.git_dir());
    if let Some(bytes) = &expected.0 {
        fs::write(&temp.path, bytes).map_err(|e| io_err(&temp.path, e))?;
    }
    let read_tree_args: Vec<&OsStr> = match target {
        ResetTarget::Commit(_) => vec![
            OsStr::new("read-tree"),
            OsStr::new("--reset"),
            OsStr::new(&tree_ish),
        ],
        ResetTarget::Empty => vec![OsStr::new("read-tree"), OsStr::new("--empty")],
    };
    git.run_in(git.work_tree(), &temp.path, &read_tree_args, b"")?;
    if !sparse.is_empty() {
        let output = git.run_in(
            git.work_tree(),
            &temp.path,
            &[OsStr::new("ls-files"), OsStr::new("-z")],
            b"",
        )?;
        let present: BTreeSet<&[u8]> = output
            .split(|&b| b == 0)
            .filter(|path| !path.is_empty())
            .collect();
        sparse.retain(|path| present.contains(path.as_slice()));
    }
    if !sparse.is_empty() {
        let input = nul_join(&sparse);
        git.run_in(
            git.work_tree(),
            &temp.path,
            &[
                OsStr::new("update-index"),
                OsStr::new("-z"),
                OsStr::new("--skip-worktree"),
                OsStr::new("--stdin"),
            ],
            &input,
        )?;
    }
    let mut replacement = fs::read(&temp.path).map_err(|e| io_err(&temp.path, e))?;
    match refresh::refresh_zeroed_entries(git, cfg, &mut replacement) {
        refresh::TargetedRefresh::Unchanged => {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&temp.path)
                .and_then(|file| file.sync_all())
                .map_err(|e| io_err(&temp.path, e))?;
        }
        refresh::TargetedRefresh::Updated => {
            fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&temp.path)
                .and_then(|mut file| file.write_all(&replacement).and_then(|()| file.sync_all()))
                .map_err(|e| io_err(&temp.path, e))?;
        }
        refresh::TargetedRefresh::FallbackToGit => {
            git.run_in(
                git.work_tree(),
                &temp.path,
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-q"),
                    OsStr::new("--refresh"),
                ],
                b"",
            )?;
            replacement = fs::read(&temp.path).map_err(|e| io_err(&temp.path, e))?;
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&temp.path)
                .and_then(|file| file.sync_all())
                .map_err(|e| io_err(&temp.path, e))?;
        }
    }
    fault::hit(fault::Point::IndexReplacementStaged)?;

    let Some(lock) = OwnedIndexLock::acquire(git.git_dir())? else {
        return Ok(ResetOutcome::Pending(PendingReset {
            target: target.clone(),
            sparse,
        }));
    };
    fault::hit(fault::Point::IndexLockAcquired)?;

    if let Some(operation) = in_progress(git.git_dir())? {
        return Ok(ResetOutcome::InProgress(operation));
    }
    let current = snapshot_index(git.git_dir())?;
    if current != *expected {
        return Ok(ResetOutcome::Changed(PendingReset {
            target: target.clone(),
            sparse,
        }));
    }

    let index = git.git_dir().join("index");
    fs::rename(&temp.path, &index).map_err(|e| io_err(&index, e))?;
    fault::hit(fault::Point::IndexRenamed)?;
    lock.remove()?;
    flush_dir(git.git_dir())?;
    if let Some(tree) = target_tree {
        // The cache is only an optimization: the digest check in
        // `cached_index_tree` rejects stale bytes and a miss falls back to
        // `git write-tree`. So a failure to publish it must not abort the
        // reset, or a persistently unwritable cache path would leave export
        // recovery retrying forever. `read-tree` above honors replacement
        // refs while `tree` comes from the stored commit body, so skip the
        // cache whenever a replacement could have changed the installed tree.
        if !replacement_refs_may_apply(git, cfg) {
            let _ = write_last_index_state(&last_index_state_path(git), &replacement, tree);
        }
    }
    Ok(ResetOutcome::Updated)
}

/// Whether Git replacement refs might affect a replacement-aware command in
/// this repository. Errs on the side of `true` whenever it cannot tell.
pub(crate) fn replacement_refs_may_apply(git: &Git, cfg: &GitConfig) -> bool {
    if !matches!(cfg.ref_storage, RefStorage::Files) {
        return true;
    }
    let git_dir = git.git_dir();
    let common = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => {
            let dir = PathBuf::from(text.trim_end_matches(['\r', '\n']));
            if dir.is_absolute() {
                dir
            } else {
                git_dir.join(dir)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => git_dir.to_path_buf(),
        Err(_) => return true,
    };
    match fs::read_dir(common.join("refs").join("replace")) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return true;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    match fs::read(common.join("packed-refs")) {
        Ok(bytes) => bytes
            .windows(b" refs/replace/".len())
            .any(|w| w == b" refs/replace/"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn mark_with(
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
    schedule: &[u64],
) -> Result<MarkOutcome, CliError> {
    let mut session = IndexSession::new();
    mark_with_session(&mut session, git, repo, mark, unmark, schedule)
}

fn mark_with_session(
    session: &mut IndexSession,
    git: &Git,
    repo: &Repo,
    mark: &[Vec<u8>],
    unmark: &[Vec<u8>],
    schedule: &[u64],
) -> Result<MarkOutcome, CliError> {
    if let Some(operation) = session.ensure_ready(git.git_dir())? {
        return Ok(MarkOutcome::InProgress(operation));
    }
    // Paths not in the index make `git update-index` fail; drop them first.
    // `ls-files` only reads the index and needs no lock.
    let indexed: BTreeSet<Vec<u8>> = if mark.is_empty() && unmark.is_empty() {
        BTreeSet::new()
    } else {
        let output = git.run(&[OsStr::new("ls-files"), OsStr::new("-z")], b"")?;
        output
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let mark: Vec<Vec<u8>> = mark
        .iter()
        .filter(|p| indexed.contains(p.as_slice()))
        .cloned()
        .collect();
    let unmark: Vec<Vec<u8>> = unmark
        .iter()
        .filter(|p| indexed.contains(p.as_slice()))
        .cloned()
        .collect();

    let state_file = state_path(repo);
    let remembered = read_marked(&state_file)?;
    if mark.is_empty() && unmark.is_empty() {
        return Ok(MarkOutcome::Applied);
    }
    let mut before_update = remembered.clone();
    for path in &mark {
        before_update.insert(path.clone());
    }
    let mut after_update = remembered;
    for path in &unmark {
        after_update.remove(path);
    }
    for path in &mark {
        after_update.insert(path.clone());
    }

    let outcome = retry_loop(git.git_dir(), schedule, || {
        // Record `mark` paths before touching the index while keeping `unmark`
        // paths tracked until `--no-skip-worktree` succeeds: overstating marks
        // is the safe crash-time state, and every step is idempotent on retry.
        write_marked(&state_file, &before_update)?;
        if !unmark.is_empty() {
            let input = nul_join(&unmark);
            git.run(
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--no-skip-worktree"),
                    OsStr::new("--stdin"),
                ],
                &input,
            )?;
        }
        if !mark.is_empty() {
            let input = nul_join(&mark);
            git.run(
                &[
                    OsStr::new("update-index"),
                    OsStr::new("-z"),
                    OsStr::new("--skip-worktree"),
                    OsStr::new("--stdin"),
                ],
                &input,
            )?;
        }
        Ok(())
    })?;
    if outcome.is_none() {
        return Ok(MarkOutcome::Pending);
    }
    if after_update != before_update {
        write_marked(&state_file, &after_update)?;
    }
    Ok(MarkOutcome::Applied)
}

/// Runs `operation` until it succeeds or the retry schedule runs out on
/// `.git/index.lock` contention. `Ok(None)` is pending: the caller reports
/// it instead of failing. Contention is detected both ways: the lock file
/// exists before the attempt, or the command fails while the lock file
/// exists or with Git's lock message on its error output (the race where
/// the lock appears after the check).
fn retry_loop<T>(
    git_dir: &Path,
    schedule: &[u64],
    mut operation: impl FnMut() -> Result<T, CliError>,
) -> Result<Option<T>, CliError> {
    let mut waits = schedule.iter();
    loop {
        if lock_path(git_dir).try_exists().unwrap_or(false) {
            match waits.next() {
                Some(&ms) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                None => return Ok(None),
            }
        }
        match operation() {
            Ok(value) => return Ok(Some(value)),
            Err(error) if is_lock_contention(git_dir, &error) => match waits.next() {
                Some(&ms) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    continue;
                }
                None => return Ok(None),
            },
            Err(error) => return Err(error),
        }
    }
}

/// Whether a failed Git command failed because of `.git/index.lock`.
fn is_lock_contention(git_dir: &Path, error: &CliError) -> bool {
    if lock_path(git_dir).try_exists().unwrap_or(false) {
        return true;
    }
    match error {
        CliError::Git { stderr, .. } => stderr.contains("index.lock"),
        _ => false,
    }
}

fn lock_path(git_dir: &Path) -> PathBuf {
    git_dir.join("index.lock")
}

fn last_index_state_path(git: &Git) -> PathBuf {
    git.work_tree()
        .join(".sor")
        .join("git")
        .join(LAST_INDEX_STATE_FILE)
}

/// Reads the optional last-index cache. The file is only an optimization: if
/// it is absent, unreadable or malformed, the caller falls back to Git.
fn read_last_index_state(path: &Path) -> Option<(Vec<u8>, GitId)> {
    let text = fs::read_to_string(path).ok()?;
    let mut digest = None;
    let mut tree = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("state-sha384 = ") {
            digest = hex::decode(value).ok();
        } else if let Some(value) = line.strip_prefix("tree = ") {
            let bytes = hex::decode(value).ok()?;
            let format = match bytes.len() {
                20 => ObjectFormat::Sha1,
                32 => ObjectFormat::Sha256,
                _ => return None,
            };
            tree = GitId::new(format, &bytes).ok();
        }
    }
    Some((digest?, tree?))
}

/// A digest binding the tree ID to the exact index bytes. Binding both is
/// essential: a cache file whose tree field alone was edited or corrupted must
/// never make an unrelated index look clean.
fn index_state_digest(index: &[u8], tree: &GitId) -> Vec<u8> {
    let mut data = b"pqvcs/git-index-state/v1 ".to_vec();
    data.extend_from_slice(&(tree.bytes().len() as u64).to_be_bytes());
    data.extend_from_slice(tree.bytes());
    data.extend_from_slice(&(index.len() as u64).to_be_bytes());
    data.extend_from_slice(index);
    HashAlgorithm::Sha384.digest(&data)
}

/// The cached target tree when `snapshot` is byte-for-byte the index the
/// Bridge installed for `old_head_tree` after its last reset.
fn cached_index_tree(
    git: &Git,
    snapshot: &IndexSnapshot,
    old_head_tree: Option<&GitId>,
) -> Option<GitId> {
    let bytes = snapshot.0.as_ref()?;
    let (digest, tree) = read_last_index_state(&last_index_state_path(git))?;
    if Some(&tree) != old_head_tree || digest != index_state_digest(bytes, &tree) {
        return None;
    }
    Some(tree)
}

/// Writes the last-index cache atomically. The digest is SHA-384 regardless
/// of Git's object format; it identifies index bytes and their tree together.
fn write_last_index_state(path: &Path, index: &[u8], tree: &GitId) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or(CliError::GitData("last-index state path"))?;
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        "{LAST_INDEX_STATE_FILE}.tmp-{}-{seq}",
        std::process::id()
    ));
    let text = format!(
        "format = 1
state-sha384 = {}
tree = {}
",
        hex::encode(index_state_digest(index, tree)),
        hex::encode(tree.bytes())
    );
    // The cache is rebuildable, so it does not pay for file and directory
    // fsyncs. The rename is still atomic to concurrent readers; after a power
    // loss the file may be absent or malformed, both of which fall back to Git.
    let written = fs::write(&temp, text).and_then(|()| fs::rename(&temp, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_err(path, error));
    }
    Ok(())
}

fn state_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(SKIP_WORKTREE_FILE)
}

/// Reads the remembered skip-worktree set; empty when the file is missing.
/// NUL-separated paths have no invalid encoding, so any content parses.
fn read_marked(path: &Path) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(io_err(path, e)),
    };
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(<[u8]>::to_vec)
        .collect())
}

/// Writes the remembered skip-worktree set, NUL-separated and sorted,
/// through a temporary file renamed into place.
fn write_marked(path: &Path, marked: &BTreeSet<Vec<u8>>) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or(CliError::GitData("skip-worktree state path"))?;
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    let mut bytes = Vec::new();
    for path in marked {
        bytes.extend_from_slice(path);
        bytes.push(0);
    }
    let temp = parent.join(format!("{SKIP_WORKTREE_FILE}.tmp-{}", std::process::id()));
    let written = fs::File::create(&temp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(io_err(path, e));
    }
    flush_dir(parent)
}

fn nul_join(paths: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        out.extend_from_slice(path);
        out.push(0);
    }
    out
}

fn trim_newline(output: &[u8]) -> &[u8] {
    let end = output
        .iter()
        .position(|b| *b == b'\n' || *b == 0)
        .unwrap_or(output.len());
    output.get(..end).unwrap_or(output)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

mod refresh;

#[cfg(test)]
mod tests;
