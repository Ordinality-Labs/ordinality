//! Local-only HEAD state stored in `.ord/head`.
//!
//! Tracks whether the local working copy is attached to a named branch in
//! `View.branches` or explicitly detached. Writes are atomic (temp file,
//! `sync_all`, rename with retry, and parent directory flush) and never alter
//! frozen M8 wire formats or operation records.
//!
//! A bounded local-only transition log (`history` lines) is kept inside
//! `.ord/head` so `ord undo` and `ord redo` can accurately restore prior HEAD
//! state across branch switches and forced active-branch deletions while
//! reconciling against the restored `View`.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::temp_name;

/// File name of the local-only HEAD state file inside `.ord/`.
const HEAD_FILE: &str = "head";

/// Maximum accepted size of `.ord/head` in bytes.
const MAX_HEAD_BYTES: u64 = 32 * 1024;

/// Maximum number of local HEAD transition history entries retained in `.ord/head`.
const MAX_HISTORY_ENTRIES: usize = 64;

/// Local-only active HEAD state for a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalHead {
    /// Attached to a local branch name (without the `refs/heads/` prefix).
    Attached(Vec<u8>),
    /// Explicitly detached from any local branch.
    Detached,
}

/// Planned `.ord/head` transition to commit as part of a coalesced checkout
/// transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadTransition {
    /// Previous `.ord/head` value before the operation (`None` if absent).
    pub before: Option<LocalHead>,
    /// Desired `.ord/head` value after the operation.
    pub next: LocalHead,
}

/// A staged temporary `.ord/head` file ready to be synced (or covered by a
/// coalesced `syncfs(2)` barrier) and atomically renamed into `.ord/head`.
///
/// Dropping a [`StagedHead`] without calling [`commit_nosync`](Self::commit_nosync)
/// removes the temporary file.
#[derive(Debug)]
pub struct StagedHead {
    temp: PathBuf,
    target: PathBuf,
    committed: bool,
}

impl StagedHead {
    /// Flushes the staged temporary file's contents via `sync_all()` on
    /// non-Linux platforms or the Linux `syncfs` fallback path.
    pub fn sync_file(&self) -> Result<(), CliError> {
        if pqvcs_kernel::sync_policy::skip_os_fsync() {
            return Ok(());
        }
        // Windows' `FlushFileBuffers` requires write access (`GENERIC_WRITE`),
        // whereas `File::open` opens read-only and fails with `ERROR_ACCESS_DENIED`.
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.temp)
            .map_err(|source| io_err(&self.temp, source))?;
        file.sync_all().map_err(|source| io_err(&self.temp, source))
    }

    /// Atomically renames the staged temporary file to `.ord/head` without
    /// flushing the parent directory (caller handles directory durability via
    /// coalesced `syncfs(2)` or a deduplicated `flush_dir`).
    pub fn commit_nosync(mut self) -> Result<(), CliError> {
        if let Err(source) =
            pqvcs_kernel::atomic_rename::rename_with_retry(&self.temp, &self.target)
        {
            let _ = fs::remove_file(&self.temp);
            self.committed = true;
            return Err(io_err(&self.target, source));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedHead {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// One recorded local HEAD transition keyed by the operation ID that caused it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadHistoryEntry {
    /// Rendered `ObjectId` of the operation that changed `.ord/head`.
    op_id: String,
    /// The `.ord/head` state immediately before that operation (`None` if `.ord/head` was absent).
    before: Option<LocalHead>,
}

/// Full parsed contents of `.ord/head`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadFile {
    current: LocalHead,
    history: Vec<HeadHistoryEntry>,
}

/// Path to `<workspace>/.ord/head` for `repo`.
fn head_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(HEAD_FILE)
}

/// Reads the current [`LocalHead`] from `<workspace>/.ord/head`.
///
/// Returns `Ok(None)` when `.ord/head` does not exist yet.
pub fn read(repo: &Repo) -> Result<Option<LocalHead>, CliError> {
    Ok(read_file(repo)?.map(|file| file.current))
}

/// Reads the current [`LocalHead`] directly from a workspace's `.ord` directory.
///
/// Returns `Ok(None)` when `<workspace_dir>/head` does not exist yet.
pub fn read_at_workspace_dir(workspace_dir: &Path) -> Result<Option<LocalHead>, CliError> {
    Ok(read_file_at(&workspace_dir.join(HEAD_FILE))?.map(|file| file.current))
}

/// Looks up the recorded `.ord/head` state immediately prior to `op_id`.
///
/// Returns `Ok(Some(before))` when `op_id` was recorded in `.ord/head`'s local
/// transition history (where `before` is `None` if `.ord/head` did not exist
/// before that operation), or `Ok(None)` when `op_id` is not in the history.
pub fn lookup_before(repo: &Repo, op_id: &ObjectId) -> Result<Option<Option<LocalHead>>, CliError> {
    let Some(file) = read_file(repo)? else {
        return Ok(None);
    };
    let needle = op_id.render();
    Ok(file
        .history
        .iter()
        .rev()
        .find(|entry| entry.op_id == needle)
        .map(|entry| entry.before.clone()))
}

/// Scans `.ord/head`'s local transition history in reverse to find the most
/// recent prior attached branch that differs from the current HEAD and still
/// exists in `view.branches()`.
///
/// A recorded `None` entry (when `.ord/head` did not exist yet in the primary
/// workspace) is treated as the implicit `main` branch if `main` exists in
/// `view` and differs from the current HEAD.
pub fn previous_attached_branch(repo: &Repo, view: &View) -> Result<Option<Vec<u8>>, CliError> {
    let Some(file) = read_file(repo)? else {
        return Ok(None);
    };
    let is_primary = repo.workspace_name() == Repo::DEFAULT_WORKSPACE_NAME;
    for entry in file.history.iter().rev() {
        let candidate: &[u8] = match &entry.before {
            Some(LocalHead::Attached(name)) => name.as_slice(),
            None if is_primary => b"main",
            Some(LocalHead::Detached) | None => continue,
        };
        if matches!(&file.current, LocalHead::Attached(cur) if cur.as_slice() == candidate) {
            continue;
        }
        if view.branch(candidate).is_some() {
            return Ok(Some(candidate.to_vec()));
        }
    }
    Ok(None)
}

/// Atomically writes `head` to `.ord/head` with an empty local transition
/// history, replacing any corrupt or non-regular entry at `.ord/head`.
///
/// Used by `ord verify --repair` after backing up `.ord/`.
pub fn replace(repo: &Repo, head: &LocalHead) -> Result<(), CliError> {
    require_write_lock(repo)?;
    let target = head_path(repo);
    match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_dir() => {
            remove_dir_tree_no_follow(&target)?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_err(&target, source)),
    }
    write_file(
        repo,
        &HeadFile {
            current: head.clone(),
            history: Vec::new(),
        },
    )
}

/// Atomically writes `head` to `.ord/head`, preserving any existing transition
/// history.
#[cfg(test)]
fn write(repo: &Repo, head: &LocalHead) -> Result<(), CliError> {
    require_write_lock(repo)?;
    let history = read_file(repo)?.map_or_else(Vec::new, |file| file.history);
    write_file(
        repo,
        &HeadFile {
            current: head.clone(),
            history,
        },
    )
}

/// Atomically writes `next` to `.ord/head` and records `(op_id, before)` in the
/// local transition history so `ord undo` / `ord redo` can restore `before`.
pub fn write_transition(
    repo: &Repo,
    op_id: &ObjectId,
    before: Option<LocalHead>,
    next: &LocalHead,
) -> Result<(), CliError> {
    let staged = stage_transition(repo, op_id, before, next)?;
    staged.sync_file()?;
    staged.commit_nosync()?;
    flush_dir(repo.workspace_dir())
}

/// Stages a temporary `.ord/head` transition file without syncing or renaming
/// it yet, so a caller can coalesce its file sync and directory flush with a
/// surrounding checkout durability barrier.
pub fn stage_transition(
    repo: &Repo,
    op_id: &ObjectId,
    before: Option<LocalHead>,
    next: &LocalHead,
) -> Result<StagedHead, CliError> {
    require_write_lock(repo)?;
    let mut history = read_file(repo)?.map_or_else(Vec::new, |file| file.history);
    let rendered = op_id.render();
    history.retain(|entry| entry.op_id != rendered);
    history.push(HeadHistoryEntry {
        op_id: rendered,
        before,
    });
    if history.len() > MAX_HISTORY_ENTRIES {
        let excess = history.len().saturating_sub(MAX_HISTORY_ENTRIES);
        history.drain(..excess);
    }
    stage_file(
        repo,
        &HeadFile {
            current: next.clone(),
            history,
        },
    )
}

/// Reconciles a candidate [`LocalHead`] against a target [`View`] and its
/// working-copy parent revision so local HEAD never points to a deleted branch.
///
/// When `from_history` is `false` (i.e. `candidate` was not explicitly restored
/// from a recorded transition for the undone operation), an attached branch
/// that still exists in `view` but no longer matches `wc_parent` is also
/// reconciled toward a branch matching `wc_parent` (or [`LocalHead::Detached`]).
pub fn reconcile_for_view(
    view: &View,
    wc_parent: Option<&ObjectId>,
    candidate: Option<&LocalHead>,
    from_history: bool,
) -> Option<LocalHead> {
    match candidate {
        Some(LocalHead::Attached(branch)) => {
            if let Some(tip) = view.branch(branch)
                && (from_history || wc_parent.is_none_or(|parent| parent == tip))
            {
                return Some(LocalHead::Attached(branch.clone()));
            }
            Some(fallback_head_for_view(view, wc_parent))
        }
        Some(LocalHead::Detached) => Some(LocalHead::Detached),
        None => Some(fallback_head_for_view(view, wc_parent)),
    }
}

/// Chooses a valid [`LocalHead`] for `view` based on `wc_parent`:
/// - `Attached(main)` if `main` exists and matches `wc_parent`,
/// - `Attached(branch)` if a unique branch in `view` matches `wc_parent`,
/// - `Detached` otherwise.
fn fallback_head_for_view(view: &View, wc_parent: Option<&ObjectId>) -> LocalHead {
    let Some(parent) = wc_parent else {
        return LocalHead::Detached;
    };
    if view.branch(b"main") == Some(parent) {
        return LocalHead::Attached(b"main".to_vec());
    }
    let mut matching = view
        .branches()
        .iter()
        .filter(|(_, tip)| tip == parent)
        .map(|(name, _)| name);
    match (matching.next(), matching.next()) {
        (Some(only), None) => LocalHead::Attached(only.clone()),
        _ => LocalHead::Detached,
    }
}

fn require_write_lock(repo: &Repo) -> Result<(), CliError> {
    if repo.lock_mode() != LockMode::Write {
        return Err(
            KernelError::InvalidParams("writing .ord/head requires LockMode::Write").into(),
        );
    }
    Ok(())
}

fn read_file(repo: &Repo) -> Result<Option<HeadFile>, CliError> {
    read_file_at(&head_path(repo))
}

fn read_file_at(path: &Path) -> Result<Option<HeadFile>, CliError> {
    let bytes = match read_bounded(path, MAX_HEAD_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::corrupt_local_metadata(
                path,
                ".ord/head must be a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::corrupt_local_metadata(
                path,
                ".ord/head exceeds maximum allowed size",
            ));
        }
        Err(source) => return Err(io_err(path, source)),
    };
    parse_head_file(path, &bytes).map(Some)
}

fn stage_file(repo: &Repo, file: &HeadFile) -> Result<StagedHead, CliError> {
    let bytes = render_head_file(file);
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_HEAD_BYTES) {
        return Err(CliError::Branch(
            ".ord/head exceeds maximum allowed size".to_owned(),
        ));
    }
    let workspace_dir = repo.workspace_dir();
    let (temp, mut handle) =
        temp_name::create_temp_file(workspace_dir, |suffix| format!("{HEAD_FILE}.tmp-{suffix}"))
            .map_err(|(path, source)| io_err(&path, source))?;

    if let Err(source) = handle.write_all(&bytes) {
        drop(handle);
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    drop(handle);

    Ok(StagedHead {
        temp,
        target: head_path(repo),
        committed: false,
    })
}

fn write_file(repo: &Repo, file: &HeadFile) -> Result<(), CliError> {
    let staged = stage_file(repo, file)?;
    staged.sync_file()?;
    staged.commit_nosync()?;
    flush_dir(repo.workspace_dir())
}

fn render_head_value(head: &LocalHead) -> Vec<u8> {
    match head {
        LocalHead::Attached(name) => {
            let mut out = Vec::with_capacity(b"attached ".len().saturating_add(name.len()));
            out.extend_from_slice(b"attached ");
            out.extend_from_slice(name);
            out
        }
        LocalHead::Detached => b"detached".to_vec(),
    }
}

fn render_head_file(file: &HeadFile) -> Vec<u8> {
    let mut out = render_head_value(&file.current);
    out.push(b'\n');
    for entry in &file.history {
        out.extend_from_slice(b"history ");
        out.extend_from_slice(entry.op_id.as_bytes());
        out.push(b' ');
        match &entry.before {
            Some(LocalHead::Attached(name)) => {
                out.extend_from_slice(b"attached ");
                out.extend_from_slice(hex::encode(name).as_bytes());
            }
            Some(LocalHead::Detached) => out.extend_from_slice(b"detached"),
            None => out.extend_from_slice(b"none"),
        }
        out.push(b'\n');
    }
    out
}

fn parse_head_file(path: &Path, bytes: &[u8]) -> Result<HeadFile, CliError> {
    if bytes.is_empty() {
        return Err(CliError::corrupt_local_metadata(
            path,
            "malformed .ord/head: file is empty",
        ));
    }
    let mut lines = bytes.split(|&b| b == b'\n');
    let first_raw = lines.next().ok_or_else(|| {
        CliError::corrupt_local_metadata(path, "malformed .ord/head: file is empty")
    })?;
    let first = strip_cr(first_raw);
    let current = parse_current_line(path, first)?;

    let mut history = Vec::new();
    for raw in lines {
        let line = strip_cr(raw);
        if line.is_empty() {
            continue;
        }
        if let Some(entry) = parse_history_line(line) {
            history.push(entry);
        } else {
            return Err(CliError::corrupt_local_metadata(
                path,
                "malformed .ord/head: unrecognized line",
            ));
        }
    }
    Ok(HeadFile { current, history })
}

fn strip_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_current_line(path: &Path, line: &[u8]) -> Result<LocalHead, CliError> {
    if line == b"detached" {
        return Ok(LocalHead::Detached);
    }
    if let Some(name) = line.strip_prefix(b"attached ")
        && !name.is_empty()
    {
        return Ok(LocalHead::Attached(name.to_vec()));
    }
    Err(CliError::corrupt_local_metadata(
        path,
        "malformed .ord/head: expected 'attached <branch>' or 'detached'",
    ))
}

fn parse_history_line(line: &[u8]) -> Option<HeadHistoryEntry> {
    let rest = line.strip_prefix(b"history ")?;
    let space = rest.iter().position(|&b| b == b' ')?;
    let op_id_bytes = rest.get(..space)?;
    let op_id = std::str::from_utf8(op_id_bytes).ok()?.to_owned();
    if op_id.is_empty() {
        return None;
    }
    let state_bytes = rest.get(space.saturating_add(1)..)?;
    let before = if state_bytes == b"none" {
        None
    } else if state_bytes == b"detached" {
        Some(LocalHead::Detached)
    } else {
        let hex_name = state_bytes.strip_prefix(b"attached ")?;
        let decoded = hex::decode(hex_name).ok()?;
        if decoded.is_empty() {
            return None;
        }
        Some(LocalHead::Attached(decoded))
    };
    Some(HeadHistoryEntry { op_id, before })
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::{fs, lookup_before, read, replace, write, CliError, LocalHead, Repo};
    use crate::ops::test_support::TestDir;

    fn test_id(byte: u8) -> super::ObjectId {
        super::ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
    }

    #[test]
    fn round_trip_attached_and_detached_with_history() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

        assert_eq!(read(&repo).unwrap(), None);

        let op1 = test_id(1);
        super::write_transition(
            &repo,
            &op1,
            None,
            &LocalHead::Attached(b"feat/auth".to_vec()),
        )
        .unwrap();
        assert_eq!(
            read(&repo).unwrap(),
            Some(LocalHead::Attached(b"feat/auth".to_vec()))
        );
        assert_eq!(lookup_before(&repo, &op1).unwrap(), Some(None));

        let op2 = test_id(2);
        super::write_transition(
            &repo,
            &op2,
            Some(LocalHead::Attached(b"feat/auth".to_vec())),
            &LocalHead::Detached,
        )
        .unwrap();
        assert_eq!(read(&repo).unwrap(), Some(LocalHead::Detached));
        assert_eq!(
            lookup_before(&repo, &op2).unwrap(),
            Some(Some(LocalHead::Attached(b"feat/auth".to_vec())))
        );
        assert_eq!(lookup_before(&repo, &op1).unwrap(), Some(None));
    }

    #[test]
    fn history_is_bounded_to_max_entries() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

        for i in 0..(super::MAX_HISTORY_ENTRIES + 10) {
            let op = test_id((i % 250) as u8);
            super::write_transition(
                &repo,
                &op,
                Some(LocalHead::Detached),
                &LocalHead::Attached(format!("b/{i}").into_bytes()),
            )
            .unwrap();
        }
        let parsed = super::read_file(&repo).unwrap().unwrap();
        assert_eq!(parsed.history.len(), super::MAX_HISTORY_ENTRIES);
    }

    #[test]
    fn reconcile_never_points_to_deleted_branch() {
        let wc = test_id(10);
        let r1 = test_id(1);
        let r2 = test_id(2);
        let view = super::View::new(wc, vec![(b"main".to_vec(), r1.clone())]).unwrap();

        // Deleted branch reconciles to main when wc_parent == main.
        assert_eq!(
            super::reconcile_for_view(
                &view,
                Some(&r1),
                Some(&LocalHead::Attached(b"feat/gone".to_vec())),
                true,
            ),
            Some(LocalHead::Attached(b"main".to_vec()))
        );

        // Deleted branch reconciles to Detached when wc_parent matches no branch.
        assert_eq!(
            super::reconcile_for_view(
                &view,
                Some(&r2),
                Some(&LocalHead::Attached(b"feat/gone".to_vec())),
                true,
            ),
            Some(LocalHead::Detached)
        );

        // Non-history candidate that no longer matches wc_parent reconciles away.
        assert_eq!(
            super::reconcile_for_view(
                &view,
                Some(&r2),
                Some(&LocalHead::Attached(b"main".to_vec())),
                false,
            ),
            Some(LocalHead::Detached)
        );
    }

    #[test]
    fn write_requires_write_lock() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        drop(repo);
        let ro = Repo::open(&dir.0, super::LockMode::Read).unwrap();
        let err = write(&ro, &LocalHead::Detached).unwrap_err();
        assert!(matches!(
            err,
            CliError::Kernel(super::KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn corrupt_head_variants_return_corrupt_local_metadata_and_replace_recovers() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let path = super::head_path(&repo);

        // Empty file.
        fs::write(&path, b"").unwrap();
        assert!(matches!(
            read(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // Invalid first line.
        fs::write(&path, b"not-a-head\n").unwrap();
        assert!(matches!(
            read(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // Unrecognized history line.
        fs::write(&path, b"detached\ngarbage-line\n").unwrap();
        assert!(matches!(
            read(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // Oversized (>32 KiB).
        fs::write(&path, vec![b'a'; (super::MAX_HEAD_BYTES as usize) + 1]).unwrap();
        assert!(matches!(
            read(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // Directory instead of regular file.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            read(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));

        // `replace` recovers even when `.ord/head` is a directory.
        replace(&repo, &LocalHead::Attached(b"main".to_vec())).unwrap();
        assert_eq!(
            read(&repo).unwrap(),
            Some(LocalHead::Attached(b"main".to_vec()))
        );
    }
}

#[cfg(test)]
mod prev_branch_tests;
#[cfg(test)]
mod staged_tests;
