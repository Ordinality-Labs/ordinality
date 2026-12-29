//! In-process compare-and-swap ref and `HEAD` updater for `RefStorage::Files`.
//!
//! Uses standard Git `.lock` files (`O_CREAT | O_EXCL`), verifies expected old
//! values under the locks, atomically renames updated refs into place, and
//! appends byte-compatible reflog entries. Shared refs, `packed-refs`, and
//! per-ref logs are routed through `common_dir`, while `HEAD` and `logs/HEAD`
//! use `git_dir` so linked worktrees are handled in process. Any unsupported
//! scenario (reftable, case-folded collisions or mixed-case `HEAD` on
//! `core.ignorecase=true` repos, deletions of refs present in `packed-refs`,
//! lock contention, or malformed ref files) falls back to the existing
//! `git update-ref --stdin -z` subprocess path.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::binary::Git;
use super::super::config::{GitConfig, RefStorage};
use super::txn::head_link_matches;
use super::{
    byte_lines, files_name_folding, fold_ref_key, loose_ref_path, parse_git_id,
    valid_head_ref_name, HeadLink, HeadUpdate, RefError, RefUpdate, MAX_REF_FILE_BYTES,
};
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;

mod packed;
#[cfg(test)]
use packed::has_folded_packed_df_conflict;
use packed::{has_packed_df_conflict, PackedRefsLoader};

/// Outcome of attempting an in-process `RefStorage::Files` ref transaction.
pub(super) enum FilesTxnOutcome {
    /// All ref and `HEAD` updates were applied atomically in process.
    Applied,
    /// The transaction could not be handled in process (e.g. `packed-refs`
    /// deletion, case-folded collision, lock contention, or unsupported config)
    /// and must fall back to the `git` subprocess path.
    FallbackToGit,
}

/// Same as [`super::transaction`], returning `true` when all requested updates
/// ran in a single atomic transaction (or no updates were needed) and `false`
/// when ref updates and `HEAD` were applied in separate steps.
pub(crate) fn transaction_reporting_atomic(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<bool, RefError> {
    super::transaction_reporting_atomic_with_barrier(cfg, git, updates, head, message, false)
}

pub(super) fn finish_txn_barriers(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    snapshot: Option<&super::barriers::BarrierSnapshot>,
    defer_barrier: bool,
) -> Result<(), RefError> {
    if !updates.is_empty() {
        super::super::sync::fault::hit(super::super::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if head.is_some() {
        super::super::sync::fault::hit(super::super::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    if !defer_barrier {
        super::barriers::flush_transaction_dirs_scoped(cfg, git, updates, head, snapshot)
            .map_err(RefError::Cli)?;
    }
    Ok(())
}

struct LockFile {
    lock_path: PathBuf,
    target_path: PathBuf,
    file: Option<File>,
    armed: bool,
}

impl LockFile {
    fn acquire(target_path: PathBuf) -> Result<Result<Self, io::ErrorKind>, CliError> {
        let mut lock_os = target_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(file) => Ok(Ok(Self {
                lock_path,
                target_path,
                file: Some(file),
                armed: true,
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::AlreadyExists
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::IsADirectory
                ) =>
            {
                Ok(Err(e.kind()))
            }
            Err(e) => Err(CliError::io(&lock_path, e)),
        }
    }

    fn write_and_close(&mut self, bytes: &[u8]) -> Result<(), CliError> {
        let Some(mut file) = self.file.take() else {
            return Err(CliError::GitData("ref lock file already closed"));
        };
        file.write_all(bytes)
            .map_err(|e| CliError::io(&self.lock_path, e))?;
        drop(file);
        Ok(())
    }

    fn commit(mut self) -> Result<(), CliError> {
        drop(self.file.take());
        rename_with_retry(&self.lock_path, &self.target_path)
            .map_err(|e| CliError::io(&self.target_path, e))?;
        self.armed = false;
        Ok(())
    }

    fn release(mut self) {
        drop(self.file.take());
        if self.armed {
            let _ = fs::remove_file(&self.lock_path);
            self.armed = false;
        }
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        drop(self.file.take());
        if self.armed {
            let _ = fs::remove_file(&self.lock_path);
            self.armed = false;
        }
    }
}

enum LooseRefRead {
    Missing,
    Direct(GitId),
    Symbolic,
    Malformed,
}

fn read_loose_ref(path: &Path, format: ObjectFormat) -> Result<LooseRefRead, CliError> {
    match read_bounded(path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            if data.starts_with(b"ref:") {
                return Ok(LooseRefRead::Symbolic);
            }
            let lines = byte_lines(&data);
            let [line] = lines.as_slice() else {
                return Ok(LooseRefRead::Malformed);
            };
            match parse_git_id(format, line) {
                Some(id) => Ok(LooseRefRead::Direct(id)),
                None => Ok(LooseRefRead::Malformed),
            }
        }
        Ok(BoundedFile::NotFound) => Ok(LooseRefRead::Missing),
        Ok(BoundedFile::NotRegular) | Ok(BoundedFile::TooLarge) => Ok(LooseRefRead::Malformed),
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => Ok(LooseRefRead::Missing),
        Err(e) => Err(CliError::io(path, e)),
    }
}

fn read_head_link_raw(git_dir: &Path, format: ObjectFormat) -> Result<Option<HeadLink>, CliError> {
    let head_path = git_dir.join("HEAD");
    let data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) => {
            return Ok(None);
        }
        Err(e) => return Err(CliError::io(&head_path, e)),
    };
    let lines = byte_lines(&data);
    let [line] = lines.as_slice() else {
        return Ok(None);
    };
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !valid_head_ref_name(target) {
            return Ok(None);
        }
        Ok(Some(HeadLink::Symbolic(target.to_vec())))
    } else {
        Ok(parse_git_id(format, line).map(HeadLink::Detached))
    }
}

/// Removes empty ancestor directories of `leaf_path` under `base_dir` using
/// non-recursive `fs::remove_dir`, stopping strictly before the top-level
/// namespace roots (`base_dir`, `refs`, `refs/heads`, `refs/tags`,
/// `refs/remotes`).
fn prune_empty_ref_dirs(base_dir: &Path, leaf_path: &Path) {
    let refs_dir = base_dir.join("refs");
    let heads_dir = refs_dir.join("heads");
    let tags_dir = refs_dir.join("tags");
    let remotes_dir = refs_dir.join("remotes");

    let mut current = leaf_path.parent();
    while let Some(dir) = current {
        if !dir.starts_with(base_dir)
            || dir == base_dir
            || dir == refs_dir
            || dir == heads_dir
            || dir == tags_dir
            || dir == remotes_dir
        {
            break;
        }
        match fs::remove_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => break,
        }
        current = dir.parent();
    }
}

/// Checks whether creating `name` would collide with an existing directory
/// entry or ancestor regular file under `common_dir` (Git D/F conflict).
fn has_loose_df_conflict(common_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let mut cur = common_dir.to_path_buf();
    let components: Vec<&[u8]> = name.split(|&b| b == b'/').collect();
    for (i, comp) in components.iter().enumerate() {
        let Some(os) = super::os_name(comp) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        cur.push(os);
        let is_last = i.saturating_add(1) == components.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !is_last && !meta.is_dir() {
                    return Ok(true);
                }
                if is_last && meta.is_dir() {
                    return Ok(true);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                break;
            }
            Err(e) => return Err(CliError::io(&cur, e)),
        }
    }
    Ok(false)
}

type DirEntry = (Vec<u8>, Vec<u8>);

struct DirListingCache {
    folding: NameFolding,
    entries: HashMap<PathBuf, Vec<DirEntry>>,
    #[cfg(test)]
    read_dir_calls: usize,
}

impl DirListingCache {
    fn new(folding: NameFolding) -> Self {
        Self {
            folding,
            entries: HashMap::new(),
            #[cfg(test)]
            read_dir_calls: 0,
        }
    }

    fn entries_for(&mut self, dir: &Path) -> Result<&[DirEntry], CliError> {
        if !self.entries.contains_key(dir) {
            #[cfg(test)]
            {
                self.read_dir_calls = self.read_dir_calls.saturating_add(1);
            }
            let mut list = Vec::new();
            match fs::read_dir(dir) {
                Ok(read_dir) => {
                    for entry in read_dir {
                        let entry = entry.map_err(|e| CliError::io(dir, e))?;
                        let Some(entry_bytes) = super::os_bytes(&entry.file_name()) else {
                            continue;
                        };
                        let folded = fold_ref_key(self.folding, &entry_bytes);
                        list.push((entry_bytes, folded));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(e) => return Err(CliError::io(dir, e)),
            }
            self.entries.insert(dir.to_path_buf(), list);
        }
        Ok(self.entries.get(dir).map(Vec::as_slice).unwrap_or_default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LooseRefSpelling {
    /// Every component of `name` exists on disk with exact byte spelling and no
    /// case-colliding sibling exists along the path.
    ExactMatch,
    /// No case-colliding sibling exists along the path, and at least one
    /// component of `name` does not currently exist on disk.
    NoCollisionMissing,
    /// An existing loose ref or directory component collides case-insensitively
    /// with `name` using different on-disk spelling.
    CaseCollision,
}

/// Checks both case-colliding siblings and exact byte spelling along `name`
/// under `common_dir` in a single cached directory pass.
fn inspect_loose_ref_spelling(
    common_dir: &Path,
    name: &[u8],
    cache: &mut DirListingCache,
) -> Result<LooseRefSpelling, CliError> {
    let mut dir = common_dir.to_path_buf();
    let folding = cache.folding;
    for component in name.split(|&b| b == b'/') {
        let wanted_folded = fold_ref_key(folding, component);
        let mut exact_exists = false;
        for (entry_bytes, entry_folded) in cache.entries_for(&dir)? {
            if entry_bytes.as_slice() == component {
                exact_exists = true;
            } else if entry_folded.as_slice() == wanted_folded.as_slice() {
                return Ok(LooseRefSpelling::CaseCollision);
            }
        }
        if !exact_exists {
            return Ok(LooseRefSpelling::NoCollisionMissing);
        }
        let Some(os) = super::os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        dir.push(os);
    }
    Ok(LooseRefSpelling::ExactMatch)
}

/// Returns `true` when an existing loose ref or directory component under
/// `common_dir` collides case-insensitively with `name` using different
/// on-disk spelling.
fn has_case_colliding_loose_ref(
    common_dir: &Path,
    name: &[u8],
    cache: &mut DirListingCache,
) -> Result<bool, CliError> {
    Ok(inspect_loose_ref_spelling(common_dir, name, cache)? == LooseRefSpelling::CaseCollision)
}

/// Verifies that every `/`-separated component of `name` exists on disk under
/// `common_dir` with exact byte spelling, using a phase-scoped directory cache.
#[cfg(test)]
fn exact_loose_ref_spelling_cached(
    common_dir: &Path,
    name: &[u8],
    cache: &mut DirListingCache,
) -> Result<bool, CliError> {
    let mut dir = common_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let found = cache
            .entries_for(&dir)?
            .iter()
            .any(|(entry_bytes, _)| entry_bytes.as_slice() == component);
        if !found {
            return Ok(false);
        }
        let Some(os) = super::os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        dir.push(os);
    }
    Ok(true)
}

/// Attempts to apply `updates` and optional `head` atomically in process for
/// `RefStorage::Files`.
pub(super) fn try_apply_files_transaction(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    reason: &str,
) -> Result<FilesTxnOutcome, RefError> {
    if !matches!(cfg.ref_storage, RefStorage::Files)
        || crate::git::binary::has_executable_override()
    {
        return Ok(FilesTxnOutcome::FallbackToGit);
    }

    let git_dir = git.git_dir();
    let common_dir = git.common_dir();
    let folding = files_name_folding(cfg);

    // Validate HEAD target ref name before acquiring any locks.
    if let Some(h) = head
        && let HeadState::Attached(name) | HeadState::Unborn(name) = &h.new
        && !valid_head_ref_name(name)
    {
        return Err(RefError::Cli(CliError::GitData(
            "invalid Git HEAD ref name",
        )));
    }

    // Reject duplicate ref names (or folded duplicates on folding repos)
    // in a single transaction by falling back.
    let mut seen_names = HashSet::with_capacity(updates.len());
    let mut seen_folded = folding.any().then(|| HashSet::with_capacity(updates.len()));
    let mut has_deletions = false;
    for u in updates {
        if !seen_names.insert(u.name.as_slice()) {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        if let Some(folded) = seen_folded.as_mut()
            && !folded.insert(fold_ref_key(folding, &u.name))
        {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        if u.new.is_none() && u.old.is_some() {
            has_deletions = true;
        }
    }

    let mut packed_loader = PackedRefsLoader::new(common_dir, cfg.object_format, folding);

    // Sort update references by ref name for deterministic lock ordering.
    let mut sorted_updates: Vec<&RefUpdate> = updates.iter().collect();
    sorted_updates.sort_by(|a, b| a.name.cmp(&b.name));

    if folding.any() && !sorted_updates.is_empty() {
        if packed_loader
            .has_folding_packed_conflict(&sorted_updates)
            .map_err(RefError::Cli)?
        {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
    } else if has_deletions {
        let Some(packed) = packed_loader.packed().map_err(RefError::Cli)? else {
            return Ok(FilesTxnOutcome::FallbackToGit);
        };
        let deletes_packed = updates
            .iter()
            .any(|u| u.new.is_none() && u.old.is_some() && packed.contains_key(&u.name));
        if deletes_packed {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
    }

    // Step 1: Acquire HEAD.lock (if requested) and all ref .lock files.
    let mut head_lock = if head.is_some() {
        match LockFile::acquire(git_dir.join("HEAD")).map_err(RefError::Cli)? {
            Ok(lock) => Some(lock),
            Err(_) => return Ok(FilesTxnOutcome::FallbackToGit),
        }
    } else {
        None
    };

    let mut missing_parent_dir_cache: Option<DirListingCache> = None;
    let mut ref_locks: Vec<(&RefUpdate, LockFile)> = Vec::with_capacity(sorted_updates.len());
    for &update in &sorted_updates {
        if has_loose_df_conflict(common_dir, &update.name).map_err(RefError::Cli)? {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        if update.old.is_none() {
            let Some(packed) = packed_loader.packed().map_err(RefError::Cli)? else {
                return Ok(FilesTxnOutcome::FallbackToGit);
            };
            if has_packed_df_conflict(packed, &update.name) {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
        }
        let target_path = loose_ref_path(common_dir, &update.name).map_err(RefError::Cli)?;
        if let Some(parent) = target_path.parent() {
            let parent_exists = match fs::symlink_metadata(parent) {
                Ok(meta) if meta.is_dir() => true,
                Ok(_) => return Ok(FilesTxnOutcome::FallbackToGit),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    false
                }
                Err(e) => return Err(RefError::Cli(CliError::io(parent, e))),
            };
            if !parent_exists {
                if folding.any() {
                    let cache = missing_parent_dir_cache
                        .get_or_insert_with(|| DirListingCache::new(folding));
                    if has_case_colliding_loose_ref(common_dir, &update.name, cache)
                        .map_err(RefError::Cli)?
                    {
                        return Ok(FilesTxnOutcome::FallbackToGit);
                    }
                }
                if let Err(e) = fs::create_dir_all(parent) {
                    if matches!(
                        e.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::NotADirectory
                    ) {
                        return Ok(FilesTxnOutcome::FallbackToGit);
                    }
                    return Err(RefError::Cli(CliError::io(parent, e)));
                }
                missing_parent_dir_cache = None;
            }
        }
        match LockFile::acquire(target_path).map_err(RefError::Cli)? {
            Ok(lock) => ref_locks.push((update, lock)),
            Err(_) => return Ok(FilesTxnOutcome::FallbackToGit),
        }
    }

    // Step 2: Verify all expected old values under the acquired locks (CAS).
    let current_head_link = if head.is_some() {
        let Some(link) = read_head_link_raw(git_dir, cfg.object_format).map_err(RefError::Cli)?
        else {
            return Ok(FilesTxnOutcome::FallbackToGit);
        };
        if let Some(h) = head {
            if !head_link_matches(&link, &h.old, folding) {
                return Err(RefError::Moved);
            }
            if folding.any() && !head_link_matches(&link, &h.old, NameFolding::default()) {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
        }
        Some(link)
    } else {
        let link = read_head_link_raw(git_dir, cfg.object_format).map_err(RefError::Cli)?;
        if folding.any()
            && let Some(HeadLink::Symbolic(branch)) = link.as_ref()
            && updates.iter().any(|u| {
                u.name != *branch && fold_ref_key(folding, &u.name) == fold_ref_key(folding, branch)
            })
        {
            return Ok(FilesTxnOutcome::FallbackToGit);
        }
        link
    };

    let mut under_lock_dir_cache = folding.any().then(|| DirListingCache::new(folding));
    let mut ref_actual_old: Vec<Option<GitId>> = Vec::with_capacity(ref_locks.len());
    for &(update, ref lock) in &ref_locks {
        let spelling = if let Some(dir_cache) = under_lock_dir_cache.as_mut() {
            let s = inspect_loose_ref_spelling(common_dir, &update.name, dir_cache)
                .map_err(RefError::Cli)?;
            if s == LooseRefSpelling::CaseCollision {
                return Ok(FilesTxnOutcome::FallbackToGit);
            }
            Some(s)
        } else {
            None
        };
        let current =
            match read_loose_ref(&lock.target_path, cfg.object_format).map_err(RefError::Cli)? {
                LooseRefRead::Direct(id) => {
                    if spelling.is_some_and(|s| s != LooseRefSpelling::ExactMatch) {
                        return Ok(FilesTxnOutcome::FallbackToGit);
                    }
                    Some(id)
                }
                LooseRefRead::Missing => {
                    let Some(packed) = packed_loader.packed().map_err(RefError::Cli)? else {
                        return Ok(FilesTxnOutcome::FallbackToGit);
                    };
                    packed.get(&update.name).cloned()
                }
                LooseRefRead::Symbolic | LooseRefRead::Malformed => {
                    return Ok(FilesTxnOutcome::FallbackToGit);
                }
            };
        if current != update.old {
            return Err(RefError::Moved);
        }
        ref_actual_old.push(current);
    }

    let head_needs_write = if let (Some(h), Some(link)) = (head, current_head_link.as_ref()) {
        !head_link_matches(link, &h.new, NameFolding::default())
    } else {
        false
    };

    // Resolve old HEAD commit OID before modifying refs, for HEAD reflog.
    let old_head_oid = if head_needs_write {
        resolve_head_oid(
            current_head_link.as_ref(),
            common_dir,
            cfg.object_format,
            &mut packed_loader,
        )
    } else {
        None
    };

    // Step 3: Write new contents into each .lock file.
    for (update, lock) in &mut ref_locks {
        if let Some(new_id) = &update.new {
            let line = format!("{}\n", hex::encode(new_id.bytes()));
            lock.write_and_close(line.as_bytes())
                .map_err(RefError::Cli)?;
        }
    }

    if head_needs_write && let (Some(h), Some(lock)) = (head, head_lock.as_mut()) {
        let content = match &h.new {
            HeadState::Attached(name) | HeadState::Unborn(name) => {
                let mut buf = Vec::with_capacity(name.len().saturating_add(6));
                buf.extend_from_slice(b"ref: ");
                buf.extend_from_slice(name);
                buf.push(b'\n');
                buf
            }
            HeadState::Detached(id) => format!("{}\n", hex::encode(id.bytes())).into_bytes(),
        };
        lock.write_and_close(&content).map_err(RefError::Cli)?;
    }

    // Step 4: Commit all ref updates and HEAD.
    for (update, lock) in ref_locks {
        match (&update.new, &update.old) {
            (Some(_), _) => {
                lock.commit().map_err(RefError::Cli)?;
            }
            (None, Some(_)) => {
                let target = lock.target_path.clone();
                match fs::remove_file(&target) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(RefError::Cli(CliError::io(&target, e))),
                }
                lock.release();
                prune_empty_ref_dirs(common_dir, &target);
            }
            (None, None) => {
                lock.release();
            }
        }
    }

    if let Some(lock) = head_lock {
        if head_needs_write {
            lock.commit().map_err(RefError::Cli)?;
        } else {
            lock.release();
        }
    }

    // Step 5: Append reflogs (best-effort; recovery never depends on reflogs).
    let (committer_name, committer_email) = reflog_identity(cfg);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let sanitized_reason = sanitize_reflog_message(reason);

    for (pos, &update) in sorted_updates.iter().enumerate() {
        let old_id = ref_actual_old.get(pos).and_then(Option::as_ref);
        match &update.new {
            Some(new_id) => {
                if should_write_reflog(common_dir, &update.name) {
                    let _ = append_reflog_entry(
                        common_dir,
                        &update.name,
                        cfg.object_format,
                        old_id,
                        Some(new_id),
                        &committer_name,
                        &committer_email,
                        timestamp,
                        &sanitized_reason,
                    );
                }
            }
            None if update.old.is_some() => {
                let logs_dir = common_dir.join("logs");
                if let Ok(log_path) = loose_ref_path(&logs_dir, &update.name) {
                    let _ = fs::remove_file(&log_path);
                    prune_empty_ref_dirs(&logs_dir, &log_path);
                }
            }
            None => {}
        }
    }

    // Update .git/logs/HEAD when HEAD itself changed or its attached branch moved.
    if head_needs_write {
        if let Some(h) = head {
            let new_head_oid = match &h.new {
                HeadState::Detached(id) => Some(id.clone()),
                HeadState::Attached(name) | HeadState::Unborn(name) => updates
                    .iter()
                    .find(|u| u.name == *name)
                    .map(|u| u.new.clone())
                    .unwrap_or_else(|| {
                        resolve_ref_oid(name, common_dir, cfg.object_format, &mut packed_loader)
                    }),
            };
            let _ = append_reflog_entry(
                git_dir,
                b"HEAD",
                cfg.object_format,
                old_head_oid.as_ref(),
                new_head_oid.as_ref(),
                &committer_name,
                &committer_email,
                timestamp,
                &sanitized_reason,
            );
        }
    } else if let Some(HeadLink::Symbolic(branch)) = current_head_link.as_ref()
        && let Some(u) = updates
            .iter()
            .find(|u| u.name == *branch && u.new.is_some())
    {
        let _ = append_reflog_entry(
            git_dir,
            b"HEAD",
            cfg.object_format,
            u.old.as_ref(),
            u.new.as_ref(),
            &committer_name,
            &committer_email,
            timestamp,
            &sanitized_reason,
        );
    }

    Ok(FilesTxnOutcome::Applied)
}

fn resolve_ref_oid(
    name: &[u8],
    common_dir: &Path,
    format: ObjectFormat,
    packed_loader: &mut PackedRefsLoader<'_>,
) -> Option<GitId> {
    let path = loose_ref_path(common_dir, name).ok()?;
    match read_loose_ref(&path, format).ok()? {
        LooseRefRead::Direct(id) => Some(id),
        LooseRefRead::Missing => packed_loader
            .packed()
            .ok()
            .flatten()
            .and_then(|packed| packed.get(name).cloned()),
        LooseRefRead::Symbolic | LooseRefRead::Malformed => None,
    }
}

fn resolve_head_oid(
    link: Option<&HeadLink>,
    common_dir: &Path,
    format: ObjectFormat,
    packed_loader: &mut PackedRefsLoader<'_>,
) -> Option<GitId> {
    match link? {
        HeadLink::Detached(id) => Some(id.clone()),
        HeadLink::Symbolic(name) => resolve_ref_oid(name, common_dir, format, packed_loader),
    }
}

fn should_write_reflog(common_dir: &Path, name: &[u8]) -> bool {
    if name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/remotes/")
        || name.starts_with(b"refs/notes/")
    {
        return true;
    }
    loose_ref_path(&common_dir.join("logs"), name)
        .ok()
        .is_some_and(|p| p.is_file())
}

fn sanitize_ident_field(raw: &[u8], fallback: &str) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .filter(|&c| !matches!(c, '<' | '>' | '\n' | '\r'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn reflog_identity(cfg: &GitConfig) -> (String, String) {
    let name = cfg.name.as_deref().map_or_else(
        || "Ordinality".to_owned(),
        |n| sanitize_ident_field(n, "Ordinality"),
    );
    let email = cfg.email.as_deref().map_or_else(
        || "ordinality@localhost".to_owned(),
        |e| sanitize_ident_field(e, "ordinality@localhost"),
    );
    (name, email)
}

fn sanitize_reflog_message(reason: &str) -> String {
    reason
        .chars()
        .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn append_reflog_entry(
    git_dir: &Path,
    ref_name: &[u8],
    format: ObjectFormat,
    old_id: Option<&GitId>,
    new_id: Option<&GitId>,
    name: &str,
    email: &str,
    timestamp: u64,
    message: &str,
) -> io::Result<()> {
    let log_path = if ref_name == b"HEAD" {
        git_dir.join("logs").join("HEAD")
    } else {
        loose_ref_path(&git_dir.join("logs"), ref_name)
            .map_err(|_| io::Error::other("unrepresentable reflog path"))?
    };
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(&log_path).is_ok_and(|meta| meta.is_dir()) {
        fs::remove_dir(&log_path)?;
    }
    let zero_len = format.digest_len().saturating_mul(2);
    let old_hex = old_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let new_hex = new_id.map_or_else(|| "0".repeat(zero_len), |id| hex::encode(id.bytes()));
    let line = format!("{old_hex} {new_hex} {name} <{email}> {timestamp} +0000\t{message}\n");
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;
    file.write_all(line.as_bytes())
}

#[cfg(test)]
mod tests;
