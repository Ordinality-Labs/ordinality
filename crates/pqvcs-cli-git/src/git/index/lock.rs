//! Bridge-owned `.git/index.lock` management, temporary index paths, and
//! crash-recovery cleanup for interrupted index updates.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::TEMP_INDEX_COUNTER;
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::CliError;

/// A temporary index file inside `.git/`, removed on drop.
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct TempIndex {
    #[doc(hidden)]
    pub path: PathBuf,
}

impl TempIndex {
    #[doc(hidden)]
    pub fn new(git_dir: &Path) -> Self {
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
#[doc(hidden)]
pub const INDEX_LOCK_OWNER_MAGIC: &[u8] = b"ord-index-lock/v1\n";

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

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct OwnedIndexLock {
    path: Option<PathBuf>,
}

impl OwnedIndexLock {
    /// Acquires `.git/index.lock`; `None` when a lock already exists. The
    /// owner record is written and flushed in a unique temporary file and
    /// atomically hard-linked into place, so the lock never appears empty or
    /// partially identified on filesystems with hard links. Other filesystems
    /// fall back to `create_new` plus an immediate write.
    #[doc(hidden)]
    pub fn acquire(git_dir: &Path) -> Result<Option<Self>, CliError> {
        Self::acquire_with_sync(git_dir, true)
    }

    pub(super) fn acquire_with_sync(git_dir: &Path, sync: bool) -> Result<Option<Self>, CliError> {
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
                    file.write_all(text.as_bytes())?;
                    if sync {
                        file.sync_all()?;
                    }
                    Ok(())
                })
        };
        if let Err(error) = write_file(&temp) {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), error));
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
            Err(error) => Err(CliError::io(lock.as_path(), error)),
        }
    }

    /// Removes the lock. The caller flushes `.git` once after this removal
    /// and the index rename together.
    #[doc(hidden)]
    pub fn remove(mut self) -> Result<(), CliError> {
        if let Some(path) = self.path.take() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(CliError::io(path.as_path(), error)),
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
#[doc(hidden)]
pub fn is_owned_index_lock(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => return Ok(false),
        Err(error) => return Err(CliError::io(path, error)),
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => return Ok(false),
        Err(error) => return Err(CliError::io(path, error)),
    };
    let mut bytes = vec![0; INDEX_LOCK_OWNER_MAGIC.len()];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(bytes == INDEX_LOCK_OWNER_MAGIC),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => Ok(false),
        Err(error) => Err(CliError::io(path, error)),
    }
}

/// Whether a `.git` entry is a temporary file name this module creates (or a
/// leftover legacy `sor-index*` temporary file from an earlier preview binary):
/// exactly `ord-index.<pid>.<seq>.tmp` / `sor-index.<pid>.<seq>.tmp`, Git's
/// `<that>.lock` beside it, or `ord-index-lock.<pid>.<seq>.tmp` /
/// `sor-index-lock.<pid>.<seq>.tmp`, where `<pid>` and `<seq>` are decimal.
/// Anything else, such as a user's alternate `GIT_INDEX_FILE` that merely
/// shares the prefix and suffix, is not Bridge-owned and is left alone.
#[doc(hidden)]
pub fn is_index_temp_name(name: &str) -> bool {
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
pub(super) fn recover_interrupted_index_update(git_dir: &Path) -> Result<bool, CliError> {
    let mut recovered = false;
    let lock = lock_path(git_dir);
    if is_owned_index_lock(&lock)? {
        match fs::remove_file(&lock) {
            Ok(()) => recovered = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(CliError::io(lock.as_path(), error)),
        }
    }

    let entries = fs::read_dir(git_dir).map_err(|error| CliError::io(git_dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| CliError::io(git_dir, error))?;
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
            Err(error) => return Err(CliError::io(path.as_path(), error)),
        };
        if metadata.is_dir() {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => recovered = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(CliError::io(path.as_path(), error)),
        }
    }
    if recovered {
        flush_dir(git_dir)?;
    }
    Ok(recovered)
}

#[doc(hidden)]
pub fn is_lock_contention(git_dir: &Path, error: &CliError) -> bool {
    if lock_path(git_dir).try_exists().unwrap_or(false) {
        return true;
    }
    match error {
        CliError::Git { stderr, .. } => stderr.contains("index.lock"),
        _ => false,
    }
}

pub(super) fn lock_path(git_dir: &Path) -> PathBuf {
    git_dir.join("index.lock")
}

pub(super) fn nul_join<'a>(paths: impl IntoIterator<Item = &'a Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for path in paths {
        out.extend_from_slice(path);
        out.push(0);
    }
    out
}

pub(super) fn trim_newline(output: &[u8]) -> &[u8] {
    let end = output
        .iter()
        .position(|b| *b == b'\n' || *b == 0)
        .unwrap_or(output.len());
    output.get(..end).unwrap_or(output)
}

/// Runs `operation` until it succeeds or the retry schedule runs out on
/// `.git/index.lock` contention. `Ok(None)` is pending: the caller reports
/// it instead of failing. Contention is detected both ways: the lock file
/// exists before the attempt, or the command fails while the lock file
/// exists or with Git's lock message on its error output (the race where
/// the lock appears after the check).
pub(super) fn retry_loop<T>(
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
