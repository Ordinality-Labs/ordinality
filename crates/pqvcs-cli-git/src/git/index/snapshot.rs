//! `.git/index` snapshot capture and metadata-guarded lock verification.

use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
#[cfg(unix)]
use std::time::UNIX_EPOCH;

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::GitId;

use super::dirc;

#[cfg(debug_assertions)]
std::thread_local! {
    static LOCK_INDEX_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_lock_index_read() {
    LOCK_INDEX_READS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of full `.git/index` disk reads performed
/// under `.git/index.lock` for compare-and-swap verification on the current
/// thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_lock_index_read_count() -> usize {
    LOCK_INDEX_READS.with(|count| count.replace(0))
}

/// Filesystem metadata recorded when capturing `.git/index`, used to skip
/// redundant full-file reads under `.git/index.lock` when the file is
/// provably unchanged and not in a racy timestamp window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IndexFileMetadata {
    len: u64,
    mtime: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
}

impl IndexFileMetadata {
    fn from_fs(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                mtime: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                mtime: meta.modified().ok(),
            }
        }
    }

    #[cfg(unix)]
    fn is_strictly_older_than(&self, capture_time: SystemTime) -> bool {
        let Ok(capture_dur) = capture_time.duration_since(UNIX_EPOCH) else {
            return false;
        };
        let Ok(capture_sec) = i64::try_from(capture_dur.as_secs()) else {
            return false;
        };
        self.mtime_sec >= 0
            && self.ctime_sec >= 0
            && self.mtime_sec < capture_sec
            && self.ctime_sec < capture_sec
    }
}

/// Raw bytes and modification timestamp of `.git/index` at capture time, or
/// `None` when `.git/index` did not exist. Equality compares only the raw
/// index bytes so compare-and-swap validation under `.git/index.lock` remains
/// strictly content-based while preserving the prior mtime for racy-git
/// detection during `git read-tree --reset`.
#[derive(Debug, Clone)]
pub struct IndexSnapshot {
    pub(super) bytes: Option<Vec<u8>>,
    #[doc(hidden)]
    pub mtime: Option<SystemTime>,
    #[cfg_attr(not(unix), allow(dead_code))] // read only by the Unix short-circuit
    pub(super) metadata: Option<IndexFileMetadata>,
    #[cfg_attr(not(unix), allow(dead_code))] // read only by the Unix short-circuit
    pub(super) capture_time: SystemTime,
    pub(super) parsed: Option<Arc<dirc::ValidatedDirc>>,
}

impl PartialEq for IndexSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for IndexSnapshot {}

/// The staged tree and raw `.git/index` snapshot captured together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedIndex {
    /// The tree ID produced by `git write-tree` on `snapshot`.
    pub staged: GitId,
    /// The exact `.git/index` bytes that `staged` was computed from.
    pub snapshot: IndexSnapshot,
}

/// Reads an index file's bytes and modification timestamp from one open handle.
pub(super) fn read_index_file(path: &Path) -> Result<(Vec<u8>, Option<SystemTime>), CliError> {
    let mut file = fs::File::open(path).map_err(|e| CliError::io(path, e))?;
    let mtime = file.metadata().and_then(|meta| meta.modified()).ok();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path, e))?;
    Ok((bytes, mtime))
}

/// Reads the current `.git/index` bytes and metadata, or `None` if `.git/index` is absent.
#[doc(hidden)]
pub fn snapshot_index(git_dir: &Path) -> Result<IndexSnapshot, CliError> {
    let capture_time = SystemTime::now();
    let path = git_dir.join("index");
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(IndexSnapshot {
                bytes: None,
                mtime: None,
                metadata: None,
                capture_time,
                parsed: None,
            });
        }
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    let fs_meta = file.metadata().ok();
    let mtime = fs_meta.as_ref().and_then(|meta| meta.modified().ok());
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| CliError::io(path.as_path(), e))?;
    let metadata = fs_meta
        .as_ref()
        .filter(|meta| meta.len() == bytes.len() as u64)
        .map(IndexFileMetadata::from_fs);
    Ok(IndexSnapshot {
        bytes: Some(bytes),
        mtime,
        metadata,
        capture_time,
        parsed: None,
    })
}

/// Checks whether `.git/index` still matches `expected` while holding
/// `.git/index.lock`.
///
/// Compares `fs::metadata` first to short-circuit existence or size mismatches
/// without reading the file. On Unix, when `(dev, ino, len, ctime, mtime)`
/// match the snapshot and both `mtime` and `ctime` are strictly older than
/// `expected.capture_time` (whole-second precision), skips the full disk read.
/// On non-Unix platforms or whenever timestamps are racy or metadata differs
/// with the same size, falls back to reading `.git/index` and comparing bytes.
pub(super) fn index_matches_under_lock(
    git_dir: &Path,
    expected: &IndexSnapshot,
) -> Result<bool, CliError> {
    let index_path = git_dir.join("index");
    let meta = match fs::metadata(&index_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(expected.bytes.is_none());
        }
        Err(e) => return Err(CliError::io(index_path.as_path(), e)),
    };
    let Some(expected_bytes) = expected.bytes.as_deref() else {
        return Ok(false);
    };
    if meta.len() != expected_bytes.len() as u64 {
        return Ok(false);
    }
    #[cfg(unix)]
    if let Some(exp_meta) = expected.metadata {
        let cur_meta = IndexFileMetadata::from_fs(&meta);
        if cur_meta == exp_meta && exp_meta.is_strictly_older_than(expected.capture_time) {
            return Ok(true);
        }
    }
    #[cfg(debug_assertions)]
    record_lock_index_read();
    let current = snapshot_index(git_dir)?;
    Ok(current == *expected)
}
