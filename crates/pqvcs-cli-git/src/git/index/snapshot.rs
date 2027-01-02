//! `.git/index` snapshot capture and metadata-guarded lock verification.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
#[cfg(any(unix, windows, test))]
use std::time::UNIX_EPOCH;

use pqvcs_cli_core::repo::Repo;
#[cfg(any(windows, test))]
use pqvcs_cli_core::wc::state::FAST_PATH_MARGIN_NS;
#[cfg(windows)]
use pqvcs_cli_core::windows_file_info::{
    open_regular_file_read_nofollow, regular_file_info_for_path, WindowsFileInfo,
};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::dirc;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::git::git_unavailable_error;

/// Nanoseconds per second for detecting coarse whole-second timestamps.
#[cfg(any(windows, test))]
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Sub-second racy-timestamp margin on Windows NTFS (50 ms, well above the
/// ~15.6 ms system clock quantum used by `GetSystemTimeAsFileTime`).
#[cfg(any(windows, test))]
const WINDOWS_SUBSECOND_MARGIN_NS: u64 = 50_000_000;

/// Returns `true` when a Windows `mtime_ns` (nanoseconds since `UNIX_EPOCH`,
/// or `0` when unknown/pre-epoch) is strictly settled past the filesystem clock
/// quantum relative to `capture_time`.
#[cfg(any(windows, test))]
fn windows_mtime_is_settled(mtime_ns: u64, capture_time: SystemTime) -> bool {
    if mtime_ns == 0 {
        return false;
    }
    let Ok(capture_dur) = capture_time.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Ok(capture_ns) = u64::try_from(capture_dur.as_nanos()) else {
        return false;
    };
    if capture_ns == 0 {
        return false;
    }
    let margin = if !mtime_ns.is_multiple_of(NANOS_PER_SEC) {
        WINDOWS_SUBSECOND_MARGIN_NS
    } else {
        FAST_PATH_MARGIN_NS
    };
    mtime_ns
        .checked_add(margin)
        .is_some_and(|threshold| capture_ns >= threshold)
}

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
    #[cfg(not(windows))]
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
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index: u64,
    #[cfg(windows)]
    mtime_ns: u64,
    #[cfg(windows)]
    creation_time_ns: u64,
    #[cfg(windows)]
    file_attributes: u32,
}

impl IndexFileMetadata {
    #[cfg(not(windows))]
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

    #[cfg(windows)]
    const fn from_windows(info: WindowsFileInfo) -> Self {
        Self {
            len: info.size,
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            mtime_ns: info.mtime_ns,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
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

    #[cfg(windows)]
    fn is_strictly_older_than(&self, capture_time: SystemTime) -> bool {
        windows_mtime_is_settled(self.mtime_ns, capture_time)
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
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    // read only by the Unix/Windows short-circuit
    pub(super) metadata: Option<IndexFileMetadata>,
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    // read only by the Unix/Windows short-circuit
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

    #[cfg(windows)]
    {
        let (mut file, win_info) = match open_regular_file_read_nofollow(&path) {
            Ok(Some((file, info))) => (file, Some(info)),
            Ok(None) => match fs::File::open(&path) {
                Ok(file) => (file, None),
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
            },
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
        let mtime = file.metadata().and_then(|meta| meta.modified()).ok();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| CliError::io(path.as_path(), e))?;
        let metadata = win_info
            .filter(|info| info.size == bytes.len() as u64)
            .map(IndexFileMetadata::from_windows);
        Ok(IndexSnapshot {
            bytes: Some(bytes),
            mtime,
            metadata,
            capture_time,
            parsed: None,
        })
    }

    #[cfg(not(windows))]
    {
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
}

/// Checks whether `.git/index` still matches `expected` while holding
/// `.git/index.lock`.
///
/// On non-Windows platforms, compares `fs::metadata` first to short-circuit
/// existence or size mismatches without reading the file; on Unix, when
/// `(dev, ino, len, ctime, mtime)` match the snapshot and both `mtime` and
/// `ctime` are strictly older than `expected.capture_time` (whole-second
/// precision), skips the full disk read. On Windows, queries `.git/index` once
/// via [`regular_file_info_for_path`] to handle `NotFound` and size mismatches
/// without a separate `fs::metadata` open, and skips the full disk read when
/// regular-file identity (`volume_serial`, `file_index`, `len`, `mtime_ns`,
/// `creation_time_ns`, `file_attributes`) matches the snapshot and `mtime_ns`
/// is settled past the racy-timestamp margin relative to
/// `expected.capture_time`. On other platforms or whenever timestamps are racy,
/// `.git/index` is a reparse point, or metadata differs with the same size,
/// falls back to reading `.git/index` and comparing bytes.
pub(super) fn index_matches_under_lock(
    git_dir: &Path,
    expected: &IndexSnapshot,
) -> Result<bool, CliError> {
    let index_path = git_dir.join("index");
    #[cfg(not(windows))]
    {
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
    }
    #[cfg(windows)]
    {
        match regular_file_info_for_path(&index_path) {
            Ok(Some(info)) => {
                let Some(expected_bytes) = expected.bytes.as_deref() else {
                    return Ok(false);
                };
                if info.size != expected_bytes.len() as u64 {
                    return Ok(false);
                }
                if let Some(exp_meta) = expected.metadata {
                    let cur_meta = IndexFileMetadata::from_windows(info);
                    if cur_meta == exp_meta
                        && exp_meta.is_strictly_older_than(expected.capture_time)
                    {
                        return Ok(true);
                    }
                }
            }
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(expected.bytes.is_none());
            }
            Err(e) => return Err(CliError::io(index_path.as_path(), e)),
        }
    }
    #[cfg(debug_assertions)]
    record_lock_index_read();
    let current = snapshot_index(git_dir)?;
    Ok(current == *expected)
}

/// Reads all paths currently tracked in a colocated Git index without mutating
/// `.ord` or `.git` state.
///
/// Non-colocated repositories and colocated repositories without a `.git/index`
/// file return an empty list. When `.git/index` is present, this parses DIRC
/// v2/v3/v4 in process via [`snapshot_index`] and [`dirc::parse_dirc`] and
/// falls back to `git ls-files -z` for unsupported index formats (such as
/// split-index). Unreadable or corrupt Git indexes fail closed.
pub fn colocated_tracked_paths_read_only(repo: &Repo) -> Result<Vec<Vec<u8>>, CliError> {
    if !colocate::is_colocated(repo) {
        return Ok(Vec::new());
    }
    let git_dirs = colocate::resolve_git_dirs(repo.root())?;
    let object_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    let snapshot = snapshot_index(&git_dirs.git_dir)?;
    let Some(bytes) = snapshot.bytes.as_deref() else {
        return Ok(Vec::new());
    };
    let parsed = match object_format {
        Some(format) => dirc::parse_dirc(format, bytes),
        None => dirc::parse_dirc(ObjectFormat::Sha1, bytes)
            .or_else(|| dirc::parse_dirc(ObjectFormat::Sha256, bytes)),
    };
    if let Some(parsed) = parsed {
        let mut paths = BTreeSet::new();
        for entry in parsed.entries {
            if !entry.path.is_empty() {
                paths.insert(entry.path.to_vec());
            }
        }
        return Ok(paths.into_iter().collect());
    }

    let git = Git::find(repo.root()).map_err(|u| git_unavailable_error(u.0))?;
    let output = git.run(&[OsStr::new("ls-files"), OsStr::new("-z")], b"")?;
    let mut paths = BTreeSet::new();
    for path in output.split(|&b| b == 0) {
        if !path.is_empty() {
            paths.insert(path.to_vec());
        }
    }
    Ok(paths.into_iter().collect())
}

#[cfg(test)]
mod tests;
