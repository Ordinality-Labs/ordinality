//! Derived `.ord/git/ref-state-cache` for O(D) read-only colocated Git drift checks.
//!
//! Stores directory and key-file metadata (`size`, `mtime`, and platform file
//! identity) captured during write-side Git sync, import, and export completion.
//! Read-only commands validate the recorded entries in O(D) `stat` calls without
//! opening loose ref files and fall back to `fast_files_state_with_mapping` on
//! any miss, mismatch, racy timestamp, or corrupt cache.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::state::{unix_fingerprint_settled_threshold_ns, FAST_PATH_MARGIN_NS};
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::super::MAX_GIT_CONFIG_BYTES;

/// Magic header and internal draft format version for `.ord/git/ref-state-cache`.
/// This file is a purely derived cache with no format stability guarantee.
const CACHE_MAGIC: &[u8; 8] = b"ORDREF\x00\x01";

/// Maximum size in bytes of `.ord/git/ref-state-cache`.
const MAX_REF_STATE_CACHE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size of `.git/HEAD` read when capturing the active loose ref target.
const MAX_HEAD_FILE_BYTES: u64 = 4096;

/// Maximum number of ref directories recorded in `.ord/git/ref-state-cache`.
const MAX_CACHED_REF_DIRS: usize = 4096;

/// Maximum directory nesting depth under `refs/` when capturing the cache.
const MAX_REF_DIR_DEPTH: usize = 64;

/// Nanoseconds per second for detecting coarse whole-second timestamps.
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Sub-second racy-timestamp margin on Windows NTFS (50 ms, well above the
/// ~15.6 ms system clock quantum used by `GetSystemTimeAsFileTime`).
#[cfg(any(windows, test))]
const WINDOWS_SUBSECOND_MARGIN_NS: u64 = 50_000_000;

/// Managed loose-ref root directories relative to `common_dir`.
const MANAGED_REF_ROOTS: &[&[u8]] = &[
    b"refs/heads",
    b"refs/ord/parked",
    b"refs/remotes",
    b"refs/tags",
];

#[cfg(debug_assertions)]
std::thread_local! {
    static CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CACHE_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets thread-local `.ord/git/ref-state-cache` hit/miss counters for tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_ref_state_cache_counts() {
    CACHE_HITS.with(|c| c.set(0));
    CACHE_MISSES.with(|c| c.set(0));
}

/// Returns the number of `.ord/git/ref-state-cache` hits on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn ref_state_cache_hit_count() -> usize {
    CACHE_HITS.with(std::cell::Cell::get)
}

/// Returns the number of `.ord/git/ref-state-cache` misses on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn ref_state_cache_miss_count() -> usize {
    CACHE_MISSES.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
fn record_hit() {
    CACHE_HITS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
fn record_miss() {
    CACHE_MISSES.with(|c| c.set(c.get().saturating_add(1)));
}

/// Platform-specific file or directory identity metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlatformIdentity {
    Unix {
        dev: u64,
        ino: u64,
        ctime_ns: u64,
        mode: u32,
    },
    Windows {
        volume_serial: u32,
        file_index: u64,
        creation_time_ns: u64,
        file_attributes: u32,
    },
}

/// Metadata fingerprint for a single file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatFingerprint {
    size: u64,
    mtime_ns: u64,
    identity: PlatformIdentity,
}

impl StatFingerprint {
    /// Returns `true` when this entry's timestamp is strictly settled past the
    /// filesystem clock quantum relative to `written_ns`.
    fn is_settled(&self, written_ns: u64) -> bool {
        if self.mtime_ns == 0 || written_ns == 0 {
            return false;
        }
        let threshold = match self.identity {
            PlatformIdentity::Unix { ctime_ns, .. } => {
                unix_fingerprint_settled_threshold_ns(self.mtime_ns, ctime_ns)
            }
            PlatformIdentity::Windows { .. } => {
                #[cfg(any(windows, test))]
                let margin = if !self.mtime_ns.is_multiple_of(NANOS_PER_SEC) {
                    WINDOWS_SUBSECOND_MARGIN_NS
                } else {
                    FAST_PATH_MARGIN_NS
                };
                #[cfg(not(any(windows, test)))]
                let margin = FAST_PATH_MARGIN_NS;
                self.mtime_ns.checked_add(margin)
            }
        };
        threshold.is_some_and(|t| written_ns >= t)
    }
}

/// Decoded contents of `.ord/git/ref-state-cache`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RefStateCache {
    written_ns: u64,
    object_format: ObjectFormat,
    sync_id: ObjectId,
    git_dir: Vec<u8>,
    common_dir: Vec<u8>,
    config_stat: StatFingerprint,
    head_stat: StatFingerprint,
    active_loose_ref: Option<(Vec<u8>, Option<StatFingerprint>)>,
    packed_refs: Option<StatFingerprint>,
    dirs: Vec<(Vec<u8>, Option<StatFingerprint>)>,
}

impl RefStateCache {
    /// Returns `true` when every recorded present file and directory fingerprint
    /// is settled past the filesystem clock quantum relative to `written_ns`.
    fn all_entries_settled(&self) -> bool {
        if !self.config_stat.is_settled(self.written_ns)
            || !self.head_stat.is_settled(self.written_ns)
        {
            return false;
        }
        if let Some((_, Some(stat))) = &self.active_loose_ref
            && !stat.is_settled(self.written_ns)
        {
            return false;
        }
        if let Some(stat) = &self.packed_refs
            && !stat.is_settled(self.written_ns)
        {
            return false;
        }
        self.dirs
            .iter()
            .all(|(_, stat)| stat.as_ref().is_none_or(|s| s.is_settled(self.written_ns)))
    }
}

/// Path to the workspace-local `ref-state-cache` (`.ord/git/ref-state-cache` in the default workspace).
pub(crate) fn cache_path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join("git").join("ref-state-cache")
}

/// Current wall-clock time in nanoseconds since the Unix epoch, or `0` on error.
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Validates `.ord/git/ref-state-cache` in strictly read-only mode.
///
/// Returns `true` only when:
/// - the cache file exists, has valid magic/version/digest, and decodes cleanly;
/// - `sync_id`, `object_format`, `git_dir`, and `common_dir` all match;
/// - every recorded file and directory metadata entry matches the current disk
///   state (including absence markers); and
/// - every present entry passes the racy-timestamp guard against `written_ns`.
///
/// Never creates, modifies, or deletes any file under `.ord/` or `.git/`.
pub(crate) fn validate(
    repo: &Repo,
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
) -> bool {
    let hit = validate_inner(repo, latest_sync_id, object_format, git_dir, common_dir);
    #[cfg(debug_assertions)]
    if hit {
        record_hit();
    } else {
        record_miss();
    }
    hit
}

fn validate_inner(
    repo: &Repo,
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
) -> bool {
    let path = cache_path(repo);
    let Ok(BoundedFile::Bytes(bytes)) = read_bounded(&path, MAX_REF_STATE_CACHE_BYTES) else {
        return false;
    };
    let Some(cache) = decode_cache(repo, &bytes) else {
        return false;
    };
    if cache.object_format != object_format
        || cache.sync_id != *latest_sync_id
        || cache.git_dir != git_dir.as_os_str().as_encoded_bytes()
        || cache.common_dir != common_dir.as_os_str().as_encoded_bytes()
    {
        return false;
    }

    // 1. Validate `.git/config` (shared in `common_dir`).
    if !entry_matches_present(
        &common_dir.join("config"),
        false,
        &cache.config_stat,
        cache.written_ns,
    ) {
        return false;
    }

    // 2. Validate per-worktree `HEAD` (in `git_dir`).
    if !entry_matches_present(
        &git_dir.join("HEAD"),
        false,
        &cache.head_stat,
        cache.written_ns,
    ) {
        return false;
    }

    // 3. Validate the active loose ref targeted by `HEAD` when attached.
    if let Some((ref rel_path, expected)) = cache.active_loose_ref {
        let Some(ref_path) = join_safe_rel_path(common_dir, rel_path) else {
            return false;
        };
        if !entry_matches_optional(&ref_path, false, expected.as_ref(), cache.written_ns) {
            return false;
        }
    }

    // 4. Validate `packed-refs` or its absence.
    if !entry_matches_optional(
        &common_dir.join("packed-refs"),
        false,
        cache.packed_refs.as_ref(),
        cache.written_ns,
    ) {
        return false;
    }

    // 5. Validate every recorded directory under the 4 managed ref roots.
    for (rel_path, expected) in &cache.dirs {
        let Some(dir_path) = join_safe_rel_path(common_dir, rel_path) else {
            return false;
        };
        if !entry_matches_optional(&dir_path, true, expected.as_ref(), cache.written_ns) {
            return false;
        }
    }

    true
}

/// Captures and atomically writes `.ord/git/ref-state-cache` after a write-side
/// Git sync, import, or export completes.
///
/// No-op when `repo` does not hold [`LockMode::Write`] or when no `GitSyncRecord`
/// has been recorded yet. Removes any stale cache file if the repository uses
/// `reftable`, has an unreadable `.git/config`, or cannot be safely fingerprinted.
pub(crate) fn refresh_after_write(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
) {
    refresh_after_write_with_settled(repo, idx, git_dir, common_dir, object_format, true);
}

/// Captures and atomically writes `.ord/git/ref-state-cache` after a write-side
/// Git sync, import, or export completes.
///
/// When `settled` is `false` (for example, when post-export state was derived
/// from `observed + updates` without scanning unrelated loose refs on disk),
/// records `written_ns = 0` so the cache is updated for the new sync point but
/// fails the racy-timestamp guard until the next full ref scan confirms no
/// concurrent Git mutation occurred during export.
pub(crate) fn refresh_after_write_with_settled(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
    settled: bool,
) {
    if repo.lock_mode() != LockMode::Write {
        return;
    }
    let Some((_, latest_sync_id)) = idx.git_sync_entries().last() else {
        return;
    };
    let Some(cache) = capture_cache(latest_sync_id, object_format, git_dir, common_dir, settled)
    else {
        let _ = fs::remove_file(cache_path(repo));
        return;
    };
    let encoded = encode_cache(repo, &cache);
    if (encoded.len() as u64) > MAX_REF_STATE_CACHE_BYTES {
        let _ = fs::remove_file(cache_path(repo));
        return;
    }
    let _ = atomic_write_with_retry(&cache_path(repo), &encoded, WriteDurability::NONE);
}

/// Checks whether `.ord/git/ref-state-cache` already exists, decodes cleanly,
/// matches the current sync point and Git directories, and has settled
/// timestamps — without re-statting `.git` ref paths on disk.
///
/// Used by write-side `import` immediately after a full Git ref scan already
/// confirmed `same_state == true`.
fn is_header_current_and_settled(
    repo: &Repo,
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
) -> bool {
    let path = cache_path(repo);
    let Ok(BoundedFile::Bytes(bytes)) = read_bounded(&path, MAX_REF_STATE_CACHE_BYTES) else {
        return false;
    };
    let Some(cache) = decode_cache(repo, &bytes) else {
        return false;
    };
    cache.object_format == object_format
        && cache.sync_id == *latest_sync_id
        && cache.git_dir == git_dir.as_os_str().as_encoded_bytes()
        && cache.common_dir == common_dir.as_os_str().as_encoded_bytes()
        && cache.all_entries_settled()
}

/// Refreshes `.ord/git/ref-state-cache` on a write-side no-op sync only if the
/// existing cache is missing, corrupt, mismatched, or racy.
///
/// Assumes the caller has just scanned Git refs and confirmed `same_state` is
/// true, so it skips the on-disk `.git` `stat` validation performed by
/// [`validate`].
pub(crate) fn refresh_if_needed(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: &Path,
    common_dir: &Path,
    object_format: ObjectFormat,
) {
    if repo.lock_mode() != LockMode::Write {
        return;
    }
    let Some((_, latest_sync_id)) = idx.git_sync_entries().last() else {
        return;
    };
    if is_header_current_and_settled(repo, latest_sync_id, object_format, git_dir, common_dir) {
        return;
    }
    refresh_after_write(repo, idx, git_dir, common_dir, object_format);
}

/// Resolves colocated bridge config and Git dirs and refreshes
/// `.ord/git/ref-state-cache` after a write-side export completes.
pub(crate) fn refresh_after_repo_write(repo: &Repo, idx: &OpIndex) {
    if repo.lock_mode() != LockMode::Write {
        return;
    }
    if let Ok(Some(bridge)) = super::super::colocate::read_config(repo)
        && let Ok(git_dirs) = super::super::colocate::resolve_git_dirs(repo.root())
    {
        refresh_after_write(
            repo,
            idx,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
            bridge.object_format,
        );
    }
}

/// Captures the current ref-state metadata snapshot. Returns `None` if the
/// repository uses `reftable`, has unreadable `.git/config` or `HEAD`, has a
/// non-managed `HEAD` target, or encounters symlinks / directory budget limits.
fn capture_cache(
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
    settled: bool,
) -> Option<RefStateCache> {
    // Capture `written_ns` BEFORE statting any files or directories so that any
    // concurrent modification during capture produces an mtime >= written_ns and
    // is rejected by the racy-timestamp guard. When `settled` is `false`, record
    // `written_ns = 0` so validation fails closed until a full ref scan verifies
    // the on-disk ref state.
    let written_ns = if settled {
        let ts = now_ns();
        if ts == 0 {
            return None;
        }
        ts
    } else {
        0
    };

    // Check `.git/config` is readable and does not configure `reftable`.
    let config_path = common_dir.join("config");
    let BoundedFile::Bytes(config_bytes) = read_bounded(&config_path, MAX_GIT_CONFIG_BYTES).ok()?
    else {
        return None;
    };
    let lower = config_bytes.to_ascii_lowercase();
    if lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable")
    {
        return None;
    }
    let config_stat = stat_present(&config_path, false)?;

    // Capture per-worktree `HEAD` and parse its target when attached.
    let head_path = git_dir.join("HEAD");
    let BoundedFile::Bytes(head_bytes) = read_bounded(&head_path, MAX_HEAD_FILE_BYTES).ok()? else {
        return None;
    };
    let head_stat = stat_present(&head_path, false)?;
    let active_loose_ref = match parse_head_target(&head_bytes, object_format)? {
        Some(target) => {
            let target_path = join_safe_rel_path(common_dir, &target)?;
            let target_stat = stat_optional(&target_path, false)?;
            Some((target, target_stat))
        }
        None => None,
    };

    // Capture `packed-refs` or its absence.
    let packed_refs = stat_optional(&common_dir.join("packed-refs"), false)?;

    // Capture every observed directory under the 4 managed ref roots.
    let mut dirs = Vec::new();
    for &root_rel in MANAGED_REF_ROOTS {
        let root_path = join_safe_rel_path(common_dir, root_rel)?;
        let Some(root_stat) = stat_optional(&root_path, true)? else {
            dirs.push((root_rel.to_vec(), None));
            continue;
        };
        dirs.push((root_rel.to_vec(), Some(root_stat)));
        collect_subdirs(&root_path, root_rel, 1, &mut dirs)?;
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    Some(RefStateCache {
        written_ns,
        object_format,
        sync_id: latest_sync_id.clone(),
        git_dir: git_dir.as_os_str().as_encoded_bytes().to_vec(),
        common_dir: common_dir.as_os_str().as_encoded_bytes().to_vec(),
        config_stat,
        head_stat,
        active_loose_ref,
        packed_refs,
        dirs,
    })
}

/// Parses `.git/HEAD` to determine whether it is attached to a managed ref
/// (`Ok(Some(ref_name))`), detached (`Ok(None)`), or unsupported (`None`).
fn parse_head_target(data: &[u8], format: ObjectFormat) -> Option<Option<Vec<u8>>> {
    let line = data
        .strip_suffix(b"\n")
        .unwrap_or(data)
        .strip_suffix(b"\r")
        .unwrap_or_else(|| data.strip_suffix(b"\n").unwrap_or(data));
    if line.is_empty() || line.contains(&b'\n') || line.contains(&b'\r') {
        return None;
    }
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !is_managed_ref_name(target) || !is_safe_rel_path(target) {
            return None;
        }
        Some(Some(target.to_vec()))
    } else {
        let expected_hex_len = match format {
            ObjectFormat::Sha1 => 40,
            ObjectFormat::Sha256 => 64,
        };
        if line.len() == expected_hex_len && line.iter().all(u8::is_ascii_hexdigit) {
            Some(None)
        } else {
            None
        }
    }
}

fn is_managed_ref_name(name: &[u8]) -> bool {
    name.starts_with(b"refs/heads/")
        || name.starts_with(b"refs/ord/parked/")
        || name.starts_with(b"refs/remotes/")
        || name.starts_with(b"refs/tags/")
}

fn collect_subdirs(
    dir_path: &Path,
    rel_prefix: &[u8],
    depth: usize,
    out: &mut Vec<(Vec<u8>, Option<StatFingerprint>)>,
) -> Option<()> {
    if depth > MAX_REF_DIR_DEPTH {
        return None;
    }
    let read_dir = fs::read_dir(dir_path).ok()?;
    for entry in read_dir {
        let entry = entry.ok()?;
        let file_type = entry.file_type().ok()?;
        if file_type.is_symlink() {
            return None;
        }
        let child_path = entry.path();
        let is_dir = if file_type.is_dir() {
            true
        } else if file_type.is_file() {
            false
        } else {
            // Fallback for filesystems where `d_type` is DT_UNKNOWN.
            let meta = fs::symlink_metadata(&child_path).ok()?;
            if meta.file_type().is_symlink() {
                return None;
            }
            meta.is_dir()
        };
        if !is_dir {
            continue;
        }
        if out.len() >= MAX_CACHED_REF_DIRS {
            return None;
        }
        let name = entry.file_name();
        let name_bytes = name.as_encoded_bytes();
        if name_bytes.is_empty()
            || name_bytes == b"."
            || name_bytes == b".."
            || name_bytes.contains(&b'/')
            || name_bytes.contains(&b'\\')
            || name_bytes.contains(&0)
        {
            return None;
        }
        let mut child_rel = Vec::with_capacity(
            rel_prefix
                .len()
                .saturating_add(1)
                .saturating_add(name_bytes.len()),
        );
        child_rel.extend_from_slice(rel_prefix);
        child_rel.push(b'/');
        child_rel.extend_from_slice(name_bytes);
        let child_stat = stat_present(&child_path, true)?;
        out.push((child_rel.clone(), Some(child_stat)));
        collect_subdirs(&child_path, &child_rel, depth.saturating_add(1), out)?;
    }
    Some(())
}

fn is_safe_rel_path(rel: &[u8]) -> bool {
    if rel.is_empty() || rel.starts_with(b"/") || rel.ends_with(b"/") {
        return false;
    }
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty()
            || comp == b"."
            || comp == b".."
            || comp.contains(&b'\\')
            || comp.contains(&0)
        {
            return false;
        }
    }
    true
}

fn join_safe_rel_path(base: &Path, rel: &[u8]) -> Option<PathBuf> {
    if !is_safe_rel_path(rel) {
        return None;
    }
    let mut out = base.to_path_buf();
    for comp in rel.split(|&b| b == b'/') {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            out.push(std::ffi::OsStr::from_bytes(comp));
        }
        #[cfg(not(unix))]
        {
            let s = std::str::from_utf8(comp).ok()?;
            out.push(s);
        }
    }
    Some(out)
}

fn entry_matches_present(
    path: &Path,
    expect_dir: bool,
    expected: &StatFingerprint,
    written_ns: u64,
) -> bool {
    if !expected.is_settled(written_ns) {
        return false;
    }
    stat_present(path, expect_dir).is_some_and(|actual| actual == *expected)
}

fn entry_matches_optional(
    path: &Path,
    expect_dir: bool,
    expected: Option<&StatFingerprint>,
    written_ns: u64,
) -> bool {
    match expected {
        Some(expected_stat) => entry_matches_present(path, expect_dir, expected_stat, written_ns),
        None => matches!(stat_optional(path, expect_dir), Some(None)),
    }
}

/// Stats `path` without following symlinks/reparse points, returning `None` if
/// absent, wrong file type, symlink/reparse point, or unsupported platform.
fn stat_present(path: &Path, expect_dir: bool) -> Option<StatFingerprint> {
    match stat_optional(path, expect_dir) {
        Some(Some(stat)) => Some(stat),
        _ => None,
    }
}

/// Stats `path` without following symlinks/reparse points.
/// - `Some(Some(stat))`: exists with expected type (`expect_dir`).
/// - `Some(None)`: `NotFound` (or `NotADirectory` along a missing parent).
/// - `None`: symlink, reparse point, wrong file type, or I/O error.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn stat_optional(path: &Path, expect_dir: bool) -> Option<Option<StatFingerprint>> {
    use std::os::unix::fs::MetadataExt;

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            return Some(None);
        }
        Err(_) => return None,
    };
    if meta.file_type().is_symlink() {
        return None;
    }
    if expect_dir {
        if !meta.is_dir() {
            return None;
        }
    } else if !meta.is_file() {
        return None;
    }
    let mtime_ns = pqvcs_cli_core::wc::state::mtime_ns(&meta);
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ctime_ns = if ctime_sec < 0 || ctime_nsec < 0 {
        0
    } else {
        (ctime_sec as u64)
            .checked_mul(NANOS_PER_SEC)
            .and_then(|s| s.checked_add(ctime_nsec as u64))
            .unwrap_or(0)
    };
    Some(Some(StatFingerprint {
        size: meta.len(),
        mtime_ns,
        identity: PlatformIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime_ns,
            mode: meta.mode(),
        },
    }))
}

#[cfg(windows)]
fn stat_optional(path: &Path, expect_dir: bool) -> Option<Option<StatFingerprint>> {
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

    let info = match pqvcs_cli_core::windows_file_info::entry_info_for_path(path) {
        Ok(Some(info)) => info,
        Ok(None) => return None,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::NotADirectory =>
        {
            return Some(None);
        }
        Err(_) => return None,
    };
    let is_dir = (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if is_dir != expect_dir {
        return None;
    }
    Some(Some(StatFingerprint {
        size: info.size,
        mtime_ns: info.mtime_ns,
        identity: PlatformIdentity::Windows {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
        },
    }))
}

#[cfg(not(any(unix, windows)))]
fn stat_optional(_path: &Path, _expect_dir: bool) -> Option<Option<StatFingerprint>> {
    None
}

// ---------------------------------------------------------------------------
// Binary serialization / deserialization
// ---------------------------------------------------------------------------

fn encode_cache(repo: &Repo, cache: &RefStateCache) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512usize.saturating_add(cache.dirs.len().saturating_mul(64)));
    buf.extend_from_slice(CACHE_MAGIC);
    buf.extend_from_slice(&cache.written_ns.to_le_bytes());
    buf.push(match cache.object_format {
        ObjectFormat::Sha1 => 0,
        ObjectFormat::Sha256 => 1,
    });
    buf.push(match cache.sync_id.alg() {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    });
    buf.extend_from_slice(cache.sync_id.digest());
    push_bytes(&mut buf, &cache.git_dir);
    push_bytes(&mut buf, &cache.common_dir);
    push_stat(&mut buf, &cache.config_stat);
    push_stat(&mut buf, &cache.head_stat);
    match &cache.active_loose_ref {
        None => buf.push(0),
        Some((rel_path, stat)) => {
            buf.push(1);
            push_bytes(&mut buf, rel_path);
            push_opt_stat(&mut buf, stat.as_ref());
        }
    }
    push_opt_stat(&mut buf, cache.packed_refs.as_ref());
    let dir_count = u32::try_from(cache.dirs.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&dir_count.to_le_bytes());
    for (rel_path, stat) in &cache.dirs {
        push_bytes(&mut buf, rel_path);
        push_opt_stat(&mut buf, stat.as_ref());
    }
    let digest = repo.config().hash.digest(&buf);
    buf.extend_from_slice(&digest);
    buf
}

fn decode_cache(repo: &Repo, bytes: &[u8]) -> Option<RefStateCache> {
    let digest_len = repo.config().hash.len();
    let payload_len = bytes.len().checked_sub(digest_len)?;
    let (payload, expected_digest) = bytes.split_at_checked(payload_len)?;
    if repo.config().hash.digest(payload).as_slice() != expected_digest {
        return None;
    }

    let mut cur = payload;
    if take_bytes(&mut cur, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    let written_ns = take_u64(&mut cur)?;
    let object_format = match take_u8(&mut cur)? {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let alg = match take_u8(&mut cur)? {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    let sync_id = ObjectId::from_digest(alg, take_bytes(&mut cur, alg.len())?).ok()?;
    let git_dir = take_len_bytes(&mut cur)?;
    let common_dir = take_len_bytes(&mut cur)?;
    let config_stat = take_stat(&mut cur)?;
    let head_stat = take_stat(&mut cur)?;
    let active_loose_ref = match take_u8(&mut cur)? {
        0 => None,
        1 => {
            let rel_path = take_len_bytes(&mut cur)?;
            let stat = take_opt_stat(&mut cur)?;
            Some((rel_path, stat))
        }
        _ => return None,
    };
    let packed_refs = take_opt_stat(&mut cur)?;
    let dir_count = usize::try_from(take_u32(&mut cur)?).ok()?;
    if dir_count > MAX_CACHED_REF_DIRS {
        return None;
    }
    let mut dirs = Vec::new();
    dirs.try_reserve_exact(dir_count).ok()?;
    for _ in 0..dir_count {
        let rel_path = take_len_bytes(&mut cur)?;
        let stat = take_opt_stat(&mut cur)?;
        dirs.push((rel_path, stat));
    }
    if !cur.is_empty() {
        return None;
    }

    Some(RefStateCache {
        written_ns,
        object_format,
        sync_id,
        git_dir,
        common_dir,
        config_stat,
        head_stat,
        active_loose_ref,
        packed_refs,
        dirs,
    })
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_opt_stat(buf: &mut Vec<u8>, stat: Option<&StatFingerprint>) {
    match stat {
        None => buf.push(0),
        Some(stat) => {
            buf.push(1);
            push_stat(buf, stat);
        }
    }
}

fn push_stat(buf: &mut Vec<u8>, stat: &StatFingerprint) {
    buf.extend_from_slice(&stat.size.to_le_bytes());
    buf.extend_from_slice(&stat.mtime_ns.to_le_bytes());
    match stat.identity {
        PlatformIdentity::Unix {
            dev,
            ino,
            ctime_ns,
            mode,
        } => {
            buf.push(1);
            buf.extend_from_slice(&dev.to_le_bytes());
            buf.extend_from_slice(&ino.to_le_bytes());
            buf.extend_from_slice(&ctime_ns.to_le_bytes());
            buf.extend_from_slice(&mode.to_le_bytes());
        }
        PlatformIdentity::Windows {
            volume_serial,
            file_index,
            creation_time_ns,
            file_attributes,
        } => {
            buf.push(2);
            buf.extend_from_slice(&volume_serial.to_le_bytes());
            buf.extend_from_slice(&file_index.to_le_bytes());
            buf.extend_from_slice(&creation_time_ns.to_le_bytes());
            buf.extend_from_slice(&file_attributes.to_le_bytes());
        }
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cur.split_at_checked(len)?;
    *cur = tail;
    Some(head)
}

fn take_u8(cur: &mut &[u8]) -> Option<u8> {
    take_bytes(cur, 1)?.first().copied()
}

fn take_u32(cur: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cur, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cur: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cur, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn take_len_bytes(cur: &mut &[u8]) -> Option<Vec<u8>> {
    let len = usize::try_from(take_u32(cur)?).ok()?;
    if len > 64 * 1024 {
        return None;
    }
    Some(take_bytes(cur, len)?.to_vec())
}

fn take_opt_stat(cur: &mut &[u8]) -> Option<Option<StatFingerprint>> {
    match take_u8(cur)? {
        0 => Some(None),
        1 => Some(Some(take_stat(cur)?)),
        _ => None,
    }
}

fn take_stat(cur: &mut &[u8]) -> Option<StatFingerprint> {
    let size = take_u64(cur)?;
    let mtime_ns = take_u64(cur)?;
    let identity = match take_u8(cur)? {
        1 => PlatformIdentity::Unix {
            dev: take_u64(cur)?,
            ino: take_u64(cur)?,
            ctime_ns: take_u64(cur)?,
            mode: take_u32(cur)?,
        },
        2 => PlatformIdentity::Windows {
            volume_serial: take_u32(cur)?,
            file_index: take_u64(cur)?,
            creation_time_ns: take_u64(cur)?,
            file_attributes: take_u32(cur)?,
        },
        _ => return None,
    };
    Some(StatFingerprint {
        size,
        mtime_ns,
        identity,
    })
}
