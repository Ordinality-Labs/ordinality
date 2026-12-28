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
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::wc::state::{unix_fingerprint_settled_threshold_ns, FAST_PATH_MARGIN_NS};
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::super::refs::{parse_git_id, HeadLink};
use super::super::MAX_GIT_CONFIG_BYTES;

mod baseline;
mod codec;

pub(crate) use baseline::{
    capture_or_load_pre_export_baseline, refresh_after_export, ExportRefreshMode, PreExportBaseline,
};
use codec::{decode_cache, encode_cache};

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
const WINDOWS_SUBSECOND_MARGIN_NS: u64 = 50_000_000;

/// Maximum bounded settle wait before giving up and leaving the cache unsettled
/// (5 ms on Unix, 60 ms on Windows NTFS — strictly below the 2 s coarse margin).
#[cfg(windows)]
const MAX_SETTLE_WAIT_NS: u64 = 60_000_000;
/// Maximum bounded settle wait before giving up and leaving the cache unsettled
/// (5 ms on Unix, 60 ms on Windows NTFS — strictly below the 2 s coarse margin).
#[cfg(not(windows))]
const MAX_SETTLE_WAIT_NS: u64 = 5_000_000;

/// Managed loose-ref root directories relative to `common_dir`.
const MANAGED_REF_ROOTS: &[&[u8]] = &[
    b"refs/heads",
    b"refs/ord/parked",
    b"refs/remotes",
    b"refs/tags",
];

#[cfg(debug_assertions)]
type DebugHook = Box<dyn FnOnce()>;

#[cfg(debug_assertions)]
std::thread_local! {
    static CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CACHE_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SETTLE_WAIT_HOOK: std::cell::RefCell<Option<DebugHook>> =
        const { std::cell::RefCell::new(None) };
    static PRE_EXPORT_REFRESH_HOOK: std::cell::RefCell<Option<DebugHook>> =
        const { std::cell::RefCell::new(None) };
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

/// Installs a one-shot hook invoked during the bounded settle wait right before
/// re-statting unsettled entries (debug builds only, for tests).
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn set_settle_wait_hook(hook: Option<Box<dyn FnOnce()>>) {
    SETTLE_WAIT_HOOK.with(|slot| {
        *slot.borrow_mut() = hook;
    });
}

/// Installs a one-shot hook invoked immediately before baseline verification in
/// derived export refresh (debug builds only, for tests).
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn set_pre_export_refresh_hook(hook: Option<Box<dyn FnOnce()>>) {
    PRE_EXPORT_REFRESH_HOOK.with(|slot| {
        *slot.borrow_mut() = hook;
    });
}

#[cfg(debug_assertions)]
fn run_settle_wait_hook() {
    let hook = SETTLE_WAIT_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f();
    }
}

#[cfg(debug_assertions)]
pub(super) fn run_pre_export_refresh_hook() {
    let hook = PRE_EXPORT_REFRESH_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f();
    }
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
    /// Returns the timestamp (`written_ns`) at or after which this entry is
    /// considered settled past the filesystem clock quantum, or `None` if
    /// `mtime_ns == 0` or the threshold overflows.
    fn settled_threshold_ns(&self) -> Option<u64> {
        if self.mtime_ns == 0 {
            return None;
        }
        match self.identity {
            PlatformIdentity::Unix { ctime_ns, .. } => {
                unix_fingerprint_settled_threshold_ns(self.mtime_ns, ctime_ns)
            }
            PlatformIdentity::Windows { .. } => {
                let margin = if !self.mtime_ns.is_multiple_of(NANOS_PER_SEC) {
                    WINDOWS_SUBSECOND_MARGIN_NS
                } else {
                    FAST_PATH_MARGIN_NS
                };
                self.mtime_ns.checked_add(margin)
            }
        }
    }

    /// Returns `true` when this entry's timestamp is strictly settled past the
    /// filesystem clock quantum relative to `written_ns`.
    fn is_settled(&self, written_ns: u64) -> bool {
        if written_ns == 0 {
            return false;
        }
        self.settled_threshold_ns().is_some_and(|t| written_ns >= t)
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
    write_cache(repo, &cache);
}

fn write_cache(repo: &Repo, cache: &RefStateCache) {
    let encoded = encode_cache(repo, cache);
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
    let mut cache =
        capture_cache_first_pass(latest_sync_id, object_format, git_dir, common_dir, settled)?;
    if settled {
        settle_cache_if_needed(&mut cache, git_dir, common_dir);
    }
    Some(cache)
}

/// First-pass metadata capture without sleeping for unsettled entries.
fn capture_cache_first_pass(
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
    settled: bool,
) -> Option<RefStateCache> {
    capture_cache_first_pass_with_head(latest_sync_id, object_format, git_dir, common_dir, settled)
        .map(|(cache, _)| cache)
}

/// First-pass metadata capture returning both the cache snapshot and the parsed
/// `.git/HEAD` link observed during capture.
fn capture_cache_first_pass_with_head(
    latest_sync_id: &ObjectId,
    object_format: ObjectFormat,
    git_dir: &Path,
    common_dir: &Path,
    settled: bool,
) -> Option<(RefStateCache, HeadLink)> {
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

    let (config_stat, packed_refs, dirs) = capture_config_and_dirs(common_dir)?;

    // Capture per-worktree `HEAD` and parse its target when attached.
    let head_path = git_dir.join("HEAD");
    let BoundedFile::Bytes(head_bytes) = read_bounded(&head_path, MAX_HEAD_FILE_BYTES).ok()? else {
        return None;
    };
    let head_stat = stat_present(&head_path, false)?;
    let head_link = parse_head_link(&head_bytes, object_format)?;
    let active_loose_ref = match &head_link {
        HeadLink::Symbolic(target) => {
            let target_path = join_safe_rel_path(common_dir, target)?;
            let target_stat = stat_optional(&target_path, false)?;
            Some((target.clone(), target_stat))
        }
        HeadLink::Detached(_) => None,
    };

    Some((
        RefStateCache {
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
        },
        head_link,
    ))
}

/// Captures `.git/config`, `packed-refs`, and all managed ref directories under
/// `common_dir`. Returns `None` for `reftable`, unreadable `.git/config`,
/// symlinks, or directory budget overflows.
#[allow(clippy::type_complexity)]
fn capture_config_and_dirs(
    common_dir: &Path,
) -> Option<(
    StatFingerprint,
    Option<StatFingerprint>,
    Vec<(Vec<u8>, Option<StatFingerprint>)>,
)> {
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

    Some((config_stat, packed_refs, dirs))
}

/// Waits up to [`MAX_SETTLE_WAIT_NS`] for recently written entries in `cache`
/// to cross their settle threshold, then re-stats only the previously unsettled
/// entries. Falls back to `cache.written_ns = 0` if the required wait exceeds
/// [`MAX_SETTLE_WAIT_NS`] (e.g. coarse whole-second filesystems or backward
/// clock skew) or if any re-statted entry changed during the wait.
fn settle_cache_if_needed(cache: &mut RefStateCache, git_dir: &Path, common_dir: &Path) {
    if cache.written_ns == 0 {
        return;
    }

    let mut unsettled: Vec<(PathBuf, bool, StatFingerprint)> = Vec::new();
    if !cache.config_stat.is_settled(cache.written_ns) {
        unsettled.push((common_dir.join("config"), false, cache.config_stat));
    }
    if !cache.head_stat.is_settled(cache.written_ns) {
        unsettled.push((git_dir.join("HEAD"), false, cache.head_stat));
    }
    if let Some((ref rel, Some(stat))) = cache.active_loose_ref
        && !stat.is_settled(cache.written_ns)
    {
        let Some(path) = join_safe_rel_path(common_dir, rel) else {
            cache.written_ns = 0;
            return;
        };
        unsettled.push((path, false, stat));
    }
    if let Some(stat) = cache.packed_refs
        && !stat.is_settled(cache.written_ns)
    {
        unsettled.push((common_dir.join("packed-refs"), false, stat));
    }
    for (rel, opt_stat) in &cache.dirs {
        if let Some(stat) = *opt_stat
            && !stat.is_settled(cache.written_ns)
        {
            let Some(path) = join_safe_rel_path(common_dir, rel) else {
                cache.written_ns = 0;
                return;
            };
            unsettled.push((path, true, stat));
        }
    }

    if unsettled.is_empty() {
        return;
    }

    let mut max_threshold = 0u64;
    for (_, _, stat) in &unsettled {
        let Some(threshold) = stat.settled_threshold_ns() else {
            cache.written_ns = 0;
            return;
        };
        if threshold > max_threshold {
            max_threshold = threshold;
        }
    }

    let now = now_ns();
    if now == 0 {
        cache.written_ns = 0;
        return;
    }
    let initial_remaining = max_threshold.saturating_sub(now);
    if initial_remaining > MAX_SETTLE_WAIT_NS {
        cache.written_ns = 0;
        return;
    }

    let mut budget_ns = MAX_SETTLE_WAIT_NS;
    let mut remaining = initial_remaining;
    let mut new_written_ns = now;
    while remaining > 0 {
        if remaining > budget_ns {
            cache.written_ns = 0;
            return;
        }
        thread::sleep(Duration::from_nanos(remaining));
        budget_ns = budget_ns.saturating_sub(remaining);
        new_written_ns = now_ns();
        if new_written_ns == 0 {
            cache.written_ns = 0;
            return;
        }
        remaining = max_threshold.saturating_sub(new_written_ns);
        if remaining > 0 && budget_ns == 0 {
            cache.written_ns = 0;
            return;
        }
    }

    #[cfg(debug_assertions)]
    run_settle_wait_hook();

    for (path, expect_dir, expected_stat) in &unsettled {
        if !expected_stat.is_settled(new_written_ns) {
            cache.written_ns = 0;
            return;
        }
        if stat_present(path, *expect_dir) != Some(*expected_stat) {
            cache.written_ns = 0;
            return;
        }
    }

    cache.written_ns = new_written_ns;
    if !cache.all_entries_settled() {
        cache.written_ns = 0;
    }
}

/// Parses `.git/HEAD` into a managed symbolic ref target or detached OID,
/// returning `None` for unmanaged targets or malformed content.
fn parse_head_link(data: &[u8], format: ObjectFormat) -> Option<HeadLink> {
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
        Some(HeadLink::Symbolic(target.to_vec()))
    } else {
        parse_git_id(format, line).map(HeadLink::Detached)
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
