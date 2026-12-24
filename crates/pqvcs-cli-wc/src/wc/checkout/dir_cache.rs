//! Directory-FD cache (Unix), ancestor verification cache (non-Unix),
//! `fstat` fingerprints, and checkout test-probe counters.

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(any(not(unix), test))]
use std::collections::{BTreeMap, HashSet};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(any(unix, windows))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
use rustix::fs::fstat;
#[cfg(unix)]
use rustix::fs::{open, openat, FileType, Mode as FsMode, OFlags, Stat as UnixStat};
#[cfg(all(unix, not(target_os = "linux")))]
use rustix::fs::{statat, AtFlags};
#[cfg(unix)]
use rustix::io::Errno;

#[cfg(any(not(unix), test))]
use super::descendant_bounds;
#[cfg(unix)]
use super::is_below;
#[cfg(any(unix, windows))]
use super::Disk;
#[cfg(any(not(unix), test))]
use super::NameFolding;
#[cfg(unix)]
use super::{abs_path, ancestors, os_name, split_last, Stat};
#[cfg(unix)]
use pqvcs_cli_core::error::CliError;

/// Default maximum number of verified subdirectory FDs kept open in
/// [`DirFdCache`] per checkout (excluding the pinned working-copy root FD).
#[cfg(unix)]
pub(super) const DEFAULT_DIR_FD_CACHE_CAP: usize = 128;

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_ancestor_lookup() {
    checkout_probe::note_ancestor_lookup();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_ancestor_lookup() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_file_read() {
    checkout_probe::note_file_read();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_file_read() {}

#[cfg(all(test, any(unix, windows)))]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_hit() {
    checkout_probe::note_recheck_hit();
}

#[cfg(all(not(test), any(unix, windows)))]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_hit() {}

#[cfg(all(test, unix))]
#[inline]
pub(in crate::wc::checkout) fn note_dir_fd_eviction() {
    checkout_probe::note_dir_fd_eviction();
}

#[cfg(all(not(test), unix))]
#[inline]
pub(in crate::wc::checkout) fn note_dir_fd_eviction() {}

#[cfg(all(test, any(unix, windows)))]
#[inline]
pub(in crate::wc::checkout) fn note_settled_prepass_hit() {
    checkout_probe::note_settled_prepass_hit();
}

#[cfg(all(not(test), any(unix, windows)))]
#[inline]
pub(in crate::wc::checkout) fn note_settled_prepass_hit() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_dir_cache_invalidation() {
    checkout_probe::note_dir_cache_invalidation();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_dir_cache_invalidation() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_blob_handoff_hit() {
    checkout_probe::note_blob_handoff_hit();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_blob_handoff_hit() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_blob_handoff_miss() {
    checkout_probe::note_blob_handoff_miss();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_blob_handoff_miss() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_blob_cache_peak(bytes: usize) {
    checkout_probe::note_blob_cache_peak(bytes);
}

#[cfg(all(test, target_os = "linux"))]
#[inline]
pub(in crate::wc::checkout) fn note_staged_file_fstat() {
    checkout_probe::note_staged_file_fstat();
}

#[cfg(all(not(test), target_os = "linux"))]
#[inline]
pub(in crate::wc::checkout) fn note_staged_file_fstat() {}

#[cfg(test)]
pub(super) fn configured_blob_cache_budget() -> (usize, usize) {
    checkout_probe::blob_cache_budget().unwrap_or((
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    ))
}

#[cfg(not(test))]
pub(super) fn configured_blob_cache_budget() -> (usize, usize) {
    (
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    )
}

#[cfg(all(test, unix))]
pub(super) fn configured_dir_fd_cache_cap() -> usize {
    checkout_probe::dir_fd_cache_cap().unwrap_or(DEFAULT_DIR_FD_CACHE_CAP)
}

#[cfg(all(not(test), unix))]
pub(super) fn configured_dir_fd_cache_cap() -> usize {
    DEFAULT_DIR_FD_CACHE_CAP
}

#[cfg(test)]
pub(super) mod checkout_probe {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(in crate::wc::checkout) struct Counts {
        pub(in crate::wc::checkout) ancestor_lookups: u64,
        pub(in crate::wc::checkout) file_reads: u64,
        pub(in crate::wc::checkout) recheck_hits: u64,
        pub(in crate::wc::checkout) dir_fd_evictions: u64,
        pub(in crate::wc::checkout) settled_prepass_hits: u64,
        pub(in crate::wc::checkout) dir_cache_invalidations: u64,
        pub(in crate::wc::checkout) blob_handoff_hits: u64,
        pub(in crate::wc::checkout) blob_handoff_misses: u64,
        pub(in crate::wc::checkout) blob_cache_peak_bytes: usize,
        pub(in crate::wc::checkout) staged_file_fstats: u64,
    }

    thread_local! {
        static ANCESTOR_LOOKUPS: Cell<u64> = const { Cell::new(0) };
        static FILE_READS: Cell<u64> = const { Cell::new(0) };
        static RECHECK_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_FD_EVICTIONS: Cell<u64> = const { Cell::new(0) };
        static SETTLED_PREPASS_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_CACHE_INVALIDATIONS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_HITS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_MISSES: Cell<u64> = const { Cell::new(0) };
        static BLOB_CACHE_PEAK_BYTES: Cell<usize> = const { Cell::new(0) };
        static STAGED_FILE_FSTATS: Cell<u64> = const { Cell::new(0) };
        static BLOB_BUDGET_OVERRIDE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
        #[cfg(unix)]
        static DIR_FD_CAP_OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
        #[cfg(any(unix, windows))]
        static NOW_NS_OFFSET: Cell<u64> = const { Cell::new(0) };
    }

    #[cfg(any(unix, windows))]
    pub(in crate::wc::checkout) struct NowNsOffsetGuard(u64);

    #[cfg(any(unix, windows))]
    impl Drop for NowNsOffsetGuard {
        fn drop(&mut self) {
            NOW_NS_OFFSET.with(|c| c.set(self.0));
        }
    }

    pub(in crate::wc::checkout) fn reset() {
        ANCESTOR_LOOKUPS.with(|c| c.set(0));
        FILE_READS.with(|c| c.set(0));
        RECHECK_HITS.with(|c| c.set(0));
        DIR_FD_EVICTIONS.with(|c| c.set(0));
        SETTLED_PREPASS_HITS.with(|c| c.set(0));
        DIR_CACHE_INVALIDATIONS.with(|c| c.set(0));
        BLOB_HANDOFF_HITS.with(|c| c.set(0));
        BLOB_HANDOFF_MISSES.with(|c| c.set(0));
        BLOB_CACHE_PEAK_BYTES.with(|c| c.set(0));
        STAGED_FILE_FSTATS.with(|c| c.set(0));
    }

    pub(in crate::wc::checkout) fn note_ancestor_lookup() {
        ANCESTOR_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_file_read() {
        FILE_READS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(any(unix, windows))]
    pub(in crate::wc::checkout) fn note_recheck_hit() {
        RECHECK_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn note_dir_fd_eviction() {
        DIR_FD_EVICTIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(any(unix, windows))]
    pub(in crate::wc::checkout) fn note_settled_prepass_hit() {
        SETTLED_PREPASS_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_dir_cache_invalidation() {
        DIR_CACHE_INVALIDATIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_blob_handoff_hit() {
        BLOB_HANDOFF_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_blob_handoff_miss() {
        BLOB_HANDOFF_MISSES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_blob_cache_peak(bytes: usize) {
        BLOB_CACHE_PEAK_BYTES.with(|c| c.set(c.get().max(bytes)));
    }

    #[cfg(target_os = "linux")]
    pub(in crate::wc::checkout) fn note_staged_file_fstat() {
        STAGED_FILE_FSTATS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn set_blob_cache_budget(budget: Option<(usize, usize)>) {
        BLOB_BUDGET_OVERRIDE.with(|c| c.set(budget));
    }

    pub(in crate::wc::checkout) fn blob_cache_budget() -> Option<(usize, usize)> {
        BLOB_BUDGET_OVERRIDE.with(Cell::get)
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn set_dir_fd_cache_cap(cap: Option<usize>) {
        DIR_FD_CAP_OVERRIDE.with(|c| c.set(cap));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn dir_fd_cache_cap() -> Option<usize> {
        DIR_FD_CAP_OVERRIDE.with(Cell::get)
    }

    #[cfg(any(unix, windows))]
    pub(in crate::wc::checkout) fn set_now_ns_offset(offset_ns: u64) -> NowNsOffsetGuard {
        let prev = NOW_NS_OFFSET.with(|c| {
            let old = c.get();
            c.set(offset_ns);
            old
        });
        NowNsOffsetGuard(prev)
    }

    #[cfg(any(unix, windows))]
    pub(super) fn now_ns_offset() -> u64 {
        NOW_NS_OFFSET.with(Cell::get)
    }

    pub(in crate::wc::checkout) fn counts() -> Counts {
        Counts {
            ancestor_lookups: ANCESTOR_LOOKUPS.with(Cell::get),
            file_reads: FILE_READS.with(Cell::get),
            recheck_hits: RECHECK_HITS.with(Cell::get),
            dir_fd_evictions: DIR_FD_EVICTIONS.with(Cell::get),
            settled_prepass_hits: SETTLED_PREPASS_HITS.with(Cell::get),
            dir_cache_invalidations: DIR_CACHE_INVALIDATIONS.with(Cell::get),
            blob_handoff_hits: BLOB_HANDOFF_HITS.with(Cell::get),
            blob_handoff_misses: BLOB_HANDOFF_MISSES.with(Cell::get),
            blob_cache_peak_bytes: BLOB_CACHE_PEAK_BYTES.with(Cell::get),
            staged_file_fstats: STAGED_FILE_FSTATS.with(Cell::get),
        }
    }
}

#[cfg(any(unix, windows))]
pub(super) fn now_ns() -> u64 {
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    #[cfg(test)]
    let base = base.saturating_add(checkout_probe::now_ns_offset());
    base
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn unix_time_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    (sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nsec as u64))
        .unwrap_or(0)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_mtime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_mtime as i64, st.st_mtime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_ctime_ns(st: &UnixStat) -> u64 {
    unix_time_ns(st.st_ctime as i64, st.st_ctime_nsec as i64)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_of_unix(st: &UnixStat) -> Stat {
    let ft = FileType::from_raw_mode(st.st_mode as _);
    let kind = match ft {
        FileType::Symlink => 2,
        FileType::Directory => 3,
        FileType::RegularFile => 1,
        _ => 4,
    };
    let mode = st.st_mode as u32;
    Stat {
        kind,
        len: u64::try_from(st.st_size).unwrap_or(0),
        mtime: stat_mtime_ns(st),
        readonly: (mode & 0o222) == 0,
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_exec_bit(st: &UnixStat) -> bool {
    (st.st_mode as u32) & 0o100 != 0
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileFingerprint {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    pub(super) ctime_ns: u64,
    pub(super) mode: u32,
}

#[cfg(unix)]
impl FileFingerprint {
    #[allow(clippy::unnecessary_cast)]
    pub(super) fn from_stat(st: &UnixStat) -> Self {
        Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_ns: stat_mtime_ns(st),
            ctime_ns: stat_ctime_ns(st),
            mode: st.st_mode as u32,
        }
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileFingerprint {
    pub(super) volume_serial: u32,
    pub(super) file_index: u64,
    pub(super) size: u64,
    pub(super) mtime_ns: u64,
    pub(super) creation_time_ns: u64,
    pub(super) file_attributes: u32,
}

#[cfg(windows)]
impl FileFingerprint {
    pub(super) fn from_windows_info(
        info: &pqvcs_cli_core::windows_file_info::WindowsFileInfo,
    ) -> Self {
        Self {
            volume_serial: info.volume_serial,
            file_index: info.file_index,
            size: info.size,
            mtime_ns: info.mtime_ns,
            creation_time_ns: info.creation_time_ns,
            file_attributes: info.file_attributes,
        }
    }
}

#[cfg(any(unix, windows))]
#[derive(Debug, Clone)]
pub(super) struct PrepassFile {
    pub(super) fingerprint: FileFingerprint,
    pub(super) observed_ns: u64,
    pub(super) disk: Disk,
}

#[cfg(unix)]
pub(super) fn is_non_dir_errno(e: Errno) -> bool {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    if e == Errno::MLINK {
        return true;
    }
    matches!(e, Errno::NOTDIR | Errno::LOOP)
}

#[cfg(unix)]
pub(super) fn abs_path_or_root(root: &Path, rel: &[u8]) -> PathBuf {
    if rel.is_empty() {
        root.to_path_buf()
    } else {
        abs_path(root, rel).unwrap_or_else(|| root.to_path_buf())
    }
}

#[cfg(unix)]
pub(super) enum DirLookup<'a> {
    /// Verified real directory FD (the pinned root FD or a cached entry).
    Dir(BorrowedFd<'a>),
    /// A component cannot be named on this platform.
    Unnameable,
    /// The directory or one of its ancestors does not exist.
    Absent,
    /// An ancestor or the directory itself is not a real directory.
    Blocked(Vec<u8>),
    /// A real directory that is search-only (execute without read) on a Unix
    /// platform without `O_PATH`; caller falls back to verified path lookup.
    #[cfg(not(target_os = "linux"))]
    SearchOnly,
}

#[cfg(unix)]
pub(super) struct CachedDirFd {
    fd: OwnedFd,
    #[cfg(target_os = "linux")]
    dev: Option<u64>,
    last_used: u64,
}

/// Bounded LRU cache of verified real-directory file descriptors anchored at
/// the working-copy root FD (Requirements 9.3). Every cached entry was opened
/// component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[cfg(unix)]
pub(super) struct DirFdCache {
    root_fd: OwnedFd,
    #[cfg(target_os = "linux")]
    root_dev: Option<u64>,
    entries: HashMap<Vec<u8>, CachedDirFd>,
    clock: u64,
    cap: usize,
}

#[cfg(unix)]
impl DirFdCache {
    pub(super) fn new(root: &Path, cap: usize) -> Result<Self, CliError> {
        let root_fd = open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            FsMode::empty(),
        )
        .map_err(|e| CliError::io(root, io::Error::from(e)))?;
        Ok(Self {
            root_fd,
            #[cfg(target_os = "linux")]
            root_dev: None,
            entries: HashMap::new(),
            clock: 0,
            cap: cap.max(1),
        })
    }

    /// Returns the cached `st_dev` for verified directory `dir` (`b""` for the
    /// working-copy root), populating it via a single `fstat` on the cached
    /// directory FD on first use. Returns `Ok(None)` if `dir` is not cached.
    #[cfg(target_os = "linux")]
    pub(super) fn cached_dev(&mut self, dir: &[u8]) -> io::Result<Option<u64>> {
        if dir.is_empty() {
            if let Some(dev) = self.root_dev {
                return Ok(Some(dev));
            }
            let st = fstat(&self.root_fd).map_err(io::Error::from)?;
            #[allow(clippy::unnecessary_cast)]
            let dev = st.st_dev as u64;
            self.root_dev = Some(dev);
            return Ok(Some(dev));
        }
        let Some(entry) = self.entries.get_mut(dir) else {
            return Ok(None);
        };
        if let Some(dev) = entry.dev {
            return Ok(Some(dev));
        }
        let st = fstat(&entry.fd).map_err(io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        let dev = st.st_dev as u64;
        entry.dev = Some(dev);
        Ok(Some(dev))
    }

    /// Test-only helper to override the cached `st_dev` of an already-cached
    /// directory so multi-mount `syncfs` barriers can be tested without root
    /// privileges.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn set_cached_dev_for_test(&mut self, dir: &[u8], dev: u64) -> bool {
        if dir.is_empty() {
            self.root_dev = Some(dev);
            return true;
        }
        if let Some(entry) = self.entries.get_mut(dir) {
            entry.dev = Some(dev);
            true
        } else {
            false
        }
    }

    fn insert(&mut self, rel: Vec<u8>, fd: OwnedFd) {
        if !self.entries.contains_key(&rel) && self.entries.len() >= self.cap {
            if let Some(evict_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
                note_dir_fd_eviction();
            }
        }
        self.clock = self.clock.saturating_add(1);
        self.entries.insert(
            rel,
            CachedDirFd {
                fd,
                #[cfg(target_os = "linux")]
                dev: None,
                last_used: self.clock,
            },
        );
    }

    /// Invalidates `rel` and every cached descendant directory below it.
    pub(super) fn invalidate(&mut self, rel: &[u8]) {
        if rel.is_empty() {
            self.entries.clear();
            return;
        }
        self.entries
            .retain(|k, _| k.as_slice() != rel && !is_below(k, rel));
    }

    /// Resolves `dir` (`b""` for the working-copy root) to a verified real
    /// directory FD, opening only components not already cached.
    pub(super) fn resolve(&mut self, root: &Path, dir: &[u8]) -> Result<DirLookup<'_>, CliError> {
        if dir.is_empty() {
            return Ok(DirLookup::Dir(self.root_fd.as_fd()));
        }
        if let Some(entry) = self.entries.get_mut(dir) {
            self.clock = self.clock.saturating_add(1);
            entry.last_used = self.clock;
        } else {
            // Collect all prefixes of `dir` (shallowest to deepest) and find
            // the deepest one already present in the cache.
            let mut prefixes: Vec<&[u8]> = Vec::new();
            for anc in ancestors(dir) {
                prefixes.push(anc);
            }
            prefixes.push(dir);

            let mut start_idx = 0usize;
            for (idx, pref) in prefixes.iter().enumerate().rev() {
                if let Some(entry) = self.entries.get_mut(*pref) {
                    self.clock = self.clock.saturating_add(1);
                    entry.last_used = self.clock;
                    start_idx = idx.saturating_add(1);
                    break;
                }
            }

            for cur_rel in prefixes.iter().skip(start_idx) {
                let (parent_rel, comp) = split_last(cur_rel);
                let Some(comp_os) = os_name(comp) else {
                    return Ok(DirLookup::Unnameable);
                };
                note_ancestor_lookup();
                let opened = {
                    let parent_fd = if parent_rel.is_empty() {
                        self.root_fd.as_fd()
                    } else {
                        match self.entries.get(parent_rel) {
                            Some(entry) => entry.fd.as_fd(),
                            None => return Ok(DirLookup::Absent),
                        }
                    };
                    openat(
                        parent_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        FsMode::empty(),
                    )
                };
                match opened {
                    Ok(fd) => {
                        self.insert(cur_rel.to_vec(), fd);
                    }
                    Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                    Err(e) if is_non_dir_errno(e) => {
                        return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                    }
                    Err(Errno::ACCESS) => {
                        #[cfg(target_os = "linux")]
                        {
                            let path_opened = {
                                let parent_fd = if parent_rel.is_empty() {
                                    self.root_fd.as_fd()
                                } else {
                                    match self.entries.get(parent_rel) {
                                        Some(entry) => entry.fd.as_fd(),
                                        None => return Ok(DirLookup::Absent),
                                    }
                                };
                                openat(
                                    parent_fd,
                                    comp_os,
                                    OFlags::PATH
                                        | OFlags::DIRECTORY
                                        | OFlags::NOFOLLOW
                                        | OFlags::CLOEXEC,
                                    FsMode::empty(),
                                )
                            };
                            match path_opened {
                                Ok(fd) => {
                                    self.insert(cur_rel.to_vec(), fd);
                                }
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) if is_non_dir_errno(e) => {
                                    return Ok(DirLookup::Blocked(cur_rel.to_vec()));
                                }
                                Err(e) => {
                                    return Err(CliError::io(
                                        abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            let st = {
                                let parent_fd = if parent_rel.is_empty() {
                                    self.root_fd.as_fd()
                                } else {
                                    match self.entries.get(parent_rel) {
                                        Some(entry) => entry.fd.as_fd(),
                                        None => return Ok(DirLookup::Absent),
                                    }
                                };
                                statat(parent_fd, comp_os, AtFlags::SYMLINK_NOFOLLOW)
                            };
                            match st {
                                Ok(st)
                                    if FileType::from_raw_mode(st.st_mode as _)
                                        == FileType::Directory =>
                                {
                                    return Ok(DirLookup::SearchOnly);
                                }
                                Ok(_) => return Ok(DirLookup::Blocked(cur_rel.to_vec())),
                                Err(Errno::NOENT) => return Ok(DirLookup::Absent),
                                Err(e) => {
                                    return Err(CliError::io(
                                        abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        return Err(CliError::io(
                            abs_path_or_root(root, cur_rel),
                            io::Error::from(e),
                        ));
                    }
                }
            }
        }

        match self.entries.get(dir) {
            Some(entry) => Ok(DirLookup::Dir(entry.fd.as_fd())),
            None => Ok(DirLookup::Absent),
        }
    }
}

/// Portable per-checkout ancestor verification cache for non-Unix targets,
/// indexed by folded key in a [`BTreeMap`] so directory invalidation runs in
/// `O(log D + K)` without re-folding cached entries.
#[cfg(any(not(unix), test))]
#[derive(Default)]
pub(super) struct DirCache {
    verified: HashSet<Vec<u8>>,
    by_folded: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    folding: NameFolding,
    #[cfg(test)]
    fold_key_calls: usize,
}

#[cfg(any(not(unix), test))]
impl DirCache {
    pub(super) fn new(folding: NameFolding) -> Self {
        Self {
            verified: HashSet::new(),
            by_folded: BTreeMap::new(),
            folding,
            #[cfg(test)]
            fold_key_calls: 0,
        }
    }

    fn fold_key(&mut self, rel: &[u8]) -> Vec<u8> {
        #[cfg(test)]
        {
            self.fold_key_calls = self.fold_key_calls.saturating_add(1);
        }
        self.folding.key(rel)
    }

    fn rebuild_index(&mut self, folding: NameFolding) {
        self.folding = folding;
        self.by_folded.clear();
        for dir in &self.verified {
            #[cfg(test)]
            {
                self.fold_key_calls = self.fold_key_calls.saturating_add(1);
            }
            let key = self.folding.key(dir);
            self.by_folded.entry(key).or_default().push(dir.clone());
        }
    }

    pub(super) fn is_verified(&self, dir: &[u8]) -> bool {
        dir.is_empty() || self.verified.contains(dir)
    }

    pub(super) fn mark_verified(&mut self, dir: &[u8]) {
        if !dir.is_empty() && self.verified.insert(dir.to_vec()) {
            let key = self.fold_key(dir);
            self.by_folded.entry(key).or_default().push(dir.to_vec());
        }
    }

    pub(super) fn invalidate(&mut self, rel: &[u8], folding: NameFolding) {
        if rel.is_empty() {
            self.verified.clear();
            self.by_folded.clear();
            return;
        }
        if self.folding != folding {
            self.rebuild_index(folding);
        }
        let rel_key = self.fold_key(rel);
        if let Some(exact) = self.by_folded.remove(&rel_key) {
            for dir in exact {
                self.verified.remove(&dir);
            }
        }
        let (start, end) = descendant_bounds(&rel_key);
        let to_remove: Vec<Vec<u8>> = self
            .by_folded
            .range(start..end)
            .map(|(k, _)| k.clone())
            .collect();
        for key in to_remove {
            if let Some(dirs) = self.by_folded.remove(&key) {
                for dir in dirs {
                    self.verified.remove(&dir);
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn fold_key_calls(&self) -> usize {
        self.fold_key_calls
    }

    #[cfg(test)]
    pub(super) fn reset_fold_key_calls(&mut self) {
        self.fold_key_calls = 0;
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.verified.len()
    }
}
