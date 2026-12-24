//! Directory-FD cache (Unix), ancestor verification cache (non-Unix),
//! `fstat` fingerprints, and checkout test-probe counters.

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(any(not(unix), test))]
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use rustix::fs::{open, openat, FileType, Mode as FsMode, OFlags, Stat as UnixStat};
#[cfg(all(unix, not(target_os = "linux")))]
use rustix::fs::{statat, AtFlags};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use rustix::process::{getrlimit, Resource};

#[cfg(unix)]
use super::{abs_path, ancestors, io_err, os_name, split_last, Disk, Stat};
use super::{is_below, NameFolding};
#[cfg(unix)]
use pqvcs_cli_core::error::CliError;

/// Fallback maximum number of verified subdirectory FDs kept open in
/// [`DirFdCache`] per checkout when `RLIMIT_NOFILE` is unavailable.
#[cfg(unix)]
pub(super) const DEFAULT_DIR_FD_CACHE_CAP: usize = 128;

/// Lower floor for dynamically sized [`DirFdCache`] capacity.
#[cfg(unix)]
pub(super) const MIN_DIR_FD_CACHE_CAP: usize = 64;

/// Upper ceiling for dynamically sized [`DirFdCache`] capacity.
#[cfg(unix)]
pub(super) const MAX_DIR_FD_CACHE_CAP: usize = 4096;

/// Descriptor headroom reserved for `WRITE_BATCH_SIZE` staged files,
/// `SYNC_WORKERS` sync threads, repository FDs, and standard streams.
#[cfg(unix)]
pub(super) const DIR_FD_HEADROOM: u64 = 256;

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

#[cfg(all(test, unix))]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_hit() {
    checkout_probe::note_recheck_hit();
}

#[cfg(all(not(test), unix))]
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

#[cfg(all(test, unix))]
#[inline]
pub(in crate::wc::checkout) fn note_settled_prepass_hit() {
    checkout_probe::note_settled_prepass_hit();
}

#[cfg(all(not(test), unix))]
#[inline]
pub(in crate::wc::checkout) fn note_settled_prepass_hit() {}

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

#[cfg(unix)]
pub(super) fn dir_fd_cache_cap_for_nofile(soft_limit: Option<u64>) -> usize {
    let Some(limit) = soft_limit else {
        return DEFAULT_DIR_FD_CACHE_CAP;
    };
    let available = if limit < DIR_FD_HEADROOM.saturating_mul(2) {
        limit / 2
    } else {
        limit.saturating_sub(DIR_FD_HEADROOM)
    };
    usize::try_from(available)
        .unwrap_or(MAX_DIR_FD_CACHE_CAP)
        .clamp(MIN_DIR_FD_CACHE_CAP, MAX_DIR_FD_CACHE_CAP)
}

#[cfg(unix)]
fn default_dir_fd_cache_cap() -> usize {
    dir_fd_cache_cap_for_nofile(getrlimit(Resource::Nofile).current)
}

#[cfg(all(test, unix))]
pub(super) fn configured_dir_fd_cache_cap() -> usize {
    checkout_probe::dir_fd_cache_cap().unwrap_or_else(default_dir_fd_cache_cap)
}

#[cfg(all(not(test), unix))]
pub(super) fn configured_dir_fd_cache_cap() -> usize {
    default_dir_fd_cache_cap()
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
        pub(in crate::wc::checkout) blob_handoff_hits: u64,
        pub(in crate::wc::checkout) blob_handoff_misses: u64,
        pub(in crate::wc::checkout) blob_cache_peak_bytes: usize,
    }

    thread_local! {
        static ANCESTOR_LOOKUPS: Cell<u64> = const { Cell::new(0) };
        static FILE_READS: Cell<u64> = const { Cell::new(0) };
        static RECHECK_HITS: Cell<u64> = const { Cell::new(0) };
        static DIR_FD_EVICTIONS: Cell<u64> = const { Cell::new(0) };
        static SETTLED_PREPASS_HITS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_HITS: Cell<u64> = const { Cell::new(0) };
        static BLOB_HANDOFF_MISSES: Cell<u64> = const { Cell::new(0) };
        static BLOB_CACHE_PEAK_BYTES: Cell<usize> = const { Cell::new(0) };
        static BLOB_BUDGET_OVERRIDE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
        #[cfg(unix)]
        static DIR_FD_CAP_OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
        #[cfg(unix)]
        static NEXT_DIR_OPEN_ERRNO: Cell<Option<super::Errno>> = const { Cell::new(None) };
        #[cfg(unix)]
        static NOW_NS_OFFSET: Cell<u64> = const { Cell::new(0) };
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) struct NowNsOffsetGuard(u64);

    #[cfg(unix)]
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
        BLOB_HANDOFF_HITS.with(|c| c.set(0));
        BLOB_HANDOFF_MISSES.with(|c| c.set(0));
        BLOB_CACHE_PEAK_BYTES.with(|c| c.set(0));
        #[cfg(unix)]
        NEXT_DIR_OPEN_ERRNO.with(|c| c.set(None));
    }

    pub(in crate::wc::checkout) fn note_ancestor_lookup() {
        ANCESTOR_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::wc::checkout) fn note_file_read() {
        FILE_READS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn note_recheck_hit() {
        RECHECK_HITS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn note_dir_fd_eviction() {
        DIR_FD_EVICTIONS.with(|c| c.set(c.get().saturating_add(1)));
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn note_settled_prepass_hit() {
        SETTLED_PREPASS_HITS.with(|c| c.set(c.get().saturating_add(1)));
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

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn set_next_dir_open_errno(err: Option<super::Errno>) {
        NEXT_DIR_OPEN_ERRNO.with(|c| c.set(err));
    }

    #[cfg(unix)]
    pub(super) fn take_next_dir_open_errno() -> Option<super::Errno> {
        NEXT_DIR_OPEN_ERRNO.with(|c| c.replace(None))
    }

    #[cfg(unix)]
    pub(in crate::wc::checkout) fn set_now_ns_offset(offset_ns: u64) -> NowNsOffsetGuard {
        let prev = NOW_NS_OFFSET.with(|c| {
            let old = c.get();
            c.set(offset_ns);
            old
        });
        NowNsOffsetGuard(prev)
    }

    #[cfg(unix)]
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
            blob_handoff_hits: BLOB_HANDOFF_HITS.with(Cell::get),
            blob_handoff_misses: BLOB_HANDOFF_MISSES.with(Cell::get),
            blob_cache_peak_bytes: BLOB_CACHE_PEAK_BYTES.with(Cell::get),
        }
    }
}

#[cfg(unix)]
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

#[cfg(unix)]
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
struct CachedDirFd {
    key: Vec<u8>,
    fd: OwnedFd,
    exact_spelling_verified: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded O(1) LRU cache of verified real-directory file descriptors anchored
/// at the working-copy root FD (Requirements 9.3). Every cached entry was opened
/// component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[cfg(unix)]
pub(super) struct DirFdCache {
    root_fd: OwnedFd,
    index: HashMap<Vec<u8>, usize>,
    slots: Vec<Option<CachedDirFd>>,
    free_slots: Vec<usize>,
    /// Most-recently-used slot.
    head: Option<usize>,
    /// Least-recently-used slot.
    tail: Option<usize>,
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
        .map_err(|e| io_err(root, io::Error::from(e)))?;
        Ok(Self {
            root_fd,
            index: HashMap::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            cap: cap.max(1),
        })
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    #[cfg(test)]
    pub(super) fn cap(&self) -> usize {
        self.cap
    }

    #[cfg(test)]
    pub(super) fn contains(&self, rel: &[u8]) -> bool {
        self.index.contains_key(rel)
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let Some(node) = self.slots.get_mut(idx).and_then(Option::as_mut) else {
                return;
            };
            let links = (node.prev, node.next);
            node.prev = None;
            node.next = None;
            links
        };
        if let Some(p) = prev {
            if let Some(prev_node) = self.slots.get_mut(p).and_then(Option::as_mut) {
                prev_node.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(next_node) = self.slots.get_mut(n).and_then(Option::as_mut) {
                next_node.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn attach_head(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(node) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            if let Some(head_node) = self.slots.get_mut(h).and_then(Option::as_mut) {
                head_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn promote(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.attach_head(idx);
    }

    fn remove_slot(&mut self, idx: usize) -> Option<CachedDirFd> {
        self.detach(idx);
        let node = self.slots.get_mut(idx).and_then(Option::take);
        if let Some(ref entry) = node {
            self.index.remove(&entry.key);
            self.free_slots.push(idx);
        }
        node
    }

    fn evict_lru(&mut self) -> bool {
        let Some(tail_idx) = self.tail else {
            return false;
        };
        self.remove_slot(tail_idx);
        note_dir_fd_eviction();
        true
    }

    fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
    }

    fn insert(&mut self, rel: Vec<u8>, fd: OwnedFd) {
        if let Some(&idx) = self.index.get(&rel) {
            if let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) {
                entry.fd = fd;
                entry.exact_spelling_verified = false;
            }
            self.promote(idx);
            return;
        }
        while self.index.len() >= self.cap {
            if !self.evict_lru() {
                break;
            }
        }
        let node = CachedDirFd {
            key: rel.clone(),
            fd,
            exact_spelling_verified: false,
            prev: None,
            next: None,
        };
        let idx = if let Some(free) = self.free_slots.pop() {
            if let Some(slot) = self.slots.get_mut(free) {
                *slot = Some(node);
                free
            } else {
                let idx = self.slots.len();
                self.slots.push(Some(node));
                idx
            }
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(node));
            idx
        };
        self.index.insert(rel, idx);
        self.attach_head(idx);
    }

    /// Returns whether `dir` is currently cached with exact on-disk spelling
    /// verified, promoting the entry to MRU on hit.
    pub(super) fn is_exact_verified(&mut self, dir: &[u8]) -> bool {
        if dir.is_empty() {
            return true;
        }
        let Some(&idx) = self.index.get(dir) else {
            return false;
        };
        if self
            .slots
            .get(idx)
            .and_then(Option::as_ref)
            .is_some_and(|e| e.exact_spelling_verified)
        {
            self.promote(idx);
            return true;
        }
        false
    }

    /// Marks an already-cached directory entry as having verified exact
    /// on-disk spelling. No-op if `dir` is empty or not cached (for example,
    /// non-Linux `DirLookup::SearchOnly` directories that hold no cached FD).
    pub(super) fn mark_exact_verified(&mut self, dir: &[u8]) {
        if dir.is_empty() {
            return;
        }
        let Some(&idx) = self.index.get(dir) else {
            return;
        };
        if let Some(entry) = self.slots.get_mut(idx).and_then(Option::as_mut) {
            entry.exact_spelling_verified = true;
        }
        self.promote(idx);
    }

    /// Invalidates `rel` and every cached descendant directory below it,
    /// evicting folded aliases and descendants when `folding.any()` is true.
    pub(super) fn invalidate(&mut self, rel: &[u8], folding: NameFolding) {
        if rel.is_empty() {
            self.clear();
            return;
        }
        let to_remove: Vec<usize> = if !folding.any() {
            self.index
                .iter()
                .filter(|(k, _)| k.as_slice() == rel || is_below(k, rel))
                .map(|(_, &idx)| idx)
                .collect()
        } else {
            let rel_key = folding.key(rel);
            self.index
                .iter()
                .filter(|(k, _)| {
                    let key = folding.key(k);
                    key == rel_key || is_below(&key, &rel_key)
                })
                .map(|(_, &idx)| idx)
                .collect()
        };
        for idx in to_remove {
            self.remove_slot(idx);
        }
    }

    fn shrink_for_fd_pressure(&mut self, protect_rel: &[u8]) -> bool {
        let len = self.index.len();
        if len == 0 {
            return false;
        }
        // If the only cached entry is the parent FD we need for the retry,
        // evicting it would prevent retrying `openat` against that parent.
        if len == 1 && !protect_rel.is_empty() && self.index.contains_key(protect_rel) {
            return false;
        }
        let to_evict = (len / 2).max(1);
        let mut evicted = 0usize;
        for _ in 0..to_evict {
            if !self.evict_lru() {
                break;
            }
            evicted = evicted.saturating_add(1);
        }
        if evicted == 0 {
            return false;
        }
        self.cap = self.index.len().max(1);
        true
    }

    fn open_component_once(
        &self,
        parent_rel: &[u8],
        comp_os: &OsStr,
        flags: OFlags,
    ) -> Option<Result<OwnedFd, Errno>> {
        let parent_fd = if parent_rel.is_empty() {
            self.root_fd.as_fd()
        } else {
            let &idx = self.index.get(parent_rel)?;
            self.slots.get(idx).and_then(Option::as_ref)?.fd.as_fd()
        };
        #[cfg(test)]
        if let Some(err) = checkout_probe::take_next_dir_open_errno() {
            return Some(Err(err));
        }
        Some(openat(parent_fd, comp_os, flags, FsMode::empty()))
    }

    fn open_component_with_retry(
        &mut self,
        parent_rel: &[u8],
        comp_os: &OsStr,
        flags: OFlags,
    ) -> Option<Result<OwnedFd, Errno>> {
        match self.open_component_once(parent_rel, comp_os, flags)? {
            Err(e @ (Errno::MFILE | Errno::NFILE)) => {
                if !self.shrink_for_fd_pressure(parent_rel) {
                    return Some(Err(e));
                }
                self.open_component_once(parent_rel, comp_os, flags)
            }
            res => Some(res),
        }
    }

    /// Resolves `dir` (`b""` for the working-copy root) to a verified real
    /// directory FD, opening only components not already cached.
    pub(super) fn resolve(&mut self, root: &Path, dir: &[u8]) -> Result<DirLookup<'_>, CliError> {
        if dir.is_empty() {
            return Ok(DirLookup::Dir(self.root_fd.as_fd()));
        }
        if let Some(&idx) = self.index.get(dir) {
            self.promote(idx);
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
                if let Some(&slot_idx) = self.index.get(*pref) {
                    self.promote(slot_idx);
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
                let Some(opened) = self.open_component_with_retry(
                    parent_rel,
                    comp_os,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                ) else {
                    return Ok(DirLookup::Absent);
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
                            let Some(path_opened) = self.open_component_with_retry(
                                parent_rel,
                                comp_os,
                                OFlags::PATH
                                    | OFlags::DIRECTORY
                                    | OFlags::NOFOLLOW
                                    | OFlags::CLOEXEC,
                            ) else {
                                return Ok(DirLookup::Absent);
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
                                    return Err(io_err(
                                        &abs_path_or_root(root, cur_rel),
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
                                    let Some(&idx) = self.index.get(parent_rel) else {
                                        return Ok(DirLookup::Absent);
                                    };
                                    let Some(entry) = self.slots.get(idx).and_then(Option::as_ref)
                                    else {
                                        return Ok(DirLookup::Absent);
                                    };
                                    entry.fd.as_fd()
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
                                    return Err(io_err(
                                        &abs_path_or_root(root, cur_rel),
                                        io::Error::from(e),
                                    ));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        return Err(io_err(&abs_path_or_root(root, cur_rel), io::Error::from(e)));
                    }
                }
            }
        }

        match self
            .index
            .get(dir)
            .and_then(|&idx| self.slots.get(idx).and_then(Option::as_ref))
        {
            Some(entry) => Ok(DirLookup::Dir(entry.fd.as_fd())),
            None => Ok(DirLookup::Absent),
        }
    }
}

/// Portable per-checkout ancestor verification cache for non-Unix targets.
#[cfg(any(not(unix), test))]
#[derive(Default)]
pub(super) struct DirCache {
    verified: HashSet<Vec<u8>>,
}

#[cfg(any(not(unix), test))]
impl DirCache {
    pub(super) fn is_verified(&self, dir: &[u8]) -> bool {
        dir.is_empty() || self.verified.contains(dir)
    }

    pub(super) fn mark_verified(&mut self, dir: &[u8]) {
        if !dir.is_empty() {
            self.verified.insert(dir.to_vec());
        }
    }

    pub(super) fn invalidate(&mut self, rel: &[u8], folding: NameFolding) {
        if rel.is_empty() {
            self.verified.clear();
            return;
        }
        if !folding.any() {
            self.verified
                .retain(|k| k.as_slice() != rel && !is_below(k, rel));
            return;
        }
        let rel_key = folding.key(rel);
        self.verified.retain(|k| {
            let key = folding.key(k);
            key != rel_key && !is_below(&key, &rel_key)
        });
    }
}
