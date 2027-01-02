use std::cell::Cell;

#[cfg(unix)]
use rustix::io::Errno;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::wc::checkout) struct Counts {
    pub(in crate::wc::checkout) ancestor_lookups: u64,
    pub(in crate::wc::checkout) file_reads: u64,
    pub(in crate::wc::checkout) recheck_hits: u64,
    pub(in crate::wc::checkout) dir_fd_evictions: u64,
    pub(in crate::wc::checkout) dir_fd_drops: u64,
    pub(in crate::wc::checkout) settled_prepass_hits: u64,
    pub(in crate::wc::checkout) dir_cache_invalidations: u64,
    pub(in crate::wc::checkout) blob_handoff_hits: u64,
    pub(in crate::wc::checkout) blob_handoff_misses: u64,
    pub(in crate::wc::checkout) blob_cache_peak_bytes: usize,
    pub(in crate::wc::checkout) plan_runs: u64,
    pub(in crate::wc::checkout) staged_file_fstats: u64,
    pub(in crate::wc::checkout) unix_set_record_captured_hits: u64,
    pub(in crate::wc::checkout) unix_set_record_stats: u64,
    pub(in crate::wc::checkout) windows_set_record_captured_hits: u64,
    pub(in crate::wc::checkout) windows_set_record_path_opens: u64,
    pub(in crate::wc::checkout) windows_inspect_read_opens: u64,
    pub(in crate::wc::checkout) windows_inspect_metadata_opens: u64,
    pub(in crate::wc::checkout) step5_prune_tree_lookups: u64,
    pub(in crate::wc::checkout) no_replace_rename_hits: u64,
    pub(in crate::wc::checkout) no_replace_rename_fallbacks: u64,
    pub(in crate::wc::checkout) recheck_inspects: u64,
    pub(in crate::wc::checkout) recheck_batch_allocs: u64,
}

thread_local! {
    static ANCESTOR_LOOKUPS: Cell<u64> = const { Cell::new(0) };
    static FILE_READS: Cell<u64> = const { Cell::new(0) };
    static RECHECK_HITS: Cell<u64> = const { Cell::new(0) };
    static DIR_FD_EVICTIONS: Cell<u64> = const { Cell::new(0) };
    static DIR_FD_DROPS: Cell<u64> = const { Cell::new(0) };
    static SETTLED_PREPASS_HITS: Cell<u64> = const { Cell::new(0) };
    static DIR_CACHE_INVALIDATIONS: Cell<u64> = const { Cell::new(0) };
    static BLOB_HANDOFF_HITS: Cell<u64> = const { Cell::new(0) };
    static BLOB_HANDOFF_MISSES: Cell<u64> = const { Cell::new(0) };
    static BLOB_CACHE_PEAK_BYTES: Cell<usize> = const { Cell::new(0) };
    static PLAN_RUNS: Cell<u64> = const { Cell::new(0) };
    static STAGED_FILE_FSTATS: Cell<u64> = const { Cell::new(0) };
    static UNIX_SET_RECORD_CAPTURED_HITS: Cell<u64> = const { Cell::new(0) };
    static UNIX_SET_RECORD_STATS: Cell<u64> = const { Cell::new(0) };
    static WINDOWS_SET_RECORD_CAPTURED_HITS: Cell<u64> = const { Cell::new(0) };
    static WINDOWS_SET_RECORD_PATH_OPENS: Cell<u64> = const { Cell::new(0) };
    static WINDOWS_INSPECT_READ_OPENS: Cell<u64> = const { Cell::new(0) };
    static WINDOWS_INSPECT_METADATA_OPENS: Cell<u64> = const { Cell::new(0) };
    static STEP5_PRUNE_TREE_LOOKUPS: Cell<u64> = const { Cell::new(0) };
    static NO_REPLACE_RENAME_HITS: Cell<u64> = const { Cell::new(0) };
    static NO_REPLACE_RENAME_FALLBACKS: Cell<u64> = const { Cell::new(0) };
    static RECHECK_INSPECTS: Cell<u64> = const { Cell::new(0) };
    static RECHECK_BATCH_ALLOCS: Cell<u64> = const { Cell::new(0) };
    static BLOB_BUDGET_OVERRIDE: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    #[cfg(unix)]
    static DIR_FD_CAP_OVERRIDE: Cell<Option<usize>> = const { Cell::new(None) };
    #[cfg(unix)]
    static NEXT_DIR_OPEN_ERRNO: Cell<Option<Errno>> = const { Cell::new(None) };
    #[cfg(any(unix, windows))]
    static NOW_NS_OFFSET: Cell<u64> = const { Cell::new(0) };
    #[cfg(any(unix, windows))]
    static NOW_NS_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
}

#[cfg(any(unix, windows))]
pub(in crate::wc::checkout) struct NowNsOffsetGuard(u64);

#[cfg(any(unix, windows))]
impl Drop for NowNsOffsetGuard {
    fn drop(&mut self) {
        NOW_NS_OFFSET.with(|c| c.set(self.0));
    }
}

#[cfg(any(unix, windows))]
pub(in crate::wc::checkout) struct NowNsOverrideGuard(Option<u64>);

#[cfg(any(unix, windows))]
impl Drop for NowNsOverrideGuard {
    fn drop(&mut self) {
        NOW_NS_OVERRIDE.with(|c| c.set(self.0));
    }
}

pub(in crate::wc::checkout) fn reset() {
    ANCESTOR_LOOKUPS.with(|c| c.set(0));
    FILE_READS.with(|c| c.set(0));
    RECHECK_HITS.with(|c| c.set(0));
    DIR_FD_EVICTIONS.with(|c| c.set(0));
    DIR_FD_DROPS.with(|c| c.set(0));
    SETTLED_PREPASS_HITS.with(|c| c.set(0));
    DIR_CACHE_INVALIDATIONS.with(|c| c.set(0));
    BLOB_HANDOFF_HITS.with(|c| c.set(0));
    BLOB_HANDOFF_MISSES.with(|c| c.set(0));
    BLOB_CACHE_PEAK_BYTES.with(|c| c.set(0));
    PLAN_RUNS.with(|c| c.set(0));
    #[cfg(unix)]
    NEXT_DIR_OPEN_ERRNO.with(|c| c.set(None));
    STAGED_FILE_FSTATS.with(|c| c.set(0));
    UNIX_SET_RECORD_CAPTURED_HITS.with(|c| c.set(0));
    UNIX_SET_RECORD_STATS.with(|c| c.set(0));
    WINDOWS_SET_RECORD_CAPTURED_HITS.with(|c| c.set(0));
    WINDOWS_SET_RECORD_PATH_OPENS.with(|c| c.set(0));
    WINDOWS_INSPECT_READ_OPENS.with(|c| c.set(0));
    WINDOWS_INSPECT_METADATA_OPENS.with(|c| c.set(0));
    STEP5_PRUNE_TREE_LOOKUPS.with(|c| c.set(0));
    NO_REPLACE_RENAME_HITS.with(|c| c.set(0));
    NO_REPLACE_RENAME_FALLBACKS.with(|c| c.set(0));
    RECHECK_INSPECTS.with(|c| c.set(0));
    RECHECK_BATCH_ALLOCS.with(|c| c.set(0));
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

#[cfg(unix)]
impl Drop for super::super::CachedDirFd {
    fn drop(&mut self) {
        DIR_FD_DROPS.with(|c| c.set(c.get().saturating_add(1)));
    }
}

#[cfg(unix)]
impl super::super::DirFdCache {
    pub(in crate::wc::checkout) fn live_slot_count(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }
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

pub(in crate::wc::checkout) fn note_plan_run() {
    PLAN_RUNS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(in crate::wc::checkout) fn note_step5_prune_tree_lookup() {
    STEP5_PRUNE_TREE_LOOKUPS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(target_os = "linux")]
pub(in crate::wc::checkout) fn note_staged_file_fstat() {
    STAGED_FILE_FSTATS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(unix)]
pub(in crate::wc::checkout) fn note_unix_set_record_captured_hit() {
    UNIX_SET_RECORD_CAPTURED_HITS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(unix)]
pub(in crate::wc::checkout) fn note_unix_set_record_stat() {
    UNIX_SET_RECORD_STATS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(windows)]
pub(in crate::wc::checkout) fn note_windows_set_record_captured_hit() {
    WINDOWS_SET_RECORD_CAPTURED_HITS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(windows)]
pub(in crate::wc::checkout) fn note_windows_set_record_path_open() {
    WINDOWS_SET_RECORD_PATH_OPENS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(windows)]
pub(in crate::wc::checkout) fn note_windows_inspect_read_open() {
    WINDOWS_INSPECT_READ_OPENS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(windows)]
pub(in crate::wc::checkout) fn note_windows_inspect_metadata_open() {
    WINDOWS_INSPECT_METADATA_OPENS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(in crate::wc::checkout) fn note_no_replace_rename_hit() {
    NO_REPLACE_RENAME_HITS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(in crate::wc::checkout) fn note_no_replace_rename_fallback() {
    NO_REPLACE_RENAME_FALLBACKS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(in crate::wc::checkout) fn note_recheck_inspect() {
    RECHECK_INSPECTS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(in crate::wc::checkout) fn note_recheck_batch_alloc() {
    RECHECK_BATCH_ALLOCS.with(|c| c.set(c.get().saturating_add(1)));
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
pub(in crate::wc::checkout) fn set_next_dir_open_errno(err: Option<Errno>) {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.set(err));
}

#[cfg(unix)]
pub(in crate::wc::checkout::dir_cache) fn take_next_dir_open_errno() -> Option<Errno> {
    NEXT_DIR_OPEN_ERRNO.with(|c| c.replace(None))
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
pub(in crate::wc::checkout::dir_cache) fn now_ns_offset() -> u64 {
    NOW_NS_OFFSET.with(Cell::get)
}

#[cfg(any(unix, windows))]
pub(in crate::wc::checkout) fn set_now_ns_override(override_ns: Option<u64>) -> NowNsOverrideGuard {
    let prev = NOW_NS_OVERRIDE.with(|c| {
        let old = c.get();
        c.set(override_ns);
        old
    });
    NowNsOverrideGuard(prev)
}

#[cfg(windows)]
pub(in crate::wc::checkout) fn with_now_ns_override<R>(
    override_ns: Option<u64>,
    f: impl FnOnce() -> R,
) -> R {
    let _guard = set_now_ns_override(override_ns);
    f()
}

#[cfg(any(unix, windows))]
pub(in crate::wc::checkout::dir_cache) fn now_ns_override() -> Option<u64> {
    NOW_NS_OVERRIDE.with(Cell::get)
}

pub(in crate::wc::checkout) fn counts() -> Counts {
    Counts {
        ancestor_lookups: ANCESTOR_LOOKUPS.with(Cell::get),
        file_reads: FILE_READS.with(Cell::get),
        recheck_hits: RECHECK_HITS.with(Cell::get),
        dir_fd_evictions: DIR_FD_EVICTIONS.with(Cell::get),
        dir_fd_drops: DIR_FD_DROPS.with(Cell::get),
        settled_prepass_hits: SETTLED_PREPASS_HITS.with(Cell::get),
        dir_cache_invalidations: DIR_CACHE_INVALIDATIONS.with(Cell::get),
        blob_handoff_hits: BLOB_HANDOFF_HITS.with(Cell::get),
        blob_handoff_misses: BLOB_HANDOFF_MISSES.with(Cell::get),
        blob_cache_peak_bytes: BLOB_CACHE_PEAK_BYTES.with(Cell::get),
        plan_runs: PLAN_RUNS.with(Cell::get),
        staged_file_fstats: STAGED_FILE_FSTATS.with(Cell::get),
        unix_set_record_captured_hits: UNIX_SET_RECORD_CAPTURED_HITS.with(Cell::get),
        unix_set_record_stats: UNIX_SET_RECORD_STATS.with(Cell::get),
        windows_set_record_captured_hits: WINDOWS_SET_RECORD_CAPTURED_HITS.with(Cell::get),
        windows_set_record_path_opens: WINDOWS_SET_RECORD_PATH_OPENS.with(Cell::get),
        windows_inspect_read_opens: WINDOWS_INSPECT_READ_OPENS.with(Cell::get),
        windows_inspect_metadata_opens: WINDOWS_INSPECT_METADATA_OPENS.with(Cell::get),
        step5_prune_tree_lookups: STEP5_PRUNE_TREE_LOOKUPS.with(Cell::get),
        no_replace_rename_hits: NO_REPLACE_RENAME_HITS.with(Cell::get),
        no_replace_rename_fallbacks: NO_REPLACE_RENAME_FALLBACKS.with(Cell::get),
        recheck_inspects: RECHECK_INSPECTS.with(Cell::get),
        recheck_batch_allocs: RECHECK_BATCH_ALLOCS.with(Cell::get),
    }
}
