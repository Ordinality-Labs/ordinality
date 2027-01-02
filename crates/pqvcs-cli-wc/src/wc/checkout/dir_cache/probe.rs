//! Checkout test-probe counters and instrumentation helpers.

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

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_plan_run() {
    checkout_probe::note_plan_run();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_plan_run() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_step5_prune_tree_lookup() {
    checkout_probe::note_step5_prune_tree_lookup();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_step5_prune_tree_lookup() {}

#[cfg(all(test, target_os = "linux"))]
#[inline]
pub(in crate::wc::checkout) fn note_staged_file_fstat() {
    checkout_probe::note_staged_file_fstat();
}

#[cfg(all(not(test), target_os = "linux"))]
#[inline]
pub(in crate::wc::checkout) fn note_staged_file_fstat() {}

#[cfg(all(test, unix))]
#[inline]
pub(in crate::wc::checkout) fn note_unix_set_record_captured_hit() {
    checkout_probe::note_unix_set_record_captured_hit();
}

#[cfg(all(not(test), unix))]
#[inline]
pub(in crate::wc::checkout) fn note_unix_set_record_captured_hit() {}

#[cfg(all(test, unix))]
#[inline]
pub(in crate::wc::checkout) fn note_unix_set_record_stat() {
    checkout_probe::note_unix_set_record_stat();
}

#[cfg(all(not(test), unix))]
#[inline]
pub(in crate::wc::checkout) fn note_unix_set_record_stat() {}

#[cfg(all(test, windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_set_record_captured_hit() {
    checkout_probe::note_windows_set_record_captured_hit();
}

#[cfg(all(not(test), windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_set_record_captured_hit() {}

#[cfg(all(test, windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_set_record_path_open() {
    checkout_probe::note_windows_set_record_path_open();
}

#[cfg(all(not(test), windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_set_record_path_open() {}

#[cfg(all(test, windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_inspect_read_open() {
    checkout_probe::note_windows_inspect_read_open();
}

#[cfg(all(not(test), windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_inspect_read_open() {}

#[cfg(all(test, windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_inspect_metadata_open() {
    checkout_probe::note_windows_inspect_metadata_open();
}

#[cfg(all(not(test), windows))]
#[inline]
pub(in crate::wc::checkout) fn note_windows_inspect_metadata_open() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_no_replace_rename_hit() {
    checkout_probe::note_no_replace_rename_hit();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_no_replace_rename_hit() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_no_replace_rename_fallback() {
    checkout_probe::note_no_replace_rename_fallback();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_no_replace_rename_fallback() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_inspect() {
    checkout_probe::note_recheck_inspect();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_inspect() {}

#[cfg(test)]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_batch_alloc() {
    checkout_probe::note_recheck_batch_alloc();
}

#[cfg(not(test))]
#[inline]
pub(in crate::wc::checkout) fn note_recheck_batch_alloc() {}

#[cfg(test)]
pub(in crate::wc::checkout) fn configured_blob_cache_budget() -> (usize, usize) {
    checkout_probe::blob_cache_budget().unwrap_or((
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    ))
}

#[cfg(not(test))]
pub(in crate::wc::checkout) fn configured_blob_cache_budget() -> (usize, usize) {
    (
        crate::wc::tree::DEFAULT_BLOB_CACHE_BUDGET,
        crate::wc::tree::DEFAULT_MAX_CACHED_BLOB_BYTES,
    )
}

#[cfg(test)]
pub(in crate::wc::checkout) mod checkout_probe;
