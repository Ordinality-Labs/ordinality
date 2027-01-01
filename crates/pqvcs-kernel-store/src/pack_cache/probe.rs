//! Lightweight in-memory probes and miss-deduplicated lookups on [`PackCache`].

use std::sync::atomic::Ordering;
use std::sync::Arc;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

use super::merged_index::MergedPackSnapshot;
use super::{LookupMatch, PackCache, PackIndexSnapshot, RefreshMode};

/// Outcome of a cached pack-index membership check prior to loose-file fallback.
pub(crate) enum CachedContains {
    Hit,
    Miss(Option<PackIndexSnapshot>),
}

impl PackCache {
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn merged_probe_count(&self) -> usize {
        self.merged_probes.load(Ordering::Relaxed)
    }

    /// Checks whether `id` exists in fresh cached pack indexes without calling
    /// `read_dir_stamp` or forcing a directory rescan on a miss, returning the
    /// already-probed snapshot on a miss so a subsequent fallback check can
    /// skip re-searching the same immutable merged index.
    pub(crate) fn contains_cached_checked(
        &self,
        id: &ObjectId,
    ) -> Result<CachedContains, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();
        if index_state.initialized && index_state.cached_generation == current_gen {
            if index_state.merged.contains(id) {
                return Ok(CachedContains::Hit);
            }
            return Ok(CachedContains::Miss(Some(PackIndexSnapshot {
                merged: Arc::clone(&index_state.merged),
            })));
        }
        if current_gen == 0 {
            return Ok(CachedContains::Miss(None));
        }
        if self.lookup_hit(id, false)?.is_some() {
            return Ok(CachedContains::Hit);
        }
        let updated = self.current_index_state();
        Ok(CachedContains::Miss(updated.initialized.then(|| {
            PackIndexSnapshot {
                merged: Arc::clone(&updated.merged),
            }
        })))
    }

    /// Refreshes the pack cache if `packs_dir` metadata or generation changed
    /// since `checked` was probed, only re-searching the merged index when the
    /// active merged snapshot differs from `checked`.
    pub(crate) fn contains_after_miss(
        &self,
        id: &ObjectId,
        checked: Option<&PackIndexSnapshot>,
    ) -> Result<bool, KernelError> {
        Ok(self
            .lookup_hit_after_miss(id, checked.map(|snapshot| &snapshot.merged), false)?
            .is_some())
    }

    pub(super) fn lookup_hit_after_miss(
        &self,
        id: &ObjectId,
        checked_merged: Option<&Arc<MergedPackSnapshot>>,
        rescan_on_miss: bool,
    ) -> Result<Option<LookupMatch>, KernelError> {
        let Some(current_stamp) = self.read_dir_stamp()? else {
            self.clear_if_nonempty();
            return Ok(None);
        };
        let current_gen = self.generation.load(Ordering::Acquire);
        let observed_epoch = self.rescan_epoch.load(Ordering::Acquire);
        let index_state = self.current_index_state();

        if index_state.is_fresh(current_stamp, current_gen) {
            let already_checked =
                checked_merged.is_some_and(|checked| Arc::ptr_eq(checked, &index_state.merged));
            if !already_checked && let Some((slot, hit)) = index_state.lookup(id) {
                return Ok(Some(LookupMatch {
                    state: index_state,
                    slot,
                    hit,
                }));
            }
            if !rescan_on_miss || index_state.last_rescanned == Some((current_stamp, current_gen)) {
                return Ok(None);
            }
            // On a `get` miss when directory metadata appears unchanged, rescan once per
            // timestamp tick in case an external writer published a pack within the same tick.
            let changed = self.refresh_incremental(
                current_stamp,
                current_gen,
                RefreshMode::ForceRescan {
                    observed_epoch,
                    observed_state: &index_state,
                },
            )?;
            if changed {
                let updated = self.current_index_state();
                if !checked_merged.is_some_and(|checked| Arc::ptr_eq(checked, &updated.merged)) {
                    return Ok(updated.lookup(id).map(|(slot, hit)| LookupMatch {
                        state: updated,
                        slot,
                        hit,
                    }));
                }
            }
            return Ok(None);
        }

        self.refresh_incremental(current_stamp, current_gen, RefreshMode::Incremental)?;
        let updated = self.current_index_state();
        if checked_merged.is_some_and(|checked| Arc::ptr_eq(checked, &updated.merged)) {
            return Ok(None);
        }
        Ok(updated.lookup(id).map(|(slot, hit)| LookupMatch {
            state: updated,
            slot,
            hit,
        }))
    }

    /// Returns the uncompressed byte length recorded for `id` in fresh cached
    /// pack indexes without opening any `.pack` file, calling `read_dir_stamp`,
    /// or forcing a directory rescan on a miss.
    pub(crate) fn lookup_uncompressed_len_cached(
        &self,
        id: &ObjectId,
    ) -> Result<Option<u32>, KernelError> {
        let current_gen = self.generation.load(Ordering::Acquire);
        let index_state = self.current_index_state();
        if index_state.initialized && index_state.cached_generation == current_gen {
            return Ok(index_state.merged.lookup_uncompressed_len(id));
        }
        if current_gen == 0 {
            return Ok(None);
        }
        Ok(self
            .lookup_hit(id, false)?
            .map(|m| m.hit.uncompressed_len()))
    }

    /// Returns the uncompressed byte length recorded for `id` in published pack
    /// indexes (rescanning on miss if needed) without opening any `.pack` file.
    pub(crate) fn lookup_uncompressed_len(
        &self,
        id: &ObjectId,
    ) -> Result<Option<u32>, KernelError> {
        Ok(self.lookup_hit(id, true)?.map(|m| m.hit.uncompressed_len()))
    }
}
