//! Lightweight in-memory uncompressed-length probes on [`PackCache`].

use std::sync::atomic::Ordering;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

use super::PackCache;

impl PackCache {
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
