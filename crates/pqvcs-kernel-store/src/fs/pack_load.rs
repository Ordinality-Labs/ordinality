//! Bounded-chunk parallel batch loader for `FsStore::pack_prepared_objects`.

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{
    try_map_parallel, try_map_parallel_with_bytes, PreparedObject, PARALLEL_MIN_BYTES,
};

use super::FsStore;
use crate::pack::{self, PackSummary};

/// Maximum number of uncached objects fetched in a single parallel batch.
const PACK_LOAD_MAX_BATCH: usize = 32;
/// Target total payload bytes per parallel prefetch batch (2 MiB, bounded well
/// below `MAX_IN_FLIGHT_BYTES` = 16 MiB).
const PACK_LOAD_TARGET_BATCH_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn pack_prepared_objects_batched(
    store: &FsStore,
    prepared: Vec<PreparedObject>,
    remaining_ids: &[ObjectId],
) -> Result<PackSummary, KernelError> {
    let mut target_ids: Vec<ObjectId> =
        Vec::with_capacity(prepared.len().saturating_add(remaining_ids.len()));
    target_ids.extend(remaining_ids.iter().cloned());
    let mut prepared_map: HashMap<ObjectId, Vec<u8>> = HashMap::with_capacity(prepared.len());
    for obj in prepared {
        if obj.id().alg() != store.alg {
            return Err(KernelError::InvalidParams(
                "packfile objects must share one hash algorithm",
            ));
        }
        let (id, bytes) = obj.into_parts();
        target_ids.push(id.clone());
        prepared_map.entry(id).or_insert(bytes);
    }

    if target_ids.is_empty() {
        return Err(KernelError::InvalidParams("cannot write an empty packfile"));
    }
    for id in &target_ids {
        if id.alg() != store.alg {
            return Err(KernelError::InvalidParams(
                "packfile objects must share one hash algorithm",
            ));
        }
    }
    let mut seen_ids = HashSet::with_capacity(target_ids.len());
    target_ids.retain(|id| seen_ids.insert(id.clone()));

    let uncached_ids: Vec<ObjectId> = target_ids
        .iter()
        .filter(|id| !prepared_map.contains_key(*id))
        .cloned()
        .collect();
    let pack_snapshot = store.pack_cache.read_snapshot()?;
    let mut uncached_cursor: usize = 0;
    let mut prefetched: VecDeque<(ObjectId, Vec<u8>)> = VecDeque::new();
    let mut avg_bytes: Option<usize> = None;

    let summary = pack::write_pack_stream(&store.packs_dir(), store.alg, target_ids, |id| {
        if let Some(bytes) = prepared_map.remove(id) {
            return Ok(bytes);
        }
        if let Some((front_id, bytes)) = prefetched.pop_front() {
            if front_id == *id {
                return Ok(bytes);
            }
            prefetched.clear();
        }
        if uncached_ids.get(uncached_cursor) == Some(id) {
            let Some(avg) = avg_bytes else {
                let bytes = store.get_with_snapshot(id, &pack_snapshot)?;
                avg_bytes = Some(bytes.len().max(1));
                uncached_cursor = uncached_cursor.saturating_add(1);
                return Ok(bytes);
            };
            let batch_len = PACK_LOAD_TARGET_BATCH_BYTES
                .checked_div(avg.max(1))
                .unwrap_or(1)
                .clamp(1, PACK_LOAD_MAX_BATCH);
            let end = uncached_cursor
                .saturating_add(batch_len)
                .min(uncached_ids.len());
            let slice = uncached_ids.get(uncached_cursor..end).unwrap_or(&[]);
            let fetch = |obj_id: &ObjectId| store.get_with_snapshot(obj_id, &pack_snapshot);
            let est_bytes = avg.saturating_mul(slice.len());
            let loaded = if slice.len() <= 1 {
                slice.iter().map(fetch).collect::<Result<Vec<_>, _>>()?
            } else if est_bytes >= PARALLEL_MIN_BYTES {
                try_map_parallel_with_bytes(slice, est_bytes, fetch)?
            } else {
                try_map_parallel(slice, fetch)?
            };
            let total_batch_bytes = loaded
                .iter()
                .fold(0usize, |acc, b| acc.saturating_add(b.len()));
            avg_bytes = Some(
                total_batch_bytes
                    .checked_div(loaded.len())
                    .unwrap_or(1)
                    .max(1),
            );
            uncached_cursor = end;
            let mut pairs = slice.iter().cloned().zip(loaded);
            if let Some((_, first_bytes)) = pairs.next() {
                prefetched.extend(pairs);
                return Ok(first_bytes);
            }
        }
        store.get_with_snapshot(id, &pack_snapshot)
    })?;
    store.pack_cache.notify_pack_published();
    Ok(summary)
}
