//! Three-phase direct packfile staging with parallel existence and corrupt-loose probes.

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::try_map_parallel;

use super::super::super::pack::{PayloadBytes, StreamingPackWriter};
use super::super::batch::FsStoreBatch;
use super::super::{existing_loose_object_is_valid, FsStore};
use super::{
    compress_and_emit_pack_items, drain_mem_staged, encode_and_emit_chunk, register_in_flight,
};

/// Streams a batch of `(ObjectId, &[u8])` items directly into the batch's
/// [`StreamingPackWriter`] in bounded `<= 16 MiB` parallel-compressed chunks.
///
/// Any object whose on-disk loose file is corrupt is routed to loose staging so
/// corrupt loose copies are repaired on disk.
pub(in crate::fs) fn stage_direct_pack_slice(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    items: &[(ObjectId, &[u8])],
) -> Result<(), KernelError> {
    stage_direct_pack_iter(
        batch,
        store,
        items.len(),
        items
            .iter()
            .map(|&(ref id, bytes)| (id.clone(), DirectPackBytes::Borrowed(bytes))),
        None,
    )
}

/// Streams a batch of owned `(ObjectId, PayloadBytes)` items directly into the
/// batch's [`StreamingPackWriter`] without copying payload buffers.
pub(in crate::fs) fn stage_direct_pack_payloads(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    items: Vec<(ObjectId, PayloadBytes)>,
    reclaim: Option<&mut Vec<Vec<u8>>>,
) -> Result<(), KernelError> {
    let len = items.len();
    stage_direct_pack_iter(
        batch,
        store,
        len,
        items
            .into_iter()
            .map(|(id, bytes)| (id, DirectPackBytes::Payload(bytes))),
        reclaim,
    )
}

enum DirectPackBytes<'a> {
    Borrowed(&'a [u8]),
    Payload(PayloadBytes),
}

impl DirectPackBytes<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Payload(bytes) => bytes.as_slice(),
        }
    }

    fn into_payload(self) -> PayloadBytes {
        match self {
            Self::Borrowed(bytes) => PayloadBytes::Shared(Arc::from(bytes)),
            Self::Payload(bytes) => bytes,
        }
    }

    fn reclaim_if_requested(self, reclaim: Option<&mut Vec<Vec<u8>>>) {
        if let Self::Payload(payload) = self {
            payload.reclaim_if_requested(reclaim);
        }
    }
}

#[derive(Clone, Copy)]
enum DirStatus {
    Known,
    Missing,
    Unknown,
}

struct PendingStageItem<'a> {
    id: ObjectId,
    bytes: DirectPackBytes<'a>,
    target: PathBuf,
    dir: PathBuf,
    dir_status: DirStatus,
}

enum StageProbeAction {
    Skip,
    RepairLoose,
    Pack,
}

struct StageProbeResult {
    action: StageProbeAction,
    discovered_dir: Option<(PathBuf, bool)>,
}

fn stage_direct_pack_iter<'a>(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    capacity: usize,
    items: impl Iterator<Item = (ObjectId, DirectPackBytes<'a>)>,
    mut reclaim: Option<&mut Vec<Vec<u8>>>,
) -> Result<(), KernelError> {
    // Phase 1: Deduplicate `seen_in_call`, compute paths outside the lock,
    // then run one lock pass to filter already-staged items and read caches.
    let mut seen_in_call: HashSet<ObjectId> = HashSet::with_capacity(capacity);
    let mut candidates: Vec<(ObjectId, DirectPackBytes<'a>, PathBuf, PathBuf)> =
        Vec::with_capacity(capacity);
    for (id, bytes) in items {
        if !seen_in_call.insert(id.clone()) {
            bytes.reclaim_if_requested(reclaim.as_deref_mut());
            continue;
        }
        let target = store.object_path(&id);
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();
        candidates.push((id, bytes, target, dir));
    }

    if candidates.is_empty() {
        return Ok(());
    }

    let mut pending: Vec<PendingStageItem<'a>> = Vec::with_capacity(candidates.len());
    let cached_snapshot = {
        let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        for (id, bytes, target, dir) in candidates {
            if state.contains_staged_or_packed(&id) {
                bytes.reclaim_if_requested(reclaim.as_deref_mut());
                continue;
            }
            let dir_status = if state.known_dirs.contains(&dir) {
                DirStatus::Known
            } else if state.missing_dirs.contains(&dir) {
                DirStatus::Missing
            } else {
                DirStatus::Unknown
            };
            pending.push(PendingStageItem {
                id,
                bytes,
                target,
                dir,
                dir_status,
            });
        }
        state.pack_snapshot.clone()
    };

    if pending.is_empty() {
        return Ok(());
    }

    // Phase 2: Lock-free parallel pass to check loose files (including corrupt
    // loose detection) and `pack_snapshot`.
    let (pack_snapshot, loaded_snapshot) = match cached_snapshot {
        Some(snapshot) => (snapshot, false),
        None => (store.pack_index_snapshot()?, true),
    };

    let probe_results = try_map_parallel(&pending, |item| {
        let (dir_existed, discovered_dir) = match item.dir_status {
            DirStatus::Known => (true, None),
            DirStatus::Missing => (false, None),
            DirStatus::Unknown => {
                let exists = item.dir.try_exists()?;
                (exists, Some((item.dir.clone(), exists)))
            }
        };

        if dir_existed && item.target.try_exists()? {
            if existing_loose_object_is_valid(&item.target, &item.id)? {
                return Ok(StageProbeResult {
                    action: StageProbeAction::Skip,
                    discovered_dir,
                });
            }
            return Ok(StageProbeResult {
                action: StageProbeAction::RepairLoose,
                discovered_dir,
            });
        }

        if pack_snapshot.contains(&item.id)? {
            return Ok(StageProbeResult {
                action: StageProbeAction::Skip,
                discovered_dir,
            });
        }

        Ok(StageProbeResult {
            action: StageProbeAction::Pack,
            discovered_dir,
        })
    })?;

    // Phase 3: Single lock update for snapshot + shard directory caches,
    // followed by ordered corrupt-loose repair and packfile emission.
    let has_discovered = probe_results.iter().any(|r| r.discovered_dir.is_some());
    if loaded_snapshot || has_discovered {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if loaded_snapshot && state.pack_snapshot.is_none() {
            state.pack_snapshot = Some(pack_snapshot);
        }
        for res in &probe_results {
            if let Some((dir, existed)) = &res.discovered_dir {
                if *existed {
                    state.missing_dirs.remove(dir);
                    state.known_dirs.insert(dir.clone());
                } else if !state.known_dirs.contains(dir) {
                    state.missing_dirs.insert(dir.clone());
                }
            }
        }
    }

    let mut to_pack: Vec<(ObjectId, DirectPackBytes<'a>)> = Vec::with_capacity(pending.len());
    for (item, probe) in pending.into_iter().zip(probe_results) {
        match probe.action {
            StageProbeAction::Skip => {
                item.bytes.reclaim_if_requested(reclaim.as_deref_mut());
            }
            StageProbeAction::RepairLoose => {
                // Repair corrupt loose file on disk rather than hiding it in a pack.
                batch.stage_prepared_with_options(
                    item.id,
                    item.target,
                    item.bytes.as_slice(),
                    true,
                )?;
                item.bytes.reclaim_if_requested(reclaim.as_deref_mut());
            }
            StageProbeAction::Pack => {
                to_pack.push((item.id, item.bytes));
            }
        }
    }

    if to_pack.is_empty() {
        return Ok(());
    }

    // Promote any pre-promotion in-memory objects in parallel outside the lock
    // before streaming the incoming batch.
    let to_promote = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.promoted = true;
        let drained = drain_mem_staged(&mut state);
        register_in_flight(&mut state, &drained);
        drained
    };
    if !to_promote.is_empty() {
        compress_and_emit_pack_items(batch, store, to_promote)?;
    }

    // Stream in bounded chunks (<= 16 MiB) so parallel compression memory stays bounded.
    let max_chunk = StreamingPackWriter::max_chunk_bytes();
    let mut pending_pack = to_pack.into_iter().peekable();
    while pending_pack.peek().is_some() {
        let mut chunk_items: Vec<(ObjectId, PayloadBytes)> = Vec::new();
        let mut chunk_bytes = 0usize;
        while let Some((_, next_bytes)) = pending_pack.peek() {
            let item_len = next_bytes.as_slice().len();
            if !chunk_items.is_empty() && chunk_bytes.saturating_add(item_len) > max_chunk {
                break;
            }
            chunk_bytes = chunk_bytes.saturating_add(item_len);
            if let Some((id, bytes)) = pending_pack.next() {
                chunk_items.push((id, bytes.into_payload()));
            }
        }
        encode_and_emit_chunk(batch, store, chunk_items, None, reclaim.as_deref_mut())?;
    }

    Ok(())
}
