//! Parallel pre-hashing replay for [`ActionLog::open`] and
//! [`ActionLog::open_file`] (Requirement 9.14).
//!
//! Per-entry envelope decoding, record-type and profile checks, and SHA-384 /
//! SHA-512 hashing (`entry_id`, `sig_hash`, `envelope_hash`, and Merkle
//! `leaf_hash`) are independent across entries and run across persistent
//! `StoreBatchPool` workers with `AtomicUsize` early abort.
//! Hash-chain linkage, duplicate `Entry_ID` checks, identity-state checks and
//! updates, delegation index recording, and Merkle subtree updates remain
//! strictly sequential on the caller thread in exact index order.
use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::authorize::{check_profile, record_type, RecordType};
use super::super::{ServerEnvelope, StoredEntry, StoredEntryRef};
use super::LogState;
use crate::crypto::Profile;
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::hash::HashAlgorithm;
use crate::merkle::leaf_hash;

/// Minimum number of entries in a replay slice before spawning scoped worker
/// threads instead of replaying inline on the caller thread.
pub(super) const REPLAY_PARALLEL_THRESHOLD: usize = 64;

/// Maximum number of entries buffered per batch when streaming from
/// [`LogStorage::iter`](super::super::LogStorage::iter) in [`ActionLog::open`](super::ActionLog::open)
/// or [`FileLogStorage`](super::super::FileLogStorage) in [`ActionLog::open_file`](super::ActionLog::open_file).
pub(super) const REPLAY_OPEN_BATCH_SIZE: usize = 1024;

/// Maximum byte budget per streamed frame batch in [`ActionLog::open_file`](super::ActionLog::open_file).
pub(super) const REPLAY_OPEN_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Per-entry decoded fields and digests computed in the parallel pre-hash stage.
pub(super) struct PrehashedEntry {
    pub(super) prev_entry_hash: Vec<u8>,
    pub(super) entry_id: Vec<u8>,
    pub(super) kind: RecordType,
    pub(super) envelope_hash: Vec<u8>,
    pub(super) leaf_hash: Vec<u8>,
}

/// Decodes and hashes one stored entry independently of prior log state.
pub(super) fn prehash_entry(
    index: u64,
    stored: StoredEntryRef<'_>,
    alg: HashAlgorithm,
    profile: Profile,
    is_identity: bool,
) -> Result<PrehashedEntry, KernelError> {
    let corrupt = KernelError::Corrupt { index };
    let env =
        ServerEnvelope::decode(stored.envelope).map_err(|_| KernelError::Corrupt { index })?;
    if env.index != index {
        return Err(corrupt);
    }
    let entry_id = alg.digest(stored.payload);
    if env.entry_id != entry_id {
        return Err(corrupt);
    }
    if env.sig_hash != alg.digest(stored.signature_bytes) {
        return Err(corrupt);
    }
    let Ok((kind, tag)) = record_type(is_identity, stored.payload) else {
        return Err(corrupt);
    };
    if check_profile(stored.payload, tag, profile).is_err() {
        return Err(corrupt);
    }
    let envelope_hash = alg.digest(stored.envelope);
    let merkle_leaf = leaf_hash(alg, stored.envelope);
    Ok(PrehashedEntry {
        prev_entry_hash: env.prev_entry_hash,
        entry_id,
        kind,
        envelope_hash,
        leaf_hash: merkle_leaf,
    })
}

fn entry_index(base_index: u64, offset: usize) -> Result<u64, KernelError> {
    u64::try_from(offset)
        .ok()
        .and_then(|delta| base_index.checked_add(delta))
        .ok_or(KernelError::Corrupt { index: u64::MAX })
}

fn parallel_replay_workers(task_count: usize) -> usize {
    if task_count < REPLAY_PARALLEL_THRESHOLD {
        1
    } else {
        crate::store::worker_budget(task_count)
    }
}

type PrehashSlot = Option<Result<PrehashedEntry, KernelError>>;

/// Runs [`prehash_entry`] across `entries` using chunked dispatch on
/// `StoreBatchPool::global()` with `AtomicUsize` early abort.
///
/// Whenever a worker encounters an error at `idx`, it lowers `first_err_idx`
/// so workers skip indices at or above `idx` while still completing every
/// lower index `< idx` to preserve deterministic lowest-index error reporting.
fn prehash_entries_parallel(
    base_index: u64,
    entries: &[StoredEntry],
    alg: HashAlgorithm,
    profile: Profile,
    is_identity: bool,
    workers: usize,
) -> Result<Vec<Vec<PrehashSlot>>, KernelError> {
    let chunk_size = entries.len().div_ceil(workers).max(1);
    let chunks: Vec<(usize, &[StoredEntry])> = entries
        .chunks(chunk_size)
        .enumerate()
        .map(|(chunk_idx, slice)| (chunk_idx.saturating_mul(chunk_size), slice))
        .collect();
    let first_err_idx = AtomicUsize::new(usize::MAX);

    crate::store::try_map_parallel_with_bytes(
        &chunks,
        crate::store::PARALLEL_MIN_BYTES,
        |&(start_idx, slice)| {
            let mut out: Vec<PrehashSlot> = Vec::with_capacity(slice.len());
            for (offset, stored) in slice.iter().enumerate() {
                let idx = start_idx.saturating_add(offset);
                if idx >= first_err_idx.load(Ordering::Relaxed) {
                    break;
                }
                let res = match entry_index(base_index, idx) {
                    Ok(index) => prehash_entry(index, stored.as_ref(), alg, profile, is_identity),
                    Err(err) => Err(err),
                };
                let failed = res.is_err();
                out.push(Some(res));
                if failed {
                    first_err_idx.fetch_min(idx, Ordering::Relaxed);
                    break;
                }
            }
            out.resize_with(slice.len(), || None);
            Ok(out)
        },
    )
}

impl LogState {
    /// Replays `entries` starting at `base_index`, returning the next index.
    ///
    /// Dispatches to `StoreBatchPool::global()` when `entries.len()`
    /// meets [`REPLAY_PARALLEL_THRESHOLD`] and more than one worker is
    /// available; otherwise replays inline with zero pool overhead.
    pub(super) fn replay_slice(
        &mut self,
        base_index: u64,
        entries: &[StoredEntry],
    ) -> Result<u64, KernelError> {
        if entries.is_empty() {
            return Ok(base_index);
        }
        self.entry_ids.reserve(entries.len());

        let workers = parallel_replay_workers(entries.len());
        if workers <= 1 {
            let mut index = base_index;
            for stored in entries {
                self.replay(index, stored)?;
                index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
            }
            return Ok(index);
        }

        let outcome_chunks = prehash_entries_parallel(
            base_index,
            entries,
            self.alg,
            self.profile,
            self.identity.is_some(),
            workers,
        )?;

        let mut index = base_index;
        for (stored, slot) in entries.iter().zip(outcome_chunks.into_iter().flatten()) {
            let prehashed = slot.ok_or(KernelError::Corrupt { index })??;
            self.apply_prehashed(index, stored.as_ref(), prehashed)?;
            index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
        }
        Ok(index)
    }

    /// Replays entries from a streaming storage iterator in bounded batches,
    /// stopping collection immediately on any storage error and folding each
    /// batch in exact index order.
    pub(super) fn replay_iter(
        &mut self,
        mut iter: impl Iterator<Item = Result<StoredEntry, KernelError>>,
        len_hint: u64,
    ) -> Result<u64, KernelError> {
        let workers = crate::store::worker_budget(REPLAY_OPEN_BATCH_SIZE);
        let mut index = 0u64;

        if workers <= 1 || len_hint < REPLAY_PARALLEL_THRESHOLD as u64 {
            for stored in iter {
                self.replay(index, &stored?)?;
                index = index.checked_add(1).ok_or(KernelError::Corrupt { index })?;
            }
            return Ok(index);
        }

        let batch_cap = usize::try_from(len_hint)
            .unwrap_or(REPLAY_OPEN_BATCH_SIZE)
            .min(REPLAY_OPEN_BATCH_SIZE);
        let mut batch = Vec::with_capacity(batch_cap);

        loop {
            batch.clear();
            let mut storage_err: Option<KernelError> = None;
            let mut exhausted = false;

            while batch.len() < REPLAY_OPEN_BATCH_SIZE {
                match iter.next() {
                    Some(Ok(stored)) => batch.push(stored),
                    Some(Err(err)) => {
                        storage_err = Some(err);
                        break;
                    }
                    None => {
                        exhausted = true;
                        break;
                    }
                }
            }

            if !batch.is_empty() {
                index = self.replay_slice(index, &batch)?;
            }
            if let Some(err) = storage_err {
                return Err(err);
            }
            if exhausted {
                break;
            }
        }

        Ok(index)
    }
}
