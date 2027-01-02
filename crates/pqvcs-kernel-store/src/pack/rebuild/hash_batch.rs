//! Bounded-memory parallel `ObjectId::of_encoded` batch hasher for pack rebuild.

use std::collections::HashSet;
use std::path::Path;

use super::pack_file_err;
use crate::pack::IndexEntry;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

/// Minimum pack object count before batching decoded objects for parallel hashing.
const PARALLEL_REBUILD_MIN_OBJECTS: usize = 32;
/// Minimum queued objects in a batch before spawning hash worker threads.
const PARALLEL_HASH_MIN_ITEMS: usize = 16;
/// Minimum cumulative decoded bytes in a batch before spawning hash workers (64 KiB).
const PARALLEL_HASH_MIN_BYTES: usize = 64 * 1024;
/// Maximum queued objects per hash batch.
const MAX_HASH_BATCH_ITEMS: usize = 1024;
/// Maximum cumulative decoded bytes per hash batch (8 MiB).
const MAX_HASH_BATCH_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on automatically spawned rebuild hash workers.
const MAX_REBUILD_WORKERS: usize = 4;

pub(super) fn rebuild_worker_count(object_count: usize) -> usize {
    if object_count < PARALLEL_REBUILD_MIN_OBJECTS {
        return 1;
    }
    let parallelism = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    parallelism.clamp(1, MAX_REBUILD_WORKERS)
}

pub(super) struct PendingHashEntry {
    pub(super) raw: Vec<u8>,
    pub(super) offset: u64,
    pub(super) stored_len: u32,
    pub(super) uncompressed_len: u32,
}

pub(super) struct HashBatch {
    alg: HashAlgorithm,
    workers: usize,
    pending: Vec<PendingHashEntry>,
    pending_bytes: usize,
}

impl HashBatch {
    pub(super) fn new(alg: HashAlgorithm, workers: usize) -> Self {
        Self {
            alg,
            workers,
            pending: Vec::new(),
            pending_bytes: 0,
        }
    }

    pub(super) fn push(
        &mut self,
        entry: PendingHashEntry,
        pack_path: &Path,
        seen_digests: &mut HashSet<Vec<u8>>,
        index_entries: &mut Vec<IndexEntry>,
    ) -> Result<(), KernelError> {
        self.pending_bytes = self.pending_bytes.saturating_add(entry.raw.len());
        self.pending.push(entry);
        if self.pending.len() >= MAX_HASH_BATCH_ITEMS || self.pending_bytes >= MAX_HASH_BATCH_BYTES
        {
            self.flush(pack_path, seen_digests, index_entries)?;
        }
        Ok(())
    }

    pub(super) fn flush(
        &mut self,
        pack_path: &Path,
        seen_digests: &mut HashSet<Vec<u8>>,
        index_entries: &mut Vec<IndexEntry>,
    ) -> Result<(), KernelError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let alg = self.alg;
        let digests: Vec<Vec<u8>> = if self.workers > 1
            && self.pending.len() >= PARALLEL_HASH_MIN_ITEMS
            && self.pending_bytes >= PARALLEL_HASH_MIN_BYTES
        {
            let chunk_size = self.pending.len().div_ceil(self.workers).max(1);
            let chunks_result: Result<Vec<Vec<Vec<u8>>>, KernelError> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = self
                        .pending
                        .chunks(chunk_size)
                        .map(|chunk| {
                            scope.spawn(move || {
                                chunk
                                    .iter()
                                    .map(|entry| {
                                        ObjectId::of_encoded(alg, &entry.raw).digest().to_vec()
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let mut out = Vec::with_capacity(handles.len());
                    for handle in handles {
                        let part = handle.join().map_err(|_| {
                            pack_file_err(pack_path, "pack rebuild hash worker panicked")
                        })?;
                        out.push(part);
                    }
                    Ok(out)
                });
            chunks_result?.into_iter().flatten().collect()
        } else {
            self.pending
                .iter()
                .map(|entry| ObjectId::of_encoded(alg, &entry.raw).digest().to_vec())
                .collect()
        };

        self.pending_bytes = 0;
        for (entry, digest) in self.pending.drain(..).zip(digests) {
            record_hashed_entry(
                pack_path,
                entry.offset,
                entry.stored_len,
                entry.uncompressed_len,
                digest,
                seen_digests,
                index_entries,
            )?;
        }
        Ok(())
    }
}

pub(super) fn record_hashed_entry(
    pack_path: &Path,
    entry_offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
    digest: Vec<u8>,
    seen_digests: &mut HashSet<Vec<u8>>,
    index_entries: &mut Vec<IndexEntry>,
) -> Result<(), KernelError> {
    if !seen_digests.insert(digest.clone()) {
        return Err(pack_file_err(
            pack_path,
            format!("duplicate object digest in pack at offset {entry_offset}"),
        ));
    }
    index_entries.push(IndexEntry {
        digest,
        offset: entry_offset,
        stored_len,
        uncompressed_len,
    });
    Ok(())
}
