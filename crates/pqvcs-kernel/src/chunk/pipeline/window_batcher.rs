//! Window-level existence probing, deduplication, and bounded flushing for
//! chunk ingestion pipelines.

use std::collections::{HashMap, HashSet};

use crate::chunk::MAX_BATCH_CHUNKS;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{chunk_header, CHUNK_HEADER_LEN};
use crate::store::{ObjectStore, PreparedObject};

use super::buffer_pool::ChunkBufferPool;
use super::{put_prepared_batch_reclaim_with, PREPARED_WINDOW_MAX_BYTES};

/// Deduplicates hashed chunks against the current window and store via one
/// `contains_batch` probe per window before encoding, then flushes bounded
/// windows on the calling thread.
pub(super) struct PreparedWindowBatcher<'a> {
    store: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    window_objects: Vec<PreparedObject>,
    window_seen: HashSet<ObjectId>,
    window_bytes: u64,
    chunks: Vec<(ObjectId, u64)>,
    pool: ChunkBufferPool,
}

impl<'a> PreparedWindowBatcher<'a> {
    pub(super) fn new(store: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            store,
            alg,
            window_objects: Vec::with_capacity(MAX_BATCH_CHUNKS),
            window_seen: HashSet::with_capacity(MAX_BATCH_CHUNKS),
            window_bytes: 0,
            chunks: Vec::new(),
            pool: ChunkBufferPool::default(),
        }
    }

    pub(super) fn take_buffer(&mut self) -> Vec<u8> {
        self.pool.take()
    }

    pub(super) fn flush(&mut self) -> Result<(), KernelError> {
        if self.window_objects.is_empty() {
            return Ok(());
        }
        let objects = std::mem::replace(
            &mut self.window_objects,
            Vec::with_capacity(MAX_BATCH_CHUNKS),
        );
        let (_ids, reclaimed) = put_prepared_batch_reclaim_with(self.store, self.alg, objects)?;
        self.pool.recycle_all(reclaimed);
        self.window_seen.clear();
        self.window_bytes = 0;
        Ok(())
    }

    /// Probes the store once for all unique IDs in `ids` not already present
    /// in `self.window_seen`, returning per-item probe positions and presence
    /// flags.
    fn probe_window_ids<'id>(
        &self,
        ids: impl ExactSizeIterator<Item = &'id ObjectId>,
    ) -> Result<(Vec<Option<usize>>, Vec<bool>), KernelError> {
        let len = ids.len();
        let mut probe_ids: Vec<&ObjectId> = Vec::with_capacity(len);
        let mut probe_index: HashMap<&ObjectId, usize> = HashMap::with_capacity(len);
        let mut item_probe_pos: Vec<Option<usize>> = Vec::with_capacity(len);

        for id in ids {
            if self.window_seen.contains(id) {
                item_probe_pos.push(None);
            } else if let Some(&pos) = probe_index.get(id) {
                item_probe_pos.push(Some(pos));
            } else {
                let pos = probe_ids.len();
                probe_ids.push(id);
                probe_index.insert(id, pos);
                item_probe_pos.push(Some(pos));
            }
        }

        let present = if probe_ids.is_empty() {
            Vec::new()
        } else {
            let flags = self.store.contains_batch(&probe_ids)?;
            if flags.len() != probe_ids.len() {
                return Err(KernelError::InvalidParams(
                    "the store returned a different number of presence flags than requested",
                ));
            }
            flags
        };

        Ok((item_probe_pos, present))
    }

    /// Deduplicates a window of hashed borrowed chunk slices against
    /// `self.window_seen` and a single `store.contains_batch` call, encoding
    /// only missing chunks into pooled buffers.
    pub(super) fn push_slice_window(
        &mut self,
        items: Vec<(ObjectId, &[u8], u64)>,
        auto_flush: bool,
    ) -> Result<(), KernelError> {
        if items.is_empty() {
            return Ok(());
        }
        let (item_probe_pos, mut present) =
            self.probe_window_ids(items.iter().map(|(id, _, _)| id))?;

        for ((id, content, len), probe_pos) in items.into_iter().zip(item_probe_pos) {
            let is_new = match probe_pos {
                None => false,
                Some(pos) => match present.get_mut(pos) {
                    Some(flag) if !*flag => {
                        *flag = true;
                        true
                    }
                    _ => false,
                },
            };
            if is_new {
                let over_count = self.window_objects.len() >= MAX_BATCH_CHUNKS;
                let over_bytes =
                    auto_flush && self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES;
                if !self.window_objects.is_empty() && (over_count || over_bytes) {
                    self.flush()?;
                }
                let header = chunk_header(content.len())?;
                let needed = CHUNK_HEADER_LEN.saturating_add(content.len());
                let mut bytes = self.pool.take();
                if bytes.capacity() == 0 {
                    bytes.reserve_exact(needed);
                } else {
                    bytes.reserve(needed);
                }
                bytes.extend_from_slice(&header);
                bytes.extend_from_slice(content);
                self.window_seen.insert(id.clone());
                self.window_objects
                    .push(PreparedObject::new_validated(id.clone(), bytes));
                self.window_bytes = self.window_bytes.saturating_add(len);
            }
            self.chunks.push((id, len));
            if auto_flush && self.window_objects.len() >= MAX_BATCH_CHUNKS {
                self.flush()?;
            }
        }
        Ok(())
    }

    /// Deduplicates a window of already-prepared chunks against
    /// `self.window_seen` and a single `store.contains_batch` call, recycling
    /// skipped buffers to [`ChunkBufferPool`].
    pub(super) fn push_prepared_window(
        &mut self,
        items: Vec<(PreparedObject, u64)>,
    ) -> Result<(), KernelError> {
        if items.is_empty() {
            return Ok(());
        }
        let (item_probe_pos, mut present) =
            self.probe_window_ids(items.iter().map(|(prepared, _)| prepared.id()))?;

        for ((prepared, len), probe_pos) in items.into_iter().zip(item_probe_pos) {
            let is_new = match probe_pos {
                None => false,
                Some(pos) => match present.get_mut(pos) {
                    Some(flag) if !*flag => {
                        *flag = true;
                        true
                    }
                    _ => false,
                },
            };
            let id = if !is_new {
                let (id, bytes) = prepared.into_parts();
                self.pool.recycle(bytes);
                id
            } else {
                let id = prepared.id().clone();
                if !self.window_objects.is_empty()
                    && (self.window_objects.len() >= MAX_BATCH_CHUNKS
                        || self.window_bytes.saturating_add(len) > PREPARED_WINDOW_MAX_BYTES)
                {
                    self.flush()?;
                }
                self.window_seen.insert(id.clone());
                self.window_objects.push(prepared);
                self.window_bytes = self.window_bytes.saturating_add(len);
                id
            };
            self.chunks.push((id, len));
            if self.window_objects.len() >= MAX_BATCH_CHUNKS {
                self.flush()?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        self.flush()?;
        Ok(self.chunks)
    }
}
