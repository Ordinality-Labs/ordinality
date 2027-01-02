//! Direct-to-packfile promotion and publication helpers for [`FsStoreBatch`].

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use super::super::pack::{
    self, DeltaWindow, LookupHit, PayloadBytes, StreamingPackWriter, VerifiedPackFile,
};
use super::super::pack_cache::PackReadSnapshot;
use super::batch::{BatchState, FsStoreBatch, StagedWrite};
#[cfg(debug_assertions)]
use super::batch_get_hook;
use super::{existing_loose_object_is_valid, read_object, FsStore};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{try_map_parallel_with_bytes, verified, ObjectStore};

mod config;
pub use config::BatchPackConfig;
use config::DEFAULT_DIRECT_PACK_BYTE_THRESHOLD;

/// Hard cap on pre-promotion in-memory staging bytes (32 MiB) so custom
/// `BatchPackConfig` values with `byte_threshold == 0` or `> 32 MiB` cannot
/// grow memory without bound.
const MAX_MEM_BUFFER_BYTES: u64 = DEFAULT_DIRECT_PACK_BYTE_THRESHOLD;

/// Maximum buffered post-promotion incremental `put` objects before flushing
/// through parallel pack compression.
const POST_PROMOTE_BATCH_MAX_OBJECTS: usize = 64;

/// Maximum buffered post-promotion incremental `put` bytes (4 MiB) before
/// flushing through parallel pack compression.
const POST_PROMOTE_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Read-your-writes lookup result for a staged object in [`FsStoreBatch`].
pub(super) enum StagedLookup {
    InMemory(Arc<[u8]>),
    Loose(PathBuf),
    Packed(Arc<VerifiedPackFile>, LookupHit),
    None,
}

/// Cleans up remaining staged migration items and aborts the temporary
/// packfile after a migration error so no orphaned temp files remain on disk.
fn cleanup_migration_error(
    state: &mut BatchState,
    writer: StreamingPackWriter,
    remaining: &mut [StagedWrite],
) {
    for item in remaining.iter_mut() {
        state.staged_paths.remove(&item.id);
        drop(item.file.take());
        let _ = fs::remove_file(&item.temp);
    }
    writer.abort();
}

fn drain_mem_staged(state: &mut BatchState) -> Vec<(ObjectId, Arc<[u8]>)> {
    let order = std::mem::take(&mut state.mem_staged_order);
    state.mem_staged_bytes = 0;
    let mut out = Vec::with_capacity(state.mem_staged.len());
    for id in order {
        if let Some(bytes) = state.mem_staged.remove(&id) {
            out.push((id, bytes));
        }
    }
    out
}

fn drain_pack_pending(state: &mut BatchState) -> Vec<(ObjectId, Arc<[u8]>)> {
    let order = std::mem::take(&mut state.pack_pending_order);
    state.pack_pending_bytes = 0;
    let mut out = Vec::with_capacity(state.pack_pending.len());
    for id in order {
        if let Some(bytes) = state.pack_pending.remove(&id) {
            out.push((id, bytes));
        }
    }
    out
}

fn register_in_flight(state: &mut BatchState, items: &[(ObjectId, Arc<[u8]>)]) {
    for (id, bytes) in items {
        state.in_flight_pack.insert(id.clone(), Arc::clone(bytes));
    }
}

struct InFlightCleanup<'a> {
    batch: &'a FsStoreBatch<'a>,
    ids: Vec<ObjectId>,
    done_count: usize,
}

impl Drop for InFlightCleanup<'_> {
    fn drop(&mut self) {
        if self.done_count < self.ids.len() {
            let mut state = self
                .batch
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for id in self.ids.get(self.done_count..).unwrap_or(&[]) {
                state.in_flight_pack.remove(id);
            }
        }
    }
}

/// Restores checked-out `delta_shards` to `batch.state.pack_writer` if Stage 2
/// panics while `batch.state` is unlocked.
struct DeltaShardsGuard<'a> {
    batch: &'a FsStoreBatch<'a>,
    shards: Option<Vec<DeltaWindow>>,
}

impl Drop for DeltaShardsGuard<'_> {
    fn drop(&mut self) {
        if let Some(shards) = self.shards.take() {
            let mut state = self
                .batch
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(pw) = state.pack_writer.as_mut() {
                pw.restore_delta_shards(shards);
            }
        }
    }
}

/// Runs Stage 1 base compression, checks out deterministic delta shards under
/// `pack_stream_lock` + brief `batch.state.lock()`, runs Stage 2 parallel
/// sharded delta encoding + CRC32C outside `batch.state.lock()`, and emits the
/// ordered entries under a brief `batch.state.lock()`.
fn encode_and_emit_chunk(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    chunk_items: Vec<(ObjectId, PayloadBytes)>,
    in_flight_ids: Option<&[ObjectId]>,
) -> Result<(), KernelError> {
    let prepared_entries = StreamingPackWriter::prepare_payloads_parallel(chunk_items)?;
    let _stream_guard = batch
        .pack_stream_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    let (unique_entries, mut shards_guard, start_seq) = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        ensure_pack_writer(store, &mut state)?;
        let Some(pw) = state.pack_writer.as_mut() else {
            return Ok(());
        };
        let mut seen = HashSet::with_capacity(prepared_entries.len());
        let unique: Vec<_> = prepared_entries
            .into_iter()
            .filter(|entry| !pw.contains(entry.id()) && seen.insert(entry.id().clone()))
            .collect();
        if unique.is_empty() {
            if let Some(ids) = in_flight_ids {
                for id in ids {
                    state.in_flight_pack.remove(id);
                }
            }
            return Ok(());
        }
        let (shards, start_seq) = pw.checkout_delta_shards();
        (
            unique,
            DeltaShardsGuard {
                batch,
                shards: Some(shards),
            },
            start_seq,
        )
    };

    let encoded_entries = {
        let Some(shards) = shards_guard.shards.as_deref_mut() else {
            return Ok(());
        };
        StreamingPackWriter::encode_prepared_parallel(shards, start_seq, unique_entries)?
    };

    {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pw) = state.pack_writer.as_mut() {
            if let Some(shards) = shards_guard.shards.take() {
                pw.restore_delta_shards(shards);
            }
            for entry in encoded_entries {
                pw.emit_encoded(entry)?;
            }
        }
        if let Some(ids) = in_flight_ids {
            for id in ids {
                state.in_flight_pack.remove(id);
            }
        }
    }
    Ok(())
}

/// Compresses `items` outside the `batch.state` mutex in bounded `<= 16 MiB`
/// parallel chunks and emits them into the batch's [`StreamingPackWriter`].
///
/// Callers must have registered `items` in `state.in_flight_pack` before
/// releasing the lock.
fn compress_and_emit_pack_items(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    items: Vec<(ObjectId, Arc<[u8]>)>,
) -> Result<(), KernelError> {
    if items.is_empty() {
        return Ok(());
    }
    let mut cleanup = InFlightCleanup {
        batch,
        ids: items.iter().map(|(id, _)| id.clone()).collect(),
        done_count: 0,
    };

    let max_chunk = StreamingPackWriter::max_chunk_bytes();
    let mut start = 0usize;
    while start < items.len() {
        let mut end = start;
        let mut chunk_bytes = 0usize;
        while end < items.len() {
            let item_len = items.get(end).map_or(0, |(_, b)| b.len());
            if end > start && chunk_bytes.saturating_add(item_len) > max_chunk {
                break;
            }
            chunk_bytes = chunk_bytes.saturating_add(item_len);
            end = end.saturating_add(1);
        }
        let slice = items.get(start..end).unwrap_or(&[]);
        let chunk_items: Vec<(ObjectId, PayloadBytes)> = slice
            .iter()
            .map(|(id, bytes)| (id.clone(), PayloadBytes::Shared(Arc::clone(bytes))))
            .collect();
        let chunk_ids = cleanup.ids.get(start..end);
        encode_and_emit_chunk(batch, store, chunk_items, chunk_ids)?;
        cleanup.done_count = end;
        start = end;
    }
    Ok(())
}

/// Flushes any buffered post-promotion `put` items into `StreamingPackWriter`.
pub(super) fn flush_pack_pending(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
) -> Result<(), KernelError> {
    let pending = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.pack_pending.is_empty() {
            return Ok(());
        }
        let drained = drain_pack_pending(&mut state);
        register_in_flight(&mut state, &drained);
        drained
    };
    compress_and_emit_pack_items(batch, store, pending)
}

/// Materializes any remaining unpromoted in-memory objects to loose temp files
/// before executing the loose-object durability barriers on `finish`.
pub(super) fn materialize_mem_staged(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
) -> Result<(), KernelError> {
    let mem_items = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.mem_staged.is_empty() {
            return Ok(());
        }
        drain_mem_staged(&mut state)
    };

    for (id, bytes) in mem_items {
        let target = store.object_path(&id);
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();
        let (already_loose, known_dir, missing_dir) = {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.staged_paths.contains_key(&id),
                state.known_dirs.contains(&dir),
                state.missing_dirs.contains(&dir),
            )
        };
        if already_loose {
            continue;
        }
        let dir_existed = if known_dir {
            true
        } else if missing_dir {
            false
        } else {
            dir.try_exists()?
        };
        batch.stage_loose_to_disk(id, target, dir, dir_existed, &bytes, false, None)?;
    }
    Ok(())
}

/// Promotes `state` into direct-to-pack mode by creating a [`StreamingPackWriter`]
/// and migrating any non-preserved loose temp files that spilled to disk under
/// a custom `BatchPackConfig`.
pub(super) fn ensure_pack_writer(
    store: &FsStore,
    state: &mut BatchState,
) -> Result<(), KernelError> {
    if state.pack_writer.is_some() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    let mut writer = StreamingPackWriter::new_deferred_dir_sync(
        store.packs_dir(),
        store.alg(),
        &mut state.created_parents,
    )?;
    #[cfg(not(target_os = "linux"))]
    let mut writer = StreamingPackWriter::new(store.packs_dir(), store.alg())?;

    if state.non_preserved_loose_count == 0 {
        state.pack_writer = Some(writer);
        return Ok(());
    }

    let mut preserved = Vec::new();
    let mut to_migrate = Vec::new();
    for item in state.staged.drain(..) {
        if item.preserve_loose {
            preserved.push(item);
        } else {
            to_migrate.push(item);
        }
    }
    state.staged = preserved;
    state.non_preserved_loose_count = 0;

    let max_chunk = StreamingPackWriter::max_chunk_bytes();
    let mut migrated_dirs: HashSet<PathBuf> = HashSet::new();
    let mut start = 0usize;
    while start < to_migrate.len() {
        let mut end = start;
        let mut chunk_bytes = 0usize;
        while end < to_migrate.len() {
            let item_len = to_migrate.get(end).map_or(0, |item| {
                usize::try_from(item.raw_len.max(item.len)).unwrap_or(usize::MAX)
            });
            if end > start && chunk_bytes.saturating_add(item_len) > max_chunk {
                break;
            }
            chunk_bytes = chunk_bytes.saturating_add(item_len);
            end = end.saturating_add(1);
        }

        if let Some(chunk_mut) = to_migrate.get_mut(start..end) {
            for item in chunk_mut.iter_mut() {
                drop(item.file.take());
            }
        }

        let chunk = to_migrate.get(start..end).unwrap_or(&[]);
        let decoded = match try_map_parallel_with_bytes(chunk, chunk_bytes, |item| {
            let disk_bytes = read_object(&item.temp)?;
            super::loose::decode_loose_bytes(&item.id, disk_bytes)
        }) {
            Ok(decoded) => decoded,
            Err(err) => {
                cleanup_migration_error(
                    state,
                    writer,
                    to_migrate.get_mut(start..).unwrap_or(&mut []),
                );
                return Err(err);
            }
        };

        let chunk_items: Vec<(ObjectId, PayloadBytes)> = chunk
            .iter()
            .zip(decoded)
            .map(|(item, bytes)| (item.id.clone(), PayloadBytes::Owned(bytes)))
            .collect();
        if let Err(err) = writer.encode_and_emit_chunk_owned(chunk_items) {
            cleanup_migration_error(
                state,
                writer,
                to_migrate.get_mut(start..).unwrap_or(&mut []),
            );
            return Err(err);
        }

        for item in chunk {
            state.staged_paths.remove(&item.id);
            let _ = fs::remove_file(&item.temp);
            migrated_dirs.insert(item.dir.clone());
        }

        start = end;
    }

    // Best-effort cleanup of now-empty shard directories created only for
    // migrated temporary loose files.
    for dir in migrated_dirs {
        if fs::remove_dir(&dir).is_ok() {
            state.known_dirs.remove(&dir);
            state.touched_dirs.remove(&dir);
            state.missing_dirs.insert(dir);
        }
    }

    state.pack_writer = Some(writer);
    Ok(())
}

/// Publishes `writer` (`.pack` before `.idx`) and notifies `PackCache`.
#[cfg(not(target_os = "linux"))]
pub(super) fn publish_pack_writer(
    store: &FsStore,
    writer: Option<StreamingPackWriter>,
) -> Result<(), KernelError> {
    let Some(pw) = writer else {
        return Ok(());
    };
    if pw.finish_and_publish()?.is_some() {
        store.notify_pack_published();
    }
    Ok(())
}

impl FsStoreBatch<'_> {
    /// Hints that the caller expects to write at least `expected_objects`
    /// objects totaling approximately `expected_bytes` raw bytes to this batch.
    ///
    /// When the hinted totals meet or exceed the batch's configured
    /// [`BatchPackConfig`] promotion threshold, the batch enters direct
    /// packfile streaming immediately on the first non-preserved write,
    /// avoiding temporary loose staging and migration.
    ///
    /// Ignored when direct packing is disabled ([`BatchPackConfig::DISABLED`]
    /// or `ORD_AUTO_PACK=0|false`). Preserved loose writes
    /// ([`Self::put_loose`]) and corrupt-loose repairs always remain loose.
    pub fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.hinted_expected_objects = state.hinted_expected_objects.max(expected_objects);
        state.hinted_expected_bytes = state.hinted_expected_bytes.max(expected_bytes);
    }
}

/// Returns whether a batch write of `(incoming_count, incoming_bytes)` should
/// route directly to the batch's [`StreamingPackWriter`].
pub(super) fn should_use_direct_pack_for_batch(
    batch: &FsStoreBatch<'_>,
    incoming_count: usize,
    incoming_bytes: usize,
) -> bool {
    let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
    if state.promoted || state.pack_writer.is_some() {
        return true;
    }
    let next_count = state
        .non_preserved_count()
        .saturating_add(u64::try_from(incoming_count).unwrap_or(u64::MAX))
        .max(state.hinted_expected_objects);
    let next_bytes = state
        .staged_raw_bytes
        .saturating_add(u64::try_from(incoming_bytes).unwrap_or(u64::MAX))
        .max(state.hinted_expected_bytes);
    state.pack_config.should_promote(next_count, next_bytes)
}

///
/// Returns `Ok(true)` if handled (already staged, buffered in memory, or
/// emitted to the packfile), or `Ok(false)` if the caller should proceed with
/// loose temp-file staging on disk (e.g. `BatchPackConfig::DISABLED` or
/// exceeding the 32 MiB in-memory cap under a custom config).
pub(super) fn try_stage_single_direct_pack(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    id: &ObjectId,
    dir: &Path,
    dir_existed: bool,
    loaded_snapshot: Option<&super::super::pack_cache::PackIndexSnapshot>,
    encoded: &[u8],
) -> Result<bool, KernelError> {
    let raw_len = u64::try_from(encoded.len()).unwrap_or(u64::MAX);
    let to_compress: Option<Vec<(ObjectId, Arc<[u8]>)>> = {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(snapshot) = loaded_snapshot
            && state.pack_snapshot.is_none()
        {
            state.pack_snapshot = Some(snapshot.clone());
        }
        if !dir_existed {
            state.missing_dirs.insert(dir.to_path_buf());
        } else {
            state.known_dirs.insert(dir.to_path_buf());
        }
        if state.contains_staged_or_packed(id) {
            return Ok(true);
        }
        if state.pack_config == BatchPackConfig::DISABLED {
            return Ok(false);
        }

        if state.promoted || state.pack_writer.is_some() {
            let payload: Arc<[u8]> = Arc::from(encoded);
            state.pack_pending_order.push(id.clone());
            state.pack_pending.insert(id.clone(), payload);
            state.pack_pending_bytes = state.pack_pending_bytes.saturating_add(encoded.len());
            state.staged_raw_bytes = state.staged_raw_bytes.saturating_add(raw_len);
            if state.pack_pending.len() >= POST_PROMOTE_BATCH_MAX_OBJECTS
                || state.pack_pending_bytes >= POST_PROMOTE_BATCH_MAX_BYTES
            {
                let drained = drain_pack_pending(&mut state);
                register_in_flight(&mut state, &drained);
                Some(drained)
            } else {
                None
            }
        } else {
            let next_count = state
                .non_preserved_count()
                .saturating_add(1)
                .max(state.hinted_expected_objects);
            let next_bytes = state.staged_raw_bytes.saturating_add(raw_len);
            if state
                .pack_config
                .should_promote(next_count, next_bytes.max(state.hinted_expected_bytes))
            {
                state.promoted = true;
                state.staged_raw_bytes = next_bytes;
                let mut promoted_items = drain_mem_staged(&mut state);
                promoted_items.push((id.clone(), Arc::from(encoded)));
                register_in_flight(&mut state, &promoted_items);
                Some(promoted_items)
            } else if state.mem_staged_bytes.saturating_add(raw_len) <= MAX_MEM_BUFFER_BYTES {
                let payload: Arc<[u8]> = Arc::from(encoded);
                state.mem_staged_order.push(id.clone());
                state.mem_staged.insert(id.clone(), payload);
                state.mem_staged_bytes = state.mem_staged_bytes.saturating_add(raw_len);
                state.staged_raw_bytes = next_bytes;
                None
            } else {
                // Custom config with byte_threshold == 0 or > 32 MiB reached
                // the hard in-memory cap; spill this object to a loose temp file.
                return Ok(false);
            }
        }
    };

    if let Some(items) = to_compress {
        compress_and_emit_pack_items(batch, store, items)?;
    }
    Ok(true)
}

/// Streams a batch of `(ObjectId, &[u8])` items directly into the batch's
/// [`StreamingPackWriter`] in bounded `<= 16 MiB` parallel-compressed chunks.
///
/// Any object whose on-disk loose file is corrupt is routed to loose staging so
/// corrupt loose copies are repaired on disk.
pub(super) fn stage_direct_pack_slice(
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
    )
}

/// Streams a batch of owned `(ObjectId, PayloadBytes)` items directly into the
/// batch's [`StreamingPackWriter`] without copying payload buffers.
pub(super) fn stage_direct_pack_payloads(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    items: Vec<(ObjectId, PayloadBytes)>,
) -> Result<(), KernelError> {
    let len = items.len();
    stage_direct_pack_iter(
        batch,
        store,
        len,
        items
            .into_iter()
            .map(|(id, bytes)| (id, DirectPackBytes::Payload(bytes))),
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
}

fn stage_direct_pack_iter<'a>(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    capacity: usize,
    items: impl Iterator<Item = (ObjectId, DirectPackBytes<'a>)>,
) -> Result<(), KernelError> {
    let mut to_pack: Vec<(ObjectId, DirectPackBytes<'a>)> = Vec::with_capacity(capacity);
    let mut seen_in_call: HashSet<ObjectId> = HashSet::with_capacity(capacity);

    let cached_snapshot = {
        let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pack_snapshot.clone()
    };
    let (pack_snapshot, loaded_snapshot) = match cached_snapshot {
        Some(snapshot) => (snapshot, false),
        None => (store.pack_index_snapshot()?, true),
    };
    if loaded_snapshot {
        let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.pack_snapshot.is_none() {
            state.pack_snapshot = Some(pack_snapshot.clone());
        }
    }

    for (id, bytes) in items {
        if !seen_in_call.insert(id.clone()) {
            continue;
        }
        let target = store.object_path(&id);
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();

        let (already_staged, known_dir, missing_dir) = {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.contains_staged_or_packed(&id),
                state.known_dirs.contains(&dir),
                state.missing_dirs.contains(&dir),
            )
        };
        if already_staged {
            continue;
        }

        let dir_existed = if known_dir {
            true
        } else if missing_dir {
            false
        } else {
            let exists = dir.try_exists()?;
            let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            if exists {
                state.known_dirs.insert(dir.clone());
            } else {
                state.missing_dirs.insert(dir.clone());
            }
            exists
        };

        if dir_existed && target.try_exists()? {
            if existing_loose_object_is_valid(&target, &id)? {
                continue;
            }
            // Repair corrupt loose file on disk rather than hiding it in a pack.
            batch.stage_prepared_with_options(id, target, bytes.as_slice(), true)?;
            continue;
        }

        if pack_snapshot.contains(&id)? {
            continue;
        }

        to_pack.push((id, bytes));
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
    let mut pending = to_pack.into_iter().peekable();
    while pending.peek().is_some() {
        let mut chunk_items: Vec<(ObjectId, PayloadBytes)> = Vec::new();
        let mut chunk_bytes = 0usize;
        while let Some((_, next_bytes)) = pending.peek() {
            let item_len = next_bytes.as_slice().len();
            if !chunk_items.is_empty() && chunk_bytes.saturating_add(item_len) > max_chunk {
                break;
            }
            chunk_bytes = chunk_bytes.saturating_add(item_len);
            if let Some((id, bytes)) = pending.next() {
                chunk_items.push((id, bytes.into_payload()));
            }
        }
        encode_and_emit_chunk(batch, store, chunk_items, None)?;
    }

    Ok(())
}

/// Reads an object from in-memory staging, loose staging, in-progress direct
/// packfile, or `store`.
pub(super) fn read_staged_or_store_lookup(
    store: &FsStore,
    id: &ObjectId,
    lookup: StagedLookup,
    snapshot: Option<&PackReadSnapshot<'_>>,
) -> Result<Vec<u8>, KernelError> {
    let read_store = || match snapshot {
        Some(snap) => store.get_with_snapshot(id, snap),
        None => store.get(id),
    };
    match lookup {
        StagedLookup::InMemory(bytes) => Ok(bytes.to_vec()),
        StagedLookup::Loose(temp) => {
            #[cfg(debug_assertions)]
            batch_get_hook::run();
            let bytes = match read_object(&temp) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return read_store(),
                Err(e) => return Err(e.into()),
            };
            let canonical = super::loose::decode_loose_bytes(id, bytes)?;
            verified(id, canonical)
        }
        StagedLookup::Packed(pack, hit) => pack::read_pack_entry_from_file(&pack, id, hit, None),
        StagedLookup::None => read_store(),
    }
}

/// Resolves a single `StagedLookup` under `state` (flushing the pack writer if needed).
pub(super) fn lookup_in_state(
    state: &mut BatchState,
    id: &ObjectId,
) -> Result<StagedLookup, KernelError> {
    if let Some(bytes) = state.lookup_in_memory(id) {
        return Ok(StagedLookup::InMemory(bytes));
    }
    if let Some(temp) = state.staged_paths.get(id) {
        return Ok(StagedLookup::Loose(temp.clone()));
    }
    if let Some(pw) = state.pack_writer.as_mut()
        && let Some((pack, hit)) = pw.read_handle_for(id)?
    {
        return Ok(StagedLookup::Packed(pack, hit));
    }
    Ok(StagedLookup::None)
}
