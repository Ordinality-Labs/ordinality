//! Direct-to-packfile promotion and publication helpers for [`FsStoreBatch`].

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use super::super::pack::{self, LookupHit, StreamingPackWriter, VerifiedPackFile};
use super::super::pack_cache::PackReadSnapshot;
use super::batch::{BatchState, FsStoreBatch, StagedWrite};
#[cfg(debug_assertions)]
use super::batch_get_hook;
use super::{existing_loose_object_is_valid, read_object, FsStore};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{try_map_parallel_with_bytes, verified, ObjectStore};

/// Default number of staged objects in a single [`FsStoreBatch`] before
/// promoting to direct packfile streaming.
pub const DEFAULT_DIRECT_PACK_OBJECT_THRESHOLD: u64 = 256;

/// Default total raw payload bytes in a single [`FsStoreBatch`] before
/// promoting to direct packfile streaming (32 MiB).
pub const DEFAULT_DIRECT_PACK_BYTE_THRESHOLD: u64 = 32 * 1024 * 1024;

/// Environment variable disabling automatic packing (and direct-to-pack
/// batching) when set to `"0"` or `"false"` (case-insensitive).
const AUTO_PACK_ENV: &str = "ORD_AUTO_PACK";

/// Threshold configuration controlling when [`FsStoreBatch`] promotes large
/// write batches from loose staging to direct packfile streaming.
///
/// A `0` threshold disables that trigger; `(0, 0)` ([`Self::DISABLED`]) forces
/// loose staging for the entire batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchPackConfig {
    /// Minimum number of newly staged objects before promoting to direct-to-pack.
    pub object_threshold: u64,
    /// Minimum total raw object bytes before promoting to direct-to-pack.
    pub byte_threshold: u64,
}

impl BatchPackConfig {
    /// Forces loose staging for the entire batch.
    pub const DISABLED: Self = Self {
        object_threshold: 0,
        byte_threshold: 0,
    };

    /// Default promotion thresholds (256 objects or 32 MiB raw payload).
    pub const DEFAULT: Self = Self {
        object_threshold: DEFAULT_DIRECT_PACK_OBJECT_THRESHOLD,
        byte_threshold: DEFAULT_DIRECT_PACK_BYTE_THRESHOLD,
    };

    /// Resolves the default configuration, honoring `ORD_AUTO_PACK=0|false`.
    pub(super) fn from_env_default() -> Self {
        if let Some(raw) = std::env::var_os(AUTO_PACK_ENV)
            && let Some(text) = raw.to_str()
        {
            let trimmed = text.trim();
            if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
                return Self::DISABLED;
            }
        }
        Self::DEFAULT
    }

    /// Returns whether the accumulated `(object_count, raw_bytes)` reaches
    /// either configured promotion threshold.
    pub(super) fn should_promote(&self, object_count: u64, raw_bytes: u64) -> bool {
        let count_hit = self.object_threshold > 0 && object_count >= self.object_threshold;
        let bytes_hit = self.byte_threshold > 0 && raw_bytes >= self.byte_threshold;
        count_hit || bytes_hit
    }
}

impl Default for BatchPackConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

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
    InMemory(Arc<Vec<u8>>),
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

fn drain_mem_staged(state: &mut BatchState) -> Vec<(ObjectId, Arc<Vec<u8>>)> {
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

fn drain_pack_pending(state: &mut BatchState) -> Vec<(ObjectId, Arc<Vec<u8>>)> {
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

fn register_in_flight(state: &mut BatchState, items: &[(ObjectId, Arc<Vec<u8>>)]) {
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

/// Compresses `items` outside the `batch.state` mutex in bounded `<= 16 MiB`
/// parallel chunks and emits them into the batch's [`StreamingPackWriter`].
///
/// Callers must have registered `items` in `state.in_flight_pack` before
/// releasing the lock.
fn compress_and_emit_pack_items(
    batch: &FsStoreBatch<'_>,
    store: &FsStore,
    items: Vec<(ObjectId, Arc<Vec<u8>>)>,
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
        let chunk_refs: Vec<(ObjectId, &[u8])> = slice
            .iter()
            .map(|(id, bytes)| (id.clone(), bytes.as_slice()))
            .collect();
        let prepared_entries = StreamingPackWriter::prepare_slice_parallel(&chunk_refs)?;
        {
            let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            ensure_pack_writer(store, &mut state)?;
            if let Some(pw) = state.pack_writer.as_mut() {
                for entry in prepared_entries {
                    pw.emit_prepared(entry)?;
                }
            }
            for (id, _) in slice {
                state.in_flight_pack.remove(id);
            }
        }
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

        let prepared_entries = {
            let slice_items: Vec<(ObjectId, &[u8])> = chunk
                .iter()
                .zip(decoded.iter())
                .map(|(item, bytes)| (item.id.clone(), bytes.as_slice()))
                .collect();
            match StreamingPackWriter::prepare_slice_parallel(&slice_items) {
                Ok(entries) => entries,
                Err(err) => {
                    cleanup_migration_error(
                        state,
                        writer,
                        to_migrate.get_mut(start..).unwrap_or(&mut []),
                    );
                    return Err(err);
                }
            }
        };
        drop(decoded);

        for entry in prepared_entries {
            if let Err(err) = writer.emit_prepared(entry) {
                cleanup_migration_error(
                    state,
                    writer,
                    to_migrate.get_mut(start..).unwrap_or(&mut []),
                );
                return Err(err);
            }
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
    let to_compress: Option<Vec<(ObjectId, Arc<Vec<u8>>)>> = {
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
            let payload = Arc::new(encoded.to_vec());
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
                promoted_items.push((id.clone(), Arc::new(encoded.to_vec())));
                register_in_flight(&mut state, &promoted_items);
                Some(promoted_items)
            } else if state.mem_staged_bytes.saturating_add(raw_len) <= MAX_MEM_BUFFER_BYTES {
                let payload = Arc::new(encoded.to_vec());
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
    let mut to_pack: Vec<(ObjectId, &[u8])> = Vec::with_capacity(items.len());
    let mut seen_in_call: HashSet<ObjectId> = HashSet::with_capacity(items.len());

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

    for &(ref id, bytes) in items {
        if !seen_in_call.insert(id.clone()) {
            continue;
        }
        let target = store.object_path(id);
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();

        let (already_staged, known_dir, missing_dir) = {
            let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.contains_staged_or_packed(id),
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
            if existing_loose_object_is_valid(&target, id)? {
                continue;
            }
            // Repair corrupt loose file on disk rather than hiding it in a pack.
            batch.stage_prepared_with_options(id.clone(), target, bytes, true)?;
            continue;
        }

        if pack_snapshot.contains(id)? {
            continue;
        }

        to_pack.push((id.clone(), bytes));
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
    let mut start = 0usize;
    while start < to_pack.len() {
        let mut end = start;
        let mut chunk_bytes = 0usize;
        while end < to_pack.len() {
            let item_len = to_pack.get(end).map_or(0, |(_, b)| b.len());
            if end > start && chunk_bytes.saturating_add(item_len) > max_chunk {
                break;
            }
            chunk_bytes = chunk_bytes.saturating_add(item_len);
            end = end.saturating_add(1);
        }
        let chunk = to_pack.get(start..end).unwrap_or(&[]);
        let prepared_entries = StreamingPackWriter::prepare_slice_parallel(chunk)?;
        {
            let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            ensure_pack_writer(store, &mut state)?;
            if let Some(pw) = state.pack_writer.as_mut() {
                for entry in prepared_entries {
                    pw.emit_prepared(entry)?;
                }
            }
        }
        start = end;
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
        StagedLookup::InMemory(bytes) => Ok((*bytes).clone()),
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
