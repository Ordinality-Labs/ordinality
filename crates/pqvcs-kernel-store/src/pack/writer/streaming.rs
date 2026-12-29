//! Incremental bounded-memory streaming packfile writer for [`FsStoreBatch`](crate::FsStoreBatch).
//!
//! Reuses [`PackEmitter`] to stream objects directly into a temporary v3
//! (`ORDPACK\x03`) `.pack` file under `objects/packs/`, preserving:
//! - bounded memory (`MAX_IN_FLIGHT_BYTES` / 16 MiB delta window),
//! - read-your-writes lookup & verification before `finish`, and
//! - two-phase atomic publication (`.pack` durable before `.idx`).

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::Arc;

use super::{
    build_window_key, publish_index_file_with_sync, validate_raw_object, PackEmitter,
    PreparedEntry, MAX_IN_FLIGHT_BYTES,
};
#[cfg(not(target_os = "linux"))]
use crate::fs::create_dirs_durably;
#[cfg(target_os = "linux")]
use crate::fs::record_missing_parents;
use crate::fs::{create_temp, sync_dir};
#[cfg(debug_assertions)]
use crate::pack::publish_hook;
use crate::pack::{
    alg_to_byte, invalid_data, IndexEntry, LookupHit, PackSummary, PackVersion, VerifiedPackFile,
    ENTRY_CRC_LEN, ENTRY_HEADER_LEN, HEADER_LEN, NEXT_PACK_ID, TRAILER_LEN,
};
use pqvcs_kernel::atomic_rename::{rename_with_retry, AtomicPublishSyncMode};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::combine_prefix_crc;
use pqvcs_kernel::store::try_map_parallel_with_bytes;

/// Minimum number of objects in a chunk before compressing them in parallel.
const PARALLEL_CHUNK_MIN_OBJECTS: usize = 8;

/// Combines `crc1` (prefix) and `crc2` (suffix) across an arbitrary `u64` byte length.
fn combine_crc_u64(mut crc1: u32, crc2: u32, mut len2: u64) -> u32 {
    // `combine_prefix_crc` shifts by up to 32-bit lengths per call; step in
    // 2 GiB chunks so any 64-bit packfile size stays exact on 32- and 64-bit targets.
    const CHUNK: u64 = 1u64 << 31;
    while len2 > CHUNK {
        crc1 = combine_prefix_crc(crc1, 0, CHUNK as usize);
        len2 = len2.saturating_sub(CHUNK);
    }
    combine_prefix_crc(crc1, crc2, usize::try_from(len2).unwrap_or(0))
}

/// Incremental v3 (`ORDPACK\x03`) streaming packfile writer.
pub(crate) struct StreamingPackWriter {
    packs_dir: PathBuf,
    pack_temp: PathBuf,
    alg: HashAlgorithm,
    format: PackVersion,
    emitter: PackEmitter,
    flushed_offset: u64,
    id_to_hit: HashMap<ObjectId, LookupHit>,
    read_pack: Option<Arc<VerifiedPackFile>>,
}

impl std::fmt::Debug for StreamingPackWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingPackWriter")
            .field("packs_dir", &self.packs_dir)
            .field("alg", &self.alg)
            .field("object_count", &self.id_to_hit.len())
            .finish()
    }
}

/// A finalized and renamed `.pack` file awaiting Stage 2 `.idx` publication.
///
/// Callers MUST ensure the `.pack` file data, its directory entry in
/// `packs_dir`, and any newly created parent directories of `packs_dir` are
/// durable on disk before calling [`publish_index`](Self::publish_index).
pub(crate) struct FinalizedPack {
    #[cfg(target_os = "linux")]
    packs_dir: PathBuf,
    pack_path: PathBuf,
    idx_path: PathBuf,
    alg: HashAlgorithm,
    count_u32: u32,
    uncompressed_bytes: u64,
    pack_bytes: u64,
    index_entries: Vec<IndexEntry>,
}

impl FinalizedPack {
    #[cfg(target_os = "linux")]
    pub(crate) fn packs_dir(&self) -> &Path {
        &self.packs_dir
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pack_path(&self) -> &Path {
        &self.pack_path
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn idx_path(&self) -> &Path {
        &self.idx_path
    }

    /// Runs `publish_hook::check_before_idx` (in debug builds) and atomically
    /// writes and renames the sorted `.idx` file with caller-selected sync
    /// options.
    pub(crate) fn publish_index(
        self,
        file_sync: AtomicPublishSyncMode,
        sync_parent_dir: bool,
    ) -> Result<PackSummary, KernelError> {
        #[cfg(debug_assertions)]
        publish_hook::check_before_idx()?;

        let idx_bytes = publish_index_file_with_sync(
            &self.idx_path,
            self.alg,
            &self.index_entries,
            file_sync,
            sync_parent_dir,
        )?;
        Ok(PackSummary {
            pack_path: self.pack_path,
            idx_path: self.idx_path,
            object_count: u64::from(self.count_u32),
            uncompressed_bytes: self.uncompressed_bytes,
            pack_bytes: self.pack_bytes,
            idx_bytes,
        })
    }
}

impl StreamingPackWriter {
    /// Creates a new temporary `.pack` file under `packs_dir` ready for incremental writes,
    /// durably creating any missing parent directories up front.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn new(packs_dir: PathBuf, alg: HashAlgorithm) -> Result<Self, KernelError> {
        create_dirs_durably(&packs_dir)?;
        Self::new_in_existing_dir(packs_dir, alg)
    }

    /// Creates a new temporary `.pack` file under `packs_dir` on Linux, deferring
    /// directory fsyncs by recording any newly created parent directories in
    /// `created_parents` so the batch's `syncfs(2)` or targeted fallback flushes them.
    #[cfg(target_os = "linux")]
    pub(crate) fn new_deferred_dir_sync(
        packs_dir: PathBuf,
        alg: HashAlgorithm,
        created_parents: &mut HashSet<PathBuf>,
    ) -> Result<Self, KernelError> {
        if !packs_dir.try_exists()? {
            record_missing_parents(&packs_dir, created_parents)?;
            fs::create_dir_all(&packs_dir)?;
        }
        Self::new_in_existing_dir(packs_dir, alg)
    }

    fn new_in_existing_dir(packs_dir: PathBuf, alg: HashAlgorithm) -> Result<Self, KernelError> {
        let (pack_temp, pack_file) = create_temp(&packs_dir)?;
        let format = PackVersion::V3;
        let emitter = match PackEmitter::new_streaming(pack_file, alg, format) {
            Ok(emitter) => emitter,
            Err(err) => {
                let _ = fs::remove_file(&pack_temp);
                return Err(err);
            }
        };
        Ok(Self {
            packs_dir,
            pack_temp,
            alg,
            format,
            emitter,
            flushed_offset: 0,
            id_to_hit: HashMap::new(),
            read_pack: None,
        })
    }

    /// Returns whether `id` has already been streamed into this pack writer.
    pub(crate) fn contains(&self, id: &ObjectId) -> bool {
        self.id_to_hit.contains_key(id)
    }

    /// Compresses and prepares a single object for emission.
    pub(crate) fn prepare_single(id: ObjectId, raw: Vec<u8>) -> Result<PreparedEntry, KernelError> {
        let uncompressed_len = validate_raw_object(&raw)?;
        let format = PackVersion::V3;
        let compressed = format.compress_base(&raw).filter(|c| c.len() < raw.len());
        let window_key = build_window_key(&raw, format);
        Ok(PreparedEntry {
            seq: 0,
            id,
            raw,
            uncompressed_len,
            compressed,
            window_key,
            _permit: None,
        })
    }

    /// Compresses a bounded slice of `(ObjectId, &[u8])` items, using bounded
    /// worker threads when the chunk is large enough.
    pub(crate) fn prepare_slice_parallel(
        items: &[(ObjectId, &[u8])],
    ) -> Result<Vec<PreparedEntry>, KernelError> {
        let format = PackVersion::V3;
        if items.len() < PARALLEL_CHUNK_MIN_OBJECTS {
            let mut out = Vec::with_capacity(items.len());
            for (id, bytes) in items {
                out.push(Self::prepare_single(id.clone(), bytes.to_vec())?);
            }
            return Ok(out);
        }
        let total_bytes: usize = items
            .iter()
            .fold(0usize, |acc, (_, b)| acc.saturating_add(b.len()));
        try_map_parallel_with_bytes(items, total_bytes, |(id, bytes)| {
            let raw = bytes.to_vec();
            let uncompressed_len = validate_raw_object(&raw)?;
            let compressed = format.compress_base(&raw).filter(|c| c.len() < raw.len());
            let window_key = build_window_key(&raw, format);
            Ok(PreparedEntry {
                seq: 0,
                id: id.clone(),
                raw,
                uncompressed_len,
                compressed,
                window_key,
                _permit: None,
            })
        })
    }

    /// Returns the maximum in-flight byte budget per compression chunk (16 MiB).
    pub(crate) const fn max_chunk_bytes() -> usize {
        MAX_IN_FLIGHT_BYTES
    }

    /// Streams an already-prepared entry into the packfile if not already present.
    pub(crate) fn emit_prepared(&mut self, entry: PreparedEntry) -> Result<(), KernelError> {
        if self.id_to_hit.contains_key(&entry.id) {
            return Ok(());
        }
        let id = entry.id.clone();
        let hit = self.emitter.emit(entry)?;
        self.id_to_hit.insert(id, hit);
        Ok(())
    }

    /// Streams a raw object into the packfile if not already present.
    pub(crate) fn emit_raw(&mut self, id: ObjectId, raw: Vec<u8>) -> Result<(), KernelError> {
        if self.id_to_hit.contains_key(&id) {
            return Ok(());
        }
        let entry = Self::prepare_single(id, raw)?;
        self.emit_prepared(entry)
    }

    /// Prepares a read handle and `LookupHit` for reading `id` back before `finish`.
    ///
    /// Flushes the buffered pack writer only if the requested entry has not yet
    /// been flushed to the OS page cache.
    pub(crate) fn read_handle_for(
        &mut self,
        id: &ObjectId,
    ) -> Result<Option<(Arc<VerifiedPackFile>, LookupHit)>, KernelError> {
        let Some(&hit) = self.id_to_hit.get(id) else {
            return Ok(None);
        };
        let entry_end = hit
            .offset
            .saturating_add(u64::try_from(ENTRY_HEADER_LEN).unwrap_or(9))
            .saturating_add(u64::from(hit.stored_len))
            .saturating_add(u64::try_from(ENTRY_CRC_LEN).unwrap_or(4));
        if self.flushed_offset < entry_end {
            self.emitter.pack_writer.flush()?;
            self.flushed_offset = self.emitter.offset;
        }
        let pack = match &self.read_pack {
            Some(pack) => Arc::clone(pack),
            None => {
                let file = File::open(&self.pack_temp)?;
                let pack_id = NEXT_PACK_ID.fetch_add(1, AtomicOrdering::Relaxed);
                let verified = Arc::new(VerifiedPackFile {
                    file,
                    alg: self.alg,
                    version: self.format,
                    pack_id,
                });
                self.read_pack = Some(Arc::clone(&verified));
                verified
            }
        };
        Ok(Some((pack, hit)))
    }

    /// Stage 1 of packfile publication: finalizes the `.pack` header and CRC32C
    /// trailer, optionally syncs the `.pack` file, renames it into `packs_dir`,
    /// and optionally syncs `packs_dir`.
    ///
    /// When `sync_pack` is `false`, the caller MUST issue a durability barrier
    /// (such as Linux `syncfs(2)` or targeted `sync_data` + `sync_dir`) before
    /// calling [`FinalizedPack::publish_index`].
    ///
    /// Returns `Ok(None)` and deletes the temporary file if no objects were emitted.
    pub(crate) fn finalize_and_rename_pack(
        mut self,
        sync_pack: bool,
    ) -> Result<Option<FinalizedPack>, KernelError> {
        // Release any read handle before renaming (required on Windows).
        self.read_pack = None;

        if self.emitter.index_entries.is_empty() {
            self.abort();
            return Ok(None);
        }

        let count_u32 = match u32::try_from(self.emitter.index_entries.len()) {
            Ok(c) => c,
            Err(_) => {
                self.abort();
                return Err(KernelError::InvalidParams(
                    "too many objects for one packfile",
                ));
            }
        };

        let mut final_header = [0u8; HEADER_LEN];
        if let Some(slot) = final_header.get_mut(..8) {
            slot.copy_from_slice(self.format.magic());
        }
        if let Some(slot) = final_header.get_mut(8) {
            *slot = alg_to_byte(self.alg);
        }
        if let Some(slot) = final_header.get_mut(12..16) {
            slot.copy_from_slice(&count_u32.to_be_bytes());
        }

        let header_len_u64 = u64::try_from(HEADER_LEN).unwrap_or(16);
        let entries_len = self.emitter.offset.saturating_sub(header_len_u64);
        let header_crc = crc32c::crc32c(&final_header);
        let pack_crc = combine_crc_u64(header_crc, self.emitter.pack_crc, entries_len);
        let trailer = pack_crc.to_be_bytes();

        let pack_bytes = self
            .emitter
            .offset
            .checked_add(u64::try_from(TRAILER_LEN).unwrap_or(4))
            .ok_or_else(|| invalid_data("pack total length overflow"))?;

        let write_result: io::Result<()> = (|| {
            self.emitter.pack_writer.write_all(&trailer)?;
            self.emitter.hash_ctx.update(&final_header);
            self.emitter.hash_ctx.update(&trailer);
            let mut pack_file = self
                .emitter
                .pack_writer
                .into_inner()
                .map_err(|e| e.into_error())?;
            pack_file.seek(SeekFrom::Start(0))?;
            pack_file.write_all(&final_header)?;
            if sync_pack {
                pack_file.sync_data()?;
            }
            drop(pack_file);
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&self.pack_temp);
            return Err(err.into());
        }

        let mut index_entries = self.emitter.index_entries;
        index_entries.sort_by(|a, b| a.digest.cmp(&b.digest));

        let pack_digest = self.emitter.hash_ctx.finish();
        let id_slice = pack_digest
            .as_ref()
            .get(..16)
            .unwrap_or_else(|| pack_digest.as_ref());
        let base_name = format!("pack-{}", hex::encode(id_slice));
        let pack_path = self.packs_dir.join(format!("{base_name}.pack"));
        let idx_path = self.packs_dir.join(format!("{base_name}.idx"));

        if let Err(err) = rename_with_retry(&self.pack_temp, &pack_path) {
            let _ = fs::remove_file(&self.pack_temp);
            return Err(err.into());
        }
        if sync_pack {
            sync_dir(&self.packs_dir)?;
        }

        Ok(Some(FinalizedPack {
            #[cfg(target_os = "linux")]
            packs_dir: self.packs_dir,
            pack_path,
            idx_path,
            alg: self.alg,
            count_u32,
            uncompressed_bytes: self.emitter.total_uncompressed,
            pack_bytes,
            index_entries,
        }))
    }

    /// Finalizes the `.pack` header and CRC32C trailer, syncs and renames `.pack`,
    /// then atomically publishes the sorted `.idx` file.
    ///
    /// Returns `Ok(None)` and deletes the temporary file if no objects were emitted.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn finish_and_publish(self) -> Result<Option<PackSummary>, KernelError> {
        let Some(finalized) = self.finalize_and_rename_pack(true)? else {
            return Ok(None);
        };
        finalized
            .publish_index(AtomicPublishSyncMode::SyncData, true)
            .map(Some)
    }

    /// Drops open handles and deletes the uncommitted temporary `.pack` file.
    pub(crate) fn abort(self) {
        let pack_temp = self.pack_temp;
        drop(self.read_pack);
        drop(self.emitter);
        let _ = fs::remove_file(&pack_temp);
    }
}
