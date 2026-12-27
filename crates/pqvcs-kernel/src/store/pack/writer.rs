//! Streaming v2 offset-delta packfile writer (and v1 writer for test coverage).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};

use super::delta::DeltaIndex;
#[cfg(debug_assertions)]
use super::publish_hook;
use super::window::{
    extract_domain_tag, size_bucket, DeltaWindow, SelectedDelta, WindowKey, MAX_DELTA_OBJECT_LEN,
    MAX_WINDOW_TOTAL_BYTES,
};
use super::{
    alg_to_byte, invalid_data, IndexEntry, PackSummary, PackVersion, COMP_OFS_DELTA_LZ4,
    COMP_OFS_DELTA_RAW, COMP_OFS_DELTA_ZSTD, COMP_RAW, ENTRY_HEADER_LEN, HEADER_LEN, IDX_MAGIC,
    IDX_RECORD_META_LEN, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN, PACK_WRITE_BUF_CAPACITY,
    TRAILER_LEN,
};
use crate::atomic_rename::{atomic_publish_file, rename_with_retry, AtomicPublishOptions};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::log::combine_prefix_crc;
use crate::store::fs::{create_dirs_durably, create_temp, sync_dir, MAX_OBJECT_LEN};

/// Minimum number of unique objects required before spawning worker threads.
const PARALLEL_PACK_MIN_OBJECTS: usize = 32;
/// Maximum total raw payload bytes allowed in flight across producer, worker,
/// and emitter queues (16 MiB, matching `MAX_WINDOW_TOTAL_BYTES`).
const MAX_IN_FLIGHT_BYTES: usize = MAX_WINDOW_TOTAL_BYTES;

fn default_worker_count(object_count: usize) -> usize {
    if object_count < PARALLEL_PACK_MIN_OBJECTS {
        return 1;
    }
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
}

struct BudgetState {
    in_flight: usize,
    cancelled: bool,
}

struct InFlightBudget {
    max_bytes: usize,
    state: Mutex<BudgetState>,
    changed: Condvar,
}

impl InFlightBudget {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new(BudgetState {
                in_flight: 0,
                cancelled: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn acquire(self: &Arc<Self>, bytes: usize) -> Option<BudgetPermit> {
        let charge = bytes.max(1);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !guard.cancelled
            && guard.in_flight > 0
            && guard.in_flight.saturating_add(charge) > self.max_bytes
        {
            guard = self
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if guard.cancelled {
            return None;
        }
        guard.in_flight = guard.in_flight.saturating_add(charge);
        Some(BudgetPermit {
            budget: Arc::clone(self),
            bytes: charge,
        })
    }

    fn cancel(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.cancelled = true;
        self.changed.notify_all();
    }

    fn release(&self, bytes: usize) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_flight = guard.in_flight.saturating_sub(bytes);
        self.changed.notify_all();
    }
}

struct BudgetPermit {
    budget: Arc<InFlightBudget>,
    bytes: usize,
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

struct WorkItem {
    seq: usize,
    id: ObjectId,
    raw: Vec<u8>,
    uncompressed_len: u32,
    _permit: BudgetPermit,
}

struct PreparedEntry {
    seq: usize,
    id: ObjectId,
    raw: Vec<u8>,
    uncompressed_len: u32,
    compressed: Option<Vec<u8>>,
    window_key: Option<WindowKey>,
    prebuilt_index: Option<DeltaIndex>,
    _permit: Option<BudgetPermit>,
}

fn write_pack_chunk(
    writer: &mut impl Write,
    hash: &mut aws_lc_rs::digest::Context,
    off: &mut u64,
    chunk: &[u8],
) -> io::Result<()> {
    writer.write_all(chunk)?;
    hash.update(chunk);
    let len_u64 =
        u64::try_from(chunk.len()).map_err(|_| invalid_data("pack chunk length overflow"))?;
    *off = off
        .checked_add(len_u64)
        .ok_or_else(|| invalid_data("pack offset overflow"))?;
    Ok(())
}

fn encode_delta_payload(selected: &SelectedDelta) -> Result<(u8, Vec<u8>), KernelError> {
    let raw_delta_len = u32::try_from(selected.raw_delta_len)
        .map_err(|_| invalid_data("delta length exceeds u32"))?;
    match selected.comp {
        COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => {
            let comp_total = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(selected.body.len());
            let mut buf = Vec::with_capacity(comp_total);
            buf.extend_from_slice(&selected.rel_offset.to_be_bytes());
            buf.extend_from_slice(&raw_delta_len.to_be_bytes());
            buf.extend_from_slice(&selected.body);
            Ok((selected.comp, buf))
        }
        COMP_OFS_DELTA_RAW => {
            let raw_total = OFS_DELTA_HEADER_LEN.saturating_add(selected.body.len());
            let mut buf = Vec::with_capacity(raw_total);
            buf.extend_from_slice(&selected.rel_offset.to_be_bytes());
            buf.extend_from_slice(&selected.body);
            Ok((COMP_OFS_DELTA_RAW, buf))
        }
        _ => Err(invalid_data("invalid selected delta compression mode").into()),
    }
}

fn validate_raw_object(raw: &[u8]) -> Result<u32, KernelError> {
    if u64::try_from(raw.len()).map_or(true, |n| n > MAX_OBJECT_LEN) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB").into());
    }
    u32::try_from(raw.len())
        .map_err(|_| invalid_data("object length exceeds u32"))
        .map_err(KernelError::from)
}

fn build_window_key(raw: &[u8], format: PackVersion) -> Option<WindowKey> {
    if format.delta_codec().is_some() && raw.len() <= MAX_DELTA_OBJECT_LEN {
        Some(WindowKey {
            tag: extract_domain_tag(raw).to_vec(),
            size_bucket: size_bucket(raw.len()),
        })
    } else {
        None
    }
}

struct PackEmitter {
    pack_writer: io::BufWriter<fs::File>,
    hash_ctx: aws_lc_rs::digest::Context,
    pack_crc: u32,
    offset: u64,
    index_entries: Vec<IndexEntry>,
    total_uncompressed: u64,
    delta_window: DeltaWindow,
    format: PackVersion,
}

impl PackEmitter {
    fn new(
        pack_file: fs::File,
        alg: HashAlgorithm,
        pack_header: &[u8; HEADER_LEN],
        capacity: usize,
        format: PackVersion,
    ) -> Result<Self, KernelError> {
        let mut hash_ctx = aws_lc_rs::digest::Context::new(match alg {
            HashAlgorithm::Sha384 => &aws_lc_rs::digest::SHA384,
            HashAlgorithm::Sha512 => &aws_lc_rs::digest::SHA512,
        });
        let pack_crc = crc32c::crc32c(pack_header);
        let mut offset: u64 = 0;
        let mut pack_writer = io::BufWriter::with_capacity(PACK_WRITE_BUF_CAPACITY, pack_file);
        write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, pack_header)?;
        Ok(Self {
            pack_writer,
            hash_ctx,
            pack_crc,
            offset,
            index_entries: Vec::with_capacity(capacity),
            total_uncompressed: 0,
            delta_window: DeltaWindow::new(),
            format,
        })
    }

    fn emit(&mut self, entry: PreparedEntry) -> Result<(), KernelError> {
        let PreparedEntry {
            id,
            raw,
            uncompressed_len,
            compressed,
            window_key,
            prebuilt_index,
            ..
        } = entry;

        let entry_offset = self.offset;
        let (base_comp, base_payload) = match compressed.as_deref() {
            Some(c) if c.len() < raw.len() => (self.format.base_codec(), c),
            _ => (COMP_RAW, raw.as_slice()),
        };

        let delta_choice = match (window_key.as_ref(), self.format.delta_codec()) {
            (Some(key), Some(delta_codec)) => self.delta_window.find_best_delta(
                key,
                &raw,
                entry_offset,
                base_payload.len(),
                delta_codec,
            ),
            _ => None,
        };

        let (comp, owned_delta, entry_depth) = if let Some(selected) = delta_choice {
            let depth = selected.depth;
            let (d_comp, d_payload) = encode_delta_payload(&selected)?;
            if d_payload.len() < base_payload.len() {
                (d_comp, Some(d_payload), depth)
            } else {
                (base_comp, None, 0)
            }
        } else {
            (base_comp, None, 0)
        };

        let payload: &[u8] = match &owned_delta {
            Some(buf) => buf.as_slice(),
            None => base_payload,
        };

        let stored_len =
            u32::try_from(payload.len()).map_err(|_| invalid_data("stored length exceeds u32"))?;

        let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
        if let Some(slot) = entry_hdr.get_mut(0) {
            *slot = comp;
        }
        if let Some(slot) = entry_hdr.get_mut(1..5) {
            slot.copy_from_slice(&uncompressed_len.to_be_bytes());
        }
        if let Some(slot) = entry_hdr.get_mut(5..9) {
            slot.copy_from_slice(&stored_len.to_be_bytes());
        }
        let mut entry_crc = crc32c::crc32c(&entry_hdr);
        entry_crc = crc32c::crc32c_append(entry_crc, payload);
        let entry_crc_bytes = entry_crc.to_be_bytes();

        self.total_uncompressed = self
            .total_uncompressed
            .saturating_add(u64::from(uncompressed_len));

        write_pack_chunk(
            &mut self.pack_writer,
            &mut self.hash_ctx,
            &mut self.offset,
            &entry_hdr,
        )?;
        write_pack_chunk(
            &mut self.pack_writer,
            &mut self.hash_ctx,
            &mut self.offset,
            payload,
        )?;
        write_pack_chunk(
            &mut self.pack_writer,
            &mut self.hash_ctx,
            &mut self.offset,
            &entry_crc_bytes,
        )?;

        let entry_body_len = ENTRY_HEADER_LEN
            .checked_add(payload.len())
            .ok_or_else(|| invalid_data("pack entry length overflow"))?;
        self.pack_crc = combine_prefix_crc(self.pack_crc, entry_crc, entry_body_len);
        self.pack_crc = crc32c::crc32c_append(self.pack_crc, &entry_crc_bytes);

        self.index_entries.push(IndexEntry {
            digest: id.digest().to_vec(),
            offset: entry_offset,
            stored_len,
            uncompressed_len,
        });

        if let Some(key) = window_key {
            match prebuilt_index {
                Some(index) => {
                    self.delta_window
                        .insert_indexed(key, entry_offset, entry_depth, raw, index);
                }
                None => {
                    self.delta_window
                        .insert(key, entry_offset, entry_depth, raw);
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<PackBuildOutput, KernelError> {
        let trailer = self.pack_crc.to_be_bytes();
        self.pack_writer.write_all(&trailer)?;
        self.hash_ctx.update(&trailer);
        let pack_bytes = self
            .offset
            .checked_add(u64::try_from(TRAILER_LEN).unwrap_or(4))
            .ok_or_else(|| invalid_data("pack total length overflow"))?;
        let pack_file = self.pack_writer.into_inner().map_err(|e| e.into_error())?;
        pack_file.sync_data()?;
        Ok(PackBuildOutput {
            index_entries: self.index_entries,
            uncompressed_bytes: self.total_uncompressed,
            pack_bytes,
            pack_digest: self.hash_ctx.finish(),
        })
    }
}

struct PackBuildOutput {
    index_entries: Vec<IndexEntry>,
    uncompressed_bytes: u64,
    pack_bytes: u64,
    pack_digest: aws_lc_rs::digest::Digest,
}

fn build_pack_inline<F>(
    pack_file: fs::File,
    alg: HashAlgorithm,
    pack_header: &[u8; HEADER_LEN],
    ids: &[ObjectId],
    load_object: &mut F,
    format: PackVersion,
) -> Result<PackBuildOutput, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    let mut emitter = PackEmitter::new(pack_file, alg, pack_header, ids.len(), format)?;
    for (seq, id) in ids.iter().enumerate() {
        let raw = load_object(id)?;
        let uncompressed_len = validate_raw_object(&raw)?;
        let compressed = format.compress_base(&raw);
        let window_key = build_window_key(&raw, format);
        emitter.emit(PreparedEntry {
            seq,
            id: id.clone(),
            raw,
            uncompressed_len,
            compressed,
            window_key,
            prebuilt_index: None,
            _permit: None,
        })?;
    }
    emitter.finish()
}

fn build_pack_parallel<F>(
    pack_file: fs::File,
    alg: HashAlgorithm,
    pack_header: &[u8; HEADER_LEN],
    ids: &[ObjectId],
    load_object: &mut F,
    format: PackVersion,
    worker_count: usize,
) -> Result<PackBuildOutput, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    let workers = worker_count.max(1);
    let queue_cap = workers.saturating_mul(2).clamp(4, 32);
    let (work_tx, work_rx) = mpsc::sync_channel::<WorkItem>(queue_cap);
    let (result_tx, result_rx) = mpsc::sync_channel::<PreparedEntry>(queue_cap);
    let shared_work_rx = Arc::new(Mutex::new(work_rx));
    let cancel = Arc::new(AtomicBool::new(false));
    let budget = Arc::new(InFlightBudget::new(MAX_IN_FLIGHT_BYTES));
    let total_objects = ids.len();

    std::thread::scope(|scope| {
        // Stage 2: Parallel worker threads performing base compression and DeltaIndex::new.
        for _ in 0..workers {
            let rx = Arc::clone(&shared_work_rx);
            let tx = result_tx.clone();
            let cancel_w = Arc::clone(&cancel);
            scope.spawn(move || loop {
                if cancel_w.load(Ordering::Acquire) {
                    break;
                }
                let next_item = {
                    let guard = rx.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.recv()
                };
                let Ok(item) = next_item else {
                    break;
                };
                if cancel_w.load(Ordering::Acquire) {
                    break;
                }
                let compressed = format.compress_base(&item.raw);
                let window_key = build_window_key(&item.raw, format);
                let prebuilt_index =
                    if window_key.is_some() && item.raw.len() <= MAX_WINDOW_TOTAL_BYTES {
                        Some(DeltaIndex::new(&item.raw))
                    } else {
                        None
                    };
                let prepared = PreparedEntry {
                    seq: item.seq,
                    id: item.id,
                    raw: item.raw,
                    uncompressed_len: item.uncompressed_len,
                    compressed,
                    window_key,
                    prebuilt_index,
                    _permit: Some(item._permit),
                };
                if tx.send(prepared).is_err() {
                    break;
                }
            });
        }
        // Drop the producer-side sender clone so `result_rx` closes once all workers exit.
        drop(result_tx);

        // Stage 3: Ordered emitter thread reconstructing caller sequence and writing `.pack`.
        let cancel_e = Arc::clone(&cancel);
        let budget_e = Arc::clone(&budget);
        let emitter_handle = scope.spawn(move || -> Result<PackBuildOutput, KernelError> {
            let mut emitter =
                match PackEmitter::new(pack_file, alg, pack_header, total_objects, format) {
                    Ok(em) => em,
                    Err(e) => {
                        cancel_e.store(true, Ordering::Release);
                        budget_e.cancel();
                        return Err(e);
                    }
                };
            let mut pending: BTreeMap<usize, PreparedEntry> = BTreeMap::new();
            let mut expected_seq: usize = 0;

            while let Ok(item) = result_rx.recv() {
                if cancel_e.load(Ordering::Acquire) {
                    break;
                }
                pending.insert(item.seq, item);
                while let Some(ready) = pending.remove(&expected_seq) {
                    if let Err(e) = emitter.emit(ready) {
                        cancel_e.store(true, Ordering::Release);
                        budget_e.cancel();
                        drop(pending);
                        drop(result_rx);
                        return Err(e);
                    }
                    expected_seq = expected_seq.saturating_add(1);
                }
            }

            if cancel_e.load(Ordering::Acquire) {
                return Err(
                    io::Error::new(io::ErrorKind::Interrupted, "pack build cancelled").into(),
                );
            }
            if expected_seq != total_objects {
                return Err(
                    invalid_data("pack pipeline terminated before emitting all objects").into(),
                );
            }
            emitter.finish()
        });

        // Stage 1: Producer on calling thread preserving `FnMut` `load_object` in caller order.
        let mut producer_err: Option<KernelError> = None;
        for (seq, id) in ids.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let raw = match load_object(id) {
                Ok(bytes) => bytes,
                Err(e) => {
                    producer_err = Some(e);
                    cancel.store(true, Ordering::Release);
                    budget.cancel();
                    break;
                }
            };
            let uncompressed_len = match validate_raw_object(&raw) {
                Ok(len) => len,
                Err(e) => {
                    producer_err = Some(e);
                    cancel.store(true, Ordering::Release);
                    budget.cancel();
                    break;
                }
            };
            let Some(permit) = budget.acquire(raw.len()) else {
                break;
            };
            let item = WorkItem {
                seq,
                id: id.clone(),
                raw,
                uncompressed_len,
                _permit: permit,
            };
            if work_tx.send(item).is_err() {
                break;
            }
        }
        // Close work channel so workers drain and exit cleanly.
        drop(work_tx);

        let emitter_res = match emitter_handle.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("pack emitter thread failed").into()),
        };

        if let Some(err) = producer_err {
            Err(err)
        } else {
            emitter_res
        }
    })
}

fn write_pack_stream_with_options<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    mut ids: Vec<ObjectId>,
    mut load_object: F,
    format: PackVersion,
    worker_count: Option<usize>,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    if ids.is_empty() {
        return Err(KernelError::InvalidParams("cannot write an empty packfile"));
    }
    for id in &ids {
        if id.alg() != alg {
            return Err(KernelError::InvalidParams(
                "packfile objects must share one hash algorithm",
            ));
        }
    }

    let mut seen_ids = HashSet::with_capacity(ids.len());
    ids.retain(|id| seen_ids.insert(id.clone()));

    let count_u32 = u32::try_from(ids.len())
        .map_err(|_| KernelError::InvalidParams("too many objects for one packfile"))?;

    create_dirs_durably(packs_dir)?;
    let (pack_temp, pack_file) = create_temp(packs_dir)?;

    let magic = format.magic();
    let mut pack_header = [0u8; HEADER_LEN];
    if let Some(slot) = pack_header.get_mut(..8) {
        slot.copy_from_slice(magic);
    }
    if let Some(slot) = pack_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = pack_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }

    let effective_workers = worker_count.unwrap_or_else(|| default_worker_count(ids.len()));
    let build_result = if effective_workers <= 1 {
        build_pack_inline(pack_file, alg, &pack_header, &ids, &mut load_object, format)
    } else {
        build_pack_parallel(
            pack_file,
            alg,
            &pack_header,
            &ids,
            &mut load_object,
            format,
            effective_workers,
        )
    };

    let PackBuildOutput {
        mut index_entries,
        uncompressed_bytes,
        pack_bytes,
        pack_digest,
    } = match build_result {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&pack_temp);
            return Err(e);
        }
    };
    index_entries.sort_by(|a, b| a.digest.cmp(&b.digest));

    let id_slice = pack_digest
        .as_ref()
        .get(..16)
        .unwrap_or_else(|| pack_digest.as_ref());
    let base_name = format!("pack-{}", hex::encode(id_slice));
    let pack_path = packs_dir.join(format!("{base_name}.pack"));
    let idx_path = packs_dir.join(format!("{base_name}.idx"));

    if let Err(e) = rename_with_retry(&pack_temp, &pack_path) {
        let _ = fs::remove_file(&pack_temp);
        return Err(e.into());
    }
    sync_dir(packs_dir)?;

    #[cfg(debug_assertions)]
    publish_hook::check_before_idx()?;

    // Build and atomically publish the sorted index.
    let digest_len_u8 =
        u8::try_from(alg.len()).map_err(|_| invalid_data("digest length exceeds u8"))?;
    let mut idx_bytes_buf = Vec::new();
    let record_len = alg.len().saturating_add(IDX_RECORD_META_LEN);
    let expected_idx_len = HEADER_LEN
        .saturating_add(index_entries.len().saturating_mul(record_len))
        .saturating_add(TRAILER_LEN);
    idx_bytes_buf
        .try_reserve_exact(expected_idx_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;

    let mut idx_header = [0u8; HEADER_LEN];
    if let Some(slot) = idx_header.get_mut(..8) {
        slot.copy_from_slice(IDX_MAGIC);
    }
    if let Some(slot) = idx_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = idx_header.get_mut(9) {
        *slot = digest_len_u8;
    }
    if let Some(slot) = idx_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }
    idx_bytes_buf.extend_from_slice(&idx_header);

    for entry in &index_entries {
        idx_bytes_buf.extend_from_slice(&entry.digest);
        idx_bytes_buf.extend_from_slice(&entry.offset.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.stored_len.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.uncompressed_len.to_be_bytes());
    }

    let idx_crc = crc32c::crc32c(&idx_bytes_buf);
    idx_bytes_buf.extend_from_slice(&idx_crc.to_be_bytes());

    atomic_publish_file(
        &idx_path,
        &idx_bytes_buf,
        AtomicPublishOptions::default().with_temp_prefix(".tmp"),
    )
    .map_err(io::Error::from)?;

    let idx_bytes =
        u64::try_from(idx_bytes_buf.len()).map_err(|_| invalid_data("index length exceeds u64"))?;
    let object_count = u64::from(count_u32);

    Ok(PackSummary {
        pack_path,
        idx_path,
        object_count,
        uncompressed_bytes,
        pack_bytes,
        idx_bytes,
    })
}

/// Streams objects identified by `ids` into a new v2 delta-compressed `.pack`
/// and sorted `.idx` under `packs_dir`, publishing `.pack` then `.idx`
/// atomically with fsync.
///
/// Target IDs are validated and deduplicated deterministically in caller-provided
/// order (keeping the first occurrence of each ID) so `.pack` entries follow
/// the caller's locality order while `.idx` records are sorted strictly by
/// cryptographic digest before publication. Every unique object is loaded once.
#[doc(hidden)]
pub fn write_pack_stream<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    ids: Vec<ObjectId>,
    load_object: F,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    write_pack_stream_with_options(packs_dir, alg, ids, load_object, PackVersion::V3, None)
}

/// Test-only helper exposing explicit worker-count selection for byte-for-byte
/// parity and error-handling tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_pack_stream_with_workers<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    ids: Vec<ObjectId>,
    load_object: F,
    worker_count: usize,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    write_pack_stream_with_options(
        packs_dir,
        alg,
        ids,
        load_object,
        PackVersion::V3,
        Some(worker_count.max(1)),
    )
}

#[cfg(debug_assertions)]
fn write_objects_in_format(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
    format: PackVersion,
) -> Result<PackSummary, KernelError> {
    let mut ids = Vec::with_capacity(objects.len());
    let mut payloads = std::collections::HashMap::with_capacity(objects.len());
    for (id, bytes) in objects {
        ids.push(id.clone());
        payloads.entry(id).or_insert(bytes);
    }
    ids.sort_by(|a, b| a.digest().cmp(b.digest()));
    write_pack_stream_with_options(
        packs_dir,
        alg,
        ids,
        |id| {
            payloads
                .remove(id)
                .ok_or_else(|| KernelError::NotFound(id.clone()))
        },
        format,
        None,
    )
}

/// Writes `objects` into a new v3 Zstd delta-compressed `.pack` and sorted `.idx`
/// under `packs_dir`, publishing `.pack` then `.idx` atomically with fsync.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    write_objects_in_format(packs_dir, alg, objects, PackVersion::V3)
}

/// Streams objects into a legacy v2 (`ORDPACK\x02`) `.pack` and `.idx` pair
/// for golden-vector parity and GC upgrade tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_v2_pack_stream<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    ids: Vec<ObjectId>,
    load_object: F,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    write_pack_stream_with_options(packs_dir, alg, ids, load_object, PackVersion::V2, None)
}

/// Writes `objects` into a legacy v2 (`ORDPACK\x02`) `.pack` and `.idx` pair
/// for backward-compatibility and GC upgrade tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_v2_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    write_objects_in_format(packs_dir, alg, objects, PackVersion::V2)
}

/// Writes `objects` into a legacy v1 (`ORDPACK\x01`) `.pack` and `.idx` pair
/// for backward-compatibility and GC upgrade tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_v1_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    write_objects_in_format(packs_dir, alg, objects, PackVersion::V1)
}

#[cfg(test)]
mod tests {
    use super::super::window::DeltaCodec;
    use super::{
        encode_delta_payload, size_bucket, DeltaWindow, WindowKey, COMP_OFS_DELTA_LZ4,
        COMP_OFS_DELTA_RAW, MAX_WINDOW_TOTAL_BYTES, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN,
    };
    use crate::store::pack::delta::{apply_delta, DeltaIndex};

    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (len - out.len()).min(bytes.len());
            out.extend_from_slice(&bytes[..take]);
        }
        out
    }

    #[test]
    fn selected_delta_single_pass_lz4_and_raw_framing_parity() {
        let base = pseudo_random_bytes(0xA1A1, 16_384);
        let key = WindowKey {
            tag: b"blob".to_vec(),
            size_bucket: size_bucket(base.len()),
        };
        let mut window = DeltaWindow::new();
        window.insert(key.clone(), 100, 0, base.clone());
        let lz4 = DeltaCodec::Lz4;
        // 1. Target with a repetitive literal tail so LZ4 delta beats raw delta.
        let mut target_lz4 = base.clone();
        target_lz4[8_000..8_512].fill(b'Q');
        let off1 = 2_000u64;
        let selected_lz4 = window
            .find_best_delta(&key, &target_lz4, off1, target_lz4.len(), lz4)
            .unwrap();
        assert_eq!(selected_lz4.comp, COMP_OFS_DELTA_LZ4);
        assert_eq!(selected_lz4.rel_offset, off1 - 100);
        assert_eq!(selected_lz4.depth, 1);

        let (comp_lz4, framed_lz4) = encode_delta_payload(&selected_lz4).unwrap();
        assert_eq!(comp_lz4, COMP_OFS_DELTA_LZ4);
        assert_eq!(
            framed_lz4.len(),
            OFS_DELTA_LZ4_HEADER_LEN + selected_lz4.body.len()
        );
        assert_eq!(
            u64::from_be_bytes(framed_lz4[..8].try_into().unwrap()),
            selected_lz4.rel_offset
        );
        let raw_delta_len = u32::from_be_bytes(framed_lz4[8..12].try_into().unwrap()) as usize;
        assert_eq!(raw_delta_len, selected_lz4.raw_delta_len);
        let decompressed = lz4_flex::block::decompress(&framed_lz4[12..], raw_delta_len).unwrap();
        assert_eq!(
            apply_delta(&base, &decompressed, target_lz4.len()).unwrap(),
            target_lz4
        );

        // 2. Target with a tiny single-byte edit so raw delta (< 32 bytes) wins.
        let mut target_raw = base.clone();
        target_raw[4_096] ^= 0xFF;
        let off2 = 3_000u64;
        let selected_raw = window
            .find_best_delta(&key, &target_raw, off2, target_raw.len(), lz4)
            .unwrap();
        assert_eq!(selected_raw.comp, COMP_OFS_DELTA_RAW);

        let (comp_raw, framed_raw) = encode_delta_payload(&selected_raw).unwrap();
        assert_eq!(comp_raw, COMP_OFS_DELTA_RAW);
        assert_eq!(
            framed_raw.len(),
            OFS_DELTA_HEADER_LEN + selected_raw.body.len()
        );
        assert_eq!(
            u64::from_be_bytes(framed_raw[..8].try_into().unwrap()),
            off2 - 100
        );
        assert_eq!(
            apply_delta(&base, &framed_raw[8..], target_raw.len()).unwrap(),
            target_raw
        );
    }

    #[test]
    fn delta_window_eviction_accounts_for_index_memory_under_cap() {
        let mut window = DeltaWindow::new();
        let raw_len = 65_536usize;
        let sample = pseudo_random_bytes(0x7777, raw_len);
        let index_bytes = DeltaIndex::new(&sample).memory_bytes();
        assert!(index_bytes > raw_len);

        // Insert 64 distinct-bucket 64 KiB entries: raw bytes = 4 MiB (< 16 MiB),
        // but raw + DeltaIndex = 20 MiB (> 16 MiB), forcing eviction under MAX_WINDOW_TOTAL_BYTES.
        for i in 0..64u64 {
            let key = WindowKey {
                tag: format!("tag-{i:02}").into_bytes(),
                size_bucket: size_bucket(raw_len),
            };
            window.insert(key, 1_000 + i * 1_000, 0, sample.clone());
            assert!(
                window.total_bytes() <= MAX_WINDOW_TOTAL_BYTES,
                "window exceeded cap at entry {i}: total_bytes={}",
                window.total_bytes()
            );
        }

        let retained_count = window.retained_count();
        let computed_bytes = window.computed_bytes();
        assert_eq!(window.total_bytes(), computed_bytes);
        assert!(
            retained_count < 64,
            "expected eviction due to DeltaIndex memory, retained {retained_count}"
        );
        assert!(retained_count > 0);

        // Single entry whose raw + index exceeds the window cap must be skipped cleanly.
        let tight_cap = raw_len + index_bytes - 1;
        let mut tight_window = DeltaWindow::with_max_total_bytes(tight_cap);
        let key = WindowKey {
            tag: b"oversized".to_vec(),
            size_bucket: size_bucket(raw_len),
        };
        tight_window.insert(key, 1_000, 0, sample);
        assert_eq!(tight_window.total_bytes(), 0);
        assert!(tight_window.is_empty());
    }
}
