//! Compact compressed v7 codec with an independently checksummed fixed-size
//! header and a bounded recent-ops tail window for lazy read-only `OpIndex`
//! loading at `.ord/opindex.cache`.
//!
//! Layout (all multi-byte integers little-endian):
//! - Uncompressed fixed-size header:
//!   - `magic`: `ORDIDX\x00\x07` (8 bytes)
//!   - `repository`: 16-byte repository UUID
//!   - `alg`: 1-byte hash algorithm tag (`0 = Sha384`, `1 = Sha512`)
//!   - `oplog_offset`: `u64`
//!   - `chain_digest`: `alg.len()` bytes
//!   - `settled_prefix_offset`: `u64`
//!   - `settled_prefix_digest`: `alg.len()` bytes
//!   - `stat`: `file_len`, `dev`, `ino`, `mtime_ns`, `ctime_ns` (5 x `u64`)
//!   - `written_ns`: `u64`
//!   - `op_count`: `u64`
//!   - `uncompressed_body_len`: `u64`
//!   - `compression_codec`: `u8` (`1 = zstd`)
//!   - `last_frame`: `offset: u64`, `len: u32`
//!   - `last_op_id`: `alg_tag: u8` + `alg.len()` bytes
//!   - `last_output_view`: `alg_tag: u8` + `alg.len()` bytes
//!   - `last_git_sync`: `present: u8` + `alg_tag: u8` + `alg.len()` bytes
//!   - `git_sync_count`: `u64`
//!   - `rescue_count`: `u64`
//!   - `recent_window_unique_mask`: `u32`
//!   - `has_open_agent_run`: `u8`
//!   - `compressed_body_len`: `u64`
//!   - `recent_window_count`: `u64`
//!   - `recent_window_len`: `u64`
//!   - `header_crc32c`: `u32` (CRC32C of all preceding header bytes)
//! - Compressed body: Zstandard frame decoding to exact `uncompressed_body_len`
//!   bytes, containing `last_op_id`, deduplicated signer `KeyId` table,
//!   frame lengths (offsets reconstructed on decode), compact `IndexedOp`
//!   entries (without redundant `position` or repeated `input_view`), git sync
//!   tables, and active undo marks.
//! - Recent-ops tail window (uncompressed, capped at `RECENT_OPS_WINDOW` ops):
//!   offset table (`recent_window_count * u64`), serialized `IndexedOp`s in
//!   oldest-to-newest order, and a 4-byte `CRC32C` over the window.
//! - Trailer: 4-byte `CRC32C` (`u32 LE`) over the entire file before the trailer.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::frames::{frame_size, Frame};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::regular_file::{self, read_bounded, BoundedFile};

use crate::helpers::write_warning;
use crate::ops::{IndexData, IndexedOp};
use crate::ops_checkpoint_guard::{
    compute_chain_digest_from_file, current_time_ns, is_settled, ChainDigestState,
    OplogStatFingerprint,
};
use crate::ops_checkpoint_tail::{
    alg_to_tag, encode_fixed_opt_object_id, encode_object_id, encode_opt_object_id,
    encode_recent_window, read_exact_at_offset, tag_to_alg, take_bool, take_bytes,
    take_fixed_opt_object_id, take_object_id, take_opt_object_id, take_u32, take_u64, take_u8,
};
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, OPINDEX_CACHE_TEMP_PREFIX};

/// File name of the derived OpIndex checkpoint inside `.ord/`.
pub(crate) const CHECKPOINT_FILE: &str = "opindex.cache";

/// Magic header and schema version for `.ord/opindex.cache`.
pub(crate) const CHECKPOINT_MAGIC: &[u8; 8] = b"ORDIDX\x00\x07";

/// Compression codec tag for Zstandard-compressed bodies.
const CODEC_ZSTD: u8 = 1;
/// Fast Zstandard compression level for everyday CLI mutations.
const CHECKPOINT_ZSTD_LEVEL: i32 = 1;
/// Maximum trailing ops duplicated in the uncompressed recent-ops tail window.
pub(crate) const RECENT_OPS_WINDOW: usize = 32;
/// Upper bound on compressed checkpoint file size read or written (64 MiB).
pub(crate) const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound on uncompressed checkpoint body size (256 MiB).
pub(crate) const MAX_CHECKPOINT_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
/// Byte length of the CRC32C checksum fields.
pub(crate) const CRC_TRAILER_LEN: usize = 4;

thread_local! {
    static CHECKPOINT_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static CHECKPOINT_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

/// Verified fixed-size header of a v7 `.ord/opindex.cache` file.
#[derive(Debug, Clone)]
pub(crate) struct CheckpointHeader {
    pub(crate) oplog_offset: u64,
    pub(crate) chain_digest: Vec<u8>,
    pub(crate) settled_prefix_offset: u64,
    pub(crate) settled_prefix_digest: Vec<u8>,
    pub(crate) stat: OplogStatFingerprint,
    pub(crate) written_ns: u64,
    pub(crate) op_count: usize,
    pub(crate) uncompressed_body_len: usize,
    pub(crate) last_frame: Frame,
    pub(crate) last_op_id: ObjectId,
    pub(crate) last_output_view: ObjectId,
    pub(crate) last_git_sync: Option<ObjectId>,
    pub(crate) git_sync_count: u64,
    pub(crate) rescue_count: u64,
    pub(crate) recent_window_unique_mask: u32,
    pub(crate) has_open_agent_run: bool,
    pub(crate) header_len: u64,
    pub(crate) compressed_body_len: u64,
    pub(crate) recent_window_count: usize,
    pub(crate) recent_window_len: u64,
    pub(crate) file_len: u64,
}

/// A verified, decoded v4 checkpoint ready for boundary validation against
/// `.ord/oplog` on the write path.
pub(crate) struct LoadedCheckpoint {
    pub(crate) oplog_offset: u64,
    pub(crate) chain_digest: Vec<u8>,
    pub(crate) settled_prefix_offset: u64,
    pub(crate) settled_prefix_digest: Vec<u8>,
    pub(crate) stat: OplogStatFingerprint,
    pub(crate) written_ns: u64,
    pub(crate) last_op_id: Option<ObjectId>,
    pub(crate) frames: Vec<Frame>,
    pub(crate) index: IndexData,
}

/// Fixed byte length of the v7 checkpoint header (including `header_crc32c`).
pub(crate) fn header_size(alg: HashAlgorithm) -> usize {
    // base (106 + 2*H) + lazy extension (65 + 3*H, incl. git_sync_count, recent_window_unique_mask, has_open_agent_run & header_crc32c)
    171usize.saturating_add(alg.len().saturating_mul(5))
}

/// Path to `.ord/opindex.cache` for `repo`.
pub(crate) fn checkpoint_path(repo: &Repo) -> PathBuf {
    repo.dir().join(CHECKPOINT_FILE)
}

/// Reads and verifies `.ord/opindex.cache` completely. Used by `OpIndex::open`.
pub(crate) fn read_checkpoint(repo: &Repo) -> Option<LoadedCheckpoint> {
    read_checkpoint_with_limits(
        repo,
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    )
}

pub(crate) fn read_checkpoint_with_limits(
    repo: &Repo,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) -> Option<LoadedCheckpoint> {
    let path = checkpoint_path(repo);
    let bytes = match read_bounded(&path, max_compressed_bytes) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::TooLarge) => {
            write_warning(&format!(
                ".ord/{CHECKPOINT_FILE} exceeds the {max_compressed_bytes}-byte cache limit; falling back to full operation log replay"
            ));
            return None;
        }
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular) | Err(_) => return None,
    };
    decode_checkpoint_with_limits(repo, &bytes, max_uncompressed_bytes)
}

/// Best-effort atomic write of `.ord/opindex.cache` via a uniquely named
/// temporary file and rename. Never returns an error to callers because the
/// checkpoint is a strictly derived cache.
pub(crate) fn write_checkpoint(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
) {
    write_checkpoint_with_limits(
        repo,
        log,
        index,
        chain_state,
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    );
}

pub(crate) fn write_checkpoint_with_limits(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) {
    if index.ops.is_empty() || log.frames().len() != index.ops.len() {
        return;
    }
    let Some(encoded) = encode_checkpoint_with_limits(
        repo,
        log,
        index,
        chain_state,
        max_compressed_bytes,
        max_uncompressed_bytes,
    ) else {
        return;
    };
    let Ok((temp_path, mut file)) =
        create_prefixed_temp_file(repo.dir(), OPINDEX_CACHE_TEMP_PREFIX)
    else {
        return;
    };
    let written = file.write_all(&encoded);
    drop(file);
    let target = checkpoint_path(repo);
    if written.is_err() || rename_with_retry(&temp_path, &target).is_err() {
        let _ = fs::remove_file(&temp_path);
    }
}

fn compress_body(data: &[u8]) -> Option<Vec<u8>> {
    CHECKPOINT_COMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let compressor = match guard.as_mut() {
            Some(c) => c,
            None => guard.insert(zstd::bulk::Compressor::new(CHECKPOINT_ZSTD_LEVEL).ok()?),
        };
        compressor.compress(data).ok()
    })
}

fn decompress_body(compressed: &[u8], expected_len: usize) -> Option<Vec<u8>> {
    if compressed.is_empty() || expected_len == 0 {
        return None;
    }
    CHECKPOINT_DECOMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let decompressor = match guard.as_mut() {
            Some(d) => d,
            None => guard.insert(zstd::bulk::Decompressor::new().ok()?),
        };
        let decoded = decompressor.decompress(compressed, expected_len).ok()?;
        (decoded.len() == expected_len).then_some(decoded)
    })
}

fn encode_compact_body(frames: &[Frame], index: &IndexData) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(index.ops.len().saturating_mul(160).saturating_add(128));
    if let Some(last_op) = index.ops.last() {
        encode_object_id(&mut body, &last_op.op_id);
    }

    let mut signer_ids: Vec<KeyId> = Vec::new();
    let mut signer_map: HashMap<KeyId, u32> = HashMap::new();
    for op in &index.ops {
        if let std::collections::hash_map::Entry::Vacant(entry) = signer_map.entry(op.signer) {
            let idx = u32::try_from(signer_ids.len()).ok()?;
            signer_ids.push(op.signer);
            entry.insert(idx);
        }
    }
    let signer_count = u32::try_from(signer_ids.len()).ok()?;
    body.extend_from_slice(&signer_count.to_le_bytes());
    for signer in &signer_ids {
        body.extend_from_slice(&signer.0);
    }

    for frame in frames {
        body.extend_from_slice(&frame.len.to_le_bytes());
    }

    let mut prev_output_view: Option<&ObjectId> = None;
    for op in &index.ops {
        encode_object_id(&mut body, &op.op_id);
        let &signer_idx = signer_map.get(&op.signer)?;
        body.extend_from_slice(&signer_idx.to_le_bytes());
        body.extend_from_slice(&op.op_type.to_le_bytes());
        match &op.run {
            Some(run) => {
                body.push(1);
                let run_len = u32::try_from(run.len()).ok()?;
                body.extend_from_slice(&run_len.to_le_bytes());
                body.extend_from_slice(run);
            }
            None => body.push(0),
        }
        match op.input_view.as_ref() {
            None => body.push(0),
            Some(id) if prev_output_view == Some(id) => body.push(2),
            Some(id) => {
                body.push(1);
                encode_object_id(&mut body, id);
            }
        }
        encode_opt_object_id(&mut body, op.second_input.as_ref());
        encode_object_id(&mut body, &op.output_view);
        prev_output_view = Some(&op.output_view);
        let created_len = u32::try_from(op.created.len()).ok()?;
        body.extend_from_slice(&created_len.to_le_bytes());
        for rev in &op.created {
            encode_object_id(&mut body, rev);
        }
        body.extend_from_slice(&op.client_time.to_le_bytes());
        body.push(u8::from(op.undone));
    }

    let sync_count = u32::try_from(index.git_sync_entries.len()).ok()?;
    body.extend_from_slice(&sync_count.to_le_bytes());
    for (op_t, sync_id) in &index.git_sync_entries {
        body.extend_from_slice(&op_t.to_le_bytes());
        encode_object_id(&mut body, sync_id);
    }

    let unhydrated_count = u32::try_from(index.unhydrated_git_syncs.len()).ok()?;
    body.extend_from_slice(&unhydrated_count.to_le_bytes());
    for (pos, sync_id) in &index.unhydrated_git_syncs {
        let pos_u64 = u64::try_from(*pos).ok()?;
        body.extend_from_slice(&pos_u64.to_le_bytes());
        encode_object_id(&mut body, sync_id);
    }

    let mut marks: Vec<(usize, &Vec<usize>)> =
        index.marks_set_by.iter().map(|(&u, v)| (u, v)).collect();
    marks.sort_unstable_by_key(|(u, _)| *u);
    let marks_count = u32::try_from(marks.len()).ok()?;
    body.extend_from_slice(&marks_count.to_le_bytes());
    for (undo_pos, targets) in marks {
        let undo_u64 = u64::try_from(undo_pos).ok()?;
        body.extend_from_slice(&undo_u64.to_le_bytes());
        let target_count = u32::try_from(targets.len()).ok()?;
        body.extend_from_slice(&target_count.to_le_bytes());
        for &target in targets {
            let target_u64 = u64::try_from(target).ok()?;
            body.extend_from_slice(&target_u64.to_le_bytes());
        }
    }
    Some(body)
}

pub(crate) fn encode_checkpoint_with_limits(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) -> Option<Vec<u8>> {
    let op_count = u64::try_from(index.ops.len()).ok()?;
    let frames = log.frames();
    if index.ops.is_empty() || frames.len() != index.ops.len() {
        return None;
    }
    let oplog_offset = log.end_offset();
    let last_frame = *frames.last()?;
    if last_frame.offset.checked_add(frame_size(last_frame.len)) != Some(oplog_offset) {
        return None;
    }
    let last_op = index.ops.last()?;
    let alg = repo.config().hash;
    if last_op.op_id.alg() != alg || last_op.output_view.alg() != alg {
        return None;
    }
    let file = log.file.as_ref()?;
    let meta = file.metadata().ok()?;
    let stat = OplogStatFingerprint::from_file(file, &meta)
        .unwrap_or_else(OplogStatFingerprint::unavailable);
    let written_ns = current_time_ns();
    let (chain_digest, mut settled_prefix_offset, mut settled_prefix_digest) = match chain_state {
        Some(state) if state.oplog_offset == oplog_offset && state.digest.len() == alg.len() => (
            state.digest.clone(),
            state.settled_prefix_offset,
            state.settled_prefix_digest.clone(),
        ),
        _ => (
            compute_chain_digest_from_file(file, alg, frames)?,
            0,
            alg.zero(),
        ),
    };
    if is_settled(stat, written_ns) {
        settled_prefix_offset = oplog_offset;
        settled_prefix_digest = chain_digest.clone();
    } else if settled_prefix_offset > oplog_offset
        || settled_prefix_digest.len() != alg.len()
        || (settled_prefix_offset == 0 && settled_prefix_digest != alg.zero())
    {
        settled_prefix_offset = 0;
        settled_prefix_digest = alg.zero();
    }

    let body = encode_compact_body(frames, index)?;
    let uncompressed_body_len = u64::try_from(body.len()).ok()?;
    if uncompressed_body_len > max_uncompressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} uncompressed payload ({uncompressed_body_len} bytes) exceeds the {max_uncompressed_bytes}-byte limit; skipping cache write"
        ));
        return None;
    }

    let compressed_body = compress_body(&body)?;
    let compressed_body_len = u64::try_from(compressed_body.len()).ok()?;
    let (recent_window_count, recent_window) = encode_recent_window(&index.ops)?;
    let recent_window_count_u64 = u64::try_from(recent_window_count).ok()?;
    let recent_window_len = u64::try_from(recent_window.len()).ok()?;

    let summary = crate::ops_lazy::compute_header_summary(index, recent_window_count)?;

    let hdr_len = header_size(alg);
    let total_cap = hdr_len
        .saturating_add(compressed_body.len())
        .saturating_add(recent_window.len())
        .saturating_add(CRC_TRAILER_LEN);
    let mut out = Vec::with_capacity(total_cap);
    out.extend_from_slice(CHECKPOINT_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.push(alg_to_tag(alg));
    out.extend_from_slice(&oplog_offset.to_le_bytes());
    out.extend_from_slice(&chain_digest);
    out.extend_from_slice(&settled_prefix_offset.to_le_bytes());
    out.extend_from_slice(&settled_prefix_digest);
    out.extend_from_slice(&stat.file_len.to_le_bytes());
    out.extend_from_slice(&stat.dev.to_le_bytes());
    out.extend_from_slice(&stat.ino.to_le_bytes());
    out.extend_from_slice(&stat.mtime_ns.to_le_bytes());
    out.extend_from_slice(&stat.ctime_ns.to_le_bytes());
    out.extend_from_slice(&written_ns.to_le_bytes());
    out.extend_from_slice(&op_count.to_le_bytes());
    out.extend_from_slice(&uncompressed_body_len.to_le_bytes());
    out.push(CODEC_ZSTD);
    out.extend_from_slice(&last_frame.offset.to_le_bytes());
    out.extend_from_slice(&last_frame.len.to_le_bytes());
    encode_object_id(&mut out, &last_op.op_id);
    encode_object_id(&mut out, &last_op.output_view);
    if !encode_fixed_opt_object_id(&mut out, alg, index.git_syncs.last()) {
        return None;
    }
    out.extend_from_slice(&summary.git_sync_count.to_le_bytes());
    out.extend_from_slice(&summary.rescue_count.to_le_bytes());
    out.extend_from_slice(&summary.recent_window_unique_mask.to_le_bytes());
    out.push(u8::from(summary.has_open_agent_run));
    out.extend_from_slice(&compressed_body_len.to_le_bytes());
    out.extend_from_slice(&recent_window_count_u64.to_le_bytes());
    out.extend_from_slice(&recent_window_len.to_le_bytes());
    let header_crc = pqvcs_kernel::crc32c(&out);
    out.extend_from_slice(&header_crc.to_le_bytes());
    if out.len() != hdr_len {
        return None;
    }

    out.extend_from_slice(&compressed_body);
    out.extend_from_slice(&recent_window);
    let file_crc = pqvcs_kernel::crc32c(&out);
    out.extend_from_slice(&file_crc.to_le_bytes());

    let encoded_len = u64::try_from(out.len()).ok()?;
    if encoded_len > max_compressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} compressed size ({encoded_len} bytes) exceeds the {max_compressed_bytes}-byte limit; skipping cache write"
        ));
        return None;
    }
    Some(out)
}

fn parse_header(
    expected_repo: &[u8; 16],
    expected_alg: HashAlgorithm,
    file_len: u64,
    hdr_bytes: &[u8],
    verify_header_crc: bool,
    max_uncompressed_bytes: u64,
) -> Option<CheckpointHeader> {
    let payload_len = hdr_bytes.len().checked_sub(CRC_TRAILER_LEN)?;
    let (payload, crc_bytes) = hdr_bytes.split_at_checked(payload_len)?;
    if verify_header_crc {
        let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
        if pqvcs_kernel::crc32c(payload) != expected_crc {
            return None;
        }
    }

    let mut cursor = payload;
    if take_bytes(&mut cursor, CHECKPOINT_MAGIC.len())? != CHECKPOINT_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != expected_repo {
        return None;
    }
    let alg = tag_to_alg(take_u8(&mut cursor)?)?;
    if alg != expected_alg {
        return None;
    }
    let oplog_offset = take_u64(&mut cursor)?;
    let chain_digest = take_bytes(&mut cursor, alg.len())?.to_vec();
    let settled_prefix_offset = take_u64(&mut cursor)?;
    if settled_prefix_offset > oplog_offset {
        return None;
    }
    let settled_prefix_digest = take_bytes(&mut cursor, alg.len())?.to_vec();
    if settled_prefix_offset == 0 && settled_prefix_digest != alg.zero() {
        return None;
    }
    let stat = OplogStatFingerprint {
        file_len: take_u64(&mut cursor)?,
        dev: take_u64(&mut cursor)?,
        ino: take_u64(&mut cursor)?,
        mtime_ns: take_u64(&mut cursor)?,
        ctime_ns: take_u64(&mut cursor)?,
    };
    let written_ns = take_u64(&mut cursor)?;
    let op_count_u64 = take_u64(&mut cursor)?;
    let op_count = usize::try_from(op_count_u64).ok()?;
    if op_count == 0 {
        return None;
    }
    let uncompressed_body_len_u64 = take_u64(&mut cursor)?;
    if uncompressed_body_len_u64 > max_uncompressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} uncompressed payload ({uncompressed_body_len_u64} bytes) exceeds the {max_uncompressed_bytes}-byte decode limit; falling back to full operation log replay"
        ));
        return None;
    }
    let uncompressed_body_len = usize::try_from(uncompressed_body_len_u64).ok()?;
    if take_u8(&mut cursor)? != CODEC_ZSTD {
        return None;
    }

    let last_frame = Frame {
        offset: take_u64(&mut cursor)?,
        len: take_u32(&mut cursor)?,
    };
    if last_frame.offset.checked_add(frame_size(last_frame.len)) != Some(oplog_offset) {
        return None;
    }
    let last_op_id = take_object_id(&mut cursor)?;
    let last_output_view = take_object_id(&mut cursor)?;
    if last_op_id.alg() != alg || last_output_view.alg() != alg {
        return None;
    }
    let last_git_sync = take_fixed_opt_object_id(&mut cursor, alg)?;
    let git_sync_count = take_u64(&mut cursor)?;
    if (git_sync_count == 0) != last_git_sync.is_none()
        || usize::try_from(git_sync_count).ok()? > op_count
    {
        return None;
    }
    let rescue_count = take_u64(&mut cursor)?;
    let recent_window_unique_mask = take_u32(&mut cursor)?;
    let has_open_agent_run = take_bool(&mut cursor)?;
    let compressed_body_len = take_u64(&mut cursor)?;
    let recent_window_count = usize::try_from(take_u64(&mut cursor)?).ok()?;
    let recent_window_len = take_u64(&mut cursor)?;
    if !cursor.is_empty()
        || recent_window_count > op_count
        || recent_window_count > RECENT_OPS_WINDOW
        || (recent_window_count < 32
            && u32::try_from(recent_window_count)
                .ok()
                .and_then(|shift| recent_window_unique_mask.checked_shr(shift))
                != Some(0))
    {
        return None;
    }
    let header_len = u64::try_from(hdr_bytes.len()).ok()?;
    let expected_file_len = header_len
        .checked_add(compressed_body_len)?
        .checked_add(recent_window_len)?
        .checked_add(u64::try_from(CRC_TRAILER_LEN).ok()?)?;
    if expected_file_len != file_len {
        return None;
    }

    Some(CheckpointHeader {
        oplog_offset,
        chain_digest,
        settled_prefix_offset,
        settled_prefix_digest,
        stat,
        written_ns,
        op_count,
        uncompressed_body_len,
        last_frame,
        last_op_id,
        last_output_view,
        last_git_sync,
        git_sync_count,
        rescue_count,
        recent_window_unique_mask,
        has_open_agent_run,
        header_len,
        compressed_body_len,
        recent_window_count,
        recent_window_len,
        file_len,
    })
}

fn decode_compact_body(
    header: &CheckpointHeader,
    compressed_body: &[u8],
) -> Option<(Vec<Frame>, IndexData)> {
    let body_bytes = decompress_body(compressed_body, header.uncompressed_body_len)?;
    let mut cursor = body_bytes.as_slice();

    let last_op_id = take_object_id(&mut cursor)?;
    if last_op_id != header.last_op_id {
        return None;
    }

    let signer_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut signers = Vec::new();
    signers.try_reserve_exact(signer_count).ok()?;
    for _ in 0..signer_count {
        signers.push(KeyId::from_slice(take_bytes(&mut cursor, KeyId::LEN)?)?);
    }

    let mut frames = Vec::new();
    frames.try_reserve_exact(header.op_count).ok()?;
    let mut offset = 0u64;
    for _ in 0..header.op_count {
        let len = take_u32(&mut cursor)?;
        let next_offset = offset.checked_add(frame_size(len))?;
        frames.push(Frame { offset, len });
        offset = next_offset;
    }
    if offset != header.oplog_offset {
        return None;
    }
    let last_frame = frames.last()?;
    if last_frame.offset != header.last_frame.offset || last_frame.len != header.last_frame.len {
        return None;
    }

    let mut ops = Vec::new();
    ops.try_reserve_exact(header.op_count).ok()?;
    let mut prev_output_view: Option<ObjectId> = None;
    for position in 0..header.op_count {
        let op_id = take_object_id(&mut cursor)?;
        let signer_idx = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let signer = *signers.get(signer_idx)?;
        let op_type = take_u64(&mut cursor)?;
        let run = match take_u8(&mut cursor)? {
            0 => None,
            1 => {
                let run_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
                Some(take_bytes(&mut cursor, run_len)?.to_vec())
            }
            _ => return None,
        };
        let input_view = match take_u8(&mut cursor)? {
            0 => None,
            1 => Some(take_object_id(&mut cursor)?),
            2 => Some(prev_output_view.clone()?),
            _ => return None,
        };
        let second_input = take_opt_object_id(&mut cursor)?;
        let output_view = take_object_id(&mut cursor)?;
        prev_output_view = Some(output_view.clone());
        let created_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let mut created = Vec::new();
        created.try_reserve_exact(created_len).ok()?;
        for _ in 0..created_len {
            created.push(take_object_id(&mut cursor)?);
        }
        let client_time = take_u64(&mut cursor)?;
        let undone = match take_u8(&mut cursor)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        ops.push(IndexedOp {
            position,
            op_id,
            signer,
            op_type,
            run,
            input_view,
            second_input,
            output_view,
            created,
            client_time,
            undone,
        });
    }
    let last_op = ops.last()?;
    if last_op.op_id != header.last_op_id || last_op.output_view != header.last_output_view {
        return None;
    }

    let sync_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if u64::try_from(sync_count).ok() != Some(header.git_sync_count) {
        return None;
    }
    let mut git_sync_entries = Vec::new();
    git_sync_entries.try_reserve_exact(sync_count).ok()?;
    for _ in 0..sync_count {
        let op_t = take_u64(&mut cursor)?;
        let sync_id = take_object_id(&mut cursor)?;
        git_sync_entries.push((op_t, sync_id));
    }
    if git_sync_entries.last().map(|(_, id)| id) != header.last_git_sync.as_ref() {
        return None;
    }

    let unhydrated_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut unhydrated_git_syncs = Vec::new();
    unhydrated_git_syncs
        .try_reserve_exact(unhydrated_count)
        .ok()?;
    for _ in 0..unhydrated_count {
        let pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
        if pos >= header.op_count {
            return None;
        }
        let sync_id = take_object_id(&mut cursor)?;
        unhydrated_git_syncs.push((pos, sync_id));
    }

    let marks_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut marks_set_by = HashMap::with_capacity(marks_count);
    for _ in 0..marks_count {
        let undo_pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
        if undo_pos >= header.op_count {
            return None;
        }
        let target_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let mut targets = Vec::new();
        targets.try_reserve_exact(target_count).ok()?;
        for _ in 0..target_count {
            let target_pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
            if target_pos >= header.op_count {
                return None;
            }
            targets.push(target_pos);
        }
        marks_set_by.insert(undo_pos, targets);
    }

    if !cursor.is_empty() {
        return None;
    }

    let index =
        IndexData::from_checkpoint(ops, git_sync_entries, unhydrated_git_syncs, marks_set_by);
    Some((frames, index))
}

/// Opens `.ord/opindex.cache` read-only and verifies only its fixed-size
/// header and `header_crc32c` without reading or decompressing the body.
pub(crate) fn read_checkpoint_header(repo: &Repo) -> Option<(File, CheckpointHeader)> {
    let path = checkpoint_path(repo);
    let expected_alg = repo.config().hash;
    let hdr_len = header_size(expected_alg);
    let min_len = u64::try_from(hdr_len.checked_add(CRC_TRAILER_LEN)?).ok()?;

    let (file, meta) = regular_file::open_with_metadata(&path, false).ok()?;
    let file_len = meta.len();
    if file_len > MAX_CHECKPOINT_BYTES || file_len < min_len {
        return None;
    }

    let mut hdr_bytes = vec![0u8; hdr_len];
    read_exact_at_offset(&file, 0, &mut hdr_bytes).ok()?;

    let header = parse_header(
        &repo.config().repository,
        expected_alg,
        file_len,
        &hdr_bytes,
        true,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    )?;
    Some((file, header))
}

/// Verifies the full-file CRC32C and decompresses/decodes the checkpoint body
/// from the already-opened checkpoint file handle.
pub(crate) fn decode_checkpoint_body(
    _expected_alg: HashAlgorithm,
    header: &CheckpointHeader,
    file: &File,
) -> Option<(Vec<Frame>, IndexData)> {
    if header.file_len > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let total_len = usize::try_from(header.file_len).ok()?;
    let mut bytes = vec![0u8; total_len];
    read_exact_at_offset(file, 0, &mut bytes).ok()?;

    let payload_len = bytes.len().checked_sub(CRC_TRAILER_LEN)?;
    let (payload, crc_bytes) = bytes.split_at_checked(payload_len)?;
    let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(payload) != expected_crc {
        return None;
    }

    let body_start = usize::try_from(header.header_len).ok()?;
    let body_end = body_start.checked_add(usize::try_from(header.compressed_body_len).ok()?)?;
    let compressed_body = payload.get(body_start..body_end)?;
    decode_compact_body(header, compressed_body)
}

pub(crate) fn decode_checkpoint_with_limits(
    repo: &Repo,
    bytes: &[u8],
    max_uncompressed_bytes: u64,
) -> Option<LoadedCheckpoint> {
    let payload_len = bytes.len().checked_sub(CRC_TRAILER_LEN)?;
    let (payload, crc_bytes) = bytes.split_at_checked(payload_len)?;
    let expected_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(payload) != expected_crc {
        return None;
    }

    let expected_alg = repo.config().hash;
    let hdr_len = header_size(expected_alg);
    let hdr_bytes = payload.get(..hdr_len)?;
    let file_len = u64::try_from(bytes.len()).ok()?;
    let header = parse_header(
        &repo.config().repository,
        expected_alg,
        file_len,
        hdr_bytes,
        false,
        max_uncompressed_bytes,
    )?;

    let body_end = hdr_len.checked_add(usize::try_from(header.compressed_body_len).ok()?)?;
    let compressed_body = payload.get(hdr_len..body_end)?;
    let (frames, index) = decode_compact_body(&header, compressed_body)?;
    Some(LoadedCheckpoint {
        oplog_offset: header.oplog_offset,
        chain_digest: header.chain_digest,
        settled_prefix_offset: header.settled_prefix_offset,
        settled_prefix_digest: header.settled_prefix_digest,
        stat: header.stat,
        written_ns: header.written_ns,
        last_op_id: Some(header.last_op_id),
        frames,
        index,
    })
}
