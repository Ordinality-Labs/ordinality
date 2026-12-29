//! Compact compressed v4 codec and atomic persistence for `.ord/opindex.cache`.
//!
//! Layout (all multi-byte integers little-endian):
//! - Uncompressed header:
//!   - `magic`: `ORDIDX\x00\x04` (8 bytes)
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
//! - Compressed body: Zstandard frame decoding to exact `uncompressed_body_len`
//!   bytes, containing `last_op_id`, deduplicated signer `KeyId` table,
//!   frame lengths (offsets reconstructed on decode), compact `IndexedOp`
//!   entries (without redundant `position` or repeated `input_view`), git sync
//!   tables, and active undo marks.
//! - Trailer: 4-byte `CRC32C` (`u32 LE`) over header + compressed body.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::frames::{frame_size, Frame};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::helpers::write_warning;
use crate::ops::{IndexData, IndexedOp};
use crate::ops_checkpoint_guard::{
    compute_chain_digest_from_file, current_time_ns, is_settled, ChainDigestState,
    OplogStatFingerprint,
};
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, OPINDEX_CACHE_TEMP_PREFIX};

/// File name of the derived OpIndex checkpoint inside `.ord/`.
pub(crate) const CHECKPOINT_FILE: &str = "opindex.cache";

/// Magic header and schema version for `.ord/opindex.cache`.
pub(crate) const CHECKPOINT_MAGIC: &[u8; 8] = b"ORDIDX\x00\x04";

/// Compression codec tag for Zstandard-compressed v4 bodies.
const CODEC_ZSTD: u8 = 1;

/// Fast Zstandard compression level balancing high ratio with sub-millisecond
/// write latency on everyday CLI mutations.
const CHECKPOINT_ZSTD_LEVEL: i32 = 1;

/// Upper bound on compressed checkpoint file size read or written (64 MiB).
pub(crate) const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

/// Upper bound on uncompressed v4 checkpoint body size (256 MiB).
pub(crate) const MAX_CHECKPOINT_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Byte length of the trailing CRC32C checksum.
const CRC_TRAILER_LEN: usize = 4;

thread_local! {
    static CHECKPOINT_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static CHECKPOINT_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

/// A verified, decoded v4 checkpoint ready for boundary validation against
/// `.ord/oplog`.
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

/// Path to `.ord/opindex.cache` for `repo`.
pub(crate) fn checkpoint_path(repo: &Repo) -> PathBuf {
    repo.dir().join(CHECKPOINT_FILE)
}

/// Reads and verifies `.ord/opindex.cache`. Returns `None` if the file is
/// missing, unreadable, too large, or fails any version, repository, hash
/// algorithm, structural, decompression, or CRC32C check.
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

fn alg_to_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn tag_to_alg(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    out.push(alg_to_tag(id.alg()));
    out.extend_from_slice(id.digest());
}

fn encode_opt_object_id(out: &mut Vec<u8>, id: Option<&ObjectId>) {
    match id {
        Some(id) => {
            out.push(1);
            encode_object_id(out, id);
        }
        None => out.push(0),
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
    let mut out = Vec::new();
    out.try_reserve_exact(expected_len).ok()?;
    out.resize(expected_len, 0);
    let written = CHECKPOINT_DECOMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let decompressor = match guard.as_mut() {
            Some(d) => d,
            None => guard.insert(zstd::bulk::Decompressor::new().ok()?),
        };
        decompressor.decompress_to_buffer(compressed, &mut out).ok()
    })?;
    if written != expected_len {
        return None;
    }
    Some(out)
}

fn encode_checkpoint_with_limits(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
    max_compressed_bytes: u64,
    max_uncompressed_bytes: u64,
) -> Option<Vec<u8>> {
    let op_count = u64::try_from(index.ops.len()).ok()?;
    let frames = log.frames();
    if frames.len() != index.ops.len() {
        return None;
    }
    let oplog_offset = log.end_offset();
    if let Some(last) = frames.last() {
        if last.offset.checked_add(frame_size(last.len)) != Some(oplog_offset) {
            return None;
        }
    } else if oplog_offset != 0 {
        return None;
    }

    let alg = repo.config().hash;
    let file = log.file.as_ref()?;
    let meta = file.metadata().ok()?;
    let stat = OplogStatFingerprint::from_file(file, &meta)
        .unwrap_or_else(OplogStatFingerprint::unavailable);
    let written_ns = current_time_ns();
    let (chain_digest, mut settled_prefix_offset, mut settled_prefix_digest) = match chain_state {
        Some(state) if state.oplog_offset == oplog_offset && state.digest.len() == alg.len() => {
            let (sp_off, sp_dig) = if state.settled_prefix_offset <= oplog_offset
                && state.settled_prefix_digest.len() == alg.len()
            {
                (
                    state.settled_prefix_offset,
                    state.settled_prefix_digest.clone(),
                )
            } else {
                (0, alg.zero())
            };
            (state.digest.clone(), sp_off, sp_dig)
        }
        _ => (
            compute_chain_digest_from_file(file, alg, frames)?,
            0,
            alg.zero(),
        ),
    };
    if is_settled(stat, written_ns) {
        settled_prefix_offset = oplog_offset;
        settled_prefix_digest = chain_digest.clone();
    }

    // Build compact uncompressed body.
    let mut body = Vec::with_capacity(index.ops.len().saturating_mul(160).saturating_add(128));
    if let Some(last_op) = index.ops.last() {
        encode_object_id(&mut body, &last_op.op_id);
    }

    // Deduplicated signer KeyId table.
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

    // Frame lengths only (offsets reconstructed from frame_size(len) on decode).
    for frame in frames {
        body.extend_from_slice(&frame.len.to_le_bytes());
    }

    // Compact IndexedOp entries (omit redundant position; deduplicate signer & prev output_view).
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

    // Git sync entries (git_syncs is derived from this on load).
    let sync_count = u32::try_from(index.git_sync_entries.len()).ok()?;
    body.extend_from_slice(&sync_count.to_le_bytes());
    for (op_t, sync_id) in &index.git_sync_entries {
        body.extend_from_slice(&op_t.to_le_bytes());
        encode_object_id(&mut body, sync_id);
    }

    // Unhydrated git sync positions.
    let unhydrated_count = u32::try_from(index.unhydrated_git_syncs.len()).ok()?;
    body.extend_from_slice(&unhydrated_count.to_le_bytes());
    for (pos, sync_id) in &index.unhydrated_git_syncs {
        let pos_u64 = u64::try_from(*pos).ok()?;
        body.extend_from_slice(&pos_u64.to_le_bytes());
        encode_object_id(&mut body, sync_id);
    }

    // Active undo marks (marked_by is reconstructed deterministically on load).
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

    let uncompressed_body_len = u64::try_from(body.len()).ok()?;
    if uncompressed_body_len > max_uncompressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} uncompressed payload ({uncompressed_body_len} bytes) exceeds the {max_uncompressed_bytes}-byte limit; skipping cache write"
        ));
        return None;
    }

    let compressed_body = compress_body(&body)?;
    let header_capacity = 106usize
        .saturating_add(alg.len().saturating_mul(2))
        .saturating_add(compressed_body.len())
        .saturating_add(CRC_TRAILER_LEN);
    let mut out = Vec::with_capacity(header_capacity);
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
    out.extend_from_slice(&compressed_body);

    let crc = pqvcs_kernel::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());

    let encoded_len = u64::try_from(out.len()).ok()?;
    if encoded_len > max_compressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} compressed size ({encoded_len} bytes) exceeds the {max_compressed_bytes}-byte limit; skipping cache write"
        ));
        return None;
    }
    Some(out)
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = cursor.split_at_checked(len)?;
    *cursor = rest;
    Some(head)
}

fn take_u8(cursor: &mut &[u8]) -> Option<u8> {
    take_bytes(cursor, 1)?.first().copied()
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn take_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let alg = tag_to_alg(take_u8(cursor)?)?;
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

fn take_opt_object_id(cursor: &mut &[u8]) -> Option<Option<ObjectId>> {
    match take_u8(cursor)? {
        0 => Some(None),
        1 => Some(Some(take_object_id(cursor)?)),
        _ => None,
    }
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

    let mut header = payload;
    if take_bytes(&mut header, CHECKPOINT_MAGIC.len())? != CHECKPOINT_MAGIC {
        return None;
    }
    if take_bytes(&mut header, 16)? != repo.config().repository {
        return None;
    }
    let expected_alg = repo.config().hash;
    let alg = tag_to_alg(take_u8(&mut header)?)?;
    if alg != expected_alg {
        return None;
    }
    let oplog_offset = take_u64(&mut header)?;
    let chain_digest = take_bytes(&mut header, alg.len())?.to_vec();
    let settled_prefix_offset = take_u64(&mut header)?;
    if settled_prefix_offset > oplog_offset {
        return None;
    }
    let settled_prefix_digest = take_bytes(&mut header, alg.len())?.to_vec();
    if settled_prefix_offset == 0 && settled_prefix_digest != alg.zero() {
        return None;
    }
    let stat = OplogStatFingerprint {
        file_len: take_u64(&mut header)?,
        dev: take_u64(&mut header)?,
        ino: take_u64(&mut header)?,
        mtime_ns: take_u64(&mut header)?,
        ctime_ns: take_u64(&mut header)?,
    };
    let written_ns = take_u64(&mut header)?;
    let op_count = usize::try_from(take_u64(&mut header)?).ok()?;
    let uncompressed_body_len_u64 = take_u64(&mut header)?;
    if uncompressed_body_len_u64 > max_uncompressed_bytes {
        write_warning(&format!(
            ".ord/{CHECKPOINT_FILE} uncompressed payload ({uncompressed_body_len_u64} bytes) exceeds the {max_uncompressed_bytes}-byte decode limit; falling back to full operation log replay"
        ));
        return None;
    }
    let uncompressed_body_len = usize::try_from(uncompressed_body_len_u64).ok()?;
    let codec = take_u8(&mut header)?;
    if codec != CODEC_ZSTD {
        return None;
    }

    let body_bytes = decompress_body(header, uncompressed_body_len)?;
    let mut cursor = body_bytes.as_slice();

    let last_op_id = if op_count > 0 {
        Some(take_object_id(&mut cursor)?)
    } else {
        None
    };

    // Deduplicated signer KeyId table.
    let signer_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut signers = Vec::new();
    signers.try_reserve_exact(signer_count).ok()?;
    for _ in 0..signer_count {
        let signer = KeyId::from_slice(take_bytes(&mut cursor, KeyId::LEN)?)?;
        signers.push(signer);
    }

    // Frame table reconstructed from lengths (must form a contiguous partition of 0..oplog_offset).
    let mut frames = Vec::new();
    frames.try_reserve_exact(op_count).ok()?;
    let mut offset = 0u64;
    for _ in 0..op_count {
        let len = take_u32(&mut cursor)?;
        let next_offset = offset.checked_add(frame_size(len))?;
        frames.push(Frame { offset, len });
        offset = next_offset;
    }
    if offset != oplog_offset {
        return None;
    }

    // Operations.
    let mut ops = Vec::new();
    ops.try_reserve_exact(op_count).ok()?;
    let mut prev_output_view: Option<ObjectId> = None;
    for position in 0..op_count {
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
    if ops.last().map(|op| &op.op_id) != last_op_id.as_ref() {
        return None;
    }

    // Git sync entries.
    let sync_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut git_sync_entries = Vec::new();
    git_sync_entries.try_reserve_exact(sync_count).ok()?;
    for _ in 0..sync_count {
        let op_t = take_u64(&mut cursor)?;
        let sync_id = take_object_id(&mut cursor)?;
        git_sync_entries.push((op_t, sync_id));
    }

    // Unhydrated git syncs.
    let unhydrated_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut unhydrated_git_syncs = Vec::new();
    unhydrated_git_syncs
        .try_reserve_exact(unhydrated_count)
        .ok()?;
    for _ in 0..unhydrated_count {
        let pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
        if pos >= op_count {
            return None;
        }
        let sync_id = take_object_id(&mut cursor)?;
        unhydrated_git_syncs.push((pos, sync_id));
    }

    // Active undo marks.
    let marks_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut marks_set_by = HashMap::with_capacity(marks_count);
    for _ in 0..marks_count {
        let undo_pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
        if undo_pos >= op_count {
            return None;
        }
        let target_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let mut targets = Vec::new();
        targets.try_reserve_exact(target_count).ok()?;
        for _ in 0..target_count {
            let target_pos = usize::try_from(take_u64(&mut cursor)?).ok()?;
            if target_pos >= op_count {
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
    Some(LoadedCheckpoint {
        oplog_offset,
        chain_digest,
        settled_prefix_offset,
        settled_prefix_digest,
        stat,
        written_ns,
        last_op_id,
        frames,
        index,
    })
}
