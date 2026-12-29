//! Binary codec for `.ord/opindex.cache` v3 with an independently hashed
//! fixed-size header and an operation byte-offset table for O(limit) tail reads.

use std::collections::HashMap;
use std::fs::File;
use std::io;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::frames::{frame_size, Frame};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::regular_file;

use crate::ops::{IndexData, IndexedOp};
use crate::ops_checkpoint::checkpoint_path;
use crate::ops_checkpoint_guard::{
    compute_chain_digest_from_file, current_time_ns, ChainDigestState, OplogStatFingerprint,
};
use crate::repo::Repo;

/// Magic header and schema version for `.ord/opindex.cache`.
pub(crate) const CHECKPOINT_MAGIC: &[u8; 8] = b"ORDIDX\x00\x03";

/// Upper bound on checkpoint file size read into memory (64 MiB).
pub(crate) const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

/// Verified fixed-size header of a v3 `.ord/opindex.cache` file.
#[derive(Debug, Clone)]
pub(crate) struct CheckpointHeader {
    pub(crate) oplog_offset: u64,
    pub(crate) chain_digest: Vec<u8>,
    pub(crate) stat: OplogStatFingerprint,
    pub(crate) written_ns: u64,
    pub(crate) op_count: usize,
    pub(crate) last_frame: Frame,
    pub(crate) last_op_id: ObjectId,
    pub(crate) last_output_view: ObjectId,
    pub(crate) last_git_sync: Option<ObjectId>,
    pub(crate) rescue_count: u64,
    pub(crate) last_op_unique_creator: bool,
    pub(crate) frames_offset: u64,
    pub(crate) op_offsets_offset: u64,
    pub(crate) ops_offset: u64,
    pub(crate) git_syncs_offset: u64,
    pub(crate) body_end_offset: u64,
}

/// A verified, fully decoded checkpoint ready for boundary validation against
/// `.ord/oplog` on the write path.
pub(crate) struct LoadedCheckpoint {
    pub(crate) oplog_offset: u64,
    pub(crate) chain_digest: Vec<u8>,
    pub(crate) stat: OplogStatFingerprint,
    pub(crate) written_ns: u64,
    pub(crate) last_op_id: Option<ObjectId>,
    pub(crate) frames: Vec<Frame>,
    pub(crate) index: IndexData,
}

/// Fixed byte length of the v3 checkpoint header (including `header_digest`)
/// for `alg`.
pub(crate) fn header_size(alg: HashAlgorithm) -> usize {
    // 8 (magic) + 16 (repo) + 1 (alg) + 8 (oplog_offset) + alg.len() (chain_digest)
    // + 40 (stat) + 8 (written_ns) + 8 (op_count) + 12 (last_frame)
    // + (1 + alg.len()) (last_op_id) + (1 + alg.len()) (last_output_view)
    // + (2 + alg.len()) (last_git_sync) + 8 (rescue_count) + 1 (last_op_unique_creator)
    // + 40 (5 section offsets) + alg.len() (header_digest)
    154usize.saturating_add(alg.len().saturating_mul(5))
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

fn encode_fixed_opt_object_id(
    out: &mut Vec<u8>,
    alg: HashAlgorithm,
    id: Option<&ObjectId>,
) -> bool {
    match id {
        Some(id) => {
            if id.alg() != alg {
                return false;
            }
            out.push(1);
            encode_object_id(out, id);
            true
        }
        None => {
            out.push(0);
            out.push(alg_to_tag(alg));
            out.resize(out.len().saturating_add(alg.len()), 0);
            true
        }
    }
}

fn encode_indexed_op(out: &mut Vec<u8>, op: &IndexedOp) -> Option<()> {
    let pos = u64::try_from(op.position).ok()?;
    out.extend_from_slice(&pos.to_le_bytes());
    encode_object_id(out, &op.op_id);
    out.extend_from_slice(&op.signer.0);
    out.extend_from_slice(&op.op_type.to_le_bytes());
    match &op.run {
        Some(run) => {
            out.push(1);
            let run_len = u32::try_from(run.len()).ok()?;
            out.extend_from_slice(&run_len.to_le_bytes());
            out.extend_from_slice(run);
        }
        None => out.push(0),
    }
    encode_opt_object_id(out, op.input_view.as_ref());
    encode_opt_object_id(out, op.second_input.as_ref());
    encode_object_id(out, &op.output_view);
    let created_len = u32::try_from(op.created.len()).ok()?;
    out.extend_from_slice(&created_len.to_le_bytes());
    for rev in &op.created {
        encode_object_id(out, rev);
    }
    out.extend_from_slice(&op.client_time.to_le_bytes());
    out.push(u8::from(op.undone));
    Some(())
}

/// Encodes a v3 `.ord/opindex.cache` payload with an independently hashed
/// fixed-size header, an operation offset table, and a trailing full-body
/// digest.
pub(crate) fn encode_checkpoint(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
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
    let chain_digest = match chain_state {
        Some(state) if state.oplog_offset == oplog_offset && state.digest.len() == alg.len() => {
            state.digest.clone()
        }
        _ => compute_chain_digest_from_file(file, alg, frames)?,
    };

    let hdr_len = header_size(alg);
    let mut out = Vec::with_capacity(
        index
            .ops
            .len()
            .saturating_mul(264)
            .saturating_add(hdr_len)
            .saturating_add(alg.len()),
    );
    // Reserve fixed-size header space; filled once section offsets are known.
    out.resize(hdr_len, 0);

    let frames_offset = u64::try_from(out.len()).ok()?;
    for frame in frames {
        out.extend_from_slice(&frame.offset.to_le_bytes());
        out.extend_from_slice(&frame.len.to_le_bytes());
    }

    let op_offsets_offset = u64::try_from(out.len()).ok()?;
    let op_offsets_start = out.len();
    let op_offsets_bytes = index.ops.len().checked_mul(8)?;
    out.resize(out.len().checked_add(op_offsets_bytes)?, 0);

    let ops_offset = u64::try_from(out.len()).ok()?;
    let mut op_offsets = Vec::with_capacity(index.ops.len());
    for op in &index.ops {
        op_offsets.push(u64::try_from(out.len()).ok()?);
        encode_indexed_op(&mut out, op)?;
    }

    // Backfill the operation offset table.
    let op_offsets_end = op_offsets_start.checked_add(op_offsets_bytes)?;
    let offset_slice = out.get_mut(op_offsets_start..op_offsets_end)?;
    for (slot, offset) in offset_slice
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(op_offsets)
    {
        *slot = offset.to_le_bytes();
    }

    let git_syncs_offset = u64::try_from(out.len()).ok()?;
    let sync_count = u32::try_from(index.git_sync_entries.len()).ok()?;
    out.extend_from_slice(&sync_count.to_le_bytes());
    for (op_t, sync_id) in &index.git_sync_entries {
        out.extend_from_slice(&op_t.to_le_bytes());
        encode_object_id(&mut out, sync_id);
    }

    let unhydrated_count = u32::try_from(index.unhydrated_git_syncs.len()).ok()?;
    out.extend_from_slice(&unhydrated_count.to_le_bytes());
    for (pos, sync_id) in &index.unhydrated_git_syncs {
        let pos_u64 = u64::try_from(*pos).ok()?;
        out.extend_from_slice(&pos_u64.to_le_bytes());
        encode_object_id(&mut out, sync_id);
    }

    let mut marks: Vec<(usize, &Vec<usize>)> =
        index.marks_set_by.iter().map(|(&u, v)| (u, v)).collect();
    marks.sort_unstable_by_key(|(u, _)| *u);
    let marks_count = u32::try_from(marks.len()).ok()?;
    out.extend_from_slice(&marks_count.to_le_bytes());
    for (undo_pos, targets) in marks {
        let undo_u64 = u64::try_from(undo_pos).ok()?;
        out.extend_from_slice(&undo_u64.to_le_bytes());
        let target_count = u32::try_from(targets.len()).ok()?;
        out.extend_from_slice(&target_count.to_le_bytes());
        for &target in targets {
            let target_u64 = u64::try_from(target).ok()?;
            out.extend_from_slice(&target_u64.to_le_bytes());
        }
    }

    let body_end_offset = u64::try_from(out.len()).ok()?;

    let rescue_count = u64::try_from(
        index
            .ops
            .iter()
            .filter(|op| op.op_type == pqvcs_kernel::record::op_type::RESCUE)
            .count(),
    )
    .ok()?;
    let last_op_unique_creator = !last_op.created.is_empty()
        && last_op
            .created
            .iter()
            .all(|rev| index.revision_creator.get(rev) == Some(&last_op.position));

    // Build fixed-size header and compute independent header digest.
    let mut header = Vec::with_capacity(hdr_len);
    header.extend_from_slice(CHECKPOINT_MAGIC);
    header.extend_from_slice(&repo.config().repository);
    header.push(alg_to_tag(alg));
    header.extend_from_slice(&oplog_offset.to_le_bytes());
    header.extend_from_slice(&chain_digest);
    header.extend_from_slice(&stat.file_len.to_le_bytes());
    header.extend_from_slice(&stat.dev.to_le_bytes());
    header.extend_from_slice(&stat.ino.to_le_bytes());
    header.extend_from_slice(&stat.mtime_ns.to_le_bytes());
    header.extend_from_slice(&stat.ctime_ns.to_le_bytes());
    header.extend_from_slice(&written_ns.to_le_bytes());
    header.extend_from_slice(&op_count.to_le_bytes());
    header.extend_from_slice(&last_frame.offset.to_le_bytes());
    header.extend_from_slice(&last_frame.len.to_le_bytes());
    encode_object_id(&mut header, &last_op.op_id);
    encode_object_id(&mut header, &last_op.output_view);
    if !encode_fixed_opt_object_id(&mut header, alg, index.git_syncs.last()) {
        return None;
    }
    header.extend_from_slice(&rescue_count.to_le_bytes());
    header.push(u8::from(last_op_unique_creator));
    header.extend_from_slice(&frames_offset.to_le_bytes());
    header.extend_from_slice(&op_offsets_offset.to_le_bytes());
    header.extend_from_slice(&ops_offset.to_le_bytes());
    header.extend_from_slice(&git_syncs_offset.to_le_bytes());
    header.extend_from_slice(&body_end_offset.to_le_bytes());
    let header_digest = alg.digest(&header);
    header.extend_from_slice(&header_digest);
    if header.len() != hdr_len {
        return None;
    }
    out.get_mut(..hdr_len)?.copy_from_slice(&header);

    // Trailing full-file digest covering header + body.
    let body_digest = alg.digest(&out);
    out.extend_from_slice(&body_digest);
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

fn take_fixed_opt_object_id(
    cursor: &mut &[u8],
    expected_alg: HashAlgorithm,
) -> Option<Option<ObjectId>> {
    let present = take_u8(cursor)?;
    let alg = tag_to_alg(take_u8(cursor)?)?;
    if alg != expected_alg {
        return None;
    }
    let digest = take_bytes(cursor, expected_alg.len())?;
    match present {
        0 => {
            if digest.iter().all(|&b| b == 0) {
                Some(None)
            } else {
                None
            }
        }
        1 => Some(Some(ObjectId::from_digest(alg, digest).ok()?)),
        _ => None,
    }
}

fn decode_indexed_op(cursor: &mut &[u8], expected_pos: usize) -> Option<IndexedOp> {
    let position = usize::try_from(take_u64(cursor)?).ok()?;
    if position != expected_pos {
        return None;
    }
    let op_id = take_object_id(cursor)?;
    let signer = KeyId::from_slice(take_bytes(cursor, KeyId::LEN)?)?;
    let op_type = take_u64(cursor)?;
    let run = match take_u8(cursor)? {
        0 => None,
        1 => {
            let run_len = usize::try_from(take_u32(cursor)?).ok()?;
            Some(take_bytes(cursor, run_len)?.to_vec())
        }
        _ => return None,
    };
    let input_view = take_opt_object_id(cursor)?;
    let second_input = take_opt_object_id(cursor)?;
    let output_view = take_object_id(cursor)?;
    let created_len = usize::try_from(take_u32(cursor)?).ok()?;
    let mut created = Vec::new();
    created.try_reserve_exact(created_len).ok()?;
    for _ in 0..created_len {
        created.push(take_object_id(cursor)?);
    }
    let client_time = take_u64(cursor)?;
    let undone = match take_u8(cursor)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    Some(IndexedOp {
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
    })
}

fn read_exact_at_offset(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(not(unix))]
    {
        let mut reader = file;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(buf)
    }
}

/// Opens `.ord/opindex.cache` read-only and verifies only its fixed-size
/// header and `header_digest` without reading or hashing the checkpoint body.
pub(crate) fn read_checkpoint_header(repo: &Repo) -> Option<(File, CheckpointHeader)> {
    let path = checkpoint_path(repo);
    let expected_alg = repo.config().hash;
    let hdr_len = header_size(expected_alg);
    let hdr_len_u64 = u64::try_from(hdr_len).ok()?;

    let (file, meta) = regular_file::open_with_metadata(&path, false).ok()?;
    let file_len = meta.len();
    if file_len > MAX_CHECKPOINT_BYTES || file_len < hdr_len_u64 {
        return None;
    }

    let mut hdr_bytes = vec![0u8; hdr_len];
    read_exact_at_offset(&file, 0, &mut hdr_bytes).ok()?;

    let header = parse_and_verify_header(
        &repo.config().repository,
        expected_alg,
        file_len,
        &hdr_bytes,
    )?;
    Some((file, header))
}

fn parse_and_verify_header(
    expected_repo: &[u8; 16],
    expected_alg: HashAlgorithm,
    file_len: u64,
    hdr_bytes: &[u8],
) -> Option<CheckpointHeader> {
    let digest_len = expected_alg.len();
    let payload_len = hdr_bytes.len().checked_sub(digest_len)?;
    let (payload, expected_digest) = hdr_bytes.split_at_checked(payload_len)?;
    if expected_alg.digest(payload).as_slice() != expected_digest {
        return None;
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
    let last_frame = Frame {
        offset: take_u64(&mut cursor)?,
        len: take_u32(&mut cursor)?,
    };
    if last_frame.offset.checked_add(frame_size(last_frame.len)) != Some(oplog_offset) {
        return None;
    }
    let last_op_id = take_object_id(&mut cursor)?;
    if last_op_id.alg() != expected_alg {
        return None;
    }
    let last_output_view = take_object_id(&mut cursor)?;
    if last_output_view.alg() != expected_alg {
        return None;
    }
    let last_git_sync = take_fixed_opt_object_id(&mut cursor, expected_alg)?;
    let rescue_count = take_u64(&mut cursor)?;
    let last_op_unique_creator = match take_u8(&mut cursor)? {
        0 => false,
        1 => true,
        _ => return None,
    };

    let frames_offset = take_u64(&mut cursor)?;
    let op_offsets_offset = take_u64(&mut cursor)?;
    let ops_offset = take_u64(&mut cursor)?;
    let git_syncs_offset = take_u64(&mut cursor)?;
    let body_end_offset = take_u64(&mut cursor)?;
    if !cursor.is_empty() {
        return None;
    }

    let hdr_len_u64 = u64::try_from(hdr_bytes.len()).ok()?;
    let expected_op_offsets = frames_offset.checked_add(op_count_u64.checked_mul(12)?)?;
    let expected_ops = op_offsets_offset.checked_add(op_count_u64.checked_mul(8)?)?;
    let expected_file_len = body_end_offset.checked_add(u64::try_from(digest_len).ok()?)?;
    if frames_offset != hdr_len_u64
        || op_offsets_offset != expected_op_offsets
        || ops_offset != expected_ops
        || git_syncs_offset < ops_offset
        || body_end_offset < git_syncs_offset
        || expected_file_len != file_len
    {
        return None;
    }

    Some(CheckpointHeader {
        oplog_offset,
        chain_digest,
        stat,
        written_ns,
        op_count,
        last_frame,
        last_op_id,
        last_output_view,
        last_git_sync,
        rescue_count,
        last_op_unique_creator,
        frames_offset,
        op_offsets_offset,
        ops_offset,
        git_syncs_offset,
        body_end_offset,
    })
}

/// Verifies the full checkpoint body digest and decodes the frame table and
/// [`IndexData`] from the already-opened checkpoint file handle.
pub(crate) fn decode_checkpoint_body(
    expected_alg: HashAlgorithm,
    header: &CheckpointHeader,
    file: &File,
) -> Option<(Vec<Frame>, IndexData)> {
    let digest_len = expected_alg.len();
    let expected_file_len = header
        .body_end_offset
        .checked_add(u64::try_from(digest_len).ok()?)?;
    if expected_file_len > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let total_len = usize::try_from(expected_file_len).ok()?;
    let mut bytes = vec![0u8; total_len];
    read_exact_at_offset(file, 0, &mut bytes).ok()?;

    let body_end = usize::try_from(header.body_end_offset).ok()?;
    let (payload, expected_digest) = bytes.split_at_checked(body_end)?;
    if expected_alg.digest(payload).as_slice() != expected_digest {
        return None;
    }

    let frames_start = usize::try_from(header.frames_offset).ok()?;
    let op_offsets_start = usize::try_from(header.op_offsets_offset).ok()?;
    let ops_start = usize::try_from(header.ops_offset).ok()?;
    let git_syncs_start = usize::try_from(header.git_syncs_offset).ok()?;

    // Frame table (must form a contiguous partition of 0..oplog_offset).
    let mut frame_cursor = payload.get(frames_start..op_offsets_start)?;
    let mut frames = Vec::new();
    frames.try_reserve_exact(header.op_count).ok()?;
    let mut expected_offset = 0u64;
    for _ in 0..header.op_count {
        let offset = take_u64(&mut frame_cursor)?;
        let len = take_u32(&mut frame_cursor)?;
        if offset != expected_offset {
            return None;
        }
        expected_offset = offset.checked_add(frame_size(len))?;
        frames.push(Frame { offset, len });
    }
    if !frame_cursor.is_empty() || expected_offset != header.oplog_offset {
        return None;
    }
    let last_frame = frames.last()?;
    if last_frame.offset != header.last_frame.offset || last_frame.len != header.last_frame.len {
        return None;
    }

    // Operations.
    let mut ops_cursor = payload.get(ops_start..git_syncs_start)?;
    let mut ops = Vec::new();
    ops.try_reserve_exact(header.op_count).ok()?;
    for expected_pos in 0..header.op_count {
        ops.push(decode_indexed_op(&mut ops_cursor, expected_pos)?);
    }
    if !ops_cursor.is_empty() {
        return None;
    }
    let last_op = ops.last()?;
    if last_op.op_id != header.last_op_id || last_op.output_view != header.last_output_view {
        return None;
    }

    // Git sync entries, unhydrated git syncs, and active undo marks.
    let mut tail_cursor = payload.get(git_syncs_start..body_end)?;
    let sync_count = usize::try_from(take_u32(&mut tail_cursor)?).ok()?;
    let mut git_sync_entries = Vec::new();
    git_sync_entries.try_reserve_exact(sync_count).ok()?;
    for _ in 0..sync_count {
        let op_t = take_u64(&mut tail_cursor)?;
        let sync_id = take_object_id(&mut tail_cursor)?;
        git_sync_entries.push((op_t, sync_id));
    }
    if git_sync_entries.last().map(|(_, id)| id) != header.last_git_sync.as_ref() {
        return None;
    }

    let unhydrated_count = usize::try_from(take_u32(&mut tail_cursor)?).ok()?;
    let mut unhydrated_git_syncs = Vec::new();
    unhydrated_git_syncs
        .try_reserve_exact(unhydrated_count)
        .ok()?;
    for _ in 0..unhydrated_count {
        let pos = usize::try_from(take_u64(&mut tail_cursor)?).ok()?;
        if pos >= header.op_count {
            return None;
        }
        let sync_id = take_object_id(&mut tail_cursor)?;
        unhydrated_git_syncs.push((pos, sync_id));
    }

    let marks_count = usize::try_from(take_u32(&mut tail_cursor)?).ok()?;
    let mut marks_set_by = HashMap::with_capacity(marks_count);
    for _ in 0..marks_count {
        let undo_pos = usize::try_from(take_u64(&mut tail_cursor)?).ok()?;
        if undo_pos >= header.op_count {
            return None;
        }
        let target_count = usize::try_from(take_u32(&mut tail_cursor)?).ok()?;
        let mut targets = Vec::new();
        targets.try_reserve_exact(target_count).ok()?;
        for _ in 0..target_count {
            let target_pos = usize::try_from(take_u64(&mut tail_cursor)?).ok()?;
            if target_pos >= header.op_count {
                return None;
            }
            targets.push(target_pos);
        }
        marks_set_by.insert(undo_pos, targets);
    }

    if !tail_cursor.is_empty() {
        return None;
    }

    let index =
        IndexData::from_checkpoint(ops, git_sync_entries, unhydrated_git_syncs, marks_set_by);
    Some((frames, index))
}

/// Decodes at most the last `count` [`IndexedOp`] entries directly from the
/// checkpoint file using the v3 operation offset table, returning them in
/// oldest-to-newest order without decoding earlier operations.
pub(crate) fn decode_checkpoint_tail_ops(
    header: &CheckpointHeader,
    file: &File,
    count: usize,
) -> Option<Vec<IndexedOp>> {
    let take = count.min(header.op_count);
    if take == 0 {
        return Some(Vec::new());
    }
    let start_idx = header.op_count.checked_sub(take)?;
    let start_idx_u64 = u64::try_from(start_idx).ok()?;
    let offsets_file_pos = header
        .op_offsets_offset
        .checked_add(start_idx_u64.checked_mul(8)?)?;
    let offsets_byte_len = take.checked_mul(8)?;
    let mut offsets_buf = vec![0u8; offsets_byte_len];
    read_exact_at_offset(file, offsets_file_pos, &mut offsets_buf).ok()?;

    let mut offsets = Vec::with_capacity(take);
    let mut prev: Option<u64> = None;
    for &chunk in offsets_buf.as_chunks::<8>().0 {
        let off = u64::from_le_bytes(chunk);
        if off < header.ops_offset || off >= header.git_syncs_offset {
            return None;
        }
        if let Some(p) = prev
            && off <= p
        {
            return None;
        }
        prev = Some(off);
        offsets.push(off);
    }

    let first_off = *offsets.first()?;
    let span_u64 = header.git_syncs_offset.checked_sub(first_off)?;
    if span_u64 > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let span_len = usize::try_from(span_u64).ok()?;
    let mut ops_buf = vec![0u8; span_len];
    read_exact_at_offset(file, first_off, &mut ops_buf).ok()?;

    let mut ops = Vec::with_capacity(take);
    let mut cursor = ops_buf.as_slice();
    for (i, &off) in offsets.iter().enumerate() {
        let expected_consumed = usize::try_from(off.checked_sub(first_off)?).ok()?;
        let actual_consumed = ops_buf.len().checked_sub(cursor.len())?;
        if actual_consumed != expected_consumed {
            return None;
        }
        let expected_pos = start_idx.checked_add(i)?;
        ops.push(decode_indexed_op(&mut cursor, expected_pos)?);
    }
    if !cursor.is_empty() {
        return None;
    }
    let last_op = ops.last()?;
    if last_op.op_id != header.last_op_id || last_op.output_view != header.last_output_view {
        return None;
    }
    Some(ops)
}

/// Reads and verifies `.ord/opindex.cache` completely (header + body). Used by
/// the write path (`OpIndex::open`).
pub(crate) fn read_checkpoint(repo: &Repo) -> Option<LoadedCheckpoint> {
    let (file, header) = read_checkpoint_header(repo)?;
    let (frames, index) = decode_checkpoint_body(repo.config().hash, &header, &file)?;
    Some(LoadedCheckpoint {
        oplog_offset: header.oplog_offset,
        chain_digest: header.chain_digest,
        stat: header.stat,
        written_ns: header.written_ns,
        last_op_id: Some(header.last_op_id),
        frames,
        index,
    })
}
