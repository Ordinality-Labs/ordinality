//! Derived, offset-keyed checkpoint cache for [`crate::ops::OpIndex`] at
//! `.ord/opindex.cache`.
//!
//! This file is strictly a derived cache with no format stability guarantee:
//! it may be deleted at any time without data loss, and any version,
//! repository, hash-algorithm, oplog-length, provenance-stamp,
//! prefix-boundary, or checksum mismatch falls back transparently to streaming
//! `.ord/oplog` from byte 0.
//!
//! Silent storage bit-rot that leaves OS file timestamps and identity
//! unchanged is detected by `ord doctor` and `ord verify` (via
//! [`OpIndex::open_read_only_uncached`]) rather than warm-cache writes.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::frames::{frame_size, Frame};
use pqvcs_kernel::log::{OpLogFile, OpenReport, ReadReport};
use pqvcs_kernel::record::StoredRecord;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::ops::{IndexData, IndexedOp, OpIndex};
pub(crate) use crate::ops_checkpoint_guard::{
    advance_chain_after_append, advance_chain_from_file, compute_chain_digest_from_file,
    compute_chain_state, current_time_ns, is_settled, stat_matches_and_settled, ChainDigestState,
    OplogStatFingerprint,
};
use crate::repo::{LockMode, Repo};
use crate::temp_name::{create_prefixed_temp_file, OPINDEX_CACHE_TEMP_PREFIX};

/// Controls whether [`crate::ops::record_batch_coalesced`] writes
/// `.ord/opindex.cache` immediately after the operation log sync barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointPolicy {
    /// Write `.ord/opindex.cache` immediately after applying the batch.
    Write,
    /// Defer writing `.ord/opindex.cache` because a subsequent operation batch
    /// in the same command will write the final checkpoint.
    Defer,
}

/// File name of the derived OpIndex checkpoint inside `.ord/`.
pub(crate) const CHECKPOINT_FILE: &str = "opindex.cache";

/// Magic header and schema version for `.ord/opindex.cache`.
const CHECKPOINT_MAGIC: &[u8; 8] = b"ORDIDX\x00\x03";

/// Upper bound on checkpoint file size read into memory (64 MiB).
const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024 * 1024;

/// A verified, decoded checkpoint ready for boundary validation against
/// `.ord/oplog`.
pub(crate) struct LoadedCheckpoint {
    pub(crate) oplog_offset: u64,
    pub(crate) chain_digest: Vec<u8>,
    pub(crate) stat: OplogStatFingerprint,
    pub(crate) written_ns: u64,
    pub(crate) last_op_id: Option<ObjectId>,
    pub(crate) frames: Vec<Frame>,
    pub(crate) index: IndexData,
}

impl OpIndex {
    /// Updates `self.log_file_len` and `self.chain_state` after `stored_records`
    /// are appended, and persists `.ord/opindex.cache` when `checkpoint == Write`.
    pub(crate) fn finish_append(
        &mut self,
        repo: &Repo,
        pre_append_offset: u64,
        stored_records: &[StoredRecord],
        checkpoint: CheckpointPolicy,
    ) {
        self.log_file_len = self.log.end_offset();
        advance_chain_after_append(
            repo.config().hash,
            &mut self.chain_state,
            pre_append_offset,
            self.log_file_len,
            stored_records,
        );
        if checkpoint == CheckpointPolicy::Write {
            write_checkpoint(repo, &self.log, &self.index, self.chain_state.as_ref());
            if let Some(state) = self.chain_state.as_mut() {
                state.needs_settle = false;
            }
        }
    }

    /// Persists `.ord/opindex.cache` when [`OpIndex::open`] verified an
    /// unsettled (racy-stat) checkpoint and `.ord/oplog` has now settled past
    /// the racy-stat window.
    ///
    /// Deferred out of [`OpIndex::open`] so commands that refuse before
    /// mutating never rewrite `.ord/opindex.cache` as a side effect of opening
    /// the index.
    pub fn settle_checkpoint_if_needed(&mut self, repo: &Repo) {
        let Some(state) = self.chain_state.as_ref() else {
            return;
        };
        if !state.needs_settle {
            return;
        }
        let settled = self
            .log
            .file
            .as_ref()
            .and_then(|file| {
                let meta = file.metadata().ok()?;
                OplogStatFingerprint::from_file(file, &meta)
            })
            .is_some_and(|stat| is_settled(stat, current_time_ns()));
        if settled {
            write_checkpoint(repo, &self.log, &self.index, self.chain_state.as_ref());
            if let Some(state) = self.chain_state.as_mut() {
                state.needs_settle = false;
            }
        }
    }
}

/// Path to `.ord/opindex.cache` for `repo`.
pub(crate) fn checkpoint_path(repo: &Repo) -> PathBuf {
    repo.dir().join(CHECKPOINT_FILE)
}

/// Reads and verifies `.ord/opindex.cache`. Returns `None` if the file is
/// missing, unreadable, too large, or fails any version, repository, hash
/// algorithm, structural, or digest check.
pub(crate) fn read_checkpoint(repo: &Repo) -> Option<LoadedCheckpoint> {
    let path = checkpoint_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_CHECKPOINT_BYTES).ok()? else {
        return None;
    };
    decode_checkpoint(repo, &bytes)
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
    if index.ops.is_empty() || log.frames().len() != index.ops.len() {
        return;
    }
    let Some(encoded) = encode_checkpoint(repo, log, index, chain_state) else {
        return;
    };
    if u64::try_from(encoded.len()).is_ok_and(|len| len > MAX_CHECKPOINT_BYTES) {
        return;
    }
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

fn encode_checkpoint(
    repo: &Repo,
    log: &OpLogFile,
    index: &IndexData,
    chain_state: Option<&ChainDigestState>,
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
    let chain_digest = match chain_state {
        Some(state) if state.oplog_offset == oplog_offset && state.digest.len() == alg.len() => {
            state.digest.clone()
        }
        _ => compute_chain_digest_from_file(file, alg, frames)?,
    };
    let mut out = Vec::with_capacity(index.ops.len().saturating_mul(256).saturating_add(256));
    out.extend_from_slice(CHECKPOINT_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.push(alg_to_tag(alg));
    out.extend_from_slice(&oplog_offset.to_le_bytes());
    out.extend_from_slice(&chain_digest);
    out.extend_from_slice(&stat.file_len.to_le_bytes());
    out.extend_from_slice(&stat.dev.to_le_bytes());
    out.extend_from_slice(&stat.ino.to_le_bytes());
    out.extend_from_slice(&stat.mtime_ns.to_le_bytes());
    out.extend_from_slice(&stat.ctime_ns.to_le_bytes());
    out.extend_from_slice(&written_ns.to_le_bytes());
    out.extend_from_slice(&op_count.to_le_bytes());
    if let Some(last_op) = index.ops.last() {
        encode_object_id(&mut out, &last_op.op_id);
    }

    // Frame offset/length table for O(1) OpLogFile resume.
    for frame in frames {
        out.extend_from_slice(&frame.offset.to_le_bytes());
        out.extend_from_slice(&frame.len.to_le_bytes());
    }

    // Serialized IndexedOp entries.
    for op in &index.ops {
        let pos = u64::try_from(op.position).ok()?;
        out.extend_from_slice(&pos.to_le_bytes());
        encode_object_id(&mut out, &op.op_id);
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
        encode_opt_object_id(&mut out, op.input_view.as_ref());
        encode_opt_object_id(&mut out, op.second_input.as_ref());
        encode_object_id(&mut out, &op.output_view);
        let created_len = u32::try_from(op.created.len()).ok()?;
        out.extend_from_slice(&created_len.to_le_bytes());
        for rev in &op.created {
            encode_object_id(&mut out, rev);
        }
        out.extend_from_slice(&op.client_time.to_le_bytes());
        out.push(u8::from(op.undone));
    }

    // Git sync entries (git_syncs is derived from this on load).
    let sync_count = u32::try_from(index.git_sync_entries.len()).ok()?;
    out.extend_from_slice(&sync_count.to_le_bytes());
    for (op_t, sync_id) in &index.git_sync_entries {
        out.extend_from_slice(&op_t.to_le_bytes());
        encode_object_id(&mut out, sync_id);
    }

    // Unhydrated git sync positions.
    let unhydrated_count = u32::try_from(index.unhydrated_git_syncs.len()).ok()?;
    out.extend_from_slice(&unhydrated_count.to_le_bytes());
    for (pos, sync_id) in &index.unhydrated_git_syncs {
        let pos_u64 = u64::try_from(*pos).ok()?;
        out.extend_from_slice(&pos_u64.to_le_bytes());
        encode_object_id(&mut out, sync_id);
    }

    // Active undo marks (marked_by is reconstructed deterministically on load).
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

    let digest = alg.digest(&out);
    out.extend_from_slice(&digest);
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

fn decode_checkpoint(repo: &Repo, bytes: &[u8]) -> Option<LoadedCheckpoint> {
    let expected_alg = repo.config().hash;
    let digest_len = expected_alg.len();
    let payload_len = bytes.len().checked_sub(digest_len)?;
    let (payload, expected_digest) = bytes.split_at_checked(payload_len)?;
    if expected_alg.digest(payload).as_slice() != expected_digest {
        return None;
    }

    let mut cursor = payload;
    if take_bytes(&mut cursor, CHECKPOINT_MAGIC.len())? != CHECKPOINT_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != repo.config().repository {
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
    let op_count = usize::try_from(take_u64(&mut cursor)?).ok()?;
    let last_op_id = if op_count > 0 {
        Some(take_object_id(&mut cursor)?)
    } else {
        None
    };

    // Frame table (must form a contiguous partition of 0..oplog_offset).
    let mut frames = Vec::new();
    frames.try_reserve_exact(op_count).ok()?;
    let mut expected_offset = 0u64;
    for _ in 0..op_count {
        let offset = take_u64(&mut cursor)?;
        let len = take_u32(&mut cursor)?;
        if offset != expected_offset {
            return None;
        }
        expected_offset = offset.checked_add(frame_size(len))?;
        frames.push(Frame { offset, len });
    }
    if expected_offset != oplog_offset {
        return None;
    }

    // Operations.
    let mut ops = Vec::new();
    ops.try_reserve_exact(op_count).ok()?;
    for expected_pos in 0..op_count {
        let position = usize::try_from(take_u64(&mut cursor)?).ok()?;
        if position != expected_pos {
            return None;
        }
        let op_id = take_object_id(&mut cursor)?;
        let signer = KeyId::from_slice(take_bytes(&mut cursor, KeyId::LEN)?)?;
        let op_type = take_u64(&mut cursor)?;
        let run = match take_u8(&mut cursor)? {
            0 => None,
            1 => {
                let run_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
                Some(take_bytes(&mut cursor, run_len)?.to_vec())
            }
            _ => return None,
        };
        let input_view = take_opt_object_id(&mut cursor)?;
        let second_input = take_opt_object_id(&mut cursor)?;
        let output_view = take_object_id(&mut cursor)?;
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
        stat,
        written_ns,
        last_op_id,
        frames,
        index,
    })
}

/// Lazily hydrated revision/creator tables built on demand when an [`OpIndex`]
/// contains deferred `GitSyncRecord` entries.
#[derive(Debug)]
pub(crate) struct HydratedGitSyncs {
    pub(crate) ops: Vec<IndexedOp>,
    pub(crate) revisions: Vec<ObjectId>,
    pub(crate) revision_creator: HashMap<ObjectId, usize>,
    pub(crate) error: Option<u64>,
}

impl IndexData {
    /// Reconstructs secondary lookup tables from verified checkpoint state.
    pub(crate) fn from_checkpoint(
        ops: Vec<IndexedOp>,
        git_sync_entries: Vec<(u64, ObjectId)>,
        unhydrated_git_syncs: Vec<(usize, ObjectId)>,
        marks_set_by: HashMap<usize, Vec<usize>>,
    ) -> Self {
        let mut heads = HashMap::new();
        let mut positions = HashMap::with_capacity(ops.len());
        let mut revision_creator = HashMap::new();
        let mut revisions = Vec::new();
        for op in &ops {
            heads.insert(op.signer, op.op_id.digest().to_vec());
            positions.insert(op.op_id.clone(), op.position);
            for rev in &op.created {
                if !revision_creator.contains_key(rev) {
                    revision_creator.insert(rev.clone(), op.position);
                    revisions.push(rev.clone());
                }
            }
        }
        let git_syncs = git_sync_entries
            .iter()
            .map(|(_, sync_id)| sync_id.clone())
            .collect();
        let mut marked_by = vec![Vec::new(); ops.len()];
        let mut sorted_marks: Vec<(usize, &Vec<usize>)> =
            marks_set_by.iter().map(|(&u, v)| (u, v)).collect();
        sorted_marks.sort_unstable_by_key(|(u, _)| *u);
        for (undo_pos, targets) in sorted_marks {
            for &target_pos in targets {
                if let Some(marks) = marked_by.get_mut(target_pos) {
                    marks.push(undo_pos);
                }
            }
        }
        Self {
            ops,
            heads,
            revision_creator,
            revisions,
            git_syncs,
            git_sync_entries,
            unhydrated_git_syncs,
            positions,
            marked_by,
            marks_set_by,
        }
    }
}

fn map_oplog_io(path: &std::path::Path, err: KernelError) -> CliError {
    match err {
        KernelError::Io(source) => {
            #[cfg(unix)]
            let source = if matches!(
                source.raw_os_error(),
                Some(code)
                    if code == rustix::io::Errno::LOOP.raw_os_error()
                        || code == rustix::io::Errno::ISDIR.raw_os_error()
            ) {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file")
            } else {
                source
            };
            #[cfg(windows)]
            let source = if source.kind() == std::io::ErrorKind::PermissionDenied
                && std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file())
            {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file")
            } else {
                source
            };
            CliError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
        other => other.into(),
    }
}

impl OpIndex {
    /// Opens `.ord/oplog` (Requirement 4 recovery rules) and replays it in one streaming pass,
    /// resuming from `.ord/opindex.cache` in O(1) when the open file handle matches the
    /// settled v3 provenance stamp and boundary frame. Any external modification, replacement,
    /// or unavailable file identity falls back to full byte-0 verification before appending.
    ///
    /// Silent storage bit-rot leaving OS file timestamps and identity unchanged is detected
    /// by `ord doctor` and `ord verify` via [`Self::open_read_only_uncached`] rather than
    /// warm-cache writes.
    /// Records with undecodable payloads or no output View fail with [`KernelError::Corrupt`].
    /// `GitSyncRecord` objects are hydrated lazily on demand.
    pub fn open(repo: &Repo) -> Result<(Self, OpenReport), CliError> {
        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "opening the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);

        if let Some(ckpt) = read_checkpoint(repo)
            && ckpt.oplog_offset > 0
        {
            let ckpt_op_count = ckpt.index.ops.len();
            let mut index = ckpt.index;
            let expected_last = ckpt.last_op_id;
            let expected_chain_digest = ckpt.chain_digest;
            let ckpt_stat = ckpt.stat;
            let ckpt_written_ns = ckpt.written_ns;
            let verify_frames = ckpt.frames.clone();
            let prefix_matches = std::cell::Cell::new(false);
            let verified_racy_or_stale = std::cell::Cell::new(false);
            let mut streamed_tail = false;
            if let Some((mut log, mut report, replay_err)) =
                OpLogFile::open_from_offset_and_stream_verified(
                    &path,
                    ckpt.oplog_offset,
                    ckpt.frames,
                    |file, metadata| {
                        repo.verify_opened_oplog_owner(&path, file, metadata)?;
                        if metadata.len() < ckpt.oplog_offset {
                            prefix_matches.set(false);
                        } else if stat_matches_and_settled(
                            ckpt_stat,
                            ckpt_written_ns,
                            file,
                            metadata,
                        ) {
                            prefix_matches.set(true);
                        } else {
                            verified_racy_or_stale.set(true);
                            prefix_matches.set(
                                compute_chain_digest_from_file(file, alg, &verify_frames)
                                    .is_some_and(|digest| digest == expected_chain_digest),
                            );
                        }
                        Ok(())
                    },
                    |payload| {
                        prefix_matches.get()
                            && expected_last.as_ref().is_some_and(|expected| {
                                ObjectId::of_encoded(alg, payload) == *expected
                            })
                    },
                    |position, payload, op| {
                        streamed_tail = true;
                        crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                    },
                )
                .map_err(map_io)?
            {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let recovered = if streamed_tail {
                    crate::ops_recovery::recover_incomplete_trailing_snapshots(
                        repo,
                        &mut log,
                        &mut index,
                        &mut report,
                        ckpt_op_count,
                    )?
                } else {
                    false
                };
                let log_file_len = log.end_offset();
                let wrote_checkpoint =
                    streamed_tail || recovered || report.discarded_tail_bytes > 0;
                let needs_settle = verified_racy_or_stale.get() && !wrote_checkpoint;
                let chain_state = if let Some(tail_frames) = log.frames().get(ckpt_op_count..)
                    && !tail_frames.is_empty()
                {
                    log.file
                        .as_ref()
                        .and_then(|file| {
                            advance_chain_from_file(file, alg, expected_chain_digest, tail_frames)
                        })
                        .map(|digest| ChainDigestState {
                            oplog_offset: log_file_len,
                            digest,
                            needs_settle: false,
                        })
                } else if log_file_len == ckpt.oplog_offset {
                    Some(ChainDigestState {
                        oplog_offset: log_file_len,
                        digest: expected_chain_digest,
                        needs_settle,
                    })
                } else {
                    compute_chain_state(alg, &log)
                };
                if wrote_checkpoint {
                    write_checkpoint(repo, &log, &index, chain_state.as_ref());
                }
                return Ok((
                    Self {
                        log,
                        index,
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        log_file_len,
                        chain_state,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        let mut index = IndexData::default();
        let (mut log, mut report, replay_err) = OpLogFile::open_and_stream_verified(
            &path,
            |file, metadata| repo.verify_opened_oplog_owner(&path, file, metadata),
            |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            },
        )
        .map_err(map_io)?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        crate::ops_recovery::recover_incomplete_trailing_snapshots(
            repo,
            &mut log,
            &mut index,
            &mut report,
            0,
        )?;
        let log_file_len = log.end_offset();
        let chain_state = compute_chain_state(alg, &log);
        write_checkpoint(repo, &log, &index, chain_state.as_ref());
        Ok((
            Self {
                log,
                index,
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                log_file_len,
                chain_state,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    /// Replays `.ord/oplog` without changing it, for readers holding the shared lock: the same
    /// Operations [`open`](Self::open) would give, but a torn tail is left in place and reported,
    /// a missing log is [`CliError::Io`], and [`crate::ops::record`] on the result fails without
    /// writing.
    pub fn open_read_only(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);

        if let Some(ckpt) = read_checkpoint(repo) {
            let mut index = ckpt.index;
            let expected_last = ckpt.last_op_id;
            if let Some((log, report, replay_err)) =
                OpLogFile::open_read_only_from_offset_and_stream_verified(
                    &path,
                    ckpt.oplog_offset,
                    ckpt.frames,
                    |file, metadata| repo.verify_opened_oplog_owner(&path, file, metadata),
                    |payload| {
                        expected_last
                            .as_ref()
                            .is_some_and(|expected| ObjectId::of_encoded(alg, payload) == *expected)
                    },
                    |position, payload, op| {
                        crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                    },
                )
                .map_err(map_io)?
            {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let log_file_len = report
                    .unrecovered_tail_offset
                    .saturating_add(report.unrecovered_tail_bytes);
                return Ok((
                    Self {
                        log,
                        index,
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        log_file_len,
                        chain_state: None,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        Self::open_read_only_from_byte_zero(repo, &path, alg, map_io)
    }

    /// Replays `.ord/oplog` from byte 0 without consulting `.ord/opindex.cache`
    /// and without mutating `.ord/oplog` or `.ord/opindex.cache`.
    ///
    /// Intended for read-only repository diagnostics (such as `ord doctor`)
    /// that must scan every frame in `.ord/oplog` rather than trusting a cached
    /// checkpoint prefix.
    pub fn open_read_only_uncached(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);
        Self::open_read_only_from_byte_zero(repo, &path, alg, map_io)
    }

    fn open_read_only_from_byte_zero(
        repo: &Repo,
        path: &std::path::Path,
        alg: HashAlgorithm,
        map_io: impl FnOnce(KernelError) -> CliError,
    ) -> Result<(Self, ReadReport), CliError> {
        let mut index = IndexData::default();
        let (log, report, replay_err) = OpLogFile::open_read_only_and_stream_verified(
            path,
            |file, metadata| repo.verify_opened_oplog_owner(path, file, metadata),
            |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            },
        )
        .map_err(map_io)?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let log_file_len = report
            .unrecovered_tail_offset
            .saturating_add(report.unrecovered_tail_bytes);
        Ok((
            Self {
                log,
                index,
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                log_file_len,
                chain_state: None,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    pub(crate) fn get_or_hydrate(&self) -> &HydratedGitSyncs {
        self.hydrated.get_or_init(|| {
            let mut ops = self.index.ops.clone();
            let mut first_error: Option<u64> = None;
            for (pos, sync_id) in &self.index.unhydrated_git_syncs {
                let decoded = self
                    .store
                    .get(sync_id)
                    .and_then(|bytes| GitSyncRecord::decode(&bytes).map_err(KernelError::from));
                match decoded {
                    Ok(sync) => {
                        if let Some(op) = ops.get_mut(*pos) {
                            op.created = sync.revisions;
                        }
                    }
                    Err(_) => {
                        if first_error.is_none() {
                            first_error = Some(u64::try_from(*pos).unwrap_or(u64::MAX));
                        }
                    }
                }
            }
            let mut revisions = Vec::new();
            let mut revision_creator = HashMap::new();
            for op in &ops {
                for rev in &op.created {
                    if !revision_creator.contains_key(rev) {
                        revision_creator.insert(rev.clone(), op.position);
                        revisions.push(rev.clone());
                    }
                }
            }
            HydratedGitSyncs {
                ops,
                revisions,
                revision_creator,
                error: first_error,
            }
        })
    }

    /// Hydrates any deferred `GitSyncRecord` objects and returns
    /// [`KernelError::Corrupt`] at the first operation position whose
    /// `GitSyncRecord` is missing, unreadable, hash-mismatched, or undecodable.
    pub fn ensure_git_syncs_hydrated(&self) -> Result<(), CliError> {
        if self.index.unhydrated_git_syncs.is_empty() {
            return Ok(());
        }
        if let Some(index) = self.get_or_hydrate().error {
            return Err(KernelError::Corrupt { index }.into());
        }
        Ok(())
    }
}
