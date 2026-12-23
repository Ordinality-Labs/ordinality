//! Derived, rebuildable checkpoint index stored at `.ord/oplog.index`.
//!
//! `.ord/oplog` remains the sole commit point and authoritative source of truth.
//! `.ord/oplog.index` is a local-only draft cache that stores replayed
//! [`IndexData`] together with an [`OpLogAnchor`] and a trailing SHA-384
//! integrity checksum. Any missing, truncated, tampered, or mismatched file
//! returns `None` from [`load`], causing [`super::ops::OpIndex`] to fall back
//! cleanly to full streaming replay from `.ord/oplog`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::OpLogAnchor;

use crate::error::CliError;
use crate::helpers::is_real_file;
use crate::ops::{IndexData, IndexedOp};
use crate::repo::Repo;
use crate::temp_name;

/// File name of the derived oplog checkpoint index inside `.ord/`.
pub const INDEX_FILE_NAME: &str = "oplog.index";

/// Draft binary magic + format version (8 bytes).
const MAGIC: &[u8; 8] = b"ORDIDX01";

/// Trailing SHA-384 checksum length in bytes.
const CHECKSUM_LEN: usize = 48;

/// Upper bound on `.ord/oplog.index` size accepted on load (128 MiB).
const MAX_INDEX_BYTES: u64 = 128 * 1024 * 1024;

/// Returns the path of `.ord/oplog.index` for `repo`.
pub fn index_path(repo: &Repo) -> PathBuf {
    repo.dir().join(INDEX_FILE_NAME)
}

/// Test-only fault-injection points during atomic checkpoint persistence.
#[cfg(any(test, debug_assertions))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointFaultPoint {
    /// Fail after creating the staging temp file, before writing any bytes.
    BeforeWrite,
    /// Fail after writing partial bytes to the staging temp file, before `sync_all`.
    AfterPartialWrite,
    /// Fail after writing and syncing the staging temp file, before renaming it
    /// over `.ord/oplog.index` (leaving the orphaned temp file on disk to
    /// simulate a crash right before rename).
    BeforeRenameLeaveTemp,
}

#[cfg(any(test, debug_assertions))]
mod fault {
    use std::cell::Cell;

    use super::CheckpointFaultPoint;

    thread_local! {
        static NEXT_FAULT: Cell<Option<CheckpointFaultPoint>> = const { Cell::new(None) };
    }

    /// Arms a one-shot fault at `point` for the current thread's next
    /// [`super::save`] call.
    pub fn arm(point: CheckpointFaultPoint) {
        NEXT_FAULT.with(|cell| cell.set(Some(point)));
    }

    /// Disarms any pending checkpoint fault on the current thread.
    pub fn disarm() {
        NEXT_FAULT.with(|cell| cell.set(None));
    }

    pub(super) fn take_if(point: CheckpointFaultPoint) -> bool {
        NEXT_FAULT.with(|cell| {
            if cell.get() == Some(point) {
                cell.set(None);
                true
            } else {
                false
            }
        })
    }
}

#[cfg(any(test, debug_assertions))]
pub use fault::{arm as arm_checkpoint_fault, disarm as disarm_checkpoint_fault};

/// Loads and validates `.ord/oplog.index` for `repo`.
///
/// Returns `None` on any missing file, symlink, I/O error, checksum mismatch,
/// format mismatch, repository/hash mismatch, or structural inconsistency so
/// the caller falls back cleanly to full streaming replay.
pub(crate) fn load(repo: &Repo) -> Option<(OpLogAnchor, IndexData)> {
    let path = index_path(repo);
    if !is_real_file(&path) {
        return None;
    }
    let bytes = read_bounded(&path, MAX_INDEX_BYTES).ok()?;
    decode(&bytes, &repo.config().repository, repo.config().hash)
}

/// Persists `.ord/oplog.index` atomically: write to sibling temp file,
/// `sync_all`, rename over `.ord/oplog.index`, and flush `.ord/`.
pub(crate) fn save(repo: &Repo, anchor: &OpLogAnchor, data: &IndexData) -> Result<(), CliError> {
    let bytes = encode(&repo.config().repository, repo.config().hash, anchor, data)?;
    let dir = repo.dir();
    let target = dir.join(INDEX_FILE_NAME);
    let (temp, mut file) =
        temp_name::create_temp_file(dir, |suffix| format!("{INDEX_FILE_NAME}.tmp-{suffix}"))
            .map_err(|(path, source)| io_err(&path, source))?;

    #[cfg(any(test, debug_assertions))]
    if fault::take_if(CheckpointFaultPoint::BeforeWrite) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(io_err(
            &target,
            io::Error::other("injected checkpoint fault: BeforeWrite"),
        ));
    }

    #[cfg(any(test, debug_assertions))]
    if fault::take_if(CheckpointFaultPoint::AfterPartialWrite) {
        let partial_len = bytes.len() / 2;
        let _ = file.write_all(bytes.get(..partial_len).unwrap_or(&[]));
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(io_err(
            &target,
            io::Error::other("injected checkpoint fault: AfterPartialWrite"),
        ));
    }

    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);

    #[cfg(any(test, debug_assertions))]
    if written.is_ok() && fault::take_if(CheckpointFaultPoint::BeforeRenameLeaveTemp) {
        return Err(io_err(
            &target,
            io::Error::other("injected checkpoint fault: BeforeRenameLeaveTemp"),
        ));
    }

    let renamed =
        written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
    if let Err(source) = renamed {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, source));
    }
    flush_dir(dir)
}

fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oplog index exceeds maximum size",
        ));
    }
    let cap = usize::try_from(meta_len).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oplog index exceeds maximum size",
        ));
    }
    Ok(bytes)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(unix)]
fn flush_dir(dir: &Path) -> Result<(), CliError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|source| io_err(dir, source))
}

#[cfg(not(unix))]
fn flush_dir(_dir: &Path) -> Result<(), CliError> {
    Ok(())
}

fn alg_to_byte(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn byte_to_alg(b: u8) -> Option<HashAlgorithm> {
    match b {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn write_u32(out: &mut Vec<u8>, value: usize) -> Result<(), CliError> {
    let v = u32::try_from(value).map_err(|_| {
        CliError::Kernel(pqvcs_kernel::KernelError::InvalidParams(
            "checkpoint field length exceeds u32",
        ))
    })?;
    out.extend_from_slice(&v.to_be_bytes());
    Ok(())
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            write_u64(out, v);
        }
        None => out.push(0),
    }
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CliError> {
    write_u32(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_opt_bytes(out: &mut Vec<u8>, bytes: Option<&[u8]>) -> Result<(), CliError> {
    match bytes {
        Some(b) => {
            out.push(1);
            write_bytes(out, b)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn write_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    out.push(alg_to_byte(id.alg()));
    out.extend_from_slice(id.digest());
}

fn write_opt_object_id(out: &mut Vec<u8>, id: Option<&ObjectId>) {
    match id {
        Some(id) => {
            out.push(1);
            write_object_id(out, id);
        }
        None => out.push(0),
    }
}

pub(crate) fn encode(
    repository: &[u8; 16],
    hash_alg: HashAlgorithm,
    anchor: &OpLogAnchor,
    data: &IndexData,
) -> Result<Vec<u8>, CliError> {
    let approx = data.ops.len().saturating_mul(256).saturating_add(128);
    let mut out = Vec::with_capacity(approx);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(repository);
    out.push(alg_to_byte(hash_alg));
    write_u64(&mut out, anchor.indexed_offset);
    write_u64(&mut out, anchor.frame_count);
    write_opt_u64(&mut out, anchor.last_frame_offset);
    write_opt_object_id(&mut out, anchor.last_op_id.as_ref());

    write_u32(&mut out, data.ops.len())?;
    for (op, marks) in data.ops.iter().zip(&data.marked_by) {
        write_object_id(&mut out, &op.op_id);
        out.extend_from_slice(&op.signer.0);
        write_u64(&mut out, op.op_type);
        write_u64(&mut out, op.client_time);
        write_opt_bytes(&mut out, op.delegation.as_deref())?;
        write_opt_bytes(&mut out, op.run.as_deref())?;
        write_opt_object_id(&mut out, op.input_view.as_ref());
        write_opt_object_id(&mut out, op.second_input.as_ref());
        write_object_id(&mut out, &op.output_view);
        write_u32(&mut out, op.created.len())?;
        for rev in &op.created {
            write_object_id(&mut out, rev);
        }
        write_opt_object_id(&mut out, op.git_sync_id.as_ref());
        out.push(u8::from(op.undone));
        write_u32(&mut out, marks.len())?;
        for &m in marks {
            write_u32(&mut out, m)?;
        }
    }

    let checksum = HashAlgorithm::Sha384.digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let bytes = self.take(1)?;
        bytes.first().copied()
    }

    fn read_u32(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_be_bytes(bytes))
    }

    fn read_opt_u64(&mut self) -> Option<Option<u64>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_u64()?)),
            _ => None,
        }
    }

    fn read_bytes(&mut self) -> Option<Vec<u8>> {
        let len = usize::try_from(self.read_u32()?).ok()?;
        Some(self.take(len)?.to_vec())
    }

    fn read_opt_bytes(&mut self) -> Option<Option<Vec<u8>>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_bytes()?)),
            _ => None,
        }
    }

    fn read_object_id(&mut self) -> Option<ObjectId> {
        let alg = byte_to_alg(self.read_u8()?)?;
        let digest = self.take(alg.len())?;
        ObjectId::from_digest(alg, digest).ok()
    }

    fn read_opt_object_id(&mut self) -> Option<Option<ObjectId>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_object_id()?)),
            _ => None,
        }
    }

    fn read_key_id(&mut self) -> Option<KeyId> {
        let bytes: [u8; 48] = self.take(48)?.try_into().ok()?;
        Some(KeyId(bytes))
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
}

pub(crate) fn decode(
    bytes: &[u8],
    expected_repo: &[u8; 16],
    expected_hash: HashAlgorithm,
) -> Option<(OpLogAnchor, IndexData)> {
    let body_len = bytes.len().checked_sub(CHECKSUM_LEN)?;
    let (body, checksum) = bytes.split_at_checked(body_len)?;
    if HashAlgorithm::Sha384.digest(body).as_slice() != checksum {
        return None;
    }

    let mut cur = Cursor::new(body);
    if cur.take(MAGIC.len())? != MAGIC {
        return None;
    }
    if cur.take(16)? != expected_repo {
        return None;
    }
    if byte_to_alg(cur.read_u8()?)? != expected_hash {
        return None;
    }

    let indexed_offset = cur.read_u64()?;
    let frame_count = cur.read_u64()?;
    let last_frame_offset = cur.read_opt_u64()?;
    let last_op_id = cur.read_opt_object_id()?;

    let op_count = usize::try_from(cur.read_u32()?).ok()?;
    if u64::try_from(op_count).ok()? != frame_count {
        return None;
    }
    if op_count == 0 {
        if indexed_offset != 0 || last_frame_offset.is_some() || last_op_id.is_some() {
            return None;
        }
    } else if last_frame_offset.is_none_or(|off| off >= indexed_offset) || last_op_id.is_none() {
        return None;
    }

    // Bound pre-allocation by remaining input size (each op is at least ~115 bytes).
    let prealloc = op_count.min(cur.rest.len() / 64);
    let mut ops = Vec::with_capacity(prealloc);
    let mut marked_by = Vec::with_capacity(prealloc);
    let mut heads: HashMap<KeyId, Vec<u8>> = HashMap::new();
    let mut revision_creator: HashMap<ObjectId, usize> = HashMap::new();
    let mut revisions: Vec<ObjectId> = Vec::new();
    let mut git_syncs: Vec<ObjectId> = Vec::new();
    let mut git_sync_entries: Vec<(u64, ObjectId)> = Vec::new();
    let mut positions: HashMap<ObjectId, usize> = HashMap::with_capacity(prealloc);

    for position in 0..op_count {
        let op_id = cur.read_object_id()?;
        let signer = cur.read_key_id()?;
        let op_type = cur.read_u64()?;
        let client_time = cur.read_u64()?;
        let delegation = cur.read_opt_bytes()?;
        let run = cur.read_opt_bytes()?;
        let input_view = cur.read_opt_object_id()?;
        let second_input = cur.read_opt_object_id()?;
        let output_view = cur.read_object_id()?;
        let created_len = usize::try_from(cur.read_u32()?).ok()?;
        let mut created = Vec::with_capacity(created_len.min(cur.rest.len() / 49));
        for _ in 0..created_len {
            created.push(cur.read_object_id()?);
        }
        let git_sync_id = cur.read_opt_object_id()?;
        let undone = match cur.read_u8()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let marks_len = usize::try_from(cur.read_u32()?).ok()?;
        let mut marks = Vec::with_capacity(marks_len.min(cur.rest.len() / 4));
        for _ in 0..marks_len {
            let m = usize::try_from(cur.read_u32()?).ok()?;
            if m >= op_count {
                return None;
            }
            marks.push(m);
        }
        if undone != !marks.is_empty() {
            return None;
        }

        if let Some(sync_id) = &git_sync_id {
            git_sync_entries.push((op_type, sync_id.clone()));
            git_syncs.push(sync_id.clone());
        }
        for rev in &created {
            if !revision_creator.contains_key(rev) {
                revision_creator.insert(rev.clone(), position);
                revisions.push(rev.clone());
            }
        }
        heads.insert(signer, op_id.digest().to_vec());
        positions.insert(op_id.clone(), position);
        marked_by.push(marks);
        ops.push(IndexedOp {
            position,
            op_id,
            signer,
            op_type,
            client_time,
            delegation,
            run,
            input_view,
            second_input,
            output_view,
            created,
            git_sync_id,
            undone,
        });
    }

    if !cur.is_empty() {
        return None;
    }
    if ops.last().map(|op| &op.op_id) != last_op_id.as_ref() {
        return None;
    }

    let anchor = OpLogAnchor {
        indexed_offset,
        frame_count,
        last_frame_offset,
        last_op_id,
    };
    let data = IndexData {
        ops,
        heads,
        revision_creator,
        revisions,
        git_syncs,
        git_sync_entries,
        positions,
        marked_by,
    };
    Some((anchor, data))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    use super::*;
    use crate::ops::test_support::{fixture, init, snapshot, undo, view};
    use crate::ops::{record, OpIndex};

    #[test]
    fn checkpoint_round_trip_and_fallback_match_full_replay_identically() {
        let mut f = fixture();
        let r0 = init(&mut f);
        let (s1, _r1) = snapshot(&mut f, ChangeId::random().unwrap(), b"snap-1");
        let (s2, r2) = snapshot(&mut f, ChangeId::random().unwrap(), b"snap-2");
        let _u1 = undo(&mut f, &s2);
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![r2.clone()],
        )
        .unwrap();
        let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
        let sync_view = view(&r0, Some(&r2));
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::GIT_IMPORT,
            &sync_view,
            std::slice::from_ref(&sync_id),
            None,
        )
        .unwrap();

        let idx_path = index_path(&f.repo);
        assert!(idx_path.is_file(), "checkpoint file should be persisted");
        let saved_bytes = fs::read(&idx_path).unwrap();

        // Warm read-only open using checkpoint.
        let (warm, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(warm.ops(), f.idx.ops());
        assert_eq!(warm.revisions(), f.idx.revisions());
        assert_eq!(warm.git_syncs(), f.idx.git_syncs());
        assert_eq!(warm.git_sync_entries(), f.idx.git_sync_entries());
        assert_eq!(warm.undo_target(), f.idx.undo_target());
        assert_eq!(warm.redo_target(), f.idx.redo_target());
        assert_eq!(
            warm.head(&f.device.key().key_id()),
            f.idx.head(&f.device.key().key_id())
        );
        assert_eq!(
            warm.creator(&r2).map(|o| &o.op_id),
            f.idx.creator(&r2).map(|o| &o.op_id)
        );
        assert_eq!(warm.by_id(&s1), f.idx.by_id(&s1));

        // Corrupt, truncated, wrong-magic, and missing checkpoint all fall back cleanly
        // without modifying files during read-only open.
        let mut flipped_body = saved_bytes.clone();
        flipped_body[20] ^= 0xff;
        let mut flipped_checksum = saved_bytes.clone();
        let last = flipped_checksum.len() - 1;
        flipped_checksum[last] ^= 0x01;
        let truncated = saved_bytes[..saved_bytes.len() / 2].to_vec();
        let wrong_magic = b"ORDIDX99".to_vec();

        for bad in [flipped_body, flipped_checksum, truncated, wrong_magic] {
            fs::write(&idx_path, &bad).unwrap();
            let (fallback, _) = OpIndex::open_read_only(&f.repo).unwrap();
            assert_eq!(fallback.ops(), warm.ops());
            assert_eq!(fallback.revisions(), warm.revisions());
            assert_eq!(fallback.git_syncs(), warm.git_syncs());
            assert_eq!(fallback.undo_target(), warm.undo_target());
            assert_eq!(fallback.redo_target(), warm.redo_target());
            assert_eq!(
                fs::read(&idx_path).unwrap(),
                bad,
                "read-only open must not modify corrupt checkpoint"
            );
        }

        // Deleting .ord/oplog.index falls back cleanly and read-only open does not recreate it.
        fs::remove_file(&idx_path).unwrap();
        let (cold, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(cold.ops(), warm.ops());
        assert!(
            !idx_path.exists(),
            "read-only open must not recreate checkpoint"
        );

        // Write-locked open rebuilds and persists .ord/oplog.index.
        let (rebuilt, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(rebuilt.ops(), warm.ops());
        assert!(idx_path.is_file());
    }

    #[test]
    fn incremental_tail_replay_with_stale_checkpoint_is_side_effect_free_read_only() {
        let mut f = fixture();
        init(&mut f);
        let (_, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"one");
        let idx_path = index_path(&f.repo);
        let stale_checkpoint = fs::read(&idx_path).unwrap();

        // Append two more operations, then restore the older checkpoint to simulate
        // a stale checkpoint behind the oplog tail.
        let (_, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"two");
        let (_, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"three");
        let expected_ops = f.idx.ops().to_vec();
        fs::write(&idx_path, &stale_checkpoint).unwrap();

        // Read-only open replays the two tail frames without modifying .ord/oplog.index.
        let (ro_idx, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(ro_idx.ops(), expected_ops.as_slice());
        assert_eq!(fs::read(&idx_path).unwrap(), stale_checkpoint);

        // Write open replays the two tail frames and updates .ord/oplog.index.
        let (rw_idx, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(rw_idx.ops(), expected_ops.as_slice());
        assert_ne!(fs::read(&idx_path).unwrap(), stale_checkpoint);
    }

    #[test]
    fn wrong_repo_or_hash_checkpoint_is_rejected() {
        let mut f = fixture();
        init(&mut f);
        let idx_path = index_path(&f.repo);
        let bytes = fs::read(&idx_path).unwrap();
        let other_repo = [0xee; 16];
        assert!(decode(&bytes, &other_repo, f.repo.config().hash).is_none());
        assert!(decode(&bytes, &f.repo.config().repository, HashAlgorithm::Sha512).is_none());
    }
}
