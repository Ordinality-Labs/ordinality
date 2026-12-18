//! Versioned, CRC32C-checked incremental checkpoint for [`crate::ops::OpIndex`]
//! and its derived secondary indexes, stored in `.sor/index`.
//!
//! `.sor/oplog` and `.sor/objects/` remain the sole source of truth. Any
//! missing, truncated, unknown-version, CRC-mismatched, or anchor-mismatched
//! checkpoint is ignored silently so callers fall back to full `.sor/oplog`
//! replay. Writes happen atomically (create temp, write, flush, rename) and
//! only under [`LockMode::Write`].

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::{crc32c, Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::git::{GitId, GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::log::OpLogAnchor;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::git::drift::ParkedNumbering;
use crate::git::mapping::Mapping;
use crate::ops::{GitBridgeIndex, GitOperationInfo, IndexData, IndexedOp, ObservedIdentity};
use crate::repo::{LockMode, Repo};

/// File name inside `.sor/`.
pub(crate) const FILE_NAME: &str = "index";

/// Current checkpoint format version inside `pqvcs/opindex/v1`.
pub(crate) const FORMAT_VERSION: u64 = 1;

/// Upper bound on checkpoint file size read into memory (128 MiB).
const MAX_CHECKPOINT_LEN: u64 = 128 * 1024 * 1024;

/// Path to `.sor/index`.
pub(crate) fn path(repo: &Repo) -> PathBuf {
    repo.dir().join(FILE_NAME)
}

/// Decoded checkpoint ready for anchor validation against `.sor/oplog`.
#[derive(Debug)]
pub(crate) struct LoadedCheckpoint {
    pub(crate) anchor: OpLogAnchor,
    pub(crate) index: IndexData,
}

/// Reads and validates `.sor/index` for `repo`. Returns `None` on any miss,
/// I/O error, checksum failure, version/repo/hash mismatch, or decode error.
pub(crate) fn load(repo: &Repo) -> Option<LoadedCheckpoint> {
    let file_path = path(repo);
    let bytes = read_bounded(&file_path)?;
    decode_checked(repo.config().repository, repo.config().hash, &bytes)
}

/// Atomically publishes `.sor/index` under [`LockMode::Write`].
pub(crate) fn save(repo: &Repo, anchor: &OpLogAnchor, index: &IndexData) -> Result<(), CliError> {
    if repo.lock_mode() != LockMode::Write {
        return Ok(());
    }
    let payload = encode_payload(repo.config().repository, repo.config().hash, anchor, index)?;
    let checksum = crc32c(&payload);
    let mut framed = Vec::with_capacity(payload.len().saturating_add(4));
    framed.extend_from_slice(&payload);
    framed.extend_from_slice(&checksum.to_be_bytes());

    let random = hex::encode(ChangeId::random()?.0);
    let temp = repo
        .dir()
        .join(format!("{FILE_NAME}.tmp-{}-{random}", std::process::id()));
    let target = path(repo);
    let written = File::create_new(&temp)
        .and_then(|mut f| {
            f.write_all(&framed)?;
            f.sync_data()
        })
        .and_then(|()| fs::rename(&temp, &target));
    if let Err(source) = written {
        let _ = fs::remove_file(&temp);
        return Err(CliError::Io {
            path: target,
            source,
        });
    }
    Ok(())
}

fn read_bounded(file_path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(file_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CHECKPOINT_LEN {
        return None;
    }
    let file = File::open(file_path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_CHECKPOINT_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_CHECKPOINT_LEN) {
        Some(bytes)
    } else {
        None
    }
}

fn decode_checked(
    expected_repo: [u8; 16],
    expected_hash: HashAlgorithm,
    framed: &[u8],
) -> Option<LoadedCheckpoint> {
    let split = framed.len().checked_sub(4)?;
    let (payload, crc_bytes) = framed.split_at_checked(split)?;
    let crc_arr: [u8; 4] = crc_bytes.try_into().ok()?;
    if crc32c(payload) != u32::from_be_bytes(crc_arr) {
        return None;
    }
    decode_payload(expected_repo, expected_hash, payload).ok()
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

fn encode_opt_id(e: &mut Encoder, id: Option<&ObjectId>) {
    match id {
        Some(id) => id.encode_into(e),
        None => e.absent(),
    }
}

fn decode_id(d: &mut Decoder<'_>) -> Result<ObjectId, DecodeError> {
    let name = d.bytes()?;
    let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
    let digest = d.bytes()?;
    ObjectId::from_digest(alg, digest).map_err(|_| invalid("object id digest"))
}

fn decode_opt_id(d: &mut Decoder<'_>) -> Result<Option<ObjectId>, DecodeError> {
    let name = d.bytes()?;
    if name.is_empty() {
        return Ok(None);
    }
    let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
    let digest = d.bytes()?;
    ObjectId::from_digest(alg, digest)
        .map(Some)
        .map_err(|_| invalid("object id digest"))
}

fn encode_git_id(e: &mut Encoder, id: &GitId) {
    let format = match id.format() {
        ObjectFormat::Sha1 => 1u64,
        ObjectFormat::Sha256 => 2u64,
    };
    e.u64(format);
    e.bytes(id.bytes());
}

fn decode_git_id(d: &mut Decoder<'_>) -> Result<GitId, DecodeError> {
    let format = match d.u64()? {
        1 => ObjectFormat::Sha1,
        2 => ObjectFormat::Sha256,
        _ => return Err(invalid("git object format")),
    };
    let bytes = d.bytes()?;
    GitId::new(format, bytes).map_err(|_| invalid("git id"))
}

fn encode_bool(e: &mut Encoder, v: bool) {
    e.u64(u64::from(v));
}

fn decode_bool(d: &mut Decoder<'_>) -> Result<bool, DecodeError> {
    match d.u64()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("bool")),
    }
}

fn encode_usize(e: &mut Encoder, v: usize) {
    match u64::try_from(v) {
        Ok(n) => e.u64(n),
        Err(_) => e.refuse("usize exceeds u64"),
    }
}

fn decode_usize(d: &mut Decoder<'_>) -> Result<usize, DecodeError> {
    usize::try_from(d.u64()?).map_err(|_| invalid("usize"))
}

fn encode_payload(
    repository: [u8; 16],
    hash: HashAlgorithm,
    anchor: &OpLogAnchor,
    index: &IndexData,
) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(DomainTag::OP_INDEX);

    // 1. Anchor header.
    e.u64(FORMAT_VERSION);
    e.bytes(&repository);
    e.bytes(hash.name().as_bytes());
    e.u64(anchor.end_offset);
    e.u64(anchor.frame_count);
    e.u64(anchor.tail_frame_offset);
    e.bytes(&anchor.tail_payload_digest);

    // 2. Derived OpIndex state.
    e.list(&index.ops, |e, op| {
        encode_usize(e, op.position);
        op.op_id.encode_into(e);
        e.bytes(op.signer.as_bytes());
        e.u64(op.op_type);
        e.optional(op.run.as_deref());
        encode_opt_id(e, op.input_view.as_ref());
        encode_opt_id(e, op.second_input.as_ref());
        op.output_view.encode_into(e);
        e.list(&op.created, |e, id| id.encode_into(e));
        encode_bool(e, op.undone);
        e.u64(op.client_time);
        e.optional(op.delegation.as_deref());
        e.list(&op.outputs, |e, id| id.encode_into(e));
    });

    let mut heads: Vec<(&KeyId, &Vec<u8>)> = index.heads.iter().collect();
    heads.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    e.list(&heads, |e, (key_id, head)| {
        e.bytes(key_id.as_bytes());
        e.bytes(head);
    });

    let revisions: Vec<(&ObjectId, usize)> = index
        .revisions
        .iter()
        .filter_map(|rev| index.revision_creator.get(rev).map(|&pos| (rev, pos)))
        .collect();
    e.list(&revisions, |e, (rev, pos)| {
        rev.encode_into(e);
        encode_usize(e, *pos);
    });

    e.list(&index.git_syncs, |e, id| id.encode_into(e));

    let undo_marks: Vec<(usize, &Vec<usize>)> = index
        .undo_marks
        .iter()
        .map(|(&u, targets)| (u, targets))
        .collect();
    e.list(&undo_marks, |e, (u, targets)| {
        encode_usize(e, *u);
        e.list(targets, |e, p| encode_usize(e, *p));
    });

    // 3. Derived secondary indexes.
    encode_bool(&mut e, index.change_latest_complete);
    e.list(&index.change_latest, |e, (change_id, rev)| {
        e.bytes(&change_id.0);
        rev.encode_into(e);
    });

    encode_bool(&mut e, index.parked_numbering_complete);
    let parked: Vec<(&Vec<u8>, &Vec<u8>)> = index.parked_numbering.highest().iter().collect();
    e.list(&parked, |e, (base, highest)| {
        e.bytes(base);
        e.bytes(highest);
    });

    let git = &index.git_bridge;
    encode_bool(&mut e, git.complete);
    encode_bool(&mut e, git.conflict);

    let mut by_git: Vec<(&GitId, &ObjectId)> = git.mapping.by_git().iter().collect();
    by_git.sort_by(|a, b| a.0.cmp(b.0));
    e.list(&by_git, |e, (git_id, rev)| {
        encode_git_id(e, git_id);
        rev.encode_into(e);
    });

    let mut by_rev: Vec<(&ObjectId, &GitId)> = git.mapping.by_rev().iter().collect();
    by_rev.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
    e.list(&by_rev, |e, (rev, git_id)| {
        rev.encode_into(e);
        encode_git_id(e, git_id);
    });

    let mut records: Vec<(&GitId, &ObjectId)> = git.mapping.records_map().iter().collect();
    records.sort_by(|a, b| a.0.cmp(b.0));
    e.list(&records, |e, (git_id, commit_rec)| {
        encode_git_id(e, git_id);
        commit_rec.encode_into(e);
    });

    let sync_bytes = match git.mapping.sync_point() {
        Some(sync) => Some(sync.encode()?),
        None => None,
    };
    e.optional(sync_bytes.as_deref());

    let mut observed: Vec<(&ObjectId, &ObservedIdentity)> = git.observed.iter().collect();
    observed.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
    e.list(&observed, |e, (rev, identity)| {
        rev.encode_into(e);
        e.bytes(&identity.author);
        e.bytes(&identity.committer);
    });

    let mut git_ops: Vec<(usize, &GitOperationInfo)> = git
        .git_operations
        .iter()
        .map(|(&pos, info)| (pos, info))
        .collect();
    git_ops.sort_by_key(|(pos, _)| *pos);
    e.list(&git_ops, |e, (pos, info)| {
        encode_usize(e, *pos);
        encode_usize(e, info.commits);
        e.list(&info.refs_since_previous_sync, |e, r| e.bytes(r));
    });

    e.finish()
}

fn decode_payload(
    expected_repo: [u8; 16],
    expected_hash: HashAlgorithm,
    bytes: &[u8],
) -> Result<LoadedCheckpoint, DecodeError> {
    let mut d = Decoder::new(bytes, DomainTag::OP_INDEX)?;

    // 1. Anchor header.
    let version = d.u64()?;
    if version != FORMAT_VERSION {
        return Err(invalid("checkpoint version"));
    }
    let repo_bytes = d.bytes()?;
    if repo_bytes != expected_repo.as_slice() {
        return Err(invalid("repository id"));
    }
    let hash_name = d.bytes()?;
    let hash = HashAlgorithm::from_name(hash_name).ok_or(invalid("hash algorithm"))?;
    if hash != expected_hash {
        return Err(invalid("hash algorithm mismatch"));
    }
    let end_offset = d.u64()?;
    let frame_count = d.u64()?;
    let tail_frame_offset = d.u64()?;
    let tail_payload_digest = d.bytes()?.to_vec();
    let anchor = OpLogAnchor {
        end_offset,
        frame_count,
        tail_frame_offset,
        tail_payload_digest,
    };

    // 2. Derived OpIndex state.
    let ops = d.list(64, |d| {
        let position = decode_usize(d)?;
        let op_id = decode_id(d)?;
        let signer_bytes: [u8; 48] = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("signer key id"))?;
        let op_type = d.u64()?;
        let run = d.optional()?.map(<[u8]>::to_vec);
        let input_view = decode_opt_id(d)?;
        let second_input = decode_opt_id(d)?;
        let output_view = decode_id(d)?;
        let created = d.list(8, decode_id)?;
        let undone = decode_bool(d)?;
        let client_time = d.u64()?;
        let delegation = d.optional()?.map(<[u8]>::to_vec);
        let outputs = d.list(8, decode_id)?;
        Ok(IndexedOp {
            position,
            op_id,
            signer: KeyId(signer_bytes),
            op_type,
            run,
            input_view,
            second_input,
            output_view,
            created,
            undone,
            client_time,
            delegation,
            outputs,
        })
    })?;
    if u64::try_from(ops.len()).ok() != Some(frame_count) {
        return Err(invalid("frame count mismatch"));
    }
    let mut positions = HashMap::with_capacity(ops.len());
    for (idx, op) in ops.iter().enumerate() {
        if op.position != idx {
            return Err(invalid("op position"));
        }
        positions.insert(op.op_id.clone(), idx);
    }

    let heads_list = d.list(56, |d| {
        let key_bytes: [u8; 48] = d.bytes()?.try_into().map_err(|_| invalid("head key id"))?;
        let head = d.bytes()?.to_vec();
        Ok((KeyId(key_bytes), head))
    })?;
    let heads: HashMap<KeyId, Vec<u8>> = heads_list.into_iter().collect();

    let revisions_list = d.list(16, |d| {
        let rev = decode_id(d)?;
        let pos = decode_usize(d)?;
        if pos >= ops.len() {
            return Err(invalid("revision creator position"));
        }
        Ok((rev, pos))
    })?;
    let mut revisions = Vec::with_capacity(revisions_list.len());
    let mut revision_creator = HashMap::with_capacity(revisions_list.len());
    for (rev, pos) in revisions_list {
        revision_creator.insert(rev.clone(), pos);
        revisions.push(rev);
    }

    let git_syncs = d.list(8, decode_id)?;

    let undo_marks_list = d.list(12, |d| {
        let u = decode_usize(d)?;
        if u >= ops.len() {
            return Err(invalid("undo position"));
        }
        let targets = d.list(Decoder::MIN_U64_LEN, |d| {
            let p = decode_usize(d)?;
            if p >= ops.len() {
                return Err(invalid("undo target position"));
            }
            Ok(p)
        })?;
        Ok((u, targets))
    })?;
    let mut undo_marks = BTreeMap::new();
    let mut marked_by = vec![Vec::new(); ops.len()];
    for (u, targets) in undo_marks_list {
        for &p in &targets {
            if let Some(slot) = marked_by.get_mut(p) {
                slot.push(u);
            }
        }
        undo_marks.insert(u, targets);
    }

    // 3. Derived secondary indexes.
    let change_latest_complete = decode_bool(&mut d)?;
    let change_latest = d.list(24, |d| {
        let id_bytes: [u8; 16] = d.bytes()?.try_into().map_err(|_| invalid("change id"))?;
        let rev = decode_id(d)?;
        Ok((ChangeId(id_bytes), rev))
    })?;
    let mut change_pos = HashMap::with_capacity(change_latest.len());
    for (i, (change_id, _)) in change_latest.iter().enumerate() {
        change_pos.insert(*change_id, i);
    }

    let parked_numbering_complete = decode_bool(&mut d)?;
    let parked_entries = d.list(8, |d| {
        let base = d.bytes()?.to_vec();
        let highest = d.bytes()?.to_vec();
        Ok((base, highest))
    })?;
    let parked_numbering = ParkedNumbering::from_highest(parked_entries.into_iter().collect());

    let git_complete = decode_bool(&mut d)?;
    let git_conflict = decode_bool(&mut d)?;
    let by_git: HashMap<GitId, ObjectId> = d
        .list(20, |d| Ok((decode_git_id(d)?, decode_id(d)?)))?
        .into_iter()
        .collect();
    let by_rev: HashMap<ObjectId, GitId> = d
        .list(20, |d| Ok((decode_id(d)?, decode_git_id(d)?)))?
        .into_iter()
        .collect();
    let records: HashMap<GitId, ObjectId> = d
        .list(20, |d| Ok((decode_git_id(d)?, decode_id(d)?)))?
        .into_iter()
        .collect();
    let sync_point = d.optional()?.map(GitSyncRecord::decode).transpose()?;
    let observed: HashMap<ObjectId, ObservedIdentity> = d
        .list(16, |d| {
            let rev = decode_id(d)?;
            let author = d.bytes()?.to_vec();
            let committer = d.bytes()?.to_vec();
            Ok((rev, ObservedIdentity { author, committer }))
        })?
        .into_iter()
        .collect();
    let git_operations: HashMap<usize, GitOperationInfo> = d
        .list(20, |d| {
            let pos = decode_usize(d)?;
            let commits = decode_usize(d)?;
            let refs_since_previous_sync =
                d.list(Decoder::MIN_BYTES_LEN, |d| Ok(d.bytes()?.to_vec()))?;
            Ok((
                pos,
                GitOperationInfo {
                    commits,
                    refs_since_previous_sync,
                },
            ))
        })?
        .into_iter()
        .collect();

    d.finish()?;

    let git_bridge = GitBridgeIndex {
        complete: git_complete,
        conflict: git_conflict,
        mapping: Mapping::from_parts(by_git, by_rev, records, sync_point),
        observed,
        git_operations,
    };

    Ok(LoadedCheckpoint {
        anchor,
        index: IndexData {
            ops,
            heads,
            revision_creator,
            revisions,
            git_syncs,
            positions,
            marked_by,
            undo_marks,
            change_latest,
            change_pos,
            change_latest_complete,
            parked_numbering,
            parked_numbering_complete,
            git_bridge,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::crypto::Profile;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 4);
        out.extend_from_slice(payload);
        out.extend_from_slice(&crc32c(payload).to_be_bytes());
        out
    }

    fn empty_anchor() -> OpLogAnchor {
        OpLogAnchor {
            end_offset: 0,
            frame_count: 0,
            tail_frame_offset: 0,
            tail_payload_digest: Vec::new(),
        }
    }

    #[test]
    fn decode_rejects_mismatched_repo_id_hash_and_crc() {
        let repo_id = [0x11u8; 16];
        let other_repo = [0x22u8; 16];
        let anchor = empty_anchor();
        let index = IndexData::default();
        let payload = encode_payload(repo_id, HashAlgorithm::Sha384, &anchor, &index).unwrap();
        let framed = frame(&payload);

        assert!(decode_checked(repo_id, HashAlgorithm::Sha384, &framed).is_some());
        assert!(decode_checked(other_repo, HashAlgorithm::Sha384, &framed).is_none());
        assert!(decode_checked(repo_id, HashAlgorithm::Sha512, &framed).is_none());

        let mut bad_crc = framed.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0x01;
        assert!(decode_checked(repo_id, HashAlgorithm::Sha384, &bad_crc).is_none());
    }

    #[test]
    fn decode_rejects_unknown_format_version() {
        let repo_id = [0x33u8; 16];
        let mut e = Encoder::new(DomainTag::OP_INDEX);
        e.u64(FORMAT_VERSION + 1);
        e.bytes(&repo_id);
        e.bytes(HashAlgorithm::Sha384.name().as_bytes());
        e.u64(0);
        e.u64(0);
        e.u64(0);
        e.bytes(&[]);
        let framed = frame(&e.finish().unwrap());
        assert!(decode_checked(repo_id, HashAlgorithm::Sha384, &framed).is_none());
    }

    #[test]
    fn save_is_noop_under_read_lock() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-checkpoint-ro-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let _ = fs::remove_file(path(&repo));
        drop(repo);

        let ro = Repo::open(&dir, LockMode::Read).unwrap();
        save(&ro, &empty_anchor(), &IndexData::default()).unwrap();
        assert!(!path(&ro).exists());
        drop(ro);
        let _ = fs::remove_dir_all(&dir);
    }
}
