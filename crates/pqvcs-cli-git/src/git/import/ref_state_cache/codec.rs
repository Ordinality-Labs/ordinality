//! Binary serialization and deserialization for `.ord/git/ref-state-cache`.

use std::collections::BTreeMap;

use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{PlatformIdentity, RefStateCache, StatFingerprint, CACHE_MAGIC, MAX_CACHED_REF_DIRS};

pub(super) fn encode_cache(repo: &Repo, cache: &RefStateCache) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512usize.saturating_add(cache.dirs.len().saturating_mul(64)));
    buf.extend_from_slice(CACHE_MAGIC);
    buf.extend_from_slice(&cache.written_ns.to_le_bytes());
    buf.push(match cache.object_format {
        ObjectFormat::Sha1 => 0,
        ObjectFormat::Sha256 => 1,
    });
    buf.push(match cache.sync_id.alg() {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    });
    buf.extend_from_slice(cache.sync_id.digest());
    push_bytes(&mut buf, &cache.git_dir);
    push_bytes(&mut buf, &cache.common_dir);
    push_stat(&mut buf, &cache.config_stat);
    push_stat(&mut buf, &cache.head_stat);
    match &cache.active_loose_ref {
        None => buf.push(0),
        Some((rel_path, stat)) => {
            buf.push(1);
            push_bytes(&mut buf, rel_path);
            push_opt_stat(&mut buf, stat.as_ref());
        }
    }
    push_opt_stat(&mut buf, cache.packed_refs.as_ref());
    let dir_count = u32::try_from(cache.dirs.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&dir_count.to_le_bytes());
    for (rel_path, stat) in &cache.dirs {
        push_bytes(&mut buf, rel_path);
        push_opt_stat(&mut buf, stat.as_ref());
    }
    let tag_count = u32::try_from(cache.raw_tag_oids.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&tag_count.to_le_bytes());
    for (name, id) in &cache.raw_tag_oids {
        push_bytes(&mut buf, name);
        buf.extend_from_slice(id.bytes());
    }
    let digest = repo.config().hash.digest(&buf);
    buf.extend_from_slice(&digest);
    buf
}

pub(super) fn decode_cache(repo: &Repo, bytes: &[u8]) -> Option<RefStateCache> {
    let digest_len = repo.config().hash.len();
    let payload_len = bytes.len().checked_sub(digest_len)?;
    let (payload, expected_digest) = bytes.split_at_checked(payload_len)?;
    if repo.config().hash.digest(payload).as_slice() != expected_digest {
        return None;
    }

    let mut cur = payload;
    if take_bytes(&mut cur, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    let written_ns = take_u64(&mut cur)?;
    let object_format = match take_u8(&mut cur)? {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let alg = match take_u8(&mut cur)? {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    let sync_id = ObjectId::from_digest(alg, take_bytes(&mut cur, alg.len())?).ok()?;
    let git_dir = take_len_bytes(&mut cur)?;
    let common_dir = take_len_bytes(&mut cur)?;
    let config_stat = take_stat(&mut cur)?;
    let head_stat = take_stat(&mut cur)?;
    let active_loose_ref = match take_u8(&mut cur)? {
        0 => None,
        1 => {
            let rel_path = take_len_bytes(&mut cur)?;
            let stat = take_opt_stat(&mut cur)?;
            Some((rel_path, stat))
        }
        _ => return None,
    };
    let packed_refs = take_opt_stat(&mut cur)?;
    let dir_count = usize::try_from(take_u32(&mut cur)?).ok()?;
    if dir_count > MAX_CACHED_REF_DIRS {
        return None;
    }
    let mut dirs = Vec::new();
    dirs.try_reserve_exact(dir_count).ok()?;
    for _ in 0..dir_count {
        let rel_path = take_len_bytes(&mut cur)?;
        let stat = take_opt_stat(&mut cur)?;
        dirs.push((rel_path, stat));
    }
    let tag_count = usize::try_from(take_u32(&mut cur)?).ok()?;
    let oid_len = object_format.digest_len();
    let min_tag_entry_bytes = 4usize.saturating_add(oid_len);
    if tag_count
        .checked_mul(min_tag_entry_bytes)
        .is_none_or(|min_bytes| min_bytes > cur.len())
    {
        return None;
    }
    let mut raw_tag_oids = BTreeMap::new();
    for _ in 0..tag_count {
        let name = take_len_bytes(&mut cur)?;
        if name.is_empty()
            || raw_tag_oids
                .last_key_value()
                .is_some_and(|(prev, _)| &name <= prev)
        {
            return None;
        }
        let oid_bytes = take_bytes(&mut cur, oid_len)?;
        let id = GitId::new(object_format, oid_bytes).ok()?;
        raw_tag_oids.insert(name, id);
    }
    if !cur.is_empty() {
        return None;
    }

    Some(RefStateCache {
        written_ns,
        object_format,
        sync_id,
        git_dir,
        common_dir,
        config_stat,
        head_stat,
        active_loose_ref,
        packed_refs,
        dirs,
        raw_tag_oids,
    })
}

fn push_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_opt_stat(buf: &mut Vec<u8>, stat: Option<&StatFingerprint>) {
    match stat {
        None => buf.push(0),
        Some(stat) => {
            buf.push(1);
            push_stat(buf, stat);
        }
    }
}

fn push_stat(buf: &mut Vec<u8>, stat: &StatFingerprint) {
    buf.extend_from_slice(&stat.size.to_le_bytes());
    buf.extend_from_slice(&stat.mtime_ns.to_le_bytes());
    match stat.identity {
        PlatformIdentity::Unix {
            dev,
            ino,
            ctime_ns,
            mode,
        } => {
            buf.push(1);
            buf.extend_from_slice(&dev.to_le_bytes());
            buf.extend_from_slice(&ino.to_le_bytes());
            buf.extend_from_slice(&ctime_ns.to_le_bytes());
            buf.extend_from_slice(&mode.to_le_bytes());
        }
        PlatformIdentity::Windows {
            volume_serial,
            file_index,
            creation_time_ns,
            file_attributes,
        } => {
            buf.push(2);
            buf.extend_from_slice(&volume_serial.to_le_bytes());
            buf.extend_from_slice(&file_index.to_le_bytes());
            buf.extend_from_slice(&creation_time_ns.to_le_bytes());
            buf.extend_from_slice(&file_attributes.to_le_bytes());
        }
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = cur.split_at_checked(len)?;
    *cur = tail;
    Some(head)
}

fn take_u8(cur: &mut &[u8]) -> Option<u8> {
    take_bytes(cur, 1)?.first().copied()
}

fn take_u32(cur: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cur, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cur: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cur, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn take_len_bytes(cur: &mut &[u8]) -> Option<Vec<u8>> {
    let len = usize::try_from(take_u32(cur)?).ok()?;
    if len > 64 * 1024 {
        return None;
    }
    Some(take_bytes(cur, len)?.to_vec())
}

fn take_opt_stat(cur: &mut &[u8]) -> Option<Option<StatFingerprint>> {
    match take_u8(cur)? {
        0 => Some(None),
        1 => Some(Some(take_stat(cur)?)),
        _ => None,
    }
}

fn take_stat(cur: &mut &[u8]) -> Option<StatFingerprint> {
    let size = take_u64(cur)?;
    let mtime_ns = take_u64(cur)?;
    let identity = match take_u8(cur)? {
        1 => PlatformIdentity::Unix {
            dev: take_u64(cur)?,
            ino: take_u64(cur)?,
            ctime_ns: take_u64(cur)?,
            mode: take_u32(cur)?,
        },
        2 => PlatformIdentity::Windows {
            volume_serial: take_u32(cur)?,
            file_index: take_u64(cur)?,
            creation_time_ns: take_u64(cur)?,
            file_attributes: take_u32(cur)?,
        },
        _ => return None,
    };
    Some(StatFingerprint {
        size,
        mtime_ns,
        identity,
    })
}
