//! Indexed random-access binary cache (v3) for `.ord/git/mapping-cache`.
//!
//! Layout (`ORDMAP\x00\x03`):
//! - Header:
//!   - Fixed 56-byte preamble:
//!     `magic[8]` + `repository[16]` + `sync_count: u64` + `obj_alg: u8` +
//!     `git_fmt: u8` + `page_entries: u16` + `by_rev_count: u32` +
//!     `by_git_count: u32` + `remote_branch_count: u32` + `sync_len: u32` +
//!     `remote_branches_len: u32`
//!   - `last_sync_id: [u8; obj_len]`
//!   - `sync_point_bytes: [u8; sync_len]`
//!   - `remote_branches_bytes: [u8; remote_branches_len]`
//!   - `header_digest: [u8; digest_len]` = `hash(header_payload)`
//! - `by_rev` table (`table_tag = 0`), sorted strictly ascending by `revision_id`:
//!   fixed-width entries `(revision_id[obj_len], git_id[git_len], commit_record_id[obj_len], flags: u8)`
//!   split into pages of up to `page_entries` entries, each followed by
//!   `hash(header_digest || table_tag || page_index_u32_le || page_payload)`.
//! - `by_git` table (`table_tag = 1`), sorted strictly ascending by `git_id`:
//!   fixed-width entries `(git_id[git_len], revision_id[obj_len], commit_record_id[obj_len])`
//!   split into pages of up to `page_entries` entries, each followed by
//!   `hash(header_digest || table_tag || page_index_u32_le || page_payload)`.

mod reader;

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{open_read_only, read_bounded, BoundedFile};

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::mapping::{CachedMappingFile, Mapping};
use super::MAX_MAPPING_CACHE_BYTES;

pub use reader::{CacheCorrupt, MappingCacheReader};

/// Magic header and draft format version for `.ord/git/mapping-cache`.
/// This file is a purely derived cache with no format stability guarantee.
const CACHE_MAGIC: &[u8; 8] = b"ORDMAP\x00\x03";

/// Fixed preamble byte length:
/// magic (8) + repository (16) + sync_count (8) + obj_alg (1) + git_fmt (1) +
/// page_entries (2) + by_rev_count (4) + by_git_count (4) +
/// remote_branch_count (4) + sync_len (4) + remote_branches_len (4).
const PREAMBLE_LEN: usize = 56;

/// Number of fixed-width entries per digest-verified page (~3.7 KiB for SHA-384 + SHA-1).
const DEFAULT_PAGE_ENTRIES: u16 = 32;

const TABLE_BY_REV: u8 = 0;
const TABLE_BY_GIT: u8 = 1;

/// Flag bit on `by_rev` entries indicating `commit_record_id` is the
/// `Origin::Observed` `GitCommitRecord` for the revision.
const BY_REV_FLAG_OBSERVED: u8 = 1;

#[cfg(debug_assertions)]
std::thread_local! {
    static FULL_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static HEADER_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_HEADER_READ_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static PAGE_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
pub(crate) fn reset_cache_read_counts() {
    FULL_CACHE_READS.with(|c| c.set(0));
    HEADER_CACHE_READS.with(|c| c.set(0));
    LAST_HEADER_READ_BYTES.with(|c| c.set(0));
    PAGE_CACHE_READS.with(|c| c.set(0));
}

#[cfg(debug_assertions)]
pub(crate) fn full_cache_read_count() -> usize {
    FULL_CACHE_READS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
pub(crate) fn header_cache_read_count() -> usize {
    HEADER_CACHE_READS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
pub(crate) fn last_header_read_bytes() -> usize {
    LAST_HEADER_READ_BYTES.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
pub(crate) fn page_cache_read_count() -> usize {
    PAGE_CACHE_READS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
pub(super) fn record_page_read() {
    PAGE_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(crate) struct CachedSyncPointHeader {
    pub(crate) sync_count: u64,
    pub(crate) last_sync_id: ObjectId,
    pub(crate) sync_point: GitSyncRecord,
    pub(crate) remote_branches: BTreeMap<Vec<u8>, ObjectId>,
    header_digest: Vec<u8>,
    obj_alg: HashAlgorithm,
    git_fmt: ObjectFormat,
    page_entries: usize,
    by_rev_count: usize,
    by_git_count: usize,
    by_rev_offset: u64,
    by_git_offset: u64,
}

pub(crate) fn cache_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("mapping-cache")
}

pub(crate) fn read_cache_header(repo: &Repo) -> Option<CachedSyncPointHeader> {
    read_cache_header_with_file(repo).map(|(_, header)| header)
}

pub(crate) fn read_cache_header_with_file(repo: &Repo) -> Option<(File, CachedSyncPointHeader)> {
    let path = cache_path(repo);
    let mut file = open_read_only(&path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len > MAX_MAPPING_CACHE_BYTES {
        return None;
    }

    let mut preamble = [0u8; PREAMBLE_LEN];
    file.read_exact(&mut preamble).ok()?;
    let parsed_pre = parse_preamble(repo, &preamble)?;

    let obj_len = parsed_pre.obj_alg.len();
    let git_len = parsed_pre.git_fmt.digest_len();
    let digest_len = repo.config().hash.len();

    let header_payload_len = PREAMBLE_LEN
        .checked_add(obj_len)?
        .checked_add(parsed_pre.sync_len)?
        .checked_add(parsed_pre.remote_branches_len)?;
    let total_header_len = header_payload_len.checked_add(digest_len)?;

    let (by_rev_offset, by_git_offset, expected_total_len) = compute_table_layout(
        total_header_len,
        parsed_pre.by_rev_count,
        parsed_pre.by_git_count,
        obj_len,
        git_len,
        parsed_pre.page_entries,
        digest_len,
    )?;
    if file_len != expected_total_len || expected_total_len > MAX_MAPPING_CACHE_BYTES {
        return None;
    }

    let mut header_buf = Vec::new();
    header_buf.try_reserve_exact(total_header_len).ok()?;
    header_buf.extend_from_slice(&preamble);
    header_buf.resize(total_header_len, 0);
    file.read_exact(header_buf.get_mut(PREAMBLE_LEN..)?).ok()?;

    #[cfg(debug_assertions)]
    {
        HEADER_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
        LAST_HEADER_READ_BYTES.with(|c| c.set(total_header_len));
    }

    let (header_payload, expected_header_digest) =
        header_buf.split_at_checked(header_payload_len)?;
    if repo.config().hash.digest(header_payload).as_slice() != expected_header_digest {
        return None;
    }

    let mut cursor = header_payload.get(PREAMBLE_LEN..)?;
    let last_sync_id =
        ObjectId::from_digest(parsed_pre.obj_alg, take_bytes(&mut cursor, obj_len)?).ok()?;
    let sync_bytes = take_bytes(&mut cursor, parsed_pre.sync_len)?;
    let remote_bytes = take_bytes(&mut cursor, parsed_pre.remote_branches_len)?;
    if !cursor.is_empty() {
        return None;
    }
    let sync_point = GitSyncRecord::decode(sync_bytes).ok()?;
    if sync_point.format != parsed_pre.git_fmt {
        return None;
    }
    let remote_branches = decode_remote_branches(
        remote_bytes,
        parsed_pre.remote_branch_count,
        parsed_pre.obj_alg,
    )?;

    Some((
        file,
        CachedSyncPointHeader {
            sync_count: parsed_pre.sync_count,
            last_sync_id,
            sync_point,
            remote_branches,
            header_digest: expected_header_digest.to_vec(),
            obj_alg: parsed_pre.obj_alg,
            git_fmt: parsed_pre.git_fmt,
            page_entries: parsed_pre.page_entries,
            by_rev_count: parsed_pre.by_rev_count,
            by_git_count: parsed_pre.by_git_count,
            by_rev_offset,
            by_git_offset,
        },
    ))
}

pub(crate) fn read_cache(repo: &Repo) -> Option<CachedMappingFile> {
    let path = cache_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_MAPPING_CACHE_BYTES).ok()? else {
        return None;
    };
    #[cfg(debug_assertions)]
    FULL_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
    parse_cache(repo, &bytes)
}

pub(crate) fn write_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    let encoded = encode_cache(repo, sync_count, last_sync_id, mapping)?;
    if (encoded.len() as u64) > MAX_MAPPING_CACHE_BYTES {
        return Ok(());
    }
    // The cache is purely derived and digest-verified, so it does not pay for
    // file and directory fsyncs. The rename is still atomic to concurrent
    // readers; after a power loss a missing or malformed file rebuilds from
    // the operation log.
    atomic_write_with_retry(&cache_path(repo), &encoded, WriteDurability::NONE)
}

pub(crate) fn encode_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<Vec<u8>, CliError> {
    let Some(sync_point) = &mapping.sync_point else {
        return Err(CliError::GitData("mapping cache requires a sync point"));
    };
    if sync_count == 0 {
        return Err(CliError::GitData(
            "mapping cache requires nonzero sync count",
        ));
    }
    let obj_alg = repo.config().hash;
    let git_fmt = sync_point.format;
    if last_sync_id.alg() != obj_alg {
        return Err(CliError::GitData("mapping cache hash algorithm mismatch"));
    }

    let sync_bytes = sync_point.encode()?;
    let sync_len = u32::try_from(sync_bytes.len())
        .map_err(|_| CliError::GitData("mapping cache sync point overflow"))?;

    let remote_branches = mapping.remote_branches();
    let remote_branch_count = u32::try_from(remote_branches.len())
        .map_err(|_| CliError::GitData("mapping cache remote branch count overflow"))?;
    let mut remote_bytes = Vec::new();
    for (name, rev_id) in &remote_branches {
        if rev_id.alg() != obj_alg {
            return Err(CliError::GitData("mapping cache hash algorithm mismatch"));
        }
        let name_len = u32::try_from(name.len())
            .map_err(|_| CliError::GitData("mapping cache remote branch name overflow"))?;
        remote_bytes.extend_from_slice(&name_len.to_le_bytes());
        remote_bytes.extend_from_slice(name);
        remote_bytes.extend_from_slice(rev_id.digest());
    }
    let remote_branches_len = u32::try_from(remote_bytes.len())
        .map_err(|_| CliError::GitData("mapping cache remote branches overflow"))?;

    let mut by_rev_entries: Vec<(&ObjectId, &GitId, &ObjectId, u8)> =
        Vec::with_capacity(mapping.by_rev.len());
    for (rev_id, git_id) in &mapping.by_rev {
        if rev_id.alg() != obj_alg || git_id.format() != git_fmt {
            return Err(CliError::GitData("mapping cache entry format mismatch"));
        }
        let (record_id, flags) = match mapping.observed_records.get(rev_id) {
            Some(obs_id) => (obs_id, BY_REV_FLAG_OBSERVED),
            None => {
                let rec_id = mapping
                    .records
                    .get(git_id)
                    .ok_or(CliError::GitData("mapping cache missing commit record"))?;
                (rec_id, 0u8)
            }
        };
        if record_id.alg() != obj_alg {
            return Err(CliError::GitData("mapping cache hash algorithm mismatch"));
        }
        by_rev_entries.push((rev_id, git_id, record_id, flags));
    }
    by_rev_entries.sort_unstable_by(|a, b| a.0.digest().cmp(b.0.digest()));

    let mut by_git_entries: Vec<(&GitId, &ObjectId, &ObjectId)> =
        Vec::with_capacity(mapping.by_git.len());
    for (git_id, rev_id) in &mapping.by_git {
        if git_id.format() != git_fmt || rev_id.alg() != obj_alg {
            return Err(CliError::GitData("mapping cache entry format mismatch"));
        }
        let record_id = mapping
            .records
            .get(git_id)
            .ok_or(CliError::GitData("mapping cache missing commit record"))?;
        if record_id.alg() != obj_alg {
            return Err(CliError::GitData("mapping cache hash algorithm mismatch"));
        }
        by_git_entries.push((git_id, rev_id, record_id));
    }
    by_git_entries.sort_unstable_by(|a, b| a.0.bytes().cmp(b.0.bytes()));

    let by_rev_count = u32::try_from(by_rev_entries.len())
        .map_err(|_| CliError::GitData("mapping cache revision count overflow"))?;
    let by_git_count = u32::try_from(by_git_entries.len())
        .map_err(|_| CliError::GitData("mapping cache commit count overflow"))?;

    let obj_alg_tag = match obj_alg {
        HashAlgorithm::Sha384 => 0u8,
        HashAlgorithm::Sha512 => 1u8,
    };
    let git_fmt_tag = match git_fmt {
        ObjectFormat::Sha1 => 0u8,
        ObjectFormat::Sha256 => 1u8,
    };

    let mut out = Vec::new();
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.extend_from_slice(&sync_count.to_le_bytes());
    out.push(obj_alg_tag);
    out.push(git_fmt_tag);
    out.extend_from_slice(&DEFAULT_PAGE_ENTRIES.to_le_bytes());
    out.extend_from_slice(&by_rev_count.to_le_bytes());
    out.extend_from_slice(&by_git_count.to_le_bytes());
    out.extend_from_slice(&remote_branch_count.to_le_bytes());
    out.extend_from_slice(&sync_len.to_le_bytes());
    out.extend_from_slice(&remote_branches_len.to_le_bytes());
    out.extend_from_slice(last_sync_id.digest());
    out.extend_from_slice(&sync_bytes);
    out.extend_from_slice(&remote_bytes);

    let header_digest = obj_alg.digest(&out);
    out.extend_from_slice(&header_digest);

    let page_entries = usize::from(DEFAULT_PAGE_ENTRIES);
    for (page_idx, chunk) in by_rev_entries.chunks(page_entries).enumerate() {
        let page_start = out.len();
        for (rev_id, git_id, record_id, flags) in chunk {
            out.extend_from_slice(rev_id.digest());
            out.extend_from_slice(git_id.bytes());
            out.extend_from_slice(record_id.digest());
            out.push(*flags);
        }
        let page_idx_u32 = u32::try_from(page_idx)
            .map_err(|_| CliError::GitData("mapping cache page index overflow"))?;
        let payload = out
            .get(page_start..)
            .ok_or(CliError::GitData("mapping cache page slice out of bounds"))?;
        let digest =
            compute_page_digest(obj_alg, &header_digest, TABLE_BY_REV, page_idx_u32, payload);
        out.extend_from_slice(&digest);
    }

    for (page_idx, chunk) in by_git_entries.chunks(page_entries).enumerate() {
        let page_start = out.len();
        for (git_id, rev_id, record_id) in chunk {
            out.extend_from_slice(git_id.bytes());
            out.extend_from_slice(rev_id.digest());
            out.extend_from_slice(record_id.digest());
        }
        let page_idx_u32 = u32::try_from(page_idx)
            .map_err(|_| CliError::GitData("mapping cache page index overflow"))?;
        let payload = out
            .get(page_start..)
            .ok_or(CliError::GitData("mapping cache page slice out of bounds"))?;
        let digest =
            compute_page_digest(obj_alg, &header_digest, TABLE_BY_GIT, page_idx_u32, payload);
        out.extend_from_slice(&digest);
    }

    Ok(out)
}

fn parse_cache(repo: &Repo, bytes: &[u8]) -> Option<CachedMappingFile> {
    if bytes.len() < PREAMBLE_LEN {
        return None;
    }
    let preamble = bytes.get(..PREAMBLE_LEN)?;
    let parsed_pre = parse_preamble(repo, preamble)?;
    let hash_alg = repo.config().hash;
    let obj_len = parsed_pre.obj_alg.len();
    let git_len = parsed_pre.git_fmt.digest_len();
    let digest_len = hash_alg.len();

    let header_payload_len = PREAMBLE_LEN
        .checked_add(obj_len)?
        .checked_add(parsed_pre.sync_len)?
        .checked_add(parsed_pre.remote_branches_len)?;
    let total_header_len = header_payload_len.checked_add(digest_len)?;

    let (by_rev_offset, by_git_offset, expected_total_len) = compute_table_layout(
        total_header_len,
        parsed_pre.by_rev_count,
        parsed_pre.by_git_count,
        obj_len,
        git_len,
        parsed_pre.page_entries,
        digest_len,
    )?;
    if u64::try_from(bytes.len()).ok()? != expected_total_len {
        return None;
    }

    let header_payload = bytes.get(..header_payload_len)?;
    let header_digest = bytes.get(header_payload_len..total_header_len)?;
    if hash_alg.digest(header_payload).as_slice() != header_digest {
        return None;
    }

    let mut header_cursor = header_payload.get(PREAMBLE_LEN..)?;
    let last_sync_id =
        ObjectId::from_digest(parsed_pre.obj_alg, take_bytes(&mut header_cursor, obj_len)?).ok()?;
    let sync_bytes = take_bytes(&mut header_cursor, parsed_pre.sync_len)?;
    let remote_bytes = take_bytes(&mut header_cursor, parsed_pre.remote_branches_len)?;
    if !header_cursor.is_empty() {
        return None;
    }
    let sync_point = GitSyncRecord::decode(sync_bytes).ok()?;
    if sync_point.format != parsed_pre.git_fmt {
        return None;
    }
    let _remote_branches = decode_remote_branches(
        remote_bytes,
        parsed_pre.remote_branch_count,
        parsed_pre.obj_alg,
    )?;

    let by_rev_entry_size = by_rev_entry_len(obj_len, git_len)?;
    let mut by_rev = HashMap::with_capacity(parsed_pre.by_rev_count.min(4096));
    let mut observed_records = HashMap::with_capacity(parsed_pre.by_rev_count.min(4096));
    let by_rev_pages = parsed_pre.by_rev_count.div_ceil(parsed_pre.page_entries);
    let mut pos = usize::try_from(by_rev_offset).ok()?;
    let mut prev_rev_key: Option<&[u8]> = None;
    for page_idx in 0..by_rev_pages {
        let count = page_entry_count(
            page_idx,
            by_rev_pages,
            parsed_pre.by_rev_count,
            parsed_pre.page_entries,
        );
        let payload_len = count.checked_mul(by_rev_entry_size)?;
        let payload = bytes.get(pos..pos.checked_add(payload_len)?)?;
        let digest_start = pos.checked_add(payload_len)?;
        let expected_digest = bytes.get(digest_start..digest_start.checked_add(digest_len)?)?;
        let computed = compute_page_digest(
            hash_alg,
            header_digest,
            TABLE_BY_REV,
            u32::try_from(page_idx).ok()?,
            payload,
        );
        if computed.as_slice() != expected_digest {
            return None;
        }
        for i in 0..count {
            let start = i.checked_mul(by_rev_entry_size)?;
            let mut entry = payload.get(start..start.checked_add(by_rev_entry_size)?)?;
            let rev_bytes = take_bytes(&mut entry, obj_len)?;
            if let Some(prev) = prev_rev_key
                && rev_bytes <= prev
            {
                return None;
            }
            prev_rev_key = Some(rev_bytes);
            let git_bytes = take_bytes(&mut entry, git_len)?;
            let rec_bytes = take_bytes(&mut entry, obj_len)?;
            let flags = *take_bytes(&mut entry, 1)?.first()?;
            if flags & !BY_REV_FLAG_OBSERVED != 0 {
                return None;
            }
            let rev_id = ObjectId::from_digest(parsed_pre.obj_alg, rev_bytes).ok()?;
            let git_id = GitId::new(parsed_pre.git_fmt, git_bytes).ok()?;
            if (flags & BY_REV_FLAG_OBSERVED) != 0 {
                let rec_id = ObjectId::from_digest(parsed_pre.obj_alg, rec_bytes).ok()?;
                observed_records.insert(rev_id.clone(), rec_id);
            }
            if by_rev.insert(rev_id, git_id).is_some() {
                return None;
            }
        }
        pos = digest_start.checked_add(digest_len)?;
    }

    if pos != usize::try_from(by_git_offset).ok()? {
        return None;
    }

    let by_git_entry_size = by_git_entry_len(obj_len, git_len)?;
    let mut by_git = HashMap::with_capacity(parsed_pre.by_git_count.min(4096));
    let mut records = HashMap::with_capacity(parsed_pre.by_git_count.min(4096));
    let by_git_pages = parsed_pre.by_git_count.div_ceil(parsed_pre.page_entries);
    let mut prev_git_key: Option<&[u8]> = None;
    for page_idx in 0..by_git_pages {
        let count = page_entry_count(
            page_idx,
            by_git_pages,
            parsed_pre.by_git_count,
            parsed_pre.page_entries,
        );
        let payload_len = count.checked_mul(by_git_entry_size)?;
        let payload = bytes.get(pos..pos.checked_add(payload_len)?)?;
        let digest_start = pos.checked_add(payload_len)?;
        let expected_digest = bytes.get(digest_start..digest_start.checked_add(digest_len)?)?;
        let computed = compute_page_digest(
            hash_alg,
            header_digest,
            TABLE_BY_GIT,
            u32::try_from(page_idx).ok()?,
            payload,
        );
        if computed.as_slice() != expected_digest {
            return None;
        }
        for i in 0..count {
            let start = i.checked_mul(by_git_entry_size)?;
            let mut entry = payload.get(start..start.checked_add(by_git_entry_size)?)?;
            let git_bytes = take_bytes(&mut entry, git_len)?;
            if let Some(prev) = prev_git_key
                && git_bytes <= prev
            {
                return None;
            }
            prev_git_key = Some(git_bytes);
            let rev_bytes = take_bytes(&mut entry, obj_len)?;
            let rec_bytes = take_bytes(&mut entry, obj_len)?;
            let git_id = GitId::new(parsed_pre.git_fmt, git_bytes).ok()?;
            let rev_id = ObjectId::from_digest(parsed_pre.obj_alg, rev_bytes).ok()?;
            let rec_id = ObjectId::from_digest(parsed_pre.obj_alg, rec_bytes).ok()?;
            if by_git.insert(git_id.clone(), rev_id).is_some() {
                return None;
            }
            records.insert(git_id, rec_id);
        }
        pos = digest_start.checked_add(digest_len)?;
    }

    if pos != bytes.len() {
        return None;
    }

    Some(CachedMappingFile {
        sync_count: parsed_pre.sync_count,
        last_sync_id,
        mapping: Mapping {
            by_git,
            by_rev,
            records,
            observed_records,
            sync_point: Some(sync_point),
        },
    })
}

struct ParsedPreamble {
    sync_count: u64,
    obj_alg: HashAlgorithm,
    git_fmt: ObjectFormat,
    page_entries: usize,
    by_rev_count: usize,
    by_git_count: usize,
    remote_branch_count: usize,
    sync_len: usize,
    remote_branches_len: usize,
}

fn parse_preamble(repo: &Repo, preamble: &[u8]) -> Option<ParsedPreamble> {
    let mut cursor = preamble;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != repo.config().repository {
        return None;
    }
    let sync_count = take_u64(&mut cursor)?;
    if sync_count == 0 {
        return None;
    }
    let obj_alg = match *take_bytes(&mut cursor, 1)?.first()? {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    if obj_alg != repo.config().hash {
        return None;
    }
    let git_fmt = match *take_bytes(&mut cursor, 1)?.first()? {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let page_entries = usize::from(take_u16(&mut cursor)?);
    if page_entries == 0 {
        return None;
    }
    let by_rev_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let by_git_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let remote_branch_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let sync_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let remote_branches_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if !cursor.is_empty() {
        return None;
    }
    Some(ParsedPreamble {
        sync_count,
        obj_alg,
        git_fmt,
        page_entries,
        by_rev_count,
        by_git_count,
        remote_branch_count,
        sync_len,
        remote_branches_len,
    })
}

fn decode_remote_branches(
    bytes: &[u8],
    count: usize,
    obj_alg: HashAlgorithm,
) -> Option<BTreeMap<Vec<u8>, ObjectId>> {
    let obj_len = obj_alg.len();
    let mut cursor = bytes;
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let name_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let name = take_bytes(&mut cursor, name_len)?.to_vec();
        let rev_bytes = take_bytes(&mut cursor, obj_len)?;
        let rev_id = ObjectId::from_digest(obj_alg, rev_bytes).ok()?;
        if out.insert(name, rev_id).is_some() {
            return None;
        }
    }
    if !cursor.is_empty() {
        return None;
    }
    Some(out)
}

pub(super) fn by_rev_entry_len(obj_len: usize, git_len: usize) -> Option<usize> {
    obj_len
        .checked_add(git_len)?
        .checked_add(obj_len)?
        .checked_add(1)
}

pub(super) fn by_git_entry_len(obj_len: usize, git_len: usize) -> Option<usize> {
    git_len.checked_add(obj_len)?.checked_add(obj_len)
}

fn table_byte_len(
    entry_count: usize,
    entry_len: usize,
    page_entries: usize,
    digest_len: usize,
) -> Option<u64> {
    let page_count = entry_count.div_ceil(page_entries);
    let entries_bytes = u64::try_from(entry_count)
        .ok()?
        .checked_mul(u64::try_from(entry_len).ok()?)?;
    let digests_bytes = u64::try_from(page_count)
        .ok()?
        .checked_mul(u64::try_from(digest_len).ok()?)?;
    entries_bytes.checked_add(digests_bytes)
}

fn compute_table_layout(
    total_header_len: usize,
    by_rev_count: usize,
    by_git_count: usize,
    obj_len: usize,
    git_len: usize,
    page_entries: usize,
    digest_len: usize,
) -> Option<(u64, u64, u64)> {
    let by_rev_offset = u64::try_from(total_header_len).ok()?;
    let by_rev_bytes = table_byte_len(
        by_rev_count,
        by_rev_entry_len(obj_len, git_len)?,
        page_entries,
        digest_len,
    )?;
    let by_git_offset = by_rev_offset.checked_add(by_rev_bytes)?;
    let by_git_bytes = table_byte_len(
        by_git_count,
        by_git_entry_len(obj_len, git_len)?,
        page_entries,
        digest_len,
    )?;
    let expected_total_len = by_git_offset.checked_add(by_git_bytes)?;
    Some((by_rev_offset, by_git_offset, expected_total_len))
}

pub(super) fn page_entry_count(
    page_idx: usize,
    page_count: usize,
    total_entries: usize,
    page_entries: usize,
) -> usize {
    if page_idx.saturating_add(1) < page_count {
        page_entries
    } else {
        total_entries.saturating_sub(page_idx.saturating_mul(page_entries))
    }
}

pub(super) fn compute_page_digest(
    alg: HashAlgorithm,
    header_digest: &[u8],
    table_tag: u8,
    page_idx: u32,
    payload: &[u8],
) -> Vec<u8> {
    let cap = header_digest
        .len()
        .saturating_add(5)
        .saturating_add(payload.len());
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(header_digest);
    buf.push(table_tag);
    buf.extend_from_slice(&page_idx.to_le_bytes());
    buf.extend_from_slice(payload);
    alg.digest(&buf)
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if cursor.len() < len {
        return None;
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Some(head)
}

fn take_u16(cursor: &mut &[u8]) -> Option<u16> {
    let bytes: [u8; 2] = take_bytes(cursor, 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}
