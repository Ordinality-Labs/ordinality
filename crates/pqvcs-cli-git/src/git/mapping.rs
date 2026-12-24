//! The relation between Git commits and ord revisions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::regular_file::{open_read_only, read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{colocate, validate, MAX_MAPPING_CACHE_BYTES};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{flush_dir, LockMode, Repo};
use pqvcs_cli_core::CliError;

/// Magic header and draft format version for `.ord/git/mapping-cache`.
/// This file is a purely derived cache with no format stability guarantee.
const CACHE_MAGIC: &[u8; 8] = b"ORDMAP\x00\x02";
const TEMP_TRIES: u32 = 16;

#[cfg(test)]
std::thread_local! {
    static FULL_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static HEADER_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_HEADER_READ_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_cache_read_counts() {
    FULL_CACHE_READS.with(|c| c.set(0));
    HEADER_CACHE_READS.with(|c| c.set(0));
    LAST_HEADER_READ_BYTES.with(|c| c.set(0));
}

#[cfg(test)]
pub(crate) fn full_cache_read_count() -> usize {
    FULL_CACHE_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn header_cache_read_count() -> usize {
    HEADER_CACHE_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn last_header_read_bytes() -> usize {
    LAST_HEADER_READ_BYTES.with(std::cell::Cell::get)
}

/// The mapping and most recent sync point, replayed from the operation log.
#[derive(Debug)]
pub struct Mapping {
    by_git: HashMap<GitId, ObjectId>,
    by_rev: HashMap<ObjectId, GitId>,
    records: HashMap<GitId, ObjectId>,
    sync_point: Option<GitSyncRecord>,
}

impl Mapping {
    /// An empty mapping, before any Operation's Git_Commit_Records are replayed.
    pub fn empty() -> Self {
        Self {
            by_git: HashMap::new(),
            by_rev: HashMap::new(),
            records: HashMap::new(),
            sync_point: None,
        }
    }

    /// Adds one Git_Commit_Record object to the replayed mapping.
    pub fn add_commit(&mut self, commit_id: &ObjectId, commit: &GitCommitRecord) {
        self.by_git
            .insert(commit.id.clone(), commit.revision.clone());
        self.by_rev
            .insert(commit.revision.clone(), commit.id.clone());
        self.records.insert(commit.id.clone(), commit_id.clone());
    }

    /// The Revision recorded for a Git commit, including older exports.
    pub fn revision_for_git(&self, git: &GitId) -> Option<&ObjectId> {
        self.by_git.get(git)
    }

    /// Every recorded Git commit and its Revision, including older exports.
    pub fn commits(&self) -> impl Iterator<Item = (&GitId, &ObjectId)> {
        self.by_git.iter()
    }

    /// The most recently recorded Git commit for a Revision.
    pub fn git_for_revision(&self, revision: &ObjectId) -> Option<&GitId> {
        self.by_rev.get(revision)
    }

    /// The Object_ID of the most recent Git_Commit_Record for a Git commit.
    pub fn commit_record(&self, git: &GitId) -> Option<&ObjectId> {
        self.records.get(git)
    }

    /// The Git_Sync_Record of the most recent git import or export.
    pub fn sync_point(&self) -> Option<&GitSyncRecord> {
        self.sync_point.as_ref()
    }

    /// Remote-tracking refs from the most recent sync point that resolve to a
    /// known Revision, keyed by `<remote>/<branch>` (without `refs/remotes/`).
    pub fn remote_branches(&self) -> BTreeMap<Vec<u8>, ObjectId> {
        let Some(sync) = &self.sync_point else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (name, git_id) in sync.refs() {
            if let Some(short) = super::drift::remote_branch_for_ref(name) {
                if let Some(revision) = self.revision_for_git(git_id) {
                    out.insert(short, revision.clone());
                }
            }
        }
        out
    }
}

/// Loads the mapping from recorded Git sync operations, using the incremental
/// on-disk cache under `.ord/git/mapping-cache` when valid and updating it
/// atomically when `repo` holds [`LockMode::Write`].
pub fn load(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_inner(repo, idx, repo.lock_mode() == LockMode::Write)
}

/// Loads the mapping without ever writing or creating cache files under
/// `.ord/git/`. Reads a valid on-disk cache if one is already present.
pub fn load_read_only(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_inner(repo, idx, false)
}

/// Reads only the checksummed sync-point header prefix from
/// `.ord/git/mapping-cache` without reading, hashing, or decoding the commit
/// maps.
///
/// Strictly read-only: never writes or creates files under `.ord/git/`.
/// Returns `Ok(Some(sync_point))` when the cache header is valid, matches
/// `repo.config().repository`, `config_format`, and is exactly up to date with
/// `idx.git_sync_entries()`. Returns `Ok(None)` when there are no sync entries
/// or when the cache is missing, outdated, uses an older format version, or
/// fails header validation (in which case callers should fall back to full
/// mapping loading).
pub fn load_cached_sync_point(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Option<GitSyncRecord>, CliError> {
    let entries = idx.git_sync_entries();
    let Some((_, last_sync_id)) = entries.last() else {
        return Ok(None);
    };
    let config_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    let Some(cached) = read_cache_header(repo) else {
        return Ok(None);
    };
    let format_matches_config = config_format.is_none_or(|fmt| cached.sync_point.format == fmt);
    if !format_matches_config {
        return Ok(None);
    }
    if usize::try_from(cached.sync_count).ok() == Some(entries.len())
        && &cached.last_sync_id == last_sync_id
    {
        Ok(Some(cached.sync_point))
    } else {
        Ok(None)
    }
}

/// Loads and validates the first `count` Git sync operations from `idx`.
pub fn load_prefix(repo: &Repo, idx: &OpIndex, count: usize) -> Result<Mapping, CliError> {
    let entries = idx.git_sync_entries();
    let prefix = entries.get(..count.min(entries.len())).unwrap_or(entries);
    let mut mapping = Mapping::empty();
    let mut expected_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    replay_entries(
        repo.store(),
        &mut mapping,
        &mut expected_format,
        prefix,
        0,
        |_, _, _| Ok(()),
        |_, _, _| Ok(()),
    )?;
    Ok(mapping)
}

/// Replays every `GitSyncRecord` and `GitCommitRecord` in `idx.git_sync_entries()` in
/// a single pass, populating [`Mapping`] while invoking `on_commit` for each
/// commit record and `on_sync` for each sync record (with the previous sync
/// record, if any). Strictly read-only: never writes to `.ord/git/`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn load_single_pass<FSync, FCommit>(
    repo: &Repo,
    idx: &OpIndex,
    on_sync: FSync,
    on_commit: FCommit,
) -> Result<Mapping, CliError>
where
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    load_single_pass_with_store(repo, repo.store(), idx, on_sync, on_commit)
}

/// Store-generic variant of [`load_single_pass`] that reads all `GitSyncRecord`,
/// `GitCommitRecord`, and `Change` objects from `store` in a single pass.
pub fn load_single_pass_with_store<S, FSync, FCommit>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    on_sync: FSync,
    on_commit: FCommit,
) -> Result<Mapping, CliError>
where
    S: ObjectStore,
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    let mut mapping = Mapping::empty();
    let mut expected_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    replay_entries(
        store,
        &mut mapping,
        &mut expected_format,
        idx.git_sync_entries(),
        0,
        on_sync,
        on_commit,
    )?;
    Ok(mapping)
}

fn load_inner(repo: &Repo, idx: &OpIndex, allow_write: bool) -> Result<Mapping, CliError> {
    let entries = idx.git_sync_entries();
    let Some((_, last_sync_id)) = entries.last() else {
        return Ok(Mapping::empty());
    };
    let can_write = allow_write && repo.lock_mode() == LockMode::Write;
    let config_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);

    if let Some(cached) = read_cache(repo) {
        let format_matches_config = config_format.is_none_or(|fmt| {
            cached
                .mapping
                .sync_point()
                .is_some_and(|sync| sync.format == fmt)
        });
        if format_matches_config {
            if let Ok(cached_count) = usize::try_from(cached.sync_count) {
                if cached_count == entries.len() && last_sync_id == &cached.last_sync_id {
                    return Ok(cached.mapping);
                }
                if let Some(prev_idx) = cached_count.checked_sub(1) {
                    if let Some(tail) = entries.get(cached_count..) {
                        if !tail.is_empty()
                            && entries.get(prev_idx).map(|(_, id)| id) == Some(&cached.last_sync_id)
                        {
                            let mut mapping = cached.mapping;
                            let mut expected_format = config_format
                                .or_else(|| mapping.sync_point().map(|sync| sync.format));
                            replay_entries(
                                repo.store(),
                                &mut mapping,
                                &mut expected_format,
                                tail,
                                cached_count,
                                |_, _, _| Ok(()),
                                |_, _, _| Ok(()),
                            )?;
                            if can_write {
                                write_cache(repo, entries.len() as u64, last_sync_id, &mapping)?;
                            }
                            return Ok(mapping);
                        }
                    }
                }
            }
        }
    }

    let mut mapping = Mapping::empty();
    let mut expected_format = config_format;
    replay_entries(
        repo.store(),
        &mut mapping,
        &mut expected_format,
        entries,
        0,
        |_, _, _| Ok(()),
        |_, _, _| Ok(()),
    )?;
    if can_write {
        write_cache(repo, entries.len() as u64, last_sync_id, &mapping)?;
    }
    Ok(mapping)
}

#[allow(clippy::too_many_arguments)]
fn replay_entries<S, FSync, FCommit>(
    store: &S,
    mapping: &mut Mapping,
    expected_format: &mut Option<ObjectFormat>,
    entries: &[(u64, ObjectId)],
    start_index: usize,
    mut on_sync: FSync,
    mut on_commit: FCommit,
) -> Result<(), CliError>
where
    S: ObjectStore,
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    for (offset, (op_type, sync_id)) in entries.iter().enumerate() {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        validate::check_object_format(
            expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let mut sync_git_ids = HashSet::new();
        let mut decoded_commits = Vec::with_capacity(sync.commits.len());
        for commit_id in &sync.commits {
            let bytes = store.get(commit_id)?;
            let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(commit.id.clone());
            decoded_commits.push(commit);
        }
        validate::validate_sync_revisions(*op_type, &sync, &decoded_commits)
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let expected_origin = validate::expected_origin(*op_type);
        for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
            let change =
                Change::decode(&store.get(&commit.revision)?).map_err(KernelError::from)?;
            validate::validate_commit_record(
                commit_id,
                commit,
                expected_format,
                expected_origin,
                &change,
                mapping,
                None,
                Some(&sync_git_ids),
            )
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
            mapping.add_commit(commit_id, commit);
            on_commit(&sync, commit_id, commit)?;
        }
        on_sync(
            start_index.saturating_add(offset),
            mapping.sync_point(),
            &sync,
        )?;
        mapping.sync_point = Some(sync);
    }
    Ok(())
}

struct CachedSyncPointHeader {
    sync_count: u64,
    last_sync_id: ObjectId,
    sync_point: GitSyncRecord,
}

struct CachedMappingFile {
    sync_count: u64,
    last_sync_id: ObjectId,
    mapping: Mapping,
}

fn cache_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("mapping-cache")
}

fn read_cache_header(repo: &Repo) -> Option<CachedSyncPointHeader> {
    let path = cache_path(repo);
    let mut file = open_read_only(&path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len > MAX_MAPPING_CACHE_BYTES {
        return None;
    }

    // Fixed preamble: magic (8) + repository (16) + sync_count (8) + last_sync_id alg tag (1).
    const PREAMBLE_LEN: usize = 8 + 16 + 8 + 1;
    let mut preamble = [0u8; PREAMBLE_LEN];
    file.read_exact(&mut preamble).ok()?;
    let mut pre_cursor = preamble.as_slice();
    if take_bytes(&mut pre_cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut pre_cursor, 16)? != repo.config().repository {
        return None;
    }
    let sync_count = take_u64(&mut pre_cursor)?;
    if sync_count == 0 {
        return None;
    }
    let alg = match *take_bytes(&mut pre_cursor, 1)?.first()? {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };

    // Next: last_sync_id digest (48 or 64) + sync_len (4).
    let alg_len = alg.len();
    let mid_len = alg_len.checked_add(4)?;
    let mut mid_buf = [0u8; 64 + 4];
    let mid_slice = mid_buf.get_mut(..mid_len)?;
    file.read_exact(mid_slice).ok()?;
    let mut mid_cursor: &[u8] = mid_slice;
    let last_sync_id = ObjectId::from_digest(alg, take_bytes(&mut mid_cursor, alg_len)?).ok()?;
    let sync_len = usize::try_from(take_u32(&mut mid_cursor)?).ok()?;

    let prefix_len = PREAMBLE_LEN.checked_add(mid_len)?;
    let header_payload_len = prefix_len.checked_add(sync_len)?;
    let digest_len = repo.config().hash.len();
    let total_header_len = header_payload_len.checked_add(digest_len)?;
    let max_allowed = file_len.min(MAX_MAPPING_CACHE_BYTES);
    if u64::try_from(total_header_len).ok()? > max_allowed {
        return None;
    }

    let mut header_buf = Vec::new();
    header_buf.try_reserve_exact(total_header_len).ok()?;
    header_buf.extend_from_slice(&preamble);
    header_buf.extend_from_slice(mid_buf.get(..mid_len)?);
    header_buf.resize(total_header_len, 0);
    file.read_exact(header_buf.get_mut(prefix_len..)?).ok()?;

    #[cfg(test)]
    {
        HEADER_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
        LAST_HEADER_READ_BYTES.with(|c| c.set(total_header_len));
    }

    let (header_payload, expected_header_digest) =
        header_buf.split_at_checked(header_payload_len)?;
    if repo.config().hash.digest(header_payload).as_slice() != expected_header_digest {
        return None;
    }
    let sync_point = GitSyncRecord::decode(header_payload.get(prefix_len..)?).ok()?;
    Some(CachedSyncPointHeader {
        sync_count,
        last_sync_id,
        sync_point,
    })
}

fn read_cache(repo: &Repo) -> Option<CachedMappingFile> {
    let path = cache_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_MAPPING_CACHE_BYTES).ok()? else {
        return None;
    };
    #[cfg(test)]
    FULL_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
    parse_cache(repo, &bytes)
}

fn write_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    let encoded = encode_cache(repo, sync_count, last_sync_id, mapping)?;
    if (encoded.len() as u64) > MAX_MAPPING_CACHE_BYTES {
        return Ok(());
    }
    let bridge_dir = repo.dir().join("git");
    fs::create_dir_all(&bridge_dir).map_err(|source| io_err(&bridge_dir, source))?;
    let (temp, mut file) = make_temp_file(&bridge_dir)?;
    if let Err(source) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(io_err(&temp, source));
    }
    drop(file);
    let target = cache_path(repo);
    if let Err(source) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(io_err(&target, source));
    }
    flush_dir(&bridge_dir)
}

fn make_temp_file(dir: &Path) -> Result<(PathBuf, File), CliError> {
    for _ in 0..TEMP_TRIES {
        let random = ChangeId::random()?;
        let path = dir.join(format!("mapping-cache.tmp-{}", hex::encode(random.0)));
        match File::create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&path, e)),
        }
    }
    Err(io_err(
        dir,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free temporary mapping cache file name",
        ),
    ))
}

fn encode_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<Vec<u8>, CliError> {
    let Some(sync_point) = &mapping.sync_point else {
        return Err(CliError::GitData("mapping cache requires a sync point"));
    };
    let sync_bytes = sync_point.encode()?;
    let sync_len = u32::try_from(sync_bytes.len())
        .map_err(|_| CliError::GitData("mapping cache sync point overflow"))?;

    let mut out = Vec::new();
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.extend_from_slice(&sync_count.to_le_bytes());
    encode_object_id(&mut out, last_sync_id);
    out.extend_from_slice(&sync_len.to_le_bytes());
    out.extend_from_slice(&sync_bytes);

    let header_payload_len = out.len();
    let header_digest = repo.config().hash.digest(&out);
    out.extend_from_slice(&header_digest);

    let commit_count = u32::try_from(mapping.by_git.len())
        .map_err(|_| CliError::GitData("mapping cache commit count overflow"))?;
    out.extend_from_slice(&commit_count.to_le_bytes());
    for (git_id, rev_id) in &mapping.by_git {
        let record_id = mapping
            .records
            .get(git_id)
            .ok_or(CliError::GitData("mapping cache missing commit record"))?;
        encode_git_id(&mut out, git_id);
        encode_object_id(&mut out, rev_id);
        encode_object_id(&mut out, record_id);
    }

    let rev_count = u32::try_from(mapping.by_rev.len())
        .map_err(|_| CliError::GitData("mapping cache revision count overflow"))?;
    out.extend_from_slice(&rev_count.to_le_bytes());
    for (rev_id, git_id) in &mapping.by_rev {
        encode_object_id(&mut out, rev_id);
        encode_git_id(&mut out, git_id);
    }

    // Bind the body to the header by hashing `header_digest || body_payload`.
    let body_hash_input = out.get(header_payload_len..).ok_or(CliError::GitData(
        "mapping cache header slice out of bounds",
    ))?;
    let body_digest = repo.config().hash.digest(body_hash_input);
    out.extend_from_slice(&body_digest);
    Ok(out)
}

fn parse_cache(repo: &Repo, bytes: &[u8]) -> Option<CachedMappingFile> {
    let digest_len = repo.config().hash.len();
    let min_len = CACHE_MAGIC
        .len()
        .checked_add(16)?
        .checked_add(digest_len)?
        .checked_add(digest_len)?;
    if bytes.len() < min_len {
        return None;
    }

    let mut cursor = bytes;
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
    let last_sync_id = decode_object_id(&mut cursor)?;
    let sync_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let sync_bytes = take_bytes(&mut cursor, sync_len)?;

    let header_payload_len = bytes.len().checked_sub(cursor.len())?;
    let expected_header_digest = take_bytes(&mut cursor, digest_len)?;
    let header_payload = bytes.get(..header_payload_len)?;
    if repo.config().hash.digest(header_payload).as_slice() != expected_header_digest {
        return None;
    }

    let body_start = header_payload_len.checked_add(digest_len)?;
    let body_digest_start = bytes.len().checked_sub(digest_len)?;
    if body_digest_start < body_start {
        return None;
    }
    let expected_body_digest = bytes.get(body_digest_start..)?;
    let body_hash_input = bytes.get(header_payload_len..body_digest_start)?;
    if repo.config().hash.digest(body_hash_input).as_slice() != expected_body_digest {
        return None;
    }

    let mut body_cursor = bytes.get(body_start..body_digest_start)?;
    let commit_count = usize::try_from(take_u32(&mut body_cursor)?).ok()?;
    let mut by_git = HashMap::with_capacity(commit_count.min(4096));
    let mut records = HashMap::with_capacity(commit_count.min(4096));
    for _ in 0..commit_count {
        let git_id = decode_git_id(&mut body_cursor)?;
        let rev_id = decode_object_id(&mut body_cursor)?;
        let record_id = decode_object_id(&mut body_cursor)?;
        if by_git.insert(git_id.clone(), rev_id).is_some() {
            return None;
        }
        records.insert(git_id, record_id);
    }

    let rev_count = usize::try_from(take_u32(&mut body_cursor)?).ok()?;
    let mut by_rev = HashMap::with_capacity(rev_count.min(4096));
    for _ in 0..rev_count {
        let rev_id = decode_object_id(&mut body_cursor)?;
        let git_id = decode_git_id(&mut body_cursor)?;
        if by_rev.insert(rev_id, git_id).is_some() {
            return None;
        }
    }

    if !body_cursor.is_empty() {
        return None;
    }
    let sync_point = GitSyncRecord::decode(sync_bytes).ok()?;

    Some(CachedMappingFile {
        sync_count,
        last_sync_id,
        mapping: Mapping {
            by_git,
            by_rev,
            records,
            sync_point: Some(sync_point),
        },
    })
}

fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    let tag = match id.alg() {
        HashAlgorithm::Sha384 => 0u8,
        HashAlgorithm::Sha512 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.digest());
}

fn decode_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let alg = match tag {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

fn encode_git_id(out: &mut Vec<u8>, id: &GitId) {
    let tag = match id.format() {
        ObjectFormat::Sha1 => 0u8,
        ObjectFormat::Sha256 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.bytes());
}

fn decode_git_id(cursor: &mut &[u8]) -> Option<GitId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let format = match tag {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let bytes = take_bytes(cursor, format.digest_len())?;
    GitId::new(format, bytes).ok()
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if cursor.len() < len {
        return None;
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Some(head)
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
pub(crate) fn write_cache_for_test(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    write_cache(repo, sync_count, last_sync_id, mapping)
}

#[cfg(test)]
mod tests {
    mod git_tests {
        use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
        use pqvcs_kernel::history::{ChangeId, View};
        use pqvcs_kernel::record::op_type;

        use super::super::*;
        use pqvcs_cli_core::ops::record;
        use pqvcs_cli_core::ops::test_support::*;

        const FORMAT: ObjectFormat = ObjectFormat::Sha1;

        fn store_commit(
            f: &Fixture,
            revision: &ObjectId,
            message: &str,
            origin: Origin,
        ) -> (GitId, ObjectId) {
            store_commit_with_meta(f, revision, None, None, message, origin)
        }

        fn store_commit_with_meta(
            f: &Fixture,
            revision: &ObjectId,
            parent: Option<&GitId>,
            change_id: Option<ChangeId>,
            message: &str,
            origin: Origin,
        ) -> (GitId, ObjectId) {
            let mut body = String::from("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
            if let Some(parent) = parent {
                body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
            }
            body.push_str(
                "author Test <test@example.invalid> 0 +0000\n\
                 committer Test <test@example.invalid> 0 +0000\n",
            );
            if let Some(change_id) = change_id {
                body.push_str(&format!("ord-change {}\n", change_id.render()));
            }
            body.push_str(&format!("\n{message}\n"));
            let body = body.into_bytes();
            let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
            let revision = revision.clone();
            let commit = GitCommitRecord::new(git.clone(), body, revision, origin, vec![]).unwrap();
            let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
            (git, id)
        }

        fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
            let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
            record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
        }

        #[test]
        fn replay_keeps_old_git_ids_and_prefers_the_newest_export() {
            let mut f = fixture();
            let wc = init(&mut f);
            assert!(load(&f.repo, &f.idx).unwrap().sync_point().is_none());

            let rev = revision(&f.repo, ChangeId([1; 16]), None, b"revision");
            let imported_view = view(&wc, Some(&rev));
            let (older, older_record) = store_commit(&f, &rev, "original commit", Origin::Observed);
            let imported = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(older.clone()),
                vec![],
                vec![older_record.clone()],
                vec![rev.clone()],
            )
            .unwrap();
            let import_op = record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &imported);
            let (newer, newer_record) = store_commit(&f, &rev, "rebuilt commit", Origin::Exported);
            let exported = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(newer.clone()),
                vec![],
                vec![newer_record.clone()],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &exported);
            assert_eq!(load(&f.repo, &f.idx).unwrap().sync_point(), Some(&exported));

            let refs = vec![(b"refs/heads/main".to_vec(), newer.clone())];
            let latest = GitSyncRecord::new(
                FORMAT,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                refs,
                vec![],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &latest);
            undo(&mut f, &import_op);

            let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
            let mapping = load(&f.repo, &replayed).unwrap();
            assert_eq!(mapping.git_for_revision(&rev), Some(&newer));
            assert_eq!(mapping.revision_for_git(&older), Some(&rev));
            assert_eq!(mapping.revision_for_git(&newer), Some(&rev));
            assert_eq!(mapping.commit_record(&older), Some(&older_record));
            assert_eq!(mapping.commit_record(&newer), Some(&newer_record));
            assert_eq!(mapping.sync_point(), Some(&latest));
        }

        #[test]
        fn replay_rejects_one_git_id_claimed_by_two_revisions() {
            let mut f = fixture();
            let wc = init(&mut f);
            for tag in [1, 2] {
                let rev = revision(&f.repo, ChangeId([tag; 16]), None, b"revision");
                let (git, commit) = store_commit(&f, &rev, "one commit", Origin::Observed);
                let imported_view = view(&wc, Some(&rev));
                let sync = GitSyncRecord::new(
                    FORMAT,
                    HeadState::Detached(git),
                    vec![],
                    vec![commit],
                    vec![rev],
                )
                .unwrap();
                record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);
            }
            assert!(matches!(load(&f.repo, &f.idx), Err(CliError::GitData(_))));
        }

        #[test]
        fn incremental_cache_hit_and_append_replays_only_new_syncs() {
            let mut f = fixture();
            let wc = init(&mut f);

            let rev1 = revision(&f.repo, ChangeId([11; 16]), None, b"rev1");
            let (git1, rec1) = store_commit(&f, &rev1, "commit 1", Origin::Observed);
            let view1 = view(&wc, Some(&rev1));
            let sync1 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git1.clone()),
                vec![],
                vec![rec1.clone()],
                vec![rev1.clone()],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);

            // First load under LockMode::Write populates the cache.
            let m1 = load(&f.repo, &f.idx).unwrap();
            assert_eq!(m1.revision_for_git(&git1), Some(&rev1));
            assert_eq!(m1.sync_point(), Some(&sync1));
            let cached = read_cache(&f.repo).expect("mapping-cache should be written");
            assert_eq!(cached.sync_count, 1);

            // Second load is an exact cache hit.
            let m1_hit = load(&f.repo, &f.idx).unwrap();
            assert_eq!(m1_hit.revision_for_git(&git1), Some(&rev1));
            assert_eq!(m1_hit.commit_record(&git1), Some(&rec1));
            assert_eq!(m1_hit.sync_point(), Some(&sync1));

            // Append a second sync and verify incremental append updates the cache.
            let change2 = ChangeId([12; 16]);
            let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
            let (git2, rec2) = store_commit_with_meta(
                &f,
                &rev2,
                Some(&git1),
                Some(change2),
                "commit 2",
                Origin::Exported,
            );
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2.clone()),
                vec![],
                vec![rec2.clone()],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &view1, &sync2);

            let m2 = load(&f.repo, &f.idx).unwrap();
            assert_eq!(m2.revision_for_git(&git1), Some(&rev1));
            assert_eq!(m2.revision_for_git(&git2), Some(&rev2));
            assert_eq!(m2.git_for_revision(&rev2), Some(&git2));
            assert_eq!(m2.sync_point(), Some(&sync2));
            let cached2 = read_cache(&f.repo).expect("updated mapping-cache");
            assert_eq!(cached2.sync_count, 2);

            // Read-only loads never create or rewrite mapping-cache.
            let path = cache_path(&f.repo);
            fs::remove_file(&path).unwrap();
            let ro_mapping = load_read_only(&f.repo, &f.idx).unwrap();
            assert_eq!(ro_mapping.revision_for_git(&git2), Some(&rev2));
            assert!(
                !path.exists(),
                "load_read_only must not write mapping-cache"
            );

            let Fixture { _dir, repo, .. } = f;
            let root = repo.root().to_path_buf();
            drop(repo);
            let ro_repo = Repo::open(&root, LockMode::Read).unwrap();
            let (ro_idx, _) = OpIndex::open_read_only(&ro_repo).unwrap();
            let ro_loaded = load(&ro_repo, &ro_idx).unwrap();
            assert_eq!(ro_loaded.revision_for_git(&git2), Some(&rev2));
            assert!(
                !path.exists(),
                "LockMode::Read must not write mapping-cache"
            );
        }

        #[test]
        fn corrupt_truncated_and_oversized_cache_falls_back_to_full_replay() {
            let mut f = fixture();
            let wc = init(&mut f);
            let rev = revision(&f.repo, ChangeId([21; 16]), None, b"rev");
            let (git, rec) = store_commit(&f, &rev, "commit", Origin::Observed);
            let v = view(&wc, Some(&rev));
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git.clone()),
                vec![],
                vec![rec.clone()],
                vec![rev.clone()],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);
            let _ = load(&f.repo, &f.idx).unwrap();
            let path = cache_path(&f.repo);
            let good = fs::read(&path).unwrap();

            // Truncated cache falls back cleanly and rewrites valid cache.
            fs::write(&path, &good[..good.len() / 2]).unwrap();
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));
            assert_eq!(recovered.sync_point(), Some(&sync));
            assert!(read_cache(&f.repo).is_some());

            // Bit-flipped cache falls back cleanly.
            let mut flipped = good.clone();
            flipped[0] ^= 0xff;
            fs::write(&path, &flipped).unwrap();
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));

            // Garbage cache falls back cleanly.
            fs::write(&path, b"not a mapping cache").unwrap();
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));

            // Oversized cache is ignored via read_bounded.
            File::create(&path)
                .unwrap()
                .set_len(MAX_MAPPING_CACHE_BYTES + 1)
                .unwrap();
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));
        }

        #[test]
        fn incremental_append_rejects_conflicting_git_commit_claim() {
            let mut f = fixture();
            let wc = init(&mut f);
            let rev1 = revision(&f.repo, ChangeId([31; 16]), None, b"rev1");
            let (git, rec1) = store_commit(&f, &rev1, "same commit", Origin::Observed);
            let v1 = view(&wc, Some(&rev1));
            let sync1 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git.clone()),
                vec![],
                vec![rec1],
                vec![rev1],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v1, &sync1);
            // Warm cache with 1 sync.
            assert!(load(&f.repo, &f.idx).is_ok());
            assert_eq!(read_cache(&f.repo).unwrap().sync_count, 1);

            // Append a second sync claiming the same Git commit for a different revision.
            let rev2 = revision(&f.repo, ChangeId([32; 16]), None, b"rev2");
            let (git2, rec2) = store_commit(&f, &rev2, "same commit", Origin::Observed);
            assert_eq!(git, git2);
            let v2 = view(&wc, Some(&rev2));
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2),
                vec![],
                vec![rec2],
                vec![rev2],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v2, &sync2);

            assert!(matches!(load(&f.repo, &f.idx), Err(CliError::GitData(_))));
            // Cache was not updated with the conflicting sync.
            assert_eq!(read_cache(&f.repo).unwrap().sync_count, 1);
        }

        #[test]
        fn load_single_pass_visits_each_sync_and_commit_once_without_writing_cache() {
            let mut f = fixture();
            let wc = init(&mut f);
            let rev1 = revision(&f.repo, ChangeId([41; 16]), None, b"rev1");
            let (git1, rec1) = store_commit(&f, &rev1, "c1", Origin::Observed);
            let sync1 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git1.clone()),
                vec![],
                vec![rec1],
                vec![rev1.clone()],
            )
            .unwrap();
            let view1 = view(&wc, Some(&rev1));
            record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync1);

            let change2 = ChangeId([42; 16]);
            let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
            let (git2, rec2) = store_commit_with_meta(
                &f,
                &rev2,
                Some(&git1),
                Some(change2),
                "c2",
                Origin::Exported,
            );
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2.clone()),
                vec![],
                vec![rec2],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &view1, &sync2);

            let mut sync_visits = 0usize;
            let mut commit_visits = 0usize;
            let mapping = load_single_pass(
                &f.repo,
                &f.idx,
                |index, prev, _sync| {
                    assert_eq!(index, sync_visits);
                    assert_eq!(prev.is_some(), index > 0);
                    sync_visits += 1;
                    Ok(())
                },
                |_sync, _commit_id, _commit| {
                    commit_visits += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(sync_visits, 2);
            assert_eq!(commit_visits, 2);
            assert_eq!(mapping.revision_for_git(&git1), Some(&rev1));
            assert_eq!(mapping.revision_for_git(&git2), Some(&rev2));
            assert_eq!(mapping.sync_point(), Some(&sync2));
            assert!(
                !cache_path(&f.repo).exists(),
                "load_single_pass must be strictly read-only"
            );
        }

        #[test]
        fn replay_rejects_unmapped_non_boundary_parent_and_allows_boundary_parent() {
            let mut f = fixture();
            let wc = init(&mut f);

            let rev1 = revision(&f.repo, ChangeId([51; 16]), None, b"rev1");
            let unmapped_parent = GitId::new(FORMAT, &[0xab; 20]).unwrap();
            let (forged_git, forged_rec) = store_commit_with_meta(
                &f,
                &rev1,
                Some(&unmapped_parent),
                None,
                "forged unmapped parent",
                Origin::Observed,
            );
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(forged_git),
                vec![],
                vec![forged_rec],
                vec![rev1.clone()],
            )
            .unwrap();
            let view1 = view(&wc, Some(&rev1));
            record_sync(&mut f, op_type::GIT_IMPORT, &view1, &sync);

            let err = load(&f.repo, &f.idx).unwrap_err();
            assert!(
                matches!(
                    err,
                    CliError::GitData(
                        "a Git commit record has mapped parents that do not match its revision"
                    )
                ),
                "unexpected error: {err:?}"
            );

            // Recording the same unmapped parent in boundary_parents succeeds.
            let mut f2 = fixture();
            let wc2 = init(&mut f2);
            let rev2 = revision(&f2.repo, ChangeId([52; 16]), None, b"rev2");
            let body = format!(
                "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                 parent {}\n\
                 author Test <test@example.invalid> 0 +0000\n\
                 committer Test <test@example.invalid> 0 +0000\n\n\
                 boundary parent\n",
                hex::encode(unmapped_parent.bytes())
            )
            .into_bytes();
            let git2 = git_object_id(FORMAT, GitObjectType::Commit, &body);
            let commit2 = GitCommitRecord::with_boundary_parents(
                git2.clone(),
                body,
                rev2.clone(),
                Origin::Observed,
                vec![],
                vec![unmapped_parent],
            )
            .unwrap();
            let rec2 = f2.repo.store().put(&commit2.encode().unwrap()).unwrap();
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2.clone()),
                vec![],
                vec![rec2],
                vec![rev2.clone()],
            )
            .unwrap();
            let view2 = view(&wc2, Some(&rev2));
            record_sync(&mut f2, op_type::GIT_IMPORT, &view2, &sync2);

            let mapping = load(&f2.repo, &f2.idx).unwrap();
            assert_eq!(mapping.revision_for_git(&git2), Some(&rev2));
        }

        #[test]
        fn v2_header_prefix_reads_only_header_bytes_with_10000_mapped_commits() {
            let mut f = fixture();
            let wc = init(&mut f);
            let rev = revision(&f.repo, ChangeId([61; 16]), None, b"rev");
            let (git, rec) = store_commit(&f, &rev, "commit", Origin::Observed);
            let v = view(&wc, Some(&rev));
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![(b"refs/heads/main".to_vec(), git.clone())],
                vec![rec],
                vec![rev],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);

            let mut large = load(&f.repo, &f.idx).unwrap();
            let alg = f.repo.config().hash;
            for i in 0u32..10_000 {
                let mut git_bytes = [0u8; 20];
                git_bytes[..4].copy_from_slice(&i.to_le_bytes());
                git_bytes[4] = 0x55;
                let git_id = GitId::new(FORMAT, &git_bytes).unwrap();
                let rev_id = ObjectId::of_encoded(alg, format!("rev-{i}").as_bytes());
                let rec_id = ObjectId::of_encoded(alg, format!("rec-{i}").as_bytes());
                large.by_git.insert(git_id.clone(), rev_id.clone());
                large.by_rev.insert(rev_id, git_id.clone());
                large.records.insert(git_id, rec_id);
            }
            let (_, last_sync_id) = f.idx.git_sync_entries().last().unwrap();
            write_cache(&f.repo, 1, last_sync_id, &large).unwrap();

            let cache_len = fs::metadata(cache_path(&f.repo)).unwrap().len() as usize;
            assert!(
                cache_len > 1_500_000,
                "expected 10,000-commit cache > 1.5MB, got {cache_len} bytes"
            );

            reset_cache_read_counts();
            let sync_point = load_cached_sync_point(&f.repo, &f.idx)
                .unwrap()
                .expect("v2 header should hit cache");
            assert_eq!(sync_point, sync);
            assert_eq!(header_cache_read_count(), 1);
            assert_eq!(full_cache_read_count(), 0);
            let header_bytes = last_header_read_bytes();
            assert!(
                header_bytes > 0 && header_bytes < 1024,
                "expected bounded header prefix read (< 1KB), read {header_bytes} bytes of {cache_len}"
            );
        }

        #[test]
        fn legacy_v1_magic_and_corrupted_digests_fall_back_safely() {
            let mut f = fixture();
            let wc = init(&mut f);
            let rev = revision(&f.repo, ChangeId([71; 16]), None, b"rev");
            let (git, rec) = store_commit(&f, &rev, "commit", Origin::Observed);
            let v = view(&wc, Some(&rev));
            let sync = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git.clone()),
                vec![],
                vec![rec],
                vec![rev.clone()],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);
            let _ = load(&f.repo, &f.idx).unwrap();
            let path = cache_path(&f.repo);
            let good = fs::read(&path).unwrap();
            assert_eq!(&good[..8], b"ORDMAP\x00\x02");

            // 1. Legacy ORDMAP\x00\x01 magic triggers safe fallback.
            let mut legacy = good.clone();
            legacy[7] = 1;
            fs::write(&path, &legacy).unwrap();
            assert_eq!(load_cached_sync_point(&f.repo, &f.idx).unwrap(), None);
            let ro = load_read_only(&f.repo, &f.idx).unwrap();
            assert_eq!(ro.revision_for_git(&git), Some(&rev));
            assert_eq!(ro.sync_point(), Some(&sync));
            // Strictly read-only: legacy file untouched by load_read_only.
            assert_eq!(fs::read(&path).unwrap(), legacy);
            // Write-mode load recovers and rewrites v2 cache.
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.sync_point(), Some(&sync));
            assert_eq!(&fs::read(&path).unwrap()[..8], b"ORDMAP\x00\x02");

            // 2. Corrupted header_digest triggers safe fallback.
            let sync_bytes_len = sync.encode().unwrap().len();
            let last_sync_id_len = 1 + f.repo.config().hash.len();
            let header_digest_offset = 8 + 16 + 8 + last_sync_id_len + 4 + sync_bytes_len;
            let mut bad_header = good.clone();
            bad_header[header_digest_offset] ^= 0xff;
            fs::write(&path, &bad_header).unwrap();
            assert_eq!(load_cached_sync_point(&f.repo, &f.idx).unwrap(), None);
            assert!(read_cache(&f.repo).is_none());
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));

            // 3. Corrupted body_digest still validates the intact header, while full load falls back.
            let mut bad_body = good.clone();
            let last = bad_body.len() - 1;
            bad_body[last] ^= 0xff;
            fs::write(&path, &bad_body).unwrap();
            assert_eq!(
                load_cached_sync_point(&f.repo, &f.idx).unwrap(),
                Some(sync.clone())
            );
            assert!(read_cache(&f.repo).is_none());
            let recovered = load(&f.repo, &f.idx).unwrap();
            assert_eq!(recovered.revision_for_git(&git), Some(&rev));

            // 4. Forged huge sync_len in header is rejected cleanly without panicking.
            let mut huge_sync_len = good.clone();
            let sync_len_offset = 8 + 16 + 8 + last_sync_id_len;
            huge_sync_len[sync_len_offset..sync_len_offset + 4]
                .copy_from_slice(&u32::MAX.to_le_bytes());
            fs::write(&path, &huge_sync_len).unwrap();
            assert_eq!(load_cached_sync_point(&f.repo, &f.idx).unwrap(), None);
            assert!(read_cache(&f.repo).is_none());

            // 5. Lagging cache returns None from load_cached_sync_point.
            fs::write(&path, &good).unwrap();
            let change2 = ChangeId([72; 16]);
            let rev2 = revision(&f.repo, change2, Some(&rev), b"rev2");
            let (git2, rec2) = store_commit_with_meta(
                &f,
                &rev2,
                Some(&git),
                Some(change2),
                "commit 2",
                Origin::Exported,
            );
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2),
                vec![],
                vec![rec2],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync2);
            assert_eq!(load_cached_sync_point(&f.repo, &f.idx).unwrap(), None);
        }

        #[test]
        fn incremental_tail_replay_matches_full_replay_exactly() {
            let mut f = fixture();
            let wc = init(&mut f);

            let rev1 = revision(&f.repo, ChangeId([81; 16]), None, b"rev1");
            let (git1, rec1) = store_commit(&f, &rev1, "c1", Origin::Observed);
            let v1 = view(&wc, Some(&rev1));
            let sync1 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git1.clone()),
                vec![],
                vec![rec1],
                vec![rev1.clone()],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_IMPORT, &v1, &sync1);

            // Warm cache at sync 1.
            let _ = load(&f.repo, &f.idx).unwrap();
            assert_eq!(read_cache(&f.repo).unwrap().sync_count, 1);

            // Append sync 2 and sync 3 so incremental tail replay processes multiple entries.
            let change2 = ChangeId([82; 16]);
            let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
            let (git2, rec2) = store_commit_with_meta(
                &f,
                &rev2,
                Some(&git1),
                Some(change2),
                "c2",
                Origin::Exported,
            );
            let sync2 = GitSyncRecord::new(
                FORMAT,
                HeadState::Detached(git2.clone()),
                vec![],
                vec![rec2],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &v1, &sync2);

            let change3 = ChangeId([83; 16]);
            let rev3 = revision(&f.repo, change3, Some(&rev2), b"rev3");
            let (git3, rec3) = store_commit_with_meta(
                &f,
                &rev3,
                Some(&git2),
                Some(change3),
                "c3",
                Origin::Exported,
            );
            let sync3 = GitSyncRecord::new(
                FORMAT,
                HeadState::Attached(b"refs/heads/main".to_vec()),
                vec![(b"refs/heads/main".to_vec(), git3)],
                vec![rec3],
                vec![],
            )
            .unwrap();
            record_sync(&mut f, op_type::GIT_EXPORT, &v1, &sync3);

            let incremental = load(&f.repo, &f.idx).unwrap();
            fs::remove_file(cache_path(&f.repo)).unwrap();
            let full = load_read_only(&f.repo, &f.idx).unwrap();

            assert_eq!(incremental.by_git, full.by_git);
            assert_eq!(incremental.by_rev, full.by_rev);
            assert_eq!(incremental.records, full.records);
            assert_eq!(incremental.sync_point, full.sync_point);
        }
    }
}
