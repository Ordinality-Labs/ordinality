//! The relation between Git commits and ord revisions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord, ObjectFormat, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::mapping_cache;
pub use super::mapping_cache::{CacheCorrupt, MappingCacheReader};
use super::{colocate, validate};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::CliError;

/// Resets thread-local mapping-cache read counters for tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_cache_read_counts() {
    mapping_cache::reset_cache_read_counts();
}

/// Returns the number of full `.ord/git/mapping-cache` reads on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn full_cache_read_count() -> usize {
    mapping_cache::full_cache_read_count()
}

/// Returns the number of header-only `.ord/git/mapping-cache` reads on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn header_cache_read_count() -> usize {
    mapping_cache::header_cache_read_count()
}

/// Returns the byte count of the last header-only `.ord/git/mapping-cache` read.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn last_header_read_bytes() -> usize {
    mapping_cache::last_header_read_bytes()
}

/// Returns the number of random-access data pages read from `.ord/git/mapping-cache`
/// on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn page_cache_read_count() -> usize {
    mapping_cache::page_cache_read_count()
}

/// The mapping and most recent sync point, replayed from the operation log.
#[derive(Debug)]
pub struct Mapping {
    #[doc(hidden)]
    pub by_git: HashMap<GitId, ObjectId>,
    #[doc(hidden)]
    pub by_rev: HashMap<ObjectId, GitId>,
    #[doc(hidden)]
    pub records: HashMap<GitId, ObjectId>,
    #[doc(hidden)]
    pub(crate) observed_records: HashMap<ObjectId, ObjectId>,
    #[doc(hidden)]
    pub sync_point: Option<GitSyncRecord>,
}

impl Mapping {
    /// An empty mapping, before any Operation's Git_Commit_Records are replayed.
    pub fn empty() -> Self {
        Self {
            by_git: HashMap::new(),
            by_rev: HashMap::new(),
            records: HashMap::new(),
            observed_records: HashMap::new(),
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
        if commit.origin == Origin::Observed {
            self.observed_records
                .insert(commit.revision.clone(), commit_id.clone());
        }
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
            if let Some(short) = super::drift::remote_branch_for_ref(name)
                && let Some(revision) = self.revision_for_git(git_id)
            {
                out.insert(short, revision.clone());
            }
        }
        out
    }
}

/// Loads the mapping from recorded Git sync operations, using the incremental
/// on-disk cache under `.ord/git/mapping-cache` when valid and updating it
/// atomically when `repo` holds [`LockMode::Write`].
pub fn load(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_inner(
        repo,
        repo.store(),
        idx,
        repo.lock_mode() == LockMode::Write,
        None,
    )
}

/// Loads the mapping without ever writing or creating cache files under
/// `.ord/git/`. Reads a valid on-disk cache if one is already present.
pub fn load_read_only(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_read_only_with_store(repo, repo.store(), idx)
}

/// Like [`load_read_only`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_read_only_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_read_only_with_store_and_format(repo, repo.store(), idx, config_format)
}

/// Store-generic variant of [`load_read_only`] that reads a valid on-disk
/// `.ord/git/mapping-cache` in O(1) and reads any uncached tail or full replay
/// objects from `store` without ever writing under `.ord/git/`.
pub fn load_read_only_with_store<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
) -> Result<Mapping, CliError> {
    load_inner(repo, store, idx, false, None)
}

/// Like [`load_read_only_with_store`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_read_only_with_store_and_format<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_inner(repo, store, idx, false, Some(config_format))
}

/// Like [`load`], reusing a pre-read `.ord/git/config` [`ObjectFormat`] when
/// the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_inner(
        repo,
        repo.store(),
        idx,
        repo.lock_mode() == LockMode::Write,
        Some(config_format),
    )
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
#[doc(hidden)]
pub fn load_cached_sync_point(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Option<GitSyncRecord>, CliError> {
    load_cached_sync_point_inner(repo, idx, None)
}

/// Like [`load_cached_sync_point`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_cached_sync_point_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Option<GitSyncRecord>, CliError> {
    load_cached_sync_point_inner(repo, idx, Some(config_format))
}

fn load_cached_sync_point_inner(
    repo: &Repo,
    idx: &OpIndex,
    known_config_format: Option<Option<ObjectFormat>>,
) -> Result<Option<GitSyncRecord>, CliError> {
    let Some(last_sync_id) = idx.last_git_sync() else {
        return Ok(None);
    };
    let sync_count = idx.git_sync_count();
    let config_format = match known_config_format {
        Some(fmt) => fmt,
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    let Some(cached) = mapping_cache::read_cache_header(repo) else {
        return Ok(None);
    };
    let format_matches_config = config_format.is_none_or(|fmt| cached.sync_point.format == fmt);
    if !format_matches_config {
        return Ok(None);
    }
    if usize::try_from(cached.sync_count).ok() == Some(sync_count)
        && &cached.last_sync_id == last_sync_id
    {
        Ok(Some(cached.sync_point))
    } else {
        Ok(None)
    }
}

/// Opens a strictly read-only, digest-verifying random-access reader for
/// `.ord/git/mapping-cache` when the v3 cache is present, valid, and exactly
/// up to date with `idx.git_sync_entries()`.
///
/// Returns `Ok(None)` when there are no Git sync entries or when the cache is
/// missing, stale, uses an older version, or fails header validation.
pub fn open_cache_reader(
    repo: &Repo,
    idx: &OpIndex,
    known_config_format: Option<Option<ObjectFormat>>,
) -> Result<Option<MappingCacheReader>, CliError> {
    let Some(last_sync_id) = idx.last_git_sync() else {
        return Ok(None);
    };
    let sync_count = idx.git_sync_count();
    let config_format = match known_config_format {
        Some(fmt) => fmt,
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    let Some((file, header)) = mapping_cache::read_cache_header_with_file(repo) else {
        return Ok(None);
    };
    let format_matches_config = config_format.is_none_or(|fmt| header.sync_point.format == fmt);
    if !format_matches_config {
        return Ok(None);
    }
    if usize::try_from(header.sync_count).ok() == Some(sync_count)
        && &header.last_sync_id == last_sync_id
    {
        Ok(Some(MappingCacheReader::from_parts(
            file,
            repo.config().hash,
            header,
        )))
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
    let _ = seed_from_checkpoint(repo.store(), idx, &mut mapping, &mut expected_format)?;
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
/// a single pass from `store`, populating [`Mapping`] while invoking `on_commit`
/// for each commit record and `on_sync` for each sync record (with the previous
/// sync record, if any). Strictly read-only: never writes to `.ord/git/`.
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
    let _ = seed_from_checkpoint(store, idx, &mut mapping, &mut expected_format)?;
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

fn seed_from_checkpoint<S: ObjectStore>(
    store: &S,
    idx: &OpIndex,
    mapping: &mut Mapping,
    expected_format: &mut Option<ObjectFormat>,
) -> Result<bool, CliError> {
    let Some(ckpt) = idx.checkpoint_state()? else {
        return Ok(false);
    };
    if ckpt.git_sync_point.is_none() && ckpt.git_commit_records.is_empty() {
        return Ok(false);
    }
    for commit_id in &ckpt.git_commit_records {
        let bytes = store.get(commit_id)?;
        let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
        let change = Change::decode(&store.get(&commit.revision)?).map_err(KernelError::from)?;
        validate::validate_commit_record(
            commit_id,
            &commit,
            expected_format,
            None,
            &change,
            mapping,
            None,
            None,
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        mapping.add_commit(commit_id, &commit);
    }
    if let Some(sync_id) = &ckpt.git_sync_point {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        validate::check_object_format(
            expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        mapping.sync_point = Some(sync);
    }
    Ok(true)
}

fn load_inner<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    allow_write: bool,
    known_config_format: Option<Option<ObjectFormat>>,
) -> Result<Mapping, CliError> {
    let entries = idx.git_sync_entries();
    let Some((_, last_sync_id)) = entries.last() else {
        if idx.checkpoint_state()?.is_none() {
            return Ok(Mapping::empty());
        }
        let mut mapping = Mapping::empty();
        let mut expected_format = match known_config_format {
            Some(fmt) => fmt,
            None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
        };
        let _ = seed_from_checkpoint(store, idx, &mut mapping, &mut expected_format)?;
        return Ok(mapping);
    };
    let config_format = match known_config_format {
        Some(fmt) => fmt,
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    let can_write = allow_write && repo.lock_mode() == LockMode::Write;

    if let Some(cached) = read_cache(repo) {
        let format_matches_config = config_format.is_none_or(|fmt| {
            cached
                .mapping
                .sync_point()
                .is_some_and(|sync| sync.format == fmt)
        });
        if format_matches_config && let Ok(cached_count) = usize::try_from(cached.sync_count) {
            if cached_count == entries.len() && last_sync_id == &cached.last_sync_id {
                return Ok(cached.mapping);
            }
            if let Some(prev_idx) = cached_count.checked_sub(1)
                && let Some(tail) = entries.get(cached_count..)
                && !tail.is_empty()
                && entries.get(prev_idx).map(|(_, id)| id) == Some(&cached.last_sync_id)
            {
                let mut mapping = cached.mapping;
                let mut expected_format =
                    config_format.or_else(|| mapping.sync_point().map(|sync| sync.format));
                replay_entries(
                    store,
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

    let mut mapping = Mapping::empty();
    let mut expected_format = config_format;
    let _ = seed_from_checkpoint(store, idx, &mut mapping, &mut expected_format)?;
    replay_entries(
        store,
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

/// Maximum number of sync entries replayed per batched read window so very
/// large histories cap peak in-memory decoded objects while keeping parallel
/// pack reads effective.
const REPLAY_ENTRY_WINDOW: usize = 512;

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
    for (chunk_idx, window) in entries.chunks(REPLAY_ENTRY_WINDOW).enumerate() {
        let window_start =
            start_index.saturating_add(chunk_idx.saturating_mul(REPLAY_ENTRY_WINDOW));
        replay_window(
            store,
            mapping,
            expected_format,
            window,
            window_start,
            &mut on_sync,
            &mut on_commit,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn replay_window<S, FSync, FCommit>(
    store: &S,
    mapping: &mut Mapping,
    expected_format: &mut Option<ObjectFormat>,
    window: &[(u64, ObjectId)],
    window_start: usize,
    on_sync: &mut FSync,
    on_commit: &mut FCommit,
) -> Result<(), CliError>
where
    S: ObjectStore,
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    if window.is_empty() {
        return Ok(());
    }

    // Wave 1: batch-read and decode all GitSyncRecord objects in input order.
    let sync_ids: Vec<&ObjectId> = window.iter().map(|(_, sync_id)| sync_id).collect();
    let sync_payloads = store.get_batch(&sync_ids)?;
    if sync_payloads.len() != sync_ids.len()
        && let Some(&first_id) = sync_ids.first()
    {
        return Err(KernelError::Integrity(first_id.clone()).into());
    }
    let mut decoded_syncs = Vec::with_capacity(window.len());
    for ((_, sync_id), raw) in window.iter().zip(sync_payloads) {
        let sync = GitSyncRecord::decode(&raw).map_err(KernelError::from)?;
        validate::check_object_format(
            expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        decoded_syncs.push(sync);
    }

    // Wave 2: batch-read all GitCommitRecord objects across decoded syncs.
    let total_commits: usize = decoded_syncs
        .iter()
        .fold(0usize, |acc, sync| acc.saturating_add(sync.commits.len()));
    let mut commit_ids: Vec<&ObjectId> = Vec::with_capacity(total_commits);
    for sync in &decoded_syncs {
        commit_ids.extend(sync.commits.iter());
    }
    let commit_payloads = if commit_ids.is_empty() {
        Vec::new()
    } else {
        let payloads = store.get_batch(&commit_ids)?;
        if payloads.len() != commit_ids.len()
            && let Some(&first_id) = commit_ids.first()
        {
            return Err(KernelError::Integrity(first_id.clone()).into());
        }
        payloads
    };

    let mut commit_payloads_iter = commit_payloads.into_iter();
    let mut decoded_commits_per_sync: Vec<Vec<GitCommitRecord>> =
        Vec::with_capacity(decoded_syncs.len());
    let mut sync_git_ids_per_sync: Vec<HashSet<GitId>> = Vec::with_capacity(decoded_syncs.len());
    for ((op_type, _), sync) in window.iter().zip(&decoded_syncs) {
        let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
        let mut decoded_commits = Vec::with_capacity(sync.commits.len());
        for commit_id in &sync.commits {
            let Some(bytes) = commit_payloads_iter.next() else {
                return Err(KernelError::Integrity(commit_id.clone()).into());
            };
            let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(commit.id.clone());
            decoded_commits.push(commit);
        }
        validate::validate_sync_revisions(*op_type, sync, &decoded_commits)
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        decoded_commits_per_sync.push(decoded_commits);
        sync_git_ids_per_sync.push(sync_git_ids);
    }

    // Wave 3: batch-read deduplicated Change objects across all decoded commits.
    let mut seen_revisions: HashSet<&ObjectId> = HashSet::new();
    let mut unique_revision_ids: Vec<&ObjectId> = Vec::new();
    for commits in &decoded_commits_per_sync {
        for commit in commits {
            if seen_revisions.insert(&commit.revision) {
                unique_revision_ids.push(&commit.revision);
            }
        }
    }
    let mut changes_by_revision: HashMap<&ObjectId, Change> =
        HashMap::with_capacity(unique_revision_ids.len());
    if !unique_revision_ids.is_empty() {
        let change_payloads = store.get_batch(&unique_revision_ids)?;
        if change_payloads.len() != unique_revision_ids.len()
            && let Some(&first_id) = unique_revision_ids.first()
        {
            return Err(KernelError::Integrity(first_id.clone()).into());
        }
        for (&rev_id, bytes) in unique_revision_ids.iter().zip(change_payloads) {
            let change = Change::decode(&bytes).map_err(KernelError::from)?;
            changes_by_revision.insert(rev_id, change);
        }
    }

    for (window_offset, (((op_type, _), sync), (decoded_commits, sync_git_ids))) in window
        .iter()
        .zip(decoded_syncs)
        .zip(
            decoded_commits_per_sync
                .iter()
                .zip(sync_git_ids_per_sync.iter()),
        )
        .enumerate()
    {
        let expected_origin = validate::expected_origin(*op_type);
        for (commit_id, commit) in sync.commits.iter().zip(decoded_commits) {
            let Some(change) = changes_by_revision.get(&commit.revision) else {
                return Err(KernelError::Integrity(commit.revision.clone()).into());
            };
            validate::validate_commit_record(
                commit_id,
                commit,
                expected_format,
                expected_origin,
                change,
                mapping,
                None,
                Some(sync_git_ids),
            )
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
            mapping.add_commit(commit_id, commit);
            on_commit(&sync, commit_id, commit)?;
        }
        on_sync(
            window_start.saturating_add(window_offset),
            mapping.sync_point(),
            &sync,
        )?;
        mapping.sync_point = Some(sync);
    }
    Ok(())
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct CachedMappingFile {
    #[doc(hidden)]
    pub sync_count: u64,
    pub(crate) last_sync_id: ObjectId,
    pub(crate) mapping: Mapping,
}

#[doc(hidden)]
pub fn cache_path(repo: &Repo) -> PathBuf {
    mapping_cache::cache_path(repo)
}

#[doc(hidden)]
pub fn read_cache(repo: &Repo) -> Option<CachedMappingFile> {
    mapping_cache::read_cache(repo)
}

#[doc(hidden)]
pub fn write_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    mapping_cache::write_cache(repo, sync_count, last_sync_id, mapping)
}

#[doc(hidden)]
pub fn encode_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<Vec<u8>, CliError> {
    mapping_cache::encode_cache(repo, sync_count, last_sync_id, mapping)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_cache_for_test(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    write_cache(repo, sync_count, last_sync_id, mapping)
}
