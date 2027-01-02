//! Deferred Git partial-clone promisor object inspection and batched on-demand
//! hydration (`pqvcs/gitpromisor/v1`).

use std::collections::{HashMap, HashSet};

use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitObjectType, GitPromisorRef};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::AttributesLoader;
use super::binary::Git;
use super::config::GitConfig;
use super::convert::{self, AttributeScratch, Smudged};
use super::objects::CatFile;

mod equivalence;
mod hydration_cache;

pub use self::equivalence::{
    diff_trees_promisor_aware, trees_promisor_equivalent, PromisorEquivalence,
};
use self::hydration_cache::{smudge_context_hash, HydrationCache, SmudgeContextHash};

/// Composite identity for one deferred [`GitPromisorRef`] entry in a tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PromisorKey {
    /// `/`-separated repository-relative path bytes.
    pub path: Vec<u8>,
    /// Tree entry kind (`File`, `Executable`, or `Symlink`).
    pub kind: EntryKind,
    /// Object ID of the stored [`GitPromisorRef`] object.
    pub target: ObjectId,
}

/// One deferred [`GitPromisorRef`] leaf entry discovered in an Ordinality tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromisorEntry {
    /// `/`-separated repository-relative path bytes.
    pub path: Vec<u8>,
    /// Tree entry kind (`File`, `Executable`, or `Symlink`).
    pub kind: EntryKind,
    /// Object ID of the stored [`GitPromisorRef`] object.
    pub target: ObjectId,
    /// Decoded [`GitPromisorRef`] metadata and Git blob ID.
    pub promisor: GitPromisorRef,
}

impl PromisorEntry {
    /// Returns the composite [`PromisorKey`] identifying this entry.
    pub fn key(&self) -> PromisorKey {
        PromisorKey {
            path: self.path.clone(),
            kind: self.kind,
            target: self.target.clone(),
        }
    }
}

/// Leading canonical domain tag bytes (`pqvcs/gitpromisor/v1\0`) shared by
/// every [`GitPromisorRef`] object.
const PROMISOR_PREFIX: &[u8] = b"pqvcs/gitpromisor/v1\0";

/// Conservative upper bound on encoded [`GitPromisorRef`] byte length used as a
/// fast-filter hint for compressed loose and packed objects whose leading tag
/// bytes cannot be read without decompressing.
///
/// Typical `GitPromisorRef` objects are 50–100 bytes; 8 KiB comfortably
/// accommodates unusually long partial-clone filter specifications while
/// rejecting regular blobs above 8 KiB without decompression or hashing.
const MAX_PROMISOR_PROBE_LEN: u64 = 8 * 1024;

/// Decodes a [`GitPromisorRef`] and checks its `ObjectFormat` from already
/// fetched canonical object bytes without touching the object store again.
pub(crate) fn try_decode_promisor_id(
    encoded: &[u8],
    expected_format: pqvcs_kernel::git::ObjectFormat,
) -> Result<Option<GitId>, CliError> {
    if !encoded.starts_with(PROMISOR_PREFIX) {
        return Ok(None);
    }
    let promisor = GitPromisorRef::decode(encoded).map_err(KernelError::from)?;
    if promisor.id.format() != expected_format {
        return Err(CliError::GitData(
            "promisor object format does not match Git",
        ));
    }
    Ok(Some(promisor.id))
}

/// Decodes a [`GitPromisorRef`] from already-loaded canonical object bytes, or
/// returns `Ok(None)` when `encoded` does not carry the `pqvcs/gitpromisor/v1`
/// domain tag.
pub fn try_decode_promisor_ref(encoded: &[u8]) -> Result<Option<GitPromisorRef>, CliError> {
    if !encoded.starts_with(PROMISOR_PREFIX) {
        return Ok(None);
    }
    let decoded = GitPromisorRef::decode(encoded).map_err(KernelError::from)?;
    Ok(Some(decoded))
}

/// Returns `Ok(Some(GitPromisorRef))` if `id` in `store` is a canonical
/// `pqvcs/gitpromisor/v1` object, or `Ok(None)` for any other object kind.
pub fn try_load_promisor_ref(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Option<GitPromisorRef>, CliError> {
    let Some(raw) = store.get_if_prefix(id, PROMISOR_PREFIX, Some(MAX_PROMISOR_PROBE_LEN))? else {
        return Ok(None);
    };
    let decoded = GitPromisorRef::decode(&raw).map_err(KernelError::from)?;
    Ok(Some(decoded))
}

/// Walks `tree_id` iteratively and collects all deferred [`GitPromisorRef`]
/// leaf entries whose `/`-separated path satisfies `include_path`, pruning any
/// subdirectory for which `include_dir` returns `false` without loading its
/// [`Tree`] object and deduplicating leaf `ObjectId` probes per walk.
pub fn collect_promisor_entries_in_tree<F, D>(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    include_path: F,
    include_dir: D,
) -> Result<Vec<PromisorEntry>, CliError>
where
    F: Fn(&[u8]) -> bool,
    D: Fn(&[u8]) -> bool,
{
    let mut out = Vec::new();
    let mut seen: HashMap<ObjectId, Option<GitPromisorRef>> = HashMap::new();
    let mut stack: Vec<(Vec<u8>, ObjectId)> = vec![(Vec::new(), tree_id.clone())];
    while let Some((dir, id)) = stack.pop() {
        let raw = store.get(&id)?;
        let tree = Tree::decode(&raw).map_err(KernelError::from)?;
        for entry in tree.entries().iter().rev() {
            let path = if dir.is_empty() {
                entry.name.clone()
            } else {
                let mut joined = Vec::with_capacity(
                    dir.len().saturating_add(1).saturating_add(entry.name.len()),
                );
                joined.extend_from_slice(&dir);
                joined.push(b'/');
                joined.extend_from_slice(&entry.name);
                joined
            };
            match entry.kind {
                EntryKind::Directory => {
                    if include_dir(&path) {
                        stack.push((path, entry.target.clone()));
                    }
                }
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                    if !include_path(&path) {
                        continue;
                    }
                    let promisor = if let Some(cached) = seen.get(&entry.target) {
                        cached.clone()
                    } else {
                        let loaded = try_load_promisor_ref(store, &entry.target)?;
                        seen.insert(entry.target.clone(), loaded.clone());
                        loaded
                    };
                    if let Some(promisor) = promisor {
                        out.push(PromisorEntry {
                            path,
                            kind: entry.kind,
                            target: entry.target.clone(),
                            promisor,
                        });
                    }
                }
                EntryKind::Conflict | EntryKind::Submodule => {}
            }
        }
    }
    Ok(out)
}

/// Batch-fetches specific missing promisor Git blob IDs from the configured
/// promisor remote via `git fetch --no-tags --no-write-fetch-head`.
pub fn fetch_promisor_oids(git: &Git, cfg: &GitConfig, oids: &[GitId]) -> Result<(), CliError> {
    super::import::lazy::fetch_promisor_objects_batched(git, cfg, oids)
}

/// Ensures every entry in `entries` is present locally in Git (batch-fetching
/// any missing promisor blobs via `git fetch --no-tags --no-write-fetch-head`),
/// smudges and stores them in `store`, and returns a map from each entry's
/// composite [`PromisorKey`] (`path`, `kind`, `target`) to its materialized
/// [`ObjectId`].
///
/// Fails fast with actionable recovery guidance naming the remote and missing
/// object count when offline or when the promisor fetch fails.
pub fn hydrate_promisor_entries(
    repo: &Repo,
    store: &dyn ObjectStore,
    git: &Git,
    cfg: &GitConfig,
    tree_id: Option<&ObjectId>,
    entries: &[PromisorEntry],
) -> Result<HashMap<PromisorKey, ObjectId>, CliError> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }

    let mut reader = CatFile::start_without_replacements_guarded(git, cfg)?;
    let mut local_blobs: HashMap<GitId, Vec<u8>> = HashMap::new();
    let mut missing_set: HashSet<GitId> = HashSet::new();
    let mut missing_oids: Vec<GitId> = Vec::new();
    for entry in entries {
        if local_blobs.contains_key(&entry.promisor.id) || missing_set.contains(&entry.promisor.id)
        {
            continue;
        }
        if let Some(bytes) = reader.try_read_local(&entry.promisor.id, GitObjectType::Blob)? {
            local_blobs.insert(entry.promisor.id.clone(), bytes);
        } else {
            missing_set.insert(entry.promisor.id.clone());
            missing_oids.push(entry.promisor.id.clone());
        }
    }
    drop(reader);

    if !missing_oids.is_empty() {
        fetch_promisor_oids(git, cfg, &missing_oids)?;
        let mut fetched_reader = CatFile::start_without_replacements_guarded(git, cfg)?;
        for oid in &missing_oids {
            if local_blobs.contains_key(oid) {
                continue;
            }
            let Some(bytes) = fetched_reader.try_read_local(oid, GitObjectType::Blob)? else {
                let remote = cfg
                    .partial_clone_remote
                    .as_deref()
                    .map(|r| String::from_utf8_lossy(r).into_owned())
                    .unwrap_or_else(|| "origin".to_owned());
                return Err(CliError::Git {
                    command: "fetch".to_owned(),
                    status: None,
                    stderr: format!(
                        "partial-clone repository is missing {} promisor object(s) from remote '{remote}'; \
                         reconnect and run 'git fetch --refetch {remote}' or 'ord git fetch' to materialize missing objects",
                        missing_oids.len()
                    ),
                });
            };
            local_blobs.insert(oid.clone(), bytes);
        }
    }

    let attrs = match tree_id {
        Some(tid) => {
            let mut loader = AttributesLoader::new(repo, cfg);
            loader.load_in(store, tid)?
        }
        None => {
            let empty_tree = store.put(&Tree::empty().encode()?)?;
            let mut loader = AttributesLoader::new(repo, cfg);
            loader.load_in(store, &empty_tree)?
        }
    };

    let hash_alg = repo.config().hash;
    let params = ChunkerParams::default();
    let mut seen_keys: HashSet<PromisorKey> = HashSet::with_capacity(entries.len());
    let mut replacements: HashMap<PromisorKey, ObjectId> = HashMap::with_capacity(entries.len());
    let mut cache_updates: Vec<(ObjectId, SmudgeContextHash, ObjectId)> =
        Vec::with_capacity(entries.len());
    let mut pending_smudge: Vec<(PromisorKey, &PromisorEntry, Option<SmudgeContextHash>)> =
        Vec::new();

    for entry in entries {
        let key = entry.key();
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let raw_blob = local_blobs
            .get(&entry.promisor.id)
            .ok_or(CliError::GitData(
                "hydrated promisor blob missing from local cache",
            ))?;
        match entry.kind {
            EntryKind::Symlink => {
                let blob_id = store.put(
                    &Blob {
                        content: raw_blob.clone(),
                    }
                    .encode()?,
                )?;
                if let Some(ctx) = smudge_context_hash(entry.kind, &entry.path, None, cfg, hash_alg)
                {
                    cache_updates.push((entry.target.clone(), ctx, blob_id.clone()));
                }
                replacements.insert(key, blob_id);
            }
            EntryKind::File | EntryKind::Executable => {
                let attrs_for_path = attrs.for_path(&entry.path)?;
                let ctx = smudge_context_hash(
                    entry.kind,
                    &entry.path,
                    Some(&attrs_for_path),
                    cfg,
                    hash_alg,
                );
                if convert::asks_git(&attrs_for_path) {
                    pending_smudge.push((key, entry, ctx));
                } else {
                    match convert::smudge(&attrs_for_path, cfg, raw_blob)? {
                        Smudged::Bytes(bytes) => {
                            let id = store_file(store, hash_alg, &bytes, &params)?;
                            if let Some(ctx) = ctx {
                                cache_updates.push((entry.target.clone(), ctx, id.clone()));
                            }
                            replacements.insert(key, id);
                        }
                        Smudged::AskGit => {
                            pending_smudge.push((key, entry, ctx));
                        }
                    }
                }
            }
            EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {}
        }
    }

    if !pending_smudge.is_empty() {
        let mut scratch = AttributeScratch::new(repo, cfg);
        let items: Vec<(&[u8], &GitId)> = pending_smudge
            .iter()
            .map(|(_, entry, _)| (entry.path.as_slice(), &entry.promisor.id))
            .collect();
        let smudged_bytes =
            convert::smudge_batch_with_attributes(git, &mut scratch, &attrs, &items)?;
        for ((key, entry, ctx), bytes) in pending_smudge.into_iter().zip(smudged_bytes) {
            let id = store_file(store, hash_alg, &bytes, &params)?;
            if let Some(ctx) = ctx {
                cache_updates.push((entry.target.clone(), ctx, id.clone()));
            }
            replacements.insert(key, id);
        }
    }

    if repo.lock_mode() == LockMode::Write && !cache_updates.is_empty() {
        HydrationCache::merge_and_save(repo, &cache_updates)?;
    }

    Ok(replacements)
}

/// Rewrites `tree_id` by substituting any leaf entry whose `(path, kind, target)`
/// [`PromisorKey`] is present in `replacements`, writing modified `Tree` objects
/// into `store`.
pub fn rewrite_tree_with_replacements(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    replacements: &HashMap<PromisorKey, ObjectId>,
) -> Result<ObjectId, CliError> {
    if replacements.is_empty() {
        return Ok(tree_id.clone());
    }
    let mut ancestor_dirs: HashSet<&[u8]> = HashSet::new();
    for key in replacements.keys() {
        for (idx, &byte) in key.path.iter().enumerate() {
            if byte == b'/'
                && let Some(dir) = key.path.get(..idx)
            {
                ancestor_dirs.insert(dir);
            }
        }
    }
    rewrite_tree_inner(store, tree_id, b"", replacements, &ancestor_dirs)
}

fn rewrite_tree_inner(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    prefix: &[u8],
    replacements: &HashMap<PromisorKey, ObjectId>,
    ancestor_dirs: &HashSet<&[u8]>,
) -> Result<ObjectId, CliError> {
    let raw = store.get(tree_id)?;
    let tree = Tree::decode(&raw).map_err(KernelError::from)?;
    let mut changed = false;
    let mut next_entries = Vec::with_capacity(tree.entries().len());
    for entry in tree.entries() {
        let path = if prefix.is_empty() {
            entry.name.clone()
        } else {
            let mut joined = Vec::with_capacity(
                prefix
                    .len()
                    .saturating_add(1)
                    .saturating_add(entry.name.len()),
            );
            joined.extend_from_slice(prefix);
            joined.push(b'/');
            joined.extend_from_slice(&entry.name);
            joined
        };
        match entry.kind {
            EntryKind::Directory => {
                if ancestor_dirs.contains(path.as_slice()) {
                    let next_sub = rewrite_tree_inner(
                        store,
                        &entry.target,
                        &path,
                        replacements,
                        ancestor_dirs,
                    )?;
                    if next_sub != entry.target {
                        changed = true;
                    }
                    next_entries.push(TreeEntry {
                        name: entry.name.clone(),
                        kind: EntryKind::Directory,
                        target: next_sub,
                    });
                } else {
                    next_entries.push(entry.clone());
                }
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                let key = PromisorKey {
                    path,
                    kind: entry.kind,
                    target: entry.target.clone(),
                };
                if let Some(replacement) = replacements.get(&key) {
                    changed = true;
                    next_entries.push(TreeEntry {
                        name: entry.name.clone(),
                        kind: entry.kind,
                        target: replacement.clone(),
                    });
                } else {
                    next_entries.push(entry.clone());
                }
            }
            EntryKind::Conflict | EntryKind::Submodule => {
                next_entries.push(entry.clone());
            }
        }
    }
    if !changed {
        return Ok(tree_id.clone());
    }
    let rewritten = Tree::new(next_entries)?;
    Ok(store.put(&rewritten.encode()?)?)
}
