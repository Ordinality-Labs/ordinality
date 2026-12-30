//! Deferred Git partial-clone promisor object inspection and batched on-demand
//! hydration (`pqvcs/gitpromisor/v1`).

use std::collections::HashMap;

use pqvcs_cli_core::repo::Repo;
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

/// Canonical domain-tag prefix (`pqvcs/gitpromisor/v1\0`) for [`GitPromisorRef`].
const PROMISOR_TAG_PREFIX: &[u8] = b"pqvcs/gitpromisor/v1\0";

/// Conservative uncompressed byte cap used by the lightweight probe when
/// filtering compressed loose or packed objects. A typical [`GitPromisorRef`]
/// is ~70 bytes; 16 KiB safely accommodates very long filter specifications
/// while skipping full decompression and hashing for larger blobs.
const MAX_PROMISOR_PROBE_LEN: u64 = 16 * 1024;

/// Returns `Ok(Some(GitPromisorRef))` if `id` in `store` is a canonical
/// `pqvcs/gitpromisor/v1` object, or `Ok(None)` for any other object kind.
pub fn try_load_promisor_ref(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Option<GitPromisorRef>, CliError> {
    if !store.may_have_prefix(id, PROMISOR_TAG_PREFIX, Some(MAX_PROMISOR_PROBE_LEN))? {
        return Ok(None);
    }
    let raw = store.get(id)?;
    if raw.starts_with(PROMISOR_TAG_PREFIX) {
        let decoded = GitPromisorRef::decode(&raw).map_err(KernelError::from)?;
        return Ok(Some(decoded));
    }
    Ok(None)
}

/// Decodes a [`GitPromisorRef`] from already-verified canonical object `raw`
/// bytes and returns its recorded [`GitId`] if it matches `expected_format`.
pub(crate) fn try_decode_promisor_id(
    raw: &[u8],
    expected_format: pqvcs_kernel::git::ObjectFormat,
) -> Result<Option<GitId>, CliError> {
    if !raw.starts_with(PROMISOR_TAG_PREFIX) {
        return Ok(None);
    }
    let promisor = GitPromisorRef::decode(raw).map_err(KernelError::from)?;
    if promisor.id.format() != expected_format {
        return Err(CliError::GitData(
            "promisor object format does not match Git",
        ));
    }
    Ok(Some(promisor.id))
}

/// Reads the complete stored file from its already-fetched root object bytes.
pub(crate) fn read_blob_from_encoded(
    store: &dyn ObjectStore,
    id: &ObjectId,
    encoded: &[u8],
) -> Result<Vec<u8>, CliError> {
    Ok(pqvcs_kernel::chunk::read_file_from_encoded(
        store, id, encoded,
    )?)
}

/// Streams a stored blob or chunked `FileManifest` into `writer` from its
/// already-fetched root object bytes without re-reading `id` from `store`.
pub(crate) fn write_blob_from_encoded(
    writer: &super::objects::LooseWriter,
    store: &dyn ObjectStore,
    id: &ObjectId,
    encoded: &[u8],
) -> Result<GitId, CliError> {
    let body_len = pqvcs_kernel::chunk::file_length_from_encoded(id, encoded)?;
    writer.write_stream(GitObjectType::Blob, body_len, |mut out| {
        Ok(pqvcs_kernel::chunk::read_file_from_encoded_to_writer(
            store, id, encoded, &mut out,
        )?)
    })
}

/// Reads `id` once from `store`, returning its recorded promisor [`GitId`] if
/// it is a [`GitPromisorRef`] matching `fmt`, or streaming it into `writer` as
/// a Git blob otherwise.
pub(crate) fn write_blob_or_promisor(
    writer: &super::objects::LooseWriter,
    store: &dyn ObjectStore,
    id: &ObjectId,
    fmt: pqvcs_kernel::git::ObjectFormat,
) -> Result<GitId, CliError> {
    let raw = store.get(id)?;
    if let Some(promisor_id) = try_decode_promisor_id(&raw, fmt)? {
        return Ok(promisor_id);
    }
    write_blob_from_encoded(writer, store, id, &raw)
}

/// Walks `tree_id` iteratively and collects all deferred [`GitPromisorRef`]
/// leaf entries whose `/`-separated path satisfies `include_path`, descending
/// only into subdirectories whose path satisfies `visit_dir`.
///
/// Each unique leaf [`ObjectId`] is probed at most once per walk.
pub fn collect_promisor_entries_in_tree<F, D>(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    include_path: F,
    visit_dir: D,
) -> Result<Vec<PromisorEntry>, CliError>
where
    F: Fn(&[u8]) -> bool,
    D: Fn(&[u8]) -> bool,
{
    let mut out = Vec::new();
    let mut seen_leaves: HashMap<ObjectId, Option<GitPromisorRef>> = HashMap::new();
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
                    if visit_dir(&path) {
                        stack.push((path, entry.target.clone()));
                    }
                }
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                    if !include_path(&path) {
                        continue;
                    }
                    let promisor = if let Some(cached) = seen_leaves.get(&entry.target) {
                        cached.clone()
                    } else {
                        let loaded = try_load_promisor_ref(store, &entry.target)?;
                        seen_leaves.insert(entry.target.clone(), loaded.clone());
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
/// smudges and stores them in `store`, and returns a map from each
/// [`GitPromisorRef`] target [`ObjectId`] to its materialized [`ObjectId`].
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
) -> Result<HashMap<ObjectId, ObjectId>, CliError> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }

    let mut reader = CatFile::start_without_replacements_guarded(git, cfg)?;
    let mut local_blobs: HashMap<GitId, Vec<u8>> = HashMap::new();
    let mut missing_oids: Vec<GitId> = Vec::new();
    for entry in entries {
        if local_blobs.contains_key(&entry.promisor.id) {
            continue;
        }
        if let Some(bytes) = reader.try_read_local(&entry.promisor.id, GitObjectType::Blob)? {
            local_blobs.insert(entry.promisor.id.clone(), bytes);
        } else {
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
    let mut replacements: HashMap<ObjectId, ObjectId> = HashMap::with_capacity(entries.len());
    let mut pending_smudge: Vec<(&PromisorEntry, &[u8])> = Vec::new();

    for entry in entries {
        if replacements.contains_key(&entry.target) {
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
                replacements.insert(entry.target.clone(), blob_id);
            }
            EntryKind::File | EntryKind::Executable => {
                let attrs_for_path = attrs.for_path(&entry.path)?;
                if convert::asks_git(&attrs_for_path) {
                    pending_smudge.push((entry, raw_blob.as_slice()));
                } else {
                    match convert::smudge(&attrs_for_path, cfg, raw_blob)? {
                        Smudged::Bytes(bytes) => {
                            let id = store_file(store, hash_alg, &bytes, &params)?;
                            replacements.insert(entry.target.clone(), id);
                        }
                        Smudged::AskGit => {
                            pending_smudge.push((entry, raw_blob.as_slice()));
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
            .map(|(entry, _)| (entry.path.as_slice(), &entry.promisor.id))
            .collect();
        let smudged_bytes =
            convert::smudge_batch_with_attributes(git, &mut scratch, &attrs, &items)?;
        for ((entry, _), bytes) in pending_smudge.into_iter().zip(smudged_bytes) {
            let id = store_file(store, hash_alg, &bytes, &params)?;
            replacements.insert(entry.target.clone(), id);
        }
    }

    Ok(replacements)
}

/// Rewrites `tree_id` by substituting any leaf entry target found in
/// `replacements`, writing modified `Tree` objects into `store`.
pub fn rewrite_tree_with_replacements(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    replacements: &HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    if replacements.is_empty() {
        return Ok(tree_id.clone());
    }
    rewrite_tree_inner(store, tree_id, replacements)
}

fn rewrite_tree_inner(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    replacements: &HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    let raw = store.get(tree_id)?;
    let tree = Tree::decode(&raw).map_err(KernelError::from)?;
    let mut changed = false;
    let mut next_entries = Vec::with_capacity(tree.entries().len());
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Directory => {
                let next_sub = rewrite_tree_inner(store, &entry.target, replacements)?;
                if next_sub != entry.target {
                    changed = true;
                }
                next_entries.push(TreeEntry {
                    name: entry.name.clone(),
                    kind: EntryKind::Directory,
                    target: next_sub,
                });
            }
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                if let Some(replacement) = replacements.get(&entry.target) {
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
