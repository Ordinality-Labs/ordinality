//! Read-only on-demand hydration helpers for deferred [`GitPromisorRef`]
//! objects in `ord diff`, `ord blame` (`ord file annotate`), and `ord file show`.

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_cli_engine::commands::diff_core::PlannedDiffEntry;
use pqvcs_cli_git::git::config::{find_and_read_read_only, FoundGitConfig};
use pqvcs_cli_git::git::promisor::{
    hydrate_promisor_entries, try_decode_promisor_ref, try_load_promisor_ref, PromisorEntry,
    PromisorEquivalence, PromisorKey,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitPromisorRef;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::repo::Repo;
use crate::tree_path;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::tree::TreeCache;

/// Read-only [`ObjectStore`] adapter that transparently redirects deferred
/// [`GitPromisorRef`] object IDs to their ephemerally hydrated blob/manifest IDs.
pub(crate) struct RemappingStore<'a, S: ObjectStore> {
    inner: &'a S,
    remap: HashMap<ObjectId, ObjectId>,
}

impl<'a, S: ObjectStore> RemappingStore<'a, S> {
    pub(crate) fn new(inner: &'a S, remap: HashMap<ObjectId, ObjectId>) -> Self {
        Self { inner, remap }
    }
}

impl<S: ObjectStore> ObjectStore for RemappingStore<'_, S> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let resolved = self.remap.get(id).unwrap_or(id);
        self.inner.get(resolved)
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let resolved = self.remap.get(id).unwrap_or(id);
        self.inner
            .get_if_prefix(resolved, prefix, max_uncompressed_len_hint)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        let resolved = self.remap.get(id).unwrap_or(id);
        self.inner.contains(resolved)
    }
}

fn hydrate_entries_read_only(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    tree_id: Option<&ObjectId>,
    entries: &[PromisorEntry],
) -> Result<HashMap<PromisorKey, ObjectId>, CliError> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }
    match find_and_read_read_only(repo)? {
        FoundGitConfig::Ready(git, cfg) => {
            hydrate_promisor_entries(repo, overlay, &git, &cfg, tree_id, entries)
        }
        FoundGitConfig::Unavailable(reason) => Err(CliError::Git {
            command: "fetch".to_owned(),
            status: None,
            stderr: format!(
                "cannot fetch {} deferred promisor object(s): Git is unavailable ({})",
                entries.len(),
                reason.0
            ),
        }),
    }
}

fn is_promisor_eligible(kind: EntryKind) -> bool {
    matches!(
        kind,
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
    )
}

fn classify_target(
    overlay: &ScanOverlayStore<'_>,
    target: &ObjectId,
    preload_blobs: bool,
    classified: &mut HashMap<ObjectId, Option<GitPromisorRef>>,
) -> Result<Option<GitPromisorRef>, CliError> {
    if let Some(cached) = classified.get(target) {
        return Ok(cached.clone());
    }
    let result = if preload_blobs && overlay.can_read_through_cache(target) {
        let encoded = overlay.get(target)?;
        try_decode_promisor_ref(&encoded)?
    } else {
        try_load_promisor_ref(overlay, target)?
    };
    classified.insert(target.clone(), result.clone());
    Ok(result)
}

/// Filters out unchanged promisor/hydrated entry pairs from `planned` and, when
/// `hydrate` is `true`, batch-hydrates any remaining deferred
/// [`GitPromisorRef`] targets into `overlay` against their owning revision
/// trees (`from_tree` for `before` entries, `to_tree` for `after` entries),
/// rewriting entries in place to point to the hydrated blob/manifest IDs.
///
/// Both stages share a single per-`ObjectId` classification pass. When
/// `hydrate` is `true` (`StatsOnly`, `FullPatch`, or external difftools),
/// eligible targets are read through `overlay.get` while `overlay`'s read cache
/// has headroom so subsequent diff reads reuse the cached bytes without
/// reopening backing files, falling back to lightweight prefix probing once the
/// read cache budget is exhausted. When `hydrate` is `false` (`MetadataOnly`),
/// only lightweight prefix probing is used and full blob payloads are never
/// loaded into memory.
pub(crate) fn filter_and_hydrate_planned_diffs(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    planned: &mut Vec<PlannedDiffEntry>,
    hydrate: bool,
) -> Result<(), CliError> {
    if planned.is_empty() {
        return Ok(());
    }

    let mut equiv =
        PromisorEquivalence::new(repo, overlay, from_tree.cloned(), Some(to_tree.clone()));
    let mut classified: HashMap<ObjectId, Option<GitPromisorRef>> = HashMap::new();
    let mut before_entries = Vec::new();
    let mut after_entries = Vec::new();
    let mut seen_before: HashSet<PromisorKey> = HashSet::new();
    let mut seen_after: HashSet<PromisorKey> = HashSet::new();
    let mut filtered = Vec::with_capacity(planned.len());

    for item in std::mem::take(planned) {
        let can_check_equiv = item.old_path.is_none()
            && matches!(
                (&item.before, &item.after),
                (Some(before), Some(after))
                    if before.kind == after.kind
                        && before.target != after.target
                        && is_promisor_eligible(before.kind)
            );

        if !hydrate && !can_check_equiv {
            filtered.push(item);
            continue;
        }

        let before_promisor = match &item.before {
            Some(before) if is_promisor_eligible(before.kind) => {
                classify_target(overlay, &before.target, hydrate, &mut classified)?
            }
            _ => None,
        };
        let after_promisor = match &item.after {
            Some(after) if is_promisor_eligible(after.kind) => {
                classify_target(overlay, &after.target, hydrate, &mut classified)?
            }
            _ => None,
        };

        if can_check_equiv
            && let (Some(before), Some(after)) = (&item.before, &item.after)
            && equiv.entries_equivalent_with_promisors(
                &item.path,
                before,
                before_promisor.as_ref(),
                after,
                after_promisor.as_ref(),
            )?
        {
            continue;
        }

        if hydrate {
            if let (Some(before), Some(promisor)) = (&item.before, before_promisor) {
                let before_path = item.old_path.as_deref().unwrap_or(&item.path);
                let key = PromisorKey {
                    path: before_path.to_vec(),
                    kind: before.kind,
                    target: before.target.clone(),
                };
                if seen_before.insert(key) {
                    before_entries.push(PromisorEntry {
                        path: before_path.to_vec(),
                        kind: before.kind,
                        target: before.target.clone(),
                        promisor,
                    });
                }
            }
            if let (Some(after), Some(promisor)) = (&item.after, after_promisor) {
                let key = PromisorKey {
                    path: item.path.clone(),
                    kind: after.kind,
                    target: after.target.clone(),
                };
                if seen_after.insert(key) {
                    after_entries.push(PromisorEntry {
                        path: item.path.clone(),
                        kind: after.kind,
                        target: after.target.clone(),
                        promisor,
                    });
                }
            }
        }

        filtered.push(item);
    }

    *planned = filtered;

    if !hydrate || (before_entries.is_empty() && after_entries.is_empty()) {
        return Ok(());
    }

    let hydrated_before = if before_entries.is_empty() {
        HashMap::new()
    } else {
        hydrate_entries_read_only(repo, overlay, from_tree, &before_entries)?
    };
    let hydrated_after = if after_entries.is_empty() {
        HashMap::new()
    } else {
        hydrate_entries_read_only(repo, overlay, Some(to_tree), &after_entries)?
    };

    for item in planned.iter_mut() {
        if let Some(before) = &mut item.before {
            let before_path = item.old_path.as_deref().unwrap_or(&item.path);
            let key = PromisorKey {
                path: before_path.to_vec(),
                kind: before.kind,
                target: before.target.clone(),
            };
            if let Some(new_id) = hydrated_before.get(&key) {
                before.target = new_id.clone();
            }
        }
        if let Some(after) = &mut item.after {
            let key = PromisorKey {
                path: item.path.clone(),
                kind: after.kind,
                target: after.target.clone(),
            };
            if let Some(new_id) = hydrated_after.get(&key) {
                after.target = new_id.clone();
            }
        }
    }
    Ok(())
}

/// Walks the revision history of `names` from `rev_id` and batch-hydrates any
/// deferred [`GitPromisorRef`] targets into `overlay` against each revision's
/// owning tree, returning a remap table suitable for [`RemappingStore`].
pub(crate) fn hydrate_blame_history(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    rev_id: &ObjectId,
    names: &[Vec<u8>],
) -> Result<HashMap<ObjectId, ObjectId>, CliError> {
    let folding = repo.config().name_folding();
    let mut tree_cache = TreeCache::new(overlay);
    let mut visited_revs: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    queue.push_back(rev_id.clone());
    visited_revs.insert(rev_id.clone());

    let mut seen_targets: HashSet<ObjectId> = HashSet::new();
    let mut by_tree: HashMap<ObjectId, Vec<PromisorEntry>> = HashMap::new();
    let mut tree_order: Vec<ObjectId> = Vec::new();
    let path_bytes = join_path_names(names);

    while let Some(cur_id) = queue.pop_front() {
        let Ok(raw) = overlay.get(&cur_id) else {
            continue;
        };
        let Ok(change) = Change::decode(&raw) else {
            continue;
        };
        if let Some((kind, target)) =
            tree_path::lookup_cached(&mut tree_cache, &change.tree, names, folding)?
            && matches!(kind, EntryKind::File | EntryKind::Executable)
            && seen_targets.insert(target.clone())
            && let Some(promisor) = try_load_promisor_ref(overlay, &target)?
        {
            let entry = PromisorEntry {
                path: path_bytes.clone(),
                kind,
                target,
                promisor,
            };
            let bucket = by_tree.entry(change.tree.clone()).or_insert_with(|| {
                tree_order.push(change.tree.clone());
                Vec::new()
            });
            bucket.push(entry);
        }
        for parent in &change.parents {
            if visited_revs.insert(parent.clone()) {
                queue.push_back(parent.clone());
            }
        }
    }

    let mut remap: HashMap<ObjectId, ObjectId> = HashMap::new();
    for tree_id in tree_order {
        let Some(entries) = by_tree.remove(&tree_id) else {
            continue;
        };
        let hydrated = hydrate_entries_read_only(repo, overlay, Some(&tree_id), &entries)?;
        for (key, new_id) in hydrated {
            remap.entry(key.target).or_insert(new_id);
        }
    }
    Ok(remap)
}

/// Walks the revision history of `names` from `rev_id`, batch-hydrates any
/// deferred [`GitPromisorRef`] targets into `overlay`, and returns a
/// [`RemappingStore`] ready for blame.
pub(crate) fn blame_store<'a, 'b>(
    repo: &Repo,
    overlay: &'a ScanOverlayStore<'b>,
    rev_id: &ObjectId,
    names: &[Vec<u8>],
) -> Result<RemappingStore<'a, ScanOverlayStore<'b>>, CliError> {
    let remap = hydrate_blame_history(repo, overlay, rev_id, names)?;
    Ok(RemappingStore::new(overlay, remap))
}

/// Validates that a `show` target is a readable file/symlink, hydrates it if it
/// is a deferred [`GitPromisorRef`], and returns a streaming [`pqvcs_kernel::chunk::FileReader`].
pub(crate) fn open_show_file<'a>(
    repo: &Repo,
    overlay: &'a ScanOverlayStore<'_>,
    tree_id: &ObjectId,
    names: &[Vec<u8>],
    kind: EntryKind,
    target: &ObjectId,
) -> Result<pqvcs_kernel::chunk::FileReader<'a>, CliError> {
    let path = join_path_names(names);
    if kind == EntryKind::Conflict {
        return Err(CliError::PathConflicted(path));
    }
    if !matches!(
        kind,
        EntryKind::File | EntryKind::Executable | EntryKind::Symlink
    ) {
        return Err(CliError::NotAFile(path));
    }
    let encoded = overlay.get(target)?;
    if let Some(promisor) = try_decode_promisor_ref(&encoded)? {
        let entry = PromisorEntry {
            path,
            kind,
            target: target.clone(),
            promisor,
        };
        let key = entry.key();
        let hydrated =
            hydrate_entries_read_only(repo, overlay, Some(tree_id), std::slice::from_ref(&entry))?;
        let hydrated_id = hydrated
            .get(&key)
            .cloned()
            .unwrap_or_else(|| target.clone());
        return Ok(pqvcs_kernel::chunk::open_file(overlay, &hydrated_id)?);
    }
    Ok(pqvcs_kernel::chunk::open_file_from_encoded(
        overlay, target, encoded,
    )?)
}

/// Hydrates a single target if it is a deferred [`GitPromisorRef`], returning
/// the hydrated [`ObjectId`] (or the original `target` when already local).
pub(crate) fn hydrate_single_target(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    tree_id: Option<&ObjectId>,
    path: &[u8],
    kind: EntryKind,
    target: &ObjectId,
) -> Result<ObjectId, CliError> {
    let Some(promisor) = try_load_promisor_ref(overlay, target)? else {
        return Ok(target.clone());
    };
    let entry = PromisorEntry {
        path: path.to_vec(),
        kind,
        target: target.clone(),
        promisor,
    };
    let key = entry.key();
    let hydrated = hydrate_entries_read_only(repo, overlay, tree_id, std::slice::from_ref(&entry))?;
    Ok(hydrated
        .get(&key)
        .cloned()
        .unwrap_or_else(|| target.clone()))
}

fn join_path_names(names: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, part) in names.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests;
