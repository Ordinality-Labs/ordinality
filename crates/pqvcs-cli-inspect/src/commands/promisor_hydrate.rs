//! Read-only on-demand hydration helpers for deferred [`GitPromisorRef`]
//! objects in `ord diff`, `ord blame` (`ord file annotate`), and `ord file show`.

use std::collections::{HashMap, HashSet, VecDeque};

use pqvcs_cli_engine::commands::diff_core::PlannedDiffEntry;
use pqvcs_cli_git::git::config::{find_and_read_read_only, FoundGitConfig};
use pqvcs_cli_git::git::promisor::{
    hydrate_promisor_entries, try_load_promisor_ref, PromisorEntry,
};
use pqvcs_kernel::encoding::Canonical;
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
    entries: &[PromisorEntry],
) -> Result<HashMap<ObjectId, ObjectId>, CliError> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }
    match find_and_read_read_only(repo)? {
        FoundGitConfig::Ready(git, cfg) => {
            hydrate_promisor_entries(repo, overlay, &git, &cfg, None, entries)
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

/// Batch-hydrates any deferred [`GitPromisorRef`] targets referenced by
/// `planned` into `overlay` and rewrites the entries in place to point to the
/// hydrated blob/manifest IDs.
pub(crate) fn hydrate_planned_diffs(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
    planned: &mut [PlannedDiffEntry],
) -> Result<(), CliError> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for item in planned.iter() {
        for side in [&item.before, &item.after] {
            let Some(entry) = side else {
                continue;
            };
            if !matches!(
                entry.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink
            ) {
                continue;
            }
            if !seen.insert(entry.target.clone()) {
                continue;
            }
            if let Some(promisor) = try_load_promisor_ref(overlay, &entry.target)? {
                entries.push(PromisorEntry {
                    path: item.path.clone(),
                    kind: entry.kind,
                    target: entry.target.clone(),
                    promisor,
                });
            }
        }
    }
    if entries.is_empty() {
        return Ok(());
    }
    let hydrated = hydrate_entries_read_only(repo, overlay, &entries)?;
    for item in planned.iter_mut() {
        if let Some(before) = &mut item.before
            && let Some(new_id) = hydrated.get(&before.target)
        {
            before.target = new_id.clone();
        }
        if let Some(after) = &mut item.after
            && let Some(new_id) = hydrated.get(&after.target)
        {
            after.target = new_id.clone();
        }
    }
    Ok(())
}

/// Walks the revision history of `names` from `rev_id` and batch-hydrates any
/// deferred [`GitPromisorRef`] targets into `overlay`, returning a remap table
/// suitable for [`RemappingStore`].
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
    let mut entries: Vec<PromisorEntry> = Vec::new();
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
            entries.push(PromisorEntry {
                path: path_bytes.clone(),
                kind,
                target,
                promisor,
            });
        }
        for parent in &change.parents {
            if visited_revs.insert(parent.clone()) {
                queue.push_back(parent.clone());
            }
        }
    }

    hydrate_entries_read_only(repo, overlay, &entries)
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
    let hydrated_id = hydrate_single_target(repo, overlay, &path, kind, target)?;
    Ok(pqvcs_kernel::chunk::open_file(overlay, &hydrated_id)?)
}

/// Hydrates a single target if it is a deferred [`GitPromisorRef`], returning
/// the hydrated [`ObjectId`] (or the original `target` when already local).
pub(crate) fn hydrate_single_target(
    repo: &Repo,
    overlay: &ScanOverlayStore<'_>,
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
    let hydrated = hydrate_entries_read_only(repo, overlay, std::slice::from_ref(&entry))?;
    Ok(hydrated
        .get(target)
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
