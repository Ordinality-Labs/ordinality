//! Single-path rename tracking for `ord log --follow <path>` and path matching helpers.

use std::collections::HashMap;

use pqvcs_cli_engine::commands::diff_core::{
    find_rename_source, is_regular_file, DEFAULT_RENAME_THRESHOLD,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::rev_order::ensure_change_cached;
use super::super::tree_path::{self, TreeEntry};
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

/// Per-revision active path information recorded by [`FollowTracker`].
#[derive(Debug, Clone)]
pub(super) struct FollowRevisionPaths {
    /// Active repository-relative path segments at this revision.
    pub(super) active_path: Vec<Vec<u8>>,
    /// Pre-rename parent path segments when this revision renamed the tracked file.
    pub(super) old_path: Option<Vec<Vec<u8>>>,
}

impl FollowRevisionPaths {
    /// Returns `/`-separated path filter bytes for `--patch`, `--stat`, and
    /// `--name-status` at this revision (including `old_path` on rename commits).
    pub(super) fn filter_paths(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(if self.old_path.is_some() { 2 } else { 1 });
        if let Some(old) = &self.old_path {
            out.push(old.join(&b'/'));
        }
        out.push(self.active_path.join(&b'/'));
        out
    }

    /// Returns the rename similarity threshold when this revision renamed the file.
    pub(super) fn find_renames(&self) -> Option<u8> {
        self.old_path.is_some().then_some(DEFAULT_RENAME_THRESHOLD)
    }
}

/// Tracks the active path of a single file backward through revision history
/// across exact and fuzzy renames.
pub(super) struct FollowTracker {
    initial_path: Vec<Vec<u8>>,
    folding: NameFolding,
    threshold: u8,
    path_at: HashMap<ObjectId, Vec<Vec<u8>>>,
    rev_paths: HashMap<ObjectId, FollowRevisionPaths>,
}

impl FollowTracker {
    pub(super) fn new(initial_path: Vec<Vec<u8>>, folding: NameFolding) -> Self {
        Self {
            initial_path,
            folding,
            threshold: DEFAULT_RENAME_THRESHOLD,
            path_at: HashMap::new(),
            rev_paths: HashMap::new(),
        }
    }

    /// Propagates the active path of a skipped revision to its parents so
    /// intermediate excluded commits do not lose path continuity.
    pub(super) fn propagate_skipped(&mut self, id: &ObjectId, parents: &[ObjectId]) {
        if let Some(path) = self.path_at.get(id).cloned() {
            for parent_id in parents {
                self.path_at
                    .entry(parent_id.clone())
                    .or_insert_with(|| path.clone());
            }
        }
    }

    /// Visits `id` in newest-first topological order, checks whether `id`
    /// modified the tracked file relative to all parents, and propagates the
    /// active (or pre-rename) path to each parent.
    ///
    /// Returns `(matched, active_path)`.
    pub(super) fn visit_revision(
        &mut self,
        store: &dyn ObjectStore,
        tree_cache: &mut TreeCache<'_>,
        id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<(bool, Vec<Vec<u8>>), CliError> {
        let active_path = self
            .path_at
            .get(id)
            .cloned()
            .unwrap_or_else(|| self.initial_path.clone());
        let Some((tree, parents)) = changes
            .get(id)
            .map(|change| (change.tree.clone(), change.parents.clone()))
        else {
            return Ok((false, active_path));
        };

        let here = tree_path::lookup_cached(tree_cache, &tree, &active_path, self.folding)?;
        if parents.is_empty() {
            let matched = here.is_some();
            self.rev_paths.insert(
                id.clone(),
                FollowRevisionPaths {
                    active_path: active_path.clone(),
                    old_path: None,
                },
            );
            return Ok((matched, active_path));
        }

        let mut matched = true;
        let mut detected_old_path: Option<Vec<Vec<u8>>> = None;

        for parent_id in &parents {
            ensure_change_cached(store, parent_id, changes)?;
            let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
                continue;
            };
            let before =
                tree_path::lookup_cached(tree_cache, &parent_tree, &active_path, self.folding)?;
            if here == before {
                matched = false;
                self.path_at
                    .entry(parent_id.clone())
                    .or_insert_with(|| active_path.clone());
            } else if before.is_none()
                && let Some((kind, blob_id)) = &here
                && is_regular_file(*kind)
            {
                if let Some(rm) = find_rename_source(
                    store,
                    tree_cache,
                    &parent_tree,
                    &tree,
                    blob_id,
                    self.threshold,
                )? {
                    if detected_old_path.is_none() {
                        detected_old_path = Some(rm.old_names.clone());
                    }
                    self.path_at
                        .entry(parent_id.clone())
                        .or_insert(rm.old_names);
                } else {
                    self.path_at
                        .entry(parent_id.clone())
                        .or_insert_with(|| active_path.clone());
                }
            } else {
                self.path_at
                    .entry(parent_id.clone())
                    .or_insert_with(|| active_path.clone());
            }
        }

        self.rev_paths.insert(
            id.clone(),
            FollowRevisionPaths {
                active_path: active_path.clone(),
                old_path: detected_old_path,
            },
        );
        Ok((matched, active_path))
    }

    pub(super) fn get(&self, id: &ObjectId) -> Option<&FollowRevisionPaths> {
        self.rev_paths.get(id)
    }

    pub(super) fn into_map(self) -> HashMap<ObjectId, FollowRevisionPaths> {
        self.rev_paths
    }
}

/// Whether `id` changed at least one path in `paths` relative to every parent.
pub(super) fn matches_paths(
    repo: &Repo,
    store: &impl ObjectStore,
    id: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    changes: &mut HashMap<ObjectId, Change>,
    path_cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<bool, CliError> {
    let Some((tree, parents)) = changes
        .get(id)
        .map(|change| (change.tree.clone(), change.parents.clone()))
    else {
        return Ok(false);
    };
    let here = cached_lookup_paths(repo, &tree, paths, path_cache)?;
    if parents.is_empty() {
        return Ok(here.iter().any(Option::is_some));
    }
    for parent_id in &parents {
        ensure_change_cached(store, parent_id, changes)?;
        let Some(parent_tree) = changes.get(parent_id).map(|p| p.tree.clone()) else {
            continue;
        };
        let before = cached_lookup_paths(repo, &parent_tree, paths, path_cache)?;
        if !here.iter().zip(&before).any(|(h, b)| h != b) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Looks up every requested path in `root`, caching results by tree ID.
fn cached_lookup_paths(
    repo: &Repo,
    root: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<Vec<TreeEntry>, CliError> {
    if let Some(entries) = cache.get(root) {
        return Ok(entries.clone());
    }
    let entries: Vec<TreeEntry> = paths
        .iter()
        .map(|names| tree_path::lookup(repo, root, names))
        .collect::<Result<_, _>>()?;
    cache.insert(root.clone(), entries.clone());
    Ok(entries)
}
