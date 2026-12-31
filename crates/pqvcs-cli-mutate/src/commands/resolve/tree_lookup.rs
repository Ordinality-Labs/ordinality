//! Targeted [`TreeCache`] lookup and conflict enumeration helpers for `ord resolve`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::display::escape;
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::{join, CachedTrees, TreeBudget, TreeCache};

use super::super::save::paths_for_repo;
use super::super::RunContext;

/// Opens a [`TreeCache`] over `store`, reusing any in-memory `cached_trees`
/// from a prior phase and seeding persisted local stats / conflict summaries
/// from `.ord/tree-stats.cache` when `root_tree` is not yet cached.
pub(super) fn open_tree_cache_for_root<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    root_tree: &ObjectId,
    cached_trees: Option<CachedTrees>,
) -> TreeCache<'a> {
    let mut cache = match cached_trees {
        Some(cached) => TreeCache::with_cached_trees(store, cached),
        None => TreeCache::new(store),
    };
    if cache.cached_root_stats(root_tree).is_none() {
        cache.load_local_stats(repo);
    }
    cache
}

/// Opens a [`TreeCache`] over `store` seeded from `.ord/tree-stats.cache`.
pub(super) fn open_tree_cache<'a>(repo: &Repo, store: &'a dyn ObjectStore) -> TreeCache<'a> {
    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    cache
}

/// Enumerates all [`EntryKind::Conflict`] paths under `root` in deterministic
/// byte-sorted order (matching `BTreeMap` key order) while skipping cached
/// clean subtrees via [`TreeCache::collect_conflict_paths`].
pub(super) fn collect_all_conflict_paths(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut paths = Vec::new();
    let mut budget = TreeBudget::default();
    cache.collect_conflict_paths(root, b"", 0, &mut budget, &mut paths)?;
    paths.sort();
    Ok(paths)
}

/// Builds a [`CliError::NotConflicted`] error by lazily enumerating conflicted
/// paths under `root` only on the error path.
pub(super) fn not_conflicted_error_in_tree(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    path: &[u8],
) -> Result<CliError, CliError> {
    let conflicted = collect_all_conflict_paths(cache, root)?
        .into_iter()
        .map(|p| escape(&p))
        .collect();
    Ok(CliError::NotConflicted {
        path: escape(path),
        conflicted,
    })
}

/// Resolves `req_path` to its canonical conflicted `(path, Entry)` in `root`
/// using O(depth) targeted [`TreeCache::entry_at`] lookup first, falling back
/// to folded component traversal when `folding.any()` is true, and lazily
/// enumerating conflicts only when returning [`CliError::NotConflicted`].
pub(super) fn resolve_conflict_path_in_tree(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    req_path: &[u8],
    folding: NameFolding,
) -> Result<(Vec<u8>, Entry), CliError> {
    if let Some(entry) = cache.entry_at(root, req_path)?
        && entry.kind == EntryKind::Conflict
    {
        return Ok((req_path.to_vec(), entry));
    }

    if folding.any() && !req_path.is_empty() {
        let components: Vec<&[u8]> = req_path.split(|&b| b == b'/').collect();
        let mut matches = Vec::new();
        let budget = TreeBudget::default();
        collect_folded_conflict_matches(
            cache,
            root,
            &components,
            0,
            b"",
            folding,
            &budget,
            &mut matches,
        )?;
        match matches.len() {
            1 => {
                if let Some(only) = matches.into_iter().next() {
                    return Ok(only);
                }
            }
            0 => {}
            _ => {
                return Err(CliError::AmbiguousPath(req_path.to_vec()));
            }
        }
    }

    Err(not_conflicted_error_in_tree(cache, root, req_path)?)
}

#[allow(clippy::too_many_arguments)]
fn collect_folded_conflict_matches(
    cache: &mut TreeCache<'_>,
    tree_id: &ObjectId,
    components: &[&[u8]],
    depth: usize,
    prefix: &[u8],
    folding: NameFolding,
    budget: &TreeBudget,
    matches: &mut Vec<(Vec<u8>, Entry)>,
) -> Result<(), CliError> {
    budget.check_depth(depth)?;
    let Some(&comp) = components.get(depth) else {
        return Ok(());
    };
    let is_last = depth.saturating_add(1) == components.len();
    let tree = if depth == 0 {
        cache.load(tree_id)?
    } else {
        let Some(tree) = cache.try_load(tree_id)? else {
            return Ok(());
        };
        tree
    };
    let want_key = folding.key(comp);
    let next_depth = depth.saturating_add(1);
    for entry in tree.entries() {
        if folding.key(&entry.name) != want_key {
            continue;
        }
        let path = join(prefix, &entry.name);
        if is_last {
            if entry.kind == EntryKind::Conflict {
                matches.push((
                    path,
                    Entry {
                        kind: entry.kind,
                        target: entry.target.clone(),
                    },
                ));
                if matches.len() > 1 {
                    return Ok(());
                }
            }
        } else if entry.kind == EntryKind::Directory {
            collect_folded_conflict_matches(
                cache,
                &entry.target,
                components,
                next_depth,
                &path,
                folding,
                budget,
                matches,
            )?;
            if matches.len() > 1 {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Resolves either `--all` conflicts or deduplicated explicit `paths` in `root`
/// into `(canonical_path, Entry)` pairs.
pub(super) fn resolve_target_conflicts(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    all: bool,
    paths: &[Vec<u8>],
    folding: NameFolding,
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    if all {
        let conflict_paths = collect_all_conflict_paths(cache, root)?;
        if conflict_paths.is_empty() {
            return Err(CliError::Resolve(
                "there are no conflicted paths to resolve".to_owned(),
            ));
        }
        let mut out = Vec::with_capacity(conflict_paths.len());
        for path in conflict_paths {
            if let Some(entry) = cache.entry_at(root, &path)?
                && entry.kind == EntryKind::Conflict
            {
                out.push((path, entry));
            }
        }
        return Ok(out);
    }

    let mut out = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for req in paths {
        let (resolved, entry) = resolve_conflict_path_in_tree(cache, root, req, folding)?;
        if seen.insert(resolved.clone()) {
            out.push((resolved, entry));
        }
    }
    Ok(out)
}

/// Resolves optional `raw_paths` for list/interactive modes where an empty
/// conflict set in `root` should be reported as "no conflicts" instead of
/// `CliError::NotConflicted`.
pub(super) fn resolve_optional_list_conflicts(
    repo: &Repo,
    ctx: &RunContext,
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    raw_paths: &[PathBuf],
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    if raw_paths.is_empty() {
        let conflict_paths = collect_all_conflict_paths(cache, root)?;
        let mut out = Vec::with_capacity(conflict_paths.len());
        for path in conflict_paths {
            if let Some(entry) = cache.entry_at(root, &path)?
                && entry.kind == EntryKind::Conflict
            {
                out.push((path, entry));
            }
        }
        return Ok(out);
    }

    let paths = paths_for_repo(repo, ctx.work_dir(), raw_paths)?;
    let folding = repo.config().name_folding();
    let mut out = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for req in &paths {
        match resolve_conflict_path_in_tree(cache, root, req, folding) {
            Ok((resolved, entry)) => {
                if seen.insert(resolved.clone()) {
                    out.push((resolved, entry));
                }
            }
            Err(CliError::NotConflicted { ref conflicted, .. }) if conflicted.is_empty() => {
                return Ok(Vec::new());
            }
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

pub(super) fn verify_expected_conflict(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    path: &[u8],
    expected_conflict_id: &ObjectId,
) -> Result<Entry, CliError> {
    match cache.entry_at(root, path)? {
        Some(entry) if entry.kind == EntryKind::Conflict => {
            if &entry.target != expected_conflict_id {
                return Err(CliError::Resolve(format!(
                    "cannot commit resolution for {}: conflict changed while waiting for input; run 'ord resolve --list' and retry",
                    escape(path)
                )));
            }
            Ok(entry)
        }
        _ => Err(CliError::Resolve(format!(
            "cannot commit resolution for {}: conflict was already resolved or modified by another command; run 'ord status' to inspect the working copy",
            escape(path)
        ))),
    }
}
