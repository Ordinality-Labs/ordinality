//! Tree planning for read-only-store materialization with submodule guards and
//! [`NameFolding`] clash filtering.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::checkout::{clash_losers, split_last};
use crate::wc::portable::{fold_key, NameFolding};
use crate::wc::state::Entry;
use crate::wc::tree::{join, TreeBudget, TreeCache};

/// Planned disk operations for [`super::materialize_tree_diff`].
pub(super) struct DiffPlan {
    pub(super) removals: Vec<Vec<u8>>,
    pub(super) writes: Vec<(Vec<u8>, Entry)>,
}

/// Computes all writable entries for [`super::materialize_tree_full`], skipping
/// submodules and per-directory [`NameFolding`] clash losers.
pub(super) fn plan_tree_full(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    folding: NameFolding,
) -> Result<Vec<(Vec<u8>, Entry)>, CliError> {
    let mut cache = TreeCache::new(store);
    let mut budget = TreeBudget::default();
    let root = cache.load(tree_id)?;
    let mut writes = Vec::new();
    collect_full_tree(&mut cache, &mut budget, &root, b"", 0, folding, &mut writes)?;
    Ok(writes)
}

/// Computes removals and writes for [`super::materialize_tree_diff`], excluding
/// any path at or below an [`EntryKind::Submodule`] in either tree and applying
/// per-directory [`NameFolding`] clash filtering (including loser-to-winner
/// promotions and winner-to-loser demotions).
pub(super) fn plan_tree_diff(
    store: &dyn ObjectStore,
    from_tree: &ObjectId,
    to_tree: &ObjectId,
    folding: NameFolding,
) -> Result<DiffPlan, CliError> {
    let mut cache = TreeCache::new(store);
    let mut budget = TreeBudget::default();
    let from = cache.load(from_tree)?;
    let to = cache.load(to_tree)?;
    let mut plan = DiffPlan {
        removals: Vec::new(),
        writes: Vec::new(),
    };
    diff_trees_walk(
        &mut cache,
        &mut budget,
        Some(&from),
        Some(&to),
        b"",
        0,
        folding,
        false,
        false,
        &mut plan,
    )?;
    Ok(plan)
}

fn dir_clash_losers(tree: &Tree, folding: NameFolding) -> BTreeSet<usize> {
    if !folding.any() {
        return BTreeSet::new();
    }
    let names: Vec<&[u8]> = tree.entries().iter().map(|e| e.name.as_slice()).collect();
    clash_losers(&names, folding)
}

fn collect_full_tree(
    cache: &mut TreeCache<'_>,
    budget: &mut TreeBudget,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    writes: &mut Vec<(Vec<u8>, Entry)>,
) -> Result<(), CliError> {
    budget.enter(tree, prefix)?;
    let losers = dir_clash_losers(tree, folding);
    let to_prefetch: Vec<&ObjectId> = tree
        .entries()
        .iter()
        .enumerate()
        .filter(|(idx, e)| {
            !losers.contains(idx)
                && e.kind == EntryKind::Directory
                && !cache.is_inspected(&e.target)
        })
        .map(|(_, e)| &e.target)
        .collect();
    if !to_prefetch.is_empty() {
        cache.prefetch_objects(&to_prefetch);
    }
    let child_depth = depth.saturating_add(1);
    for (idx, entry) in tree.entries().iter().enumerate() {
        if losers.contains(&idx) || entry.kind == EntryKind::Submodule {
            continue;
        }
        let path = join(prefix, &entry.name);
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = cache.try_load(&entry.target)? {
                collect_full_tree(cache, budget, &sub, &path, child_depth, folding, writes)?;
            }
            continue;
        }
        writes.push((
            path,
            Entry {
                kind: entry.kind,
                target: entry.target.clone(),
            },
        ));
    }
    Ok(())
}

/// Returns whether `tree` contains any [`EntryKind::Submodule`] at any depth.
fn tree_contains_submodule(
    cache: &mut TreeCache<'_>,
    budget: &TreeBudget,
    tree: &Tree,
    depth: usize,
) -> Result<bool, CliError> {
    budget.check_depth(depth)?;
    let child_depth = depth.saturating_add(1);
    for entry in tree.entries() {
        if entry.kind == EntryKind::Submodule {
            return Ok(true);
        }
        if entry.kind == EntryKind::Directory
            && let Some(sub) = cache.try_load(&entry.target)?
            && tree_contains_submodule(cache, budget, &sub, child_depth)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn diff_trees_walk(
    cache: &mut TreeCache<'_>,
    budget: &mut TreeBudget,
    from: Option<&Tree>,
    to: Option<&Tree>,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    in_from_loser: bool,
    in_to_loser: bool,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    if in_from_loser && in_to_loser {
        return Ok(());
    }
    if let Some(t) = to {
        budget.enter(t, prefix)?;
    } else if let Some(f) = from {
        budget.enter(f, prefix)?;
    }

    let from_losers = if !in_from_loser {
        from.map(|t| dir_clash_losers(t, folding))
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    let to_losers = if !in_to_loser {
        to.map(|t| dir_clash_losers(t, folding)).unwrap_or_default()
    } else {
        BTreeSet::new()
    };

    prefetch_diff_directories(
        cache,
        from,
        to,
        &from_losers,
        &to_losers,
        in_from_loser,
        in_to_loser,
    );

    let child_depth = depth.saturating_add(1);
    let mut from_iter = from
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();
    let mut to_iter = to
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();

    loop {
        match (from_iter.peek(), to_iter.peek()) {
            (Some(&(fi, from_e)), Some(&(ti, to_e))) => match from_e.name.cmp(&to_e.name) {
                Ordering::Less => {
                    from_iter.next();
                    handle_removed_entry(
                        cache,
                        budget,
                        from_e,
                        prefix,
                        child_depth,
                        folding,
                        in_from_loser || from_losers.contains(&fi),
                        plan,
                    )?;
                }
                Ordering::Greater => {
                    to_iter.next();
                    handle_added_entry(
                        cache,
                        budget,
                        to_e,
                        prefix,
                        child_depth,
                        folding,
                        in_to_loser || to_losers.contains(&ti),
                        plan,
                    )?;
                }
                Ordering::Equal => {
                    from_iter.next();
                    to_iter.next();
                    handle_matched_entry(
                        cache,
                        budget,
                        from_e,
                        to_e,
                        prefix,
                        child_depth,
                        folding,
                        in_from_loser || from_losers.contains(&fi),
                        in_to_loser || to_losers.contains(&ti),
                        plan,
                    )?;
                }
            },
            (Some(&(fi, from_e)), None) => {
                from_iter.next();
                handle_removed_entry(
                    cache,
                    budget,
                    from_e,
                    prefix,
                    child_depth,
                    folding,
                    in_from_loser || from_losers.contains(&fi),
                    plan,
                )?;
            }
            (None, Some(&(ti, to_e))) => {
                to_iter.next();
                handle_added_entry(
                    cache,
                    budget,
                    to_e,
                    prefix,
                    child_depth,
                    folding,
                    in_to_loser || to_losers.contains(&ti),
                    plan,
                )?;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

fn prefetch_diff_directories(
    cache: &mut TreeCache<'_>,
    from: Option<&Tree>,
    to: Option<&Tree>,
    from_losers: &BTreeSet<usize>,
    to_losers: &BTreeSet<usize>,
    in_from_loser: bool,
    in_to_loser: bool,
) {
    let mut to_prefetch: Vec<&ObjectId> = Vec::new();
    let mut from_iter = from
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();
    let mut to_iter = to
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();

    loop {
        match (from_iter.peek(), to_iter.peek()) {
            (Some(&(fi, from_e)), Some(&(ti, to_e))) => match from_e.name.cmp(&to_e.name) {
                Ordering::Less => {
                    from_iter.next();
                    let from_is_loser = in_from_loser || from_losers.contains(&fi);
                    if !from_is_loser
                        && from_e.kind == EntryKind::Directory
                        && !cache.is_inspected(&from_e.target)
                    {
                        to_prefetch.push(&from_e.target);
                    }
                }
                Ordering::Greater => {
                    to_iter.next();
                    let to_is_loser = in_to_loser || to_losers.contains(&ti);
                    if !to_is_loser
                        && to_e.kind == EntryKind::Directory
                        && !cache.is_inspected(&to_e.target)
                    {
                        to_prefetch.push(&to_e.target);
                    }
                }
                Ordering::Equal => {
                    from_iter.next();
                    to_iter.next();
                    if from_e.kind == EntryKind::Submodule || to_e.kind == EntryKind::Submodule {
                        continue;
                    }
                    let from_is_loser = in_from_loser || from_losers.contains(&fi);
                    let to_is_loser = in_to_loser || to_losers.contains(&ti);
                    match (from_is_loser, to_is_loser) {
                        (true, true) => {}
                        (true, false) => {
                            if to_e.kind == EntryKind::Directory
                                && !cache.is_inspected(&to_e.target)
                            {
                                to_prefetch.push(&to_e.target);
                            }
                        }
                        (false, true) => {
                            if from_e.kind == EntryKind::Directory
                                && !cache.is_inspected(&from_e.target)
                            {
                                to_prefetch.push(&from_e.target);
                            }
                        }
                        (false, false) => {
                            if from_e.kind == to_e.kind && from_e.target == to_e.target {
                                continue;
                            }
                            if from_e.kind == EntryKind::Directory
                                && !cache.is_inspected(&from_e.target)
                            {
                                to_prefetch.push(&from_e.target);
                            }
                            if to_e.kind == EntryKind::Directory
                                && to_e.target != from_e.target
                                && !cache.is_inspected(&to_e.target)
                            {
                                to_prefetch.push(&to_e.target);
                            }
                        }
                    }
                }
            },
            (Some(&(fi, from_e)), None) => {
                from_iter.next();
                let from_is_loser = in_from_loser || from_losers.contains(&fi);
                if !from_is_loser
                    && from_e.kind == EntryKind::Directory
                    && !cache.is_inspected(&from_e.target)
                {
                    to_prefetch.push(&from_e.target);
                }
            }
            (None, Some(&(ti, to_e))) => {
                to_iter.next();
                let to_is_loser = in_to_loser || to_losers.contains(&ti);
                if !to_is_loser
                    && to_e.kind == EntryKind::Directory
                    && !cache.is_inspected(&to_e.target)
                {
                    to_prefetch.push(&to_e.target);
                }
            }
            (None, None) => break,
        }
    }
    if !to_prefetch.is_empty() {
        cache.prefetch_objects(&to_prefetch);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_removed_entry(
    cache: &mut TreeCache<'_>,
    budget: &mut TreeBudget,
    from_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    from_is_loser: bool,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    if from_e.kind == EntryKind::Submodule || from_is_loser {
        return Ok(());
    }
    let path = join(prefix, &from_e.name);
    if from_e.kind == EntryKind::Directory
        && let Some(from_sub) = cache.try_load(&from_e.target)?
    {
        return diff_trees_walk(
            cache,
            budget,
            Some(&from_sub),
            None,
            &path,
            child_depth,
            folding,
            false,
            true,
            plan,
        );
    }
    plan.removals.push(path);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_added_entry(
    cache: &mut TreeCache<'_>,
    budget: &mut TreeBudget,
    to_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    to_is_loser: bool,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    if to_e.kind == EntryKind::Submodule || to_is_loser {
        return Ok(());
    }
    let path = join(prefix, &to_e.name);
    if to_e.kind == EntryKind::Directory {
        if let Some(to_sub) = cache.try_load(&to_e.target)? {
            diff_trees_walk(
                cache,
                budget,
                None,
                Some(&to_sub),
                &path,
                child_depth,
                folding,
                true,
                false,
                plan,
            )?;
        }
        return Ok(());
    }
    plan.writes.push((
        path,
        Entry {
            kind: to_e.kind,
            target: to_e.target.clone(),
        },
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_matched_entry(
    cache: &mut TreeCache<'_>,
    budget: &mut TreeBudget,
    from_e: &TreeEntry,
    to_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    from_is_loser: bool,
    to_is_loser: bool,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    // Submodule in either tree: leave disk untouched (Requirement 11.2).
    if from_e.kind == EntryKind::Submodule || to_e.kind == EntryKind::Submodule {
        return Ok(());
    }

    match (from_is_loser, to_is_loser) {
        (true, true) => return Ok(()),
        // Promoted from clash loser to winner: materialize `to_e` even if unchanged.
        (true, false) => {
            return handle_added_entry(
                cache,
                budget,
                to_e,
                prefix,
                child_depth,
                folding,
                false,
                plan,
            );
        }
        // Demoted from winner to clash loser: remove `from_e` so the new winner can take its place.
        (false, true) => {
            return handle_removed_entry(
                cache,
                budget,
                from_e,
                prefix,
                child_depth,
                folding,
                false,
                plan,
            );
        }
        (false, false) => {}
    }

    if from_e.kind == to_e.kind && from_e.target == to_e.target {
        return Ok(());
    }

    let path = join(prefix, &to_e.name);
    let from_sub = if from_e.kind == EntryKind::Directory {
        cache.try_load(&from_e.target)?
    } else {
        None
    };
    let to_sub = if to_e.kind == EntryKind::Directory {
        cache.try_load(&to_e.target)?
    } else {
        None
    };

    match (from_sub, to_sub) {
        (Some(f_sub), Some(t_sub)) => diff_trees_walk(
            cache,
            budget,
            Some(&f_sub),
            Some(&t_sub),
            &path,
            child_depth,
            folding,
            false,
            false,
            plan,
        ),
        (Some(f_sub), None) => {
            // Directory replaced by non-directory: remove non-submodule leaves
            // of the old directory, and only overwrite `path` if the old
            // directory does not contain a nested submodule checkout.
            diff_trees_walk(
                cache,
                budget,
                Some(&f_sub),
                None,
                &path,
                child_depth,
                folding,
                false,
                true,
                plan,
            )?;
            if !tree_contains_submodule(cache, budget, &f_sub, child_depth)? {
                plan.writes.push((
                    path,
                    Entry {
                        kind: to_e.kind,
                        target: to_e.target.clone(),
                    },
                ));
            }
            Ok(())
        }
        (None, Some(t_sub)) => {
            plan.removals.push(path.clone());
            diff_trees_walk(
                cache,
                budget,
                None,
                Some(&t_sub),
                &path,
                child_depth,
                folding,
                true,
                false,
                plan,
            )
        }
        (None, None) => {
            plan.writes.push((
                path,
                Entry {
                    kind: to_e.kind,
                    target: to_e.target.clone(),
                },
            ));
            Ok(())
        }
    }
}

pub(super) fn fold_path_components(rel: &[u8]) -> Vec<Vec<u8>> {
    rel.split(|&b| b == b'/').map(fold_key).collect()
}

/// Refuses a batch of writes if any symlink entry's case-folded path is a
/// proper ancestor of another entry in the same batch (e.g. `Ext` symlink +
/// `ext/canary.sh`).
pub(super) fn reject_case_colliding_symlink_ancestors(
    entries: &[(Vec<u8>, Entry)],
) -> Result<(), CliError> {
    let mut folded_symlinks: HashSet<Vec<Vec<u8>>> = HashSet::new();
    for (rel, entry) in entries {
        if entry.kind == EntryKind::Symlink {
            folded_symlinks.insert(fold_path_components(rel));
        }
    }
    if folded_symlinks.is_empty() {
        return Ok(());
    }
    for (rel, _) in entries {
        let (parent, _) = split_last(rel);
        if parent.is_empty() {
            continue;
        }
        let mut prefix = Vec::new();
        for comp in parent.split(|&b| b == b'/') {
            prefix.push(fold_key(comp));
            if folded_symlinks.contains(&prefix) {
                return Err(CliError::Bisect(format!(
                    "refusing to materialize '{}' through case-colliding symlink ancestor",
                    escape(rel)
                )));
            }
        }
    }
    Ok(())
}
