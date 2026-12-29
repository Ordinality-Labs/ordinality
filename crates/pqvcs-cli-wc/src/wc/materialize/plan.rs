//! Tree planning for read-only-store materialization with submodule guards and
//! [`NameFolding`] clash filtering.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::checkout::{clash_losers, split_last};
use crate::wc::portable::{fold_key, NameFolding};
use crate::wc::state::Entry;
use crate::wc::tree::{join, TreeBudget, TreeCache};

/// Which tree side is being traversed or scanned for submodules.
#[derive(Clone, Copy)]
enum TreeSide {
    From,
    To,
}

/// Shared traversal state for materialization planning.
struct PlanCtx<'a> {
    cache: TreeCache<'a>,
    from_budget: TreeBudget,
    to_budget: TreeBudget,
    from_submodule_budget: TreeBudget,
    to_submodule_budget: TreeBudget,
    /// Memoized results of whether a directory [`Tree`] contains any
    /// [`EntryKind::Submodule`] at any depth.
    submodule_memo: HashMap<ObjectId, bool>,
}

impl<'a> PlanCtx<'a> {
    fn new(store: &'a dyn ObjectStore) -> Self {
        Self {
            cache: TreeCache::new(store),
            from_budget: TreeBudget::default(),
            to_budget: TreeBudget::default(),
            from_submodule_budget: TreeBudget::default(),
            to_submodule_budget: TreeBudget::default(),
            submodule_memo: HashMap::new(),
        }
    }

    fn submodule_budget_mut(&mut self, side: TreeSide) -> &mut TreeBudget {
        match side {
            TreeSide::From => &mut self.from_submodule_budget,
            TreeSide::To => &mut self.to_submodule_budget,
        }
    }
}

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
    let mut ctx = PlanCtx::new(store);
    let root = ctx.cache.load(tree_id)?;
    let mut writes = Vec::new();
    collect_full_tree(&mut ctx, &root, b"", 0, folding, &mut writes)?;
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
    let mut ctx = PlanCtx::new(store);
    let from = ctx.cache.load(from_tree)?;
    let to = ctx.cache.load(to_tree)?;
    let mut plan = DiffPlan {
        removals: Vec::new(),
        writes: Vec::new(),
    };
    diff_trees_walk(
        &mut ctx,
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

fn dir_clash_losers(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
) -> Result<BTreeSet<usize>, CliError> {
    let entries = tree.entries();
    if !folding.any() || entries.len() < 2 {
        return Ok(BTreeSet::new());
    }
    if !entries
        .iter()
        .any(|e| matches!(e.kind, EntryKind::Submodule | EntryKind::Directory))
    {
        let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_slice()).collect();
        return Ok(clash_losers(&names, folding));
    }

    // Group indices by folded key, preserving deterministic byte order within
    // each group (`Tree::entries` is sorted by raw name bytes, but we sort
    // explicitly as a defensive invariant).
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| {
        (
            entries
                .get(i)
                .map(|e| e.name.as_slice())
                .unwrap_or_default(),
            i,
        )
    });

    let mut groups: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for idx in order {
        let name = entries
            .get(idx)
            .map(|e| e.name.as_slice())
            .unwrap_or_default();
        groups.entry(folding.key(name)).or_default().push(idx);
    }

    let child_depth = depth.saturating_add(1);
    let mut losers = BTreeSet::new();
    for group in groups.into_values() {
        if group.len() < 2 {
            continue;
        }
        let winner = pick_clash_winner(ctx, side, entries, &group, prefix, child_depth)?;
        for idx in group {
            if idx != winner {
                losers.insert(idx);
            }
        }
    }
    Ok(losers)
}

/// Picks the winning entry index from a byte-ordered clash group of length >= 2.
///
/// Precedence (highest to lowest):
/// 1. `EntryKind::Submodule`
/// 2. `EntryKind::Directory` containing a nested submodule
/// 3. Any other entry
///
/// Within the same tier, the earliest entry in byte order wins.
/// Evaluated lazily so the byte-order first directory (`group[0]`) is not
/// loaded before directory prefetching unless a later candidate actually
/// contains a submodule.
fn pick_clash_winner(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    entries: &[TreeEntry],
    group: &[usize],
    prefix: &[u8],
    child_depth: usize,
) -> Result<usize, CliError> {
    let Some((&first_idx, rest)) = group.split_first() else {
        return Ok(0);
    };
    let Some(first_entry) = entries.get(first_idx) else {
        return Ok(first_idx);
    };
    if first_entry.kind == EntryKind::Submodule {
        return Ok(first_idx);
    }

    // Tier 0: earliest direct submodule in the remaining candidates.
    for &idx in rest {
        if entries
            .get(idx)
            .is_some_and(|e| e.kind == EntryKind::Submodule)
        {
            return Ok(idx);
        }
    }

    // Tier 1: check remaining directory candidates for nested submodules first.
    let mut later_nested_winner: Option<usize> = None;
    for &idx in rest {
        if let Some(entry) = entries.get(idx)
            && entry.kind == EntryKind::Directory
            && entry_contains_submodule(ctx, side, entry, prefix, child_depth)?
        {
            later_nested_winner = Some(idx);
            break;
        }
    }

    let Some(later_idx) = later_nested_winner else {
        // No later candidate is a submodule or contains one; byte-order first
        // wins without needing to inspect `first_entry`.
        return Ok(first_idx);
    };

    // Only inspect `first_entry` if a later candidate actually contains a
    // submodule; if `first_entry` also contains one, byte order keeps it first.
    if first_entry.kind == EntryKind::Directory
        && entry_contains_submodule(ctx, side, first_entry, prefix, child_depth)?
    {
        return Ok(first_idx);
    }
    Ok(later_idx)
}

fn collect_full_tree(
    ctx: &mut PlanCtx<'_>,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    writes: &mut Vec<(Vec<u8>, Entry)>,
) -> Result<(), CliError> {
    ctx.to_budget.enter(tree, prefix)?;
    let losers = dir_clash_losers(ctx, TreeSide::To, tree, prefix, depth, folding)?;
    let prefetch_ids: Vec<&ObjectId> = tree
        .entries()
        .iter()
        .enumerate()
        .filter(|(idx, entry)| entry.kind == EntryKind::Directory && !losers.contains(idx))
        .map(|(_, entry)| &entry.target)
        .collect();
    ctx.cache.prefetch_trees(&prefetch_ids);
    let child_depth = depth.saturating_add(1);
    for (idx, entry) in tree.entries().iter().enumerate() {
        if losers.contains(&idx) || entry.kind == EntryKind::Submodule {
            continue;
        }
        let path = join(prefix, &entry.name);
        if entry.kind == EntryKind::Directory {
            if let Some(sub) = ctx.cache.try_load(&entry.target)? {
                collect_full_tree(ctx, &sub, &path, child_depth, folding, writes)?;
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

/// Returns whether `entry` is a submodule or a directory containing any
/// [`EntryKind::Submodule`] at any depth, respecting [`TreeBudget`].
fn entry_contains_submodule(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    entry: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
) -> Result<bool, CliError> {
    if entry.kind == EntryKind::Submodule {
        return Ok(true);
    }
    if entry.kind != EntryKind::Directory {
        return Ok(false);
    }
    if let Some(&cached) = ctx.submodule_memo.get(&entry.target) {
        return Ok(cached);
    }
    let path = join(prefix, &entry.name);
    let Some(sub) = ctx.cache.try_load(&entry.target)? else {
        ctx.submodule_memo.insert(entry.target.clone(), false);
        return Ok(false);
    };
    let has = tree_contains_submodule(ctx, side, &entry.target, &sub, &path, child_depth)?;
    Ok(has)
}

/// Returns whether `tree` contains any [`EntryKind::Submodule`] at any depth,
/// enforcing [`TreeBudget`] depth and node limits and memoizing by [`ObjectId`].
fn tree_contains_submodule(
    ctx: &mut PlanCtx<'_>,
    side: TreeSide,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
) -> Result<bool, CliError> {
    if let Some(&cached) = ctx.submodule_memo.get(tree_id) {
        return Ok(cached);
    }
    ctx.submodule_budget_mut(side).enter_raw(
        depth,
        prefix.len(),
        tree.entries().iter().map(|entry| entry.name.len()),
    )?;
    let child_depth = depth.saturating_add(1);
    for entry in tree.entries() {
        if entry.kind == EntryKind::Submodule {
            ctx.submodule_memo.insert(tree_id.clone(), true);
            return Ok(true);
        }
        if entry.kind == EntryKind::Directory {
            if let Some(&cached) = ctx.submodule_memo.get(&entry.target) {
                if cached {
                    ctx.submodule_memo.insert(tree_id.clone(), true);
                    return Ok(true);
                }
                continue;
            }
            if let Some(sub) = ctx.cache.try_load(&entry.target)? {
                let child_path = join(prefix, &entry.name);
                if tree_contains_submodule(
                    ctx,
                    side,
                    &entry.target,
                    &sub,
                    &child_path,
                    child_depth,
                )? {
                    ctx.submodule_memo.insert(tree_id.clone(), true);
                    return Ok(true);
                }
            }
        }
    }
    ctx.submodule_memo.insert(tree_id.clone(), false);
    Ok(false)
}

/// Folded keys of submodules and submodule-containing directories that collide
/// across `from` and `to` under different exact spellings.
struct CrossTreeProtected {
    from: HashSet<Vec<u8>>,
    to: HashSet<Vec<u8>>,
}

/// Computes folded keys of submodules and submodule-containing directories in
/// `from` and `to` that collide across trees under different exact spellings.
fn cross_tree_protected_keys(
    ctx: &mut PlanCtx<'_>,
    from: Option<&Tree>,
    to: Option<&Tree>,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
) -> Result<CrossTreeProtected, CliError> {
    let (Some(from_tree), Some(to_tree)) = (from, to) else {
        return Ok(CrossTreeProtected {
            from: HashSet::new(),
            to: HashSet::new(),
        });
    };
    if !folding.any() {
        return Ok(CrossTreeProtected {
            from: HashSet::new(),
            to: HashSet::new(),
        });
    }

    let mut from_by_key: HashMap<Vec<u8>, Vec<&TreeEntry>> = HashMap::new();
    for entry in from_tree.entries() {
        from_by_key
            .entry(folding.key(&entry.name))
            .or_default()
            .push(entry);
    }
    let mut to_by_key: HashMap<Vec<u8>, Vec<&TreeEntry>> = HashMap::new();
    for entry in to_tree.entries() {
        let key = folding.key(&entry.name);
        if from_by_key.contains_key(&key) {
            to_by_key.entry(key).or_default().push(entry);
        }
    }

    let mut from_protected = HashSet::new();
    let mut to_protected = HashSet::new();

    for (key, to_entries) in to_by_key {
        let Some(from_entries) = from_by_key.get(&key) else {
            continue;
        };
        // Skip keys where both trees have only a single identical-spelling
        // entry: `handle_matched_entry` already guards exact-byte matches.
        if let ([fe], [te]) = (from_entries.as_slice(), to_entries.as_slice())
            && fe.name == te.name
        {
            continue;
        }
        for entry in from_entries {
            if entry_contains_submodule(ctx, TreeSide::From, entry, prefix, child_depth)? {
                from_protected.insert(key.clone());
                break;
            }
        }
        for entry in &to_entries {
            if entry_contains_submodule(ctx, TreeSide::To, entry, prefix, child_depth)? {
                to_protected.insert(key.clone());
                break;
            }
        }
    }

    Ok(CrossTreeProtected {
        from: from_protected,
        to: to_protected,
    })
}

#[allow(clippy::too_many_arguments)]
fn diff_trees_walk(
    ctx: &mut PlanCtx<'_>,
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
    if let Some(f) = from {
        ctx.from_budget.enter(f, prefix)?;
    }
    if let Some(t) = to {
        ctx.to_budget.enter(t, prefix)?;
    }

    let from_losers = if !in_from_loser {
        match from {
            Some(t) => dir_clash_losers(ctx, TreeSide::From, t, prefix, depth, folding)?,
            None => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };
    let to_losers = if !in_to_loser {
        match to {
            Some(t) => dir_clash_losers(ctx, TreeSide::To, t, prefix, depth, folding)?,
            None => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };

    let child_depth = depth.saturating_add(1);
    let CrossTreeProtected {
        from: from_protected,
        to: to_protected,
    } = cross_tree_protected_keys(ctx, from, to, prefix, child_depth, folding)?;

    prefetch_diff_walk_children(
        &mut ctx.cache,
        from,
        to,
        folding,
        in_from_loser,
        in_to_loser,
        &from_losers,
        &to_losers,
        &from_protected,
        &to_protected,
    );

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
                        ctx,
                        from_e,
                        prefix,
                        child_depth,
                        folding,
                        in_from_loser || from_losers.contains(&fi),
                        &to_protected,
                        plan,
                    )?;
                }
                Ordering::Greater => {
                    to_iter.next();
                    handle_added_entry(
                        ctx,
                        to_e,
                        prefix,
                        child_depth,
                        folding,
                        in_to_loser || to_losers.contains(&ti),
                        &from_protected,
                        plan,
                    )?;
                }
                Ordering::Equal => {
                    from_iter.next();
                    to_iter.next();
                    handle_matched_entry(
                        ctx,
                        from_e,
                        to_e,
                        prefix,
                        child_depth,
                        folding,
                        in_from_loser || from_losers.contains(&fi),
                        in_to_loser || to_losers.contains(&ti),
                        &from_protected,
                        &to_protected,
                        plan,
                    )?;
                }
            },
            (Some(&(fi, from_e)), None) => {
                from_iter.next();
                handle_removed_entry(
                    ctx,
                    from_e,
                    prefix,
                    child_depth,
                    folding,
                    in_from_loser || from_losers.contains(&fi),
                    &to_protected,
                    plan,
                )?;
            }
            (None, Some(&(ti, to_e))) => {
                to_iter.next();
                handle_added_entry(
                    ctx,
                    to_e,
                    prefix,
                    child_depth,
                    folding,
                    in_to_loser || to_losers.contains(&ti),
                    &from_protected,
                    plan,
                )?;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prefetch_diff_walk_children(
    cache: &mut TreeCache<'_>,
    from: Option<&Tree>,
    to: Option<&Tree>,
    folding: NameFolding,
    in_from_loser: bool,
    in_to_loser: bool,
    from_losers: &BTreeSet<usize>,
    to_losers: &BTreeSet<usize>,
    from_protected: &HashSet<Vec<u8>>,
    to_protected: &HashSet<Vec<u8>>,
) {
    let mut candidates: Vec<&ObjectId> = Vec::new();
    let mut from_iter = from
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();
    let mut to_iter = to
        .into_iter()
        .flat_map(|t| t.entries().iter().enumerate())
        .peekable();

    let is_suppressed = |name: &[u8], protected: &HashSet<Vec<u8>>| -> bool {
        !protected.is_empty() && protected.contains(&folding.key(name))
    };

    loop {
        match (from_iter.peek(), to_iter.peek()) {
            (Some(&(fi, from_e)), Some(&(ti, to_e))) => match from_e.name.cmp(&to_e.name) {
                Ordering::Less => {
                    from_iter.next();
                    if !(in_from_loser || from_losers.contains(&fi))
                        && from_e.kind == EntryKind::Directory
                        && !is_suppressed(&from_e.name, to_protected)
                    {
                        candidates.push(&from_e.target);
                    }
                }
                Ordering::Greater => {
                    to_iter.next();
                    if !(in_to_loser || to_losers.contains(&ti))
                        && to_e.kind == EntryKind::Directory
                        && !is_suppressed(&to_e.name, from_protected)
                    {
                        candidates.push(&to_e.target);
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
                                && !is_suppressed(&to_e.name, from_protected)
                            {
                                candidates.push(&to_e.target);
                            }
                        }
                        (false, true) => {
                            if from_e.kind == EntryKind::Directory
                                && !is_suppressed(&from_e.name, to_protected)
                            {
                                candidates.push(&from_e.target);
                            }
                        }
                        (false, false) => {
                            if from_e.kind == to_e.kind && from_e.target == to_e.target {
                                continue;
                            }
                            if from_e.kind == EntryKind::Directory {
                                candidates.push(&from_e.target);
                            }
                            if to_e.kind == EntryKind::Directory {
                                candidates.push(&to_e.target);
                            }
                        }
                    }
                }
            },
            (Some(&(fi, from_e)), None) => {
                from_iter.next();
                if !(in_from_loser || from_losers.contains(&fi))
                    && from_e.kind == EntryKind::Directory
                    && !is_suppressed(&from_e.name, to_protected)
                {
                    candidates.push(&from_e.target);
                }
            }
            (None, Some(&(ti, to_e))) => {
                to_iter.next();
                if !(in_to_loser || to_losers.contains(&ti))
                    && to_e.kind == EntryKind::Directory
                    && !is_suppressed(&to_e.name, from_protected)
                {
                    candidates.push(&to_e.target);
                }
            }
            (None, None) => break,
        }
    }

    cache.prefetch_trees(&candidates);
}

#[allow(clippy::too_many_arguments)]
fn handle_removed_entry(
    ctx: &mut PlanCtx<'_>,
    from_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    from_is_loser: bool,
    to_protected: &HashSet<Vec<u8>>,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    if from_e.kind == EntryKind::Submodule || from_is_loser {
        return Ok(());
    }
    if !to_protected.is_empty() && to_protected.contains(&folding.key(&from_e.name)) {
        return Ok(());
    }
    let path = join(prefix, &from_e.name);
    if from_e.kind == EntryKind::Directory
        && let Some(from_sub) = ctx.cache.try_load(&from_e.target)?
    {
        return diff_trees_walk(
            ctx,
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
    ctx: &mut PlanCtx<'_>,
    to_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    to_is_loser: bool,
    from_protected: &HashSet<Vec<u8>>,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    if to_e.kind == EntryKind::Submodule || to_is_loser {
        return Ok(());
    }
    if !from_protected.is_empty() && from_protected.contains(&folding.key(&to_e.name)) {
        return Ok(());
    }
    let path = join(prefix, &to_e.name);
    if to_e.kind == EntryKind::Directory {
        if let Some(to_sub) = ctx.cache.try_load(&to_e.target)? {
            diff_trees_walk(
                ctx,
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
    ctx: &mut PlanCtx<'_>,
    from_e: &TreeEntry,
    to_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    from_is_loser: bool,
    to_is_loser: bool,
    from_protected: &HashSet<Vec<u8>>,
    to_protected: &HashSet<Vec<u8>>,
    plan: &mut DiffPlan,
) -> Result<(), CliError> {
    // Submodule in either tree: leave disk untouched (Requirement 11.2).
    if from_e.kind == EntryKind::Submodule || to_e.kind == EntryKind::Submodule {
        return Ok(());
    }

    match (from_is_loser, to_is_loser) {
        (true, true) => return Ok(()),
        // Promoted from clash loser to winner: materialize `to_e` even if unchanged,
        // unless its folded key collides with a submodule in `from`.
        (true, false) => {
            return handle_added_entry(
                ctx,
                to_e,
                prefix,
                child_depth,
                folding,
                false,
                from_protected,
                plan,
            );
        }
        // Demoted from winner to clash loser: remove `from_e` so the new winner can take its place,
        // unless its folded key collides with a submodule in `to`.
        (false, true) => {
            return handle_removed_entry(
                ctx,
                from_e,
                prefix,
                child_depth,
                folding,
                false,
                to_protected,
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
        ctx.cache.try_load(&from_e.target)?
    } else {
        None
    };
    let to_sub = if to_e.kind == EntryKind::Directory {
        ctx.cache.try_load(&to_e.target)?
    } else {
        None
    };

    match (from_sub, to_sub) {
        (Some(f_sub), Some(t_sub)) => diff_trees_walk(
            ctx,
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
                ctx,
                Some(&f_sub),
                None,
                &path,
                child_depth,
                folding,
                false,
                true,
                plan,
            )?;
            if !tree_contains_submodule(
                ctx,
                TreeSide::From,
                &from_e.target,
                &f_sub,
                &path,
                child_depth,
            )? {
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
                ctx,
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

fn fold_path_components(rel: &[u8]) -> Vec<Vec<u8>> {
    rel.split(|&b| b == b'/').map(fold_key).collect()
}

pub(super) fn path_key_components(rel: &[u8], folding: NameFolding) -> Vec<Vec<u8>> {
    rel.split(|&b| b == b'/')
        .map(|comp| folding.key(comp))
        .collect()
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

#[cfg(test)]
mod prefetch_tests;
