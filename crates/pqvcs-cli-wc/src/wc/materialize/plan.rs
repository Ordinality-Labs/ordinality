//! Tree planning for read-only-store materialization with submodule guards and
//! [`NameFolding`] clash filtering.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::wc::checkout::split_last;
use crate::wc::portable::{fold_key, NameFolding};
use crate::wc::state::Entry;
use crate::wc::tree::{join, TreeBudget, TreeCache};

mod full;
mod submodule;
use full::{collect_full_tree, dir_clash_losers};
use submodule::{entry_contains_submodule, SubmoduleSummary};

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
    /// Memoized submodule summaries for directory [`Tree`] objects.
    submodule_memo: HashMap<ObjectId, SubmoduleSummary>,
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

enum TreeRef<'a> {
    Borrowed(&'a Tree),
    Owned(Rc<Tree>),
}

impl TreeRef<'_> {
    fn as_tree(&self) -> &Tree {
        match self {
            Self::Borrowed(tree) => tree,
            Self::Owned(tree) => tree,
        }
    }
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
            if entry_contains_submodule(ctx, TreeSide::From, entry, prefix.len(), child_depth)? {
                from_protected.insert(key.clone());
                break;
            }
        }
        for entry in &to_entries {
            if entry_contains_submodule(ctx, TreeSide::To, entry, prefix.len(), child_depth)? {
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

enum DiffFrameFinish {
    Ignore,
    PropagateToParent,
    WriteIfNoSubmodule { path: Vec<u8>, entry: Entry },
}

struct DiffWalkFrame<'a> {
    from: Option<TreeRef<'a>>,
    to: Option<TreeRef<'a>>,
    prefix: Vec<u8>,
    depth: usize,
    in_from_loser: bool,
    in_to_loser: bool,
    from_losers: BTreeSet<usize>,
    to_losers: BTreeSet<usize>,
    from_protected: HashSet<Vec<u8>>,
    to_protected: HashSet<Vec<u8>>,
    from_idx: usize,
    to_idx: usize,
    from_has_submodule: bool,
    on_finish: DiffFrameFinish,
}

#[allow(clippy::too_many_arguments)]
fn enter_diff_walk_frame<'a>(
    ctx: &mut PlanCtx<'_>,
    from: Option<TreeRef<'a>>,
    to: Option<TreeRef<'a>>,
    prefix: Vec<u8>,
    depth: usize,
    folding: NameFolding,
    in_from_loser: bool,
    in_to_loser: bool,
    on_finish: DiffFrameFinish,
) -> Result<Option<DiffWalkFrame<'a>>, CliError> {
    if in_from_loser && in_to_loser {
        return Ok(None);
    }
    let from_tree = from.as_ref().map(TreeRef::as_tree);
    let to_tree = to.as_ref().map(TreeRef::as_tree);
    if let Some(f) = from_tree {
        ctx.from_budget.enter(f, &prefix)?;
    }
    if let Some(t) = to_tree {
        ctx.to_budget.enter(t, &prefix)?;
    }

    let from_losers = if !in_from_loser {
        match from_tree {
            Some(t) => dir_clash_losers(ctx, TreeSide::From, t, &prefix, depth, folding)?,
            None => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };
    let to_losers = if !in_to_loser {
        match to_tree {
            Some(t) => dir_clash_losers(ctx, TreeSide::To, t, &prefix, depth, folding)?,
            None => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };

    let child_depth = depth.saturating_add(1);
    let CrossTreeProtected {
        from: from_protected,
        to: to_protected,
    } = cross_tree_protected_keys(ctx, from_tree, to_tree, &prefix, child_depth, folding)?;

    prefetch_diff_walk_children(
        &mut ctx.cache,
        from_tree,
        to_tree,
        folding,
        in_from_loser,
        in_to_loser,
        &from_losers,
        &to_losers,
        &from_protected,
        &to_protected,
    );

    Ok(Some(DiffWalkFrame {
        from,
        to,
        prefix,
        depth,
        in_from_loser,
        in_to_loser,
        from_losers,
        to_losers,
        from_protected,
        to_protected,
        from_idx: 0,
        to_idx: 0,
        from_has_submodule: false,
        on_finish,
    }))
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
    let mut stack = Vec::new();
    if let Some(root) = enter_diff_walk_frame(
        ctx,
        from.map(TreeRef::Borrowed),
        to.map(TreeRef::Borrowed),
        prefix.to_vec(),
        depth,
        folding,
        in_from_loser,
        in_to_loser,
        DiffFrameFinish::Ignore,
    )? {
        stack.push(root);
    }

    while let Some(frame) = stack.last_mut() {
        let next_child = {
            let from_e = frame
                .from
                .as_ref()
                .and_then(|t| t.as_tree().entries().get(frame.from_idx));
            let to_e = frame
                .to
                .as_ref()
                .and_then(|t| t.as_tree().entries().get(frame.to_idx));
            let child_depth = frame.depth.saturating_add(1);

            match (from_e, to_e) {
                (Some(fe), Some(te)) => match fe.name.cmp(&te.name) {
                    Ordering::Less => {
                        let fi = frame.from_idx;
                        frame.from_idx = frame.from_idx.saturating_add(1);
                        let (has_sub, child) = handle_removed_entry(
                            ctx,
                            fe,
                            &frame.prefix,
                            child_depth,
                            folding,
                            frame.in_from_loser || frame.from_losers.contains(&fi),
                            &frame.to_protected,
                            DiffFrameFinish::PropagateToParent,
                            plan,
                        )?;
                        frame.from_has_submodule |= has_sub;
                        Some(child)
                    }
                    Ordering::Greater => {
                        let ti = frame.to_idx;
                        frame.to_idx = frame.to_idx.saturating_add(1);
                        Some(handle_added_entry(
                            ctx,
                            te,
                            &frame.prefix,
                            child_depth,
                            folding,
                            frame.in_to_loser || frame.to_losers.contains(&ti),
                            &frame.from_protected,
                            plan,
                        )?)
                    }
                    Ordering::Equal => {
                        let fi = frame.from_idx;
                        let ti = frame.to_idx;
                        frame.from_idx = frame.from_idx.saturating_add(1);
                        frame.to_idx = frame.to_idx.saturating_add(1);
                        Some(handle_matched_entry(
                            ctx,
                            fe,
                            te,
                            &frame.prefix,
                            child_depth,
                            folding,
                            frame.in_from_loser || frame.from_losers.contains(&fi),
                            frame.in_to_loser || frame.to_losers.contains(&ti),
                            &frame.from_protected,
                            &frame.to_protected,
                            plan,
                        )?)
                    }
                },
                (Some(fe), None) => {
                    let fi = frame.from_idx;
                    frame.from_idx = frame.from_idx.saturating_add(1);
                    let (has_sub, child) = handle_removed_entry(
                        ctx,
                        fe,
                        &frame.prefix,
                        child_depth,
                        folding,
                        frame.in_from_loser || frame.from_losers.contains(&fi),
                        &frame.to_protected,
                        DiffFrameFinish::PropagateToParent,
                        plan,
                    )?;
                    frame.from_has_submodule |= has_sub;
                    Some(child)
                }
                (None, Some(te)) => {
                    let ti = frame.to_idx;
                    frame.to_idx = frame.to_idx.saturating_add(1);
                    Some(handle_added_entry(
                        ctx,
                        te,
                        &frame.prefix,
                        child_depth,
                        folding,
                        frame.in_to_loser || frame.to_losers.contains(&ti),
                        &frame.from_protected,
                        plan,
                    )?)
                }
                (None, None) => None,
            }
        };

        match next_child {
            Some(Some(child)) => stack.push(child),
            Some(None) => {}
            None => {
                let Some(finished) = stack.pop() else {
                    break;
                };
                match finished.on_finish {
                    DiffFrameFinish::Ignore => {}
                    DiffFrameFinish::PropagateToParent => {
                        if let Some(parent) = stack.last_mut() {
                            parent.from_has_submodule |= finished.from_has_submodule;
                        }
                    }
                    DiffFrameFinish::WriteIfNoSubmodule { path, entry } => {
                        if !finished.from_has_submodule {
                            plan.writes.push((path, entry));
                        }
                    }
                }
            }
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
fn handle_removed_entry<'a>(
    ctx: &mut PlanCtx<'_>,
    from_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    from_is_loser: bool,
    to_protected: &HashSet<Vec<u8>>,
    on_finish: DiffFrameFinish,
    plan: &mut DiffPlan,
) -> Result<(bool, Option<DiffWalkFrame<'a>>), CliError> {
    if from_e.kind == EntryKind::Submodule {
        return Ok((true, None));
    }
    if from_is_loser {
        return Ok((false, None));
    }
    if !to_protected.is_empty() && to_protected.contains(&folding.key(&from_e.name)) {
        return Ok((false, None));
    }
    let path = join(prefix, &from_e.name);
    if from_e.kind == EntryKind::Directory
        && let Some(from_sub) = ctx.cache.try_load(&from_e.target)?
    {
        let child = enter_diff_walk_frame(
            ctx,
            Some(TreeRef::Owned(from_sub)),
            None,
            path,
            child_depth,
            folding,
            false,
            true,
            on_finish,
        )?;
        return Ok((false, child));
    }
    plan.removals.push(path);
    Ok((false, None))
}

#[allow(clippy::too_many_arguments)]
fn handle_added_entry<'a>(
    ctx: &mut PlanCtx<'_>,
    to_e: &TreeEntry,
    prefix: &[u8],
    child_depth: usize,
    folding: NameFolding,
    to_is_loser: bool,
    from_protected: &HashSet<Vec<u8>>,
    plan: &mut DiffPlan,
) -> Result<Option<DiffWalkFrame<'a>>, CliError> {
    if to_e.kind == EntryKind::Submodule || to_is_loser {
        return Ok(None);
    }
    if !from_protected.is_empty() && from_protected.contains(&folding.key(&to_e.name)) {
        return Ok(None);
    }
    let path = join(prefix, &to_e.name);
    if to_e.kind == EntryKind::Directory {
        if let Some(to_sub) = ctx.cache.try_load(&to_e.target)? {
            return enter_diff_walk_frame(
                ctx,
                None,
                Some(TreeRef::Owned(to_sub)),
                path,
                child_depth,
                folding,
                true,
                false,
                DiffFrameFinish::Ignore,
            );
        }
        return Ok(None);
    }
    plan.writes.push((
        path,
        Entry {
            kind: to_e.kind,
            target: to_e.target.clone(),
        },
    ));
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn handle_matched_entry<'a>(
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
) -> Result<Option<DiffWalkFrame<'a>>, CliError> {
    // Submodule in either tree: leave disk untouched (Requirement 11.2).
    if from_e.kind == EntryKind::Submodule || to_e.kind == EntryKind::Submodule {
        return Ok(None);
    }

    match (from_is_loser, to_is_loser) {
        (true, true) => return Ok(None),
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
            let (_, child) = handle_removed_entry(
                ctx,
                from_e,
                prefix,
                child_depth,
                folding,
                false,
                to_protected,
                DiffFrameFinish::Ignore,
                plan,
            )?;
            return Ok(child);
        }
        (false, false) => {}
    }

    if from_e.kind == to_e.kind && from_e.target == to_e.target {
        return Ok(None);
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
        (Some(f_sub), Some(t_sub)) => enter_diff_walk_frame(
            ctx,
            Some(TreeRef::Owned(f_sub)),
            Some(TreeRef::Owned(t_sub)),
            path,
            child_depth,
            folding,
            false,
            false,
            DiffFrameFinish::Ignore,
        ),
        (Some(f_sub), None) => {
            // Directory replaced by non-directory: remove non-submodule leaves
            // of the old directory, and only overwrite `path` if the old
            // directory does not contain a nested submodule checkout.
            enter_diff_walk_frame(
                ctx,
                Some(TreeRef::Owned(f_sub)),
                None,
                path.clone(),
                child_depth,
                folding,
                false,
                true,
                DiffFrameFinish::WriteIfNoSubmodule {
                    path,
                    entry: Entry {
                        kind: to_e.kind,
                        target: to_e.target.clone(),
                    },
                },
            )
        }
        (None, Some(t_sub)) => {
            plan.removals.push(path.clone());
            enter_diff_walk_frame(
                ctx,
                None,
                Some(TreeRef::Owned(t_sub)),
                path,
                child_depth,
                folding,
                true,
                false,
                DiffFrameFinish::Ignore,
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
            Ok(None)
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
